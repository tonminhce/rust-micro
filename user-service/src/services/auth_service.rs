use crate::error::AppError;
use crate::models::refresh_token::{self, Entity as RefreshTokens};
use crate::models::user::{self, Entity as Users, Model as User};
use crate::{password, tokens};
use jwt_auth::{Role, TokenIssuer};
use sea_orm::{
    sea_query::Expr, ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection,
    DbBackend, EntityTrait, NotSet, QueryFilter, Set, Statement, TransactionTrait,
};
use serde::Serialize;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub token_type: &'static str,
    /// Access token lifetime in seconds.
    pub expires_in: u64,
    pub refresh_token: String,
}

/// After `max_failed_attempts` wrong passwords in a row the account refuses *all*
/// logins (even the right password) for `lock_secs`.
#[derive(Debug, Clone, Copy)]
pub struct LoginPolicy {
    pub max_failed_attempts: i32,
    pub lock_secs: i64,
}

impl Default for LoginPolicy {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            lock_secs: 15 * 60,
        }
    }
}

pub struct AuthService {
    db: DatabaseConnection,
    issuer: Arc<TokenIssuer>,
    refresh_ttl: Duration,
    policy: LoginPolicy,
    /// Verified when the username does not exist, so "unknown user" and "wrong password"
    /// take about the same time and the endpoint does not reveal which usernames exist.
    dummy_hash: String,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Same message for unknown user, wrong password and locked account, on purpose.
fn invalid_credentials() -> AppError {
    AppError::Unauthorized("invalid username or password".into())
}

fn invalid_refresh_token() -> AppError {
    AppError::Unauthorized("invalid or expired refresh token".into())
}

impl AuthService {
    pub fn new(
        db: DatabaseConnection,
        issuer: Arc<TokenIssuer>,
        refresh_ttl: Duration,
        policy: LoginPolicy,
    ) -> Result<Self, AppError> {
        Ok(Self {
            db,
            issuer,
            refresh_ttl,
            policy,
            dummy_hash: password::hash("not-a-real-password")?,
        })
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<TokenPair, AppError> {
        let found = Users::find()
            .filter(user::Column::Username.eq(username.trim()))
            .one(&self.db)
            .await?;

        // Always do one hash verification, whatever happens, so timing stays similar.
        let stored_hash = found
            .as_ref()
            .map(|user| user.password_hash.clone())
            .unwrap_or_else(|| self.dummy_hash.clone());
        let matches = password::verify_async(password.to_string(), stored_hash).await?;

        match found {
            Some(user) if user.locked_until > now_secs() => {
                tracing::warn!(user_id = user.id, "login refused: account is locked");
                Err(invalid_credentials())
            }
            Some(user) if matches => {
                if user.failed_attempts > 0 || user.locked_until > 0 {
                    self.clear_failures(user.id).await?;
                }
                self.issue_pair(&self.db, &user, tokens::new_family_id()?).await
            }
            Some(user) => {
                self.register_failure(user.id).await?;
                Err(invalid_credentials())
            }
            None => Err(invalid_credentials()),
        }
    }

    /// Rotation: a refresh token works exactly once. Presenting an already-used token
    /// means it was probably stolen, so the whole login session (family) is revoked.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, AppError> {
        let hash = tokens::hash_refresh_token(refresh_token);
        let row = RefreshTokens::find()
            .filter(refresh_token::Column::TokenHash.eq(hash))
            .one(&self.db)
            .await?
            .ok_or_else(invalid_refresh_token)?;

        if row.revoked {
            tracing::warn!(family = %row.family_id, "refresh token reuse detected; revoking session");
            self.revoke_family(&row.family_id).await?;
            return Err(invalid_refresh_token());
        }
        if row.expires_at <= now_secs() {
            return Err(invalid_refresh_token());
        }

        // Revoking the old token and issuing the new one commit together: a failure in
        // between can no longer leave the user with neither.
        let txn = self.db.begin().await?;

        // Atomic compare-and-set: if two requests race with the same token, only one wins.
        let claimed = RefreshTokens::update_many()
            .col_expr(refresh_token::Column::Revoked, Expr::value(true))
            .filter(refresh_token::Column::Id.eq(row.id))
            .filter(refresh_token::Column::Revoked.eq(false))
            .exec(&txn)
            .await?;
        if claimed.rows_affected != 1 {
            txn.rollback().await?;
            self.revoke_family(&row.family_id).await?;
            return Err(invalid_refresh_token());
        }

        let user = Users::find_by_id(row.user_id)
            .one(&txn)
            .await?
            .ok_or_else(invalid_refresh_token)?;
        let pair = self.issue_pair(&txn, &user, row.family_id).await?;

        txn.commit().await?;
        Ok(pair)
    }

    /// Ends the session the token belongs to. Idempotent: unknown tokens are ignored.
    pub async fn logout(&self, refresh_token: &str) -> Result<(), AppError> {
        let hash = tokens::hash_refresh_token(refresh_token);
        if let Some(row) = RefreshTokens::find()
            .filter(refresh_token::Column::TokenHash.eq(hash))
            .one(&self.db)
            .await?
        {
            self.revoke_family(&row.family_id).await?;
        }
        Ok(())
    }

    /// Changes the password and ends every session of that user. Access tokens already
    /// issued stay valid until they expire (at most `JWT_ACCESS_TTL_SECS`).
    pub async fn change_password(
        &self,
        user_id: i32,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), AppError> {
        password::validate_new(new_password)?;

        let user = Users::find_by_id(user_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| AppError::Unauthorized("account no longer exists".into()))?;

        let matches =
            password::verify_async(current_password.to_string(), user.password_hash.clone())
                .await?;
        // A stolen access token must not become a free password-guessing oracle.
        if user.locked_until > now_secs() {
            return Err(invalid_credentials());
        }
        if !matches {
            self.register_failure(user.id).await?;
            return Err(AppError::Unauthorized("current password is incorrect".into()));
        }

        let new_hash = password::hash_async(new_password.to_string()).await?;
        Users::update_many()
            .col_expr(user::Column::PasswordHash, Expr::value(new_hash))
            .col_expr(user::Column::FailedAttempts, Expr::value(0))
            .col_expr(user::Column::LockedUntil, Expr::value(0i64))
            .filter(user::Column::Id.eq(user.id))
            .exec(&self.db)
            .await?;

        RefreshTokens::update_many()
            .col_expr(refresh_token::Column::Revoked, Expr::value(true))
            .filter(refresh_token::Column::UserId.eq(user.id))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    /// Deletes refresh tokens that are past their expiry; they can never be used again.
    /// Returns how many rows were removed.
    pub async fn purge_expired(&self) -> Result<u64, AppError> {
        let result = RefreshTokens::delete_many()
            .filter(refresh_token::Column::ExpiresAt.lt(now_secs()))
            .exec(&self.db)
            .await?;
        Ok(result.rows_affected)
    }

    async fn revoke_family(&self, family_id: &str) -> Result<(), AppError> {
        RefreshTokens::update_many()
            .col_expr(refresh_token::Column::Revoked, Expr::value(true))
            .filter(refresh_token::Column::FamilyId.eq(family_id))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    /// One atomic statement, so concurrent wrong guesses cannot undercount. If the
    /// previous lock has already expired, counting starts again from 1.
    async fn register_failure(&self, user_id: i32) -> Result<(), AppError> {
        const NEXT: &str =
            "CASE WHEN locked_until <= $1 AND failed_attempts >= $2 THEN 1 ELSE failed_attempts + 1 END";
        let sql = format!(
            "UPDATE users SET failed_attempts = {NEXT}, \
             locked_until = CASE WHEN ({NEXT}) >= $2 THEN $3 ELSE locked_until END \
             WHERE id = $4"
        );
        let now = now_secs();
        self.db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                sql,
                [
                    now.into(),
                    self.policy.max_failed_attempts.into(),
                    (now + self.policy.lock_secs).into(),
                    user_id.into(),
                ],
            ))
            .await?;
        Ok(())
    }

    async fn clear_failures(&self, user_id: i32) -> Result<(), AppError> {
        Users::update_many()
            .col_expr(user::Column::FailedAttempts, Expr::value(0))
            .col_expr(user::Column::LockedUntil, Expr::value(0i64))
            .filter(user::Column::Id.eq(user_id))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    async fn issue_pair<C: ConnectionTrait>(
        &self,
        conn: &C,
        user: &User,
        family_id: String,
    ) -> Result<TokenPair, AppError> {
        let role = Role::parse(&user.role)
            .ok_or_else(|| AppError::Config(format!("user {} has unknown role", user.id)))?;
        let access_token = self
            .issuer
            .issue(&user.id.to_string(), role)
            .map_err(|err| AppError::Config(err.to_string()))?;

        let refresh_token = tokens::new_refresh_token()?;
        refresh_token::ActiveModel {
            id: NotSet,
            user_id: Set(user.id),
            family_id: Set(family_id),
            token_hash: Set(tokens::hash_refresh_token(&refresh_token)),
            expires_at: Set(now_secs() + self.refresh_ttl.as_secs() as i64),
            revoked: Set(false),
        }
        .insert(conn)
        .await?;

        Ok(TokenPair {
            access_token,
            token_type: "Bearer",
            expires_in: self.issuer.ttl().as_secs(),
            refresh_token,
        })
    }
}
