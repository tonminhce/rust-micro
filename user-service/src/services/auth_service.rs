use crate::error::AppError;
use crate::models::refresh_token::{self, Entity as RefreshTokens};
use crate::models::user::{self, Entity as Users, Model as User};
use crate::{password, tokens};
use jwt_auth::{Role, TokenIssuer};
use sea_orm::{
    sea_query::Expr, ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, NotSet,
    QueryFilter, Set,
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

pub struct AuthService {
    db: DatabaseConnection,
    issuer: Arc<TokenIssuer>,
    refresh_ttl: Duration,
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
    ) -> Result<Self, AppError> {
        Ok(Self {
            db,
            issuer,
            refresh_ttl,
            dummy_hash: password::hash("not-a-real-password")?,
        })
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<TokenPair, AppError> {
        let found = Users::find()
            .filter(user::Column::Username.eq(username.trim()))
            .one(&self.db)
            .await?;

        let stored_hash = found
            .as_ref()
            .map(|user| user.password_hash.clone())
            .unwrap_or_else(|| self.dummy_hash.clone());
        let password = password.to_string();
        let matches = tokio::task::spawn_blocking(move || password::verify(&password, &stored_hash))
            .await
            .map_err(|err| AppError::Config(format!("password check failed: {err}")))?;

        match found {
            Some(user) if matches => self.issue_pair(&user, tokens::new_family_id()?).await,
            _ => Err(invalid_credentials()),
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

        // Atomic compare-and-set: if two requests race with the same token, only one wins.
        let claimed = RefreshTokens::update_many()
            .col_expr(refresh_token::Column::Revoked, Expr::value(true))
            .filter(refresh_token::Column::Id.eq(row.id))
            .filter(refresh_token::Column::Revoked.eq(false))
            .exec(&self.db)
            .await?;
        if claimed.rows_affected != 1 {
            self.revoke_family(&row.family_id).await?;
            return Err(invalid_refresh_token());
        }

        let user = Users::find_by_id(row.user_id)
            .one(&self.db)
            .await?
            .ok_or_else(invalid_refresh_token)?;
        self.issue_pair(&user, row.family_id).await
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

    async fn revoke_family(&self, family_id: &str) -> Result<(), AppError> {
        RefreshTokens::update_many()
            .col_expr(refresh_token::Column::Revoked, Expr::value(true))
            .filter(refresh_token::Column::FamilyId.eq(family_id))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    async fn issue_pair(&self, user: &User, family_id: String) -> Result<TokenPair, AppError> {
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
        .insert(&self.db)
        .await?;

        Ok(TokenPair {
            access_token,
            token_type: "Bearer",
            expires_in: self.issuer.ttl().as_secs(),
            refresh_token,
        })
    }
}
