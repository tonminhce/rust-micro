//! E-mail verification and password reset.
//!
//! Both work with one-time tokens: 256 random bits, mailed to the user, stored only as a
//! SHA-256 digest, single use, short lived. Nothing here reveals whether an address is
//! registered (`forgot_password` always looks the same from outside).

use crate::error::AppError;
use crate::mailer::Mailer;
use crate::models::email_token::{self, Entity as EmailTokens, KIND_RESET, KIND_VERIFY};
use crate::models::user::{self, Entity as Users, Model as User};
use crate::services::auth_service::AuthService;
use crate::{password, tokens};
use sea_orm::{
    sea_query::Expr, ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, NotSet,
    QueryFilter, Set,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug)]
pub struct AccountSettings {
    /// Public base URL used in mailed links, e.g. `https://api.example.com`.
    pub base_url: String,
    pub verify_ttl: Duration,
    pub reset_ttl: Duration,
}

impl Default for AccountSettings {
    fn default() -> Self {
        Self {
            base_url: "http://localhost:8000".into(),
            verify_ttl: Duration::from_secs(24 * 3600),
            reset_ttl: Duration::from_secs(3600),
        }
    }
}

pub struct AccountService {
    db: DatabaseConnection,
    mailer: Arc<dyn Mailer>,
    auth: Arc<AuthService>,
    settings: AccountSettings,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn invalid_token() -> AppError {
    AppError::BadRequest("invalid or expired token".into())
}

impl AccountService {
    pub fn new(
        db: DatabaseConnection,
        mailer: Arc<dyn Mailer>,
        auth: Arc<AuthService>,
        settings: AccountSettings,
    ) -> Self {
        Self { db, mailer, auth, settings }
    }

    // ---- e-mail verification -------------------------------------------------

    /// Mails a fresh verification link. Older unused links stop working.
    pub async fn send_verification(&self, user: &User) -> Result<(), AppError> {
        if user.email_verified {
            return Ok(());
        }
        let token = self.new_token(user.id, KIND_VERIFY, self.settings.verify_ttl).await?;
        let body = format!(
            "Hello {name},\n\nconfirm your e-mail address by sending this token to \
             POST {base}/api/v1/auth/verify-email (JSON: {{\"token\": \"...\"}}), or open:\n\n\
             {base}/api/v1/auth/verify-email?token={token}\n\n\
             It is valid for {hours} hours. If this was not you, ignore this message.\n",
            name = user.username,
            base = self.settings.base_url,
            hours = self.settings.verify_ttl.as_secs() / 3600,
        );
        self.mailer.send(&user.email, "Confirm your e-mail address", &body).await
    }

    /// For a signed-in user who did not receive (or lost) the first mail.
    pub async fn resend_verification(&self, user_id: i32) -> Result<(), AppError> {
        let user = Users::find_by_id(user_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| AppError::Unauthorized("account no longer exists".into()))?;
        self.send_verification(&user).await
    }

    pub async fn verify_email(&self, token: &str) -> Result<(), AppError> {
        let row = self.consume_token(token, KIND_VERIFY).await?;
        Users::update_many()
            .col_expr(user::Column::EmailVerified, Expr::value(true))
            .filter(user::Column::Id.eq(row.user_id))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    // ---- password reset ------------------------------------------------------

    /// Always returns immediately and identically, whether or not the address exists;
    /// the lookup and the mail happen in the background, so neither the response nor
    /// its timing reveals which addresses are registered.
    pub fn forgot_password(self: &Arc<Self>, email: String) {
        let service = self.clone();
        tokio::spawn(async move {
            if let Err(err) = service.process_forgot(&email).await {
                tracing::warn!("password reset mail not sent: {err}");
            }
        });
    }

    /// The work behind [`Self::forgot_password`]; public so tests can await it.
    pub async fn process_forgot(&self, email: &str) -> Result<(), AppError> {
        let Some(user) = Users::find()
            .filter(user::Column::Email.eq(email.trim()))
            .one(&self.db)
            .await?
        else {
            return Ok(());
        };
        let token = self.new_token(user.id, KIND_RESET, self.settings.reset_ttl).await?;
        let body = format!(
            "Hello {name},\n\nsomeone asked to reset your password. To choose a new one, send \
             this token with the new password to POST {base}/api/v1/auth/reset-password \
             (JSON: {{\"token\": \"...\", \"new_password\": \"...\"}}):\n\n\
             token={token}\n\n\
             It is valid for {minutes} minutes and works once. Resetting signs you out \
             everywhere and unlocks the account. If this was not you, ignore this message: \
             your password has not changed.\n",
            name = user.username,
            base = self.settings.base_url,
            minutes = self.settings.reset_ttl.as_secs() / 60,
        );
        self.mailer.send(&user.email, "Reset your password", &body).await
    }

    pub async fn reset_password(&self, token: &str, new_password: &str) -> Result<(), AppError> {
        // Check the password first so a typo does not burn the one-time token.
        password::validate_new(new_password)?;
        let row = self.consume_token(token, KIND_RESET).await?;
        self.auth.set_password(row.user_id, new_password).await?;
        // The owner of the mailbox just proved it.
        Users::update_many()
            .col_expr(user::Column::EmailVerified, Expr::value(true))
            .filter(user::Column::Id.eq(row.user_id))
            .exec(&self.db)
            .await?;
        // Any other outstanding reset links are now meaningless.
        self.invalidate(row.user_id, KIND_RESET).await?;
        Ok(())
    }

    /// Deletes tokens that can never be used again.
    pub async fn purge_expired(&self) -> Result<u64, AppError> {
        let result = EmailTokens::delete_many()
            .filter(email_token::Column::ExpiresAt.lt(now_secs()))
            .exec(&self.db)
            .await?;
        Ok(result.rows_affected)
    }

    // ---- internals -----------------------------------------------------------

    async fn new_token(&self, user_id: i32, kind: &str, ttl: Duration) -> Result<String, AppError> {
        self.invalidate(user_id, kind).await?;
        let token = tokens::new_refresh_token()?;
        email_token::ActiveModel {
            id: NotSet,
            user_id: Set(user_id),
            kind: Set(kind.to_string()),
            token_hash: Set(tokens::hash_refresh_token(&token)),
            expires_at: Set(now_secs() + ttl.as_secs() as i64),
            used: Set(false),
        }
        .insert(&self.db)
        .await?;
        Ok(token)
    }

    async fn invalidate(&self, user_id: i32, kind: &str) -> Result<(), AppError> {
        EmailTokens::update_many()
            .col_expr(email_token::Column::Used, Expr::value(true))
            .filter(email_token::Column::UserId.eq(user_id))
            .filter(email_token::Column::Kind.eq(kind))
            .filter(email_token::Column::Used.eq(false))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    /// Marks the token used, atomically: of two concurrent requests with the same
    /// token exactly one succeeds.
    async fn consume_token(&self, token: &str, kind: &str) -> Result<email_token::Model, AppError> {
        let row = EmailTokens::find()
            .filter(email_token::Column::TokenHash.eq(tokens::hash_refresh_token(token)))
            .filter(email_token::Column::Kind.eq(kind))
            .one(&self.db)
            .await?
            .ok_or_else(invalid_token)?;
        if row.used || row.expires_at <= now_secs() {
            return Err(invalid_token());
        }
        let claimed = EmailTokens::update_many()
            .col_expr(email_token::Column::Used, Expr::value(true))
            .filter(email_token::Column::Id.eq(row.id))
            .filter(email_token::Column::Used.eq(false))
            .exec(&self.db)
            .await?;
        if claimed.rows_affected != 1 {
            return Err(invalid_token());
        }
        Ok(row)
    }
}
