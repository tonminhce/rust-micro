pub mod api;
pub mod clients;
pub mod config;
pub mod db;
pub mod error;
pub mod mailer;
pub mod migration;
pub mod models;
pub mod password;
pub mod services;
pub mod tokens;

use crate::api::{routes::create_router, state::AppState};
use crate::clients::feature_flags::GrpcFeatureFlagClient;
use crate::config::Config;
use crate::error::AppError;
use crate::migration::Migrator;
use crate::mailer::{DisabledMailer, Mailer, SmtpMailer};
use crate::services::{
    account_service::{AccountService, AccountSettings},
    auth_service::AuthService,
    user_service::UserService,
};
use axum::Router;
use jwt_auth::{RedisRevocation, TokenIssuer, TokenVerifier};
use sea_orm_migration::MigratorTrait;
use std::{sync::Arc, time::Duration};

/// Connects to this service's own database, applies its migrations,
/// and wires the gRPC client for feature-flags plus JWT signing/verification.
pub async fn build_app(config: &Config) -> Result<Router, AppError> {
    // Fail at startup, not on the first request, if the keys are missing or malformed.
    let issuer = Arc::new(TokenIssuer::from_env().map_err(|e| AppError::Config(e.to_string()))?);
    let mut verifier = TokenVerifier::from_env().map_err(|e| AppError::Config(e.to_string()))?;
    // Shared with the other services through Redis; this service also writes to it.
    let revocation = RedisRevocation::from_env()
        .await
        .map_err(|e| AppError::Config(e.to_string()))?
        .map(|(store, fail_open)| (Arc::new(store), fail_open));
    if let Some((store, fail_open)) = &revocation {
        verifier = verifier.with_revocation(store.clone(), *fail_open);
    }
    let verifier = Arc::new(verifier);
    // Pick up added/removed `<kid>.pem` files without a restart (key rotation).
    verifier.watch_dir(std::time::Duration::from_secs(
        std::env::var("JWT_KEYS_RELOAD_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(30),
    ));

    let db = db::connect(&config.database_url).await?;
    Migrator::up(&db, None).await?;

    let flags = Arc::new(GrpcFeatureFlagClient::new(
        &config.feature_flags_grpc_url,
        Duration::from_millis(config.feature_flags_timeout_ms),
        issuer.clone(),
    )?);
    let users = Arc::new(UserService::new(db.clone(), flags));

    if let Some(admin) = &config.bootstrap_admin {
        users
            .ensure_admin(&admin.username, &admin.email, &admin.password)
            .await?;
    }

    let mut auth = AuthService::new(
        db.clone(),
        issuer,
        Duration::from_secs(config.refresh_ttl_secs),
        config.login_policy,
    )?;
    if let Some((store, _)) = revocation {
        auth = auth.with_revocation(store);
    }
    let auth = Arc::new(auth);

    // Without SMTP_HOST, sign-up still works but verification/reset mails cannot be sent.
    let mailer: Arc<dyn Mailer> = match SmtpMailer::from_env()? {
        Some(smtp) => Arc::new(smtp),
        None => {
            tracing::warn!("SMTP_HOST not set: verification and password-reset mails are disabled");
            Arc::new(DisabledMailer)
        }
    };
    let accounts = Arc::new(AccountService::new(
        db,
        mailer,
        auth.clone(),
        AccountSettings {
            base_url: config.app_base_url.clone(),
            ..AccountSettings::default()
        },
    ));
    spawn_purge_task(
        auth.clone(),
        accounts.clone(),
        Duration::from_secs(config.purge_interval_secs),
    );

    Ok(create_router(AppState { users, auth, accounts }, verifier)
        .merge(observability::metrics_router(observability::install_metrics())))
}

/// Periodically deletes expired refresh tokens so the table does not grow forever.
fn spawn_purge_task(auth: Arc<AuthService>, accounts: Arc<AccountService>, every: Duration) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(every.max(Duration::from_secs(1)));
        loop {
            ticker.tick().await;
            match auth.purge_expired().await {
                Ok(0) => {}
                Ok(removed) => tracing::info!("purged {removed} expired refresh tokens"),
                Err(err) => tracing::warn!("refresh token purge failed: {err}"),
            }
            if let Err(err) = accounts.purge_expired().await {
                tracing::warn!("e-mail token purge failed: {err}");
            }
        }
    });
}
