pub mod api;
pub mod clients;
pub mod config;
pub mod db;
pub mod error;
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
use crate::services::{auth_service::AuthService, user_service::UserService};
use axum::Router;
use jwt_auth::{TokenIssuer, TokenVerifier};
use sea_orm_migration::MigratorTrait;
use std::{sync::Arc, time::Duration};

/// Connects to this service's own database, applies its migrations,
/// and wires the gRPC client for feature-flags plus JWT signing/verification.
pub async fn build_app(config: &Config) -> Result<Router, AppError> {
    // Fail at startup, not on the first request, if the keys are missing or malformed.
    let issuer = Arc::new(TokenIssuer::from_env().map_err(|e| AppError::Config(e.to_string()))?);
    let verifier =
        Arc::new(TokenVerifier::from_env().map_err(|e| AppError::Config(e.to_string()))?);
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

    let auth = Arc::new(AuthService::new(
        db,
        issuer,
        Duration::from_secs(config.refresh_ttl_secs),
        config.login_policy,
    )?);
    spawn_purge_task(auth.clone(), Duration::from_secs(config.purge_interval_secs));

    Ok(create_router(AppState { users, auth }, verifier))
}

/// Periodically deletes expired refresh tokens so the table does not grow forever.
fn spawn_purge_task(auth: Arc<AuthService>, every: Duration) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(every.max(Duration::from_secs(1)));
        loop {
            ticker.tick().await;
            match auth.purge_expired().await {
                Ok(0) => {}
                Ok(removed) => tracing::info!("purged {removed} expired refresh tokens"),
                Err(err) => tracing::warn!("refresh token purge failed: {err}"),
            }
        }
    });
}
