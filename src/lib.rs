pub mod api;
pub mod config;
pub mod db;
pub mod error;
pub mod grpc;
pub mod models;
pub mod services;

use axum::Router;
use feature_flags_proto::feature_flags_server::FeatureFlagsServer;
use jwt_auth::{grpc::ServiceAuthInterceptor, RedisRevocation, TokenVerifier};
use tonic::service::interceptor::InterceptedService;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

use crate::api::routes::create_router;
use crate::error::AppError;
use crate::grpc::FeatureFlagsGrpc;
use crate::services::feature_flag_service::FeatureFlagService;

/// Both faces of the service, sharing one `FeatureFlagService` (and one DB pool).
pub struct App {
    /// REST API (published through the gateway).
    pub rest: Router,
    /// gRPC API (internal network only). Callers must present a `service` token.
    pub grpc: InterceptedService<FeatureFlagsServer<FeatureFlagsGrpc>, ServiceAuthInterceptor>,
}

pub async fn build_app() -> Result<App, AppError> {
    // Only the public key lives here: this service can verify tokens but never issue them.
    // Fail at startup, not on the first request, if it is missing or malformed.
    let mut verifier =
        TokenVerifier::from_env().map_err(|err| AppError::ConfigError(err.to_string()))?;
    // Same Redis as user-service: tokens revoked there (logout, password change) stop
    // working here immediately instead of at expiry.
    if let Some((store, fail_open)) = RedisRevocation::from_env()
        .await
        .map_err(|err| AppError::ConfigError(err.to_string()))?
    {
        verifier = verifier.with_revocation(Arc::new(store), fail_open);
    }
    let verifier = Arc::new(verifier);
    // Pick up added/removed `<kid>.pem` files without a restart (key rotation).
    verifier.watch_dir(std::time::Duration::from_secs(
        std::env::var("JWT_KEYS_RELOAD_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(30),
    ));

    let connection = db::connect().await?;

    let feature_flag_service = Arc::new(FeatureFlagService::new(connection));
    let rest = create_router(feature_flag_service.clone(), verifier.clone())
        .merge(observability::metrics_router(observability::install_metrics()))
        .layer(TraceLayer::new_for_http());
    let grpc = FeatureFlagsServer::with_interceptor(
        FeatureFlagsGrpc::new(feature_flag_service),
        ServiceAuthInterceptor::new(verifier),
    );

    Ok(App { rest, grpc })
}

/// REST router only. Kept for callers that do not need gRPC.
pub async fn run_app() -> Result<Router, AppError> {
    Ok(build_app().await?.rest)
}
