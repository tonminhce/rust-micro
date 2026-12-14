use crate::api::handlers::{auth, health, users};
use crate::api::state::AppState;
use axum::{
    middleware::from_fn_with_state,
    routing::{get, post},
    Router,
};
use jwt_auth::{authenticate, require_admin, TokenVerifier};
use std::sync::Arc;
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

pub fn create_router(state: AppState, verifier: Arc<TokenVerifier>) -> Router {
    let request_id = axum::http::HeaderName::from_static("x-request-id");

    // No token needed.
    let public = Router::new()
        .route("/health", get(health::liveness))
        .route("/ready", get(health::readiness))
        .route("/api/v1/users", post(users::create))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/refresh", post(auth::refresh))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/forgot-password", post(auth::forgot_password))
        .route("/api/v1/auth/reset-password", post(auth::reset_password))
        .route(
            "/api/v1/auth/verify-email",
            post(auth::verify_email).get(auth::verify_email_link),
        );

    // Any valid access token.
    let authenticated = Router::new()
        .route("/api/v1/auth/resend-verification", post(auth::resend_verification))
        .route("/api/v1/users/me", get(users::me))
        .route("/api/v1/users/me/password", post(users::change_password))
        .route("/api/v1/users/{id}", get(users::get))
        .route_layer(from_fn_with_state(verifier.clone(), authenticate));

    // Admin role only.
    let admin = Router::new()
        .route("/api/v1/users", get(users::all))
        .route_layer(from_fn_with_state(verifier, require_admin));

    public
        .merge(authenticated)
        .merge(admin)
        .route_layer(axum::middleware::from_fn(observability::track))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        // Keeps the id sent by the gateway; generates one only if it is missing.
        // Layers added last run first, so SetRequestId must come last.
        .layer(PropagateRequestIdLayer::new(request_id.clone()))
        .layer(SetRequestIdLayer::new(request_id, MakeRequestUuid))
}
