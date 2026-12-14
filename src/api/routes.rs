use axum::{middleware::from_fn_with_state, routing::get, Router};
use jwt_auth::{require_admin, TokenVerifier};

use std::sync::Arc;

use tower_http::trace::{self, TraceLayer};
use tracing::Level;

use crate::api::handlers::feature_flags;
use crate::api::handlers::health_check;
use crate::services::feature_flag_service::FeatureFlagService;

pub fn create_router(
    feature_flag_service: Arc<FeatureFlagService>,
    verifier: Arc<TokenVerifier>,
) -> Router {
    // Managing flags is an admin job: a valid RS256 token with the `admin` role is required.
    let api = Router::new()
        //# Route [GET, POST]: /api/v1/feature_flags => feature_flags handler
        .route(
            "/api/v1/feature_flags",
            get(feature_flags::all).post(feature_flags::create),
        )
        //# Route [GET, PATCH, DELETE]: /api/v1/feature_flags/[:name] => feature_flags handler
        .route(
            "/api/v1/feature_flags/{id}",
            get(feature_flags::get)
                .patch(feature_flags::update)
                .delete(feature_flags::delete),
        )
        .route_layer(from_fn_with_state(verifier, require_admin));

    Router::new()
        //# Route "/" => health_check handler (public)
        .route("/", get(health_check::status))
        .merge(api)
        .route_layer(axum::middleware::from_fn(observability::track))
        .with_state(feature_flag_service)
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(trace::DefaultMakeSpan::new().level(Level::INFO))
                .on_request(trace::DefaultOnRequest::new().level(Level::INFO))
                .on_response(trace::DefaultOnResponse::new().level(Level::INFO)),
        )
}
