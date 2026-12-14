use crate::services::feature_flag_service::FeatureFlagService;
use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;
use std::{sync::Arc, time::Duration};

const READINESS_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Serialize)]
pub struct Status {
    status: &'static str,
}

pub async fn liveness() -> Json<Status> {
    Json(Status { status: "ok" })
}

pub async fn readiness(
    State(service): State<Arc<FeatureFlagService>>,
) -> (StatusCode, Json<Status>) {
    match tokio::time::timeout(READINESS_DEADLINE, service.ping()).await {
        Ok(Ok(())) => (StatusCode::OK, Json(Status { status: "ready" })),
        Ok(Err(err)) => {
            tracing::warn!("readiness check failed: {err}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(Status {
                    status: "database unavailable",
                }),
            )
        }
        Err(_) => {
            tracing::warn!("readiness check timed out");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(Status {
                    status: "database timeout",
                }),
            )
        }
    }
}
