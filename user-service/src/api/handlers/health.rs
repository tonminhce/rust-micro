use crate::api::state::AppState;
use crate::error::AppError;
use axum::{extract::State, Json};
use serde_json::{json, Value};

/// Liveness: the process is up. Never touches dependencies.
pub async fn liveness() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// Readiness: this service can reach its own database.
pub async fn readiness(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    state.users.ping().await?;
    Ok(Json(json!({ "status": "ready" })))
}
