use crate::api::state::AppState;
use crate::clients::feature_flags::REQUEST_ID_HEADER;
use crate::error::AppError;
use crate::models::user::UserResponse;
use crate::services::user_service::NewUser;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use jwt_auth::{Claims, Role};
use serde::Deserialize;

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<NewUser>,
) -> Result<(StatusCode, Json<UserResponse>), AppError> {
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());

    let user = state.users.register(input, request_id).await?;

    let accounts = state.accounts.clone();
    let for_mail = user.clone();
    tokio::spawn(async move {
        if let Err(err) = accounts.send_verification(&for_mail).await {
            tracing::warn!(user_id = for_mail.id, "verification mail not sent: {err}");
        }
    });

    Ok((StatusCode::CREATED, Json(user.into())))
}

pub async fn all(State(state): State<AppState>) -> Result<Json<Vec<UserResponse>>, AppError> {
    let users = state.users.list().await?;
    Ok(Json(users.into_iter().map(UserResponse::from).collect()))
}

pub async fn me(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<UserResponse>, AppError> {
    let id = claims
        .user_id()
        .ok_or_else(|| AppError::Unauthorized("invalid token subject".into()))?;
    state.users.get(id).await.map(|user| Json(user.into()))
}

pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<i32>,
) -> Result<Json<UserResponse>, AppError> {
    if claims.role != Role::Admin && claims.user_id() != Some(id) {
        return Err(AppError::Forbidden(
            "you can only read your own user".into(),
        ));
    }
    state.users.get(id).await.map(|user| Json(user.into()))
}

#[derive(Deserialize)]
pub struct ChangePassword {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(input): Json<ChangePassword>,
) -> Result<StatusCode, AppError> {
    let id = claims
        .user_id()
        .ok_or_else(|| AppError::Unauthorized("invalid token subject".into()))?;
    state
        .auth
        .change_password(id, &input.current_password, &input.new_password)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
