use crate::api::state::AppState;
use crate::error::AppError;
use crate::services::auth_service::TokenPair;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Extension, Json,
};
use jwt_auth::Claims;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

pub async fn login(
    State(state): State<AppState>,
    Json(input): Json<LoginRequest>,
) -> Result<Json<TokenPair>, AppError> {
    state.auth.login(&input.username, &input.password).await.map(Json)
}

pub async fn refresh(
    State(state): State<AppState>,
    Json(input): Json<RefreshRequest>,
) -> Result<Json<TokenPair>, AppError> {
    state.auth.refresh(&input.refresh_token).await.map(Json)
}

pub async fn logout(
    State(state): State<AppState>,
    Json(input): Json<RefreshRequest>,
) -> Result<StatusCode, AppError> {
    state.auth.logout(&input.refresh_token).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct TokenBody {
    pub token: String,
}

/// Body form, for API clients.
pub async fn verify_email(
    State(state): State<AppState>,
    Json(input): Json<TokenBody>,
) -> Result<StatusCode, AppError> {
    state.accounts.verify_email(&input.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Query form, so the link in the mail works when opened in a browser.
pub async fn verify_email_link(
    State(state): State<AppState>,
    Query(input): Query<TokenBody>,
) -> Result<StatusCode, AppError> {
    state.accounts.verify_email(&input.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn resend_verification(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, AppError> {
    let id = claims
        .user_id()
        .ok_or_else(|| AppError::Unauthorized("invalid token subject".into()))?;
    state.accounts.resend_verification(id).await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
pub struct ForgotPassword {
    pub email: String,
}

/// Always 202, whether or not the address belongs to an account.
pub async fn forgot_password(
    State(state): State<AppState>,
    Json(input): Json<ForgotPassword>,
) -> StatusCode {
    state.accounts.forgot_password(input.email);
    StatusCode::ACCEPTED
}

#[derive(Deserialize)]
pub struct ResetPassword {
    pub token: String,
    pub new_password: String,
}

pub async fn reset_password(
    State(state): State<AppState>,
    Json(input): Json<ResetPassword>,
) -> Result<StatusCode, AppError> {
    state
        .accounts
        .reset_password(&input.token, &input.new_password)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
