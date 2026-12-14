use crate::{Claims, Role, TokenVerifier};
use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::sync::Arc;

fn reject(status: StatusCode, message: &str) -> Response {
    let mut response = (status, Json(json!({ "error": message }))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
    }
    response
}

fn bearer_token(request: &Request) -> Option<&str> {
    let value = request.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token.trim())
}

fn claims_of(request: &Request, verifier: &TokenVerifier) -> Result<Claims, Response> {
    let token = bearer_token(request)
        .ok_or_else(|| reject(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    verifier
        .verify(token)
        .map_err(|_| reject(StatusCode::UNAUTHORIZED, "invalid or expired token"))
}

/// Requires a valid access token. Verified [`Claims`] are placed in the request
/// extensions; read them in handlers with `Extension<Claims>`.
///
/// Use with `axum::middleware::from_fn_with_state(verifier, authenticate)`.
pub async fn authenticate(
    State(verifier): State<Arc<TokenVerifier>>,
    mut request: Request,
    next: Next,
) -> Response {
    match claims_of(&request, &verifier) {
        Ok(claims) => {
            request.extensions_mut().insert(claims);
            next.run(request).await
        }
        Err(response) => response,
    }
}

/// Like [`authenticate`], and additionally requires the `admin` role (403 otherwise).
pub async fn require_admin(
    State(verifier): State<Arc<TokenVerifier>>,
    mut request: Request,
    next: Next,
) -> Response {
    match claims_of(&request, &verifier) {
        Ok(claims) if claims.role == Role::Admin => {
            request.extensions_mut().insert(claims);
            next.run(request).await
        }
        Ok(_) => reject(StatusCode::FORBIDDEN, "admin role required"),
        Err(response) => response,
    }
}
