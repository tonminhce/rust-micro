use crate::{AuthError, Claims, Role, TokenVerifier};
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

/// Owned token, so no borrow of the request (whose body is not `Sync`) lives across `.await`.
fn token_of(request: &Request) -> Result<String, Response> {
    bearer_token(request)
        .map(str::to_owned)
        .ok_or_else(|| reject(StatusCode::UNAUTHORIZED, "missing bearer token"))
}

async fn claims_of(token: Result<String, Response>, verifier: &TokenVerifier) -> Result<Claims, Response> {
    let token = token?;
    verifier.verify_active(&token).await.map_err(|err| match err {
        AuthError::RevocationUnavailable(_) => reject(
            StatusCode::SERVICE_UNAVAILABLE,
            "token validation temporarily unavailable",
        ),
        _ => reject(StatusCode::UNAUTHORIZED, "invalid or expired token"),
    })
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
    match claims_of(token_of(&request), &verifier).await {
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
    match claims_of(token_of(&request), &verifier).await {
        Ok(claims) if claims.role == Role::Admin => {
            request.extensions_mut().insert(claims);
            next.run(request).await
        }
        Ok(_) => reject(StatusCode::FORBIDDEN, "admin role required"),
        Err(response) => response,
    }
}
