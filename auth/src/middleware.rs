use crate::{AuthError, Claims, Role, TokenVerifier};
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::sync::Arc;

#[derive(Clone, Copy)]
struct Denied {
    status: StatusCode,
    message: &'static str,
}

impl Denied {
    const fn new(status: StatusCode, message: &'static str) -> Self {
        Self { status, message }
    }
}

impl IntoResponse for Denied {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({ "error": self.message }))).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

fn bearer_token(request: &Request) -> Option<&str> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
}

fn token_of(request: &Request) -> Result<String, Denied> {
    bearer_token(request).map(str::to_owned).ok_or(Denied::new(
        StatusCode::UNAUTHORIZED,
        "missing bearer token",
    ))
}

async fn claims_of(
    token: Result<String, Denied>,
    verifier: &TokenVerifier,
) -> Result<Claims, Denied> {
    let token = token?;
    verifier
        .verify_active(&token)
        .await
        .map_err(|err| match err {
            AuthError::RevocationUnavailable(_) => Denied::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "token validation temporarily unavailable",
            ),
            _ => Denied::new(StatusCode::UNAUTHORIZED, "invalid or expired token"),
        })
}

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
        Err(denied) => denied.into_response(),
    }
}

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
        Ok(_) => Denied::new(StatusCode::FORBIDDEN, "admin role required").into_response(),
        Err(denied) => denied.into_response(),
    }
}
