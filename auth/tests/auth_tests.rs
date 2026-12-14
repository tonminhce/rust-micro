use axum::{
    body::Body,
    extract::Extension,
    http::{Request, StatusCode},
    middleware::from_fn_with_state,
    routing::get,
    Router,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use jwt_auth::{
    authenticate, require_admin, testing, Claims, JwtSettings, Role, TokenVerifier,
};
use std::time::Duration;
use tower::ServiceExt;

fn claims(role: Role, exp_offset: i64) -> Claims {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let s = testing::settings();
    Claims {
        sub: "7".into(),
        role,
        iss: s.issuer,
        aud: s.audience,
        iat: now as u64,
        exp: (now + exp_offset) as u64,
    }
}

fn sign(claims: &Claims) -> String {
    testing::issuer(Duration::from_secs(900))
        .encode_claims(claims)
        .unwrap()
}

#[test]
fn round_trip_keeps_subject_and_role() {
    let token = testing::token(42, Role::Admin);
    let claims = testing::verifier().verify(&token).unwrap();
    assert_eq!(claims.user_id(), Some(42));
    assert_eq!(claims.role, Role::Admin);
}

#[test]
fn expired_token_is_rejected() {
    // Well past the 10 s leeway.
    assert!(testing::verifier().verify(&sign(&claims(Role::User, -3600))).is_err());
}

#[test]
fn wrong_issuer_or_audience_is_rejected() {
    let mut bad_iss = claims(Role::User, 600);
    bad_iss.iss = "someone-else".into();
    let mut bad_aud = claims(Role::User, 600);
    bad_aud.aud = "another-system".into();

    let verifier = testing::verifier();
    assert!(verifier.verify(&sign(&bad_iss)).is_err());
    assert!(verifier.verify(&sign(&bad_aud)).is_err());
}

#[test]
fn tampered_payload_is_rejected() {
    let token = testing::token(1, Role::User);
    let mut parts: Vec<&str> = token.split('.').collect();
    let forged_payload = "eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0"; // {"sub":"1","role":"admin"}
    parts[1] = forged_payload;
    assert!(testing::verifier().verify(&parts.join(".")).is_err());
}

#[test]
fn hs256_token_signed_with_the_public_key_is_rejected() {
    // Classic algorithm-confusion attack: use the (public) key bytes as an HMAC secret.
    let forged = encode(
        &Header::new(Algorithm::HS256),
        &claims(Role::Admin, 600),
        &EncodingKey::from_secret(testing::TEST_PUBLIC_KEY.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(testing::verifier().verify(&forged).is_err());
}

#[test]
fn unsigned_none_token_is_rejected() {
    // header {"alg":"none","typ":"JWT"}, claims admin, empty signature
    let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIiwiaXNzIjoidGVzdC1pc3N1ZXIiLCJhdWQiOiJ0ZXN0LWF1ZGllbmNlIiwiaWF0IjoxLCJleHAiOjk5OTk5OTk5OTl9.";
    assert!(testing::verifier().verify(none).is_err());
}

#[test]
fn garbage_is_rejected() {
    let verifier = testing::verifier();
    for bad in ["", "abc", "a.b.c", "Bearer x"] {
        assert!(verifier.verify(bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn invalid_key_is_a_config_error() {
    let settings = JwtSettings {
        issuer: "i".into(),
        audience: "a".into(),
    };
    assert!(TokenVerifier::new(b"not a pem", &settings).is_err());
}

fn app() -> Router {
    let verifier = testing::verifier();
    Router::new()
        .route(
            "/me",
            get(|Extension(c): Extension<Claims>| async move { c.sub })
                .route_layer(from_fn_with_state(verifier.clone(), authenticate)),
        )
        .route(
            "/admin",
            get(|| async { "ok" }).route_layer(from_fn_with_state(verifier, require_admin)),
        )
}

async fn status(uri: &str, authorization: Option<String>) -> StatusCode {
    let mut request = Request::builder().uri(uri);
    if let Some(value) = authorization {
        request = request.header("Authorization", value);
    }
    app()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn middleware_requires_a_valid_bearer_token() {
    assert_eq!(status("/me", None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status("/me", Some("Bearer nope".into())).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status("/me", Some("Basic abc".into())).await, StatusCode::UNAUTHORIZED);
    let ok = format!("Bearer {}", testing::token(7, Role::User));
    assert_eq!(status("/me", Some(ok)).await, StatusCode::OK);
}

#[tokio::test]
async fn admin_routes_reject_plain_users_with_403() {
    let user = format!("Bearer {}", testing::token(7, Role::User));
    let admin = format!("Bearer {}", testing::token(1, Role::Admin));
    assert_eq!(status("/admin", None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status("/admin", Some(user)).await, StatusCode::FORBIDDEN);
    assert_eq!(status("/admin", Some(admin)).await, StatusCode::OK);
}
