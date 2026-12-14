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
use jwt_auth::grpc::ServiceAuthInterceptor;
use tonic::{service::Interceptor, Code, Request as GrpcRequest};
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
    assert!(TokenVerifier::from_keys(&[("v1".into(), b"not a pem".to_vec())], &settings).is_err());
}

#[test]
fn verifier_needs_at_least_one_key() {
    assert!(TokenVerifier::from_keys(&[], &testing::settings()).is_err());
}

// ---------- key rotation ----------

fn both_keys() -> TokenVerifier {
    TokenVerifier::from_keys(
        &[
            (testing::KID.into(), testing::TEST_PUBLIC_KEY.as_bytes().to_vec()),
            (testing::KID_2.into(), testing::TEST_PUBLIC_KEY_2.as_bytes().to_vec()),
        ],
        &testing::settings(),
    )
    .unwrap()
}

#[test]
fn during_rotation_tokens_from_old_and_new_keys_both_verify() {
    let verifier = both_keys();
    let old = testing::issuer(Duration::from_secs(900)).issue("1", Role::User).unwrap();
    let new = testing::issuer_2(Duration::from_secs(900)).issue("1", Role::User).unwrap();
    assert!(verifier.verify(&old).is_ok());
    assert!(verifier.verify(&new).is_ok());
    assert_eq!(verifier.key_ids(), vec!["test-1", "test-2"]);
}

#[test]
fn after_rotation_a_removed_key_stops_working() {
    let old = testing::issuer(Duration::from_secs(900)).issue("1", Role::User).unwrap();
    // Only the new key is trusted now.
    assert!(testing::verifier_2().verify(&old).is_err());
}

#[test]
fn a_token_cannot_claim_a_kid_it_was_not_signed_with() {
    // Signed with key 2 but labelled as key 1: the signature check must fail.
    let forged = testing::issuer_2(Duration::from_secs(900)).issue("1", Role::Admin).unwrap();
    let mut parts: Vec<&str> = forged.split('.').collect();
    let header_with_kid1 = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QtMSJ9"; // kid test-1
    parts[0] = header_with_kid1;
    assert!(both_keys().verify(&parts.join(".")).is_err());
}

#[test]
fn tokens_without_a_kid_are_rejected() {
    let claims = claims(Role::User, 600);
    let no_kid = jsonwebtoken::encode(
        &Header::new(Algorithm::RS256),
        &claims,
        &EncodingKey::from_rsa_pem(testing::TEST_PRIVATE_KEY.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(testing::verifier().verify(&no_kid).is_err());
}

// ---------- service tokens and the gRPC interceptor ----------

fn call_with(interceptor: &mut ServiceAuthInterceptor, authorization: Option<String>) -> Result<(), Code> {
    let mut request = GrpcRequest::new(());
    if let Some(value) = authorization {
        request.metadata_mut().insert("authorization", value.parse().unwrap());
    }
    interceptor.call(request).map(|_| ()).map_err(|status| status.code())
}

#[test]
fn grpc_interceptor_accepts_only_service_tokens() {
    let mut interceptor = ServiceAuthInterceptor::new(testing::verifier());
    let service = testing::issuer(Duration::from_secs(900))
        .issue_service("user-service", Duration::from_secs(60))
        .unwrap();

    assert_eq!(call_with(&mut interceptor, None), Err(Code::Unauthenticated));
    assert_eq!(call_with(&mut interceptor, Some("Bearer nope".into())), Err(Code::Unauthenticated));
    // A logged-in admin is still not a service.
    assert_eq!(
        call_with(&mut interceptor, Some(format!("Bearer {}", testing::token(1, Role::Admin)))),
        Err(Code::PermissionDenied)
    );
    assert_eq!(call_with(&mut interceptor, Some(format!("Bearer {service}"))), Ok(()));
}

#[test]
fn service_tokens_are_not_users_and_not_admins() {
    let token = testing::issuer(Duration::from_secs(900))
        .issue_service("user-service", Duration::from_secs(60))
        .unwrap();
    let claims = testing::verifier().verify(&token).unwrap();
    assert_eq!(claims.role, Role::Service);
    assert_eq!(claims.user_id(), None);
    assert_eq!(Role::parse("service"), None, "service must not be a valid user role");
}

#[tokio::test]
async fn service_tokens_cannot_use_admin_routes() {
    let token = testing::issuer(Duration::from_secs(900))
        .issue_service("user-service", Duration::from_secs(60))
        .unwrap();
    assert_eq!(status("/admin", Some(format!("Bearer {token}"))).await, StatusCode::FORBIDDEN);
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

#[test]
fn reload_picks_up_new_keys_and_keeps_old_ones_on_errors() {
    let dir = std::env::temp_dir().join(format!("jwt-reload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("test-1.pem"), testing::TEST_PUBLIC_KEY).unwrap();

    let verifier = TokenVerifier::from_dir(&dir, &testing::settings()).unwrap();
    let t1 = testing::token(1, Role::User);
    let t2 = testing::issuer_2(Duration::from_secs(900)).issue("2", Role::User).unwrap();
    assert!(verifier.verify(&t1).is_ok());
    assert!(verifier.verify(&t2).is_err(), "second key not trusted yet");

    // A new key appears: trusted after reload, no restart.
    std::fs::write(dir.join("test-2.pem"), testing::TEST_PUBLIC_KEY_2).unwrap();
    assert_eq!(verifier.reload().unwrap(), vec!["test-1", "test-2"]);
    assert!(verifier.verify(&t2).is_ok());

    // A corrupt file must not wipe the trusted set.
    std::fs::write(dir.join("test-3.pem"), b"garbage").unwrap();
    assert!(verifier.reload().is_err());
    assert!(verifier.verify(&t1).is_ok() && verifier.verify(&t2).is_ok());

    // Removing the old key revokes tokens signed with it.
    std::fs::remove_file(dir.join("test-3.pem")).unwrap();
    std::fs::remove_file(dir.join("test-1.pem")).unwrap();
    verifier.reload().unwrap();
    assert!(verifier.verify(&t1).is_err());
    assert!(verifier.verify(&t2).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}
