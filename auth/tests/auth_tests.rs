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

// ---------- revocation ----------

use async_trait::async_trait;
use jwt_auth::{AuthError, MemoryRevocation, RevocationStore};
use std::sync::Arc;

struct DownStore;

#[async_trait]
impl RevocationStore for DownStore {
    async fn not_before(&self, _: &str) -> Result<Option<u64>, AuthError> {
        Err(AuthError::RevocationUnavailable("redis is down".into()))
    }
    async fn revoke_user(&self, _: &str, _: u64, _: Duration) -> Result<(), AuthError> {
        Err(AuthError::RevocationUnavailable("redis is down".into()))
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn tokens_issued_before_the_cutoff_are_revoked_and_later_ones_are_not() {
    let store = Arc::new(MemoryRevocation::default());
    let verifier = testing::verifier_with_revocation(store.clone(), false);
    let token = testing::token(7, Role::User);
    assert!(verifier.verify_active(&token).await.is_ok());

    // Cutoff in the future of the token's `iat`: revoked.
    store.revoke_user("7", now() + 5, Duration::from_secs(60)).await.unwrap();
    assert!(matches!(verifier.verify_active(&token).await, Err(AuthError::InvalidToken)));
    // Other users are untouched.
    assert!(verifier.verify_active(&testing::token(8, Role::User)).await.is_ok());

    // The cutoff can only go up, never down.
    store.revoke_user("7", 1, Duration::from_secs(60)).await.unwrap();
    assert!(verifier.verify_active(&token).await.is_err());
}

#[tokio::test]
async fn cutoff_equal_to_iat_does_not_revoke_so_a_login_right_after_a_reset_works() {
    let store = Arc::new(MemoryRevocation::default());
    let verifier = testing::verifier_with_revocation(store.clone(), false);
    let token = testing::token(7, Role::User);
    let claims = verifier.verify(&token).unwrap();
    store.revoke_user("7", claims.iat, Duration::from_secs(60)).await.unwrap();
    assert!(verifier.verify_active(&token).await.is_ok());
}

#[tokio::test]
async fn service_tokens_skip_the_revocation_store() {
    let verifier = testing::verifier_with_revocation(Arc::new(DownStore), false);
    let token = testing::issuer(Duration::from_secs(60))
        .issue_service("user-service", Duration::from_secs(60))
        .unwrap();
    assert!(verifier.verify_active(&token).await.is_ok());
}

#[tokio::test]
async fn store_outage_fails_closed_by_default_and_open_when_configured() {
    let token = testing::token(7, Role::User);

    let closed = testing::verifier_with_revocation(Arc::new(DownStore), false);
    assert!(matches!(
        closed.verify_active(&token).await,
        Err(AuthError::RevocationUnavailable(_))
    ));

    let open = testing::verifier_with_revocation(Arc::new(DownStore), true);
    assert!(open.verify_active(&token).await.is_ok());

    // Bad signatures are rejected either way: fail-open never skips the signature check.
    assert!(open.verify_active("garbage").await.is_err());
}

#[tokio::test]
async fn middleware_answers_503_when_the_store_is_down_and_fail_closed() {
    let verifier = testing::verifier_with_revocation(Arc::new(DownStore), false);
    let app = Router::new()
        .route("/x", get(|| async { "ok" }))
        .route_layer(from_fn_with_state(verifier, authenticate));
    let request = Request::builder()
        .uri("/x")
        .header("Authorization", format!("Bearer {}", testing::token(1, Role::User)))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Needs a real Redis: `TEST_REDIS_URL=redis://localhost:6379`.
#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "needs Redis via TEST_REDIS_URL"]
async fn redis_store_shares_revocations_between_connections_and_expires_them() {
    let url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL");
    let writer = jwt_auth::RedisRevocation::connect(&url).await.unwrap();
    let reader = jwt_auth::RedisRevocation::connect(&url).await.unwrap();
    let sub = format!("u{}", now());

    assert_eq!(reader.not_before(&sub).await.unwrap(), None);
    writer.revoke_user(&sub, 100, Duration::from_secs(60)).await.unwrap();
    assert_eq!(reader.not_before(&sub).await.unwrap(), Some(100));
    // Raise-only.
    writer.revoke_user(&sub, 50, Duration::from_secs(60)).await.unwrap();
    assert_eq!(reader.not_before(&sub).await.unwrap(), Some(100));
    writer.revoke_user(&sub, 200, Duration::from_secs(60)).await.unwrap();
    assert_eq!(reader.not_before(&sub).await.unwrap(), Some(200));

    // The record disappears by itself.
    let short = format!("{sub}-short");
    writer.revoke_user(&short, 1, Duration::from_secs(1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(reader.not_before(&short).await.unwrap(), None);
}

/// Unreachable Redis must be an error, which the verifier turns into fail-closed.
#[cfg(feature = "redis")]
#[tokio::test]
async fn unreachable_redis_is_a_startup_error() {
    assert!(jwt_auth::RedisRevocation::connect("redis://127.0.0.1:1").await.is_err());
}

// ---- Redis with TLS and a password (container: redis-server --tls-port ... --requirepass) ----
//   TEST_REDIS_TLS_URL=rediss://localhost:26380  TEST_REDIS_CA_FILE=target/tlstest/ca.pem
//   TEST_REDIS_PASSWORD=...                       (cert is valid for `localhost` only)

#[cfg(feature = "redis")]
mod redis_tls {
    use jwt_auth::{RedisRevocation, RevocationStore};
    use std::time::Duration;

    /// These need a TLS Redis container; without one they report "skipped" and pass, so a
    /// blanket `--include-ignored` (as CI runs) does not fail.
    fn skip() -> bool {
        let missing = std::env::var("TEST_REDIS_TLS_URL").is_err();
        if missing {
            eprintln!("skipped: TEST_REDIS_TLS_URL not set");
        }
        missing
    }

    fn url() -> String { std::env::var("TEST_REDIS_TLS_URL").expect("TEST_REDIS_TLS_URL") }
    fn ca() -> Vec<u8> { std::fs::read(std::env::var("TEST_REDIS_CA_FILE").expect("TEST_REDIS_CA_FILE")).unwrap() }
    fn pass() -> String { std::env::var("TEST_REDIS_PASSWORD").expect("TEST_REDIS_PASSWORD") }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn tls_with_private_ca_and_password_works() {
        if skip() { return; }
        let store = RedisRevocation::connect_with(&url(), Some(&pass()), Some(ca())).await.unwrap();
        store.revoke_user("tls-user", 42, Duration::from_secs(30)).await.unwrap();
        assert_eq!(store.not_before("tls-user").await.unwrap(), Some(42));
    }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn password_inside_the_url_works_too() {
        if skip() { return; }
        let with_pw = url().replacen("rediss://", &format!("rediss://:{}@", pass()), 1);
        assert!(RedisRevocation::connect_with(&with_pw, None, Some(ca())).await.is_ok());
    }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn missing_or_wrong_password_is_refused() {
        if skip() { return; }
        assert!(RedisRevocation::connect_with(&url(), None, Some(ca())).await.is_err());
        assert!(RedisRevocation::connect_with(&url(), Some("wrong"), Some(ca())).await.is_err());
    }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn untrusted_certificate_is_refused() {
        if skip() { return; }
        // No CA supplied: the private CA is not in the web roots.
        assert!(RedisRevocation::connect_with(&url(), Some(&pass()), None).await.is_err());
    }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn certificate_for_another_hostname_is_refused() {
        if skip() { return; }
        let by_ip = url().replace("localhost", "127.0.0.1");
        assert!(RedisRevocation::connect_with(&by_ip, Some(&pass()), Some(ca())).await.is_err());
    }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn plain_text_connection_to_the_tls_port_is_refused() {
        if skip() { return; }
        let plain = url().replacen("rediss://", "redis://", 1);
        assert!(RedisRevocation::connect_with(&plain, Some(&pass()), None).await.is_err());
    }

    #[tokio::test]
    #[ignore = "needs TLS Redis"]
    async fn errors_never_contain_the_password() {
        if skip() { return; }
        let secret = pass();
        let with_pw = url().replacen("rediss://", &format!("rediss://:{secret}@"), 1);
        // Wrong host so connecting fails; the message must not echo the URL.
        let bad = with_pw.replace("localhost:", "localhost-nonexistent.invalid:");
        let Err(err) = RedisRevocation::connect(&bad).await else { panic!("should fail") };
        assert!(!err.to_string().contains(&secret), "{err}");
    }
}
