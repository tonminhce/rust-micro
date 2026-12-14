//! Integration tests against a real PostgreSQL. They are `#[ignore]`d so a plain
//! `cargo test` stays database-free. Run them with:
//!
//!   TEST_DATABASE_URL=postgres://user:pass@localhost:5432/db \
//!     cargo test -p user-service --test postgres_integration -- --ignored
//!
//! Each test uses unique usernames, so they can share one database and re-run safely.

mod common;

use axum::{http::StatusCode, Router};
use common::{body_json, get, post_json, register_body, FakeFlags, FlagState, PASSWORD};
use jwt_auth::{testing, MemoryRevocation};
use sea_orm::Database;
use sea_orm_migration::MigratorTrait;
use serde_json::{json, Value};
use std::{sync::Arc, time::{Duration, SystemTime}};
use tower::ServiceExt;
use user_service::{
    api::{routes::create_router, state::AppState},
    mailer::MemoryMailer,
    migration::Migrator,
    services::{
        account_service::{AccountService, AccountSettings},
        auth_service::{AuthService, LoginPolicy},
        user_service::UserService,
    },
};

// Tests run in parallel; migrate exactly once so they don't race on CREATE TABLE.
static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

#[allow(dead_code)]
struct Harness {
    router: Router,
    users: Arc<UserService>,
    auth: Arc<AuthService>,
    accounts: Arc<AccountService>,
    mailer: Arc<MemoryMailer>,
    revocation: Arc<MemoryRevocation>,
}

async fn harness(refresh_ttl: Duration, policy: LoginPolicy) -> Harness {
    harness_with(refresh_ttl, policy, AccountSettings::default()).await
}

async fn harness_with(
    refresh_ttl: Duration,
    policy: LoginPolicy,
    settings: AccountSettings,
) -> Harness {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set to run the ignored integration tests");
    let db = Database::connect(&url).await.unwrap();
    MIGRATED
        .get_or_init(|| async { Migrator::up(&db, None).await.unwrap() })
        .await;

    let users = Arc::new(UserService::new(db.clone(), FakeFlags::new(FlagState::Enabled)));
    // One store shared by the issuing side and the verifying side, like Redis in production.
    let revocation = Arc::new(MemoryRevocation::default());
    let auth = Arc::new(
        AuthService::new(
            db.clone(),
            Arc::new(testing::issuer(Duration::from_secs(900))),
            refresh_ttl,
            policy,
        )
        .unwrap()
        .with_revocation(revocation.clone()),
    );
    let mailer = Arc::new(MemoryMailer::default());
    let accounts = Arc::new(AccountService::new(
        db,
        mailer.clone(),
        auth.clone(),
        settings,
    ));
    let router = create_router(
        AppState { users: users.clone(), auth: auth.clone(), accounts: accounts.clone() },
        testing::verifier_with_revocation(revocation.clone(), false),
    );
    Harness { router, users, auth, accounts, mailer, revocation }
}

async fn app_with_refresh_ttl(refresh_ttl: Duration) -> (Router, Arc<UserService>) {
    let h = harness(refresh_ttl, LoginPolicy::default()).await;
    (h.router, h.users)
}

async fn app() -> Router {
    app_with_refresh_ttl(Duration::from_secs(3600)).await.0
}

fn unique(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}{nanos}")
}

async fn send(app: &Router, request: axum::http::Request<axum::body::Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn register(app: &Router, name: &str) -> i64 {
    let (status, body) = send(
        app,
        post_json("/api/v1/users", register_body(name, &format!("{name}@example.com"))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    body["id"].as_i64().unwrap()
}

async fn login(app: &Router, name: &str) -> Value {
    let (status, body) = send(
        app,
        post_json("/api/v1/auth/login", json!({ "username": name, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    body
}

async fn refresh(app: &Router, token: &str) -> (StatusCode, Value) {
    send(app, post_json("/api/v1/auth/refresh", json!({ "refresh_token": token }))).await
}

fn bearer(tokens: &Value) -> String {
    format!("Bearer {}", tokens["access_token"].as_str().unwrap())
}

// ---------- registration ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn registers_logs_in_and_reads_back_self() {
    let app = app().await;
    let name = unique("user");
    let id = register(&app, &name).await;

    let tokens = login(&app, &name).await;
    let (status, me) = send(&app, get("/api/v1/users/me", Some(bearer(&tokens)))).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["id"], id);
    assert_eq!(me["username"], name);
    assert_eq!(me["role"], "user");
    assert!(me.get("password_hash").is_none());
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn duplicate_username_returns_409() {
    let app = app().await;
    let name = unique("dupuser");
    register(&app, &name).await;

    // Same username, different email.
    let (status, _) = send(
        &app,
        post_json("/api/v1/users", register_body(&name, &format!("other-{name}@example.com"))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn duplicate_email_returns_409() {
    let app = app().await;
    let name = unique("dupmail");
    register(&app, &name).await;

    // Different username, same email.
    let (status, _) = send(
        &app,
        post_json(
            "/api/v1/users",
            register_body(&format!("other-{name}"), &format!("{name}@example.com")),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn self_registration_can_never_create_an_admin() {
    let app = app().await;
    let name = unique("sneaky");

    let (status, body) = send(
        &app,
        post_json(
            "/api/v1/users",
            json!({
                "username": name, "email": format!("{name}@example.com"),
                "password": PASSWORD, "role": "admin"
            }),
        ),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["role"], "user");
}

// ---------- login ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn wrong_password_is_401() {
    let app = app().await;
    let name = unique("pw");
    register(&app, &name).await;

    let (status, _) = send(
        &app,
        post_json("/api/v1/auth/login", json!({ "username": name, "password": "wrong password" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------- refresh tokens ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn refresh_rotates_the_token() {
    let app = app().await;
    let name = unique("rot");
    register(&app, &name).await;
    let first = login(&app, &name).await;

    let (status, second) = refresh(&app, first["refresh_token"].as_str().unwrap()).await;

    assert_eq!(status, StatusCode::OK);
    assert_ne!(second["refresh_token"], first["refresh_token"]);
    // The new access token works.
    let (status, _) = send(&app, get("/api/v1/users/me", Some(bearer(&second)))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn reusing_a_rotated_refresh_token_revokes_the_whole_session() {
    let app = app().await;
    let name = unique("reuse");
    register(&app, &name).await;
    let first = login(&app, &name).await;
    let old = first["refresh_token"].as_str().unwrap();

    // Legitimate rotation.
    let (_, second) = refresh(&app, old).await;
    // An attacker (or a buggy client) replays the old token.
    let (status, _) = refresh(&app, old).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The newest token from the same session is now dead too.
    let (status, _) = refresh(&app, second["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn concurrent_refresh_with_one_token_succeeds_at_most_once() {
    let app = app().await;
    let name = unique("race");
    register(&app, &name).await;
    let tokens = login(&app, &name).await;
    let token = tokens["refresh_token"].as_str().unwrap().to_string();

    let (a, b) = tokio::join!(refresh(&app, &token), refresh(&app, &token));

    let successes = [a.0, b.0].iter().filter(|s| **s == StatusCode::OK).count();
    assert_eq!(successes, 1, "statuses: {:?} {:?}", a.0, b.0);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn logout_kills_the_session() {
    let app = app().await;
    let name = unique("out");
    register(&app, &name).await;
    let tokens = login(&app, &name).await;
    let token = tokens["refresh_token"].as_str().unwrap();

    let (status, _) = send(&app, post_json("/api/v1/auth/logout", json!({ "refresh_token": token }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = refresh(&app, token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Idempotent, and unknown tokens do not error.
    let (status, _) = send(&app, post_json("/api/v1/auth/logout", json!({ "refresh_token": "nope" }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn expired_refresh_token_is_rejected() {
    let (app, _) = app_with_refresh_ttl(Duration::from_secs(0)).await;
    let name = unique("exp");
    register(&app, &name).await;
    let tokens = login(&app, &name).await;

    let (status, _) = refresh(&app, tokens["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------- roles ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn only_an_admin_can_list_users() {
    let (app, users) = app_with_refresh_ttl(Duration::from_secs(3600)).await;

    let plain = unique("plain");
    register(&app, &plain).await;
    let user_tokens = login(&app, &plain).await;

    let admin = unique("admin");
    users
        .ensure_admin(&admin, &format!("{admin}@example.com"), PASSWORD)
        .await
        .unwrap();
    // Calling it again must be a no-op, not a 409.
    users
        .ensure_admin(&admin, &format!("{admin}@example.com"), PASSWORD)
        .await
        .unwrap();
    let admin_tokens = login(&app, &admin).await;

    let (status, _) = send(&app, get("/api/v1/users", Some(bearer(&user_tokens)))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, list) = send(&app, get("/api/v1/users", Some(bearer(&admin_tokens)))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list.as_array().unwrap().iter().any(|u| u["username"] == admin && u["role"] == "admin"));
}

// ---------- lockout ----------

async fn login_status(app: &Router, name: &str, password: &str) -> StatusCode {
    send(
        app,
        post_json("/api/v1/auth/login", json!({ "username": name, "password": password })),
    )
    .await
    .0
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn repeated_wrong_passwords_lock_the_account_until_it_expires() {
    // Lock after 3 failures, for 2 seconds.
    let h = harness(
        Duration::from_secs(3600),
        LoginPolicy { max_failed_attempts: 3, lock_secs: 2 },
    )
    .await;
    let name = unique("lock");
    register(&h.router, &name).await;

    for _ in 0..3 {
        assert_eq!(login_status(&h.router, &name, "wrong password!").await, StatusCode::UNAUTHORIZED);
    }
    // Locked: even the correct password is refused, with the same answer as a wrong one.
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::UNAUTHORIZED);

    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn a_successful_login_resets_the_failure_counter() {
    let h = harness(
        Duration::from_secs(3600),
        LoginPolicy { max_failed_attempts: 3, lock_secs: 60 },
    )
    .await;
    let name = unique("reset");
    register(&h.router, &name).await;

    // Two failures, a success, then two more failures: never three in a row.
    for _ in 0..2 {
        login_status(&h.router, &name, "wrong password!").await;
    }
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::OK);
    for _ in 0..2 {
        login_status(&h.router, &name, "wrong password!").await;
    }
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn after_a_lock_expires_one_more_failure_does_not_relock_immediately() {
    let h = harness(
        Duration::from_secs(3600),
        LoginPolicy { max_failed_attempts: 2, lock_secs: 2 },
    )
    .await;
    let name = unique("relock");
    register(&h.router, &name).await;

    for _ in 0..2 {
        login_status(&h.router, &name, "wrong password!").await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The counter restarts: this single failure must not lock the account again.
    assert_eq!(login_status(&h.router, &name, "wrong password!").await, StatusCode::UNAUTHORIZED);
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn concurrent_wrong_guesses_are_all_counted() {
    let h = harness(
        Duration::from_secs(3600),
        LoginPolicy { max_failed_attempts: 5, lock_secs: 60 },
    )
    .await;
    let name = unique("burst");
    register(&h.router, &name).await;

    // Five guesses at once must lock it, even though they race.
    let guesses = (0..5).map(|_| login_status(&h.router, &name, "wrong password!"));
    futures_join_all(guesses).await;

    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::UNAUTHORIZED);
}

async fn futures_join_all<F: std::future::Future>(futures: impl IntoIterator<Item = F>) {
    let handles: Vec<_> = futures.into_iter().map(|f| async move { f.await; }).collect();
    let mut set = Vec::new();
    for handle in handles {
        set.push(handle);
    }
    // Poll all concurrently on this task.
    let mut pinned: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + '_>>> =
        set.into_iter().map(|f| Box::pin(f) as _).collect();
    std::future::poll_fn(move |cx| {
        pinned.retain_mut(|f| f.as_mut().poll(cx).is_pending());
        if pinned.is_empty() { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    })
    .await;
}

// ---------- change password ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn changing_the_password_ends_all_sessions_and_switches_the_login() {
    let app = app().await;
    let name = unique("chpw");
    register(&app, &name).await;
    let tokens = login(&app, &name).await;
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();

    let mut change = post_json(
        "/api/v1/users/me/password",
        json!({ "current_password": PASSWORD, "new_password": "a brand new passphrase" }),
    );
    change.headers_mut().insert("Authorization", bearer(&tokens).parse().unwrap());
    let (status, _) = send(&app, change).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Old password dead, new one works, and the old session cannot be refreshed.
    assert_eq!(login_status(&app, &name, PASSWORD).await, StatusCode::UNAUTHORIZED);
    assert_eq!(login_status(&app, &name, "a brand new passphrase").await, StatusCode::OK);
    assert_eq!(refresh(&app, &refresh_token).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn changing_the_password_needs_the_current_one_and_a_strong_new_one() {
    let app = app().await;
    let name = unique("chpw2");
    register(&app, &name).await;
    let tokens = login(&app, &name).await;

    let attempt = |current: &str, new: &str| {
        let mut request = post_json(
            "/api/v1/users/me/password",
            json!({ "current_password": current, "new_password": new }),
        );
        request.headers_mut().insert("Authorization", bearer(&tokens).parse().unwrap());
        request
    };

    let (status, _) = send(&app, attempt("not my password", "a brand new passphrase")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&app, attempt(PASSWORD, "short")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Nothing changed.
    assert_eq!(login_status(&app, &name, PASSWORD).await, StatusCode::OK);
}

// ---------- housekeeping ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn purge_deletes_expired_refresh_tokens_and_keeps_live_ones() {
    let expired = harness(Duration::from_secs(0), LoginPolicy::default()).await;
    let name = unique("purge");
    register(&expired.router, &name).await;
    let dead = login(&expired.router, &name).await;

    let live = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let alive = login(&live.router, &name).await;

    let removed = expired.auth.purge_expired().await.unwrap();
    assert!(removed >= 1, "expected the expired token to be deleted");

    // The expired one is gone (unknown now), the live one still rotates.
    assert_eq!(refresh(&live.router, dead["refresh_token"].as_str().unwrap()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh(&live.router, alive["refresh_token"].as_str().unwrap()).await.0, StatusCode::OK);
}

// ---------- unicode ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn unicode_passwords_and_usernames_round_trip() {
    let app = app().await;
    let name = unique("người-dùng-");
    let password = "mật-khẩu-日本語-🔐-ünïcödé";

    let (status, _) = send(
        &app,
        post_json(
            "/api/v1/users",
            json!({ "username": name, "email": format!("{}@example.com", unique("u")), "password": password }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    assert_eq!(login_status(&app, &name, password).await, StatusCode::OK);
    assert_eq!(login_status(&app, &name, "mật-khẩu-日本語-🔓-ünïcödé").await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn length_limit_counts_characters_not_bytes() {
    let app = app().await;
    // 8 emoji = 8 characters but 32 bytes: must be accepted. 7 must be refused.
    for (password, expected) in [("🔐".repeat(8), StatusCode::CREATED), ("🔐".repeat(7), StatusCode::BAD_REQUEST)] {
        let name = unique("emoji");
        let (status, _) = send(
            &app,
            post_json(
                "/api/v1/users",
                json!({ "username": name, "email": format!("{name}@example.com"), "password": password }),
            ),
        )
        .await;
        assert_eq!(status, expected);
    }
}

// ---------- e-mail verification ----------

/// The sign-up mail is sent in the background; wait for it.
async fn wait_for_token(mailer: &MemoryMailer, to: &str) -> String {
    for _ in 0..100 {
        if let Some(token) = mailer.last_token_for(to) {
            return token;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no mail arrived for {to}");
}

fn email_of(name: &str) -> String {
    format!("{name}@example.com")
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn signup_mails_a_link_and_verifying_it_marks_the_email_verified() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("verify");
    register(&h.router, &name).await;
    let tokens = login(&h.router, &name).await;

    let (_, me) = send(&h.router, get("/api/v1/users/me", Some(bearer(&tokens)))).await;
    assert_eq!(me["email_verified"], false);

    let token = wait_for_token(&h.mailer, &email_of(&name)).await;
    let (status, _) = send(&h.router, post_json("/api/v1/auth/verify-email", json!({ "token": token }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (_, me) = send(&h.router, get("/api/v1/users/me", Some(bearer(&tokens)))).await;
    assert_eq!(me["email_verified"], true);

    // One-time: the same link does nothing the second time.
    let (status, _) = send(&h.router, post_json("/api/v1/auth/verify-email", json!({ "token": token }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn the_link_in_the_mail_works_as_a_plain_get() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("getlink");
    register(&h.router, &name).await;
    let token = wait_for_token(&h.mailer, &email_of(&name)).await;

    let (status, _) = send(&h.router, get(&format!("/api/v1/auth/verify-email?token={token}"), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn bad_or_expired_verification_tokens_are_refused() {
    let h = harness_with(
        Duration::from_secs(3600),
        LoginPolicy::default(),
        AccountSettings { verify_ttl: Duration::from_secs(0), ..AccountSettings::default() },
    )
    .await;
    let name = unique("expired");
    register(&h.router, &name).await;
    let token = wait_for_token(&h.mailer, &email_of(&name)).await;

    for t in [token.as_str(), "not-a-token", ""] {
        let (status, _) = send(&h.router, post_json("/api/v1/auth/verify-email", json!({ "token": t }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "token {t:?}");
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn resend_needs_a_login_and_replaces_the_old_link() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("resend");
    register(&h.router, &name).await;
    let first = wait_for_token(&h.mailer, &email_of(&name)).await;
    let tokens = login(&h.router, &name).await;

    let (status, _) = send(&h.router, post_json("/api/v1/auth/resend-verification", json!({}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let mut request = post_json("/api/v1/auth/resend-verification", json!({}));
    request.headers_mut().insert("Authorization", bearer(&tokens).parse().unwrap());
    let (status, _) = send(&h.router, request).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let second = wait_for_token(&h.mailer, &email_of(&name)).await;
    assert_ne!(first, second);
    let (status, _) = send(&h.router, post_json("/api/v1/auth/verify-email", json!({ "token": first }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the older link must be dead");
    let (status, _) = send(&h.router, post_json("/api/v1/auth/verify-email", json!({ "token": second }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Already verified: no further mail.
    let before = h.mailer.sent.lock().unwrap().len();
    let mut request = post_json("/api/v1/auth/resend-verification", json!({}));
    request.headers_mut().insert("Authorization", bearer(&tokens).parse().unwrap());
    send(&h.router, request).await;
    assert_eq!(h.mailer.sent.lock().unwrap().len(), before);
}

// ---------- password reset ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn forgot_password_answers_the_same_for_unknown_addresses_and_sends_nothing() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("forgot");
    register(&h.router, &name).await;

    let ghost = format!("{}@nowhere.example", unique("ghost"));
    let (known, _) = send(&h.router, post_json("/api/v1/auth/forgot-password", json!({ "email": email_of(&name) }))).await;
    let (unknown, _) = send(&h.router, post_json("/api/v1/auth/forgot-password", json!({ "email": ghost }))).await;
    assert_eq!(known, StatusCode::ACCEPTED);
    assert_eq!(unknown, StatusCode::ACCEPTED);

    // The mail is sent in the background: wait for the known address, then check the ghost got none.
    let mut arrived = false;
    for _ in 0..100 {
        arrived = h.mailer.sent.lock().unwrap().iter().any(|m| m.to == email_of(&name) && m.subject.contains("Reset"));
        if arrived { break; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(arrived, "reset mail for the real address never arrived");
    assert!(h.mailer.sent.lock().unwrap().iter().all(|m| m.to != ghost));
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn reset_sets_a_new_password_unlocks_and_ends_every_session() {
    let h = harness(
        Duration::from_secs(3600),
        LoginPolicy { max_failed_attempts: 2, lock_secs: 600 },
    )
    .await;
    let name = unique("reset");
    register(&h.router, &name).await;
    let tokens = login(&h.router, &name).await;
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();

    // Someone locks the account by guessing.
    for _ in 0..2 {
        login_status(&h.router, &name, "wrong password!").await;
    }
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::UNAUTHORIZED);

    h.accounts.process_forgot(&email_of(&name)).await.unwrap();
    let token = h.mailer.last_token_for(&email_of(&name)).unwrap();

    // JWT `iat` has one-second resolution: make sure the old token predates the reset.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // A weak password is refused and must not burn the one-time token.
    let (status, _) = send(&h.router, post_json("/api/v1/auth/reset-password", json!({ "token": token, "new_password": "short" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send(&h.router, post_json("/api/v1/auth/reset-password", json!({ "token": token, "new_password": "a brand new passphrase" }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Unlocked, new password works, old one does not, old sessions are gone.
    assert_eq!(login_status(&h.router, &name, "a brand new passphrase").await, StatusCode::OK);
    assert_eq!(login_status(&h.router, &name, PASSWORD).await, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh(&h.router, &refresh_token).await.0, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&h.router, get("/api/v1/users/me", Some(bearer(&tokens)))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "access token from before the reset must be dead");

    // Single use, and a reset proves the mailbox.
    let (status, _) = send(&h.router, post_json("/api/v1/auth/reset-password", json!({ "token": token, "new_password": "another passphrase!" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let new_tokens = {
        let (_, body) = send(&h.router, post_json("/api/v1/auth/login", json!({ "username": name, "password": "a brand new passphrase" }))).await;
        body
    };
    let (_, me) = send(&h.router, get("/api/v1/users/me", Some(bearer(&new_tokens)))).await;
    assert_eq!(me["email_verified"], true);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn a_newer_reset_request_kills_the_older_link_and_expired_links_fail() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("reset2");
    register(&h.router, &name).await;

    h.accounts.process_forgot(&email_of(&name)).await.unwrap();
    let first = h.mailer.last_token_for(&email_of(&name)).unwrap();
    h.accounts.process_forgot(&email_of(&name)).await.unwrap();
    let second = h.mailer.last_token_for(&email_of(&name)).unwrap();
    assert_ne!(first, second);

    let reset = |token: String| post_json("/api/v1/auth/reset-password", json!({ "token": token, "new_password": "a brand new passphrase" }));
    assert_eq!(send(&h.router, reset(first)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&h.router, reset(second)).await.0, StatusCode::NO_CONTENT);

    // A verification token is not a reset token.
    let verify_token = {
        let other = unique("reset3");
        register(&h.router, &other).await;
        wait_for_token(&h.mailer, &email_of(&other)).await
    };
    assert_eq!(send(&h.router, reset(verify_token)).await.0, StatusCode::BAD_REQUEST);

    let short = harness_with(
        Duration::from_secs(3600),
        LoginPolicy::default(),
        AccountSettings { reset_ttl: Duration::from_secs(0), ..AccountSettings::default() },
    )
    .await;
    let name = unique("reset4");
    register(&short.router, &name).await;
    short.accounts.process_forgot(&email_of(&name)).await.unwrap();
    let token = short.mailer.last_token_for(&email_of(&name)).unwrap();
    assert_eq!(send(&short.router, reset(token)).await.0, StatusCode::BAD_REQUEST);
}

// ---------- immediate access-token revocation ----------

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn logout_kills_the_access_token_at_once() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("revoke");
    register(&h.router, &name).await;
    let tokens = login(&h.router, &name).await;
    assert_eq!(send(&h.router, get("/api/v1/users/me", Some(bearer(&tokens)))).await.0, StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, _) = send(&h.router, post_json("/api/v1/auth/logout", json!({ "refresh_token": tokens["refresh_token"] }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    assert_eq!(send(&h.router, get("/api/v1/users/me", Some(bearer(&tokens)))).await.0, StatusCode::UNAUTHORIZED);
    // A fresh login is not affected by the earlier revocation.
    let again = login(&h.router, &name).await;
    assert_eq!(send(&h.router, get("/api/v1/users/me", Some(bearer(&again)))).await.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn changing_the_password_kills_the_access_token_at_once() {
    let h = harness(Duration::from_secs(3600), LoginPolicy::default()).await;
    let name = unique("revoke2");
    register(&h.router, &name).await;
    let tokens = login(&h.router, &name).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let mut change = post_json("/api/v1/users/me/password", json!({ "current_password": PASSWORD, "new_password": "a brand new passphrase" }));
    change.headers_mut().insert("Authorization", bearer(&tokens).parse().unwrap());
    assert_eq!(send(&h.router, change).await.0, StatusCode::NO_CONTENT);

    assert_eq!(send(&h.router, get("/api/v1/users/me", Some(bearer(&tokens)))).await.0, StatusCode::UNAUTHORIZED);
}
