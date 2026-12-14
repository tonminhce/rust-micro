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
use jwt_auth::testing;
use sea_orm::Database;
use sea_orm_migration::MigratorTrait;
use serde_json::{json, Value};
use std::{sync::Arc, time::{Duration, SystemTime}};
use tower::ServiceExt;
use user_service::{
    api::{routes::create_router, state::AppState},
    migration::Migrator,
    services::{auth_service::AuthService, user_service::UserService},
};

// Tests run in parallel; migrate exactly once so they don't race on CREATE TABLE.
static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

async fn app_with_refresh_ttl(refresh_ttl: Duration) -> (Router, Arc<UserService>) {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set to run the ignored integration tests");
    let db = Database::connect(&url).await.unwrap();
    MIGRATED
        .get_or_init(|| async { Migrator::up(&db, None).await.unwrap() })
        .await;

    let users = Arc::new(UserService::new(db.clone(), FakeFlags::new(FlagState::Enabled)));
    let auth = Arc::new(
        AuthService::new(db, Arc::new(testing::issuer(Duration::from_secs(900))), refresh_ttl)
            .unwrap(),
    );
    let router = create_router(
        AppState { users: users.clone(), auth },
        testing::verifier(),
    );
    (router, users)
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
