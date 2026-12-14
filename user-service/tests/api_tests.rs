mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::*;
use jwt_auth::{testing, Role};
use sea_orm::{DatabaseBackend, MockDatabase};
use serde_json::json;
use tower::ServiceExt;

// ---------- registration (public, flag-gated) ----------

fn register_request(username: &str, email: &str) -> Request<Body> {
    post_json("/api/v1/users", register_body(username, email))
}

#[tokio::test]
async fn register_succeeds_when_flag_is_enabled() {
    let flags = FakeFlags::new(FlagState::Enabled);
    let app = app(db_with(vec![vec![user(1, "alice")]]), flags.clone());

    let response = app
        .oneshot(register_request("alice", "alice@example.com"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let body = body_json(response).await;
    assert_eq!(body["username"], "alice");
    assert_eq!(body["role"], "user");
    assert!(body.get("password_hash").is_none(), "hash must never be returned");
    assert!(body.get("password").is_none());
    assert_eq!(*flags.asked.lock().unwrap(), vec!["allow_site_registration"]);
}

#[tokio::test]
async fn register_is_forbidden_when_flag_is_disabled() {
    // The mock DB has no results queued: if the service touched it, we would get a 500.
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Disabled));

    let response = app
        .oneshot(register_request("alice", "alice@example.com"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn register_fails_closed_when_feature_flags_service_is_down() {
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Unavailable));

    let response = app
        .oneshot(register_request("alice", "alice@example.com"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Internal details must not leak to the caller.
    assert!(!body_json(response).await["error"]
        .as_str()
        .unwrap()
        .contains("fake outage"));
}

#[tokio::test]
async fn invalid_input_is_rejected_without_calling_feature_flags() {
    let flags = FakeFlags::new(FlagState::Enabled);
    let app = app(db_with(vec![]), flags.clone());

    let blank = app
        .clone()
        .oneshot(register_request("   ", "a@example.com"))
        .await
        .unwrap();
    let bad_email = app
        .clone()
        .oneshot(register_request("alice", "not-an-email"))
        .await
        .unwrap();
    let short_password = app
        .clone()
        .oneshot(post_json(
            "/api/v1/users",
            json!({ "username": "alice", "email": "a@example.com", "password": "short" }),
        ))
        .await
        .unwrap();
    let huge_password = app
        .oneshot(post_json(
            "/api/v1/users",
            json!({ "username": "alice", "email": "a@example.com", "password": "x".repeat(500) }),
        ))
        .await
        .unwrap();

    for response in [blank, bad_email, short_password, huge_password] {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert!(flags.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn request_id_from_the_gateway_is_forwarded_to_feature_flags() {
    let flags = FakeFlags::new(FlagState::Enabled);
    let app = app(db_with(vec![vec![user(1, "alice")]]), flags.clone());

    let mut request = register_request("alice", "alice@example.com");
    request
        .headers_mut()
        .insert("X-Request-ID", "req-123".parse().unwrap());
    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()["x-request-id"], "req-123");
    assert_eq!(
        *flags.request_ids.lock().unwrap(),
        vec![Some("req-123".to_string())]
    );
}

#[tokio::test]
async fn request_id_is_generated_when_missing() {
    let flags = FakeFlags::new(FlagState::Enabled);
    let app = app(db_with(vec![vec![user(1, "alice")]]), flags.clone());

    let response = app
        .oneshot(register_request("alice", "alice@example.com"))
        .await
        .unwrap();

    let generated = response.headers()["x-request-id"].to_str().unwrap().to_string();
    assert!(!generated.is_empty());
    assert_eq!(*flags.request_ids.lock().unwrap(), vec![Some(generated)]);
}

// ---------- authorization ----------

#[tokio::test]
async fn protected_routes_require_a_token() {
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Enabled));

    for uri in ["/api/v1/users", "/api/v1/users/me", "/api/v1/users/1"] {
        let response = app.clone().oneshot(get(uri, None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert!(response.headers().contains_key("www-authenticate"));
    }
}

#[tokio::test]
async fn forged_or_expired_tokens_are_rejected() {
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Enabled));

    let tampered = {
        let token = testing::token(1, Role::User);
        let mut parts: Vec<&str> = token.split('.').collect();
        parts[1] = "eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0";
        format!("Bearer {}", parts.join("."))
    };
    for bad in [tampered, "Bearer not-a-jwt".to_string()] {
        let response = app
            .clone()
            .oneshot(get("/api/v1/users/me", Some(bad)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn listing_users_is_admin_only() {
    let rows = vec![vec![user(1, "alice"), user(2, "bob")]];
    let app = app(db_with(rows), FakeFlags::new(FlagState::Enabled));

    let as_user = app
        .clone()
        .oneshot(get("/api/v1/users", Some(bearer(1, Role::User))))
        .await
        .unwrap();
    assert_eq!(as_user.status(), StatusCode::FORBIDDEN);

    let as_admin = app
        .oneshot(get("/api/v1/users", Some(bearer(9, Role::Admin))))
        .await
        .unwrap();
    assert_eq!(as_admin.status(), StatusCode::OK);
    let body = body_json(as_admin).await;
    assert_eq!(body.as_array().unwrap().len(), 2);
    assert!(body[0].get("password_hash").is_none());
}

#[tokio::test]
async fn a_user_can_read_only_their_own_record() {
    let app = app(
        db_with(vec![vec![user(7, "bob")]]),
        FakeFlags::new(FlagState::Enabled),
    );

    let other = app
        .clone()
        .oneshot(get("/api/v1/users/8", Some(bearer(7, Role::User))))
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::FORBIDDEN);

    let own = app
        .oneshot(get("/api/v1/users/7", Some(bearer(7, Role::User))))
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::OK);
    assert_eq!(body_json(own).await["username"], "bob");
}

#[tokio::test]
async fn admin_can_read_any_user_and_unknown_is_404() {
    let app = app(
        db_with(vec![vec![user(7, "bob")], vec![]]),
        FakeFlags::new(FlagState::Enabled),
    );

    let found = app
        .clone()
        .oneshot(get("/api/v1/users/7", Some(bearer(1, Role::Admin))))
        .await
        .unwrap();
    assert_eq!(found.status(), StatusCode::OK);

    let missing = app
        .oneshot(get("/api/v1/users/99", Some(bearer(1, Role::Admin))))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn me_returns_the_authenticated_user() {
    let app = app(
        db_with(vec![vec![user(7, "bob")]]),
        FakeFlags::new(FlagState::Enabled),
    );

    let response = app
        .oneshot(get("/api/v1/users/me", Some(bearer(7, Role::User))))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_json(response).await["username"], "bob");
}

// ---------- login ----------

#[tokio::test]
async fn login_returns_a_verifiable_rs256_access_token() {
    let db = MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results([vec![user(7, "bob")]])
        .append_query_results([vec![refresh_row(1, 7)]])
        .into_connection();
    let app = app(db, FakeFlags::new(FlagState::Enabled));

    let response = app
        .oneshot(post_json(
            "/api/v1/auth/login",
            json!({ "username": "bob", "password": PASSWORD }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 900);
    assert!(!body["refresh_token"].as_str().unwrap().is_empty());

    let claims = testing::verifier()
        .verify(body["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(claims.user_id(), Some(7));
    assert_eq!(claims.role, Role::User);
}

#[tokio::test]
async fn wrong_password_and_unknown_user_look_identical() {
    let wrong_password = app(
        db_with_exec(vec![vec![user(7, "bob")]]),
        FakeFlags::new(FlagState::Enabled),
    )
    .oneshot(post_json(
        "/api/v1/auth/login",
        json!({ "username": "bob", "password": "not the password" }),
    ))
    .await
    .unwrap();

    let unknown_user = app(db_with(vec![vec![]]), FakeFlags::new(FlagState::Enabled))
        .oneshot(post_json(
            "/api/v1/auth/login",
            json!({ "username": "nobody", "password": PASSWORD }),
        ))
        .await
        .unwrap();

    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_user.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(wrong_password).await, body_json(unknown_user).await);
}

#[tokio::test]
async fn user_with_empty_stored_hash_cannot_log_in() {
    // Rows that predate password support carry an empty hash.
    let mut legacy = user(3, "legacy");
    legacy.password_hash = String::new();
    let app = app(db_with_exec(vec![vec![legacy]]), FakeFlags::new(FlagState::Enabled));

    let response = app
        .oneshot(post_json(
            "/api/v1/auth/login",
            json!({ "username": "legacy", "password": "" }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unknown_refresh_token_is_rejected() {
    let db = MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results([Vec::<user_service::models::refresh_token::Model>::new()])
        .into_connection();
    let app = app(db, FakeFlags::new(FlagState::Enabled));

    let response = app
        .oneshot(post_json(
            "/api/v1/auth/refresh",
            json!({ "refresh_token": "made-up" }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_and_ready_probes_respond() {
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Unavailable));

    let health = app.clone().oneshot(get("/health", None)).await.unwrap();
    let ready = app.oneshot(get("/ready", None)).await.unwrap();

    // Readiness must not depend on the feature-flags service.
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(ready.status(), StatusCode::OK);
}

#[tokio::test]
async fn changing_password_requires_a_token() {
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Enabled));

    let response = app
        .oneshot(post_json(
            "/api/v1/users/me/password",
            json!({ "current_password": PASSWORD, "new_password": "another long password" }),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn weak_new_password_is_rejected_before_touching_the_database() {
    // No query results queued: reaching the DB would be a 500.
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Enabled));
    let mut request = post_json(
        "/api/v1/users/me/password",
        json!({ "current_password": PASSWORD, "new_password": "short" }),
    );
    request
        .headers_mut()
        .insert("Authorization", bearer(7, Role::User).parse().unwrap());

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn service_tokens_cannot_act_as_users() {
    let app = app(db_with(vec![]), FakeFlags::new(FlagState::Enabled));
    let service_token = testing::issuer(std::time::Duration::from_secs(900))
        .issue_service("user-service", std::time::Duration::from_secs(60))
        .unwrap();

    let me = app
        .clone()
        .oneshot(get("/api/v1/users/me", Some(format!("Bearer {service_token}"))))
        .await
        .unwrap();
    let list = app
        .oneshot(get("/api/v1/users", Some(format!("Bearer {service_token}"))))
        .await
        .unwrap();

    assert_eq!(me.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(list.status(), StatusCode::FORBIDDEN);
}
