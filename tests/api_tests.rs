mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use jwt_auth::{testing, Role};
use rust_microservice_starter_kit::models::feature_flags::Model as FeatureFlag;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common::feature_flag_mock;
use crate::common::read_body;

fn admin() -> String {
    format!("Bearer {}", testing::token(1, Role::Admin))
}

#[tokio::test]
async fn test_health_check() {
    let service = feature_flag_mock::create_feature_flag_service();
    let app = feature_flag_mock::create_test_app(service);

    let response = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    let body = read_body(response.into_body()).await.unwrap();
    let json: Value = serde_json::from_slice(&body).expect("Failed to parse JSON");

    assert_eq!(json["status"], "Ok");
    assert!(json["available_routes"].is_array());
}

#[tokio::test]
async fn test_get_all_feature_flags() {
    let service = feature_flag_mock::create_feature_flag_service();
    let app = feature_flag_mock::create_test_app(service);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/feature_flags")
                .header("Authorization", admin())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = read_body(response.into_body()).await.unwrap();
    let flags: Vec<FeatureFlag> = serde_json::from_slice(&body).unwrap();

    assert_eq!(flags.len(), 3);
    assert_eq!(flags[1].name, "flag1");
    assert_eq!(flags[2].name, "flag2");
}

#[tokio::test]
async fn test_delete_feature_flag() {
    let service = feature_flag_mock::create_feature_flag_service();
    let app = feature_flag_mock::create_test_app(service);

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/feature_flags/flag--sample-deleted")
                .header("Authorization", admin())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        response.status() == StatusCode::NO_CONTENT || response.status() == StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn test_get_specific_feature_flag() {
    let service = feature_flag_mock::create_feature_flag_service();
    let app = feature_flag_mock::create_test_app(service);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/feature_flags/new_flag")
                .header("Authorization", admin())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let body = read_body(response.into_body()).await.unwrap();
    let flag: FeatureFlag = serde_json::from_slice(&body).unwrap();

    assert_eq!(flag.name, "new_flag");
    assert_eq!(flag.description, "New test flag");
    assert_eq!(flag.enabled as i32, 1);
}

#[tokio::test]
async fn test_create_feature_flag() {
    let service = feature_flag_mock::create_feature_flag_service();
    let app = feature_flag_mock::create_test_app(service);

    let new_flag = json!({
        "name": "new_flag",
        "description": "New test flag",
        "enabled": true
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/feature_flags")
                .header("Content-Type", "application/json")
                .header("Authorization", admin())
                .body(Body::from(new_flag.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    let body = read_body(response.into_body()).await.unwrap();
    let created_flag: FeatureFlag = serde_json::from_slice(&body).unwrap();

    assert_eq!(created_flag.name, "new_flag");
    assert_eq!(created_flag.description, "New test flag");
    assert_eq!(created_flag.enabled as u8, 1);
}

#[tokio::test]
async fn flag_management_requires_authentication() {
    for (method, uri) in [
        ("GET", "/api/v1/feature_flags"),
        ("POST", "/api/v1/feature_flags"),
        ("GET", "/api/v1/feature_flags/new_flag"),
        ("PATCH", "/api/v1/feature_flags/new_flag"),
        ("DELETE", "/api/v1/feature_flags/new_flag"),
    ] {
        let app =
            feature_flag_mock::create_test_app(feature_flag_mock::create_feature_flag_service());
        let response = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
    }
}

#[tokio::test]
async fn plain_users_cannot_manage_flags() {
    let user = format!("Bearer {}", testing::token(7, Role::User));
    for (method, uri) in [
        ("GET", "/api/v1/feature_flags"),
        ("POST", "/api/v1/feature_flags"),
        ("PATCH", "/api/v1/feature_flags/new_flag"),
        ("DELETE", "/api/v1/feature_flags/new_flag"),
    ] {
        let app =
            feature_flag_mock::create_test_app(feature_flag_mock::create_feature_flag_service());
        let response = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("Authorization", &user)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

#[tokio::test]
async fn health_check_stays_public() {
    let app = feature_flag_mock::create_test_app(feature_flag_mock::create_feature_flag_service());
    let response = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn status_of(app: axum::Router, uri: &str) -> (StatusCode, Value) {
    let response = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = read_body(response.into_body()).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn liveness_needs_no_token_and_no_database() {
    let service = feature_flag_mock::create_feature_flag_service();
    let (status, body) = status_of(feature_flag_mock::create_test_app(service), "/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn readiness_is_ok_when_the_database_answers() {
    let service = feature_flag_mock::create_feature_flag_service();
    let (status, body) = status_of(feature_flag_mock::create_test_app(service), "/ready").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");
}
