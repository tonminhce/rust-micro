mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use rust_microservice_starter_kit::services::feature_flag_service::FeatureFlagService;
use sea_orm::Database;
use tower::ServiceExt;

async fn status_of(service: FeatureFlagService, uri: &str) -> StatusCode {
    let app = common::feature_flag_mock::create_test_app(service);
    app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

fn database_url() -> String {
    std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL")
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn readiness_is_ok_with_a_live_database() {
    let db = Database::connect(database_url()).await.unwrap();
    assert_eq!(
        status_of(FeatureFlagService::new(db), "/ready").await,
        StatusCode::OK
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL via TEST_DATABASE_URL"]
async fn readiness_is_503_after_the_pool_is_closed_but_liveness_stays_ok() {
    let db = Database::connect(database_url()).await.unwrap();
    db.clone().close().await.unwrap();

    assert_eq!(
        status_of(FeatureFlagService::new(db.clone()), "/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        status_of(FeatureFlagService::new(db), "/health").await,
        StatusCode::OK
    );
}
