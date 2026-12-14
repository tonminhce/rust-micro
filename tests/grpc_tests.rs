mod common;

use common::create_mock_db;
use feature_flags_proto::{feature_flags_server::FeatureFlags, GetFlagRequest};
use rust_microservice_starter_kit::{
    grpc::FeatureFlagsGrpc, models::feature_flags,
    services::feature_flag_service::FeatureFlagService,
};
use std::sync::Arc;
use tonic::{Code, Request};

fn grpc_with(rows: Vec<feature_flags::Model>) -> FeatureFlagsGrpc {
    let db = create_mock_db::<feature_flags::Entity>(rows);
    FeatureFlagsGrpc::new(Arc::new(FeatureFlagService::new(db)))
}

#[tokio::test]
async fn get_flag_returns_the_flag() {
    let grpc = grpc_with(vec![feature_flags::Model {
        name: "beta".into(),
        description: "Beta flag".into(),
        enabled: true,
    }]);

    let flag = grpc
        .get_flag(Request::new(GetFlagRequest {
            name: "beta".into(),
        }))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(flag.name, "beta");
    assert_eq!(flag.description, "Beta flag");
    assert!(flag.enabled);
}

#[tokio::test]
async fn get_flag_maps_missing_flag_to_not_found() {
    let grpc = grpc_with(vec![]);

    let status = grpc
        .get_flag(Request::new(GetFlagRequest {
            name: "nope".into(),
        }))
        .await
        .unwrap_err();

    assert_eq!(status.code(), Code::NotFound);
}
