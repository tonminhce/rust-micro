//! The internal gRPC API must reject callers that do not hold a service token.

mod common;

use common::create_mock_db;
use feature_flags_proto::{
    feature_flags_client::FeatureFlagsClient, feature_flags_server::FeatureFlagsServer,
    GetFlagRequest,
};
use jwt_auth::{grpc::ServiceAuthInterceptor, testing, Role};
use rust_microservice_starter_kit::{
    grpc::FeatureFlagsGrpc, models::feature_flags, services::feature_flag_service::FeatureFlagService,
};
use std::{sync::Arc, time::Duration};
use tonic::{Code, Request};

/// Starts the real server stack (service + auth interceptor) on a local port.
async fn serve() -> String {
    let db = create_mock_db::<feature_flags::Entity>(vec![feature_flags::Model {
        name: "beta".into(),
        description: "Beta".into(),
        enabled: true,
    }]);
    let service = FeatureFlagsServer::with_interceptor(
        FeatureFlagsGrpc::new(Arc::new(FeatureFlagService::new(db))),
        ServiceAuthInterceptor::new(testing::verifier()),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    format!("http://{addr}")
}

fn request_with(authorization: Option<String>) -> Request<GetFlagRequest> {
    let mut request = Request::new(GetFlagRequest { name: "beta".into() });
    if let Some(value) = authorization {
        request.metadata_mut().insert("authorization", value.parse().unwrap());
    }
    request
}

#[tokio::test]
async fn calls_without_credentials_are_rejected() {
    let mut client = FeatureFlagsClient::connect(serve().await).await.unwrap();
    let status = client.get_flag(request_with(None)).await.unwrap_err();
    assert_eq!(status.code(), Code::Unauthenticated);
}

#[tokio::test]
async fn end_user_tokens_cannot_call_the_internal_api() {
    let mut client = FeatureFlagsClient::connect(serve().await).await.unwrap();
    let admin = format!("Bearer {}", testing::token(1, Role::Admin));
    let status = client.get_flag(request_with(Some(admin))).await.unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn service_tokens_are_accepted() {
    let mut client = FeatureFlagsClient::connect(serve().await).await.unwrap();
    let token = testing::issuer(Duration::from_secs(900))
        .issue_service("user-service", Duration::from_secs(60))
        .unwrap();

    let flag = client
        .get_flag(request_with(Some(format!("Bearer {token}"))))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(flag.name, "beta");
    assert!(flag.enabled);
}
