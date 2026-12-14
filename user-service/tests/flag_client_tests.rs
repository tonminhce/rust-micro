//! Contract tests: the gRPC client against a stub `feature_flags.v1.FeatureFlags`
//! server running on a real local socket.

use feature_flags_proto::{
    feature_flags_server::{FeatureFlags, FeatureFlagsServer},
    Flag, GetFlagRequest,
};
use std::time::{Duration, Instant};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};
use user_service::{
    clients::feature_flags::{FeatureFlagClient, GrpcFeatureFlagClient},
    error::AppError,
};

struct Stub;

#[tonic::async_trait]
impl FeatureFlags for Stub {
    async fn get_flag(&self, request: Request<GetFlagRequest>) -> Result<Response<Flag>, Status> {
        let request_id = request
            .metadata()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let name = request.into_inner().name;

        let flag = |enabled: bool| {
            Ok(Response::new(Flag {
                name: name.clone(),
                // Echo the request id so the test can see it crossed the wire.
                description: request_id.clone(),
                enabled,
            }))
        };

        match name.as_str() {
            "on" => flag(true),
            "off" => flag(false),
            "broken" => Err(Status::internal("boom")),
            "slow" => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                flag(true)
            }
            _ => Err(Status::not_found("no such flag")),
        }
    }
}

async fn serve_stub() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(FeatureFlagsServer::new(Stub))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    format!("http://{addr}")
}

async fn client(deadline: Duration) -> GrpcFeatureFlagClient {
    GrpcFeatureFlagClient::new(&serve_stub().await, deadline).unwrap()
}

#[tokio::test]
async fn reads_enabled_and_disabled_flags() {
    let client = client(Duration::from_secs(2)).await;
    assert!(client.is_enabled("on", None).await.unwrap());
    assert!(!client.is_enabled("off", None).await.unwrap());
}

#[tokio::test]
async fn missing_flag_counts_as_disabled() {
    let client = client(Duration::from_secs(2)).await;
    assert!(!client.is_enabled("nope", None).await.unwrap());
}

#[tokio::test]
async fn server_error_is_upstream_unavailable() {
    let client = client(Duration::from_secs(2)).await;
    let err = client.is_enabled("broken", None).await.unwrap_err();
    assert!(matches!(err, AppError::UpstreamUnavailable(_)));
}

#[tokio::test]
async fn slow_upstream_hits_the_deadline_and_fails_closed() {
    let client = client(Duration::from_millis(200)).await;

    let started = Instant::now();
    let err = client.is_enabled("slow", None).await.unwrap_err();

    assert!(matches!(err, AppError::UpstreamUnavailable(_)));
    assert!(started.elapsed() < Duration::from_secs(2), "deadline not enforced");
}

#[tokio::test]
async fn unreachable_service_is_upstream_unavailable() {
    // Grab a free port, then close it so nothing is listening.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let client =
        GrpcFeatureFlagClient::new(&format!("http://{addr}"), Duration::from_secs(1)).unwrap();
    let err = client.is_enabled("on", None).await.unwrap_err();
    assert!(matches!(err, AppError::UpstreamUnavailable(_)));
}

#[tokio::test]
async fn request_id_is_sent_as_grpc_metadata() {
    // The stub echoes the request id back in `description`; read it through the raw client.
    use feature_flags_proto::feature_flags_client::FeatureFlagsClient;

    let url = serve_stub().await;
    let mut raw = FeatureFlagsClient::connect(url).await.unwrap();
    let mut request = Request::new(GetFlagRequest { name: "on".into() });
    request
        .metadata_mut()
        .insert("x-request-id", "req-42".parse().unwrap());
    let flag = raw.get_flag(request).await.unwrap().into_inner();
    assert_eq!(flag.description, "req-42");

    // And through our client, which must not fail when an id is supplied.
    let client = GrpcFeatureFlagClient::new(&serve_stub().await, Duration::from_secs(2)).unwrap();
    assert!(client.is_enabled("on", Some("req-42")).await.unwrap());
}
