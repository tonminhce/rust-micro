//! Contract tests: the gRPC client against a stub `feature_flags.v1.FeatureFlags`
//! server on a real local socket, protected by the same interceptor the real service uses.

use feature_flags_proto::{
    feature_flags_server::{FeatureFlags, FeatureFlagsServer},
    Flag, GetFlagRequest,
};
use jwt_auth::{grpc::ServiceAuthInterceptor, testing, TokenVerifier};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};
use user_service::{
    clients::feature_flags::{FeatureFlagClient, GrpcFeatureFlagClient},
    error::AppError,
};

struct Stub {
    /// `authorization` metadata of every call that got past the interceptor.
    seen_tokens: Arc<Mutex<Vec<String>>>,
}

#[tonic::async_trait]
impl FeatureFlags for Stub {
    async fn get_flag(&self, request: Request<GetFlagRequest>) -> Result<Response<Flag>, Status> {
        let header = |name: &str| {
            request
                .metadata()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let request_id = header("x-request-id");
        self.seen_tokens.lock().unwrap().push(header("authorization"));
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

/// Returns the server URL and the list of tokens the server has seen.
async fn serve_stub(verifier: Arc<TokenVerifier>) -> (String, Arc<Mutex<Vec<String>>>) {
    let seen_tokens = Arc::new(Mutex::new(vec![]));
    let service = FeatureFlagsServer::with_interceptor(
        Stub {
            seen_tokens: seen_tokens.clone(),
        },
        ServiceAuthInterceptor::new(verifier),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (format!("http://{addr}"), seen_tokens)
}

fn client_for(url: &str, deadline: Duration) -> GrpcFeatureFlagClient {
    let issuer = Arc::new(testing::issuer(Duration::from_secs(900)));
    GrpcFeatureFlagClient::new(url, deadline, issuer).unwrap()
}

async fn client(deadline: Duration) -> GrpcFeatureFlagClient {
    client_for(&serve_stub(testing::verifier()).await.0, deadline)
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

    let client = client_for(&format!("http://{addr}"), Duration::from_secs(1));
    let err = client.is_enabled("on", None).await.unwrap_err();
    assert!(matches!(err, AppError::UpstreamUnavailable(_)));
}

#[tokio::test]
async fn request_id_is_sent_as_grpc_metadata() {
    // The stub echoes the request id back in `description`; read it through the raw client.
    use feature_flags_proto::feature_flags_client::FeatureFlagsClient;

    let (url, _) = serve_stub(testing::verifier()).await;
    let token = testing::issuer(Duration::from_secs(900))
        .issue_service("user-service", Duration::from_secs(60))
        .unwrap();
    let mut raw = FeatureFlagsClient::connect(url.clone()).await.unwrap();
    let mut request = Request::new(GetFlagRequest { name: "on".into() });
    request.metadata_mut().insert("x-request-id", "req-42".parse().unwrap());
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let flag = raw.get_flag(request).await.unwrap().into_inner();
    assert_eq!(flag.description, "req-42");

    // And through our client, which must not fail when an id is supplied.
    assert!(client_for(&url, Duration::from_secs(2))
        .is_enabled("on", Some("req-42"))
        .await
        .unwrap());
}

// ---------- service-to-service authentication ----------

#[tokio::test]
async fn every_call_carries_a_service_token_and_it_is_reused() {
    let (url, seen) = serve_stub(testing::verifier()).await;
    let client = client_for(&url, Duration::from_secs(2));

    client.is_enabled("on", None).await.unwrap();
    client.is_enabled("off", None).await.unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].starts_with("Bearer "));
    assert_eq!(seen[0], seen[1], "token should be cached, not re-signed per call");
}

#[tokio::test]
async fn fails_closed_when_the_server_does_not_trust_our_key() {
    // Server only trusts key 2; the client signs with key 1.
    let (url, seen) = serve_stub(testing::verifier_2()).await;

    let err = client_for(&url, Duration::from_secs(2))
        .is_enabled("on", None)
        .await
        .unwrap_err();

    assert!(matches!(err, AppError::UpstreamUnavailable(_)));
    assert!(seen.lock().unwrap().is_empty(), "handler must not run");
}
