//! gRPC client for the feature-flags service.
//!
//! The user-service never reads the feature-flags database. It asks the
//! feature-flags service, which keeps data ownership with one service.

use crate::error::AppError;
use async_trait::async_trait;
use feature_flags_proto::{feature_flags_client::FeatureFlagsClient, GetFlagRequest};
use std::time::Duration;
use tonic::{
    metadata::MetadataValue,
    transport::{Channel, Endpoint},
    Code, Request,
};

/// Header used to correlate one user request across services and logs.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// The only thing the user-service needs to know about feature flags.
/// Kept as a trait so tests (and future transports) can swap it out.
#[async_trait]
pub trait FeatureFlagClient: Send + Sync {
    /// `Ok(false)` when the flag is off or does not exist,
    /// `Err(UpstreamUnavailable)` when the answer could not be obtained.
    async fn is_enabled(&self, name: &str, request_id: Option<&str>) -> Result<bool, AppError>;
}

pub struct GrpcFeatureFlagClient {
    // One HTTP/2 channel, multiplexing every call. Cloning the client is cheap and
    // shares that connection, so we never open a connection per request.
    client: FeatureFlagsClient<Channel>,
    deadline: Duration,
}

impl GrpcFeatureFlagClient {
    /// Must be called inside a Tokio runtime. The connection is established lazily,
    /// so this service can start before feature-flags is up.
    pub fn new(endpoint: &str, deadline: Duration) -> Result<Self, AppError> {
        let channel = Endpoint::from_shared(endpoint.to_string())
            .map_err(|err| AppError::Config(format!("invalid feature-flags endpoint: {err}")))?
            .connect_timeout(Duration::from_secs(2))
            .timeout(deadline)
            .tcp_nodelay(true)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true)
            .connect_lazy();

        Ok(Self {
            client: FeatureFlagsClient::new(channel),
            deadline,
        })
    }
}

#[async_trait]
impl FeatureFlagClient for GrpcFeatureFlagClient {
    async fn is_enabled(&self, name: &str, request_id: Option<&str>) -> Result<bool, AppError> {
        let mut request = Request::new(GetFlagRequest {
            name: name.to_string(),
        });
        // Sent as the `grpc-timeout` header, so the server also stops work at the deadline.
        request.set_timeout(self.deadline);

        if let Some(id) = request_id {
            if let Ok(value) = id.parse::<MetadataValue<_>>() {
                request.metadata_mut().insert(REQUEST_ID_HEADER, value);
            }
        }

        // Hard upper bound for the whole call, including connecting: a lazy channel can
        // spend time (re)connecting before the per-request timeout even starts.
        let mut client = self.client.clone();
        let call = client.get_flag(request);
        let result = match tokio::time::timeout(self.deadline, call).await {
            Ok(result) => result,
            Err(_) => Err(tonic::Status::deadline_exceeded("deadline exceeded")),
        };

        match result {
            Ok(response) => Ok(response.into_inner().enabled),
            // A flag that was never created behaves as "off".
            Err(status) if status.code() == Code::NotFound => Ok(false),
            // Unavailable, DeadlineExceeded, Internal, ...: we cannot know, so fail closed.
            Err(status) => Err(AppError::UpstreamUnavailable(format!(
                "feature-flags gRPC call failed: {:?}: {}",
                status.code(),
                status.message()
            ))),
        }
    }
}
