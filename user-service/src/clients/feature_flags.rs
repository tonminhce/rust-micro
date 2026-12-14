//! gRPC client for the feature-flags service.
//!
//! The user-service never reads the feature-flags database. It asks the
//! feature-flags service, which keeps data ownership with one service.

use crate::error::AppError;
use async_trait::async_trait;
use feature_flags_proto::{feature_flags_client::FeatureFlagsClient, GetFlagRequest};
use jwt_auth::TokenIssuer;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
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

/// Name this service puts in the `sub` of its service tokens (`service:user-service`).
const SERVICE_NAME: &str = "user-service";
/// Service tokens are short-lived and renewed shortly before they expire.
const SERVICE_TOKEN_TTL: Duration = Duration::from_secs(60);
const RENEW_BEFORE_EXPIRY_SECS: u64 = 10;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct GrpcFeatureFlagClient {
    issuer: Arc<TokenIssuer>,
    /// (token, expiry in unix seconds). Reused so we do not sign an RSA token per call.
    service_token: Mutex<Option<(String, u64)>>,
    // One HTTP/2 channel, multiplexing every call. Cloning the client is cheap and
    // shares that connection, so we never open a connection per request.
    client: FeatureFlagsClient<Channel>,
    deadline: Duration,
}

impl GrpcFeatureFlagClient {
    /// Must be called inside a Tokio runtime. The connection is established lazily,
    /// so this service can start before feature-flags is up.
    pub fn new(
        endpoint: &str,
        deadline: Duration,
        issuer: Arc<TokenIssuer>,
    ) -> Result<Self, AppError> {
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
            issuer,
            service_token: Mutex::new(None),
            client: FeatureFlagsClient::new(channel),
            deadline,
        })
    }

    /// A valid service token, minted on demand and cached until close to expiry.
    fn service_token(&self) -> Result<String, AppError> {
        let mut cached = self.service_token.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((token, expires_at)) = cached.as_ref() {
            if *expires_at > now_secs() + RENEW_BEFORE_EXPIRY_SECS {
                return Ok(token.clone());
            }
        }
        let token = self
            .issuer
            .issue_service(SERVICE_NAME, SERVICE_TOKEN_TTL)
            .map_err(|err| AppError::Config(format!("cannot sign service token: {err}")))?;
        *cached = Some((token.clone(), now_secs() + SERVICE_TOKEN_TTL.as_secs()));
        Ok(token)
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

        // Proves to feature-flags that the caller is a service, not just something that
        // can reach the port. Failing to sign must also fail closed.
        let bearer = format!("Bearer {}", self.service_token()?);
        if let Ok(value) = bearer.parse::<MetadataValue<_>>() {
            request.metadata_mut().insert("authorization", value);
        }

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
