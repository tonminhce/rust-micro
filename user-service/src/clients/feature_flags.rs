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

pub const REQUEST_ID_HEADER: &str = "x-request-id";

#[async_trait]
pub trait FeatureFlagClient: Send + Sync {

    async fn is_enabled(&self, name: &str, request_id: Option<&str>) -> Result<bool, AppError>;
}

const SERVICE_NAME: &str = "user-service";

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

    service_token: Mutex<Option<(String, u64)>>,

    client: FeatureFlagsClient<Channel>,
    deadline: Duration,
}

impl GrpcFeatureFlagClient {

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

        request.set_timeout(self.deadline);

        let bearer = format!("Bearer {}", self.service_token()?);
        if let Ok(value) = bearer.parse::<MetadataValue<_>>() {
            request.metadata_mut().insert("authorization", value);
        }

        if let Some(id) = request_id {
            if let Ok(value) = id.parse::<MetadataValue<_>>() {
                request.metadata_mut().insert(REQUEST_ID_HEADER, value);
            }
        }

        let mut client = self.client.clone();
        let call = client.get_flag(request);
        let result = match tokio::time::timeout(self.deadline, call).await {
            Ok(result) => result,
            Err(_) => Err(tonic::Status::deadline_exceeded("deadline exceeded")),
        };

        match result {
            Ok(response) => Ok(response.into_inner().enabled),

            Err(status) if status.code() == Code::NotFound => Ok(false),

            Err(status) => Err(AppError::UpstreamUnavailable(format!(
                "feature-flags gRPC call failed: {:?}: {}",
                status.code(),
                status.message()
            ))),
        }
    }
}
