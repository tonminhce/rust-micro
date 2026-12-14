//! gRPC face of the feature-flags service, for other services on the internal network.
//! It reuses `FeatureFlagService`, so REST and gRPC always agree.

use crate::error::AppError;
use crate::services::feature_flag_service::FeatureFlagService;
use feature_flags_proto::{feature_flags_server::FeatureFlags, Flag, GetFlagRequest};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub struct FeatureFlagsGrpc {
    service: Arc<FeatureFlagService>,
}

impl FeatureFlagsGrpc {
    pub fn new(service: Arc<FeatureFlagService>) -> Self {
        Self { service }
    }
}

#[tonic::async_trait]
impl FeatureFlags for FeatureFlagsGrpc {
    async fn get_flag(&self, request: Request<GetFlagRequest>) -> Result<Response<Flag>, Status> {
        // Propagated by callers (originally set by the gateway) to correlate logs.
        let request_id = request
            .metadata()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("-")
            .to_string();
        let name = request.into_inner().name;

        tracing::info!(%request_id, flag = %name, "grpc GetFlag");

        match self.service.get(&name).await {
            Ok(flag) => Ok(Response::new(Flag {
                name: flag.name,
                description: flag.description,
                enabled: flag.enabled,
            })),
            Err(AppError::NotFound(message)) => Err(Status::not_found(message)),
            Err(err) => {
                tracing::error!(%request_id, "grpc GetFlag failed: {err}");
                Err(Status::internal("internal error"))
            }
        }
    }
}
