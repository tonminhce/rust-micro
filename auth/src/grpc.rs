//! Authentication for internal gRPC calls (enable the `grpc` feature).
//!
//! The caller mints a short-lived `service` token with the issuer key and sends it as
//! `authorization: Bearer <jwt>` metadata. The server rejects anything else, so a
//! container that merely reaches the port on the Docker network cannot call the API.

use crate::{Role, TokenVerifier};
use std::sync::Arc;
use tonic::{service::Interceptor, Request, Status};

#[derive(Clone)]
pub struct ServiceAuthInterceptor {
    verifier: Arc<TokenVerifier>,
}

impl ServiceAuthInterceptor {
    pub fn new(verifier: Arc<TokenVerifier>) -> Self {
        Self { verifier }
    }
}

impl Interceptor for ServiceAuthInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim())
            .ok_or_else(|| Status::unauthenticated("missing bearer token"))?;

        let claims = self
            .verifier
            .verify(token)
            .map_err(|_| Status::unauthenticated("invalid or expired token"))?;

        // End-user tokens must not be usable to call internal APIs.
        if claims.role != Role::Service {
            return Err(Status::permission_denied("service token required"));
        }
        Ok(request)
    }
}
