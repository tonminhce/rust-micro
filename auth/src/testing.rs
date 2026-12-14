//! Test helpers. The key pair below is a throwaway fixture committed on purpose; it
//! protects nothing. Enabled only through the `test-util` feature.

use crate::{JwtSettings, Role, TokenIssuer, TokenVerifier};
use std::{sync::Arc, time::Duration};

pub const TEST_PRIVATE_KEY: &str = include_str!("../testdata/test_private.pem");
pub const TEST_PUBLIC_KEY: &str = include_str!("../testdata/test_public.pem");

pub fn settings() -> JwtSettings {
    JwtSettings {
        issuer: "test-issuer".into(),
        audience: "test-audience".into(),
    }
}

pub fn issuer(ttl: Duration) -> TokenIssuer {
    TokenIssuer::new(TEST_PRIVATE_KEY.as_bytes(), settings(), ttl).unwrap()
}

pub fn verifier() -> Arc<TokenVerifier> {
    Arc::new(TokenVerifier::new(TEST_PUBLIC_KEY.as_bytes(), &settings()).unwrap())
}

/// A valid 15-minute access token.
pub fn token(user_id: i32, role: Role) -> String {
    issuer(Duration::from_secs(900))
        .issue(&user_id.to_string(), role)
        .unwrap()
}
