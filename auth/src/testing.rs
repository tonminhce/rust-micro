use crate::{JwtSettings, RevocationStore, Role, TokenIssuer, TokenVerifier};
use std::{sync::Arc, time::Duration};

pub const TEST_PRIVATE_KEY: &str = include_str!("../testdata/test_private.pem");
pub const TEST_PUBLIC_KEY: &str = include_str!("../testdata/test_public.pem");
pub const TEST_PRIVATE_KEY_2: &str = include_str!("../testdata/test_private_2.pem");
pub const TEST_PUBLIC_KEY_2: &str = include_str!("../testdata/test_public_2.pem");

pub const KID: &str = "test-1";
pub const KID_2: &str = "test-2";

pub fn settings() -> JwtSettings {
    JwtSettings {
        issuer: "test-issuer".into(),
        audience: "test-audience".into(),
    }
}

pub fn issuer(ttl: Duration) -> TokenIssuer {
    TokenIssuer::new(TEST_PRIVATE_KEY.as_bytes(), KID, settings(), ttl).unwrap()
}

pub fn issuer_2(ttl: Duration) -> TokenIssuer {
    TokenIssuer::new(TEST_PRIVATE_KEY_2.as_bytes(), KID_2, settings(), ttl).unwrap()
}

pub fn verifier() -> Arc<TokenVerifier> {
    Arc::new(
        TokenVerifier::from_keys(
            &[(KID.into(), TEST_PUBLIC_KEY.as_bytes().to_vec())],
            &settings(),
        )
        .unwrap(),
    )
}

pub fn verifier_with_revocation(
    store: Arc<dyn RevocationStore>,
    fail_open: bool,
) -> Arc<TokenVerifier> {
    Arc::new(
        TokenVerifier::from_keys(
            &[(KID.into(), TEST_PUBLIC_KEY.as_bytes().to_vec())],
            &settings(),
        )
        .unwrap()
        .with_revocation(store, fail_open),
    )
}

pub fn verifier_2() -> Arc<TokenVerifier> {
    Arc::new(
        TokenVerifier::from_keys(
            &[(KID_2.into(), TEST_PUBLIC_KEY_2.as_bytes().to_vec())],
            &settings(),
        )
        .unwrap(),
    )
}

pub fn token(user_id: i32, role: Role) -> String {
    issuer(Duration::from_secs(900))
        .issue(&user_id.to_string(), role)
        .unwrap()
}
