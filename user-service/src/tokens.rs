//! Opaque refresh tokens: 256 random bits, stored only as a SHA-256 digest.

use crate::error::AppError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

fn random_bytes<const N: usize>() -> Result<[u8; N], AppError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|err| AppError::Config(format!("no secure randomness available: {err}")))?;
    Ok(bytes)
}

pub fn new_refresh_token() -> Result<String, AppError> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<32>()?))
}

pub fn new_family_id() -> Result<String, AppError> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<16>()?))
}

/// A high-entropy random token needs no salt or slow hash; SHA-256 is enough to make
/// a leaked database useless for impersonation.
pub fn hash_refresh_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
