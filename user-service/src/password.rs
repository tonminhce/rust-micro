//! Argon2id password hashing. Both calls are CPU/memory heavy on purpose, so callers
//! on the async runtime should run them with `tokio::task::spawn_blocking`.

use crate::error::AppError;
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};

pub fn hash(password: &str) -> Result<String, AppError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|err| AppError::Config(format!("password hashing failed: {err}")))
}

/// `false` for a wrong password and also for a malformed or empty stored hash.
pub fn verify(password: &str, stored_hash: &str) -> bool {
    match PasswordHash::new(stored_hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}
