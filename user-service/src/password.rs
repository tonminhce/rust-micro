//! Argon2id password hashing. Hashing is deliberately CPU- and memory-heavy, so the
//! `*_async` functions (use these from handlers) run it on blocking threads and cap how
//! many run at once; extra requests queue instead of exhausting memory.

use crate::error::AppError;
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};
use std::sync::OnceLock;
use tokio::sync::Semaphore;

pub const MIN_PASSWORD_LEN: usize = 8;
// Bounds the work Argon2 does for one request.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Counts characters (not bytes), so non-ASCII passwords are measured fairly.
pub fn validate_new(password: &str) -> Result<(), AppError> {
    if (MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&password.chars().count()) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "password must be {MIN_PASSWORD_LEN} to {MAX_PASSWORD_LEN} characters"
        )))
    }
}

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

fn permits() -> &'static Semaphore {
    static PERMITS: OnceLock<Semaphore> = OnceLock::new();
    PERMITS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Semaphore::new(cores.clamp(1, 8))
    })
}

pub async fn hash_async(password: String) -> Result<String, AppError> {
    let _permit = permits()
        .acquire()
        .await
        .map_err(|err| AppError::Config(format!("hashing queue closed: {err}")))?;
    tokio::task::spawn_blocking(move || hash(&password))
        .await
        .map_err(|err| AppError::Config(format!("password hashing task failed: {err}")))?
}

pub async fn verify_async(password: String, stored_hash: String) -> Result<bool, AppError> {
    let _permit = permits()
        .acquire()
        .await
        .map_err(|err| AppError::Config(format!("hashing queue closed: {err}")))?;
    tokio::task::spawn_blocking(move || verify(&password, &stored_hash))
        .await
        .map_err(|err| AppError::Config(format!("password check task failed: {err}")))
}
