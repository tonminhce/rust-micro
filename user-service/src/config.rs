use crate::error::AppError;
use dotenv::dotenv;
use std::env;

pub struct Config {
    pub database_url: String,
    /// gRPC endpoint of the feature-flags service, e.g. `http://feature-flags:50051`.
    pub feature_flags_grpc_url: String,
    /// Deadline for each call to feature-flags.
    pub feature_flags_timeout_ms: u64,
    pub port: u16,
    /// Refresh token lifetime in seconds (`JWT_REFRESH_TTL_SECS`, default 7 days).
    pub refresh_ttl_secs: u64,
    /// If all set, an admin account is created at startup when it does not exist yet.
    pub bootstrap_admin: Option<BootstrapAdmin>,
}

pub struct BootstrapAdmin {
    pub username: String,
    pub email: String,
    pub password: String,
}

impl Config {
    pub fn from_env() -> Result<Self, AppError> {
        dotenv().ok();

        let database_url = env::var("DATABASE_URL")
            .map_err(|_| AppError::Config("DATABASE_URL has not been set".to_string()))?;

        let feature_flags_grpc_url = env::var("FEATURE_FLAGS_GRPC_URL")
            .unwrap_or_else(|_| "http://localhost:50051".to_string());

        let feature_flags_timeout_ms = match env::var("FEATURE_FLAGS_TIMEOUT_MS") {
            Ok(value) => value.parse().map_err(|_| {
                AppError::Config(format!("FEATURE_FLAGS_TIMEOUT_MS '{value}' is not a number"))
            })?,
            Err(_) => 2000,
        };

        let port = match env::var("PORT") {
            Ok(value) => value
                .parse()
                .map_err(|_| AppError::Config(format!("PORT '{value}' is not a valid port")))?,
            Err(_) => 3001,
        };

        let refresh_ttl_secs = match env::var("JWT_REFRESH_TTL_SECS") {
            Ok(value) => value.parse().map_err(|_| {
                AppError::Config(format!("JWT_REFRESH_TTL_SECS '{value}' is not a number"))
            })?,
            Err(_) => 7 * 24 * 3600,
        };

        let bootstrap_admin = match (
            env::var("BOOTSTRAP_ADMIN_USERNAME"),
            env::var("BOOTSTRAP_ADMIN_PASSWORD"),
        ) {
            (Ok(username), Ok(password)) => Some(BootstrapAdmin {
                email: env::var("BOOTSTRAP_ADMIN_EMAIL")
                    .unwrap_or_else(|_| "admin@example.com".to_string()),
                username,
                password,
            }),
            _ => None,
        };

        Ok(Config {
            database_url,
            feature_flags_grpc_url,
            feature_flags_timeout_ms,
            port,
            refresh_ttl_secs,
            bootstrap_admin,
        })
    }
}
