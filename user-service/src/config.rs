use crate::error::AppError;
use crate::services::auth_service::LoginPolicy;
use dotenvy::dotenv;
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
    /// Wrong-password lockout (`LOGIN_MAX_FAILED_ATTEMPTS`, `LOGIN_LOCK_SECS`).
    pub login_policy: LoginPolicy,
    /// How often expired refresh tokens are deleted (`REFRESH_PURGE_INTERVAL_SECS`).
    pub purge_interval_secs: u64,
    /// Public base URL used in mailed links (`APP_BASE_URL`).
    pub app_base_url: String,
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

        let defaults = LoginPolicy::default();
        let login_policy = LoginPolicy {
            max_failed_attempts: parse_env("LOGIN_MAX_FAILED_ATTEMPTS")?
                .unwrap_or(defaults.max_failed_attempts),
            lock_secs: parse_env("LOGIN_LOCK_SECS")?.unwrap_or(defaults.lock_secs),
        };
        let purge_interval_secs = parse_env("REFRESH_PURGE_INTERVAL_SECS")?.unwrap_or(3600);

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
            login_policy,
            purge_interval_secs,
            app_base_url: env::var("APP_BASE_URL")
                .unwrap_or_else(|_| "http://localhost:8000".to_string()),
            bootstrap_admin,
        })
    }
}

fn parse_env<T: std::str::FromStr>(name: &str) -> Result<Option<T>, AppError> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map(Some)
            .map_err(|_| AppError::Config(format!("{name} '{value}' is not a valid number"))),
        Err(_) => Ok(None),
    }
}
