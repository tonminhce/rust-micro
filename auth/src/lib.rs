//! RS256 JWT access tokens shared by the services.
//!
//! * `user-service` holds the **private** key and issues tokens ([`TokenIssuer`]).
//! * Every other service holds only the **public** key and verifies them ([`TokenVerifier`]).
//!
//! The algorithm is pinned to RS256 on verification, so tokens signed with `HS256`
//! (using the public key as the secret) or `none` are rejected.

mod middleware;
#[cfg(feature = "test-util")]
pub mod testing;

pub use middleware::{authenticate, require_admin};

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("auth configuration error: {0}")]
    Config(String),
    #[error("could not issue token: {0}")]
    Issue(String),
    #[error("invalid or expired token")]
    InvalidToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Admin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::User => "user",
            Role::Admin => "admin",
        }
    }

    pub fn parse(value: &str) -> Option<Role> {
        match value {
            "user" => Some(Role::User),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// User id.
    pub sub: String,
    pub role: Role,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
}

impl Claims {
    pub fn user_id(&self) -> Option<i32> {
        self.sub.parse().ok()
    }
}

/// Who issued the token and who it is meant for. Both sides must agree.
#[derive(Debug, Clone)]
pub struct JwtSettings {
    pub issuer: String,
    pub audience: String,
}

impl JwtSettings {
    pub fn from_env() -> Self {
        Self {
            issuer: env::var("JWT_ISSUER").unwrap_or_else(|_| "user-service".into()),
            audience: env::var("JWT_AUDIENCE").unwrap_or_else(|_| "rust-microservice".into()),
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reads PEM text from `NAME` (inline) or from the file named by `NAME_FILE`.
fn pem_from_env(name: &str) -> Result<Vec<u8>, AuthError> {
    if let Ok(inline) = env::var(name) {
        // Allow single-line values with literal `\n`.
        return Ok(inline.replace("\\n", "\n").into_bytes());
    }
    let file_var = format!("{name}_FILE");
    let path = env::var(&file_var)
        .map_err(|_| AuthError::Config(format!("set {name} or {file_var}")))?;
    fs::read(&path).map_err(|err| AuthError::Config(format!("cannot read {path}: {err}")))
}

pub struct TokenIssuer {
    key: EncodingKey,
    settings: JwtSettings,
    ttl: Duration,
}

impl TokenIssuer {
    pub fn new(private_pem: &[u8], settings: JwtSettings, ttl: Duration) -> Result<Self, AuthError> {
        let key = EncodingKey::from_rsa_pem(private_pem)
            .map_err(|err| AuthError::Config(format!("invalid RSA private key: {err}")))?;
        Ok(Self { key, settings, ttl })
    }

    /// `JWT_PRIVATE_KEY` / `JWT_PRIVATE_KEY_FILE`, `JWT_ACCESS_TTL_SECS` (default 900).
    pub fn from_env() -> Result<Self, AuthError> {
        let ttl = match env::var("JWT_ACCESS_TTL_SECS") {
            Ok(value) => value
                .parse()
                .map_err(|_| AuthError::Config("JWT_ACCESS_TTL_SECS is not a number".into()))?,
            Err(_) => 900,
        };
        Self::new(
            &pem_from_env("JWT_PRIVATE_KEY")?,
            JwtSettings::from_env(),
            Duration::from_secs(ttl),
        )
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn issue(&self, user_id: &str, role: Role) -> Result<String, AuthError> {
        let issued_at = now();
        self.encode_claims(&Claims {
            sub: user_id.to_string(),
            role,
            iss: self.settings.issuer.clone(),
            aud: self.settings.audience.clone(),
            iat: issued_at,
            exp: issued_at + self.ttl.as_secs(),
        })
    }

    pub fn encode_claims(&self, claims: &Claims) -> Result<String, AuthError> {
        encode(&Header::new(Algorithm::RS256), claims, &self.key)
            .map_err(|err| AuthError::Issue(err.to_string()))
    }
}

pub struct TokenVerifier {
    key: DecodingKey,
    validation: Validation,
}

impl TokenVerifier {
    pub fn new(public_pem: &[u8], settings: &JwtSettings) -> Result<Self, AuthError> {
        let key = DecodingKey::from_rsa_pem(public_pem)
            .map_err(|err| AuthError::Config(format!("invalid RSA public key: {err}")))?;

        // Only RS256 is accepted. Issuer, audience, subject and expiry are all mandatory.
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 10;
        validation.set_issuer(&[&settings.issuer]);
        validation.set_audience(&[&settings.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        Ok(Self { key, validation })
    }

    /// `JWT_PUBLIC_KEY` / `JWT_PUBLIC_KEY_FILE`.
    pub fn from_env() -> Result<Self, AuthError> {
        Self::new(&pem_from_env("JWT_PUBLIC_KEY")?, &JwtSettings::from_env())
    }

    pub fn verify(&self, token: &str) -> Result<Claims, AuthError> {
        decode::<Claims>(token, &self.key, &self.validation)
            .map(|data| data.claims)
            .map_err(|err| {
                tracing::debug!("token rejected: {err}");
                AuthError::InvalidToken
            })
    }
}
