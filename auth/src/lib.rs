//! RS256 JWT access tokens shared by the services.
//!
//! * `user-service` holds the **private** key and issues tokens ([`TokenIssuer`]).
//! * Every other service holds only **public** keys and verifies them ([`TokenVerifier`]).
//!
//! Every token carries a `kid` header naming the key that signed it, so keys can be
//! rotated: publish the new public key everywhere, switch the issuer to the new key, and
//! remove the old public key once the last token signed with it has expired.
//!
//! The algorithm is pinned to RS256 on verification, so tokens signed with `HS256`
//! (using the public key as the secret) or `none` are rejected.

#[cfg(feature = "grpc")]
pub mod grpc;
mod middleware;
mod revocation;
#[cfg(feature = "test-util")]
pub mod testing;

pub use middleware::{authenticate, require_admin};
#[cfg(feature = "redis")]
pub use revocation::RedisRevocation;
pub use revocation::{MemoryRevocation, RevocationStore};

use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    env, fs,
    path::Path,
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
    /// The revocation store could not be reached, so the token cannot be vouched for.
    #[error("token revocation check unavailable: {0}")]
    RevocationUnavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Admin,
    /// A service acting on its own behalf (service-to-service calls). Never assigned to
    /// a person; it is not a valid role for a user row.
    Service,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::User => "user",
            Role::Admin => "admin",
            Role::Service => "service",
        }
    }

    /// Roles a *person* can have. `service` is deliberately not parseable here.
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
    /// User id, or `service:<name>` for service tokens.
    pub sub: String,
    pub role: Role,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
}

impl Claims {
    /// `None` for service tokens, so they can never be mistaken for a user.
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

fn key_id_from_env() -> String {
    env::var("JWT_KEY_ID").unwrap_or_else(|_| "v1".into())
}

pub struct TokenIssuer {
    key: EncodingKey,
    key_id: String,
    settings: JwtSettings,
    ttl: Duration,
}

impl TokenIssuer {
    pub fn new(
        private_pem: &[u8],
        key_id: &str,
        settings: JwtSettings,
        ttl: Duration,
    ) -> Result<Self, AuthError> {
        let key = EncodingKey::from_rsa_pem(private_pem)
            .map_err(|err| AuthError::Config(format!("invalid RSA private key: {err}")))?;
        Ok(Self {
            key,
            key_id: key_id.to_string(),
            settings,
            ttl,
        })
    }

    /// `JWT_PRIVATE_KEY` / `JWT_PRIVATE_KEY_FILE`, `JWT_KEY_ID` (default `v1`),
    /// `JWT_ACCESS_TTL_SECS` (default 900).
    pub fn from_env() -> Result<Self, AuthError> {
        let ttl = match env::var("JWT_ACCESS_TTL_SECS") {
            Ok(value) => value
                .parse()
                .map_err(|_| AuthError::Config("JWT_ACCESS_TTL_SECS is not a number".into()))?,
            Err(_) => 900,
        };
        Self::new(
            &pem_from_env("JWT_PRIVATE_KEY")?,
            &key_id_from_env(),
            JwtSettings::from_env(),
            Duration::from_secs(ttl),
        )
    }

    /// Lifetime of user access tokens.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn issue(&self, user_id: &str, role: Role) -> Result<String, AuthError> {
        self.issue_with(user_id, role, self.ttl)
    }

    /// A short-lived token for one service calling another. `sub` is `service:<name>`.
    pub fn issue_service(&self, service_name: &str, ttl: Duration) -> Result<String, AuthError> {
        self.issue_with(&format!("service:{service_name}"), Role::Service, ttl)
    }

    fn issue_with(&self, sub: &str, role: Role, ttl: Duration) -> Result<String, AuthError> {
        let issued_at = now();
        self.encode_claims(&Claims {
            sub: sub.to_string(),
            role,
            iss: self.settings.issuer.clone(),
            aud: self.settings.audience.clone(),
            iat: issued_at,
            exp: issued_at + ttl.as_secs(),
        })
    }

    pub fn encode_claims(&self, claims: &Claims) -> Result<String, AuthError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.key_id.clone());
        encode(&header, claims, &self.key).map_err(|err| AuthError::Issue(err.to_string()))
    }
}

pub struct TokenVerifier {
    keys: std::sync::RwLock<HashMap<String, DecodingKey>>,
    /// Set when keys come from a directory; enables `reload` / `watch_dir`.
    dir: Option<std::path::PathBuf>,
    validation: Validation,
    revocation: Option<Revocation>,
}

struct Revocation {
    store: std::sync::Arc<dyn RevocationStore>,
    /// If the store is down: `false` rejects the request (fail closed, the default),
    /// `true` accepts tokens that passed signature checks.
    fail_open: bool,
}

impl TokenVerifier {
    /// `keys` maps key id (`kid`) to a PEM public key. Several can be trusted at once,
    /// which is what makes rotation possible.
    pub fn from_keys(
        keys: &[(String, Vec<u8>)],
        settings: &JwtSettings,
    ) -> Result<Self, AuthError> {
        if keys.is_empty() {
            return Err(AuthError::Config("no public keys configured".into()));
        }
        let parsed = parse_keys(keys)?;

        // Only RS256 is accepted. Issuer, audience, subject and expiry are all mandatory.
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = 10;
        validation.set_issuer(&[&settings.issuer]);
        validation.set_audience(&[&settings.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        Ok(Self {
            keys: std::sync::RwLock::new(parsed),
            dir: None,
            validation,
            revocation: None,
        })
    }

    /// Also check every user access token against `store` in [`Self::verify_active`].
    /// `fail_open` decides what happens when the store is unreachable.
    pub fn with_revocation(
        mut self,
        store: std::sync::Arc<dyn RevocationStore>,
        fail_open: bool,
    ) -> Self {
        self.revocation = Some(Revocation { store, fail_open });
        self
    }

    /// Trust every `<kid>.pem` in `dir`; `reload` / `watch_dir` then follow changes.
    pub fn from_dir(dir: &Path, settings: &JwtSettings) -> Result<Self, AuthError> {
        let mut verifier = Self::from_keys(&read_key_dir(dir)?, settings)?;
        verifier.dir = Some(dir.to_path_buf());
        Ok(verifier)
    }

    /// Re-read the key directory. On any error the previous keys stay in force, so a
    /// half-written file can never lock everybody out. Returns the trusted key ids.
    pub fn reload(&self) -> Result<Vec<String>, AuthError> {
        let dir = self
            .dir
            .as_deref()
            .ok_or_else(|| AuthError::Config("verifier was not built from a key directory".into()))?;
        let parsed = parse_keys(&read_key_dir(dir)?)?;
        let mut ids: Vec<String> = parsed.keys().cloned().collect();
        ids.sort_unstable();
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = parsed;
        Ok(ids)
    }

    /// Poll the key directory every `interval` on a background thread, so a new
    /// `<kid>.pem` is trusted (and a deleted one dropped) without a restart.
    /// No-op when the verifier was not built from a directory.
    pub fn watch_dir(self: &std::sync::Arc<Self>, interval: std::time::Duration) {
        if self.dir.is_none() {
            return;
        }
        let verifier = std::sync::Arc::downgrade(self);
        std::thread::spawn(move || {
            let mut last: Vec<String> = Vec::new();
            loop {
                std::thread::sleep(interval);
                let Some(verifier) = verifier.upgrade() else { return };
                match verifier.reload() {
                    Ok(ids) if ids != last => {
                        if !last.is_empty() {
                            tracing::info!(keys = ?ids, "JWT public keys reloaded");
                        }
                        last = ids;
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!("JWT key reload failed, keeping old keys: {err}"),
                }
            }
        });
    }

    /// Either `JWT_PUBLIC_KEYS_DIR` (every `<kid>.pem` in it is trusted; use this to
    /// rotate keys) or a single key from `JWT_PUBLIC_KEY` / `JWT_PUBLIC_KEY_FILE` with
    /// the id `JWT_KEY_ID` (default `v1`). With a directory, call `watch_dir` to pick up changes at runtime.
    pub fn from_env() -> Result<Self, AuthError> {
        let settings = JwtSettings::from_env();
        match env::var("JWT_PUBLIC_KEYS_DIR") {
            Ok(dir) => Self::from_dir(Path::new(&dir), &settings),
            Err(_) => Self::from_keys(
                &[(key_id_from_env(), pem_from_env("JWT_PUBLIC_KEY")?)],
                &settings,
            ),
        }
    }

    /// Ids of the trusted keys (for startup logging).
    pub fn key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.keys.read().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        ids.sort_unstable();
        ids
    }

    pub fn verify(&self, token: &str) -> Result<Claims, AuthError> {
        let reject = |why: &dyn std::fmt::Display| {
            tracing::debug!("token rejected: {why}");
            AuthError::InvalidToken
        };

        let header = decode_header(token).map_err(|err| reject(&err))?;
        // A token must say which key signed it, and that key must be one we trust.
        let kid = header.kid.ok_or_else(|| reject(&"missing kid"))?;
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let key = keys.get(&kid).ok_or_else(|| reject(&"unknown kid"))?;

        decode::<Claims>(token, key, &self.validation)
            .map(|data| data.claims)
            .map_err(|err| reject(&err))
    }
}

impl TokenVerifier {
    /// [`Self::verify`] plus the revocation check. Service tokens are short-lived and are
    /// never revoked individually, so they skip the store.
    pub async fn verify_active(&self, token: &str) -> Result<Claims, AuthError> {
        let claims = self.verify(token)?;
        let Some(revocation) = &self.revocation else {
            return Ok(claims);
        };
        if claims.role == Role::Service {
            return Ok(claims);
        }
        match revocation.store.not_before(&claims.sub).await {
            Ok(Some(cutoff)) if claims.iat < cutoff => {
                tracing::debug!(sub = %claims.sub, "token rejected: revoked");
                Err(AuthError::InvalidToken)
            }
            Ok(_) => Ok(claims),
            Err(err) if revocation.fail_open => {
                tracing::warn!("revocation store unavailable, failing open: {err}");
                Ok(claims)
            }
            Err(err) => {
                tracing::error!("revocation store unavailable, failing closed: {err}");
                Err(AuthError::RevocationUnavailable(err.to_string()))
            }
        }
    }
}

fn parse_keys(keys: &[(String, Vec<u8>)]) -> Result<HashMap<String, DecodingKey>, AuthError> {
    let mut parsed = HashMap::new();
    for (kid, pem) in keys {
        let key = DecodingKey::from_rsa_pem(pem)
            .map_err(|err| AuthError::Config(format!("invalid RSA public key '{kid}': {err}")))?;
        parsed.insert(kid.clone(), key);
    }
    Ok(parsed)
}

fn read_key_dir(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, AuthError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| AuthError::Config(format!("cannot read {}: {err}", dir.display())))?;
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pem") {
            continue;
        }
        let Some(kid) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let pem = fs::read(&path)
            .map_err(|err| AuthError::Config(format!("cannot read {}: {err}", path.display())))?;
        keys.push((kid.to_string(), pem));
    }
    if keys.is_empty() {
        return Err(AuthError::Config(format!(
            "no <kid>.pem files in {}",
            dir.display()
        )));
    }
    Ok(keys)
}
