//! Immediate revocation of access tokens.
//!
//! Access tokens are stateless, so "log out everywhere" / "password changed" would
//! normally only take effect when they expire. A [`RevocationStore`] closes that gap
//! cheaply: per user it holds one number, the *not-before* time. Any access token of
//! that user issued **before** it is rejected. The entry expires on its own after one
//! access-token lifetime, so the store never grows beyond the active users.
//!
//! Tokens minted in the same second as the revocation are not affected (JWT `iat` has
//! one-second resolution); that window is at most one second.

use crate::AuthError;
use async_trait::async_trait;
use std::{collections::HashMap, sync::Mutex, time::Duration};

#[async_trait]
pub trait RevocationStore: Send + Sync {
    /// Tokens of `sub` issued before the returned time (unix seconds) are revoked.
    async fn not_before(&self, sub: &str) -> Result<Option<u64>, AuthError>;

    /// Revoke every token of `sub` issued before `cutoff`. The record is dropped after
    /// `ttl`, which only needs to cover the access-token lifetime.
    async fn revoke_user(&self, sub: &str, cutoff: u64, ttl: Duration) -> Result<(), AuthError>;
}

/// In-process store for tests and single-instance setups. Not shared between services.
#[derive(Default)]
pub struct MemoryRevocation {
    entries: Mutex<HashMap<String, u64>>,
}

#[async_trait]
impl RevocationStore for MemoryRevocation {
    async fn not_before(&self, sub: &str) -> Result<Option<u64>, AuthError> {
        Ok(self.entries.lock().unwrap().get(sub).copied())
    }

    async fn revoke_user(&self, sub: &str, cutoff: u64, _ttl: Duration) -> Result<(), AuthError> {
        let mut entries = self.entries.lock().unwrap();
        let slot = entries.entry(sub.to_string()).or_insert(0);
        *slot = (*slot).max(cutoff);
        Ok(())
    }
}

#[cfg(feature = "redis")]
pub use redis_store::RedisRevocation;

#[cfg(feature = "redis")]
mod redis_store {
    use super::*;
    use redis::{aio::ConnectionManager, AsyncCommands, IntoConnectionInfo};

    /// Shared by all services through one Redis. Keys: `jwt:nbf:<sub>`.
    #[derive(Clone)]
    pub struct RedisRevocation {
        conn: ConnectionManager,
    }

    // Raise-only update, so a late writer can never lower a newer cutoff.
    const RAISE: &str = r#"
        local cur = tonumber(redis.call('GET', KEYS[1]))
        if cur == nil or cur < tonumber(ARGV[1]) then
          redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
        end
        return 1"#;

    async fn raise(
        conn: &mut ConnectionManager,
        key: &str,
        cutoff: u64,
        secs: u64,
    ) -> redis::RedisResult<i64> {
        redis::Script::new(RAISE)
            .key(key)
            .arg(cutoff)
            .arg(secs)
            .invoke_async::<i64>(conn)
            .await
    }

    impl RedisRevocation {
        /// Connects with a plain URL (`redis://` or `rediss://` for TLS).
        pub async fn connect(url: &str) -> Result<Self, AuthError> {
            Self::connect_with(url, None, None).await
        }

        /// `password` overrides any password in the URL (so it need not sit in an
        /// environment variable that gets logged). `ca_pem` trusts a private CA for
        /// `rediss://`; without it the built-in web roots are used.
        pub async fn connect_with(
            url: &str,
            password: Option<&str>,
            ca_pem: Option<Vec<u8>>,
        ) -> Result<Self, AuthError> {
            // Several crates in the build bring a TLS crypto provider (ring, aws-lc), and
            // rustls refuses to guess. Pick `ring` once; an Err just means one is installed.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();

            // Never put `url` or `password` into an error: either may hold the secret.
            let mut info = url
                .into_connection_info()
                .map_err(|_| AuthError::Config("REDIS_URL is not a valid Redis URL".into()))?;
            if let Some(password) = password {
                let settings = info.redis_settings().clone().set_password(password);
                info = info.set_redis_settings(settings);
            }
            let client = match ca_pem {
                Some(root_cert) => redis::Client::build_with_tls(
                    info,
                    redis::TlsCertificates { client_tls: None, root_cert: Some(root_cert) },
                ),
                None => redis::Client::open(info),
            }
            .map_err(|err| AuthError::Config(format!("invalid Redis configuration: {err}")))?;
            let conn = ConnectionManager::new(client)
                .await
                .map_err(|err| AuthError::Config(format!("cannot connect to Redis: {err}")))?;
            // A missing password only shows up on the first command, so prove access now:
            // misconfiguration must stop the service at startup, not on the first request.
            let mut probe = conn.clone();
            redis::cmd("PING")
                .query_async::<String>(&mut probe)
                .await
                .map_err(|err| AuthError::Config(format!("Redis rejected the connection: {err}")))?;
            Ok(Self { conn })
        }

        /// From `REDIS_URL` (`None` when unset, i.e. revocation disabled), plus optional
        /// `REDIS_PASSWORD_FILE` and `REDIS_CA_FILE`. Also returns
        /// `REVOCATION_FAIL_OPEN` (default `false`): whether tokens are accepted while
        /// Redis is unreachable.
        pub async fn from_env() -> Result<Option<(Self, bool)>, AuthError> {
            let Ok(url) = std::env::var("REDIS_URL") else {
                tracing::warn!("REDIS_URL not set: access tokens cannot be revoked before they expire");
                return Ok(None);
            };
            let fail_open = std::env::var("REVOCATION_FAIL_OPEN")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            // Optional secrets kept out of the URL: `REDIS_PASSWORD_FILE`, `REDIS_CA_FILE`.
            let read = |var: &str| -> Result<Option<Vec<u8>>, AuthError> {
                match std::env::var(var) {
                    Ok(path) => std::fs::read(&path)
                        .map(Some)
                        .map_err(|err| AuthError::Config(format!("cannot read {var} {path}: {err}"))),
                    Err(_) => Ok(None),
                }
            };
            let password = read("REDIS_PASSWORD_FILE")?
                .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string());
            let ca = read("REDIS_CA_FILE")?;
            Ok(Some((Self::connect_with(&url, password.as_deref(), ca).await?, fail_open)))
        }

        fn key(sub: &str) -> String {
            format!("jwt:nbf:{sub}")
        }
    }

    #[async_trait]
    impl RevocationStore for RedisRevocation {
        async fn not_before(&self, sub: &str) -> Result<Option<u64>, AuthError> {
            let mut conn = self.conn.clone();
            // After a Redis restart the first command on the old socket fails with a broken
            // pipe while the manager reconnects; one immediate retry hides that blip.
            match conn.get::<_, Option<u64>>(Self::key(sub)).await {
                Ok(value) => Ok(value),
                Err(first) => {
                    tracing::debug!("Redis read failed, retrying once: {first}");
                    conn.get::<_, Option<u64>>(Self::key(sub))
                        .await
                        .map_err(|err| AuthError::RevocationUnavailable(err.to_string()))
                }
            }
        }

        async fn revoke_user(
            &self,
            sub: &str,
            cutoff: u64,
            ttl: Duration,
        ) -> Result<(), AuthError> {
            let mut conn = self.conn.clone();
            let (key, secs) = (Self::key(sub), ttl.as_secs().max(1));
            // Same one-shot retry as reads: the first command after a Redis restart can hit
            // the dead socket while the connection manager reconnects.
            match raise(&mut conn, &key, cutoff, secs).await {
                Ok(_) => Ok(()),
                Err(first) => {
                    tracing::debug!("Redis write failed, retrying once: {first}");
                    raise(&mut conn, &key, cutoff, secs)
                        .await
                        .map(|_| ())
                        .map_err(|err| AuthError::RevocationUnavailable(err.to_string()))
                }
            }
        }
    }
}
