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
    use redis::{aio::ConnectionManager, AsyncCommands};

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

    impl RedisRevocation {
        pub async fn connect(url: &str) -> Result<Self, AuthError> {
            let client = redis::Client::open(url)
                .map_err(|err| AuthError::Config(format!("invalid REDIS_URL: {err}")))?;
            let conn = ConnectionManager::new(client)
                .await
                .map_err(|err| AuthError::Config(format!("cannot connect to Redis: {err}")))?;
            Ok(Self { conn })
        }

        /// From `REDIS_URL` (`None` when unset, i.e. revocation disabled). Also returns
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
            Ok(Some((Self::connect(&url).await?, fail_open)))
        }

        fn key(sub: &str) -> String {
            format!("jwt:nbf:{sub}")
        }
    }

    #[async_trait]
    impl RevocationStore for RedisRevocation {
        async fn not_before(&self, sub: &str) -> Result<Option<u64>, AuthError> {
            let mut conn = self.conn.clone();
            conn.get::<_, Option<u64>>(Self::key(sub))
                .await
                .map_err(|err| AuthError::RevocationUnavailable(err.to_string()))
        }

        async fn revoke_user(
            &self,
            sub: &str,
            cutoff: u64,
            ttl: Duration,
        ) -> Result<(), AuthError> {
            let mut conn = self.conn.clone();
            redis::Script::new(RAISE)
                .key(Self::key(sub))
                .arg(cutoff)
                .arg(ttl.as_secs().max(1))
                .invoke_async::<i64>(&mut conn)
                .await
                .map(|_| ())
                .map_err(|err| AuthError::RevocationUnavailable(err.to_string()))
        }
    }
}
