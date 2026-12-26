//! Short-TTL zeroizing RAM cache wrapper around any [`CredentialStore`].
//!
//! Avoids spawning OS keychain subprocesses on every HTTP/MCP request while
//! guaranteeing:
//! * Secrets are zeroized on TTL expiry, `delete`, `clear`, `close_and_clear`, and `Drop`.
//! * Expired entries are NEVER served as stale fallbacks when the underlying keychain
//!   fails or locks (strict fail-closed, Invariant 2).

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use localshield_core::SensitiveString;

use crate::vault::{Clock, SystemClock};

use super::{
    BackendHealth, CredentialRef, CredentialStore, KeychainBackendKind, KeychainError,
    validate_secret,
};

/// Default credential cache TTL (60 seconds).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default maximum cached credential entries.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 64;

struct CachedEntry {
    secret: SensitiveString,
    expires_at: Instant,
    inserted_at: Instant,
}

struct CacheState {
    closed: bool,
    entries: HashMap<CredentialRef, CachedEntry>,
}

/// Fail-closed, zeroizing TTL cache over an inner [`CredentialStore`].
pub struct CachingCredentialStore<C: Clock = SystemClock> {
    inner: Arc<dyn CredentialStore>,
    ttl: Duration,
    max_entries: usize,
    clock: C,
    state: RwLock<CacheState>,
}

impl CachingCredentialStore<SystemClock> {
    /// Wraps `inner` with a bounded zeroizing cache using [`SystemClock`].
    pub fn new(inner: Arc<dyn CredentialStore>, ttl: Duration) -> Result<Self, KeychainError> {
        Self::with_clock(inner, ttl, DEFAULT_CACHE_MAX_ENTRIES, SystemClock)
    }
}

impl<C: Clock> CachingCredentialStore<C> {
    /// Wraps `inner` with an explicit clock (for deterministic offline TTL tests).
    pub fn with_clock(
        inner: Arc<dyn CredentialStore>,
        ttl: Duration,
        max_entries: usize,
        clock: C,
    ) -> Result<Self, KeychainError> {
        if ttl.is_zero() {
            return Err(KeychainError::Internal {
                reason: Cow::Borrowed("credential cache TTL must be non-zero"),
            });
        }
        if max_entries == 0 {
            return Err(KeychainError::Internal {
                reason: Cow::Borrowed("credential cache max_entries must be >= 1"),
            });
        }
        Ok(Self {
            inner,
            ttl,
            max_entries,
            clock,
            state: RwLock::new(CacheState {
                closed: false,
                entries: HashMap::new(),
            }),
        })
    }

    /// Drops and zeroizes all cached secrets without sealing the cache.
    pub fn clear(&self) {
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.entries.clear();
    }

    /// Permanently seals the cache and zeroizes all cached secrets immediately.
    ///
    /// Subsequent operations fail closed with [`KeychainError::Internal`].
    pub fn close_and_clear(&self) {
        match self.state.write() {
            Ok(mut guard) => {
                guard.closed = true;
                guard.entries.clear();
            }
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.closed = true;
                guard.entries.clear();
                self.state.clear_poison();
            }
        }
    }

    /// Returns the number of currently cached entries (including not-yet-purged expired ones).
    pub fn cached_len(&self) -> usize {
        self.state.read().ok().map_or(0, |g| g.entries.len())
    }
}

impl<C: Clock> fmt::Debug for CachingCredentialStore<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (closed, count) = self
            .state
            .read()
            .ok()
            .map(|g| (Some(g.closed), Some(g.entries.len())))
            .unwrap_or((None, None));
        f.debug_struct("CachingCredentialStore")
            .field("backend", &self.inner.backend_kind())
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .field("closed", &closed)
            .field("cached_entries", &count)
            .finish()
    }
}

impl<C: Clock> Drop for CachingCredentialStore<C> {
    fn drop(&mut self) {
        match self.state.get_mut() {
            Ok(state) => {
                state.closed = true;
                state.entries.clear();
            }
            Err(poisoned) => {
                let state = poisoned.into_inner();
                state.closed = true;
                state.entries.clear();
            }
        }
    }
}

impl<C: Clock> CredentialStore for CachingCredentialStore<C> {
    fn backend_kind(&self) -> KeychainBackendKind {
        self.inner.backend_kind()
    }

    fn health_check(&self) -> BackendHealth {
        self.inner.health_check()
    }

    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError> {
        let now = self.clock.now();
        {
            let guard = self.state.read().map_err(|_| poisoned())?;
            if guard.closed {
                return Err(closed());
            }
            if let Some(entry) = guard.entries.get(reference) {
                if now < entry.expires_at {
                    return Ok(entry.secret.clone());
                }
            }
        }

        // Cache miss or expiry: query underlying store without holding the cache lock.
        match self.inner.get(reference) {
            Ok(secret) => {
                validate_secret(&secret)?;
                let mut guard = self.state.write().map_err(|_| poisoned())?;
                if guard.closed {
                    return Err(closed());
                }
                let now = self.clock.now();
                guard.entries.retain(|_, entry| now < entry.expires_at);
                if guard.entries.len() >= self.max_entries && !guard.entries.contains_key(reference)
                {
                    if let Some(oldest_key) = guard
                        .entries
                        .iter()
                        .min_by_key(|(_, e)| e.inserted_at)
                        .map(|(k, _)| k.clone())
                    {
                        guard.entries.remove(&oldest_key);
                    }
                }
                guard.entries.insert(
                    reference.clone(),
                    CachedEntry {
                        secret: secret.clone(),
                        expires_at: now + self.ttl,
                        inserted_at: now,
                    },
                );
                Ok(secret)
            }
            Err(err) => {
                // Fail-closed: purge any stale entry for this reference on error.
                if let Ok(mut guard) = self.state.write() {
                    guard.entries.remove(reference);
                }
                Err(err)
            }
        }
    }

    fn set(
        &self,
        reference: &CredentialRef,
        secret: &SensitiveString,
    ) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        {
            let guard = self.state.read().map_err(|_| poisoned())?;
            if guard.closed {
                return Err(closed());
            }
        }
        self.inner.set(reference, secret)?;
        let mut guard = self.state.write().map_err(|_| poisoned())?;
        if guard.closed {
            return Err(closed());
        }
        let now = self.clock.now();
        guard.entries.retain(|_, entry| now < entry.expires_at);
        if guard.entries.len() >= self.max_entries && !guard.entries.contains_key(reference) {
            if let Some(oldest_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, e)| e.inserted_at)
                .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&oldest_key);
            }
        }
        guard.entries.insert(
            reference.clone(),
            CachedEntry {
                secret: secret.clone(),
                expires_at: now + self.ttl,
                inserted_at: now,
            },
        );
        Ok(())
    }

    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        {
            let mut guard = self.state.write().map_err(|_| poisoned())?;
            if guard.closed {
                return Err(closed());
            }
            guard.entries.remove(reference);
        }
        self.inner.delete(reference)
    }
}

fn poisoned() -> KeychainError {
    KeychainError::Internal {
        reason: Cow::Borrowed("credential cache lock poisoned"),
    }
}

fn closed() -> KeychainError {
    KeychainError::Internal {
        reason: Cow::Borrowed("credential cache is closed"),
    }
}
