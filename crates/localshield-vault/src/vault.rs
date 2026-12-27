//! RAM-only, thread-safe session vault (`localshield_core::SessionVault`).
//!
//! Guarantees (HANDOFF.md §2 Invariants 4, 5 & 7, ADR-003):
//! * **RAM-only & Zeroize on Drop:** all plaintext is stored exclusively as
//!   [`SensitiveString`], so `end_session`, TTL expiration, `clear_all` and `Drop`
//!   zeroize every plaintext heap buffer.
//! * **Prompt-cache deterministic:** within an active session, the same
//!   `(EntityType, normalized)` key always maps to the same `<TYPE_N>` placeholder.
//! * **Collision protection:** literal placeholders reserved via [`SessionVault::reserve`]
//!   are never issued and never returned by [`SessionVault::resolve`].
//! * **Strictest reversibility wins:** re-registering an existing key can upgrade
//!   `Reversible` → `OneWay` and never downgrades it.
//! * **Fail-closed:** poisoned locks, capacity exhaustion, index exhaustion and invalid
//!   inputs always return `Err(VaultError)`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use localshield_core::placeholder::find_placeholders;
use localshield_core::{
    EntityType, Placeholder, PlaceholderTag, Registration, SensitiveString, SessionId,
    SessionVault, VaultEntry, VaultError,
};
use serde::{Deserialize, Serialize};

/// Monotonic clock abstraction for deterministic offline TTL testing.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Returns the current monotonic instant.
    fn now(&self) -> Instant;
}

/// Default production clock backed by [`Instant::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Controllable monotonic clock for deterministic, sleep-free TTL tests.
#[derive(Clone)]
pub struct ManualClock {
    base: Instant,
    offset_ns: Arc<AtomicU64>,
}

impl ManualClock {
    /// Creates a clock starting at the current instant with zero offset.
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
            offset_ns: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Advances the clock by `delta`.
    pub fn advance(&self, delta: Duration) {
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        let mut cur = self.offset_ns.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(delta_ns);
            match self.offset_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => cur = observed,
            }
        }
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ManualClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualClock")
            .field("offset_ns", &self.offset_ns.load(Ordering::Acquire))
            .finish()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.base + Duration::from_nanos(self.offset_ns.load(Ordering::Acquire))
    }
}

/// Configuration and memory bounds for [`InMemoryVault`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Idle TTL for each session. `None` disables automatic expiration.
    ///
    /// Default: 8 hours.
    pub session_ttl: Option<Duration>,
    /// Maximum number of concurrent active sessions.
    pub max_sessions: usize,
    /// Maximum number of distinct mapped entries per session.
    pub max_entries_per_session: usize,
    /// Maximum number of reserved (collision-protection) placeholders per session.
    pub max_reserved_per_session: usize,
    /// Maximum byte length of a single normalized or surface value.
    pub max_value_bytes: usize,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            session_ttl: Some(Duration::from_secs(8 * 60 * 60)),
            max_sessions: 1_024,
            max_entries_per_session: 10_000,
            max_reserved_per_session: 10_000,
            max_value_bytes: 64 * 1024,
        }
    }
}

impl VaultConfig {
    /// Validates configuration invariants (fail-closed on zero limits).
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.max_sessions == 0 {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("max_sessions must be >= 1"),
            });
        }
        if self.max_entries_per_session == 0 {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("max_entries_per_session must be >= 1"),
            });
        }
        if self.max_reserved_per_session == 0 {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("max_reserved_per_session must be >= 1"),
            });
        }
        if self.max_value_bytes == 0 {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("max_value_bytes must be >= 1"),
            });
        }
        Ok(())
    }
}

/// Per-session state. Every plaintext lives exclusively inside [`SensitiveString`].
struct SessionState {
    by_key: HashMap<(EntityType, SensitiveString), Placeholder>,
    entries: HashMap<Placeholder, VaultEntry>,
    next_index: HashMap<PlaceholderTag, u32>,
    reserved: HashSet<Placeholder>,
    /// Nanoseconds since vault creation epoch.
    last_accessed_ns: AtomicU64,
}

impl SessionState {
    fn new(now_ns: u64) -> Self {
        Self {
            by_key: HashMap::new(),
            entries: HashMap::new(),
            next_index: HashMap::new(),
            reserved: HashSet::new(),
            last_accessed_ns: AtomicU64::new(now_ns),
        }
    }

    fn touch(&self, now_ns: u64) {
        self.last_accessed_ns.store(now_ns, Ordering::Release);
    }

    fn is_expired(&self, ttl: Option<Duration>, now_ns: u64) -> bool {
        let Some(ttl) = ttl else {
            return false;
        };
        let last = self.last_accessed_ns.load(Ordering::Acquire);
        Duration::from_nanos(now_ns.saturating_sub(last)) >= ttl
    }
}

struct VaultInner {
    closed: bool,
    sessions: HashMap<SessionId, SessionState>,
}

impl VaultInner {
    fn new() -> Self {
        Self {
            closed: false,
            sessions: HashMap::new(),
        }
    }
}

/// Thread-safe, RAM-only implementation of [`SessionVault`].
pub struct InMemoryVault<C: Clock = SystemClock> {
    config: VaultConfig,
    clock: C,
    epoch: Instant,
    inner: RwLock<VaultInner>,
}

impl InMemoryVault<SystemClock> {
    /// Creates a vault with [`VaultConfig::default`] and [`SystemClock`].
    pub fn new() -> Self {
        let clock = SystemClock;
        let epoch = clock.now();
        Self {
            config: VaultConfig::default(),
            clock,
            epoch,
            inner: RwLock::new(VaultInner::new()),
        }
    }

    /// Creates a vault with a custom [`VaultConfig`] and [`SystemClock`].
    pub fn with_config(config: VaultConfig) -> Result<Self, VaultError> {
        Self::with_clock(config, SystemClock)
    }
}

impl Default for InMemoryVault<SystemClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: Clock> InMemoryVault<C> {
    /// Creates a vault with a custom [`VaultConfig`] and [`Clock`].
    pub fn with_clock(config: VaultConfig, clock: C) -> Result<Self, VaultError> {
        config.validate()?;
        let epoch = clock.now();
        Ok(Self {
            config,
            clock,
            epoch,
            inner: RwLock::new(VaultInner::new()),
        })
    }

    /// Returns the active configuration.
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Scans `text` for syntactically valid placeholder literals and reserves all of them
    /// in `session` so the vault never issues colliding placeholders (ADR-003).
    ///
    /// Returns the number of placeholder occurrences found and processed.
    pub fn reserve_in_text(&self, session: &SessionId, text: &str) -> Result<usize, VaultError> {
        let found = find_placeholders(text);
        let count = found.len();
        if count == 0 {
            let inner = self.read_inner()?;
            if inner.closed {
                return Err(closed_vault());
            }
            return Ok(0);
        }

        let now_ns = self.now_ns();
        let mut inner = self.write_inner()?;
        if inner.closed {
            return Err(closed_vault());
        }
        let state = self.get_or_create_session_mut(&mut inner.sessions, session, now_ns)?;
        for (_, placeholder) in found {
            self.reserve_in_state(state, &placeholder)?;
        }
        Ok(count)
    }

    /// Drops and zeroizes all expired sessions, returning the number removed.
    pub fn purge_expired(&self) -> Result<usize, VaultError> {
        let Some(ttl) = self.config.session_ttl else {
            return Ok(0);
        };
        let now_ns = self.now_ns();
        let mut inner = self.write_inner()?;
        let before = inner.sessions.len();
        inner
            .sessions
            .retain(|_, state| !state.is_expired(Some(ttl), now_ns));
        Ok(before - inner.sessions.len())
    }

    /// Returns the number of currently active (non-expired) sessions.
    pub fn active_sessions(&self) -> Result<usize, VaultError> {
        let now_ns = self.now_ns();
        let ttl = self.config.session_ttl;
        let inner = self.read_inner()?;
        Ok(inner
            .sessions
            .values()
            .filter(|state| !state.is_expired(ttl, now_ns))
            .count())
    }

    /// Returns the number of mapped entries in `session` (`0` if absent or expired).
    pub fn session_entry_count(&self, session: &SessionId) -> Result<usize, VaultError> {
        let now_ns = self.now_ns();
        let ttl = self.config.session_ttl;
        let inner = self.read_inner()?;
        Ok(inner
            .sessions
            .get(session)
            .filter(|state| !state.is_expired(ttl, now_ns))
            .map_or(0, |state| state.entries.len()))
    }

    /// Drops and zeroizes every session immediately.
    pub fn clear_all(&self) -> Result<(), VaultError> {
        let mut inner = self.write_inner()?;
        inner.sessions.clear();
        Ok(())
    }

    /// Permanently seals the vault and zeroizes every session immediately.
    ///
    /// Once closed, every subsequent `placeholder_for`, `reserve`, `reserve_in_text`,
    /// and `resolve` call fails closed with [`VaultError::Internal`], guaranteeing that
    /// no detached worker can repopulate the vault after proxy shutdown.
    ///
    /// Poison-tolerant (matching [`Drop`]): even if a previous panic poisoned the lock,
    /// the vault is still sealed and every stored plaintext buffer is zeroized.
    pub fn close_and_clear(&self) -> Result<(), VaultError> {
        match self.inner.write() {
            Ok(mut inner) => {
                inner.closed = true;
                inner.sessions.clear();
                Ok(())
            }
            Err(poisoned) => {
                let mut inner = poisoned.into_inner();
                inner.closed = true;
                inner.sessions.clear();
                self.inner.clear_poison();
                Ok(())
            }
        }
    }

    /// Returns `true` after [`Self::close_and_clear`] has permanently sealed the vault.
    pub fn is_closed(&self) -> Result<bool, VaultError> {
        Ok(self.read_inner()?.closed)
    }

    fn now_ns(&self) -> u64 {
        let elapsed = self.clock.now().saturating_duration_since(self.epoch);
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
    }

    fn read_inner(&self) -> Result<std::sync::RwLockReadGuard<'_, VaultInner>, VaultError> {
        self.inner.read().map_err(|_| poisoned_lock())
    }

    fn write_inner(&self) -> Result<std::sync::RwLockWriteGuard<'_, VaultInner>, VaultError> {
        self.inner.write().map_err(|_| poisoned_lock())
    }

    fn get_or_create_session_mut<'a>(
        &self,
        sessions: &'a mut HashMap<SessionId, SessionState>,
        session: &SessionId,
        now_ns: u64,
    ) -> Result<&'a mut SessionState, VaultError> {
        let ttl = self.config.session_ttl;
        if let Some(existing) = sessions.get(session) {
            if existing.is_expired(ttl, now_ns) {
                sessions.remove(session);
            }
        }

        if !sessions.contains_key(session) {
            if sessions.len() >= self.config.max_sessions {
                // Reclaim expired sessions before rejecting fail-closed.
                if ttl.is_some() {
                    sessions.retain(|_, state| !state.is_expired(ttl, now_ns));
                }
                if sessions.len() >= self.config.max_sessions {
                    return Err(VaultError::CapacityExceeded {
                        reason: Cow::Borrowed("maximum concurrent session count reached"),
                    });
                }
            }
            sessions.insert(session.clone(), SessionState::new(now_ns));
        }

        let state = sessions.get_mut(session).ok_or(VaultError::Internal {
            reason: Cow::Borrowed("session missing immediately after insertion"),
        })?;
        state.touch(now_ns);
        Ok(state)
    }

    fn reserve_in_state(
        &self,
        state: &mut SessionState,
        placeholder: &Placeholder,
    ) -> Result<(), VaultError> {
        // Placeholders already issued by this vault stay resolvable and do not consume
        // external reservation capacity across multi-turn conversation histories.
        if state.entries.contains_key(placeholder) || state.reserved.contains(placeholder) {
            return Ok(());
        }
        if state.reserved.len() >= self.config.max_reserved_per_session {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("maximum reserved placeholders per session reached"),
            });
        }
        state.reserved.insert(placeholder.clone());
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_tag_counter_for_test(
        &self,
        session: &SessionId,
        tag: PlaceholderTag,
        value: u32,
    ) -> Result<(), VaultError> {
        let now_ns = self.now_ns();
        let mut inner = self.write_inner()?;
        let state = self.get_or_create_session_mut(&mut inner.sessions, session, now_ns)?;
        state.next_index.insert(tag, value);
        Ok(())
    }
}

impl<C: Clock> fmt::Debug for InMemoryVault<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never expose session contents or plaintext (Invariant 4).
        let (closed, session_count) = self
            .inner
            .read()
            .ok()
            .map(|inner| (Some(inner.closed), Some(inner.sessions.len())))
            .unwrap_or((None, None));
        f.debug_struct("InMemoryVault")
            .field("config", &self.config)
            .field("clock", &self.clock)
            .field("closed", &closed)
            .field("session_count", &session_count)
            .finish()
    }
}

impl<C: Clock> Drop for InMemoryVault<C> {
    fn drop(&mut self) {
        // Explicitly clear even if a lock was previously poisoned so every
        // `SensitiveString` drops and zeroizes deterministically.
        match self.inner.get_mut() {
            Ok(inner) => {
                inner.closed = true;
                inner.sessions.clear();
            }
            Err(poisoned) => {
                let inner = poisoned.into_inner();
                inner.closed = true;
                inner.sessions.clear();
            }
        }
    }
}

impl<C: Clock> SessionVault for InMemoryVault<C> {
    fn placeholder_for(
        &self,
        session: &SessionId,
        registration: &Registration<'_>,
    ) -> Result<Placeholder, VaultError> {
        self.placeholder_for_guarded(session, registration, &|| Ok(()))
    }

    fn placeholder_for_guarded(
        &self,
        session: &SessionId,
        registration: &Registration<'_>,
        check: &dyn Fn() -> Result<(), VaultError>,
    ) -> Result<Placeholder, VaultError> {
        check()?;
        if registration.normalized.is_empty() || registration.surface.is_empty() {
            return Err(VaultError::Internal {
                reason: Cow::Borrowed("registration normalized and surface must not be empty"),
            });
        }
        if registration.normalized.len() > self.config.max_value_bytes
            || registration.surface.len() > self.config.max_value_bytes
        {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("registration value exceeds max_value_bytes"),
            });
        }

        let now_ns = self.now_ns();
        let mut inner = self.write_inner()?;
        check()?;
        if inner.closed {
            return Err(closed_vault());
        }
        let state = self.get_or_create_session_mut(&mut inner.sessions, session, now_ns)?;

        let key = (
            registration.entity_type.clone(),
            SensitiveString::new(registration.normalized),
        );
        if let Some(existing) = state.by_key.get(&key).cloned() {
            let entry = state
                .entries
                .get_mut(&existing)
                .ok_or(VaultError::Internal {
                    reason: Cow::Borrowed("vault key index out of sync with entries"),
                })?;
            // Strictest reversibility wins (never downgrade OneWay → Reversible).
            check()?;
            entry.reversibility = entry.reversibility.max(registration.reversibility);
            return Ok(existing);
        }

        if state.entries.len() >= self.config.max_entries_per_session {
            return Err(VaultError::CapacityExceeded {
                reason: Cow::Borrowed("maximum entries per session reached"),
            });
        }

        let tag = registration.entity_type.placeholder_tag();
        let mut next = state.next_index.get(&tag).copied().unwrap_or(0);
        let placeholder = loop {
            next = next
                .checked_add(1)
                .ok_or_else(|| VaultError::IndexExhausted { tag: tag.clone() })?;
            let index = NonZeroU32::new(next).ok_or(VaultError::Internal {
                reason: Cow::Borrowed("computed zero placeholder index"),
            })?;
            let candidate = Placeholder::new(tag.clone(), index);
            if !state.reserved.contains(&candidate) && !state.entries.contains_key(&candidate) {
                break candidate;
            }
        };

        check()?;
        state.next_index.insert(tag, next);
        state.entries.insert(
            placeholder.clone(),
            VaultEntry {
                entity_type: registration.entity_type.clone(),
                original: SensitiveString::new(registration.surface),
                reversibility: registration.reversibility,
            },
        );
        state.by_key.insert(key, placeholder.clone());
        Ok(placeholder)
    }

    fn reserve(&self, session: &SessionId, placeholder: &Placeholder) -> Result<(), VaultError> {
        self.reserve_guarded(session, placeholder, &|| Ok(()))
    }

    fn reserve_guarded(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
        check: &dyn Fn() -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        check()?;
        let now_ns = self.now_ns();
        let mut inner = self.write_inner()?;
        check()?;
        if inner.closed {
            return Err(closed_vault());
        }
        let state = self.get_or_create_session_mut(&mut inner.sessions, session, now_ns)?;
        check()?;
        self.reserve_in_state(state, placeholder)
    }

    fn resolve(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
    ) -> Result<Option<VaultEntry>, VaultError> {
        let now_ns = self.now_ns();
        let ttl = self.config.session_ttl;
        {
            let inner = self.read_inner()?;
            if inner.closed {
                return Err(closed_vault());
            }
            let Some(state) = inner.sessions.get(session) else {
                return Ok(None);
            };
            if !state.is_expired(ttl, now_ns) {
                state.touch(now_ns);
                return Ok(state.entries.get(placeholder).cloned());
            }
        }

        // Session appeared expired under the read lock: upgrade to write lock,
        // re-check, and drop/zeroize if still expired.
        let mut inner = self.write_inner()?;
        if inner.closed {
            return Err(closed_vault());
        }
        let remove = inner
            .sessions
            .get(session)
            .is_some_and(|state| state.is_expired(ttl, now_ns));
        if remove {
            inner.sessions.remove(session);
            return Ok(None);
        }
        if let Some(state) = inner.sessions.get(session) {
            state.touch(now_ns);
            return Ok(state.entries.get(placeholder).cloned());
        }
        Ok(None)
    }

    fn end_session(&self, session: &SessionId) -> Result<(), VaultError> {
        let mut inner = self.write_inner()?;
        inner.sessions.remove(session);
        Ok(())
    }
}

fn poisoned_lock() -> VaultError {
    VaultError::Internal {
        reason: Cow::Borrowed("vault lock poisoned"),
    }
}

fn closed_vault() -> VaultError {
    VaultError::Internal {
        reason: Cow::Borrowed("vault is closed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::{RehydrationTarget, Reversibility};

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    #[test]
    fn deterministic_mapping_and_surface_preservation() {
        let vault = InMemoryVault::new();
        let session = sid("sess-1");

        let p1 = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::Iban,
                    normalized: "DE89370400440532013000",
                    surface: "DE89 3704 0044 0532 0130 00",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(p1.to_string(), "<IBAN_1>");

        // Formatting variant with same normalized key gets identical placeholder.
        let p2 = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::Iban,
                    normalized: "DE89370400440532013000",
                    surface: "DE89370400440532013000",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(p2, p1);

        // First surface form is preserved for rehydration.
        let entry = vault.resolve(&session, &p1).unwrap().unwrap();
        assert_eq!(
            entry.rehydrate_for(RehydrationTarget::ChatText),
            Some("DE89 3704 0044 0532 0130 00")
        );

        // Distinct normalized value gets next index.
        let p3 = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::Iban,
                    normalized: "ES9121000418450200051332",
                    surface: "ES91 2100 0418 4502 0005 1332",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(p3.to_string(), "<IBAN_2>");
    }

    #[test]
    fn strictest_reversibility_wins_and_never_downgrades() {
        let vault = InMemoryVault::new();
        let session = sid("sess-rev");

        let p = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::ApiKey,
                    normalized: "sk-ant-FAKE-0001",
                    surface: "sk-ant-FAKE-0001",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(
            vault.resolve(&session, &p).unwrap().unwrap().reversibility,
            Reversibility::Reversible
        );

        // Upgrade to OneWay.
        let p2 = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::ApiKey,
                    normalized: "sk-ant-FAKE-0001",
                    surface: "sk-ant-FAKE-0001",
                    reversibility: Reversibility::OneWay,
                },
            )
            .unwrap();
        assert_eq!(p2, p);
        let entry = vault.resolve(&session, &p).unwrap().unwrap();
        assert_eq!(entry.reversibility, Reversibility::OneWay);
        assert_eq!(entry.rehydrate_for(RehydrationTarget::ChatText), None);
        assert_eq!(entry.rehydrate_for(RehydrationTarget::ToolArguments), None);
        assert_eq!(
            entry.rehydrate_for(RehydrationTarget::ApprovedLocalTool),
            Some("sk-ant-FAKE-0001")
        );

        // Attempt downgrade back to Reversible -> must stay OneWay.
        let p3 = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::ApiKey,
                    normalized: "sk-ant-FAKE-0001",
                    surface: "sk-ant-FAKE-0001",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(p3, p);
        assert_eq!(
            vault.resolve(&session, &p).unwrap().unwrap().reversibility,
            Reversibility::OneWay
        );
    }

    #[test]
    fn collision_protection_skips_reserved_and_keeps_issued_resolvable() {
        let vault = InMemoryVault::new();
        let session = sid("sess-coll");

        let count = vault
            .reserve_in_text(&session, "template <IBAN_1> and <IBAN_2> literal")
            .unwrap();
        assert_eq!(count, 2);

        let issued = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::Iban,
                    normalized: "DE89370400440532013000",
                    surface: "DE89 3704 0044 0532 0130 00",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(issued.to_string(), "<IBAN_3>");

        // Reserved placeholders are never resolved.
        assert_eq!(
            vault
                .resolve(&session, &Placeholder::parse("<IBAN_1>").unwrap())
                .unwrap(),
            None
        );
        assert_eq!(
            vault
                .resolve(&session, &Placeholder::parse("<IBAN_2>").unwrap())
                .unwrap(),
            None
        );
        // Issued placeholder is resolved even if seen again in later conversation turns.
        vault.reserve(&session, &issued).unwrap();
        assert!(vault.resolve(&session, &issued).unwrap().is_some());
    }

    #[test]
    fn ttl_expires_and_zeroizes_session_deterministically() {
        let clock = ManualClock::new();
        let cfg = VaultConfig {
            session_ttl: Some(Duration::from_secs(60)),
            ..VaultConfig::default()
        };
        let vault = InMemoryVault::with_clock(cfg, clock.clone()).unwrap();
        let session = sid("sess-ttl");

        let p = vault
            .placeholder_for(
                &session,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "max@example.test",
                    surface: "max@example.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(vault.active_sessions().unwrap(), 1);

        // Advance 30s -> still alive, resolve refreshes sliding TTL.
        clock.advance(Duration::from_secs(30));
        assert!(vault.resolve(&session, &p).unwrap().is_some());

        // Advance another 45s (75s total, 45s since resolve) -> still alive.
        clock.advance(Duration::from_secs(45));
        assert!(vault.resolve(&session, &p).unwrap().is_some());

        // Advance 60s -> expired; resolve drops the session and returns None.
        clock.advance(Duration::from_secs(60));
        assert_eq!(vault.resolve(&session, &p).unwrap(), None);
        assert_eq!(vault.active_sessions().unwrap(), 0);
        assert_eq!(vault.session_entry_count(&session).unwrap(), 0);
    }

    #[test]
    fn purge_expired_and_capacity_reclaim() {
        let clock = ManualClock::new();
        let cfg = VaultConfig {
            session_ttl: Some(Duration::from_secs(10)),
            max_sessions: 2,
            ..VaultConfig::default()
        };
        let vault = InMemoryVault::with_clock(cfg, clock.clone()).unwrap();

        let reg = Registration {
            entity_type: &EntityType::Email,
            normalized: "a@example.test",
            surface: "a@example.test",
            reversibility: Reversibility::Reversible,
        };
        vault.placeholder_for(&sid("s1"), &reg).unwrap();
        vault.placeholder_for(&sid("s2"), &reg).unwrap();

        // 3rd session fails closed while s1 & s2 are active.
        let err = vault.placeholder_for(&sid("s3"), &reg).unwrap_err();
        assert!(matches!(err, VaultError::CapacityExceeded { .. }));

        // Advance past TTL -> s3 succeeds by reclaiming expired sessions.
        clock.advance(Duration::from_secs(11));
        assert_eq!(
            vault.placeholder_for(&sid("s3"), &reg).unwrap().to_string(),
            "<EMAIL_1>"
        );
        assert_eq!(vault.active_sessions().unwrap(), 1);

        // Expire s3 and test explicit purge_expired.
        clock.advance(Duration::from_secs(11));
        assert_eq!(vault.purge_expired().unwrap(), 1);
        assert_eq!(vault.active_sessions().unwrap(), 0);
    }

    #[test]
    fn capacity_and_index_exhaustion_fail_closed() {
        let cfg = VaultConfig {
            max_entries_per_session: 1,
            max_reserved_per_session: 1,
            max_value_bytes: 16,
            ..VaultConfig::default()
        };
        let vault = InMemoryVault::with_config(cfg).unwrap();
        let s = sid("cap");

        // Oversized value rejected.
        let err = vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "0123456789abcdefX",
                    surface: "0123456789abcdefX",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VaultError::CapacityExceeded { .. }));
        assert!(!err.to_string().contains("0123456789"));

        // First entry succeeds; re-registering same key also succeeds at capacity.
        let p = vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "a@b.test",
                    surface: "a@b.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(
            vault
                .placeholder_for(
                    &s,
                    &Registration {
                        entity_type: &EntityType::Email,
                        normalized: "a@b.test",
                        surface: "a@b.test",
                        reversibility: Reversibility::Reversible,
                    },
                )
                .unwrap(),
            p
        );

        // Second distinct entry exceeds max_entries_per_session.
        let err = vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "c@d.test",
                    surface: "c@d.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VaultError::CapacityExceeded { .. }));

        // Reservation limit.
        vault
            .reserve(&s, &Placeholder::parse("<IBAN_1>").unwrap())
            .unwrap();
        let err = vault
            .reserve(&s, &Placeholder::parse("<IBAN_2>").unwrap())
            .unwrap_err();
        assert!(matches!(err, VaultError::CapacityExceeded { .. }));

        // Index exhaustion.
        let vault2 = InMemoryVault::new();
        let tag = PlaceholderTag::new("IBAN").unwrap();
        vault2
            .set_tag_counter_for_test(&s, tag.clone(), u32::MAX)
            .unwrap();
        let err = vault2
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Iban,
                    normalized: "DE89370400440532013000",
                    surface: "DE89370400440532013000",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap_err();
        assert_eq!(err, VaultError::IndexExhausted { tag });
    }

    #[test]
    fn empty_registration_and_debug_safety() {
        let vault = InMemoryVault::new();
        let s = sid("dbg");
        let err = vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "",
                    surface: "a@b.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VaultError::Internal { .. }));

        vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Iban,
                    normalized: "DE89370400440532013000",
                    surface: "DE89 3704 0044 0532 0130 00",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        let dbg = format!("{vault:?}");
        assert!(!dbg.contains("DE89"), "vault Debug leaked plaintext: {dbg}");
        assert!(!dbg.contains("3704"), "vault Debug leaked plaintext: {dbg}");
        assert!(dbg.contains("session_count: Some(1)"), "{dbg}");
    }

    #[test]
    fn sessions_are_strictly_isolated_and_end_session_clears() {
        let vault = InMemoryVault::new();
        let s1 = sid("s1");
        let s2 = sid("s2");

        let p1 = vault
            .placeholder_for(
                &s1,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "alice@example.test",
                    surface: "alice@example.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        let p2 = vault
            .placeholder_for(
                &s2,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "bob@example.test",
                    surface: "bob@example.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(p1.to_string(), "<EMAIL_1>");
        assert_eq!(p2.to_string(), "<EMAIL_1>");
        assert_eq!(
            vault.resolve(&s1, &p1).unwrap().unwrap().original.expose(),
            "alice@example.test"
        );
        assert_eq!(
            vault.resolve(&s2, &p2).unwrap().unwrap().original.expose(),
            "bob@example.test"
        );

        vault.end_session(&s1).unwrap();
        assert_eq!(vault.resolve(&s1, &p1).unwrap(), None);
        assert!(vault.resolve(&s2, &p2).unwrap().is_some());

        vault.clear_all().unwrap();
        assert_eq!(vault.resolve(&s2, &p2).unwrap(), None);
    }

    #[test]
    fn close_and_clear_zeroizes_and_rejects_future_mutations() {
        let vault = InMemoryVault::new();
        let s = sid("closing");

        let p = vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "alice@example.test",
                    surface: "alice@example.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert!(!vault.is_closed().unwrap());
        assert_eq!(vault.active_sessions().unwrap(), 1);

        vault.close_and_clear().unwrap();
        assert!(vault.is_closed().unwrap());
        assert_eq!(vault.active_sessions().unwrap(), 0);
        assert_eq!(vault.session_entry_count(&s).unwrap(), 0);

        // Every subsequent operation must fail closed and never recreate entries.
        assert!(matches!(
            vault.placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "bob@example.test",
                    surface: "bob@example.test",
                    reversibility: Reversibility::Reversible,
                },
            ),
            Err(VaultError::Internal { .. })
        ));
        assert!(matches!(
            vault.reserve(&s, &p),
            Err(VaultError::Internal { .. })
        ));
        assert!(matches!(
            vault.reserve_in_text(&s, "literal <EMAIL_2>"),
            Err(VaultError::Internal { .. })
        ));
        assert!(matches!(
            vault.resolve(&s, &p),
            Err(VaultError::Internal { .. })
        ));
        assert_eq!(vault.active_sessions().unwrap(), 0);
        assert_eq!(vault.session_entry_count(&s).unwrap(), 0);
    }

    #[test]
    fn close_and_clear_zeroizes_and_seals_even_when_lock_poisoned() {
        let vault = Arc::new(InMemoryVault::new());
        let s = sid("poisoned");

        let p = vault
            .placeholder_for(
                &s,
                &Registration {
                    entity_type: &EntityType::Email,
                    normalized: "alice@example.test",
                    surface: "alice@example.test",
                    reversibility: Reversibility::Reversible,
                },
            )
            .unwrap();
        assert_eq!(vault.session_entry_count(&s).unwrap(), 1);

        // Deliberately poison the internal RwLock by panicking while holding a write guard.
        let v_clone = Arc::clone(&vault);
        let handle = std::thread::spawn(move || {
            let _guard = v_clone.inner.write().unwrap();
            panic!("simulated panic while holding vault write lock");
        });
        assert!(handle.join().is_err());

        // close_and_clear must recover, seal, and zeroize every session entry.
        vault.close_and_clear().unwrap();
        assert!(vault.is_closed().unwrap());
        assert_eq!(vault.active_sessions().unwrap(), 0);
        assert_eq!(vault.session_entry_count(&s).unwrap(), 0);
        assert!(matches!(
            vault.resolve(&s, &p),
            Err(VaultError::Internal { .. })
        ));
    }
}
