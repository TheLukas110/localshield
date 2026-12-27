//! Plaintext-free live activity feed, traffic-light status, and fail-closed audit sink bridge.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use localshield_audit::{AuditRecord, JsonlAuditSink, format_utc_ms};
use localshield_core::{AuditAction, AuditError, AuditEvent, AuditSink, DetectorStage, Gate};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Default maximum number of plaintext-free events retained in the in-memory live feed.
pub const DEFAULT_FEED_CAPACITY: usize = 500;

/// Traffic-light status displayed by the system tray icon and desktop dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayStatus {
    /// Loopback proxy is bound on `127.0.0.1` and actively protecting all 5 gates.
    Active,
    /// Loopback proxy is active and at least one unacknowledged secret/policy block occurred.
    Blocked,
    /// Proxy listener is cleanly stopped and unbound (fail-closed: zero uninspected passthrough).
    Paused,
    /// Configuration, audit integrity, ONNX verification, or server runtime error (fail-closed).
    Error,
}

/// Snapshot of live plaintext-free event counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterSnapshot {
    /// Allowed events.
    pub allowed: u64,
    /// Redacted events.
    pub redacted: u64,
    /// Blocked events.
    pub blocked: u64,
    /// Rehydrated events.
    pub rehydrated: u64,
    /// Total findings across all events.
    pub findings: u64,
}

/// Plaintext-free summary of one aggregated finding group inside an [`ActivityEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityFinding {
    /// Canonical entity tag (e.g. `IBAN`, `API_KEY`, `KUNDE`).
    pub entity_type: String,
    /// Pipeline stage that detected the finding.
    pub detector_stage: DetectorStage,
    /// Number of occurrences in this event.
    pub count: u32,
    /// Assigned `<TYPE_N>` placeholder id, if redacted.
    pub placeholder_id: Option<String>,
}

/// Plaintext-free event emitted to the desktop live activity feed.
///
/// By construction, no field can carry [`localshield_core::SensitiveString`] or raw matched text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Event timestamp in Unix epoch milliseconds (UTC).
    pub timestamp_utc_ms: u64,
    /// Human-readable UTC RFC-3339 timestamp.
    pub timestamp_utc: String,
    /// Vault session identifier.
    pub session_id: String,
    /// Data gate that produced this event.
    pub gate: Gate,
    /// Enforcement action taken.
    pub action: AuditAction,
    /// Aggregated plaintext-free findings.
    pub findings: Vec<ActivityFinding>,
    /// Pipeline processing latency in microseconds.
    pub latency_us: u64,
}

impl ActivityEvent {
    /// Converts a core [`AuditEvent`] into a plaintext-free [`ActivityEvent`].
    pub fn from_audit_event(event: &AuditEvent) -> Self {
        let findings = event
            .findings
            .iter()
            .map(|f| ActivityFinding {
                entity_type: f.entity_type.tag().to_owned(),
                detector_stage: f.detector_stage,
                count: f.count,
                placeholder_id: f.placeholder_id.as_ref().map(ToString::to_string),
            })
            .collect();
        Self {
            event_id: event.event_id.as_str().to_owned(),
            timestamp_utc_ms: event.timestamp_utc_ms,
            timestamp_utc: format_utc_ms(event.timestamp_utc_ms),
            session_id: event.session_id.as_str().to_owned(),
            gate: event.gate,
            action: event.action,
            findings,
            latency_us: event.latency_us,
        }
    }
}

/// Shared, thread-safe state for live counters, bounded event ring buffer, and broadcast stream.
pub(crate) struct FeedState {
    capacity: usize,
    allowed: AtomicU64,
    redacted: AtomicU64,
    blocked: AtomicU64,
    rehydrated: AtomicU64,
    findings: AtomicU64,
    acknowledged_blocked: AtomicU64,
    events: Mutex<VecDeque<ActivityEvent>>,
    tx: broadcast::Sender<ActivityEvent>,
}

impl fmt::Debug for FeedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedState")
            .field("capacity", &self.capacity)
            .field("counters", &self.counters())
            .field("unacknowledged_blocks", &self.unacknowledged_blocks())
            .finish_non_exhaustive()
    }
}

impl FeedState {
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, 10_000);
        let (tx, _) = broadcast::channel(capacity.min(1024));
        Self {
            capacity,
            allowed: AtomicU64::new(0),
            redacted: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            rehydrated: AtomicU64::new(0),
            findings: AtomicU64::new(0),
            acknowledged_blocked: AtomicU64::new(0),
            events: Mutex::new(VecDeque::with_capacity(capacity.min(256))),
            tx,
        }
    }

    pub(crate) fn counters(&self) -> CounterSnapshot {
        CounterSnapshot {
            allowed: self.allowed.load(Ordering::Relaxed),
            redacted: self.redacted.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Acquire),
            rehydrated: self.rehydrated.load(Ordering::Relaxed),
            findings: self.findings.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn unacknowledged_blocks(&self) -> u64 {
        let total = self.blocked.load(Ordering::Acquire);
        let acked = self.acknowledged_blocked.load(Ordering::Acquire);
        total.saturating_sub(acked)
    }

    pub(crate) fn acknowledge_blocks(&self) {
        // Monotonic watermark: blocks arriving concurrently after `seen` are never lost.
        let seen = self.blocked.load(Ordering::Acquire);
        self.acknowledged_blocked.fetch_max(seen, Ordering::Release);
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<ActivityEvent> {
        self.tx.subscribe()
    }

    pub(crate) fn recent(&self, limit: usize) -> Vec<ActivityEvent> {
        let guard = match self.events.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let take = limit.min(guard.len());
        guard.iter().rev().take(take).cloned().collect()
    }

    /// Seeds the feed from verified historical audit records only when the feed is currently empty.
    pub(crate) fn seed_if_empty(&self, records: &[AuditRecord]) {
        let mut guard = match self.events.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if !guard.is_empty() {
            return;
        }
        let start = records.len().saturating_sub(self.capacity);
        for rec in &records[start..] {
            guard.push_back(ActivityEvent::from_audit_event(&rec.event));
        }
    }

    pub(crate) fn observe(&self, event: &AuditEvent) -> ActivityEvent {
        match event.action {
            AuditAction::Allowed => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
            }
            AuditAction::Redacted => {
                self.redacted.fetch_add(1, Ordering::Relaxed);
            }
            AuditAction::Blocked => {
                self.blocked.fetch_add(1, Ordering::Release);
            }
            AuditAction::Rehydrated => {
                self.rehydrated.fetch_add(1, Ordering::Relaxed);
            }
        }
        let finding_count: u64 = event.findings.iter().map(|f| u64::from(f.count)).sum();
        self.findings.fetch_add(finding_count, Ordering::Relaxed);

        let activity = ActivityEvent::from_audit_event(event);
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(activity.clone());
        }
        let _ = self.tx.send(activity.clone());
        activity
    }
}

/// Generation-scoped mutex gate synchronizing audit writes/flushes with shutdown closure.
///
/// Once [`AuditGate::close`] returns, every earlier writer has finished and every subsequent
/// writer is rejected without a check-then-write TOCTOU window.
pub(crate) struct AuditGate {
    closed: Mutex<bool>,
}

impl AuditGate {
    pub(crate) fn new() -> Self {
        Self {
            closed: Mutex::new(false),
        }
    }

    pub(crate) fn close(&self) {
        let mut guard = match self.closed.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = true;
    }
}

/// [`AuditSink`] wrapper that persists to [`JsonlAuditSink`] first (fail-closed)
/// and then broadcasts a plaintext-free [`ActivityEvent`] to the desktop feed.
///
/// Bound to a per-generation `AuditGate` so a retired proxy generation can never
/// append late records to the audit log or mutate live counters after shutdown.
pub struct FeedAuditSink {
    inner: Arc<JsonlAuditSink>,
    feed: Arc<FeedState>,
    gate: Arc<AuditGate>,
}

impl fmt::Debug for FeedAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedAuditSink").finish_non_exhaustive()
    }
}

impl FeedAuditSink {
    pub(crate) fn new(
        inner: Arc<JsonlAuditSink>,
        feed: Arc<FeedState>,
        gate: Arc<AuditGate>,
    ) -> Self {
        Self { inner, feed, gate }
    }
}

impl AuditSink for FeedAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.record_guarded(event, &|| Ok(()))
    }

    fn record_guarded(
        &self,
        event: &AuditEvent,
        check: &dyn Fn() -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        let closed = self.gate.closed.lock().map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("proxy generation audit gate lock poisoned"),
        })?;
        if *closed {
            return Err(AuditError::Io {
                reason: Cow::Borrowed("proxy generation audit sink is closed"),
            });
        }
        // Persist first while holding the generation gate: any disk/hash-chain error
        // propagates (Invariant 2), and `AuditGate::close()` waits for this write to finish.
        self.inner.record_guarded(event, check)?;
        let _ = self.feed.observe(event);
        Ok(())
    }

    fn flush(&self) -> Result<(), AuditError> {
        let closed = self.gate.closed.lock().map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("proxy generation audit gate lock poisoned"),
        })?;
        if *closed {
            return Err(AuditError::Io {
                reason: Cow::Borrowed("proxy generation audit sink is closed"),
            });
        }
        self.inner.flush()
    }
}
