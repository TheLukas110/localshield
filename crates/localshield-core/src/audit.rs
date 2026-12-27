//! Audit events (zero plaintext by construction) and the [`AuditSink`] trait.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::InvalidValue;
use crate::entity::EntityType;
use crate::finding::DetectorStage;
use crate::gate::Gate;
use crate::placeholder::Placeholder;
use crate::vault::SessionId;

/// Outcome recorded in the audit log (`action` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// At least one finding was replaced by a placeholder.
    Redacted,
    /// The request was blocked.
    Blocked,
    /// Placeholders were restored on the response path.
    Rehydrated,
    /// Scanned, nothing to do (or explicitly allowlisted).
    Allowed,
}

/// Unique audit event id: 1..=64 bytes of `[A-Za-z0-9_-]` (e.g. a UUID).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EventId(String);

impl EventId {
    /// Validates and wraps an event id.
    pub fn new(id: impl Into<String>) -> Result<Self, InvalidValue> {
        let id = id.into();
        let valid = !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if valid {
            Ok(Self(id))
        } else {
            Err(InvalidValue::new(
                "event id",
                "expected 1..=64 bytes of [A-Za-z0-9_-]",
            ))
        }
    }

    /// The id as string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EventId {
    type Error = InvalidValue;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<EventId> for String {
    fn from(id: EventId) -> Self {
        id.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lowercase-hex prefix of a *salted* SHA-256 digest (8..=64 hex chars).
///
/// Lets auditors correlate repeated values without storing them. The salt is
/// per-installation and never written to the log.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HashPrefix(String);

impl HashPrefix {
    /// Validates and wraps a hex prefix.
    pub fn new(hex: impl Into<String>) -> Result<Self, InvalidValue> {
        let hex = hex.into();
        let valid = (8..=64).contains(&hex.len())
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if valid {
            Ok(Self(hex))
        } else {
            Err(InvalidValue::new(
                "hash prefix",
                "expected 8..=64 lowercase hex characters",
            ))
        }
    }

    /// The prefix as string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for HashPrefix {
    type Error = InvalidValue;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<HashPrefix> for String {
    fn from(h: HashPrefix) -> Self {
        h.0
    }
}

/// Aggregated, plaintext-free description of findings of one type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    /// Entity type.
    pub entity_type: EntityType,
    /// Producing stage.
    pub detector_stage: DetectorStage,
    /// Number of occurrences.
    pub count: u32,
    /// Assigned placeholder, if redacted.
    pub placeholder_id: Option<Placeholder>,
    /// Salted hash prefix of the normalized value, if configured.
    pub sha256_prefix_salted: Option<HashPrefix>,
}

/// One audit record (HANDOFF.md §4.3 Stufe 5).
///
/// **Zero plaintext by construction:** no field can hold a [`crate::SensitiveString`]
/// or scanned text. Hash-chain fields (`prev_hash`, `entry_hash`) are added by the
/// sink implementation, not by producers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique id.
    pub event_id: EventId,
    /// Event time as Unix epoch milliseconds (UTC).
    pub timestamp_utc_ms: u64,
    /// Vault session.
    pub session_id: SessionId,
    /// Client identifier (e.g. `claude-code`), if known. Must not contain user data.
    pub client_id: Option<String>,
    /// Upstream host (e.g. `api.anthropic.com`), if applicable.
    pub upstream_host: Option<String>,
    /// Data gate.
    pub gate: Gate,
    /// Outcome.
    pub action: AuditAction,
    /// Aggregated findings.
    pub findings: Vec<AuditFinding>,
    /// Pipeline latency in microseconds (sub-millisecond resolution for Stage 1).
    pub latency_us: u64,
}

/// Audit failure. Always fail-closed: a request whose audit record cannot be
/// written must not be forwarded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditError {
    /// I/O failure.
    #[error("audit I/O error: {reason}")]
    Io {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// Serialization failure.
    #[error("audit serialization error: {reason}")]
    Serialization {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// Hash chain is broken (detected during append or verify).
    #[error("audit hash chain broken: {reason}")]
    ChainBroken {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
}

/// Append-only sink for audit events (ADR-006: JSONL + SHA-256 hash chain).
///
/// Contract:
/// * `record` appends exactly one event or returns `Err` (no partial writes visible
///   to `audit verify`).
/// * `Err` ⇒ the caller must block the request (fail-closed).
pub trait AuditSink: Send + Sync {
    /// Appends one event.
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError>;
    /// Appends only while the request is active. Sinks that wait for a lock
    /// must repeat `check` after waiting and before committing the event.
    /// Wrappers must forward the guard to the sink that performs the write.
    fn record_guarded(
        &self,
        event: &AuditEvent,
        check: &dyn Fn() -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        check()?;
        self.record(event)
    }

    /// Flushes buffered events to durable storage.
    fn flush(&self) -> Result<(), AuditError>;
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;
    use crate::placeholder::PlaceholderTag;

    fn sample() -> AuditEvent {
        AuditEvent {
            event_id: EventId::new("0193e4a2-7c1d-7000-8000-000000000001").unwrap(),
            timestamp_utc_ms: 1_798_000_000_000,
            session_id: SessionId::new("ws-test").unwrap(),
            client_id: Some("claude-code".into()),
            upstream_host: Some("api.anthropic.com".into()),
            gate: Gate::SystemPrompt,
            action: AuditAction::Redacted,
            findings: vec![AuditFinding {
                entity_type: EntityType::Iban,
                detector_stage: DetectorStage::Deterministic,
                count: 2,
                placeholder_id: Some(Placeholder::new(
                    PlaceholderTag::new("IBAN").unwrap(),
                    NonZeroU32::new(1).unwrap(),
                )),
                sha256_prefix_salted: Some(HashPrefix::new("9f86d081").unwrap()),
            }],
            latency_us: 830,
        }
    }

    #[test]
    fn serialized_schema_matches_spec() {
        let json: serde_json::Value = serde_json::to_value(sample()).unwrap();
        let obj = json.as_object().unwrap();
        for key in [
            "event_id",
            "timestamp_utc_ms",
            "session_id",
            "client_id",
            "upstream_host",
            "gate",
            "action",
            "findings",
            "latency_us",
        ] {
            assert!(obj.contains_key(key), "missing {key}");
        }
        assert_eq!(json["gate"], "system_prompt");
        assert_eq!(json["action"], "redacted");
        assert_eq!(json["findings"][0]["entity_type"], "IBAN");
        assert_eq!(json["findings"][0]["detector_stage"], "deterministic");
        assert_eq!(json["findings"][0]["placeholder_id"], "<IBAN_1>");
    }

    #[test]
    fn roundtrip() {
        let event = sample();
        let line = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<AuditEvent>(&line).unwrap(), event);
    }

    #[test]
    fn id_and_hash_validation() {
        assert!(EventId::new("").is_err());
        assert!(EventId::new("a b").is_err());
        assert!(HashPrefix::new("9F86D081").is_err(), "uppercase rejected");
        assert!(HashPrefix::new("9f86d0").is_err(), "too short");
        assert!(HashPrefix::new("zzzzzzzz").is_err());
        assert!(serde_json::from_str::<HashPrefix>("\"xyz\"").is_err());
    }
}
