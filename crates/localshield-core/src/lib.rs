//! # localshield-core
//!
//! Shared, dependency-light contract crate for all `localshield` components.
//! It defines **types and traits only** — no I/O, no async runtime, no detection logic.
//!
//! ## Pipeline contract
//!
//! ```text
//!  request ──► protocol adapter (proxy / mcp) ── splits payload into ScanInput per Gate
//!                 │
//!                 ├─► Detector::detect           → Vec<Finding>       (Err ⇒ fail-closed)
//!                 ├─► validate_findings          → contract check     (Err ⇒ fail-closed)
//!                 ├─► PolicyEngine::decide       → Action per finding (Err ⇒ fail-closed)
//!                 │     Block anywhere          ⇒ ShieldError::Blocked (whole request)
//!                 ├─► SessionVault::placeholder_for → <TYPE_N>        (Err ⇒ fail-closed)
//!                 └─► AuditSink::record          → AuditEvent         (Err ⇒ fail-closed)
//!  response ◄── streaming rehydrator ── SessionVault::resolve + Reversibility::permits
//! ```
//!
//! ## Invariants encoded in the type system
//!
//! * Plaintext is carried as [`SensitiveString`]: redacted `Debug`, **no** `Display`,
//!   **no** `Serialize`, zeroized on drop. It therefore cannot end up in an
//!   [`AuditEvent`] or a structured log by accident.
//! * Every error type maps to a blocking outcome via [`ShieldError::http_status`];
//!   there is no "continue unscanned" variant anywhere.
//! * Placeholders follow ADR-003 (`<TYPE_N>`) and are parsed/validated by
//!   [`Placeholder`] — the single source of truth for the placeholder grammar.

pub mod audit;
pub mod detector;
pub mod entity;
pub mod error;
pub mod finding;
pub mod gate;
pub mod placeholder;
pub mod policy;
pub mod sensitive;
pub mod span;
pub mod vault;

pub use audit::{
    AuditAction, AuditError, AuditEvent, AuditFinding, AuditSink, EventId, HashPrefix,
};
pub use detector::{
    ContentHint, Detector, DetectorError, ScalarKind, ScanInput, validate_findings,
};
pub use entity::{EntityCategory, EntityType};
pub use error::{PipelineStage, ShieldError};
pub use finding::{Confidence, DetectorStage, Finding, RuleId};
pub use gate::Gate;
pub use placeholder::{Placeholder, PlaceholderError, PlaceholderTag};
pub use policy::{Action, PolicyEngine, PolicyError, RehydrationTarget, Reversibility};
pub use sensitive::SensitiveString;
pub use span::{Span, SpanError};
pub use vault::{Registration, SessionId, SessionVault, VaultEntry, VaultError};

/// Error returned when a validated newtype (IDs, tags, …) is constructed from an invalid value.
///
/// The message only names the violated rule; it never echoes the rejected input,
/// because that input might be sensitive.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what}: {rule}")]
pub struct InvalidValue {
    /// Name of the type that rejected the value.
    pub what: &'static str,
    /// Human-readable description of the violated rule.
    pub rule: &'static str,
}

impl InvalidValue {
    pub(crate) const fn new(what: &'static str, rule: &'static str) -> Self {
        Self { what, rule }
    }
}
