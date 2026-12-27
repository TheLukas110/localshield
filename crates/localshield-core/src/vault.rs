//! The [`SessionVault`] trait: RAM-only mapping plaintext ↔ placeholder.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::InvalidValue;
use crate::entity::EntityType;
use crate::placeholder::{Placeholder, PlaceholderTag};
use crate::policy::{RehydrationTarget, Reversibility};
use crate::sensitive::SensitiveString;

/// Identifier of a vault session (per header, workspace id or proxy instance).
///
/// 1..=128 printable ASCII bytes without whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

impl SessionId {
    /// Validates and wraps a session id.
    pub fn new(id: impl Into<String>) -> Result<Self, InvalidValue> {
        let id = id.into();
        if !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(id))
        } else {
            Err(InvalidValue::new(
                "session id",
                "expected 1..=128 printable ASCII bytes without whitespace",
            ))
        }
    }

    /// The id as string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SessionId {
    type Error = InvalidValue;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SessionId> for String {
    fn from(id: SessionId) -> Self {
        id.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Request to register a value in the vault. `Debug` is redacted.
#[derive(Clone, Copy)]
pub struct Registration<'a> {
    /// Entity type; determines the placeholder tag.
    pub entity_type: &'a EntityType,
    /// Canonical form (vault key, from [`crate::Finding::normalized`]).
    pub normalized: &'a str,
    /// Exact surface form as it appeared in the input; this is what rehydration restores.
    pub surface: &'a str,
    /// Requested reversibility.
    pub reversibility: Reversibility,
}

impl fmt::Debug for Registration<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registration")
            .field("entity_type", self.entity_type)
            .field(
                "normalized",
                &format_args!("<redacted, {} bytes>", self.normalized.len()),
            )
            .field(
                "surface",
                &format_args!("<redacted, {} bytes>", self.surface.len()),
            )
            .field("reversibility", &self.reversibility)
            .finish()
    }
}

/// A resolved vault entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntry {
    /// Entity type of the stored value.
    pub entity_type: EntityType,
    /// Surface form of the first registration (restored on rehydration).
    pub original: SensitiveString,
    /// Effective reversibility (strictest ever requested for this key).
    pub reversibility: Reversibility,
}

impl VaultEntry {
    /// Returns the plaintext if it may be inserted into `target`, otherwise `None`
    /// (the placeholder then stays in the output).
    pub fn rehydrate_for(&self, target: RehydrationTarget) -> Option<&str> {
        self.reversibility
            .permits(target)
            .then(|| self.original.expose())
    }
}

/// Vault failure. Always fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// No more indices available for a tag in this session.
    #[error("placeholder index space exhausted for tag {tag}")]
    IndexExhausted {
        /// Affected tag.
        tag: PlaceholderTag,
    },
    /// Configured memory / entry limits reached.
    #[error("vault capacity exceeded: {reason}")]
    CapacityExceeded {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// Internal error (e.g. poisoned lock).
    #[error("vault internal error: {reason}")]
    Internal {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
}

/// Session-scoped, RAM-only mapping between plaintext and `<TYPE_N>` placeholders.
///
/// Contract (Invariants 5 & 7, ADR-003):
/// * **Deterministic:** within a session, the same `(entity_type, normalized)` key
///   always yields the same placeholder (prompt-cache stability).
/// * **Indices** are 1-based, counted per tag and session, and skip every index
///   previously passed to [`SessionVault::reserve`].
/// * **Strictest wins:** if a key is registered again with a stricter
///   [`Reversibility`], the entry is upgraded (never downgraded).
/// * **Collision protection:** [`SessionVault::resolve`] returns `Some` only for
///   placeholders this vault issued — never for reserved or foreign ones.
/// * **RAM-only:** no persistence; [`SessionVault::end_session`] and `Drop` zeroize
///   all plaintext (guaranteed by storing it as [`SensitiveString`]).
/// * Any `Err` ⇒ the caller must block (fail-closed).
pub trait SessionVault: Send + Sync {
    /// Returns the (possibly newly assigned) placeholder for a value.
    fn placeholder_for(
        &self,
        session: &SessionId,
        registration: &Registration<'_>,
    ) -> Result<Placeholder, VaultError>;

    /// Like [`Self::placeholder_for`], but also checks cancellation before writing.
    /// Implementations that wait for a lock should check again under that lock.
    /// The callback must be nonblocking and must not re-enter the vault.
    fn placeholder_for_guarded(
        &self,
        session: &SessionId,
        registration: &Registration<'_>,
        check: &dyn Fn() -> Result<(), VaultError>,
    ) -> Result<Placeholder, VaultError> {
        check()?;
        self.placeholder_for(session, registration)
    }

    /// Marks a placeholder-shaped string found in the *original* input as taken, so
    /// the vault never issues it (ADR-003 collision protection).
    fn reserve(&self, session: &SessionId, placeholder: &Placeholder) -> Result<(), VaultError>;

    /// Like [`Self::reserve`], with the same cancellation contract as
    /// [`Self::placeholder_for_guarded`].
    fn reserve_guarded(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
        check: &dyn Fn() -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        check()?;
        self.reserve(session, placeholder)
    }

    /// Looks up a placeholder issued by this vault.
    fn resolve(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
    ) -> Result<Option<VaultEntry>, VaultError>;

    /// Drops and zeroizes all entries of a session.
    fn end_session(&self, session: &SessionId) -> Result<(), VaultError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_validation() {
        assert!(SessionId::new("claude-code:ws-42").is_ok());
        assert!(SessionId::new("").is_err());
        assert!(SessionId::new("has space").is_err());
        assert!(SessionId::new("ümlaut").is_err());
        assert!(SessionId::new("x".repeat(129)).is_err());
    }

    #[test]
    fn registration_debug_is_redacted() {
        let r = Registration {
            entity_type: &EntityType::Iban,
            normalized: "DE89370400440532013000",
            surface: "DE89 3704 0044 0532 0130 00",
            reversibility: Reversibility::Reversible,
        };
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("DE89"), "{dbg}");
        assert!(!dbg.contains("3704"), "{dbg}");
    }

    #[test]
    fn entry_respects_rehydration_target() {
        let entry = VaultEntry {
            entity_type: EntityType::ApiKey,
            original: SensitiveString::from("sk-ant-FAKE"),
            reversibility: Reversibility::OneWay,
        };
        assert_eq!(entry.rehydrate_for(RehydrationTarget::ChatText), None);
        assert_eq!(
            entry.rehydrate_for(RehydrationTarget::ApprovedLocalTool),
            Some("sk-ant-FAKE")
        );
    }
}
