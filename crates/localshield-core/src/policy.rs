//! Policy actions, reversibility and the [`PolicyEngine`] trait.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::finding::Finding;
use crate::gate::Gate;

/// What to do with a finding.
///
/// Ordered by strictness (`Allow < RedactReversible < RedactOneWay < Block`), so
/// `a.max(b)` yields the stricter action. Serialized in policy files as
/// `ALLOW`, `REDACT_REVERSIBLE`, `REDACT_ONEWAY`, `BLOCK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Action {
    /// Pass through unchanged (explicit allowlist).
    #[serde(rename = "ALLOW")]
    Allow,
    /// Replace by `<TYPE_N>`; rehydrate on the way back.
    #[serde(rename = "REDACT_REVERSIBLE")]
    RedactReversible,
    /// Replace by `<TYPE_N>`; never rehydrate into free text.
    #[serde(rename = "REDACT_ONEWAY")]
    RedactOneWay,
    /// Abort the whole request (fail-closed).
    #[serde(rename = "BLOCK")]
    Block,
}

impl Action {
    /// Vault reversibility for redacting actions; `None` for `Allow` / `Block`.
    pub const fn reversibility(self) -> Option<Reversibility> {
        match self {
            Action::RedactReversible => Some(Reversibility::Reversible),
            Action::RedactOneWay => Some(Reversibility::OneWay),
            Action::Allow | Action::Block => None,
        }
    }

    /// The stricter of two actions.
    pub fn strictest(self, other: Action) -> Action {
        self.max(other)
    }
}

/// Whether a vault entry may be restored on the response path.
///
/// Ordered by strictness (`Reversible < OneWay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    /// May be rehydrated everywhere.
    Reversible,
    /// Only rehydrated into explicitly approved local tool calls.
    OneWay,
}

/// Where a rehydrated value would be inserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RehydrationTarget {
    /// Free assistant text shown to the user / agent.
    ChatText,
    /// Tool-call arguments emitted by the model (`tool_use.input`, `function.arguments`).
    ToolArguments,
    /// A local tool call that policy explicitly approved for one-way secrets.
    ApprovedLocalTool,
}

impl Reversibility {
    /// Whether a value with this reversibility may be inserted into `target`.
    pub const fn permits(self, target: RehydrationTarget) -> bool {
        match self {
            Reversibility::Reversible => true,
            Reversibility::OneWay => matches!(target, RehydrationTarget::ApprovedLocalTool),
        }
    }
}

/// Error raised while evaluating policy. Always fail-closed.
///
/// `reason` must never contain scanned plaintext.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Policy configuration is invalid or could not be loaded.
    #[error("invalid policy configuration: {reason}")]
    InvalidConfig {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// Evaluation failed for a concrete finding.
    #[error("policy evaluation failed: {reason}")]
    Evaluation {
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
}

/// Decides the [`Action`] for each finding.
///
/// Contract:
/// * Pure and deterministic for a fixed configuration (same input ⇒ same action).
/// * Allowlists (e.g. RFC1918 / documentation IPs, tech-term allowlist) are applied here.
/// * If any finding of a request yields [`Action::Block`], the caller must abort the
///   whole request with [`crate::ShieldError::Blocked`].
/// * `Err` ⇒ the caller must block (fail-closed); never fall back to `Allow`.
pub trait PolicyEngine: Send + Sync {
    /// Returns the action for `finding` observed at `gate`.
    fn decide(&self, finding: &Finding, gate: Gate) -> Result<Action, PolicyError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictness_order() {
        assert_eq!(Action::Allow.strictest(Action::Block), Action::Block);
        assert_eq!(
            Action::RedactReversible.strictest(Action::RedactOneWay),
            Action::RedactOneWay
        );
        assert!(Reversibility::OneWay > Reversibility::Reversible);
    }

    #[test]
    fn serde_names_match_policy_spec() {
        let pairs = [
            (Action::Allow, "\"ALLOW\""),
            (Action::RedactReversible, "\"REDACT_REVERSIBLE\""),
            (Action::RedactOneWay, "\"REDACT_ONEWAY\""),
            (Action::Block, "\"BLOCK\""),
        ];
        for (action, json) in pairs {
            assert_eq!(serde_json::to_string(&action).unwrap(), json);
            assert_eq!(serde_json::from_str::<Action>(json).unwrap(), action);
        }
    }

    #[test]
    fn one_way_never_reaches_chat_text() {
        use RehydrationTarget::*;
        assert!(!Reversibility::OneWay.permits(ChatText));
        assert!(!Reversibility::OneWay.permits(ToolArguments));
        assert!(Reversibility::OneWay.permits(ApprovedLocalTool));
        for t in [ChatText, ToolArguments, ApprovedLocalTool] {
            assert!(Reversibility::Reversible.permits(t));
        }
    }

    #[test]
    fn reversibility_mapping() {
        assert_eq!(Action::Allow.reversibility(), None);
        assert_eq!(Action::Block.reversibility(), None);
        assert_eq!(
            Action::RedactReversible.reversibility(),
            Some(Reversibility::Reversible)
        );
        assert_eq!(
            Action::RedactOneWay.reversibility(),
            Some(Reversibility::OneWay)
        );
    }
}
