//! Pipeline-level error type with fail-closed HTTP mapping.

use std::borrow::Cow;
use std::fmt;

use crate::audit::AuditError;
use crate::detector::DetectorError;
use crate::entity::EntityType;
use crate::finding::RuleId;
use crate::gate::Gate;
use crate::policy::PolicyError;
use crate::vault::VaultError;

/// Pipeline stage, for diagnostics and timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipelineStage {
    /// Protocol parsing / payload extraction.
    Parse,
    /// Detection (Stage 1 / Stage 2).
    Detect,
    /// Policy evaluation.
    Policy,
    /// Vault access.
    Vault,
    /// Audit logging.
    Audit,
    /// Response rehydration.
    Rehydrate,
}

impl PipelineStage {
    /// Stable machine-readable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            PipelineStage::Parse => "parse",
            PipelineStage::Detect => "detect",
            PipelineStage::Policy => "policy",
            PipelineStage::Vault => "vault",
            PipelineStage::Audit => "audit",
            PipelineStage::Rehydrate => "rehydrate",
        }
    }
}

impl fmt::Display for PipelineStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every reason a request does **not** reach the upstream.
///
/// There is deliberately no variant meaning "forward unscanned": all errors are
/// terminal (Invariant 2, Strict Fail-Closed). Messages never contain plaintext.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShieldError {
    /// Policy decided [`crate::Action::Block`] for at least one finding.
    #[error("request blocked by policy at gate {gate} ({} finding type(s))", entity_types.len())]
    Blocked {
        /// Gate where the blocking finding occurred.
        gate: Gate,
        /// Blocking entity types (deduplicated, no plaintext).
        entity_types: Vec<EntityType>,
        /// Blocking rules.
        rule_ids: Vec<RuleId>,
    },
    /// The payload could not be parsed or rewritten safely.
    #[error("malformed payload at stage {stage}: {reason}")]
    Malformed {
        /// Stage that rejected the payload.
        stage: PipelineStage,
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// A stage exceeded its time budget.
    #[error("stage {stage} timed out after {timeout_ms} ms")]
    Timeout {
        /// Stage that timed out.
        stage: PipelineStage,
        /// Configured budget.
        timeout_ms: u64,
    },
    /// A stage panicked (caught at the task boundary).
    #[error("stage {stage} panicked")]
    Panicked {
        /// Stage that panicked.
        stage: PipelineStage,
    },
    /// Detector failure.
    #[error(transparent)]
    Detector(#[from] DetectorError),
    /// Policy failure.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// Vault failure.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// Audit failure.
    #[error(transparent)]
    Audit(#[from] AuditError),
}

impl ShieldError {
    /// HTTP status the proxy must return: `422` for policy blocks and malformed
    /// payloads (client-side cause), `503` for internal failures (fail-closed).
    pub const fn http_status(&self) -> u16 {
        match self {
            ShieldError::Blocked { .. } | ShieldError::Malformed { .. } => 422,
            ShieldError::Timeout { .. }
            | ShieldError::Panicked { .. }
            | ShieldError::Detector(_)
            | ShieldError::Policy(_)
            | ShieldError::Vault(_)
            | ShieldError::Audit(_) => 503,
        }
    }

    /// The stage this error originates from.
    pub const fn stage(&self) -> PipelineStage {
        match self {
            ShieldError::Blocked { .. } | ShieldError::Policy(_) => PipelineStage::Policy,
            ShieldError::Malformed { stage, .. }
            | ShieldError::Timeout { stage, .. }
            | ShieldError::Panicked { stage } => *stage,
            ShieldError::Detector(_) => PipelineStage::Detect,
            ShieldError::Vault(_) => PipelineStage::Vault,
            ShieldError::Audit(_) => PipelineStage::Audit,
        }
    }

    /// Stable machine-readable error code for API error bodies.
    pub const fn code(&self) -> &'static str {
        match self {
            ShieldError::Blocked { .. } => "localshield_blocked",
            ShieldError::Malformed { .. } => "localshield_malformed_payload",
            ShieldError::Timeout { .. } => "localshield_timeout",
            ShieldError::Panicked { .. } => "localshield_internal_panic",
            ShieldError::Detector(_) => "localshield_detector_failure",
            ShieldError::Policy(_) => "localshield_policy_failure",
            ShieldError::Vault(_) => "localshield_vault_failure",
            ShieldError::Audit(_) => "localshield_audit_failure",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mapping_is_fail_closed() {
        let blocked = ShieldError::Blocked {
            gate: Gate::SystemPrompt,
            entity_types: vec![EntityType::ApiKey],
            rule_ids: vec![RuleId::new("secret.anthropic_api_key").unwrap()],
        };
        assert_eq!(blocked.http_status(), 422);
        assert_eq!(blocked.stage(), PipelineStage::Policy);
        assert_eq!(
            blocked.to_string(),
            "request blocked by policy at gate system_prompt (1 finding type(s))"
        );

        let internal: Vec<ShieldError> = vec![
            ShieldError::Timeout {
                stage: PipelineStage::Detect,
                timeout_ms: 50,
            },
            ShieldError::Panicked {
                stage: PipelineStage::Rehydrate,
            },
            DetectorError::Unavailable {
                detector: "stage2.ner".into(),
                reason: "model checksum mismatch".into(),
            }
            .into(),
            PolicyError::Evaluation { reason: "x".into() }.into(),
            VaultError::Internal {
                reason: "poisoned lock".into(),
            }
            .into(),
            AuditError::Io {
                reason: "disk full".into(),
            }
            .into(),
        ];
        for err in internal {
            assert_eq!(err.http_status(), 503, "{err}");
            assert!(err.code().starts_with("localshield_"));
        }
    }
}
