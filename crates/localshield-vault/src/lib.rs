//! # localshield-vault
//!
//! Work package **P1.2**: RAM-only session vault, deterministic fail-closed policy
//! engine, and fail-closed pipeline stage wrappers.
//!
//! * [`InMemoryVault`] implements [`localshield_core::SessionVault`]: thread-safe,
//!   RAM-only, deterministic `(EntityType, normalized) <-> <TYPE_N>` mapping with
//!   idle TTL, memory bounds, collision protection and zeroize-on-drop.
//! * [`RulePolicyEngine`] implements [`localshield_core::PolicyEngine`]: per-rule,
//!   per-gate and per-entity actions (`BLOCK`, `REDACT_REVERSIBLE`, `REDACT_ONEWAY`,
//!   `ALLOW`), private/documentation IP allowlist, Stage 2 NER tech-term allowlist,
//!   and built-in DACH presets.
//! * [`FailClosedPipeline`], [`guard_stage`], [`guard_stage_with_budget`],
//!   [`guard_stage_with_timeout`] and [`resolve_overlaps`] enforce strict fail-closed
//!   execution across every pipeline stage (Invariant 2).

pub mod pipeline;
pub mod policy;
pub mod vault;

pub use pipeline::{
    FailClosedPipeline, PipelineOutcome, PipelineRequest, RedactionRecord, StageBudgets,
    StageThreadHook, guard_stage, guard_stage_with_budget, guard_stage_with_timeout,
    resolve_overlaps,
};
pub use policy::{
    PolicyConfig, PolicyPreset, RulePolicyEngine, default_tech_terms, is_non_public_ip,
};
pub use vault::{Clock, InMemoryVault, ManualClock, SystemClock, VaultConfig};
