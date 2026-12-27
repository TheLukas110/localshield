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
//! * [`keychain`] (work package **P4.2**): OS keychain integration (macOS Keychain,
//!   Windows Credential Manager, Linux Secret Service) plus deterministic headless-CI
//!   mocks and zeroizing TTL cache for upstream LLM API keys and MCP credentials.

pub mod keychain;
pub mod pipeline;
pub mod policy;
pub mod vault;

pub use keychain::{
    BackendHealth, CachingCredentialStore, CredentialRef, CredentialStore,
    DEFAULT_KEYCHAIN_SERVICE, InMemoryKeychain, KeychainBackendKind, KeychainError, KeychainFault,
    McpHttpAuthBinding, McpHttpAuthScheme, McpStdioEnvBinding, OsKeychain, UpstreamAuthConfig,
    resolve_stdio_env, validate_http_header_secret, validate_secret,
};
pub use pipeline::{
    FailClosedPipeline, PipelineOutcome, PipelineRequest, PreparedRedaction, RedactionRecord,
    StageBudgets, StageThreadHook, coalesce_nested_pii, guard_stage, guard_stage_with_budget,
    guard_stage_with_timeout, resolve_overlaps,
};
pub use policy::{
    PolicyConfig, PolicyPreset, RulePolicyEngine, default_tech_terms, is_non_public_ip,
};
pub use vault::{Clock, InMemoryVault, ManualClock, SystemClock, VaultConfig};
