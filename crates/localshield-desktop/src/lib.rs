//! # localshield-desktop
//!
//! Work package **P3.1a**: headless desktop tray backend, traffic-light status controller,
//! plaintext-free live activity feed, one-click client integration assistant (Claude Code,
//! OpenAI Codex, Cursor), fail-closed visual policy & tenant dictionary editor, and
//! hash-chain-verified compliance audit export.
//!
//! ## Security invariants enforced here
//! 1. **Loopback-only (`127.0.0.1`):** every proxy bind and generated setup snippet enforces
//!    IPv4 loopback (`127.0.0.1`), rejecting `0.0.0.0` or external bind addresses.
//! 2. **Fail-closed lifecycle:** pausing the tray cleanly shuts down and unbinds the loopback
//!    listener (zero silent passthrough) and drops the ephemeral RAM session vault. Startup,
//!    policy validation, audit verification, or runtime failures transition to
//!    [`TrayStatus::Error`] without forwarding traffic.
//! 3. **All 5 data gates:** uses the exact unified multi-stage pipeline
//!    (`Stage 1 -> Dictionary -> Stage 2 CPU ONNX NER`) with no gate-skip option.
//! 4. **Zero plaintext leak:** [`ActivityEvent`], [`TrayStateSnapshot`], [`IntegrationReport`],
//!    and error diagnostics never contain raw secrets, PII, API keys, or dictionary terms.
//! 5. **RAM-only ephemeral vault:** a fresh [`localshield_vault::InMemoryVault`] is created per
//!    active run and zeroized on pause, reload, or drop.

pub mod audit_bridge;
pub mod controller;
pub mod feed;
pub mod ipc;
pub mod policy_editor;
pub mod settings;
pub mod setup;

pub use audit_bridge::{
    AuditExportRequest, AuditExportResult, AuditVerifySummary, export_audit_log, verify_audit_log,
};
pub use controller::{DesktopConfig, DesktopController, TrayStateSnapshot};
pub use feed::{ActivityEvent, ActivityFinding, CounterSnapshot, FeedAuditSink, TrayStatus};
pub use ipc::{DesktopCommand, DesktopResponse, dispatch, dispatch_json};
pub use policy_editor::{
    NerEditorSettings, PolicyDraft, PolicySaveResult, PolicyScope, PolicyValidationResult,
};
pub use settings::{
    DesktopSettingsSnapshot, DesktopSettingsUpdateResult, LoadedDesktopSettings,
    PersistedDesktopSettings, load_desktop_settings, load_desktop_settings_for_startup,
    save_desktop_settings, validate_project_dir,
};
pub use setup::{
    ClientIntegration, ClientKind, IntegrationReport, ShellKind, build_integration_report,
    render_env_script, write_env_script,
};
