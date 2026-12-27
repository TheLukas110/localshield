//! Typed JSON IPC contract bridging the Tauri v2 shell / WebView and [`DesktopController`].

use std::fmt;
use std::path::PathBuf;

use localshield_vault::PolicyPreset;
use serde::{Deserialize, Serialize};

use crate::audit_bridge::AuditExportRequest;
use crate::controller::DesktopController;
use crate::policy_editor::{PolicyDraft, PolicyScope};
use crate::setup::ShellKind;

/// Commands accepted from the desktop UI over Tauri v2 IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DesktopCommand {
    /// Returns the current [`crate::TrayStateSnapshot`].
    GetSnapshot,
    /// Starts the loopback proxy on `127.0.0.1`.
    StartProxy,
    /// Cleanly pauses (unbinds) the loopback proxy (fail-closed) and zeroizes the RAM vault.
    PauseProxy,
    /// Validates and reloads the policy configuration.
    ReloadProxy,
    /// Acknowledges recent block alerts (`Blocked` -> `Active` when running).
    AcknowledgeBlocks,
    /// Returns up to `limit` (default 100) newest plaintext-free activity feed items.
    GetActivityFeed {
        /// Optional maximum number of items to return.
        limit: Option<usize>,
    },
    /// Runs offline `doctor` and client readiness checks (Claude Code, Codex, Cursor).
    GetIntegrationReport,
    /// Writes a loopback-only environment script (`0600` on Unix) to `path`.
    WriteEnvScript {
        /// Destination script path.
        path: PathBuf,
        /// Target shell syntax (`posix_sh` or `power_shell`).
        shell: ShellKind,
    },
    /// Loads the editable policy draft for `scope`.
    LoadPolicyDraft {
        /// Target policy file (`global` or `project`).
        scope: PolicyScope,
    },
    /// Rebuilds preset-derived policy fields on `draft` for `preset` while preserving
    /// dictionary entries, NER settings, and independent user customizations.
    ApplyPolicyPreset {
        /// Current policy draft.
        draft: PolicyDraft,
        /// Newly selected built-in preset.
        preset: PolicyPreset,
    },
    /// Validates a policy draft without writing to disk.
    ValidatePolicyDraft {
        /// Policy draft to validate.
        draft: PolicyDraft,
    },
    /// Validates, atomically writes (`0600`), and optionally reloads a policy draft.
    SavePolicyDraft {
        /// Target policy file (`global` or `project`).
        scope: PolicyScope,
        /// Policy draft to persist.
        draft: PolicyDraft,
        /// Reload the active proxy immediately after saving.
        #[serde(default = "default_true")]
        reload_if_active: bool,
    },
    /// Returns current editable desktop settings (loopback port and explicit project directory).
    GetDesktopSettings,
    /// Updates loopback port and explicit project directory (persisted to `desktop.toml` if configured).
    UpdateDesktopSettings {
        /// Target loopback port (`1..=65535`).
        port: u16,
        /// Optional explicit project workspace directory (`None` clears project scope).
        #[serde(default)]
        project_dir: Option<PathBuf>,
        /// Restart an active proxy to apply the new settings immediately.
        #[serde(default = "default_true")]
        restart_if_active: bool,
    },
    /// Verifies the full SHA-256 hash chain of the audit log.
    VerifyAudit,
    /// Verifies the hash chain and exports a compliance receipt (`json`/`csv`/`markdown`/`html`).
    ExportAudit {
        /// Export format, filters, and optional managed-exports flag (`output_path` is rejected over IPC).
        request: AuditExportRequest,
    },
}

const fn default_true() -> bool {
    true
}

impl fmt::Debug for DesktopCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GetSnapshot => f.write_str("DesktopCommand::GetSnapshot"),
            Self::StartProxy => f.write_str("DesktopCommand::StartProxy"),
            Self::PauseProxy => f.write_str("DesktopCommand::PauseProxy"),
            Self::ReloadProxy => f.write_str("DesktopCommand::ReloadProxy"),
            Self::AcknowledgeBlocks => f.write_str("DesktopCommand::AcknowledgeBlocks"),
            Self::GetActivityFeed { limit } => f
                .debug_struct("DesktopCommand::GetActivityFeed")
                .field("limit", limit)
                .finish(),
            Self::GetIntegrationReport => f.write_str("DesktopCommand::GetIntegrationReport"),
            Self::WriteEnvScript { shell, .. } => f
                .debug_struct("DesktopCommand::WriteEnvScript")
                .field("shell", shell)
                .finish_non_exhaustive(),
            Self::LoadPolicyDraft { scope } => f
                .debug_struct("DesktopCommand::LoadPolicyDraft")
                .field("scope", scope)
                .finish(),
            Self::ApplyPolicyPreset { draft, preset } => f
                .debug_struct("DesktopCommand::ApplyPolicyPreset")
                .field("draft", draft)
                .field("preset", preset)
                .finish(),
            Self::ValidatePolicyDraft { draft } => f
                .debug_struct("DesktopCommand::ValidatePolicyDraft")
                .field("draft", draft)
                .finish(),
            Self::SavePolicyDraft {
                scope,
                draft,
                reload_if_active,
            } => f
                .debug_struct("DesktopCommand::SavePolicyDraft")
                .field("scope", scope)
                .field("draft", draft)
                .field("reload_if_active", reload_if_active)
                .finish(),
            Self::GetDesktopSettings => f.write_str("DesktopCommand::GetDesktopSettings"),
            Self::UpdateDesktopSettings {
                port,
                project_dir,
                restart_if_active,
            } => f
                .debug_struct("DesktopCommand::UpdateDesktopSettings")
                .field("port", port)
                .field("has_project_dir", &project_dir.is_some())
                .field("restart_if_active", restart_if_active)
                .finish(),
            Self::VerifyAudit => f.write_str("DesktopCommand::VerifyAudit"),
            Self::ExportAudit { request } => f
                .debug_struct("DesktopCommand::ExportAudit")
                .field("format", &request.format)
                .field("has_output_path", &request.output_path.is_some())
                .field("save_to_exports_dir", &request.save_to_exports_dir)
                .finish(),
        }
    }
}

/// Uniform JSON response envelope returned to the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopResponse {
    /// `true` if the command succeeded.
    pub ok: bool,
    /// Command payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// Plaintext-free diagnostic message on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DesktopResponse {
    fn ok_value<T: Serialize>(value: T) -> Self {
        match serde_json::to_value(value) {
            Ok(data) => Self {
                ok: true,
                data: Some(data),
                error: None,
            },
            Err(_) => Self::err("failed to serialize desktop response".to_owned()),
        }
    }

    fn err(message: String) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(message),
        }
    }
}

/// Dispatches a typed [`DesktopCommand`] against `controller`.
pub async fn dispatch(controller: &DesktopController, command: DesktopCommand) -> DesktopResponse {
    match command {
        DesktopCommand::GetSnapshot => DesktopResponse::ok_value(controller.snapshot()),
        DesktopCommand::StartProxy => match controller.start().await {
            Ok(snap) => DesktopResponse::ok_value(snap),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::PauseProxy => DesktopResponse::ok_value(controller.pause().await),
        DesktopCommand::ReloadProxy => match controller.reload().await {
            Ok(snap) => DesktopResponse::ok_value(snap),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::AcknowledgeBlocks => {
            DesktopResponse::ok_value(controller.acknowledge_blocks())
        }
        DesktopCommand::GetActivityFeed { limit } => {
            let events = controller.recent_events(limit.unwrap_or(100).min(1000));
            DesktopResponse::ok_value(events)
        }
        DesktopCommand::GetIntegrationReport => {
            DesktopResponse::ok_value(controller.integration_report())
        }
        DesktopCommand::WriteEnvScript { .. } => DesktopResponse::err(
            "arbitrary file write path is not permitted over desktop IPC; copy or download the script from the setup assistant"
                .to_owned(),
        ),
        DesktopCommand::GetDesktopSettings => match controller.get_settings() {
            Ok(settings) => DesktopResponse::ok_value(settings),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::UpdateDesktopSettings {
            port,
            project_dir,
            restart_if_active,
        } => match controller
            .update_settings(port, project_dir, restart_if_active)
            .await
        {
            Ok(res) => DesktopResponse::ok_value(res),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::LoadPolicyDraft { scope } => match controller.load_policy_draft(scope) {
            Ok(draft) => DesktopResponse::ok_value(draft),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::ApplyPolicyPreset { draft, preset } => {
            DesktopResponse::ok_value(controller.apply_policy_preset(draft, preset))
        }
        DesktopCommand::ValidatePolicyDraft { draft } => {
            match controller.validate_policy_draft(&draft) {
                Ok(res) => DesktopResponse::ok_value(res),
                Err(err) => DesktopResponse::err(err),
            }
        }
        DesktopCommand::SavePolicyDraft {
            scope,
            draft,
            reload_if_active,
        } => match controller
            .save_policy_draft(scope, &draft, reload_if_active)
            .await
        {
            Ok(res) => DesktopResponse::ok_value(res),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::VerifyAudit => match controller.verify_audit() {
            Ok(summary) => DesktopResponse::ok_value(summary),
            Err(err) => DesktopResponse::err(err),
        },
        DesktopCommand::ExportAudit { request } => {
            if request.output_path.is_some() {
                return DesktopResponse::err(
                    "arbitrary output_path is not permitted over desktop IPC".to_owned(),
                );
            }
            match controller.export_audit(&request) {
                Ok(res) => DesktopResponse::ok_value(res),
                Err(err) => DesktopResponse::err(err),
            }
        }
    }
}

/// Parses a JSON-encoded [`DesktopCommand`], executes it, and returns the JSON [`DesktopResponse`].
pub async fn dispatch_json(controller: &DesktopController, raw_json: &str) -> String {
    let response = match serde_json::from_str::<DesktopCommand>(raw_json) {
        Ok(cmd) => dispatch(controller, cmd).await,
        Err(_) => DesktopResponse::err("invalid desktop IPC command payload".to_owned()),
    };
    serde_json::to_string(&response)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"response serialization failure"}"#.to_owned())
}
