//! Desktop tray lifecycle controller: Start, Pause (fail-closed unbind), Reload, and Status.

use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use localshield_audit::{JsonlAuditSink, read_verified_records};
use localshield_cli::args::{
    DEFAULT_ANTHROPIC_UPSTREAM, DEFAULT_BIND, DEFAULT_OPENAI_UPSTREAM, DEFAULT_PORT,
    DEFAULT_SESSION_ID,
};
use localshield_cli::config::{NerCliOverrides, load_from_with_ner};
use localshield_cli::default_audit_log_path;
use localshield_cli::start::validate_bind_addr;
use localshield_core::{AuditSink, Detector, Gate, ScanInput, SessionId};
use localshield_proxy::Proxy;
use localshield_vault::{FailClosedPipeline, InMemoryVault, PolicyPreset};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot, watch};
use tokio::task::JoinHandle;

use crate::audit_bridge::{
    AuditExportRequest, AuditExportResult, AuditVerifySummary, export_audit_log, verify_audit_log,
};
use crate::feed::{
    ActivityEvent, CounterSnapshot, DEFAULT_FEED_CAPACITY, FeedAuditSink, FeedState, TrayStatus,
};
use crate::policy_editor::{
    PolicyDraft, PolicySaveResult, PolicyScope, PolicyValidationResult, load_draft,
    resolve_scope_path, save_draft_to_path, validate_draft,
};
use crate::setup::{IntegrationReport, ShellKind, build_integration_report, write_env_script};

/// Configuration for [`DesktopController`].
#[derive(Debug, Clone)]
pub struct DesktopConfig {
    /// Loopback bind address (strictly `127.0.0.1`, Invariant 1).
    pub bind: String,
    /// Loopback TCP port (`0` selects an ephemeral OS port).
    pub port: u16,
    /// Fixed Anthropic Messages API origin (HTTPS or loopback HTTP mock).
    pub anthropic_upstream: String,
    /// Fixed OpenAI API origin (HTTPS or loopback HTTP mock).
    pub openai_upstream: String,
    /// Single-session vault identifier.
    pub session_id: String,
    /// Project directory used for `.localshield.toml` discovery and project-scope editing.
    pub project_dir: PathBuf,
    /// Optional explicit global policy path (isolated tests); `None` uses standard `~/.config/localshield/policy.toml`.
    pub global_policy_path: Option<PathBuf>,
    /// Append-only hash-chained JSONL audit log path.
    pub audit_log: PathBuf,
    /// Optional explicit preset override.
    pub preset_override: Option<PolicyPreset>,
    /// Stage 2 CPU ONNX NER overrides.
    pub ner_overrides: NerCliOverrides,
    /// Maximum events kept in the in-memory live activity feed ring buffer.
    pub feed_capacity: usize,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_owned(),
            port: DEFAULT_PORT,
            anthropic_upstream: DEFAULT_ANTHROPIC_UPSTREAM.to_owned(),
            openai_upstream: DEFAULT_OPENAI_UPSTREAM.to_owned(),
            session_id: DEFAULT_SESSION_ID.to_owned(),
            project_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            global_policy_path: None,
            audit_log: default_audit_log_path(),
            preset_override: None,
            ner_overrides: NerCliOverrides::default(),
            feed_capacity: DEFAULT_FEED_CAPACITY,
        }
    }
}

/// Complete plaintext-free status snapshot for the system tray icon and desktop dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayStateSnapshot {
    /// Traffic-light status (`active`, `blocked`, `paused`, `error`).
    pub status: TrayStatus,
    /// Active loopback URL (`http://127.0.0.1:<port>`), or `None` when paused/errored.
    pub bind_addr: Option<String>,
    /// Actual bound port when active, or configured target port when paused/errored.
    pub port: u16,
    /// Effective loaded policy preset, if available.
    pub preset: Option<PolicyPreset>,
    /// Whether Stage 2 CPU ONNX NER is active.
    pub ner_enabled: Option<bool>,
    /// Live plaintext-free event counters.
    pub counters: CounterSnapshot,
    /// Number of unacknowledged `blocked` events since last acknowledgement.
    pub unacknowledged_blocks: u64,
    /// Plaintext-free last error message when in [`TrayStatus::Error`].
    pub last_error: Option<String>,
    /// Display label for the audit log path (dictionary-masked when policy is loaded).
    pub audit_log_label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleState {
    Running,
    Paused,
    Error,
}

#[derive(Debug, Clone)]
struct StatusMeta {
    lifecycle: LifecycleState,
    bound_addr: Option<SocketAddr>,
    preset: Option<PolicyPreset>,
    ner_enabled: Option<bool>,
    last_error: Option<String>,
    audit_log_label: String,
}

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

struct RunningProxy {
    shutdown_tx: Option<oneshot::Sender<()>>,
    cancel_tx: watch::Sender<bool>,
    vault: Arc<InMemoryVault>,
    task: Option<JoinHandle<()>>,
    bound_addr: SocketAddr,
}

impl RunningProxy {
    fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    async fn stop(mut self) -> Result<(), String> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                // Hard-cancel any detached in-flight upstream requests or SSE streams
                // before aborting the server task so nothing can complete after `Paused`.
                let _ = self.cancel_tx.send(true);
                task.abort();
                let _ = task.await;
            }
        }
        let _ = self.cancel_tx.send(true);
        // Guarantee immediate RAM-vault zeroization even if a detached socket is still tearing down.
        self.vault
            .clear_all()
            .map_err(|_| "failed to clear ephemeral RAM vault during stop".to_owned())
    }
}

impl fmt::Debug for RunningProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningProxy")
            .field("bound_addr", &self.bound_addr)
            .finish_non_exhaustive()
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        // Dropping signals graceful shutdown, cancels in-flight handlers, and zeroizes RAM vault.
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.cancel_tx.send(true);
        let _ = self.vault.clear_all();
    }
}

struct ControllerInner {
    config: DesktopConfig,
    feed: Arc<FeedState>,
    status_tx: broadcast::Sender<TrayStateSnapshot>,
    meta: RwLock<StatusMeta>,
    runtime: AsyncMutex<Option<RunningProxy>>,
}

/// Thread-safe, cloneable controller backing the Tauri v2 desktop tray app and IPC commands.
#[derive(Clone)]
pub struct DesktopController {
    inner: Arc<ControllerInner>,
}

impl fmt::Debug for DesktopController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopController")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl DesktopController {
    /// Creates a new controller in [`TrayStatus::Paused`] (fail-closed: no listener bound yet).
    pub fn new(config: DesktopConfig) -> Self {
        let audit_label = config
            .audit_log
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "audit.jsonl".to_owned());
        let feed = Arc::new(FeedState::new(config.feed_capacity));
        let (status_tx, _) = broadcast::channel(64);
        let meta = StatusMeta {
            lifecycle: LifecycleState::Paused,
            bound_addr: None,
            preset: config.preset_override,
            ner_enabled: None,
            last_error: None,
            audit_log_label: audit_label,
        };
        Self {
            inner: Arc::new(ControllerInner {
                config,
                feed,
                status_tx,
                meta: RwLock::new(meta),
                runtime: AsyncMutex::new(None),
            }),
        }
    }

    /// Returns the current plaintext-free [`TrayStateSnapshot`].
    pub fn snapshot(&self) -> TrayStateSnapshot {
        snapshot_from_inner(&self.inner)
    }

    /// Returns up to `limit` most recent plaintext-free activity events (newest first).
    pub fn recent_events(&self, limit: usize) -> Vec<ActivityEvent> {
        self.inner.feed.recent(limit)
    }

    /// Subscribes to the live plaintext-free event broadcast stream.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ActivityEvent> {
        self.inner.feed.subscribe()
    }

    /// Subscribes to plaintext-free [`TrayStateSnapshot`] lifecycle notifications
    /// (including unexpected background server exits).
    pub fn subscribe_status(&self) -> broadcast::Receiver<TrayStateSnapshot> {
        self.inner.status_tx.subscribe()
    }

    /// Clears the unacknowledged block counter (transitions `Blocked` back to `Active` while running).
    pub fn acknowledge_blocks(&self) -> TrayStateSnapshot {
        self.inner.feed.acknowledge_blocks();
        let snap = self.snapshot();
        let _ = self.inner.status_tx.send(snap.clone());
        snap
    }

    /// Validates configuration, verifies the audit log hash chain, initializes a fresh RAM vault
    /// and multi-stage fail-closed pipeline, and binds strictly to `127.0.0.1:<port>`.
    ///
    /// On any failure, transitions to [`TrayStatus::Error`] without binding a listener.
    pub async fn start(&self) -> Result<TrayStateSnapshot, String> {
        let mut guard = self.inner.runtime.lock().await;
        if guard.as_ref().is_some_and(RunningProxy::is_finished) {
            // Reclaim a dead/exited server handle so recovery via `start()` works cleanly.
            let _ = guard.take();
        }
        if guard.is_some() {
            return Ok(self.snapshot());
        }
        match self.spawn_proxy().await {
            Ok((running, preset, ner_enabled, audit_label)) => {
                let bound = running.bound_addr;
                *guard = Some(running);
                self.update_meta(|m| {
                    m.lifecycle = LifecycleState::Running;
                    m.bound_addr = Some(bound);
                    m.preset = Some(preset);
                    m.ner_enabled = Some(ner_enabled);
                    m.last_error = None;
                    m.audit_log_label = audit_label;
                });
                Ok(self.snapshot())
            }
            Err(err) => {
                self.update_meta(|m| {
                    m.lifecycle = LifecycleState::Error;
                    m.bound_addr = None;
                    m.last_error = Some(err.clone());
                });
                Err(err)
            }
        }
    }

    /// Cleanly stops and unbinds the loopback proxy (fail-closed: zero uninspected passthrough)
    /// and drops the ephemeral RAM session vault.
    pub async fn pause(&self) -> TrayStateSnapshot {
        let mut guard = self.inner.runtime.lock().await;
        let stop_res = if let Some(running) = guard.take() {
            running.stop().await
        } else {
            Ok(())
        };
        match stop_res {
            Ok(()) => {
                self.update_meta(|m| {
                    m.lifecycle = LifecycleState::Paused;
                    m.bound_addr = None;
                    m.last_error = None;
                });
            }
            Err(err) => {
                self.update_meta(|m| {
                    m.lifecycle = LifecycleState::Error;
                    m.bound_addr = None;
                    m.last_error = Some(err);
                });
            }
        }
        self.snapshot()
    }

    /// Validates the current policy and audit log; if the proxy is active, cleanly stops the old
    /// instance (zeroizing its RAM vault) and restarts on `127.0.0.1` with the reloaded policy.
    ///
    /// If validation fails while the proxy is active, the existing valid proxy remains running
    /// untouched (fail-safe against broken edits) and an error is returned.
    pub async fn reload(&self) -> Result<TrayStateSnapshot, String> {
        let mut guard = self.inner.runtime.lock().await;

        // Pre-validate policy and bind address BEFORE stopping an active proxy.
        validate_bind_addr(&self.inner.config.bind)?;
        let loaded = load_from_with_ner(
            self.inner.config.global_policy_path.as_deref(),
            &self.inner.config.project_dir,
            self.inner.config.preset_override,
            &self.inner.config.ner_overrides,
        )?;
        let preset = loaded.preset;
        let ner_enabled = loaded.ner_enabled();
        let audit_label = mask_path_label(&loaded.dictionary, &self.inner.config.audit_log)?;
        drop(loaded);

        if let Some(running) = guard.take() {
            if let Err(err) = running.stop().await {
                self.update_meta(|m| {
                    m.lifecycle = LifecycleState::Error;
                    m.bound_addr = None;
                    m.last_error = Some(err.clone());
                });
                return Err(err);
            }
            match self.spawn_proxy().await {
                Ok((new_running, new_preset, new_ner, new_audit_label)) => {
                    let bound = new_running.bound_addr;
                    *guard = Some(new_running);
                    self.update_meta(|m| {
                        m.lifecycle = LifecycleState::Running;
                        m.bound_addr = Some(bound);
                        m.preset = Some(new_preset);
                        m.ner_enabled = Some(new_ner);
                        m.last_error = None;
                        m.audit_log_label = new_audit_label;
                    });
                    Ok(self.snapshot())
                }
                Err(err) => {
                    self.update_meta(|m| {
                        m.lifecycle = LifecycleState::Error;
                        m.bound_addr = None;
                        m.last_error = Some(err.clone());
                    });
                    Err(err)
                }
            }
        } else {
            self.update_meta(|m| {
                m.preset = Some(preset);
                m.ner_enabled = Some(ner_enabled);
                m.audit_log_label = audit_label;
                if m.lifecycle == LifecycleState::Error {
                    m.lifecycle = LifecycleState::Paused;
                    m.last_error = None;
                }
            });
            Ok(self.snapshot())
        }
    }

    /// Builds an offline client integration & `doctor` report for Claude Code, Codex, and Cursor.
    pub fn integration_report(&self) -> IntegrationReport {
        let snap = self.snapshot();
        let probe = snap.bind_addr.is_some();
        let mut report =
            build_integration_report(snap.port, Some(&self.inner.config.audit_log), probe);
        let raw_audit = self.inner.config.audit_log.display().to_string();
        if !raw_audit.is_empty() && raw_audit != snap.audit_log_label {
            for check in &mut report.doctor.checks {
                if check.message.contains(&raw_audit) {
                    check.message = check.message.replace(&raw_audit, &snap.audit_log_label);
                }
            }
        }
        report
    }

    /// Writes a loopback-only environment script with restricted (`0600`) permissions.
    pub fn write_env_script(&self, path: &std::path::Path, shell: ShellKind) -> Result<(), String> {
        let snap = self.snapshot();
        write_env_script(path, snap.port, shell)
    }

    /// Loads the editable policy draft for `scope` (`global` or `project`).
    pub fn load_policy_draft(&self, scope: PolicyScope) -> Result<PolicyDraft, String> {
        let path = resolve_scope_path(
            scope,
            self.inner.config.global_policy_path.as_deref(),
            &self.inner.config.project_dir,
        )?;
        load_draft(&path)
    }

    /// Validates a [`PolicyDraft`] without saving it to disk.
    pub fn validate_policy_draft(
        &self,
        draft: &PolicyDraft,
    ) -> Result<PolicyValidationResult, String> {
        validate_draft(draft)
    }

    /// Validates, atomically saves (`0600`) a [`PolicyDraft`] to `scope`, and optionally reloads
    /// the active proxy.
    ///
    /// Transactional safety: if the combined policy layers fail to load or reload fails, the
    /// previous file content is restored atomically and the existing active proxy stays untouched.
    pub async fn save_policy_draft(
        &self,
        scope: PolicyScope,
        draft: &PolicyDraft,
        reload_if_active: bool,
    ) -> Result<PolicySaveResult, String> {
        let path = resolve_scope_path(
            scope,
            self.inner.config.global_policy_path.as_deref(),
            &self.inner.config.project_dir,
        )?;
        let previous_bytes = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                return Err("cannot snapshot existing policy configuration before save".into());
            }
        };

        let validated = save_draft_to_path(&path, draft)?;

        // Verify the effective combined layers (global + project + NER) before committing.
        let combined_check = load_from_with_ner(
            self.inner.config.global_policy_path.as_deref(),
            &self.inner.config.project_dir,
            self.inner.config.preset_override,
            &self.inner.config.ner_overrides,
        );
        if let Err(err) = combined_check {
            return match rollback_policy_file(&path, previous_bytes.as_deref()) {
                Ok(()) => Err(format!(
                    "combined policy validation failed (reverted): {err}"
                )),
                Err(rb_err) => Err(format!(
                    "combined policy validation failed ({rb_err}): {err}"
                )),
            };
        }

        let was_running = self
            .inner
            .runtime
            .lock()
            .await
            .as_ref()
            .is_some_and(|r| !r.is_finished());
        let (reloaded, snapshot) = if reload_if_active && was_running {
            match self.reload().await {
                Ok(snap) => (true, snap),
                Err(err) => {
                    let rb_status = match rollback_policy_file(&path, previous_bytes.as_deref()) {
                        Ok(()) => match self.start().await {
                            Ok(_) => "policy reverted and previous proxy restored",
                            Err(_) => "policy reverted, but restarting previous proxy failed",
                        },
                        Err(_) => "policy rollback failed",
                    };
                    return Err(format!("proxy reload failed ({rb_status}): {err}"));
                }
            }
        } else {
            (false, self.snapshot())
        };
        Ok(PolicySaveResult {
            saved_scope: scope,
            dictionary_count: validated.dictionary_count,
            reloaded,
            snapshot,
        })
    }

    /// Verifies the full SHA-256 hash chain of the configured audit log.
    pub fn verify_audit(&self) -> Result<AuditVerifySummary, String> {
        verify_audit_log(&self.inner.config.audit_log)
    }

    /// Verifies the full SHA-256 hash chain and exports a compliance receipt (`json`/`csv`/`markdown`/`html`).
    pub fn export_audit(&self, request: &AuditExportRequest) -> Result<AuditExportResult, String> {
        export_audit_log(&self.inner.config.audit_log, request)
    }

    async fn spawn_proxy(&self) -> Result<(RunningProxy, PolicyPreset, bool, String), String> {
        let cfg = &self.inner.config;
        validate_bind_addr(&cfg.bind)?;

        let loaded = load_from_with_ner(
            cfg.global_policy_path.as_deref(),
            &cfg.project_dir,
            cfg.preset_override,
            &cfg.ner_overrides,
        )?;
        let preset = loaded.preset;
        let ner_enabled = loaded.ner_enabled();
        let audit_label = mask_path_label(&loaded.dictionary, &cfg.audit_log)?;
        let (detectors, policy) = loaded.detectors();

        let session_id = SessionId::new(cfg.session_id.clone())
            .map_err(|e| format!("invalid session id: {e}"))?;

        // Open & verify the complete hash chain before binding any socket (fail-closed).
        let jsonl = Arc::new(
            JsonlAuditSink::open(&cfg.audit_log).map_err(|e| format!("audit log error: {e}"))?,
        );
        if cfg.audit_log.exists() {
            let (_report, records) = read_verified_records(&cfg.audit_log)
                .map_err(|e| format!("audit log history verification failed: {e}"))?;
            self.inner.feed.seed_if_empty(&records);
        }
        let feed_sink: Arc<dyn AuditSink> =
            Arc::new(FeedAuditSink::new(jsonl, Arc::clone(&self.inner.feed)));

        let vault = Arc::new(InMemoryVault::new());
        let vault_trait: Arc<dyn localshield_core::SessionVault> = vault.clone();
        let pipeline = FailClosedPipeline::new(detectors, Arc::new(policy), vault_trait)
            .map_err(|e| format!("failed to initialize pipeline: {e}"))?
            .with_audit(feed_sink);

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let proxy = Proxy::with_pipeline(
            &cfg.anthropic_upstream,
            &cfg.openai_upstream,
            session_id,
            pipeline,
        )
        .map_err(|e| format!("invalid proxy configuration: {e}"))?
        .with_cancel(cancel_rx);

        let server = proxy
            .bind(cfg.port)
            .await
            .map_err(|e| format!("failed to bind 127.0.0.1:{}: {e}", cfg.port))?;
        let bound_addr = server
            .local_addr()
            .map_err(|e| format!("failed to read bound address: {e}"))?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let inner_weak = Arc::downgrade(&self.inner);
        let exit_vault = Arc::clone(&vault);
        let task = tokio::spawn(async move {
            let outcome = server
                .serve_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(err) = outcome {
                let _ = exit_vault.clear_all();
                if let Some(inner) = inner_weak.upgrade() {
                    if let Ok(mut meta) = inner.meta.write() {
                        meta.lifecycle = LifecycleState::Error;
                        meta.bound_addr = None;
                        meta.last_error = Some(format!("proxy server exited unexpectedly: {err}"));
                    }
                    let _ = inner.status_tx.send(snapshot_from_inner(&inner));
                }
            }
        });

        Ok((
            RunningProxy {
                shutdown_tx: Some(shutdown_tx),
                cancel_tx,
                vault,
                task: Some(task),
                bound_addr,
            },
            preset,
            ner_enabled,
            audit_label,
        ))
    }

    fn update_meta(&self, f: impl FnOnce(&mut StatusMeta)) {
        if let Ok(mut guard) = self.inner.meta.write() {
            f(&mut guard);
        }
        let _ = self.inner.status_tx.send(self.snapshot());
    }
}

fn snapshot_from_inner(inner: &ControllerInner) -> TrayStateSnapshot {
    let meta = match inner.meta.read() {
        Ok(g) => g.clone(),
        Err(_) => StatusMeta {
            lifecycle: LifecycleState::Error,
            bound_addr: None,
            preset: None,
            ner_enabled: None,
            last_error: Some("controller state lock poisoned".to_owned()),
            audit_log_label: "audit.jsonl".to_owned(),
        },
    };
    let unacknowledged_blocks = inner.feed.unacknowledged_blocks();
    let status = match meta.lifecycle {
        LifecycleState::Running => {
            if unacknowledged_blocks > 0 {
                TrayStatus::Blocked
            } else {
                TrayStatus::Active
            }
        }
        LifecycleState::Paused => TrayStatus::Paused,
        LifecycleState::Error => TrayStatus::Error,
    };
    let port = meta.bound_addr.map_or(inner.config.port, |a| a.port());
    TrayStateSnapshot {
        status,
        bind_addr: meta.bound_addr.map(|a| format!("http://{a}")),
        port,
        preset: meta.preset,
        ner_enabled: meta.ner_enabled,
        counters: inner.feed.counters(),
        unacknowledged_blocks,
        last_error: meta.last_error,
        audit_log_label: meta.audit_log_label,
    }
}

fn mask_path_label(
    dictionary: &localshield_detector::DictionaryDetector,
    path: &std::path::Path,
) -> Result<String, String> {
    let raw = path.to_string_lossy();
    let mut findings = dictionary
        .detect(&ScanInput::new(&raw, Gate::RagChunk))
        .map_err(|_| "cannot safely render path metadata")?;
    findings.sort_by_key(|f| f.span.start());
    let mut label = String::new();
    let mut end = 0;
    for finding in findings {
        if finding.span.start() >= end {
            label.push_str(&raw[end..finding.span.start()]);
            label.push_str("[redacted]");
        }
        end = end.max(finding.span.end());
    }
    label.push_str(&raw[end..]);
    Ok(label)
}

fn rollback_policy_file(
    path: &std::path::Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), String> {
    match previous_bytes {
        Some(bytes) => localshield_cli::audit_cmd::write_restricted_file(path, bytes)
            .map_err(|_| "rollback failed to restore previous policy file".to_owned()),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("rollback failed to remove newly created policy file".to_owned()),
        },
    }
}
