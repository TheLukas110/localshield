//! Desktop tray lifecycle controller: Start, Pause (fail-closed unbind), Reload, and Status.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use localshield_audit::{JsonlAuditSink, read_verified_records};
use localshield_cli::args::{
    DEFAULT_ANTHROPIC_UPSTREAM, DEFAULT_BIND, DEFAULT_OPENAI_UPSTREAM, DEFAULT_PORT,
    DEFAULT_SESSION_ID,
};
use localshield_cli::config::{NerCliOverrides, default_global_policy_path, load_from_with_ner};
use localshield_cli::default_audit_log_path;
use localshield_cli::start::validate_bind_addr;
use localshield_core::{AuditSink, Detector, Gate, ScanInput, SessionId};
use localshield_proxy::{CancelHandle, InFlightTracker, Proxy};
use localshield_vault::{FailClosedPipeline, InMemoryVault, PolicyPreset};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot, watch};
use tokio::task::JoinHandle;

use crate::audit_bridge::{
    AuditExportRequest, AuditExportResult, AuditVerifySummary, export_audit_log, verify_audit_log,
};
use crate::feed::{
    ActivityEvent, AuditGate, CounterSnapshot, DEFAULT_FEED_CAPACITY, FeedAuditSink, FeedState,
    TrayStatus,
};
use crate::policy_editor::{
    PolicyDraft, PolicySaveResult, PolicyScope, PolicyValidationResult, load_draft,
    load_draft_with_inherited, resolve_scope_path, save_draft_to_path,
    validate_combined_layers_pre_write, validate_draft,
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
const SHUTDOWN_CANCEL_WAIT: Duration = Duration::from_secs(3);
const MAX_POLICY_SNAPSHOT_BYTES: u64 = 2 * 1024 * 1024;

struct RunningProxy {
    shutdown_tx: Option<oneshot::Sender<()>>,
    cancel_tx: watch::Sender<bool>,
    cancel_handle: CancelHandle,
    audit_gate: Arc<AuditGate>,
    tracker: Arc<InFlightTracker>,
    retiring: Arc<Mutex<Vec<Arc<InFlightTracker>>>>,
    vault: Arc<InMemoryVault>,
    task: Option<JoinHandle<()>>,
    bound_addr: SocketAddr,
}

impl RunningProxy {
    fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn record_retiring_if_active(&self) {
        if self.tracker.active_count() > 0 {
            if let Ok(mut guard) = self.retiring.lock() {
                if !guard.iter().any(|t| Arc::ptr_eq(t, &self.tracker)) {
                    guard.push(Arc::clone(&self.tracker));
                }
            }
        }
    }

    async fn stop(mut self) -> Result<(), String> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let mut cancel_deadline: Option<Instant> = None;
        let mut server_drained = true;
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                // Synchronously cancel `CancelHub` (waking every parked `CancelableTcpStream`
                // and setting the pipeline cancel flag), broadcast watch cancellation, and
                // close the generation audit gate before awaiting server + worker drain.
                self.cancel_handle.cancel();
                let _ = self.cancel_tx.send(true);
                self.audit_gate.close();
                let deadline = Instant::now() + SHUTDOWN_CANCEL_WAIT;
                cancel_deadline = Some(deadline);
                let remaining = deadline.saturating_duration_since(Instant::now());
                if tokio::time::timeout(remaining, &mut task).await.is_err() {
                    server_drained = false;
                    task.abort();
                    let _ = task.await;
                }
            }
        }
        self.cancel_handle.cancel();
        let _ = self.cancel_tx.send(true);
        self.audit_gate.close();

        // Wait until every request handler, SSE/JSON stream, and blocking/hard-timeout worker
        // has exited using the single cancellation deadline.
        let deadline = cancel_deadline.unwrap_or_else(|| Instant::now() + SHUTDOWN_CANCEL_WAIT);
        let remaining = deadline.saturating_duration_since(Instant::now());
        let workers_drained = if self.tracker.active_count() == 0 {
            true
        } else if remaining.is_zero() {
            false
        } else {
            tokio::time::timeout(remaining, self.tracker.wait_idle())
                .await
                .is_ok()
        };

        let vault_res = self
            .vault
            .close_and_clear()
            .map_err(|_| "failed to close and clear ephemeral RAM vault during stop".to_owned());

        if !workers_drained || !server_drained {
            self.record_retiring_if_active();
            return Err("in-flight proxy workers did not terminate within shutdown budget".into());
        }
        vault_res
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
        // Dropping signals graceful shutdown, synchronously cancels active connections and
        // pipeline checkpoints, closes the generation audit gate, seals/zeroizes RAM vault,
        // and retains any still-active tracker so a subsequent start cannot overlap audit writers.
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.cancel_handle.cancel();
        let _ = self.cancel_tx.send(true);
        self.audit_gate.close();
        let _ = self.vault.close_and_clear();
        self.record_retiring_if_active();
    }
}

struct ControllerInner {
    config: DesktopConfig,
    feed: Arc<FeedState>,
    status_tx: broadcast::Sender<TrayStateSnapshot>,
    meta: RwLock<StatusMeta>,
    retiring: Arc<Mutex<Vec<Arc<InFlightTracker>>>>,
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
                retiring: Arc::new(Mutex::new(Vec::new())),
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

    /// Resolves the effective global policy path (`DesktopConfig::global_policy_path`, or
    /// the standard `~/.config/localshield/policy.toml` path when `None`).
    fn effective_global_policy_path(&self) -> Option<PathBuf> {
        self.inner
            .config
            .global_policy_path
            .clone()
            .or_else(default_global_policy_path)
    }

    /// Prunes finished retiring generations and fails closed if any previous proxy generation
    /// still has active workers, preventing concurrent audit writers on the same log file.
    fn ensure_no_retiring_generations(&self) -> Result<(), String> {
        let mut retiring = self
            .inner
            .retiring
            .lock()
            .map_err(|_| "retiring generation registry lock poisoned".to_owned())?;
        retiring.retain(|tracker| tracker.active_count() > 0);
        if !retiring.is_empty() {
            return Err(
                "previous proxy generation still has active workers; refusing to open overlapping audit writer"
                    .to_owned(),
            );
        }
        Ok(())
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
        if let Err(err) = self.ensure_no_retiring_generations() {
            self.update_meta(|m| {
                m.lifecycle = LifecycleState::Error;
                m.bound_addr = None;
                m.last_error = Some(err.clone());
            });
            return Err(err);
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
        let global_path = self.effective_global_policy_path();
        let loaded = load_from_with_ner(
            global_path.as_deref(),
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
            if let Err(err) = self.ensure_no_retiring_generations() {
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
    ///
    /// For [`PolicyScope::Project`], uses the effective global policy file (if present) as the
    /// display baseline while keeping inherited settings non-explicit so saving a sparse project
    /// file preserves global configuration.
    pub fn load_policy_draft(&self, scope: PolicyScope) -> Result<PolicyDraft, String> {
        let global_path = self.effective_global_policy_path();
        let path = resolve_scope_path(
            scope,
            global_path.as_deref(),
            &self.inner.config.project_dir,
        )?;
        match scope {
            PolicyScope::Global => load_draft(&path),
            PolicyScope::Project => load_draft_with_inherited(&path, global_path.as_deref()),
        }
    }

    /// Rebuilds preset-derived defaults on `draft` for `preset` while preserving tenant
    /// dictionary entries, NER settings, and independent user overrides.
    pub fn apply_policy_preset(&self, mut draft: PolicyDraft, preset: PolicyPreset) -> PolicyDraft {
        draft.apply_preset(preset);
        draft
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
        let global_path = self.effective_global_policy_path();
        let path = resolve_scope_path(
            scope,
            global_path.as_deref(),
            &self.inner.config.project_dir,
        )?;
        // Validate aggregate global+project dictionary and policy layers BEFORE touching disk.
        validate_combined_layers_pre_write(
            scope,
            global_path.as_deref(),
            &self.inner.config.project_dir,
            draft,
        )?;
        let previous_bytes = read_bounded_policy_snapshot(&path)?;

        let validated = save_draft_to_path(&path, draft)?;

        // Verify the effective combined layers (global + project + NER) before committing.
        let combined_check = load_from_with_ner(
            global_path.as_deref(),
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
        let global_path = self.effective_global_policy_path();

        let loaded = load_from_with_ner(
            global_path.as_deref(),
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
        let audit_gate = Arc::new(AuditGate::new());
        let feed_sink: Arc<dyn AuditSink> = Arc::new(FeedAuditSink::new(
            jsonl,
            Arc::clone(&self.inner.feed),
            Arc::clone(&audit_gate),
        ));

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
        let tracker = server.in_flight_tracker();
        let cancel_handle = server.cancel_handle();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let inner_weak = Arc::downgrade(&self.inner);
        let exit_vault = Arc::clone(&vault);
        let exit_cancel = cancel_tx.clone();
        let exit_cancel_handle = cancel_handle.clone();
        let exit_audit_gate = Arc::clone(&audit_gate);
        let exit_tracker = Arc::clone(&tracker);
        let exit_retiring = Arc::clone(&self.inner.retiring);
        let task = tokio::spawn(async move {
            let outcome = server
                .serve_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(err) = outcome {
                exit_cancel_handle.cancel();
                let _ = exit_cancel.send(true);
                exit_audit_gate.close();
                let _ = exit_vault.close_and_clear();
                if exit_tracker.active_count() > 0 {
                    if let Ok(mut guard) = exit_retiring.lock() {
                        if !guard.iter().any(|t| Arc::ptr_eq(t, &exit_tracker)) {
                            guard.push(Arc::clone(&exit_tracker));
                        }
                    }
                }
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
                cancel_handle,
                audit_gate,
                tracker,
                retiring: Arc::clone(&self.inner.retiring),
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

fn read_bounded_policy_snapshot(path: &std::path::Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot inspect existing policy configuration before save".into()),
    }
    let meta = fs::metadata(path)
        .map_err(|_| "cannot inspect existing policy configuration before save")?;
    if !meta.is_file() || meta.len() > MAX_POLICY_SNAPSHOT_BYTES {
        return Err(
            "existing policy file must be a regular file within the 2 MiB size limit".into(),
        );
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| "cannot open existing policy configuration before save")?
        .take(MAX_POLICY_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot snapshot existing policy configuration before save")?;
    if bytes.len() as u64 > MAX_POLICY_SNAPSHOT_BYTES {
        return Err("existing policy file exceeds 2 MiB size limit".into());
    }
    Ok(Some(bytes))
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

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::{AuditAction, AuditEvent, EventId};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_unit_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "localshield-ctrl-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn effective_global_policy_path_uses_default_when_config_is_none() {
        let dir = temp_unit_dir("default-global");
        let cfg = DesktopConfig {
            project_dir: dir.clone(),
            global_policy_path: None,
            audit_log: dir.join("audit.jsonl"),
            ..DesktopConfig::default()
        };
        let ctrl = DesktopController::new(cfg);
        assert_eq!(
            ctrl.effective_global_policy_path(),
            default_global_policy_path()
        );

        let explicit = dir.join("custom-global.toml");
        let cfg_explicit = DesktopConfig {
            project_dir: dir.clone(),
            global_policy_path: Some(explicit.clone()),
            audit_log: dir.join("audit.jsonl"),
            ..DesktopConfig::default()
        };
        let ctrl_explicit = DesktopController::new(cfg_explicit);
        assert_eq!(ctrl_explicit.effective_global_policy_path(), Some(explicit));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn feed_audit_sink_closed_generation_refuses_record_and_flush() {
        let dir = temp_unit_dir("closed-sink");
        let audit_path = dir.join("audit.jsonl");
        let jsonl = Arc::new(JsonlAuditSink::open(&audit_path).unwrap());
        let feed = Arc::new(FeedState::new(32));
        let gate = Arc::new(AuditGate::new());
        let sink = FeedAuditSink::new(jsonl, Arc::clone(&feed), Arc::clone(&gate));

        gate.close();
        let event = AuditEvent {
            event_id: EventId::new("evt-closed-1").unwrap(),
            timestamp_utc_ms: 1_700_000_000_000,
            session_id: SessionId::new("sess-closed").unwrap(),
            client_id: None,
            upstream_host: None,
            gate: Gate::UserPrompt,
            action: AuditAction::Redacted,
            findings: Vec::new(),
            latency_us: 10,
        };
        assert!(sink.record(&event).is_err());
        assert!(sink.flush().is_err());
        assert_eq!(feed.counters().redacted, 0);
        assert!(feed.recent(10).is_empty());
        let records = read_verified_records(&audit_path).unwrap().1;
        assert!(records.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn start_refuses_overlapping_generation_while_retiring_tracker_is_active() {
        let dir = temp_unit_dir("retiring-tracker");
        let cfg = DesktopConfig {
            bind: DEFAULT_BIND.to_owned(),
            port: 0,
            anthropic_upstream: "http://127.0.0.1:9".to_owned(),
            openai_upstream: "http://127.0.0.1:9".to_owned(),
            session_id: "sess-retiring".to_owned(),
            project_dir: dir.clone(),
            global_policy_path: Some(dir.join("global.toml")),
            audit_log: dir.join("audit.jsonl"),
            preset_override: None,
            ner_overrides: NerCliOverrides {
                enabled: Some(false),
                ..NerCliOverrides::default()
            },
            feed_capacity: 64,
        };
        let ctrl = DesktopController::new(cfg);

        // Simulate a timed-out previous proxy generation whose blocking worker is still running.
        let retiring_tracker = Arc::new(InFlightTracker::new());
        let guard = retiring_tracker.enter();
        ctrl.inner
            .retiring
            .lock()
            .unwrap()
            .push(Arc::clone(&retiring_tracker));

        let err = ctrl
            .start()
            .await
            .expect_err("must refuse overlapping audit writer while previous generation is active");
        assert!(
            err.contains("overlapping audit writer"),
            "unexpected: {err}"
        );
        assert_eq!(ctrl.snapshot().status, TrayStatus::Error);

        // Once the retiring worker finishes and drops its guard, start() succeeds cleanly.
        drop(guard);
        let started = ctrl
            .start()
            .await
            .expect("start should succeed after retiring workers exit");
        assert_eq!(started.status, TrayStatus::Active);
        let _ = ctrl.pause().await;

        let _ = fs::remove_dir_all(&dir);
    }
}
