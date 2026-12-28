//! `localshield start` — loopback-only HTTP privacy proxy with live plaintext-free audit summary.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use localshield_audit::{JsonlAuditSink, format_utc_ms};
use localshield_core::{AuditAction, AuditError, AuditEvent, AuditSink, SessionId};
use localshield_proxy::{Proxy, Server};
use localshield_vault::{
    CredentialRef, CredentialStore, FailClosedPipeline, OsKeychain, PolicyPreset,
    UpstreamAuthConfig,
};

use crate::args::StartOptions;
use crate::config::NerCliOverrides;
use crate::default_audit_log_path;

/// Live plaintext-free event counters emitted while the proxy runs.
#[derive(Debug, Default)]
pub struct LiveCounters {
    /// Allowed events.
    pub allowed: AtomicU64,
    /// Redacted events.
    pub redacted: AtomicU64,
    /// Blocked events.
    pub blocked: AtomicU64,
    /// Rehydrated events.
    pub rehydrated: AtomicU64,
    /// Total findings recorded across all events.
    pub findings: AtomicU64,
}

impl LiveCounters {
    fn observe(&self, event: &AuditEvent) {
        match event.action {
            AuditAction::Allowed => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
            }
            AuditAction::Redacted => {
                self.redacted.fetch_add(1, Ordering::Relaxed);
            }
            AuditAction::Blocked => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
            }
            AuditAction::Rehydrated => {
                self.rehydrated.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count: u64 = event.findings.iter().map(|f| u64::from(f.count)).sum();
        self.findings.fetch_add(count, Ordering::Relaxed);
    }
}

/// [`AuditSink`] wrapper that persists to [`JsonlAuditSink`] first (fail-closed)
/// and then updates live counters and prints a plaintext-free summary line.
pub struct LiveAuditSink {
    inner: Arc<JsonlAuditSink>,
    counters: Arc<LiveCounters>,
    quiet: bool,
}

impl fmt::Debug for LiveAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveAuditSink")
            .field("quiet", &self.quiet)
            .finish_non_exhaustive()
    }
}

impl LiveAuditSink {
    /// Creates a live sink backed by `inner`.
    pub fn new(inner: Arc<JsonlAuditSink>, counters: Arc<LiveCounters>, quiet: bool) -> Self {
        Self {
            inner,
            counters,
            quiet,
        }
    }
}

impl AuditSink for LiveAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.record_guarded(event, &|| Ok(()))
    }

    fn record_guarded(
        &self,
        event: &AuditEvent,
        check: &dyn Fn() -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        // Persist first: any audit error must propagate and block the request (Invariant 2).
        self.inner.record_guarded(event, check)?;
        self.counters.observe(event);
        if !self.quiet {
            let findings = if event.findings.is_empty() {
                "-".to_owned()
            } else {
                event
                    .findings
                    .iter()
                    .map(|f| match &f.placeholder_id {
                        Some(ph) => format!("{}({}:{})", f.entity_type.tag(), f.count, ph),
                        None => format!("{}({})", f.entity_type.tag(), f.count),
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let action = match event.action {
                AuditAction::Allowed => "allowed",
                AuditAction::Redacted => "redacted",
                AuditAction::Blocked => "blocked",
                AuditAction::Rehydrated => "rehydrated",
            };
            let latency_ms = event.latency_us as f64 / 1_000.0;
            eprintln!(
                "[localshield] {} gate={} action={} findings={} latency={latency_ms:.2}ms",
                format_utc_ms(event.timestamp_utc_ms),
                event.gate,
                action,
                findings
            );
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), AuditError> {
        self.inner.flush()
    }
}

/// Bound proxy ready to serve, returned by [`start_bound`].
pub struct BoundProxy {
    /// Actual bound loopback socket address (including ephemeral port if requested).
    pub addr: SocketAddr,
    /// Effective policy preset.
    pub preset: PolicyPreset,
    /// Whether Stage 2 CPU ONNX NER is active.
    pub ner_enabled: bool,
    /// Server handle.
    pub server: Server,
    /// Live plaintext-free counters.
    pub counters: Arc<LiveCounters>,
    /// Audit log path in use.
    pub audit_path: PathBuf,
    audit_label: String,
    keychain_summary: Option<String>,
    pub(crate) resources: crate::shutdown::Resources,
    pub(crate) cancel_tx: tokio::sync::watch::Sender<bool>,
}

impl fmt::Debug for BoundProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundProxy")
            .field("addr", &self.addr)
            .field("preset", &self.preset)
            .field("ner_enabled", &self.ner_enabled)
            .finish_non_exhaustive()
    }
}

/// Validates `--bind`, enforcing Invariant 1 (`127.0.0.1` loopback-only).
pub fn validate_bind_addr(raw: &str) -> Result<Ipv4Addr, String> {
    let raw = raw.trim();
    let parsed: IpAddr = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.contains(':'))
        .unwrap_or(raw)
        .parse()
        .map_err(|_| "invalid --bind address (expected 127.0.0.1)".to_owned())?;
    match parsed {
        IpAddr::V4(v4) if v4 == Ipv4Addr::LOCALHOST => Ok(v4),
        addr if addr.is_loopback() => Err("unsupported loopback address (only 127.0.0.1 is supported)".into()),
        _ => Err(
            "refusing non-loopback bind address (Invariant 1: localshield binds strictly to 127.0.0.1)"
                .into(),
        ),
    }
}

/// Opens the hash-chained audit log, constructs the fail-closed pipeline and binds the proxy.
pub async fn start_bound(opts: &StartOptions) -> Result<BoundProxy, String> {
    start_bound_with_ner(opts, &NerCliOverrides::default()).await
}

/// Opens the hash-chained audit log, constructs the fail-closed pipeline (applying Stage 2 NER
/// CLI overrides) and binds the proxy.
pub async fn start_bound_with_ner(
    opts: &StartOptions,
    ner_cli: &NerCliOverrides,
) -> Result<BoundProxy, String> {
    start_bound_with_keychain(opts, ner_cli, Arc::new(OsKeychain::new())).await
}

/// Opens the hash-chained audit log, preflights any configured OS keychain credentials,
/// constructs the fail-closed pipeline and binds the proxy.
pub async fn start_bound_with_keychain(
    opts: &StartOptions,
    ner_cli: &NerCliOverrides,
    keychain: Arc<dyn CredentialStore>,
) -> Result<BoundProxy, String> {
    validate_bind_addr(&opts.bind)?;

    let upstream_auth = build_upstream_auth(opts)?;
    let keychain_summary = format_keychain_summary(&upstream_auth);
    if !upstream_auth.is_empty() {
        upstream_auth
            .preflight(keychain.as_ref())
            .map_err(|e| format!("keychain preflight failed: {e}"))?;
    }

    let cwd = std::env::current_dir().map_err(|_| "cannot resolve working directory")?;
    let mut loaded = crate::config::load_with_ner(&cwd, opts.preset, ner_cli)?;
    if let Some(secret_action) = opts.secret_action {
        loaded = loaded.with_secret_action(secret_action)?;
    }
    let preset = loaded.preset;
    let ner_enabled = loaded.ner_enabled();

    let session_id = SessionId::new(opts.session_id.clone())
        .map_err(|e| format!("invalid --session id: {e}"))?;

    let audit_path = opts
        .audit_log
        .clone()
        .unwrap_or_else(default_audit_log_path);
    let audit_label = loaded.path_label(&audit_path)?;
    let (detectors, policy) = loaded.detectors();
    let jsonl =
        Arc::new(JsonlAuditSink::open(&audit_path).map_err(|e| format!("audit log error: {e}"))?);
    let counters = Arc::new(LiveCounters::default());
    let live_sink: Arc<dyn AuditSink> =
        Arc::new(LiveAuditSink::new(jsonl, Arc::clone(&counters), opts.quiet));

    let mut resources = crate::shutdown::Resources::new(live_sink);
    let pipeline = FailClosedPipeline::new(detectors, Arc::new(policy), resources.vault.clone())
        .map_err(|e| format!("failed to initialize pipeline: {e}"))?
        .with_audit(resources.audit.clone());

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut proxy = Proxy::with_pipeline(
        &opts.anthropic_upstream,
        &opts.openai_upstream,
        session_id,
        pipeline,
    )
    .map_err(|e| format!("invalid proxy configuration: {e}"))?
    .with_cancel(cancel_rx);

    if !upstream_auth.is_empty() {
        proxy = proxy.with_upstream_auth(resources.cached(keychain)?, upstream_auth);
    }

    let server = proxy
        .bind(opts.port)
        .await
        .map_err(|e| format!("failed to bind 127.0.0.1:{}: {e}", opts.port))?;
    let addr = server
        .local_addr()
        .map_err(|e| format!("failed to read bound address: {e}"))?;

    Ok(BoundProxy {
        addr,
        preset,
        ner_enabled,
        server,
        counters,
        audit_path,
        audit_label,
        keychain_summary,
        resources,
        cancel_tx,
    })
}

fn build_upstream_auth(opts: &StartOptions) -> Result<UpstreamAuthConfig, String> {
    let anthropic = opts
        .anthropic_keychain
        .as_deref()
        .map(|raw| CredentialRef::parse(raw, &opts.keychain_service).map_err(|e| e.to_string()))
        .transpose()?;
    let openai = opts
        .openai_keychain
        .as_deref()
        .map(|raw| CredentialRef::parse(raw, &opts.keychain_service).map_err(|e| e.to_string()))
        .transpose()?;
    Ok(UpstreamAuthConfig { anthropic, openai })
}

fn format_keychain_summary(auth: &UpstreamAuthConfig) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ref c) = auth.anthropic {
        parts.push(format!("anthropic={c}"));
    }
    if let Some(ref c) = auth.openai {
        parts.push(format!("openai={c}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("{} (values redacted)", parts.join(", ")))
    }
}

/// Executes `localshield start` synchronously using a Tokio runtime.
pub fn execute(opts: StartOptions) -> ExitCode {
    execute_with_ner(opts, NerCliOverrides::default())
}

/// Executes `localshield start` synchronously with Stage 2 NER CLI overrides.
pub fn execute_with_ner(opts: StartOptions, ner_cli: NerCliOverrides) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("localshield: failed to start runtime: {e}");
            return ExitCode::from(2);
        }
    };

    runtime.block_on(async move {
        let Ok(shutdown) = crate::shutdown::signal() else {
            eprintln!("localshield: shutdown signal registration failed");
            return ExitCode::from(2);
        };
        let bound = match start_bound_with_ner(&opts, &ner_cli).await {
            Ok(b) => b,
            Err(msg) => {
                eprintln!("localshield: {msg}");
                return ExitCode::from(2);
            }
        };
        let port = bound.addr.port();
        if !opts.quiet {
            eprintln!(
                "localshield {} listening on http://{}",
                env!("CARGO_PKG_VERSION"),
                bound.addr
            );
            eprintln!("  preset    : {:?}", bound.preset);
            if let Some(action) = opts.secret_action {
                let mode = match action {
                    localshield_core::Action::RedactOneWay => "redact (one-way <TYPE_N>)",
                    localshield_core::Action::Block => "block (HTTP 422)",
                    _ => "custom",
                };
                eprintln!("  secrets   : {mode}");
            }
            eprintln!(
                "  stage2 ner: {}",
                if bound.ner_enabled {
                    "enabled (CPU ONNX)"
                } else {
                    "disabled (ultra-low-latency Stage-1-only)"
                }
            );
            eprintln!("  audit log : {}", bound.audit_label);
            if let Some(ref summary) = bound.keychain_summary {
                eprintln!("  keychain  : {summary}");
            }
            eprintln!("  Proxy only · Ctrl+C to stop · In another terminal:");
            eprintln!("  Quick env : eval \"$(localshield env --port {port})\"");
            eprintln!("  Claude    : export ANTHROPIC_BASE_URL=http://127.0.0.1:{port}");
            eprintln!("  OpenAI    : export OPENAI_BASE_URL=http://127.0.0.1:{port}/v1");
        }
        let cancel = bound.server.cancel_handle();
        let tracker = bound.server.in_flight_tracker();
        let result = bound
            .server
            .serve_with_graceful_shutdown(async move {
                shutdown.await;
                cancel.cancel();
                bound.cancel_tx.send_replace(true);
            })
            .await;
        tracker.wait_idle().await;
        let cleanup = bound.resources.close().map_err(std::io::Error::other);
        match result.and(cleanup) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("localshield: proxy server stopped with error: {e}");
                ExitCode::from(2)
            }
        }
    })
}
