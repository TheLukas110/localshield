//! MCP CLI entry points. Never print child arguments, endpoint URLs or protocol payloads.
use crate::config::NerCliOverrides;
use crate::start::{LiveAuditSink, LiveCounters};
use localshield_audit::JsonlAuditSink;
use localshield_vault::{
    CredentialRef, CredentialStore, FailClosedPipeline, McpHttpAuthBinding, McpHttpAuthScheme,
    McpStdioEnvBinding, OsKeychain, PolicyPreset,
};
use std::{ffi::OsString, fmt, path::PathBuf, process::ExitCode, sync::Arc};

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Mode {
    Stdio(Vec<OsString>),
    Http { upstream: String, port: u16 },
}

#[derive(Clone, PartialEq, Eq)]
pub struct Options {
    pub(crate) mode: Mode,
    pub(crate) preset: Option<PolicyPreset>,
    pub(crate) audit_log: Option<PathBuf>,
    pub(crate) quiet: bool,
    pub(crate) ner: NerCliOverrides,
    pub(crate) keychain_service: String,
    pub(crate) stdio_keychain_env: Vec<String>,
    pub(crate) http_auth_keychain: Option<String>,
    pub(crate) http_auth_header: Option<String>,
    pub(crate) http_auth_raw: bool,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpOptions")
            .field("preset", &self.preset)
            .finish_non_exhaustive()
    }
}

async fn run(opts: Options) -> Result<(), &'static str> {
    run_with_store(opts, Arc::new(OsKeychain::new())).await
}

async fn run_with_store(
    opts: Options,
    store: Arc<dyn CredentialStore>,
) -> Result<(), &'static str> {
    let shutdown = crate::shutdown::signal().map_err(|_| "MCP signal registration failed")?;
    let cwd = std::env::current_dir().map_err(|_| "cannot resolve working directory")?;
    let (detectors, policy) = crate::config::load_with_ner(&cwd, opts.preset, &opts.ner)
        .map_err(|_| "invalid MCP policy configuration")?
        .detectors();
    let path = opts.audit_log.unwrap_or_else(|| {
        crate::default_audit_log_path().with_file_name(format!(
            "mcp-{}-{}.jsonl",
            std::process::id(),
            crate::now_utc_ms()
        ))
    });
    let log = JsonlAuditSink::open(path).map_err(|_| "MCP audit log unavailable")?;
    let sink = Arc::new(LiveAuditSink::new(
        Arc::new(log),
        Arc::new(LiveCounters::default()),
        opts.quiet,
    ));
    let mut resources = crate::shutdown::Resources::new(sink);
    let pipeline = FailClosedPipeline::new(detectors, Arc::new(policy), resources.vault.clone())
        .map_err(|_| "MCP pipeline unavailable")?
        .with_cancel_flag(resources.cancelled.clone())
        .with_audit(resources.audit.clone());
    let result = match opts.mode {
        Mode::Stdio(command) => {
            let mut bindings = Vec::with_capacity(opts.stdio_keychain_env.len());
            for spec in &opts.stdio_keychain_env {
                let binding = McpStdioEnvBinding::parse(spec, &opts.keychain_service)
                    .map_err(|_| "invalid MCP keychain env binding")?;
                bindings.push(binding);
            }
            localshield_mcp::wrap_with_shutdown(
                &command,
                pipeline,
                &bindings,
                store.as_ref(),
                shutdown,
            )
            .await
            .map_err(|_| {
                if bindings.is_empty() {
                    "MCP subprocess stopped"
                } else {
                    "MCP subprocess stopped or keychain credentials unavailable"
                }
            })
        }
        Mode::Http { upstream, port } => {
            let auth = if let Some(ref raw_ref) = opts.http_auth_keychain {
                let cred = CredentialRef::parse(raw_ref, &opts.keychain_service)
                    .map_err(|_| "invalid MCP keychain reference")?;
                let scheme = if let Some(ref header) = opts.http_auth_header {
                    McpHttpAuthScheme::custom_header(header)
                        .map_err(|_| "invalid MCP keychain header name")?
                } else if opts.http_auth_raw {
                    McpHttpAuthScheme::RawAuthorization
                } else {
                    McpHttpAuthScheme::Bearer
                };
                let binding = McpHttpAuthBinding::new(scheme, cred);
                binding
                    .preflight(store.as_ref())
                    .map_err(|_| "MCP keychain credential preflight failed")?;
                Some((resources.cached(store)?, binding))
            } else {
                None
            };
            let server = localshield_mcp::Server::bind_with_auth(&upstream, port, pipeline, auth)
                .await
                .map_err(|_| "invalid MCP endpoint or loopback bind failed")?;
            if !opts.quiet {
                eprintln!(
                    "localshield MCP http://{}/mcp",
                    server
                        .local_addr()
                        .map_err(|_| "MCP listener unavailable")?
                );
            }
            // Stop accepting requests immediately, including when a peer has
            // left an incomplete POST or an idle SSE response open.
            tokio::select! {
                result = server.serve() => result.map_err(|_| "MCP listener stopped"),
                _ = shutdown => Ok(()),
            }
        }
    };
    result.and(resources.close())
}

pub(crate) fn execute(opts: Options) -> ExitCode {
    // catch_unwind alone still invokes the default panic hook with arbitrary payloads.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| eprintln!("localshield: MCP worker panic")));
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "MCP runtime unavailable")
        .and_then(|runtime| {
            let result = runtime.block_on(run(opts));
            runtime.shutdown_timeout(std::time::Duration::from_secs(2));
            result
        });
    std::panic::set_hook(previous);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("localshield: {message}");
            ExitCode::from(2)
        }
    }
}
