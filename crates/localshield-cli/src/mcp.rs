//! MCP CLI entry points. Never print child arguments, endpoint URLs or protocol payloads.
use crate::config::NerCliOverrides;
use crate::start::{LiveAuditSink, LiveCounters};
use localshield_audit::JsonlAuditSink;
use localshield_vault::{FailClosedPipeline, InMemoryVault, PolicyPreset};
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
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpOptions")
            .field("preset", &self.preset)
            .finish_non_exhaustive()
    }
}

async fn run(opts: Options) -> Result<(), &'static str> {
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
    let pipeline =
        FailClosedPipeline::new(detectors, Arc::new(policy), Arc::new(InMemoryVault::new()))
            .map_err(|_| "MCP pipeline unavailable")?
            .with_audit(sink);
    match opts.mode {
        Mode::Stdio(command) => localshield_mcp::wrap(&command, pipeline)
            .await
            .map_err(|_| "MCP subprocess stopped"),
        Mode::Http { upstream, port } => {
            let server = localshield_mcp::Server::bind(&upstream, port, pipeline)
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
            server.serve().await.map_err(|_| "MCP listener stopped")
        }
    }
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
