//! `localshield run` — single-command wrapper that starts an ephemeral loopback proxy,
//! configures coding-agent routing automatically, runs the child process, and shuts down cleanly.
//!
//! Zero Plaintext Guarantee (Invariant 4):
//! * Never logs child arguments, API keys, or prompt/file contents.
//! * Always binds strictly to `127.0.0.1` (Invariant 1).
//! * Emits a loud warning if 0 LLM requests passed through the proxy so silent proxy
//!   bypasses are caught immediately.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::Ordering;

use tokio::process::Command as TokioCommand;

use crate::args::{
    DEFAULT_ANTHROPIC_UPSTREAM, DEFAULT_OPENAI_UPSTREAM, ProviderPreset, RunOptions, StartOptions,
};
use crate::config::NerCliOverrides;
use crate::env_cmd::opencode_config_json;
use crate::start::start_bound_with_ner;

/// Detected coding-agent client flavor used for automatic routing configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetectedClient {
    OpenCode,
    OcSubagent,
    Codex,
    Claude,
    Generic,
}

pub(crate) fn detect_client(program: &OsStr) -> DetectedClient {
    let raw = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    let lower = raw.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .or_else(|| lower.strip_suffix(".sh"))
        .unwrap_or(&lower);
    match stem {
        "opencode" => DetectedClient::OpenCode,
        "oc-subagent" => DetectedClient::OcSubagent,
        "codex" => DetectedClient::Codex,
        "claude" => DetectedClient::Claude,
        _ => DetectedClient::Generic,
    }
}

pub(crate) fn infer_provider_preset(
    client: DetectedClient,
    args: &[OsString],
) -> Option<ProviderPreset> {
    if client == DetectedClient::OcSubagent {
        return Some(ProviderPreset::OpenCodeGo);
    }
    if client != DetectedClient::OpenCode {
        return None;
    }
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(s) = arg.to_str() else { continue };
        let model = if let Some(val) = s.strip_prefix("--model=").or_else(|| s.strip_prefix("-m="))
        {
            Some(val)
        } else if matches!(s, "-m" | "--model") {
            iter.next().and_then(|v| v.to_str())
        } else {
            None
        };
        if let Some(model) = model {
            if model.starts_with("opencode-go/") {
                return Some(ProviderPreset::OpenCodeGo);
            }
            if model.starts_with("opencode/") {
                return Some(ProviderPreset::OpenCodeZen);
            }
            if model.starts_with("openrouter/") {
                return Some(ProviderPreset::OpenRouter);
            }
        }
    }
    None
}

/// Applies default upstream inference for known clients when the user did not specify an
/// explicit `--provider`, `--upstream`, `--openai-upstream`, or `--anthropic-upstream`.
pub(crate) fn resolve_start_options(opts: &RunOptions) -> StartOptions {
    let mut start = opts.start.clone();
    if opts.auto_config && !opts.explicit_upstream {
        let client = detect_client(&opts.command[0]);
        if let Some(preset) = infer_provider_preset(client, &opts.command[1..]) {
            if start.openai_upstream == DEFAULT_OPENAI_UPSTREAM {
                start.openai_upstream = preset.openai_upstream().to_owned();
            }
            if start.anthropic_upstream == DEFAULT_ANTHROPIC_UPSTREAM {
                start.anthropic_upstream = preset.anthropic_upstream().to_owned();
            }
        }
    }
    start
}

/// Merges `127.0.0.1` and `localhost` into an existing `NO_PROXY` list without duplicates.
pub(crate) fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries: Vec<String> = existing
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    for required in ["127.0.0.1", "localhost"] {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(required)) {
            entries.push(required.to_owned());
        }
    }
    entries.join(",")
}

/// Computes child arguments (injecting `--standalone` for `opencode` or `-c` for `codex` when safe).
pub(crate) fn build_child_args(
    client: DetectedClient,
    original_args: &[OsString],
    port: u16,
    auto_config: bool,
    provider: Option<ProviderPreset>,
) -> Vec<OsString> {
    let mut args = original_args.to_vec();
    if !auto_config {
        return args;
    }
    match client {
        DetectedClient::OpenCode => {
            let has_standalone_or_server = args.iter().any(|a| {
                a.to_str().is_some_and(|s| {
                    s == "--standalone" || s == "--server" || s.starts_with("--server=")
                })
            });
            let is_non_inference = args.first().and_then(|a| a.to_str()).is_some_and(|s| {
                matches!(
                    s,
                    "-h" | "--help"
                        | "-v"
                        | "--version"
                        | "help"
                        | "upgrade"
                        | "update"
                        | "uninstall"
                        | "auth"
                        | "login"
                        | "service"
                        | "models"
                        | "stats"
                        | "debug"
                        | "plugin"
                        | "mcp"
                        | "session"
                        | "machine"
                        | "pair"
                        | "reload"
                )
            });
            if !has_standalone_or_server && !is_non_inference {
                args.insert(0, OsString::from("--standalone"));
            }
        }
        DetectedClient::Codex => {
            let has_base_override = args.iter().any(|a| {
                a.to_str()
                    .is_some_and(|s| s.contains("base_url") || s == "-c" || s == "--config")
            });
            let is_non_inference = args.first().and_then(|a| a.to_str()).is_some_and(|s| {
                matches!(
                    s,
                    "-h" | "--help"
                        | "-V"
                        | "--version"
                        | "help"
                        | "login"
                        | "logout"
                        | "doctor"
                        | "completion"
                        | "features"
                        | "update"
                        | "debug"
                )
            });
            if !has_base_override && !is_non_inference {
                let key = if provider == Some(ProviderPreset::CodexChatGpt) {
                    "chatgpt_base_url"
                } else {
                    "model_providers.openai.base_url"
                };
                args.insert(0, OsString::from("-c"));
                args.insert(
                    1,
                    OsString::from(format!("{key}=\"http://127.0.0.1:{port}/v1\"")),
                );
            }
        }
        DetectedClient::OcSubagent | DetectedClient::Claude | DetectedClient::Generic => {}
    }
    args
}

/// Computes child environment overrides for routing through `127.0.0.1:<port>`.
pub(crate) fn build_child_env(
    client: DetectedClient,
    port: u16,
    auto_config: bool,
    existing_no_proxy: Option<&str>,
    existing_opencode_cfg: Option<&str>,
) -> Vec<(String, String)> {
    let anthropic_url = format!("http://127.0.0.1:{port}");
    let openai_url = format!("http://127.0.0.1:{port}/v1");
    let no_proxy = merge_no_proxy(existing_no_proxy);
    let mut vars = vec![
        ("ANTHROPIC_BASE_URL".to_owned(), anthropic_url.clone()),
        ("OPENAI_BASE_URL".to_owned(), openai_url.clone()),
        ("OPENAI_API_BASE".to_owned(), openai_url),
        ("LOCALSHIELD_PROXY_URL".to_owned(), anthropic_url),
        ("NO_PROXY".to_owned(), no_proxy.clone()),
        ("no_proxy".to_owned(), no_proxy),
    ];
    if auto_config
        && matches!(
            client,
            DetectedClient::OpenCode | DetectedClient::OcSubagent
        )
    {
        vars.push((
            "OPENCODE_CONFIG_CONTENT".to_owned(),
            opencode_config_json(port, existing_opencode_cfg),
        ));
    }
    vars
}

/// Executes `localshield run`.
pub fn execute(opts: RunOptions, ner_cli: NerCliOverrides) -> ExitCode {
    if opts.command.is_empty() {
        eprintln!("localshield: `run` requires a command (try `localshield run --help`)");
        return ExitCode::from(2);
    }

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
        let start_opts = resolve_start_options(&opts);
        let bound = match start_bound_with_ner(&start_opts, &ner_cli).await {
            Ok(b) => b,
            Err(msg) => {
                eprintln!("localshield: {msg}");
                return ExitCode::from(2);
            }
        };

        let port = bound.addr.port();
        let client = detect_client(&opts.command[0]);
        let child_args = build_child_args(
            client,
            &opts.command[1..],
            port,
            opts.auto_config,
            opts.provider,
        );
        let existing_no_proxy = std::env::var("NO_PROXY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("no_proxy")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            });
        let existing_opencode_cfg = std::env::var("OPENCODE_CONFIG_CONTENT").ok();
        let env_overrides = build_child_env(
            client,
            port,
            opts.auto_config,
            existing_no_proxy.as_deref(),
            existing_opencode_cfg.as_deref(),
        );

        if !start_opts.quiet {
            let secret_mode = match start_opts.secret_action {
                Some(localshield_core::Action::RedactOneWay) => "redact (one-way placeholders)",
                Some(localshield_core::Action::Block) => "block (HTTP 422)",
                _ => "policy default",
            };
            eprintln!(
                "[localshield] proxy active on http://127.0.0.1:{port} (secrets: {secret_mode}) · Ctrl+C to stop"
            );
        }

        let counters = std::sync::Arc::clone(&bound.counters);
        let cancel = bound.server.cancel_handle();
        let tracker = bound.server.in_flight_tracker();
        let cancel_tx = bound.cancel_tx;
        let resources = bound.resources;

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            bound
                .server
                .serve_with_graceful_shutdown(async move {
                    let _ = stop_rx.await;
                })
                .await
        });

        let mut cmd = TokioCommand::new(&opts.command[0]);
        cmd.args(&child_args);
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }

        let child_result = match cmd.kill_on_drop(true).spawn() {
            Ok(mut child) => tokio::select! {
                biased;
                _ = shutdown => {
                    // A terminal interrupt also reaches the foreground child. Give it
                    // time to restore the terminal before enforcing shutdown.
                    match tokio::time::timeout(std::time::Duration::from_millis(500), child.wait()).await {
                        Ok(status) => status.map(|_| None),
                        Err(_) => child.kill().await.map(|()| None),
                    }.map_err(|e| format!("failed to stop child command: {}", e.kind()))
                },
                status = child.wait() => status.map(Some)
                    .map_err(|e| format!("failed to wait for child command: {}", e.kind())),
            },
            Err(e) => Err(format!("failed to launch child command: {}", e.kind())),
        };

        // Shut down the ephemeral proxy, wait for in-flight workers, and zeroize the vault.
        let _ = stop_tx.send(());
        cancel.cancel();
        cancel_tx.send_replace(true);
        let server_result = server_task.await;
        tracker.wait_idle().await;
        if let Err(e) = resources.close() {
            eprintln!("localshield: audit shutdown error: {e}");
            return ExitCode::from(2);
        }
        if !matches!(server_result, Ok(Ok(()))) {
            eprintln!("localshield: proxy server stopped with error");
            return ExitCode::from(2);
        }

        let allowed = counters.allowed.load(Ordering::Relaxed);
        let redacted = counters.redacted.load(Ordering::Relaxed);
        let blocked = counters.blocked.load(Ordering::Relaxed);
        let rehydrated = counters.rehydrated.load(Ordering::Relaxed);
        let total = allowed + redacted + blocked;

        if !start_opts.quiet {
            if total == 0 {
                eprintln!(
                    "[localshield] WARNING: 0 LLM requests passed through localshield (127.0.0.1:{port})."
                );
                eprintln!(
                    "[localshield] The client may have bypassed the proxy (e.g. background daemon, OAuth backend, or custom provider URL)."
                );
                if client == DetectedClient::OcSubagent {
                    eprintln!(
                        "[localshield] Hint: `oc-subagent` talks to OpenCode's background daemon unless `opencode --standalone` is used. Try: localshield run -- opencode run -m opencode-go/gpt-5.6-luna \"...\""
                    );
                }
            } else {
                eprintln!(
                    "[localshield] session summary: allowed={allowed} redacted={redacted} blocked={blocked} rehydrated={rehydrated}"
                );
            }
        }

        match child_result {
            Ok(None) => ExitCode::SUCCESS,
            Ok(Some(status)) => {
                if status.success() {
                    ExitCode::SUCCESS
                } else {
                    let code = status
                        .code()
                        .and_then(|c| u8::try_from(c).ok())
                        .filter(|&c| c != 0)
                        .unwrap_or(1);
                    ExitCode::from(code)
                }
            }
            Err(msg) => {
                eprintln!("localshield: {msg}");
                ExitCode::from(2)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{
        DEFAULT_ANTHROPIC_UPSTREAM, DEFAULT_OPENAI_UPSTREAM, RunOptions, StartOptions,
    };

    fn os_vec(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn detects_client_flavors_across_paths_and_extensions() {
        assert_eq!(
            detect_client(OsStr::new("/usr/local/bin/opencode")),
            DetectedClient::OpenCode
        );
        assert_eq!(
            detect_client(OsStr::new("oc-subagent")),
            DetectedClient::OcSubagent
        );
        assert_eq!(
            detect_client(OsStr::new("codex.exe")),
            DetectedClient::Codex
        );
        assert_eq!(
            detect_client(OsStr::new("claude.cmd")),
            DetectedClient::Claude
        );
        assert_eq!(
            detect_client(OsStr::new("python3")),
            DetectedClient::Generic
        );
    }

    #[test]
    fn infers_provider_presets_for_opencode_and_respects_explicit_upstream() {
        let mut opts = RunOptions {
            start: StartOptions {
                port: 0,
                ..StartOptions::default()
            },
            command: os_vec(&["opencode", "run", "-m", "opencode-go/gpt-5.6-luna", "hi"]),
            auto_config: true,
            explicit_upstream: false,
            provider: None,
        };
        let resolved = resolve_start_options(&opts);
        assert_eq!(resolved.openai_upstream, "https://opencode.ai/zen/go/v1");
        assert_eq!(resolved.anthropic_upstream, "https://opencode.ai/zen/go/v1");

        opts.command = os_vec(&["opencode", "run", "--model=opencode/claude-sonnet", "hi"]);
        let zen = resolve_start_options(&opts);
        assert_eq!(zen.openai_upstream, "https://opencode.ai/zen/v1");

        opts.command = os_vec(&["opencode", "run", "-m", "openrouter/model", "hi"]);
        let router = resolve_start_options(&opts);
        assert_eq!(router.openai_upstream, "https://openrouter.ai/api/v1");

        // Explicit upstream must never be overwritten by auto-inference.
        opts.explicit_upstream = true;
        opts.start.openai_upstream = DEFAULT_OPENAI_UPSTREAM.to_owned();
        opts.start.anthropic_upstream = DEFAULT_ANTHROPIC_UPSTREAM.to_owned();
        let explicit = resolve_start_options(&opts);
        assert_eq!(explicit.openai_upstream, DEFAULT_OPENAI_UPSTREAM);
    }

    #[test]
    fn injects_standalone_for_opencode_and_config_for_codex() {
        let oc = build_child_args(
            DetectedClient::OpenCode,
            &os_vec(&["run", "-m", "opencode-go/gpt-5.6-luna", "hello"]),
            9090,
            true,
            None,
        );
        assert_eq!(oc[0], "--standalone");
        assert_eq!(oc[1], "run");

        // Already has --standalone -> do not duplicate.
        let oc_existing = build_child_args(
            DetectedClient::OpenCode,
            &os_vec(&["--standalone", "run", "hello"]),
            9090,
            true,
            None,
        );
        assert_eq!(oc_existing.len(), 3);

        // Help command must not be mutated.
        let oc_help = build_child_args(
            DetectedClient::OpenCode,
            &os_vec(&["--help"]),
            9090,
            true,
            None,
        );
        assert_eq!(oc_help, os_vec(&["--help"]));

        // Codex gets base_url config override.
        let codex = build_child_args(
            DetectedClient::Codex,
            &os_vec(&["exec", "hello"]),
            9090,
            true,
            None,
        );
        assert_eq!(codex[0], "-c");
        assert_eq!(
            codex[1],
            "model_providers.openai.base_url=\"http://127.0.0.1:9090/v1\""
        );

        let codex_chatgpt = build_child_args(
            DetectedClient::Codex,
            &os_vec(&["exec", "hello"]),
            9090,
            true,
            Some(ProviderPreset::CodexChatGpt),
        );
        assert_eq!(
            codex_chatgpt[1],
            "chatgpt_base_url=\"http://127.0.0.1:9090/v1\""
        );
    }

    #[test]
    fn merges_no_proxy_and_opencode_config_json_cleanly() {
        assert_eq!(merge_no_proxy(None), "127.0.0.1,localhost");
        assert_eq!(
            merge_no_proxy(Some("corp.internal,127.0.0.1")),
            "corp.internal,127.0.0.1,localhost"
        );

        let env_vars = build_child_env(
            DetectedClient::OpenCode,
            8181,
            true,
            Some("example.internal"),
            Some(r#"{"permission":{"read":"allow"}}"#),
        );
        let cfg = env_vars
            .iter()
            .find(|(k, _)| k == "OPENCODE_CONFIG_CONTENT")
            .map(|(_, v)| v.as_str())
            .expect("OPENCODE_CONFIG_CONTENT must be set for OpenCode");
        let parsed: serde_json::Value = serde_json::from_str(cfg).unwrap();
        assert_eq!(parsed["permission"]["read"], "allow");
        assert_eq!(
            parsed["provider"]["opencode-go"]["options"]["baseURL"],
            "http://127.0.0.1:8181/v1"
        );
        assert_eq!(
            parsed["provider"]["opencode"]["options"]["baseURL"],
            "http://127.0.0.1:8181/v1"
        );
    }
}
