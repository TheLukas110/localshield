//! `localshield env` — prints loopback-only shell setup exports for coding agents.
//!
//! Zero Plaintext Guarantee (Invariant 4):
//! * Never reads or prints API keys, tokens, or external upstream URLs.
//! * Strictly emits `127.0.0.1:<port>` loopback URLs (Invariant 1).

use std::process::ExitCode;

use crate::args::{EnvClient, EnvOptions, ShellFormat};

/// Builds the JSON payload for `OPENCODE_CONFIG_CONTENT` routing built-in providers
/// through the local `127.0.0.1:<port>/v1` proxy without touching user credentials.
pub(crate) fn opencode_config_json(port: u16, existing: Option<&str>) -> String {
    let base_url = format!("http://127.0.0.1:{port}/v1");
    let mut root = existing
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

    if let Some(obj) = root.as_object_mut() {
        let providers = obj
            .entry("provider")
            .or_insert_with(|| serde_json::json!({}));
        if !providers.is_object() {
            *providers = serde_json::json!({});
        }
        if let Some(map) = providers.as_object_mut() {
            for name in [
                "opencode-go",
                "opencode",
                "openai",
                "anthropic",
                "openrouter",
            ] {
                let entry = map.entry(name).or_insert_with(|| serde_json::json!({}));
                if !entry.is_object() {
                    *entry = serde_json::json!({});
                }
                if let Some(entry_obj) = entry.as_object_mut() {
                    let options = entry_obj
                        .entry("options")
                        .or_insert_with(|| serde_json::json!({}));
                    if !options.is_object() {
                        *options = serde_json::json!({});
                    }
                    if let Some(opt_obj) = options.as_object_mut() {
                        opt_obj.insert(
                            "baseURL".to_owned(),
                            serde_json::Value::String(base_url.clone()),
                        );
                    }
                }
            }
        }
    }
    root.to_string()
}

/// Renders shell export statements for `opts`.
pub fn render(opts: &EnvOptions) -> String {
    let port = opts.port;
    let anthropic_url = format!("http://127.0.0.1:{port}");
    let openai_url = format!("http://127.0.0.1:{port}/v1");
    let include_anthropic = matches!(opts.client, EnvClient::All | EnvClient::Claude);
    let include_openai = matches!(
        opts.client,
        EnvClient::All | EnvClient::OpenAi | EnvClient::Codex | EnvClient::OpenCode
    );
    let include_opencode = matches!(opts.client, EnvClient::OpenCode);

    let mut out = String::new();
    match opts.shell {
        ShellFormat::Sh => {
            if include_anthropic {
                out.push_str(&format!("export ANTHROPIC_BASE_URL=\"{anthropic_url}\"\n"));
            }
            if include_openai {
                out.push_str(&format!("export OPENAI_BASE_URL=\"{openai_url}\"\n"));
                out.push_str(&format!("export OPENAI_API_BASE=\"{openai_url}\"\n"));
            }
            if include_opencode {
                let cfg = opencode_config_json(port, None);
                out.push_str(&format!("export OPENCODE_CONFIG_CONTENT='{cfg}'\n"));
                out.push_str("# Note: run `opencode --standalone ...` so OpenCode does not bypass this shell via its background daemon.\n");
            }
            out.push_str(
                "export NO_PROXY=\"${NO_PROXY:+${NO_PROXY},}127.0.0.1,localhost\"\n\
                 export no_proxy=\"${no_proxy:+${no_proxy},}127.0.0.1,localhost\"\n",
            );
        }
        ShellFormat::Fish => {
            if include_anthropic {
                out.push_str(&format!("set -gx ANTHROPIC_BASE_URL \"{anthropic_url}\"\n"));
            }
            if include_openai {
                out.push_str(&format!("set -gx OPENAI_BASE_URL \"{openai_url}\"\n"));
                out.push_str(&format!("set -gx OPENAI_API_BASE \"{openai_url}\"\n"));
            }
            if include_opencode {
                let cfg = opencode_config_json(port, None);
                out.push_str(&format!("set -gx OPENCODE_CONFIG_CONTENT '{cfg}'\n"));
                out.push_str("# Note: run `opencode --standalone ...` so OpenCode does not bypass this shell via its background daemon.\n");
            }
            out.push_str(
                "set -gx NO_PROXY \"127.0.0.1,localhost\"\n\
                 set -gx no_proxy \"127.0.0.1,localhost\"\n",
            );
        }
        ShellFormat::PowerShell => {
            if include_anthropic {
                out.push_str(&format!("$env:ANTHROPIC_BASE_URL = \"{anthropic_url}\"\n"));
            }
            if include_openai {
                out.push_str(&format!("$env:OPENAI_BASE_URL = \"{openai_url}\"\n"));
                out.push_str(&format!("$env:OPENAI_API_BASE = \"{openai_url}\"\n"));
            }
            if include_opencode {
                let cfg = opencode_config_json(port, None);
                out.push_str(&format!("$env:OPENCODE_CONFIG_CONTENT = '{cfg}'\n"));
                out.push_str("# Note: run `opencode --standalone ...` so OpenCode does not bypass this shell via its background daemon.\n");
            }
            out.push_str(
                "$env:NO_PROXY = \"127.0.0.1,localhost\"\n\
                 $env:no_proxy = \"127.0.0.1,localhost\"\n",
            );
        }
    }
    out
}

/// Executes `localshield env`.
pub fn execute(opts: EnvOptions) -> ExitCode {
    print!("{}", render(&opts));
    ExitCode::SUCCESS
}
