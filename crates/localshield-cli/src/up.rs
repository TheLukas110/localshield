//! Interactive discovery for a single foreground session.
use std::env;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{ProviderPreset, RunOptions};
use crate::config::NerCliOverrides;
use crate::run_cmd::{DetectedClient, detect_client, infer_provider_preset};

const AGENTS: [&str; 3] = ["claude", "codex", "opencode"];

fn executable(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    let suffixes: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in env::split_paths(&path).filter(|dir| dir.is_absolute()) {
        for suffix in suffixes {
            let file = dir.join(format!("{name}{suffix}"));
            if !file.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if !file
                    .metadata()
                    .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
                {
                    continue;
                }
            }
            return Some(file);
        }
    }
    None
}

fn choose(label: &str, choices: &[&str]) -> Result<usize, &'static str> {
    eprintln!("[localshield] {label}");
    for (i, name) in choices.iter().enumerate() {
        eprintln!("  {}  {name}", i + 1);
    }
    loop {
        eprint!("> ");
        let mut line = String::new();
        if io::stdin()
            .read_line(&mut line)
            .map_err(|_| "cannot read selection")?
            == 0
        {
            return Err("selection cancelled");
        }
        if let Some(i) = line
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|i| (1..=choices.len()).contains(i))
        {
            return Ok(i - 1);
        }
        eprintln!("Enter 1–{} or Ctrl+C.", choices.len());
    }
}

fn configure(opts: &mut RunOptions) -> Result<(), &'static str> {
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal() && !opts.start.quiet;
    if opts.command.is_empty() {
        discover(opts, interactive)?;
    }
    let Some((program, args)) = opts.command.split_first() else {
        return Ok(());
    };
    let client = detect_client(program);
    if client == DetectedClient::OpenCode
        && opts.auto_config
        && !opts.explicit_upstream
        && infer_provider_preset(client, args).is_none()
    {
        if !interactive {
            return Err("select the OpenCode upstream with --provider");
        }
        let choices = [
            "opencode-go",
            "opencode-zen",
            "openrouter",
            "openai",
            "anthropic",
        ];
        let preset = ProviderPreset::parse(
            choices[choose(
                "Anbieter des aktiven Modells / Active model provider",
                &choices,
            )?],
        )
        .map_err(|_| "invalid provider")?;
        opts.provider = Some(preset);
        opts.start.openai_upstream = preset.openai_upstream().into();
        opts.start.anthropic_upstream = preset.anthropic_upstream().into();
        opts.explicit_upstream = true;
    }
    Ok(())
}

fn discover(opts: &mut RunOptions, interactive: bool) -> Result<(), &'static str> {
    let (name, path) = if let Some(value) = env::var_os("LOCALSHIELD_AGENT") {
        let name = AGENTS
            .into_iter()
            .find(|name| value == *name)
            .ok_or("LOCALSHIELD_AGENT must be claude, codex or opencode")?;
        (
            name,
            executable(name).ok_or("LOCALSHIELD_AGENT not found on PATH")?,
        )
    } else {
        if !interactive {
            return Ok(());
        }
        let mut found: Vec<_> = AGENTS
            .into_iter()
            .filter_map(|name| executable(name).map(|p| (name, p)))
            .collect();
        let index = match found.len() {
            0 => return Ok(()),
            1 => 0,
            _ => choose(
                "Agent auswählen / Choose agent",
                &found.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            )?,
        };
        found.swap_remove(index)
    };
    if !opts.start.quiet {
        eprintln!("[localshield] {name}");
    }
    opts.command.push(path.into_os_string());
    Ok(())
}

pub(crate) fn execute(mut opts: RunOptions, ner: NerCliOverrides) -> ExitCode {
    if let Err(msg) = configure(&mut opts) {
        eprintln!("localshield: {msg}");
        return ExitCode::from(2);
    }
    if opts.command.is_empty() {
        crate::start::execute_with_ner(opts.start, ner)
    } else {
        crate::run_cmd::execute(opts, ner)
    }
}
