//! Fail-closed shell launch configuration (enforces 127.0.0.1 loopback-only).

use std::path::PathBuf;

use localshield_cli::args::DEFAULT_BIND;
use localshield_cli::config::NerCliOverrides;
use localshield_desktop::DesktopConfig;
use localshield_vault::PolicyPreset;

/// Parsed launch configuration for the Tauri v2 desktop tray shell.
#[derive(Debug, Clone)]
pub struct ShellLaunchConfig {
    /// Controller configuration passed directly to [`localshield_desktop::DesktopController`].
    pub desktop: DesktopConfig,
    /// Whether to start the loopback proxy immediately upon tray launch.
    pub autostart: bool,
}

/// Loads [`ShellLaunchConfig`] from the current process environment (fail-closed on invalid values).
pub fn load_from_env() -> Result<ShellLaunchConfig, String> {
    parse_shell_config(|key| std::env::var(key).ok())
}

/// Parses [`ShellLaunchConfig`] from an arbitrary key-value lookup (unit-testable without mutating env).
pub fn parse_shell_config(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<ShellLaunchConfig, String> {
    let mut desktop = DesktopConfig {
        bind: DEFAULT_BIND.to_owned(),
        ..DesktopConfig::default()
    };

    if let Some(raw_port) = lookup("LOCALSHIELD_DESKTOP_PORT") {
        let trimmed = raw_port.trim();
        if !trimmed.is_empty() {
            let port: u16 = trimmed
                .parse()
                .map_err(|_| "invalid LOCALSHIELD_DESKTOP_PORT (expected 0..=65535)".to_owned())?;
            desktop.port = port;
        }
    }

    if let Some(raw_dir) = lookup("LOCALSHIELD_PROJECT_DIR") {
        let trimmed = raw_dir.trim();
        if !trimmed.is_empty() {
            desktop.project_dir = PathBuf::from(trimmed);
        }
    }

    if let Some(raw_audit) = lookup("LOCALSHIELD_AUDIT_LOG") {
        let trimmed = raw_audit.trim();
        if !trimmed.is_empty() {
            desktop.audit_log = PathBuf::from(trimmed);
        }
    }

    if let Some(raw_preset) = lookup("LOCALSHIELD_PRESET") {
        let trimmed = raw_preset.trim();
        if !trimmed.is_empty() {
            desktop.preset_override = Some(parse_preset(trimmed)?);
        }
    }

    if let Some(raw_no_ner) = lookup("LOCALSHIELD_NO_NER") {
        if parse_bool_flag(&raw_no_ner, "LOCALSHIELD_NO_NER")? {
            desktop.ner_overrides = NerCliOverrides {
                enabled: Some(false),
                ..NerCliOverrides::default()
            };
        }
    }

    let autostart = match lookup("LOCALSHIELD_START_PAUSED") {
        Some(raw) => !parse_bool_flag(&raw, "LOCALSHIELD_START_PAUSED")?,
        None => true,
    };

    Ok(ShellLaunchConfig { desktop, autostart })
}

fn parse_preset(raw: &str) -> Result<PolicyPreset, String> {
    match raw {
        "dev-strict" => Ok(PolicyPreset::DevStrict),
        "dach-kmu-dsgvo" => Ok(PolicyPreset::DachKmuDsgvo),
        "kanzlei-203-stgb" => Ok(PolicyPreset::Kanzlei203Stgb),
        _ => Err(
            "invalid LOCALSHIELD_PRESET (expected dev-strict, dach-kmu-dsgvo, or kanzlei-203-stgb)"
                .to_owned(),
        ),
    }
}

fn parse_bool_flag(raw: &str, name: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" => Ok(false),
        "1" | "true" | "yes" => Ok(true),
        _ => Err(format!("invalid boolean value for {name}")),
    }
}
