//! Fail-closed shell launch configuration (enforces 127.0.0.1 loopback-only).

use std::path::PathBuf;

use localshield_cli::args::DEFAULT_BIND;
use localshield_cli::config::{NerCliOverrides, default_config_dir};
use localshield_desktop::{DesktopConfig, load_desktop_settings_for_startup};
use localshield_vault::PolicyPreset;

/// Parsed launch configuration for the Tauri v2 desktop tray shell.
#[derive(Debug, Clone)]
pub struct ShellLaunchConfig {
    /// Controller configuration passed directly to [`localshield_desktop::DesktopController`].
    pub desktop: DesktopConfig,
    /// Whether to start the loopback proxy immediately upon tray launch.
    pub autostart: bool,
    /// Directory used for the single-instance lock & focus-wakeup descriptor.
    pub instance_lock_dir: Option<PathBuf>,
}

/// Loads [`ShellLaunchConfig`] from persisted `desktop.toml` (if present) and the current process
/// environment (fail-closed on invalid values).
pub fn load_from_env() -> Result<ShellLaunchConfig, String> {
    let settings_path = default_config_dir().map(|dir| dir.join("desktop.toml"));
    parse_shell_config_with_settings(|key| std::env::var(key).ok(), settings_path)
}

/// Parses [`ShellLaunchConfig`] from an arbitrary key-value lookup without reading user-level
/// `desktop.toml` (unit-testable and isolated from host config).
pub fn parse_shell_config(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<ShellLaunchConfig, String> {
    parse_shell_config_with_settings(lookup, None)
}

/// Parses [`ShellLaunchConfig`] by first loading optional persisted `desktop.toml` settings
/// (`settings_path`) and then applying explicit environment overrides.
pub fn parse_shell_config_with_settings(
    lookup: impl Fn(&str) -> Option<String>,
    settings_path: Option<PathBuf>,
) -> Result<ShellLaunchConfig, String> {
    let mut desktop = DesktopConfig {
        bind: DEFAULT_BIND.to_owned(),
        project_dir: None,
        settings_path: settings_path.clone(),
        ..DesktopConfig::default()
    };

    let mut persisted_project_error = None;
    if let Some(ref path) = settings_path {
        if let Some(loaded) = load_desktop_settings_for_startup(path)? {
            desktop.port = loaded.settings.port;
            desktop.project_dir = loaded.settings.project_dir;
            persisted_project_error = loaded.project_dir_error;
        }
    }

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
            desktop.project_dir = Some(PathBuf::from(trimmed));
            persisted_project_error = None;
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

    let mut autostart = match lookup("LOCALSHIELD_START_PAUSED") {
        Some(raw) => !parse_bool_flag(&raw, "LOCALSHIELD_START_PAUSED")?,
        None => true,
    };

    if let Some(err) = persisted_project_error {
        // Keep the desktop GUI launchable for Settings recovery, but never auto-start the
        // proxy while the persisted project directory (and its potential policy) is missing.
        desktop.startup_error = Some(err);
        autostart = false;
    }

    let instance_lock_dir = lookup("LOCALSHIELD_INSTANCE_LOCK_DIR")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            settings_path
                .as_deref()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        })
        .or_else(default_config_dir);

    Ok(ShellLaunchConfig {
        desktop,
        autostart,
        instance_lock_dir,
    })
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
