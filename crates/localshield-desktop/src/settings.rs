//! Persisted desktop-app preferences (`port` and explicit `project_dir`) with fail-closed
//! validation and redacted `Debug` output (BS-15 & BS-32).

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use localshield_cli::args::DEFAULT_PORT;
use localshield_cli::audit_cmd::write_restricted_file;
use localshield_cli::config::{default_config_dir, user_home_dir};
use serde::{Deserialize, Serialize};

use crate::controller::TrayStateSnapshot;

const MAX_SETTINGS_BYTES: u64 = 64 * 1024;

/// Persisted desktop application settings stored in `~/.config/localshield/desktop.toml`.
///
/// [`fmt::Debug`] is redacted to avoid leaking local filesystem paths into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PersistedDesktopSettings {
    /// Target loopback port (`1..=65535`).
    pub port: u16,
    /// Explicitly chosen project workspace directory for `.localshield.toml`.
    /// Never auto-derived from a desktop launcher's current working directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_dir: Option<PathBuf>,
}

impl Default for PersistedDesktopSettings {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            project_dir: None,
        }
    }
}

impl fmt::Debug for PersistedDesktopSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedDesktopSettings")
            .field("port", &self.port)
            .field("has_project_dir", &self.project_dir.is_some())
            .finish()
    }
}

/// Snapshot of editable desktop settings returned to the UI via IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSettingsSnapshot {
    /// Configured loopback target port (`127.0.0.1:<port>`).
    pub port: u16,
    /// Explicitly configured project directory path, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_dir: Option<String>,
    /// `true` when an explicit project directory has been configured.
    pub project_dir_configured: bool,
    /// `true` when settings changes are persisted to `desktop.toml`.
    pub settings_persisted: bool,
}

impl fmt::Debug for DesktopSettingsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopSettingsSnapshot")
            .field("port", &self.port)
            .field("project_dir_configured", &self.project_dir_configured)
            .field("settings_persisted", &self.settings_persisted)
            .finish()
    }
}

/// Result of updating desktop settings via IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSettingsUpdateResult {
    /// Updated settings snapshot.
    pub settings: DesktopSettingsSnapshot,
    /// `true` if an active proxy was restarted/reloaded to apply the new settings.
    pub restarted: bool,
    /// Updated tray state snapshot.
    pub snapshot: TrayStateSnapshot,
}

/// Validates an explicitly chosen project directory for `.localshield.toml` editing & discovery.
///
/// Rejects empty paths, relative paths, non-existent/non-directory paths, filesystem roots (`/`),
/// the user's home directory (`$HOME`), and the localshield configuration directory itself.
pub fn validate_project_dir(dir: &Path) -> Result<PathBuf, String> {
    if dir.as_os_str().is_empty() {
        return Err("project directory must not be empty".to_owned());
    }
    if !dir.is_absolute() {
        return Err("project directory must be an absolute path".to_owned());
    }
    let canonical = fs::canonicalize(dir)
        .map_err(|_| "project directory does not exist or cannot be accessed".to_owned())?;
    let meta =
        fs::metadata(&canonical).map_err(|_| "project directory cannot be inspected".to_owned())?;
    if !meta.is_dir() {
        return Err("project directory must be an existing directory".to_owned());
    }
    if canonical.parent().is_none() {
        return Err(
            "project directory cannot be a filesystem root; choose a specific project folder"
                .to_owned(),
        );
    }
    if let Some(home) = user_home_dir().and_then(|h| fs::canonicalize(h).ok()) {
        if canonical == home {
            return Err(
                "project directory cannot be your home directory; choose a specific project folder"
                    .to_owned(),
            );
        }
    }
    if let Some(cfg_dir) = default_config_dir().and_then(|d| fs::canonicalize(d).ok()) {
        if canonical == cfg_dir {
            return Err(
                "project directory cannot be the localshield configuration directory".to_owned(),
            );
        }
    }
    Ok(canonical)
}

/// Loaded persisted desktop settings for GUI startup, distinguishing a missing or renamed
/// `project_dir` (recoverable inside the Settings UI) from malformed/unsafe settings files.
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedDesktopSettings {
    /// Parsed desktop settings (if `project_dir_error` is `Some`, `project_dir` holds the
    /// configured unverified path so the proxy stays fail-closed until updated or cleared).
    pub settings: PersistedDesktopSettings,
    /// Plaintext-free diagnostic when the persisted `project_dir` no longer exists or is invalid.
    pub project_dir_error: Option<String>,
}

impl fmt::Debug for LoadedDesktopSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedDesktopSettings")
            .field("settings", &self.settings)
            .field("has_project_dir_error", &self.project_dir_error.is_some())
            .finish()
    }
}

/// Loads persisted desktop settings from `path` (returns `Ok(None)` if absent, fails closed if
/// malformed, symlinked, oversized, or containing invalid settings).
pub fn load_desktop_settings(path: &Path) -> Result<Option<PersistedDesktopSettings>, String> {
    let Some(loaded) = load_desktop_settings_for_startup(path)? else {
        return Ok(None);
    };
    if let Some(err) = loaded.project_dir_error {
        return Err(err);
    }
    Ok(Some(loaded.settings))
}

/// Loads persisted desktop settings for GUI startup.
///
/// Structural/security failures (symlinks, >64 KiB, invalid TOML, `port == 0`) still fail closed.
/// If a previously saved `project_dir` was deleted or renamed on disk, returns `Ok(Some(...))`
/// with `project_dir_error: Some(...)` so the GUI can still open in paused/error recovery mode
/// without starting the proxy until the user updates or clears the project folder in Settings.
pub fn load_desktop_settings_for_startup(
    path: &Path,
) -> Result<Option<LoadedDesktopSettings>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SETTINGS_BYTES {
                return Err(
                    "desktop settings file must be a regular file within the 64 KiB limit"
                        .to_owned(),
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot inspect desktop settings file".to_owned()),
    }

    let mut raw = String::new();
    File::open(path)
        .map_err(|_| "cannot open desktop settings file".to_owned())?
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|_| "cannot read desktop settings file".to_owned())?;
    if raw.len() as u64 > MAX_SETTINGS_BYTES {
        return Err("desktop settings file exceeds 64 KiB limit".to_owned());
    }

    let mut parsed: PersistedDesktopSettings =
        toml::from_str(&raw).map_err(|_| "invalid TOML desktop settings file".to_owned())?;
    if parsed.port == 0 {
        return Err("desktop settings port must be within 1..=65535".to_owned());
    }
    let mut project_dir_error = None;
    if let Some(ref dir) = parsed.project_dir {
        match validate_project_dir(dir) {
            Ok(canonical) => parsed.project_dir = Some(canonical),
            Err(err) => {
                project_dir_error = Some(format!(
                    "configured project directory is unavailable ({err}); update or clear it in Settings"
                ));
            }
        }
    }
    Ok(Some(LoadedDesktopSettings {
        settings: parsed,
        project_dir_error,
    }))
}

/// Validates and atomically writes desktop settings to `path` with `0600` permissions and
/// `O_NOFOLLOW` protection.
pub fn save_desktop_settings(
    path: &Path,
    settings: &PersistedDesktopSettings,
) -> Result<(), String> {
    if settings.port == 0 {
        return Err("desktop settings port must be within 1..=65535".to_owned());
    }
    if let Some(ref dir) = settings.project_dir {
        validate_project_dir(dir)?;
    }
    let rendered = toml::to_string_pretty(settings)
        .map_err(|_| "failed to serialize desktop settings".to_owned())?;
    if rendered.len() as u64 > MAX_SETTINGS_BYTES {
        return Err("serialized desktop settings exceed 64 KiB limit".to_owned());
    }
    write_restricted_file(path, rendered.as_bytes())
        .map_err(|_| "failed to persist desktop settings file".to_owned())
}
