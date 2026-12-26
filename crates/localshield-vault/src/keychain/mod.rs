//! OS keychain integration for upstream LLM API keys and MCP credentials (P4.2).
//!
//! Guarantees (HANDOFF.md §2 Invariants 2, 4, 5 & 8):
//! * **Zero plaintext in logs, CLI argv, or errors:** secrets live exclusively inside
//!   [`SensitiveString`] or zeroizing byte buffers; every error type and `Debug` impl
//!   is strictly redacted.
//! * **Strict fail-closed:** missing credentials, locked keychains, missing OS daemons,
//!   invalid characters, or timeouts always return `Err(KeychainError)` (mapping to
//!   [`VaultError::Internal`] → HTTP `503`). Never silently fall back to plaintext files
//!   or forward unauthenticated/unscanned requests.
//! * **Cross-platform & offline-testable:** native platform backends for macOS Keychain,
//!   Windows Credential Manager, and Linux Secret Service are selected via
//!   `#[cfg(target_os = ...)]`, while [`InMemoryKeychain`] and injectable subprocess
//!   runners enable 100% deterministic offline CPU tests on every platform.

pub mod bindings;
pub mod cache;
pub mod memory;
pub mod os;

use std::borrow::Cow;
use std::fmt;

use localshield_core::{SensitiveString, VaultError};
use serde::Serialize;

pub use bindings::{
    McpHttpAuthBinding, McpHttpAuthScheme, McpStdioEnvBinding, UpstreamAuthConfig,
    resolve_stdio_env,
};
pub use cache::CachingCredentialStore;
pub use memory::{InMemoryKeychain, KeychainFault};
pub use os::{
    LinuxSecretServiceBackend, MacOsKeychainBackend, OsKeychain, OsSubprocessRunner,
    SubprocessOutput, SubprocessRunner, WindowsCredentialManagerBackend,
};

/// Default OS keychain service namespace for `localshield` credentials.
pub const DEFAULT_KEYCHAIN_SERVICE: &str = "localshield";

/// Maximum byte length of a keychain `service` or `account` identifier.
pub const MAX_REFERENCE_LEN: usize = 128;

/// Maximum byte length of a single secret value stored in or read from a keychain (16 KiB).
pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;

/// Supported OS keychain backend categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeychainBackendKind {
    /// macOS Keychain (`/usr/bin/security`).
    MacOsKeychain,
    /// Windows Credential Manager (`Advapi32.dll` generic credentials).
    WindowsCredentialManager,
    /// Linux freedesktop.org Secret Service (`secret-tool` over D-Bus).
    LinuxSecretService,
    /// Ephemeral RAM-only store for headless CI and deterministic tests.
    InMemory,
    /// Host OS without a supported native keychain backend.
    Unsupported,
}

impl KeychainBackendKind {
    /// Stable kebab-case identifier safe for CLI/JSON diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOsKeychain => "macos-keychain",
            Self::WindowsCredentialManager => "windows-credential-manager",
            Self::LinuxSecretService => "linux-secret-service",
            Self::InMemory => "in-memory",
            Self::Unsupported => "unsupported",
        }
    }
}

impl fmt::Display for KeychainBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Non-interactive diagnostic health report for a keychain backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendHealth {
    /// Active backend kind.
    pub backend: KeychainBackendKind,
    /// Whether the backend appears available for non-interactive use.
    pub available: bool,
    /// Plaintext-free status explanation.
    pub detail: Cow<'static, str>,
}

/// Strictly redacted keychain error (Invariant 4: never embeds secret plaintext).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeychainError {
    /// Invalid service or account identifier syntax.
    #[error("invalid keychain reference: {reason}")]
    InvalidReference {
        /// Plaintext-free validation message.
        reason: Cow<'static, str>,
    },
    /// Invalid or unsafe secret payload (empty, oversized, or forbidden control bytes).
    #[error("invalid keychain secret: {reason}")]
    InvalidSecret {
        /// Plaintext-free validation message.
        reason: Cow<'static, str>,
    },
    /// Requested credential does not exist in the keychain.
    #[error("keychain credential not found")]
    NotFound,
    /// Keychain is locked or access was denied by the OS/user.
    #[error("keychain access denied or locked")]
    AccessDenied,
    /// Native OS keychain backend/daemon is missing or unreachable.
    #[error("keychain backend {backend} unavailable: {reason}")]
    Unavailable {
        /// Affected backend.
        backend: KeychainBackendKind,
        /// Plaintext-free reason.
        reason: Cow<'static, str>,
    },
    /// OS keychain operation exceeded its wall-clock time budget.
    #[error("keychain backend {backend} timed out after {timeout_ms} ms")]
    Timeout {
        /// Affected backend.
        backend: KeychainBackendKind,
        /// Configured timeout budget in milliseconds.
        timeout_ms: u64,
    },
    /// Current target OS has no native keychain backend.
    #[error("no native OS keychain backend on this platform")]
    UnsupportedPlatform,
    /// Unexpected internal error (e.g. poisoned lock, protocol error, closed cache).
    #[error("keychain internal error: {reason}")]
    Internal {
        /// Plaintext-free reason.
        reason: Cow<'static, str>,
    },
}

impl From<KeychainError> for VaultError {
    fn from(err: KeychainError) -> Self {
        let reason: Cow<'static, str> = match err {
            KeychainError::InvalidReference { .. } => Cow::Borrowed("invalid keychain reference"),
            KeychainError::InvalidSecret { .. } => Cow::Borrowed("invalid keychain secret"),
            KeychainError::NotFound => Cow::Borrowed("keychain credential not found"),
            KeychainError::AccessDenied => Cow::Borrowed("keychain access denied"),
            KeychainError::Unavailable { .. } => Cow::Borrowed("keychain backend unavailable"),
            KeychainError::Timeout { .. } => Cow::Borrowed("keychain backend timed out"),
            KeychainError::UnsupportedPlatform => Cow::Borrowed("unsupported OS keychain platform"),
            KeychainError::Internal { .. } => Cow::Borrowed("keychain internal error"),
        };
        VaultError::Internal { reason }
    }
}

/// Validated `(service, account)` identifier pointing to a credential in the OS keychain.
///
/// Contains only non-sensitive metadata (`service`, `account`), never secret values.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CredentialRef {
    service: String,
    account: String,
}

impl CredentialRef {
    /// Creates and validates a credential reference for `(service, account)`.
    pub fn new(
        service: impl Into<String>,
        account: impl Into<String>,
    ) -> Result<Self, KeychainError> {
        let service = service.into();
        let account = account.into();
        validate_identifier("service", &service)?;
        validate_identifier("account", &account)?;
        Ok(Self { service, account })
    }

    /// Creates a credential reference under [`DEFAULT_KEYCHAIN_SERVICE`].
    pub fn for_account(account: impl Into<String>) -> Result<Self, KeychainError> {
        Self::new(DEFAULT_KEYCHAIN_SERVICE, account)
    }

    /// Parses either `<account>`, `keychain://<account>`, or `keychain://<service>/<account>`.
    ///
    /// Rejects non-`keychain://` URI schemes, extra slashes, whitespace, leading `-`,
    /// `..`, and non-ASCII characters (fail-closed).
    pub fn parse(raw: &str, default_service: &str) -> Result<Self, KeychainError> {
        validate_identifier("service", default_service)?;
        if let Some(rest) = raw.strip_prefix("keychain://") {
            if let Some((svc, acc)) = rest.split_once('/') {
                if acc.contains('/') {
                    return Err(KeychainError::InvalidReference {
                        reason: Cow::Borrowed("keychain URI may contain at most one '/' separator"),
                    });
                }
                Self::new(svc, acc)
            } else {
                Self::new(default_service, rest)
            }
        } else if raw.contains("://") {
            Err(KeychainError::InvalidReference {
                reason: Cow::Borrowed("unsupported credential URI scheme (expected keychain://)"),
            })
        } else {
            Self::new(default_service, raw)
        }
    }

    /// Keychain service namespace (e.g. `localshield`).
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Keychain account name (e.g. `anthropic-api-key`).
    pub fn account(&self) -> &str {
        &self.account
    }
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "keychain://{}/{}", self.service, self.account)
    }
}

impl fmt::Debug for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRef")
            .field("service", &self.service)
            .field("account", &self.account)
            .finish()
    }
}

fn validate_identifier(kind: &'static str, value: &str) -> Result<(), KeychainError> {
    if value.is_empty() || value.len() > MAX_REFERENCE_LEN {
        return Err(KeychainError::InvalidReference {
            reason: Cow::Borrowed(if kind == "service" {
                "service must be 1..=128 ASCII bytes"
            } else {
                "account must be 1..=128 ASCII bytes"
            }),
        });
    }
    if value.starts_with('-') || value.contains("..") {
        return Err(KeychainError::InvalidReference {
            reason: Cow::Borrowed("identifier must not start with '-' or contain '..'"),
        });
    }
    let valid_chars = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'));
    if !valid_chars {
        return Err(KeychainError::InvalidReference {
            reason: Cow::Borrowed(
                "identifier may contain only ASCII letters, digits, '.', '_', ':', '@', '-'",
            ),
        });
    }
    Ok(())
}

/// Validates that a secret is non-empty, within [`MAX_CREDENTIAL_BYTES`], and contains
/// no NUL (`\0`) or CR/LF (`\r`, `\n`) control bytes.
pub fn validate_secret(secret: &SensitiveString) -> Result<(), KeychainError> {
    let raw = secret.expose();
    if raw.is_empty() {
        return Err(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("credential value must not be empty"),
        });
    }
    if raw.len() > MAX_CREDENTIAL_BYTES {
        return Err(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("credential value exceeds 16 KiB limit"),
        });
    }
    if raw.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("credential value must not contain NUL, CR, or LF"),
        });
    }
    Ok(())
}

/// Validates that a secret can be safely injected into an HTTP header without
/// header-splitting or non-ASCII corruption.
pub fn validate_http_header_secret(
    secret: &SensitiveString,
    allow_internal_spaces: bool,
) -> Result<(), KeychainError> {
    validate_secret(secret)?;
    let bytes = secret.expose().as_bytes();
    if allow_internal_spaces {
        if bytes.first() == Some(&b' ') || bytes.last() == Some(&b' ') {
            return Err(KeychainError::InvalidSecret {
                reason: Cow::Borrowed("HTTP header secret must not have leading/trailing spaces"),
            });
        }
        if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
            return Err(KeychainError::InvalidSecret {
                reason: Cow::Borrowed("HTTP header secret must be printable ASCII"),
            });
        }
    } else if !bytes.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("HTTP token secret must be visible ASCII without whitespace"),
        });
    }
    Ok(())
}

/// Thread-safe, fail-closed OS credential store abstraction.
pub trait CredentialStore: Send + Sync + fmt::Debug {
    /// Identifies the concrete backend implementation.
    fn backend_kind(&self) -> KeychainBackendKind;

    /// Performs a non-interactive availability check (never prompts for passwords or exposes secrets).
    fn health_check(&self) -> BackendHealth;

    /// Retrieves a secret by reference. Returns [`KeychainError::NotFound`] if absent.
    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError>;

    /// Stores or overwrites a secret under `reference`.
    fn set(&self, reference: &CredentialRef, secret: &SensitiveString)
    -> Result<(), KeychainError>;

    /// Deletes a secret. Returns `Ok(true)` if an entry was removed, `Ok(false)` if not found.
    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError>;

    /// Checks whether a credential exists without exposing its value.
    fn exists(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        match self.get(reference) {
            Ok(secret) => {
                drop(secret);
                Ok(true)
            }
            Err(KeychainError::NotFound) => Ok(false),
            Err(err) => Err(err),
        }
    }
}
