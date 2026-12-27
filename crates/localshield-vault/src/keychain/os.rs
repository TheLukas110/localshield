//! Native OS keychain backends for macOS Keychain, Linux Secret Service, and Windows
//! Credential Manager — implemented with zero `unsafe`, zero external C/FFI crates,
//! and strict zero-argv secret handling (secrets are passed exclusively via stdin pipes).
//!
//! All three platform backends are compiled unconditionally against [`SubprocessRunner`]
//! so cross-platform protocol encoding, error classification, timeout handling, and
//! zero-argv-leak invariants are unit-tested on every CI target, while [`OsKeychain`]
//! dispatches to the host OS via `#[cfg(target_os = ...)]`.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use localshield_core::SensitiveString;
use zeroize::Zeroizing;

use super::{
    BackendHealth, CredentialRef, CredentialStore, KeychainBackendKind, KeychainError,
    validate_secret,
};

/// Default wall-clock timeout for a native OS keychain call (5 seconds).
pub const DEFAULT_OS_TIMEOUT: Duration = Duration::from_secs(5);

/// Output is bounded even if the native helper misbehaves.
const MAX_HELPER_OUTPUT_BYTES: usize = 32 * 1024;
// security -g can print hex and a second representation with four bytes per
// octal escape. The command itself is limited by SecurityTool MAX_LINE_LEN.
const MAC_PASSWORD_OUTPUT_BYTES: usize = 6 * super::MAX_CREDENTIAL_BYTES + 64;
const MAC_COMMAND_BYTES: usize = 4096;
const WINDOWS_BLOB_BYTES: usize = 5 * 512;

/// Captured subprocess output with zeroizing buffers so secrets do not linger in RAM.
pub struct SubprocessOutput {
    /// Exit status code (`None` if terminated by signal).
    pub status_code: Option<i32>,
    /// Captured stdout bytes (zeroized on drop).
    pub stdout: Zeroizing<Vec<u8>>,
    /// Captured stderr bytes (zeroized on drop).
    pub stderr: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SubprocessOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubprocessOutput")
            .field("status_code", &self.status_code)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .finish()
    }
}

/// Injectable subprocess runner enabling 100% offline, deterministic tests of all OS backends.
pub trait SubprocessRunner: Send + Sync + fmt::Debug {
    /// Runs `program` with `args`, optional `stdin_data`, and a hard wall-clock `timeout`.
    fn run(
        &self,
        backend: KeychainBackendKind,
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<SubprocessOutput, KeychainError>;

    /// Non-interactive check whether `program` exists and is executable.
    fn is_program_available(&self, program: &str) -> bool;
}

/// Production [`SubprocessRunner`] backed by `std::process::Command` with bounded I/O and hard timeouts.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsSubprocessRunner;

impl SubprocessRunner for OsSubprocessRunner {
    fn run(
        &self,
        backend: KeychainBackendKind,
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<SubprocessOutput, KeychainError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(if stdin_data.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    KeychainError::Unavailable {
                        backend,
                        reason: Cow::Borrowed("OS keychain helper binary not found"),
                    }
                } else if err.kind() == io::ErrorKind::PermissionDenied {
                    KeychainError::AccessDenied
                } else {
                    KeychainError::Unavailable {
                        backend,
                        reason: Cow::Borrowed("failed to launch OS keychain helper"),
                    }
                }
            })?;

        let stdout_pipe = child.stdout.take().ok_or(KeychainError::Internal {
            reason: Cow::Borrowed("missing child stdout pipe"),
        })?;
        let stderr_pipe = child.stderr.take().ok_or(KeychainError::Internal {
            reason: Cow::Borrowed("missing child stderr pipe"),
        })?;

        let lookup =
            backend == KeychainBackendKind::LinuxSecretService && args.first() == Some(&"lookup");
        let stdout_reader = thread::spawn(move || {
            if lookup {
                // Drain external entries of arbitrary size so deletion can
                // check the exit code. Even after stripping CRLF, a truncated
                // prefix is always too large to pass get() validation.
                read_bounded(stdout_pipe, super::MAX_CREDENTIAL_BYTES + 3, true)
            } else {
                read_bounded(stdout_pipe, MAX_HELPER_OUTPUT_BYTES, false)
            }
        });
        let stderr_limit = if backend == KeychainBackendKind::MacOsKeychain {
            MAC_PASSWORD_OUTPUT_BYTES
        } else {
            MAX_HELPER_OUTPUT_BYTES
        };
        let stderr_reader = thread::spawn(move || read_bounded(stderr_pipe, stderr_limit, false));

        let stdin_writer = if let Some(payload) = stdin_data {
            let owned = Zeroizing::new(payload.to_vec());
            child.stdin.take().map(|mut stdin_pipe| {
                thread::spawn(move || {
                    let res = stdin_pipe
                        .write_all(&owned)
                        .and_then(|()| stdin_pipe.flush());
                    drop(stdin_pipe);
                    drop(owned);
                    res
                })
            })
        } else {
            None
        };

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(writer) = stdin_writer {
                            let _ = writer.join();
                        }
                        let _ = stdout_reader.join();
                        let _ = stderr_reader.join();
                        return Err(KeychainError::Timeout {
                            backend,
                            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                        });
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(writer) = stdin_writer {
                        let _ = writer.join();
                    }
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(KeychainError::Internal {
                        reason: Cow::Borrowed("failed while waiting on OS keychain helper"),
                    });
                }
            }
        };

        if let Some(writer) = stdin_writer {
            let write_ok = writer
                .join()
                .map_err(|_| KeychainError::Internal {
                    reason: Cow::Borrowed("keychain stdin writer panicked"),
                })?
                .is_ok();
            if !write_ok && status.code() == Some(0) {
                return Err(KeychainError::Internal {
                    reason: Cow::Borrowed("failed to write stdin to OS keychain helper"),
                });
            }
        }

        let stdout = stdout_reader
            .join()
            .map_err(|_| KeychainError::Internal {
                reason: Cow::Borrowed("keychain stdout reader panicked"),
            })?
            .map_err(|_| KeychainError::Internal {
                reason: Cow::Borrowed("keychain stdout exceeded limit or failed"),
            })?;
        let stderr = stderr_reader
            .join()
            .map_err(|_| KeychainError::Internal {
                reason: Cow::Borrowed("keychain stderr reader panicked"),
            })?
            .map_err(|_| KeychainError::Internal {
                reason: Cow::Borrowed("keychain stderr exceeded limit or failed"),
            })?;

        Ok(SubprocessOutput {
            status_code: status.code(),
            stdout,
            stderr,
        })
    }

    fn is_program_available(&self, program: &str) -> bool {
        let candidate = Path::new(program);
        if candidate.is_absolute() {
            return candidate.is_file();
        }
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path_var).any(|dir| {
            let full = dir.join(program);
            full.is_file()
        })
    }
}

fn read_bounded<R: Read>(
    mut reader: R,
    limit: usize,
    drain_excess: bool,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(limit));
    let mut chunk = Zeroizing::new([0u8; 1024]);
    loop {
        let n = reader.read(&mut chunk[..])?;
        if n == 0 {
            break;
        }
        let keep = n.min(limit - buf.len());
        if keep != n && !drain_excess {
            return Err(io::Error::other(
                "keychain helper output exceeded size limit",
            ));
        }
        buf.extend_from_slice(&chunk[..keep]);
    }
    Ok(buf)
}

fn strip_single_trailing_newline(bytes: &[u8]) -> &[u8] {
    if let Some(stripped) = bytes.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"\n") {
        stripped
    } else {
        bytes
    }
}

fn decode_utf8_secret(raw: &[u8]) -> Result<SensitiveString, KeychainError> {
    validate_utf8_secret(strip_single_trailing_newline(raw))
}

fn validate_utf8_secret(raw: &[u8]) -> Result<SensitiveString, KeychainError> {
    let text = std::str::from_utf8(raw).map_err(|_| KeychainError::InvalidSecret {
        reason: Cow::Borrowed("keychain entry is not valid UTF-8"),
    })?;
    let secret = SensitiveString::new(text);
    validate_secret(&secret)?;
    Ok(secret)
}

// ============================================================================
// macOS Keychain backend (`/usr/bin/security`)
// ============================================================================

// security find-generic-password -g writes the password to stderr.
// Printable ASCII is quoted verbatim, even if it looks like hex. When a
// binary representation is present its bytes are authoritative.
fn decode_macos_secret(stderr: &[u8]) -> Result<SensitiveString, KeychainError> {
    let invalid = || KeychainError::InvalidSecret {
        reason: Cow::Borrowed("invalid macOS keychain password response"),
    };
    let value = strip_single_trailing_newline(stderr)
        .strip_prefix(b"password: ")
        .ok_or_else(invalid)?;
    if value.contains(&b'\n') || value.contains(&b'\r') {
        return Err(invalid());
    }
    if let Some(quoted) = value
        .strip_prefix(b"\"")
        .and_then(|v| v.strip_suffix(b"\""))
    {
        return validate_utf8_secret(quoted);
    }
    let encoded = value.strip_prefix(b"0x").ok_or_else(invalid)?;
    let hex_len = encoded.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let (hex, rest) = encoded.split_at(hex_len);
    let rest = rest.trim_ascii();
    if hex_len == 0
        || hex_len % 2 != 0
        || hex_len > 2 * super::MAX_CREDENTIAL_BYTES
        || !(rest.is_empty() || rest.len() >= 2 && rest.starts_with(b"\"") && rest.ends_with(b"\""))
    {
        return Err(invalid());
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(hex_len / 2));
    for pair in hex.chunks_exact(2) {
        let part = std::str::from_utf8(pair).map_err(|_| invalid())?;
        decoded.push(u8::from_str_radix(part, 16).map_err(|_| invalid())?);
    }
    validate_utf8_secret(&decoded)
}

/// Native macOS Keychain backend using `/usr/bin/security`.
///
/// Secrets are written exclusively over stdin (`security -i` with `-X <hex>`) so
/// secret values never appear in process `argv` or environment variables.
#[derive(Debug, Clone)]
pub struct MacOsKeychainBackend<R: SubprocessRunner = OsSubprocessRunner> {
    runner: R,
    timeout: Duration,
}

impl Default for MacOsKeychainBackend<OsSubprocessRunner> {
    fn default() -> Self {
        Self::new(OsSubprocessRunner, DEFAULT_OS_TIMEOUT)
    }
}

impl<R: SubprocessRunner> MacOsKeychainBackend<R> {
    /// Creates a macOS Keychain backend with a custom runner and timeout.
    pub fn new(runner: R, timeout: Duration) -> Self {
        Self { runner, timeout }
    }

    fn classify_failure(&self, output: &SubprocessOutput) -> KeychainError {
        if output.status_code == Some(44) {
            return KeychainError::NotFound;
        }
        let mut bytes = Zeroizing::new(output.stderr.to_vec());
        bytes.make_ascii_lowercase();
        let stderr_lower = std::str::from_utf8(&bytes).unwrap_or_default();
        if output.status_code == Some(36)
            || output.status_code == Some(128)
            || stderr_lower.contains("user interaction is not allowed")
            || stderr_lower.contains("canceled")
            || stderr_lower.contains("cancelled")
            || stderr_lower.contains("passphrase you entered is not correct")
            || stderr_lower.contains("denied")
            || stderr_lower.contains("locked")
        {
            return KeychainError::AccessDenied;
        }
        if stderr_lower.contains("could not be found")
            || stderr_lower.contains("errsecitemnotfound")
        {
            return KeychainError::NotFound;
        }
        KeychainError::Internal {
            reason: Cow::Borrowed("macOS security command failed"),
        }
    }
}

impl<R: SubprocessRunner> CredentialStore for MacOsKeychainBackend<R> {
    fn backend_kind(&self) -> KeychainBackendKind {
        KeychainBackendKind::MacOsKeychain
    }

    fn health_check(&self) -> BackendHealth {
        if self.runner.is_program_available("/usr/bin/security") {
            BackendHealth {
                backend: KeychainBackendKind::MacOsKeychain,
                available: true,
                detail: Cow::Borrowed("macOS Keychain (/usr/bin/security) available"),
            }
        } else {
            BackendHealth {
                backend: KeychainBackendKind::MacOsKeychain,
                available: false,
                detail: Cow::Borrowed("/usr/bin/security not found"),
            }
        }
    }

    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError> {
        let output = self.runner.run(
            KeychainBackendKind::MacOsKeychain,
            "/usr/bin/security",
            &[
                "find-generic-password",
                "-s",
                reference.service(),
                "-a",
                reference.account(),
                "-g",
            ],
            None,
            self.timeout,
        )?;
        if output.status_code != Some(0) {
            return Err(self.classify_failure(&output));
        }
        decode_macos_secret(&output.stderr)
    }

    fn set(
        &self,
        reference: &CredentialRef,
        secret: &SensitiveString,
    ) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        let hex = encode_hex(secret.expose().as_bytes());
        let mut stdin_cmd = Zeroizing::new(Vec::with_capacity(
            64 + reference.service().len() + reference.account().len() + hex.len(),
        ));
        stdin_cmd.extend_from_slice(b"add-generic-password -U -s ");
        stdin_cmd.extend_from_slice(reference.service().as_bytes());
        stdin_cmd.extend_from_slice(b" -a ");
        stdin_cmd.extend_from_slice(reference.account().as_bytes());
        stdin_cmd.extend_from_slice(b" -X ");
        stdin_cmd.extend_from_slice(hex.as_bytes());
        stdin_cmd.push(b'\n');
        drop(hex);
        if stdin_cmd.len() >= MAC_COMMAND_BYTES {
            return Err(KeychainError::InvalidSecret {
                reason: Cow::Borrowed(
                    "encoded command exceeds macOS security -i limit (4096 bytes)",
                ),
            });
        }

        let output = self.runner.run(
            KeychainBackendKind::MacOsKeychain,
            "/usr/bin/security",
            &["-i"],
            Some(&stdin_cmd),
            self.timeout,
        )?;
        // A failing command may still produce exit 0 at interactive EOF.
        if output.status_code != Some(0) || !output.stderr.is_empty() {
            return Err(self.classify_failure(&output));
        }
        Ok(())
    }

    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        let output = self.runner.run(
            KeychainBackendKind::MacOsKeychain,
            "/usr/bin/security",
            &[
                "delete-generic-password",
                "-s",
                reference.service(),
                "-a",
                reference.account(),
            ],
            None,
            self.timeout,
        )?;
        match output.status_code {
            Some(0) => Ok(true),
            _ => match self.classify_failure(&output) {
                KeychainError::NotFound => Ok(false),
                err => Err(err),
            },
        }
    }
}

// ============================================================================
// Linux Secret Service backend (`secret-tool` / freedesktop.org Secret Service)
// ============================================================================

/// Native Linux Secret Service backend using `secret-tool` (GNOME Keyring / KDE Wallet / KeePassXC).
///
/// Secrets are written exclusively over stdin (`secret-tool store`) and never appear in `argv`.
#[derive(Debug, Clone)]
pub struct LinuxSecretServiceBackend<R: SubprocessRunner = OsSubprocessRunner> {
    runner: R,
    timeout: Duration,
    dbus_override: Option<bool>,
}

impl Default for LinuxSecretServiceBackend<OsSubprocessRunner> {
    fn default() -> Self {
        Self::new(OsSubprocessRunner, DEFAULT_OS_TIMEOUT)
    }
}

impl<R: SubprocessRunner> LinuxSecretServiceBackend<R> {
    /// Creates a Linux Secret Service backend with a custom runner and timeout.
    pub fn new(runner: R, timeout: Duration) -> Self {
        Self {
            runner,
            timeout,
            dbus_override: None,
        }
    }

    /// Overrides the D-Bus session check (used by offline unit tests).
    pub fn with_dbus_override(mut self, available: bool) -> Self {
        self.dbus_override = Some(available);
        self
    }

    fn has_dbus_session(&self) -> bool {
        if let Some(override_val) = self.dbus_override {
            return override_val;
        }
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
    }

    fn classify_failure(&self, output: &SubprocessOutput, allow_not_found: bool) -> KeychainError {
        let mut bytes = Zeroizing::new(output.stderr.to_vec());
        bytes.make_ascii_lowercase();
        let stderr_lower = std::str::from_utf8(&bytes).unwrap_or_default();
        if stderr_lower.contains("cannot autolaunch")
            || stderr_lower.contains("dbus")
            || stderr_lower.contains("d-bus")
            || stderr_lower.contains("org.freedesktop.secrets")
            || stderr_lower.contains("no such file or directory")
            || stderr_lower.contains("serviceunknown")
            || stderr_lower.contains("cannot connect")
        {
            return KeychainError::Unavailable {
                backend: KeychainBackendKind::LinuxSecretService,
                reason: Cow::Borrowed("D-Bus Secret Service daemon unavailable"),
            };
        }
        if stderr_lower.contains("locked")
            || stderr_lower.contains("dismissed")
            || stderr_lower.contains("denied")
            || stderr_lower.contains("not authorized")
            || stderr_lower.contains("cancelled")
            || stderr_lower.contains("canceled")
        {
            return KeychainError::AccessDenied;
        }
        if allow_not_found && output.status_code == Some(1) && output.stderr.is_empty() {
            return KeychainError::NotFound;
        }
        KeychainError::Internal {
            reason: Cow::Borrowed("Linux secret-tool command failed"),
        }
    }

    fn lookup(&self, reference: &CredentialRef) -> Result<Zeroizing<Vec<u8>>, KeychainError> {
        let output = self.runner.run(
            KeychainBackendKind::LinuxSecretService,
            "secret-tool",
            &[
                "lookup",
                "service",
                reference.service(),
                "account",
                reference.account(),
            ],
            None,
            self.timeout,
        )?;
        if output.status_code != Some(0) {
            return Err(self.classify_failure(&output, true));
        }
        if output.stdout.is_empty() {
            return Err(KeychainError::NotFound);
        }
        Ok(output.stdout)
    }
}

impl<R: SubprocessRunner> CredentialStore for LinuxSecretServiceBackend<R> {
    fn backend_kind(&self) -> KeychainBackendKind {
        KeychainBackendKind::LinuxSecretService
    }

    fn health_check(&self) -> BackendHealth {
        if !self.runner.is_program_available("secret-tool") {
            return BackendHealth {
                backend: KeychainBackendKind::LinuxSecretService,
                available: false,
                detail: Cow::Borrowed("`secret-tool` (libsecret-tools) not found in PATH"),
            };
        }
        if !self.has_dbus_session() {
            return BackendHealth {
                backend: KeychainBackendKind::LinuxSecretService,
                available: false,
                detail: Cow::Borrowed("DBUS_SESSION_BUS_ADDRESS unset (headless session)"),
            };
        }
        BackendHealth {
            backend: KeychainBackendKind::LinuxSecretService,
            available: true,
            detail: Cow::Borrowed("Linux Secret Service (`secret-tool` + D-Bus session) available"),
        }
    }

    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError> {
        decode_utf8_secret(&self.lookup(reference)?)
    }

    fn set(
        &self,
        reference: &CredentialRef,
        secret: &SensitiveString,
    ) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        let label = format!(
            "--label=localshield:{}/{}",
            reference.service(),
            reference.account()
        );
        let payload = Zeroizing::new(secret.expose().as_bytes().to_vec());
        let output = self.runner.run(
            KeychainBackendKind::LinuxSecretService,
            "secret-tool",
            &[
                "store",
                &label,
                "service",
                reference.service(),
                "account",
                reference.account(),
            ],
            Some(&payload),
            self.timeout,
        )?;
        if output.status_code != Some(0) {
            return Err(self.classify_failure(&output, false));
        }
        Ok(())
    }

    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        // Deletion must also work for corrupt or non-UTF-8 values.
        match self.lookup(reference) {
            Ok(raw) => drop(raw),
            Err(KeychainError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        }
        let output = self.runner.run(
            KeychainBackendKind::LinuxSecretService,
            "secret-tool",
            &[
                "clear",
                "service",
                reference.service(),
                "account",
                reference.account(),
            ],
            None,
            self.timeout,
        )?;
        if output.status_code != Some(0) {
            return Err(self.classify_failure(&output, false));
        }
        Ok(true)
    }
}

// ============================================================================
// Windows Credential Manager backend (Win32 Advapi32 via PowerShell stdin)
// ============================================================================

const WINDOWS_CSHARP_HELPER: &str = r#"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class LocalshieldCredMan {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    [DllImport("Advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, uint type, uint reservedFlag, out IntPtr credentialPtr);

    [DllImport("Advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref CREDENTIAL userCredential, uint flags);

    [DllImport("Advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, uint type, uint flags);

    [DllImport("Advapi32.dll", EntryPoint = "CredFree", SetLastError = true)]
    private static extern void CredFree(IntPtr cred);

    private const uint CRED_TYPE_GENERIC = 1;
    private const uint CRED_PERSIST_LOCAL_MACHINE = 2;

    public static string ReadSecret(string target) {
        IntPtr ptr;
        if (!CredRead(target, CRED_TYPE_GENERIC, 0, out ptr)) {
            int err = Marshal.GetLastWin32Error();
            if (err == 1168) return "NOT_FOUND";
            if (err == 5) return "ACCESS_DENIED";
            return "ERROR:" + err;
        }
        try {
            CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));
            byte[] bytes = new byte[cred.CredentialBlobSize];
            if (cred.CredentialBlobSize > 0 && cred.CredentialBlob != IntPtr.Zero) {
                Marshal.Copy(cred.CredentialBlob, bytes, 0, (int)cred.CredentialBlobSize);
            }
            string b64 = Convert.ToBase64String(bytes);
            Array.Clear(bytes, 0, bytes.Length);
            return "OK:" + b64;
        } finally {
            CredFree(ptr);
        }
    }

    public static string WriteSecret(string target, string user, string secretBase64) {
        byte[] bytes = Convert.FromBase64String(secretBase64);
        IntPtr blob = IntPtr.Zero;
        try {
            blob = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, blob, bytes.Length);
            CREDENTIAL cred = new CREDENTIAL();
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = target;
            cred.UserName = user;
            cred.CredentialBlobSize = (uint)bytes.Length;
            cred.CredentialBlob = blob;
            cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
            if (!CredWrite(ref cred, 0)) {
                int err = Marshal.GetLastWin32Error();
                if (err == 5) return "ACCESS_DENIED";
                return "ERROR:" + err;
            }
            return "OK";
        } finally {
            Array.Clear(bytes, 0, bytes.Length);
            if (blob != IntPtr.Zero) {
                for (int i = 0; i < bytes.Length; i++) Marshal.WriteByte(blob, i, 0);
                Marshal.FreeHGlobal(blob);
            }
        }
    }

    public static string DeleteSecret(string target) {
        if (!CredDelete(target, CRED_TYPE_GENERIC, 0)) {
            int err = Marshal.GetLastWin32Error();
            if (err == 1168) return "NOT_FOUND";
            if (err == 5) return "ACCESS_DENIED";
            return "ERROR:" + err;
        }
        return "OK";
    }
}
"@
"#;

/// Native Windows Credential Manager backend using Win32 `Advapi32.dll` via PowerShell stdin.
///
/// Secrets are base64-encoded inside a zeroized stdin script buffer and never appear
/// in process `argv` or environment variables.
#[derive(Debug, Clone)]
pub struct WindowsCredentialManagerBackend<R: SubprocessRunner = OsSubprocessRunner> {
    runner: R,
    timeout: Duration,
}

impl Default for WindowsCredentialManagerBackend<OsSubprocessRunner> {
    fn default() -> Self {
        Self::new(OsSubprocessRunner, DEFAULT_OS_TIMEOUT)
    }
}

impl<R: SubprocessRunner> WindowsCredentialManagerBackend<R> {
    /// Creates a Windows Credential Manager backend with a custom runner and timeout.
    pub fn new(runner: R, timeout: Duration) -> Self {
        Self { runner, timeout }
    }

    fn target_name(reference: &CredentialRef) -> String {
        format!("{}:{}", reference.service(), reference.account())
    }

    fn run_script(&self, invocation: &str) -> Result<Zeroizing<String>, KeychainError> {
        let mut script = Zeroizing::new(Vec::with_capacity(
            WINDOWS_CSHARP_HELPER.len() + invocation.len() + 32,
        ));
        script.extend_from_slice(WINDOWS_CSHARP_HELPER.as_bytes());
        script.extend_from_slice(b"\n[Console]::Out.WriteLine(");
        script.extend_from_slice(invocation.as_bytes());
        script.extend_from_slice(b")\n");

        let output = self.runner.run(
            KeychainBackendKind::WindowsCredentialManager,
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", "-"],
            Some(&script),
            self.timeout,
        )?;
        if output.status_code != Some(0) {
            return Err(KeychainError::Internal {
                reason: Cow::Borrowed("Windows Credential Manager helper failed"),
            });
        }
        let raw = std::str::from_utf8(&output.stdout).map_err(|_| KeychainError::Internal {
            reason: Cow::Borrowed("Windows Credential Manager returned non-UTF-8 output"),
        })?;
        let line = raw
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map(str::trim)
            .ok_or(KeychainError::Internal {
                reason: Cow::Borrowed("Windows Credential Manager returned empty output"),
            })?;
        Ok(Zeroizing::new(line.to_owned()))
    }
}

impl<R: SubprocessRunner> CredentialStore for WindowsCredentialManagerBackend<R> {
    fn backend_kind(&self) -> KeychainBackendKind {
        KeychainBackendKind::WindowsCredentialManager
    }

    fn health_check(&self) -> BackendHealth {
        if self.runner.is_program_available("powershell.exe") {
            BackendHealth {
                backend: KeychainBackendKind::WindowsCredentialManager,
                available: true,
                detail: Cow::Borrowed(
                    "Windows Credential Manager (Advapi32 via powershell.exe) available",
                ),
            }
        } else {
            BackendHealth {
                backend: KeychainBackendKind::WindowsCredentialManager,
                available: false,
                detail: Cow::Borrowed("powershell.exe not found in PATH"),
            }
        }
    }

    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError> {
        let target = Self::target_name(reference);
        // `target` is strictly validated ASCII `[A-Za-z0-9._:@/-]`, so single-quoting is injection-proof.
        let invocation = format!("[LocalshieldCredMan]::ReadSecret('{target}')");
        let line = self.run_script(&invocation)?;
        if line.as_str() == "NOT_FOUND" {
            return Err(KeychainError::NotFound);
        }
        if line.as_str() == "ACCESS_DENIED" {
            return Err(KeychainError::AccessDenied);
        }
        let Some(encoded) = line.strip_prefix("OK:") else {
            return Err(KeychainError::Internal {
                reason: Cow::Borrowed("Windows Credential Manager read error"),
            });
        };
        let decoded = decode_base64(encoded)?;
        validate_utf8_secret(&decoded)
    }

    fn set(
        &self,
        reference: &CredentialRef,
        secret: &SensitiveString,
    ) -> Result<(), KeychainError> {
        let too_large = || KeychainError::InvalidSecret {
            reason: Cow::Borrowed("Windows Credential Manager supports at most 2560 bytes"),
        };
        if secret.len() > WINDOWS_BLOB_BYTES {
            return Err(too_large());
        }
        validate_secret(secret)?;
        let target = Self::target_name(reference);
        let b64 = encode_base64(secret.expose().as_bytes());
        let invocation = Zeroizing::new(format!(
            "[LocalshieldCredMan]::WriteSecret('{target}','{}','{}')",
            reference.account(),
            b64.as_str()
        ));
        drop(b64);
        let line = self.run_script(&invocation)?;
        match line.as_str() {
            "ERROR:1783" => Err(too_large()),
            "OK" => Ok(()),
            "ACCESS_DENIED" => Err(KeychainError::AccessDenied),
            _ => Err(KeychainError::Internal {
                reason: Cow::Borrowed("Windows Credential Manager write error"),
            }),
        }
    }

    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        let target = Self::target_name(reference);
        let invocation = format!("[LocalshieldCredMan]::DeleteSecret('{target}')");
        let line = self.run_script(&invocation)?;
        match line.as_str() {
            "OK" => Ok(true),
            "NOT_FOUND" => Ok(false),
            "ACCESS_DENIED" => Err(KeychainError::AccessDenied),
            _ => Err(KeychainError::Internal {
                reason: Cow::Borrowed("Windows Credential Manager delete error"),
            }),
        }
    }
}

// ============================================================================
// Platform-dispatched `OsKeychain`
// ============================================================================

/// Native OS keychain selected automatically for the compiled target platform.
#[derive(Debug, Clone)]
pub struct OsKeychain {
    #[cfg(target_os = "macos")]
    inner: MacOsKeychainBackend<OsSubprocessRunner>,
    #[cfg(target_os = "linux")]
    inner: LinuxSecretServiceBackend<OsSubprocessRunner>,
    #[cfg(target_os = "windows")]
    inner: WindowsCredentialManagerBackend<OsSubprocessRunner>,
}

impl Default for OsKeychain {
    fn default() -> Self {
        Self::new()
    }
}

impl OsKeychain {
    /// Constructs the native OS keychain backend with [`DEFAULT_OS_TIMEOUT`].
    pub fn new() -> Self {
        Self::with_timeout(DEFAULT_OS_TIMEOUT)
    }

    /// Constructs the native OS keychain backend with an explicit timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let _ = timeout;
        Self {
            #[cfg(target_os = "macos")]
            inner: MacOsKeychainBackend::new(OsSubprocessRunner, timeout),
            #[cfg(target_os = "linux")]
            inner: LinuxSecretServiceBackend::new(OsSubprocessRunner, timeout),
            #[cfg(target_os = "windows")]
            inner: WindowsCredentialManagerBackend::new(OsSubprocessRunner, timeout),
        }
    }
}

impl CredentialStore for OsKeychain {
    fn backend_kind(&self) -> KeychainBackendKind {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            self.inner.backend_kind()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            KeychainBackendKind::Unsupported
        }
    }

    fn health_check(&self) -> BackendHealth {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            self.inner.health_check()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            BackendHealth {
                backend: KeychainBackendKind::Unsupported,
                available: false,
                detail: Cow::Borrowed("no native OS keychain backend on this target"),
            }
        }
    }

    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError> {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            self.inner.get(reference)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = reference;
            Err(KeychainError::UnsupportedPlatform)
        }
    }

    fn set(
        &self,
        reference: &CredentialRef,
        secret: &SensitiveString,
    ) -> Result<(), KeychainError> {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            self.inner.set(reference, secret)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = (reference, secret);
            Err(KeychainError::UnsupportedPlatform)
        }
    }

    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            self.inner.delete(reference)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = reference;
            Err(KeychainError::UnsupportedPlatform)
        }
    }
}

// ============================================================================
// Minimal zeroizing Hex & RFC 4648 Base64 helpers (zero external dependencies)
// ============================================================================

fn encode_hex(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Result<Zeroizing<Vec<u8>>, KeychainError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("invalid base64 credential payload"),
        });
    }
    let mut out = Zeroizing::new(Vec::with_capacity((bytes.len() / 4) * 3));
    let last_chunk_idx = bytes.len() / 4 - 1;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let d0 = decode_base64_digit(chunk[0]).ok_or(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("invalid base64 credential payload"),
        })?;
        let d1 = decode_base64_digit(chunk[1]).ok_or(KeychainError::InvalidSecret {
            reason: Cow::Borrowed("invalid base64 credential payload"),
        })?;
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || idx != last_chunk_idx || (d1 & 0x0F) != 0 {
                return Err(KeychainError::InvalidSecret {
                    reason: Cow::Borrowed("invalid base64 credential padding"),
                });
            }
            out.push((d0 << 2) | (d1 >> 4));
        } else {
            let d2 = decode_base64_digit(chunk[2]).ok_or(KeychainError::InvalidSecret {
                reason: Cow::Borrowed("invalid base64 credential payload"),
            })?;
            if chunk[3] == b'=' {
                if idx != last_chunk_idx || (d2 & 0x03) != 0 {
                    return Err(KeychainError::InvalidSecret {
                        reason: Cow::Borrowed("invalid base64 credential padding"),
                    });
                }
                out.push((d0 << 2) | (d1 >> 4));
                out.push((d1 << 4) | (d2 >> 2));
            } else {
                let d3 = decode_base64_digit(chunk[3]).ok_or(KeychainError::InvalidSecret {
                    reason: Cow::Borrowed("invalid base64 credential payload"),
                })?;
                out.push((d0 << 2) | (d1 >> 4));
                out.push((d1 << 4) | (d2 >> 2));
                out.push((d2 << 6) | d3);
            }
        }
    }
    Ok(out)
}
