//! `localshield keychain` — OS keychain management for upstream API keys and MCP credentials.
//!
//! Zero Plaintext Guarantee (Invariant 4):
//! * Secrets are NEVER accepted as CLI arguments (they are read exclusively from stdin).
//! * Secret values are NEVER printed to stdout, stderr, or error diagnostics.
//! * All secret buffers are stored in [`SensitiveString`] / [`Zeroizing`] and zeroized on drop.

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use localshield_core::SensitiveString;
use localshield_vault::{
    CredentialRef, CredentialStore, KeychainError, OsKeychain, keychain::MAX_CREDENTIAL_BYTES,
    validate_secret,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::args::{KeychainSubcommand, OutputFormat};

#[derive(Debug, Serialize)]
struct CredentialStatusReport {
    reference: String,
    backend: String,
    present: bool,
}

/// Executes `localshield keychain` against the native [`OsKeychain`] and process stdio.
pub fn execute(sub: KeychainSubcommand) -> ExitCode {
    // BS-12: `keychain set` reads the secret from stdin without a prompt and
    // without echo suppression. On an interactive terminal it must fail fast
    // with a pipe hint instead of hanging silently and echoing the pasted
    // secret into the terminal scrollback.
    if matches!(sub, KeychainSubcommand::Set { .. }) && io::stdin().is_terminal() {
        eprintln!(
            "localshield: `keychain set` reads the secret from stdin without prompt or \
             echo suppression; pipe the value instead (never pass it as a CLI argument): \
             printf '%s' \"$SECRET\" | localshield keychain set <ACCOUNT>"
        );
        return ExitCode::from(2);
    }
    let store = OsKeychain::new();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    match run_with_store(&sub, &store, stdin.lock(), &mut stdout) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("localshield: {msg}");
            ExitCode::from(2)
        }
    }
}

/// Executes a `keychain` subcommand against an explicit [`CredentialStore`] and I/O streams.
pub fn run_with_store<R: Read, W: Write>(
    sub: &KeychainSubcommand,
    store: &dyn CredentialStore,
    stdin: R,
    stdout: &mut W,
) -> Result<ExitCode, String> {
    match sub {
        KeychainSubcommand::Set { account, service } => {
            let reference = CredentialRef::parse(account, service).map_err(|e| e.to_string())?;
            let secret = read_secret_from_reader(stdin)?;
            store.set(&reference, &secret).map_err(|e| e.to_string())?;
            drop(secret);
            writeln!(stdout, "stored {reference} (value redacted)")
                .map_err(|_| "failed to write output".to_owned())?;
            Ok(ExitCode::SUCCESS)
        }
        KeychainSubcommand::Status {
            account,
            service,
            format,
        } => {
            let reference = CredentialRef::parse(account, service).map_err(|e| e.to_string())?;
            let present = store.exists(&reference).map_err(|e| e.to_string())?;
            match format {
                OutputFormat::Text => {
                    if present {
                        writeln!(stdout, "present: {reference} (value redacted)")
                            .map_err(|_| "failed to write output".to_owned())?;
                    } else {
                        writeln!(stdout, "missing: {reference}")
                            .map_err(|_| "failed to write output".to_owned())?;
                    }
                }
                OutputFormat::Json => {
                    let report = CredentialStatusReport {
                        reference: reference.to_string(),
                        backend: store.backend_kind().as_str().to_owned(),
                        present,
                    };
                    let json = serde_json::to_string_pretty(&report)
                        .map_err(|_| "failed to serialize keychain status".to_owned())?;
                    writeln!(stdout, "{json}").map_err(|_| "failed to write output".to_owned())?;
                }
            }
            if present {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        KeychainSubcommand::Delete { account, service } => {
            let reference = CredentialRef::parse(account, service).map_err(|e| e.to_string())?;
            let removed = store.delete(&reference).map_err(|e| e.to_string())?;
            if removed {
                writeln!(stdout, "deleted {reference}")
                    .map_err(|_| "failed to write output".to_owned())?;
                Ok(ExitCode::SUCCESS)
            } else {
                writeln!(stdout, "not found: {reference}")
                    .map_err(|_| "failed to write output".to_owned())?;
                Ok(ExitCode::from(1))
            }
        }
        KeychainSubcommand::Backend { format } => {
            let health = store.health_check();
            match format {
                OutputFormat::Text => {
                    let status = if health.available {
                        "available"
                    } else {
                        "unavailable"
                    };
                    writeln!(
                        stdout,
                        "keychain backend: {} [{}] — {}",
                        health.backend, status, health.detail
                    )
                    .map_err(|_| "failed to write output".to_owned())?;
                }
                OutputFormat::Json => {
                    let json = serde_json::to_string_pretty(&health)
                        .map_err(|_| "failed to serialize keychain backend health".to_owned())?;
                    writeln!(stdout, "{json}").map_err(|_| "failed to write output".to_owned())?;
                }
            }
            if health.available {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
    }
}

fn read_secret_from_reader<R: Read>(mut reader: R) -> Result<SensitiveString, String> {
    let limit = MAX_CREDENTIAL_BYTES + 2;
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 1024];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|_| "failed to read credential from stdin".to_owned())?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > limit {
            return Err(KeychainError::InvalidSecret {
                reason: "credential value exceeds 16 KiB limit".into(),
            }
            .to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let slice = buf
        .strip_suffix(b"\r\n")
        .or_else(|| buf.strip_suffix(b"\n"))
        .unwrap_or(&buf);
    let text = std::str::from_utf8(slice)
        .map_err(|_| "credential on stdin must be valid UTF-8".to_owned())?;
    let secret = SensitiveString::new(text);
    validate_secret(&secret).map_err(|e| e.to_string())?;
    Ok(secret)
}
