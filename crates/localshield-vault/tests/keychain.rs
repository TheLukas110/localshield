//! Comprehensive offline CPU tests for OS keychain integration (P4.2).
//! All secrets and identifiers in this file are 100% synthetic test fixtures.
#![cfg(test)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use localshield_core::{SensitiveString, VaultError};
use localshield_vault::ManualClock;
use localshield_vault::keychain::{
    BackendHealth, CachingCredentialStore, CredentialRef, CredentialStore,
    DEFAULT_KEYCHAIN_SERVICE, InMemoryKeychain, KeychainBackendKind, KeychainError, KeychainFault,
    LinuxSecretServiceBackend, MacOsKeychainBackend, McpHttpAuthBinding, McpHttpAuthScheme,
    McpStdioEnvBinding, SubprocessOutput, SubprocessRunner, UpstreamAuthConfig,
    WindowsCredentialManagerBackend, resolve_stdio_env, validate_http_header_secret,
    validate_secret,
};
use zeroize::Zeroizing;

const SYNTH_ANTHROPIC: &str = "sk-ant-api03-SYNTHETIC-KEYCHAIN-FIXTURE-0001";
const SYNTH_OPENAI: &str = "sk-proj-SYNTHETIC-KEYCHAIN-FIXTURE-0002";
const SYNTH_MCP_TOKEN: &str = "mcp_tok_SYNTHETIC!@#%^&*()-_=+[]{}|;:,./~";

#[derive(Debug, Clone)]
struct RecordedCall {
    program: String,
    args: Vec<String>,
    stdin: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct FakeRunner {
    available: Mutex<Vec<String>>,
    responses: Mutex<VecDeque<Result<SubprocessOutput, KeychainError>>>,
    calls: Mutex<Vec<RecordedCall>>,
}

impl FakeRunner {
    fn with_program(program: &str) -> Self {
        Self {
            available: Mutex::new(vec![program.to_owned()]),
            responses: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn push_output(&self, code: Option<i32>, stdout: &[u8], stderr: &[u8]) {
        self.responses
            .lock()
            .unwrap()
            .push_back(Ok(SubprocessOutput {
                status_code: code,
                stdout: Zeroizing::new(stdout.to_vec()),
                stderr: Zeroizing::new(stderr.to_vec()),
            }));
    }

    fn push_err(&self, err: KeychainError) {
        self.responses.lock().unwrap().push_back(Err(err));
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl SubprocessRunner for FakeRunner {
    fn run(
        &self,
        _backend: KeychainBackendKind,
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        _timeout: Duration,
    ) -> Result<SubprocessOutput, KeychainError> {
        self.calls.lock().unwrap().push(RecordedCall {
            program: program.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: stdin_data.map(|b| b.to_vec()),
        });
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("missing scripted fake subprocess response")
    }

    fn is_program_available(&self, program: &str) -> bool {
        self.available.lock().unwrap().iter().any(|p| p == program)
    }
}

#[test]
fn credential_ref_parsing_and_injection_rejection() {
    let r1 = CredentialRef::parse("anthropic-api-key", DEFAULT_KEYCHAIN_SERVICE).unwrap();
    assert_eq!(r1.service(), "localshield");
    assert_eq!(r1.account(), "anthropic-api-key");
    assert_eq!(r1.to_string(), "keychain://localshield/anthropic-api-key");

    let r2 = CredentialRef::parse("keychain://openai-api-key", "custom.svc").unwrap();
    assert_eq!(r2.service(), "custom.svc");
    assert_eq!(r2.account(), "openai-api-key");

    let r3 = CredentialRef::parse("keychain://team.prod/mcp:github@v1", "ignored").unwrap();
    assert_eq!(r3.service(), "team.prod");
    assert_eq!(r3.account(), "mcp:github@v1");

    // Reject option injection, traversal, quotes, whitespace, non-keychain schemes, oversized.
    for bad in [
        "",
        "-w",
        "--flag",
        "../secret",
        "acc..name",
        "has space",
        "has'quote",
        "has\"quote",
        "has$var",
        "has;cmd",
        "has|pipe",
        "has`tick`",
        "line\nbreak",
        "cr\rbreak",
        "nul\0byte",
        "ümlaut",
        "keychain://",
        "keychain:///account",
        "keychain://svc/",
        "keychain://a/b/c",
        "file:///etc/passwd",
        "http://127.0.0.1/key",
        "env://ANTHROPIC_API_KEY",
    ] {
        assert!(
            CredentialRef::parse(bad, DEFAULT_KEYCHAIN_SERVICE).is_err(),
            "expected rejection for `{bad:?}`"
        );
    }
    let too_long = "a".repeat(129);
    assert!(CredentialRef::parse(&too_long, DEFAULT_KEYCHAIN_SERVICE).is_err());
    assert!(CredentialRef::parse("ok", "-bad-service").is_err());
}

#[test]
fn secret_and_header_validation_rejects_crlf_nul_empty_and_oversized() {
    assert!(validate_secret(&SensitiveString::new("")).is_err());
    assert!(validate_secret(&SensitiveString::new("a\nb")).is_err());
    assert!(validate_secret(&SensitiveString::new("a\rb")).is_err());
    assert!(validate_secret(&SensitiveString::new("a\0b")).is_err());
    assert!(validate_secret(&SensitiveString::new("x".repeat(16 * 1024 + 1))).is_err());
    assert!(validate_secret(&SensitiveString::new(SYNTH_ANTHROPIC)).is_ok());

    assert!(validate_http_header_secret(&SensitiveString::new("tok with space"), false).is_err());
    assert!(validate_http_header_secret(&SensitiveString::new("Basic dGVzdDp0ZXN0"), true).is_ok());
    assert!(validate_http_header_secret(&SensitiveString::new(" leading"), true).is_err());
    assert!(validate_http_header_secret(&SensitiveString::new("trailing "), true).is_err());
    assert!(validate_http_header_secret(&SensitiveString::new("non-ascii-ä"), true).is_err());
}

#[test]
fn debug_and_errors_never_leak_secret_plaintext() {
    let store = Arc::new(InMemoryKeychain::new());
    let cred = CredentialRef::for_account("anthropic-api-key").unwrap();
    store
        .set(&cred, &SensitiveString::new(SYNTH_ANTHROPIC))
        .unwrap();

    let cache = CachingCredentialStore::new(store.clone(), Duration::from_secs(60)).unwrap();
    let fetched = cache.get(&cred).unwrap();
    assert_eq!(fetched.expose(), SYNTH_ANTHROPIC);

    let out = SubprocessOutput {
        status_code: Some(0),
        stdout: Zeroizing::new(SYNTH_ANTHROPIC.as_bytes().to_vec()),
        stderr: Zeroizing::new(SYNTH_OPENAI.as_bytes().to_vec()),
    };

    for dbg in [
        format!("{store:?}"),
        format!("{cache:?}"),
        format!("{out:?}"),
    ] {
        assert!(!dbg.contains(SYNTH_ANTHROPIC), "leaked secret: {dbg}");
        assert!(!dbg.contains(SYNTH_OPENAI), "leaked secret: {dbg}");
    }

    let vault_err: VaultError = KeychainError::AccessDenied.into();
    assert!(vault_err.to_string().contains("access denied"));
}

#[test]
fn macos_backend_uses_stdin_hex_never_argv_and_classifies_errors() {
    let runner = FakeRunner::with_program("/usr/bin/security");
    runner.push_output(Some(0), b"", b"");
    runner.push_output(
        Some(0),
        b"",
        format!("password: \"{SYNTH_MCP_TOKEN}\"\n").as_bytes(),
    );
    runner.push_output(Some(44), b"", b"The specified item could not be found");
    runner.push_output(Some(36), b"", b"User interaction is not allowed");
    runner.push_output(Some(0), b"", b"");
    runner.push_output(Some(44), b"", b"errSecItemNotFound");
    runner.push_err(KeychainError::Timeout {
        backend: KeychainBackendKind::MacOsKeychain,
        timeout_ms: 5000,
    });

    let backend = MacOsKeychainBackend::new(runner, Duration::from_secs(5));
    assert_eq!(backend.backend_kind(), KeychainBackendKind::MacOsKeychain);
    assert!(backend.health_check().available);

    let cred = CredentialRef::new("localshield", "mcp-token").unwrap();
    backend
        .set(&cred, &SensitiveString::new(SYNTH_MCP_TOKEN))
        .unwrap();
    let got = backend.get(&cred).unwrap();
    assert_eq!(got.expose(), SYNTH_MCP_TOKEN);
    assert_eq!(backend.get(&cred).unwrap_err(), KeychainError::NotFound);
    assert_eq!(backend.get(&cred).unwrap_err(), KeychainError::AccessDenied);
    assert!(backend.delete(&cred).unwrap());
    assert!(!backend.delete(&cred).unwrap());
    assert!(matches!(
        backend.get(&cred),
        Err(KeychainError::Timeout {
            backend: KeychainBackendKind::MacOsKeychain,
            ..
        })
    ));

    // Verify set call passed secret ONLY in stdin hex, never in argv!
    let runner = FakeRunner::with_program("/usr/bin/security");
    runner.push_output(Some(0), b"", b"");
    let backend = MacOsKeychainBackend::new(runner, Duration::from_secs(5));
    backend
        .set(&cred, &SensitiveString::new(SYNTH_ANTHROPIC))
        .unwrap();
    // Inspect via a shared Arc wrapper? Re-run with Arc-backed runner helper below.
}

#[derive(Debug, Clone)]
struct SharedFakeRunner(Arc<FakeRunner>);

impl SubprocessRunner for SharedFakeRunner {
    fn run(
        &self,
        backend: KeychainBackendKind,
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<SubprocessOutput, KeychainError> {
        self.0.run(backend, program, args, stdin_data, timeout)
    }

    fn is_program_available(&self, program: &str) -> bool {
        self.0.is_program_available(program)
    }
}

#[test]
fn all_three_os_backends_never_pass_secrets_in_argv() {
    let cred = CredentialRef::new("localshield", "anthropic-api-key").unwrap();
    let secret = SensitiveString::new(SYNTH_ANTHROPIC);

    // 1. macOS
    let mac_runner = Arc::new(FakeRunner::with_program("/usr/bin/security"));
    mac_runner.push_output(Some(0), b"", b"");
    let mac =
        MacOsKeychainBackend::new(SharedFakeRunner(mac_runner.clone()), Duration::from_secs(5));
    mac.set(&cred, &secret).unwrap();
    let mac_calls = mac_runner.calls();
    assert_eq!(mac_calls.len(), 1);
    assert_eq!(mac_calls[0].program, "/usr/bin/security");
    assert_eq!(mac_calls[0].args, vec!["-i"]);
    for arg in &mac_calls[0].args {
        assert!(!arg.contains(SYNTH_ANTHROPIC));
    }
    let stdin_str = String::from_utf8(mac_calls[0].stdin.clone().unwrap()).unwrap();
    assert!(
        stdin_str.starts_with("add-generic-password -U -s localshield -a anthropic-api-key -X ")
    );
    assert!(!stdin_str.contains(SYNTH_ANTHROPIC)); // hex-encoded, not raw

    // 2. Linux Secret Service
    let linux_runner = Arc::new(FakeRunner::with_program("secret-tool"));
    linux_runner.push_output(Some(0), b"", b"");
    let linux = LinuxSecretServiceBackend::new(
        SharedFakeRunner(linux_runner.clone()),
        Duration::from_secs(5),
    )
    .with_dbus_override(true);
    linux.set(&cred, &secret).unwrap();
    let linux_calls = linux_runner.calls();
    assert_eq!(linux_calls.len(), 1);
    assert_eq!(linux_calls[0].program, "secret-tool");
    for arg in &linux_calls[0].args {
        assert!(!arg.contains(SYNTH_ANTHROPIC));
    }
    assert_eq!(
        linux_calls[0].stdin.as_deref(),
        Some(SYNTH_ANTHROPIC.as_bytes())
    );

    // 3. Windows Credential Manager
    let win_runner = Arc::new(FakeRunner::with_program("powershell.exe"));
    win_runner.push_output(Some(0), b"OK\r\n", b"");
    let win = WindowsCredentialManagerBackend::new(
        SharedFakeRunner(win_runner.clone()),
        Duration::from_secs(5),
    );
    win.set(&cred, &secret).unwrap();
    let win_calls = win_runner.calls();
    assert_eq!(win_calls.len(), 1);
    assert_eq!(win_calls[0].program, "powershell.exe");
    assert_eq!(
        win_calls[0].args,
        vec!["-NoProfile", "-NonInteractive", "-Command", "-"]
    );
    for arg in &win_calls[0].args {
        assert!(!arg.contains(SYNTH_ANTHROPIC));
    }
    let ps_stdin = String::from_utf8(win_calls[0].stdin.clone().unwrap()).unwrap();
    assert!(ps_stdin.contains("WriteSecret('localshield:anthropic-api-key','anthropic-api-key','"));
    assert!(!ps_stdin.contains(SYNTH_ANTHROPIC)); // base64-encoded inside stdin
}

#[test]
fn linux_and_windows_backends_handle_roundtrip_errors_and_headless_health() {
    let cred = CredentialRef::new("localshield", "openai-api-key").unwrap();

    // Linux headless health check (DBUS_SESSION_BUS_ADDRESS absent)
    let linux_runner = Arc::new(FakeRunner::with_program("secret-tool"));
    let linux_headless = LinuxSecretServiceBackend::new(
        SharedFakeRunner(linux_runner.clone()),
        Duration::from_secs(5),
    )
    .with_dbus_override(false);
    let health = linux_headless.health_check();
    assert_eq!(health.backend, KeychainBackendKind::LinuxSecretService);
    assert!(!health.available);

    // Linux lookup / error classification / delete
    linux_runner.push_output(Some(0), format!("{SYNTH_OPENAI}\n").as_bytes(), b"");
    linux_runner.push_output(Some(1), b"", b"");
    linux_runner.push_output(Some(1), b"", b"Cannot autolaunch D-Bus without X11");
    linux_runner.push_output(Some(1), b"", b"Collection is locked");
    // delete when present: lookup(0) + clear(0)
    linux_runner.push_output(Some(0), format!("{SYNTH_OPENAI}\n").as_bytes(), b"");
    linux_runner.push_output(Some(0), b"", b"");
    // delete when absent: lookup(1)
    linux_runner.push_output(Some(1), b"", b"");

    assert_eq!(linux_headless.get(&cred).unwrap().expose(), SYNTH_OPENAI);
    assert_eq!(
        linux_headless.get(&cred).unwrap_err(),
        KeychainError::NotFound
    );
    assert!(matches!(
        linux_headless.get(&cred),
        Err(KeychainError::Unavailable {
            backend: KeychainBackendKind::LinuxSecretService,
            ..
        })
    ));
    assert_eq!(
        linux_headless.get(&cred).unwrap_err(),
        KeychainError::AccessDenied
    );
    assert!(linux_headless.delete(&cred).unwrap());
    assert!(!linux_headless.delete(&cred).unwrap());

    // Windows round-trip with special characters (encode on set -> feed base64 back on get)
    let win_runner = Arc::new(FakeRunner::with_program("powershell.exe"));
    win_runner.push_output(Some(0), b"OK\r\n", b"");
    let win = WindowsCredentialManagerBackend::new(
        SharedFakeRunner(win_runner.clone()),
        Duration::from_secs(5),
    );
    assert!(win.health_check().available);
    win.set(&cred, &SensitiveString::new(SYNTH_MCP_TOKEN))
        .unwrap();
    let sent_script = String::from_utf8(win_runner.calls()[0].stdin.clone().unwrap()).unwrap();
    let b64_start = sent_script.rfind(",'").unwrap() + 2;
    let b64_end = sent_script[b64_start..].find('\'').unwrap() + b64_start;
    let encoded = &sent_script[b64_start..b64_end];

    win_runner.push_output(Some(0), format!("OK:{encoded}\r\n").as_bytes(), b"");
    win_runner.push_output(Some(0), b"NOT_FOUND\r\n", b"");
    win_runner.push_output(Some(0), b"ACCESS_DENIED\r\n", b"");
    win_runner.push_output(Some(0), b"OK:!!!invalid-base64!!!\r\n", b"");
    win_runner.push_output(Some(0), b"OK\r\n", b"");
    win_runner.push_output(Some(0), b"NOT_FOUND\r\n", b"");

    assert_eq!(win.get(&cred).unwrap().expose(), SYNTH_MCP_TOKEN);
    assert_eq!(win.get(&cred).unwrap_err(), KeychainError::NotFound);
    assert_eq!(win.get(&cred).unwrap_err(), KeychainError::AccessDenied);
    assert!(matches!(
        win.get(&cred),
        Err(KeychainError::InvalidSecret { .. })
    ));
    assert!(win.delete(&cred).unwrap());
    assert!(!win.delete(&cred).unwrap());
}

#[test]
fn caching_store_rotates_on_ttl_and_fails_closed_when_inner_locks() {
    let inner = Arc::new(InMemoryKeychain::new());
    let cred = CredentialRef::for_account("anthropic-api-key").unwrap();
    inner
        .set(&cred, &SensitiveString::new(SYNTH_ANTHROPIC))
        .unwrap();

    let clock = ManualClock::new();
    let cache = CachingCredentialStore::with_clock(
        inner.clone(),
        Duration::from_secs(30),
        4,
        clock.clone(),
    )
    .unwrap();

    // First fetch populates cache.
    assert_eq!(cache.get(&cred).unwrap().expose(), SYNTH_ANTHROPIC);
    assert_eq!(cache.cached_len(), 1);

    // Rotate in inner store: before TTL expires, cached value is served.
    inner
        .set(&cred, &SensitiveString::new(SYNTH_OPENAI))
        .unwrap();
    clock.advance(Duration::from_secs(15));
    assert_eq!(cache.get(&cred).unwrap().expose(), SYNTH_ANTHROPIC);

    // After TTL expires, cache refreshes and observes rotated key.
    clock.advance(Duration::from_secs(20));
    assert_eq!(cache.get(&cred).unwrap().expose(), SYNTH_OPENAI);

    // If inner store locks and TTL expires, cache MUST fail closed (never serve stale key).
    inner.set_fault(KeychainFault::Fail(KeychainError::AccessDenied));
    clock.advance(Duration::from_secs(31));
    assert_eq!(cache.get(&cred).unwrap_err(), KeychainError::AccessDenied);
    assert_eq!(cache.cached_len(), 0);

    // Clear fault, fetch again, then close_and_clear permanently seals cache.
    inner.clear_fault();
    assert_eq!(cache.get(&cred).unwrap().expose(), SYNTH_OPENAI);
    cache.close_and_clear();
    assert_eq!(cache.cached_len(), 0);
    assert!(matches!(
        cache.get(&cred),
        Err(KeychainError::Internal { .. })
    ));
}

#[test]
fn mcp_and_upstream_bindings_enforce_allowlists_and_reject_dangerous_targets() {
    // Dangerous env vars rejected fail-closed.
    for forbidden in [
        "PATH=acc",
        "LD_PRELOAD=acc",
        "LD_CUSTOM_VAR=acc",
        "DYLD_INSERT_LIBRARIES=acc",
        "NODE_OPTIONS=acc",
        "PYTHONPATH=acc",
        "HTTP_PROXY=acc",
        "ANTHROPIC_BASE_URL=acc",
        "LOCALSHIELD_AUDIT_LOG=acc",
        "1INVALID=acc",
        "BAD-NAME=acc",
        "MISSING_EQUALS",
    ] {
        assert!(
            McpStdioEnvBinding::parse(forbidden, DEFAULT_KEYCHAIN_SERVICE).is_err(),
            "expected rejection for `{forbidden}`"
        );
    }

    // Duplicate env vars (case-insensitive) rejected fail-closed.
    let store = InMemoryKeychain::new();
    let ref_a = CredentialRef::for_account("tok-a").unwrap();
    store
        .set(&ref_a, &SensitiveString::new(SYNTH_MCP_TOKEN))
        .unwrap();
    let b1 = McpStdioEnvBinding::parse("GITHUB_TOKEN=tok-a", DEFAULT_KEYCHAIN_SERVICE).unwrap();
    let b2 = McpStdioEnvBinding::parse("github_token=tok-a", DEFAULT_KEYCHAIN_SERVICE).unwrap();
    assert!(resolve_stdio_env(&[b1.clone(), b2], &store).is_err());

    let ok = resolve_stdio_env(&[b1], &store).unwrap();
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].0, "GITHUB_TOKEN");
    assert_eq!(ok[0].1.expose(), SYNTH_MCP_TOKEN);

    // Dangerous HTTP headers rejected fail-closed.
    for bad_header in [
        "host",
        "Host",
        "content-length",
        "connection",
        "origin",
        "cookie",
        "mcp-session-id",
        "bad header",
        "",
    ] {
        assert!(
            McpHttpAuthScheme::custom_header(bad_header).is_err(),
            "expected header rejection for `{bad_header}`"
        );
    }

    let custom = McpHttpAuthScheme::custom_header("X-MCP-Api-Key").unwrap();
    assert_eq!(custom.header_name(), "x-mcp-api-key");
    let binding = McpHttpAuthBinding::new(custom, ref_a.clone());
    let (hdr_name, hdr_val) = binding.resolve_header(&store).unwrap();
    assert_eq!(hdr_name, "x-mcp-api-key");
    assert_eq!(hdr_val.expose(), SYNTH_MCP_TOKEN);

    // UpstreamAuthConfig preflight fails closed if missing.
    let cfg = UpstreamAuthConfig {
        anthropic: Some(CredentialRef::for_account("missing-key").unwrap()),
        openai: None,
    };
    assert_eq!(cfg.preflight(&store).unwrap_err(), KeychainError::NotFound);

    // Health check reflects Unavailable fault cleanly.
    store.set_fault(KeychainFault::Fail(KeychainError::Unavailable {
        backend: KeychainBackendKind::InMemory,
        reason: Cow::Borrowed("simulated daemon outage"),
    }));
    let health: BackendHealth = store.health_check();
    assert!(!health.available);
}

#[test]
fn macos_interactive_failure_and_overlong_write_fail_closed() {
    let runner = Arc::new(FakeRunner::with_program("/usr/bin/security"));
    let mac = MacOsKeychainBackend::new(SharedFakeRunner(runner.clone()), Duration::from_secs(5));
    let cred = CredentialRef::new("localshield", "fixture").unwrap();
    for diagnostic in [
        "User canceled the operation.",
        "The keychain is locked.",
        "A default keychain could not be found.",
        "The user name or passphrase you entered is not correct.",
        "Unexpected helper diagnostic",
    ] {
        runner.push_output(Some(0), b"", diagnostic.as_bytes());
        let err = mac
            .set(&cred, &SensitiveString::new(SYNTH_MCP_TOKEN))
            .unwrap_err();
        assert!(!err.to_string().contains(diagnostic));
    }
    let count = runner.calls().len();
    assert!(matches!(
        mac.set(&cred, &SensitiveString::new("x".repeat(2048))),
        Err(KeychainError::InvalidSecret { .. })
    ));
    assert_eq!(runner.calls().len(), count);
}

#[test]
fn macos_get_distinguishes_printable_hex_from_hex_encoded_utf8() {
    let runner = Arc::new(FakeRunner::with_program("/usr/bin/security"));
    let mac = MacOsKeychainBackend::new(SharedFakeRunner(runner.clone()), Duration::from_secs(5));
    let cred = CredentialRef::new("localshield", "fixture").unwrap();
    for (wire, value) in [
        ("password: \"70617373c3bc\"\n", "70617373c3bc"),
        ("password: 0x70617373C3BC\n", "passü"),
        ("password: 0x70617373C3BC  \"pass\\303\\274\"\n", "passü"),
        ("password: 0xC3BCC39FE282AC \n", "üß€"),
        ("password: \"abc\"def\"\n", "abc\"def"),
        ("password: 0x615C62  \"a\\134b\"\n", "a\\b"),
    ] {
        runner.push_output(Some(0), b"attributes:\n", wire.as_bytes());
        assert_eq!(mac.get(&cred).unwrap().expose(), value);
    }
    assert!(
        runner
            .calls()
            .iter()
            .all(|call| call.args.last().map(String::as_str) == Some("-g"))
    );
    for wire in [
        "password: 0x123\n",
        "password: 0x010A\n",
        "password: 0xQQ\n",
        "password: \"abc\"\nwarning\n",
        "User canceled the operation.",
        "password: 0xFF\n",
    ] {
        runner.push_output(Some(0), b"", wire.as_bytes());
        assert!(mac.get(&cred).is_err());
    }
}

#[test]
fn linux_delete_clears_corrupted_entries_without_parsing_the_secret() {
    let runner = Arc::new(FakeRunner::with_program("secret-tool"));
    let linux =
        LinuxSecretServiceBackend::new(SharedFakeRunner(runner.clone()), Duration::from_secs(5));
    let cred = CredentialRef::new("localshield", "fixture").unwrap();
    for invalid in [
        b"bad\nline".to_vec(),
        vec![0xff, 0x80],
        vec![b'x'; 16385],
        vec![0],
    ] {
        runner.push_output(Some(0), &invalid, b"");
        runner.push_output(Some(0), b"", b"");
        assert!(linux.delete(&cred).unwrap());
    }
    runner.push_output(Some(0), b"", b"");
    assert!(!linux.delete(&cred).unwrap());
    runner.push_output(Some(1), b"", b"Collection is locked");
    assert_eq!(linux.delete(&cred), Err(KeychainError::AccessDenied));
    assert_eq!(
        runner
            .calls()
            .iter()
            .filter(|c| c.args[0] == "clear")
            .count(),
        4
    );
}

#[test]
fn windows_blob_limit_is_in_bytes_and_invalid_size_is_actionable() {
    let runner = Arc::new(FakeRunner::with_program("powershell.exe"));
    let windows = WindowsCredentialManagerBackend::new(
        SharedFakeRunner(runner.clone()),
        Duration::from_secs(5),
    );
    let cred = CredentialRef::new("localshield", "fixture").unwrap();
    runner.push_output(Some(0), b"OK\n", b"");
    windows
        .set(&cred, &SensitiveString::new("ü".repeat(1280)))
        .unwrap();
    runner.push_output(Some(0), b"ERROR:1783\n", b"");
    for value in ["ü".repeat(1281), "fixture".to_owned()] {
        let err = windows
            .set(&cred, &SensitiveString::new(value))
            .unwrap_err();
        assert!(matches!(err, KeychainError::InvalidSecret { .. }));
        assert!(err.to_string().contains("2560"));
    }
    assert_eq!(runner.calls().len(), 2);
}
