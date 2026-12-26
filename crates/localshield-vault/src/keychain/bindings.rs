//! Credential injection bindings for upstream LLM APIs and MCP servers.

use std::borrow::Cow;
use std::collections::HashSet;

use localshield_core::SensitiveString;

use super::{
    CredentialRef, CredentialStore, KeychainError, validate_http_header_secret, validate_secret,
};

/// Maximum length of an environment variable or HTTP header name.
const MAX_NAME_LEN: usize = 128;

/// Process-control, dynamic-linker, proxy, and runtime variables that must NEVER
/// be overwritten via `--keychain-env`.
const FORBIDDEN_ENV_VARS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "SHELL",
    "COMSPEC",
    "IFS",
    "ENV",
    "BASH_ENV",
    "CDPATH",
    "ZDOTDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_CONFIG",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUSTFLAGS",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "LOCALSHIELD_AUDIT_LOG",
];

/// HTTP headers that must never be targeted by a custom MCP auth binding.
const FORBIDDEN_HTTP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
    "content-type",
    "content-encoding",
    "accept",
    "accept-encoding",
    "origin",
    "referer",
    "cookie",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
];

/// Upstream LLM API key references injected by the loopback HTTP proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamAuthConfig {
    /// Keychain reference for Anthropic `/v1/messages` (`x-api-key` header).
    pub anthropic: Option<CredentialRef>,
    /// Keychain reference for OpenAI `/v1/chat/completions` & `/v1/responses` (`Authorization: Bearer <key>`).
    pub openai: Option<CredentialRef>,
}

impl UpstreamAuthConfig {
    /// Returns `true` if no upstream keychain credentials are configured.
    pub const fn is_empty(&self) -> bool {
        self.anthropic.is_none() && self.openai.is_none()
    }

    /// Preflights every configured credential before opening a listener socket (fail-closed).
    pub fn preflight(&self, store: &dyn CredentialStore) -> Result<(), KeychainError> {
        if let Some(ref cred) = self.anthropic {
            let secret = store.get(cred)?;
            validate_http_header_secret(&secret, false)?;
            drop(secret);
        }
        if let Some(ref cred) = self.openai {
            let secret = store.get(cred)?;
            validate_http_header_secret(&secret, false)?;
            drop(secret);
        }
        Ok(())
    }

    /// Resolves the Anthropic `x-api-key` header value when configured.
    pub fn resolve_anthropic_header(
        &self,
        store: &dyn CredentialStore,
    ) -> Result<Option<SensitiveString>, KeychainError> {
        let Some(ref cred) = self.anthropic else {
            return Ok(None);
        };
        let secret = store.get(cred)?;
        validate_http_header_secret(&secret, false)?;
        Ok(Some(secret))
    }

    /// Resolves the OpenAI `Authorization: Bearer <key>` header value when configured.
    pub fn resolve_openai_header(
        &self,
        store: &dyn CredentialStore,
    ) -> Result<Option<SensitiveString>, KeychainError> {
        let Some(ref cred) = self.openai else {
            return Ok(None);
        };
        let secret = store.get(cred)?;
        validate_http_header_secret(&secret, false)?;
        let mut header_val = String::with_capacity("Bearer ".len() + secret.len());
        header_val.push_str("Bearer ");
        header_val.push_str(secret.expose());
        drop(secret);
        Ok(Some(SensitiveString::new(header_val)))
    }
}

/// Binding that injects one OS keychain secret into a local `stdio` MCP subprocess environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpStdioEnvBinding {
    env_var: String,
    credential: CredentialRef,
}

impl McpStdioEnvBinding {
    /// Creates and validates an environment-variable-to-keychain binding.
    pub fn new(
        env_var: impl Into<String>,
        credential: CredentialRef,
    ) -> Result<Self, KeychainError> {
        let env_var = env_var.into();
        validate_env_var_name(&env_var)?;
        Ok(Self {
            env_var,
            credential,
        })
    }

    /// Parses `ENV_VAR=<account>` or `ENV_VAR=keychain://<service>/<account>`.
    pub fn parse(spec: &str, default_service: &str) -> Result<Self, KeychainError> {
        let Some((var, cred_raw)) = spec.split_once('=') else {
            return Err(KeychainError::InvalidReference {
                reason: Cow::Borrowed("expected ENV_VAR=ACCOUNT or ENV_VAR=keychain://..."),
            });
        };
        let credential = CredentialRef::parse(cred_raw, default_service)?;
        Self::new(var, credential)
    }

    /// Target child environment variable name.
    pub fn env_var(&self) -> &str {
        &self.env_var
    }

    /// Keychain credential reference.
    pub fn credential(&self) -> &CredentialRef {
        &self.credential
    }
}

/// Validates a child environment variable name against POSIX syntax and the process-control denylist.
pub fn validate_env_var_name(name: &str) -> Result<(), KeychainError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(KeychainError::InvalidReference {
            reason: Cow::Borrowed("environment variable name must be 1..=128 ASCII bytes"),
        });
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(KeychainError::InvalidReference {
            reason: Cow::Borrowed("environment variable name must match [A-Za-z_][A-Za-z0-9_]*"),
        });
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || FORBIDDEN_ENV_VARS.contains(&upper.as_str())
    {
        return Err(KeychainError::InvalidReference {
            reason: Cow::Borrowed(
                "refusing to inject keychain secret into protected process/loader environment variable",
            ),
        });
    }
    Ok(())
}

/// Resolves all `stdio` MCP environment bindings fail-closed before launching the child process.
///
/// Rejects duplicate variable names (case-insensitively) and returns zeroizing [`SensitiveString`]s.
pub fn resolve_stdio_env(
    bindings: &[McpStdioEnvBinding],
    store: &dyn CredentialStore,
) -> Result<Vec<(String, SensitiveString)>, KeychainError> {
    let mut seen = HashSet::with_capacity(bindings.len());
    let mut resolved = Vec::with_capacity(bindings.len());
    for binding in bindings {
        validate_env_var_name(&binding.env_var)?;
        let key = binding.env_var.to_ascii_uppercase();
        if !seen.insert(key) {
            return Err(KeychainError::InvalidReference {
                reason: Cow::Borrowed("duplicate MCP keychain environment variable binding"),
            });
        }
        let secret = store.get(&binding.credential)?;
        validate_secret(&secret)?;
        resolved.push((binding.env_var.clone(), secret));
    }
    Ok(resolved)
}

/// Outbound HTTP authentication header format for Streamable HTTP MCP servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpHttpAuthScheme {
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// `Authorization: <secret>` (for schemes such as `Basic ...` or `Token ...`).
    RawAuthorization,
    /// `<custom-header>: <secret>` (normalized lowercase header name).
    CustomHeader(String),
}

impl McpHttpAuthScheme {
    /// Validates and constructs a custom authentication header name.
    pub fn custom_header(name: impl Into<String>) -> Result<Self, KeychainError> {
        let raw = name.into();
        if raw.is_empty() || raw.len() > MAX_NAME_LEN {
            return Err(KeychainError::InvalidReference {
                reason: Cow::Borrowed("HTTP header name must be 1..=128 ASCII bytes"),
            });
        }
        let valid_token = raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        });
        if !valid_token {
            return Err(KeychainError::InvalidReference {
                reason: Cow::Borrowed("invalid HTTP header token characters"),
            });
        }
        let lower = raw.to_ascii_lowercase();
        if FORBIDDEN_HTTP_HEADERS.contains(&lower.as_str()) {
            return Err(KeychainError::InvalidReference {
                reason: Cow::Borrowed(
                    "refusing to inject keychain credential into protected HTTP/MCP header",
                ),
            });
        }
        if lower == "authorization" {
            return Ok(Self::RawAuthorization);
        }
        Ok(Self::CustomHeader(lower))
    }

    /// Lowercase HTTP header name targeted by this scheme.
    pub fn header_name(&self) -> &str {
        match self {
            Self::Bearer | Self::RawAuthorization => "authorization",
            Self::CustomHeader(name) => name.as_str(),
        }
    }
}

/// Keychain credential binding for outbound Streamable HTTP MCP requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpHttpAuthBinding {
    scheme: McpHttpAuthScheme,
    credential: CredentialRef,
}

impl McpHttpAuthBinding {
    /// Creates an outbound MCP HTTP authentication binding.
    pub fn new(scheme: McpHttpAuthScheme, credential: CredentialRef) -> Self {
        Self { scheme, credential }
    }

    /// Lowercase HTTP header name that will be set on upstream requests.
    pub fn header_name(&self) -> &str {
        self.scheme.header_name()
    }

    /// Authentication scheme.
    pub fn scheme(&self) -> &McpHttpAuthScheme {
        &self.scheme
    }

    /// Keychain credential reference.
    pub fn credential(&self) -> &CredentialRef {
        &self.credential
    }

    /// Preflights the bound credential before opening the local MCP listener (fail-closed).
    pub fn preflight(&self, store: &dyn CredentialStore) -> Result<(), KeychainError> {
        let (_, value) = self.resolve_header(store)?;
        drop(value);
        Ok(())
    }

    /// Resolves `(header_name, header_value)` from `store` inside a zeroizing [`SensitiveString`].
    pub fn resolve_header(
        &self,
        store: &dyn CredentialStore,
    ) -> Result<(String, SensitiveString), KeychainError> {
        let secret = store.get(&self.credential)?;
        let header_value = match &self.scheme {
            McpHttpAuthScheme::Bearer => {
                validate_http_header_secret(&secret, false)?;
                let mut formatted = String::with_capacity("Bearer ".len() + secret.len());
                formatted.push_str("Bearer ");
                formatted.push_str(secret.expose());
                drop(secret);
                SensitiveString::new(formatted)
            }
            McpHttpAuthScheme::RawAuthorization => {
                validate_http_header_secret(&secret, true)?;
                secret
            }
            McpHttpAuthScheme::CustomHeader(_) => {
                validate_http_header_secret(&secret, true)?;
                secret
            }
        };
        Ok((self.header_name().to_owned(), header_value))
    }
}
