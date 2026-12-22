//! Plaintext container that cannot leak through logs or serialization.

use std::fmt;

use zeroize::Zeroize;

/// Owned plaintext of a detected secret or PII value.
///
/// Guarantees (Invariants 4 & 5):
/// * `Debug` prints only `SensitiveString(<redacted, N bytes>)`.
/// * No `Display`, no `Serialize` — it is impossible to put this type into an
///   audit event or a `serde`-based log record.
/// * The heap buffer is zeroized on drop.
///
/// Access the plaintext explicitly via [`SensitiveString::expose`]; every call site
/// is therefore greppable during security review.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct SensitiveString(String);

impl SensitiveString {
    /// Wraps a plaintext value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the plaintext. Use only where the plaintext is genuinely required
    /// (vault lookups, rehydration). Never pass the result to a logger.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Length of the plaintext in bytes (safe to log).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the plaintext is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SensitiveString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SensitiveString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SensitiveString(<redacted, {} bytes>)", self.0.len())
    }
}

impl Drop for SensitiveString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_contains_plaintext() {
        let s = SensitiveString::new("sk-ant-FAKE-TEST-KEY-123");
        let dbg = format!("{s:?}");
        assert!(
            !dbg.contains("sk-ant"),
            "debug output leaked plaintext: {dbg}"
        );
        assert!(dbg.contains("24 bytes"));
        // Pretty debug too.
        let pretty = format!("{s:#?}");
        assert!(!pretty.contains("FAKE"));
    }

    #[test]
    fn expose_returns_plaintext() {
        let s = SensitiveString::from("DE89370400440532013000");
        assert_eq!(s.expose(), "DE89370400440532013000");
        assert_eq!(s.len(), 22);
        assert!(!s.is_empty());
    }

    #[test]
    fn nested_debug_is_redacted() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Wrapper {
            value: SensitiveString,
        }
        let w = Wrapper {
            value: SensitiveString::from("max.mustermann@example.test"),
        };
        assert!(!format!("{w:?}").contains("mustermann"));
    }
}
