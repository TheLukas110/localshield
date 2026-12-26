//! Ephemeral RAM-only keychain mock for headless CI and deterministic chaos testing.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;
use std::time::Duration;

use localshield_core::SensitiveString;

use super::{
    BackendHealth, CredentialRef, CredentialStore, KeychainBackendKind, KeychainError,
    validate_secret,
};

/// Configurable fault injection for fail-closed chaos tests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum KeychainFault {
    /// Normal operation.
    #[default]
    None,
    /// Fail every store operation with the given error.
    Fail(KeychainError),
    /// Sleep for the given duration before proceeding (for timeout tests).
    Delay(Duration),
    /// Panic inside the store operation (for fail-closed panic-boundary tests).
    Panic,
}

struct MemoryState {
    entries: HashMap<CredentialRef, SensitiveString>,
    fault: KeychainFault,
}

/// Thread-safe, RAM-only [`CredentialStore`] for offline tests and headless CI.
///
/// All secrets are stored as [`SensitiveString`] and zeroized on deletion, `clear_all`,
/// or `Drop`. `Debug` never exposes stored secret values.
pub struct InMemoryKeychain {
    state: RwLock<MemoryState>,
}

impl Default for InMemoryKeychain {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryKeychain {
    /// Creates an empty in-memory keychain.
    pub fn new() -> Self {
        Self {
            state: RwLock::new(MemoryState {
                entries: HashMap::new(),
                fault: KeychainFault::None,
            }),
        }
    }

    /// Injects a fault applied to subsequent `get`, `set`, `delete`, and `exists` calls.
    pub fn set_fault(&self, fault: KeychainFault) {
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.fault = fault;
    }

    /// Clears any active fault injection.
    pub fn clear_fault(&self) {
        self.set_fault(KeychainFault::None);
    }

    /// Drops and zeroizes all stored entries immediately.
    pub fn clear_all(&self) {
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.entries.clear();
    }

    /// Returns the number of stored entries.
    pub fn len(&self) -> Result<usize, KeychainError> {
        let guard = self.state.read().map_err(|_| poisoned())?;
        Ok(guard.entries.len())
    }

    /// Returns `true` when no entries are stored.
    pub fn is_empty(&self) -> Result<bool, KeychainError> {
        Ok(self.len()? == 0)
    }

    fn apply_fault(&self) -> Result<(), KeychainError> {
        let fault = {
            let guard = self.state.read().map_err(|_| poisoned())?;
            guard.fault.clone()
        };
        match fault {
            KeychainFault::None => Ok(()),
            KeychainFault::Fail(err) => Err(err),
            KeychainFault::Delay(duration) => {
                std::thread::sleep(duration);
                Ok(())
            }
            KeychainFault::Panic => panic!("injected keychain fault panic"),
        }
    }
}

impl fmt::Debug for InMemoryKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (count, fault) = self
            .state
            .read()
            .ok()
            .map(|s| (Some(s.entries.len()), Some(s.fault.clone())))
            .unwrap_or((None, None));
        f.debug_struct("InMemoryKeychain")
            .field("backend", &KeychainBackendKind::InMemory)
            .field("entry_count", &count)
            .field("fault", &fault)
            .finish()
    }
}

impl Drop for InMemoryKeychain {
    fn drop(&mut self) {
        match self.state.get_mut() {
            Ok(state) => state.entries.clear(),
            Err(poisoned) => poisoned.into_inner().entries.clear(),
        }
    }
}

impl CredentialStore for InMemoryKeychain {
    fn backend_kind(&self) -> KeychainBackendKind {
        KeychainBackendKind::InMemory
    }

    fn health_check(&self) -> BackendHealth {
        match self.state.read() {
            Ok(guard) => match &guard.fault {
                KeychainFault::Fail(KeychainError::Unavailable { reason, .. }) => BackendHealth {
                    backend: KeychainBackendKind::InMemory,
                    available: false,
                    detail: reason.clone(),
                },
                _ => BackendHealth {
                    backend: KeychainBackendKind::InMemory,
                    available: true,
                    detail: Cow::Borrowed("ephemeral in-memory keychain ready"),
                },
            },
            Err(_) => BackendHealth {
                backend: KeychainBackendKind::InMemory,
                available: false,
                detail: Cow::Borrowed("in-memory keychain lock poisoned"),
            },
        }
    }

    fn get(&self, reference: &CredentialRef) -> Result<SensitiveString, KeychainError> {
        self.apply_fault()?;
        let guard = self.state.read().map_err(|_| poisoned())?;
        let secret = guard
            .entries
            .get(reference)
            .cloned()
            .ok_or(KeychainError::NotFound)?;
        validate_secret(&secret)?;
        Ok(secret)
    }

    fn set(
        &self,
        reference: &CredentialRef,
        secret: &SensitiveString,
    ) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        self.apply_fault()?;
        let mut guard = self.state.write().map_err(|_| poisoned())?;
        guard.entries.insert(reference.clone(), secret.clone());
        Ok(())
    }

    fn delete(&self, reference: &CredentialRef) -> Result<bool, KeychainError> {
        self.apply_fault()?;
        let mut guard = self.state.write().map_err(|_| poisoned())?;
        Ok(guard.entries.remove(reference).is_some())
    }
}

fn poisoned() -> KeychainError {
    KeychainError::Internal {
        reason: Cow::Borrowed("in-memory keychain lock poisoned"),
    }
}
