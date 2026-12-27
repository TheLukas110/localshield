//! Register termination handlers before opening a listener or spawning a child.
//! Keep handles to the process-local stores until pending audit writes finish.

use localshield_core::AuditSink;
use localshield_vault::{
    CachingCredentialStore, CredentialStore, InMemoryVault, keychain::cache::DEFAULT_CACHE_TTL,
};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
pub(crate) fn signal() -> io::Result<impl Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    })
}

#[cfg(windows)]
pub(crate) fn signal() -> io::Result<impl Future<Output = ()> + Send + 'static> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    let mut stop = tokio::signal::windows::ctrl_break()?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = stop.recv() => {},
        }
    })
}

pub(crate) struct Resources {
    pub(crate) vault: Arc<InMemoryVault>,
    pub(crate) audit: Arc<dyn AuditSink>,
    pub(crate) cancelled: Arc<AtomicBool>,
    cache: Option<Arc<CachingCredentialStore>>,
}

impl Resources {
    pub(crate) fn new(audit: Arc<dyn AuditSink>) -> Self {
        Self {
            vault: Arc::new(InMemoryVault::new()),
            audit,
            cancelled: Arc::new(AtomicBool::new(false)),
            cache: None,
        }
    }

    pub(crate) fn cached(
        &mut self,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Arc<dyn CredentialStore>, &'static str> {
        let cache = Arc::new(
            CachingCredentialStore::new(store, DEFAULT_CACHE_TTL)
                .map_err(|_| "keychain cache unavailable")?,
        );
        self.cache = Some(cache.clone());
        Ok(cache)
    }

    pub(crate) fn close(self) -> Result<(), &'static str> {
        self.cancelled.store(true, Ordering::Release);
        if let Some(cache) = self.cache {
            cache.close_and_clear();
        }
        let vault = self
            .vault
            .close_and_clear()
            .map_err(|_| "vault shutdown failed");
        let audit = self.audit.flush().map_err(|_| "audit flush failed");
        vault.and(audit)
    }
}
