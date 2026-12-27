//! Fail-closed single-instance guard with loopback focus-wakeup signaling (BS-15).
//!
//! Uses an OS-managed exclusive file lock (`fs2::FileExt::try_lock_exclusive`) so crashes or
//! `SIGKILL` release the lock automatically, paired with a `0600` wakeup descriptor holding an
//! ephemeral `127.0.0.1:<port>` and a 256-bit random token verified in constant time.

use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fs2::FileExt;
use localshield_cli::audit_cmd::write_restricted_file;
use ring::rand::{SecureRandom, SystemRandom};

const LOCK_FILENAME: &str = "desktop.instance.lock";
const WAKEUP_FILENAME: &str = "desktop.instance.wakeup";
const MAX_WAKEUP_BYTES: u64 = 1024;
const TOKEN_BYTES: usize = 32;
const TOKEN_HEX_LEN: usize = TOKEN_BYTES * 2;
const SECONDARY_RETRY_ATTEMPTS: usize = 20;
const SECONDARY_RETRY_DELAY: Duration = Duration::from_millis(50);
const IO_TIMEOUT: Duration = Duration::from_millis(500);

/// Result of attempting to claim the single-instance lock for the desktop app.
#[derive(Debug)]
pub enum InstanceLockOutcome {
    /// This process owns the exclusive desktop instance lock.
    Primary(SingleInstanceGuard),
    /// Another instance is already running and acknowledged the loopback focus wakeup.
    SecondarySignaled,
}

/// Active single-instance lock and loopback focus-wakeup listener.
///
/// Dropping the guard cleanly stops the wakeup listener thread, removes the wakeup descriptor,
/// and releases the exclusive OS file lock.
pub struct SingleInstanceGuard {
    lock_file: File,
    wakeup_path: PathBuf,
    listener: Option<TcpListener>,
    port: u16,
    token: Vec<u8>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for SingleInstanceGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleInstanceGuard")
            .field("port", &self.port)
            .field("listener_running", &self.thread.is_some())
            .finish_non_exhaustive()
    }
}

impl SingleInstanceGuard {
    /// Returns the ephemeral `127.0.0.1` port bound for focus-wakeup notifications.
    pub const fn wakeup_port(&self) -> u16 {
        self.port
    }

    /// Starts the background loopback listener that invokes `on_focus` whenever a secondary
    /// instance presents the matching 256-bit wakeup token.
    pub fn start_wakeup_listener<F>(&mut self, on_focus: F) -> Result<(), String>
    where
        F: Fn() + Send + 'static,
    {
        let Some(listener) = self.listener.take() else {
            return Ok(());
        };
        let token = self.token.clone();
        let shutdown = Arc::clone(&self.shutdown);
        let handle = thread::Builder::new()
            .name("localshield-wakeup".to_owned())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        continue;
                    };
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    let mut line = String::new();
                    let mut reader = BufReader::new(Read::by_ref(&mut stream).take(128));
                    let _ = reader.read_line(&mut line);
                    let trimmed = line.trim();
                    if let Some(presented) = trimmed.strip_prefix("SHOW ") {
                        if constant_time_eq(presented.as_bytes(), &token) {
                            let _ = stream.write_all(b"OK\n");
                            let _ = stream.flush();
                            on_focus();
                        }
                    }
                }
            })
            .map_err(|_| "failed to spawn single-instance wakeup listener thread".to_owned())?;
        self.thread = Some(handle);
        Ok(())
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.wakeup_path);
        let _ = fs2::FileExt::unlock(&self.lock_file);
    }
}

/// Acquires the single-instance exclusive lock inside `lock_dir`, or signals the running primary
/// instance to show and focus its dashboard window.
pub fn acquire_single_instance(lock_dir: &Path) -> Result<InstanceLockOutcome, String> {
    ensure_safe_lock_dir(lock_dir)?;
    let lock_path = lock_dir.join(LOCK_FILENAME);
    let wakeup_path = lock_dir.join(WAKEUP_FILENAME);
    let lock_file = open_lock_file(&lock_path)?;

    match lock_file.try_lock_exclusive() {
        Ok(()) => {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|_| "failed to bind loopback single-instance wakeup socket".to_owned())?;
            let port = listener
                .local_addr()
                .map_err(|_| "failed to inspect single-instance wakeup port".to_owned())?
                .port();
            let token = generate_token()?;
            let descriptor = format!("{port} {token}\n");
            write_restricted_file(&wakeup_path, descriptor.as_bytes())
                .map_err(|_| "failed to write single-instance wakeup descriptor".to_owned())?;
            Ok(InstanceLockOutcome::Primary(SingleInstanceGuard {
                lock_file,
                wakeup_path,
                listener: Some(listener),
                port,
                token: token.into_bytes(),
                shutdown: Arc::new(AtomicBool::new(false)),
                thread: None,
            }))
        }
        Err(err) if is_lock_contended(&err) => {
            if signal_existing_instance(&wakeup_path) {
                Ok(InstanceLockOutcome::SecondarySignaled)
            } else {
                Err(
                    "another localshield-desktop instance is already running (focus wakeup timed out)"
                        .to_owned(),
                )
            }
        }
        Err(_) => Err("failed to acquire single-instance lock".to_owned()),
    }
}

fn is_lock_contended(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::WouldBlock || err.kind() == fs2::lock_contended_error().kind()
}

fn ensure_safe_lock_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("single-instance lock directory must not be empty".to_owned());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("single-instance lock directory must be a real directory".to_owned());
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|_| "failed to create single-instance lock directory".to_owned())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
            Ok(())
        }
        Err(_) => Err("cannot inspect single-instance lock directory".to_owned()),
    }
}

fn open_lock_file(path: &Path) -> Result<File, String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("single-instance lock path must be a regular file".to_owned());
        }
    }

    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| "failed to open single-instance lock file".to_owned())?;
        File::from(fd)
    };

    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| "failed to open single-instance lock file".to_owned())?;

    let meta = file
        .metadata()
        .map_err(|_| "failed to inspect single-instance lock file".to_owned())?;
    if !meta.is_file() {
        return Err("single-instance lock path is not a regular file".to_owned());
    }
    Ok(file)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_token() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut raw = [0u8; TOKEN_BYTES];
    rng.fill(&mut raw)
        .map_err(|_| "failed to generate single-instance wakeup token".to_owned())?;
    let mut hex = String::with_capacity(TOKEN_HEX_LEN);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn read_wakeup_descriptor(path: &Path) -> Option<(u16, String)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_WAKEUP_BYTES {
        return None;
    }

    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        File::from(fd)
    };

    #[cfg(not(unix))]
    let mut file = File::open(path).ok()?;

    let mut raw = String::new();
    Read::by_ref(&mut file)
        .take(MAX_WAKEUP_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_WAKEUP_BYTES {
        return None;
    }

    let mut parts = raw.split_whitespace();
    let port: u16 = parts.next()?.parse().ok()?;
    let token = parts.next()?;
    if port == 0
        || parts.next().is_some()
        || token.len() != TOKEN_HEX_LEN
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((port, token.to_owned()))
}

fn signal_existing_instance(wakeup_path: &Path) -> bool {
    for _ in 0..SECONDARY_RETRY_ATTEMPTS {
        if let Some((port, token)) = read_wakeup_descriptor(wakeup_path) {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, IO_TIMEOUT) {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                let payload = format!("SHOW {token}\n");
                if stream.write_all(payload.as_bytes()).is_ok() {
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let mut reply = String::new();
                    if Read::by_ref(&mut stream)
                        .take(32)
                        .read_to_string(&mut reply)
                        .is_ok()
                        && reply.trim() == "OK"
                    {
                        return true;
                    }
                }
            }
        }
        thread::sleep(SECONDARY_RETRY_DELAY);
    }
    false
}
