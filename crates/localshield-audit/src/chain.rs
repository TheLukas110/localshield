//! Append-only, SHA-256 hash-chained JSONL audit log (ADR-006).
//!
//! Every written record is chained to the previous record's digest so broken
//! links, gaps, reordering, duplication and partial records fail verification.
//! Detecting removal of complete tail records or a recomputed chain requires a
//! previously trusted head hash (e.g. from a receipt).

use std::borrow::Cow;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fs2::FileExt;
use localshield_core::{AuditAction, AuditError, AuditEvent, AuditSink};
use serde::{Deserialize, Serialize};

use crate::sha256::sha256_hex;

// Limit both the reader and writer so an unterminated line cannot exhaust RAM.
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;

fn io_error(reason: &'static str) -> AuditError {
    AuditError::Io {
        reason: Cow::Borrowed(reason),
    }
}

// Do not strand workers (or shutdown) behind an unrelated process. Retry
// contention only, for less than the default two-second audit budget.
fn lock_log(
    file: &File,
    exclusive: bool,
    check: &dyn Fn() -> Result<(), AuditError>,
) -> Result<(), AuditError> {
    let start = Instant::now();
    loop {
        check()?;
        let result = if exclusive {
            FileExt::try_lock_exclusive(file)
        } else {
            FileExt::try_lock_shared(file)
        };
        match result {
            Ok(()) => return Ok(()),
            Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                if start.elapsed() >= Duration::from_secs(1) {
                    return Err(io_error("audit log lock timed out"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Err(io_error("failed to lock audit log")),
        }
    }
}

/// Previous hash used for the first record (`seq = 1`) of a chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const HASH_DOMAIN: &[u8] = b"localshield-audit-v1\0";

/// One persisted JSONL audit record wrapping a plaintext-free [`AuditEvent`]
/// with sequence number and SHA-256 hash-chain links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Strictly increasing 1-based sequence number.
    pub seq: u64,
    /// Lowercase SHA-256 hex digest of the preceding record ([`GENESIS_HASH`] for `seq = 1`).
    pub prev_hash: String,
    /// Lowercase SHA-256 hex digest over domain tag, `seq`, `prev_hash` and `event`.
    pub entry_hash: String,
    /// Plaintext-free event payload from `localshield-core`.
    #[serde(flatten)]
    pub event: AuditEvent,
}

#[derive(Serialize)]
struct HashInput<'a> {
    seq: u64,
    prev_hash: &'a str,
    event: &'a AuditEvent,
}

/// Returns `true` if `hex` is a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the canonical entry hash for `(seq, prev_hash, event)`.
pub fn compute_entry_hash(
    seq: u64,
    prev_hash: &str,
    event: &AuditEvent,
) -> Result<String, AuditError> {
    if !is_valid_sha256_hex(prev_hash) {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("prev_hash is not a valid lowercase SHA-256 hex digest"),
        });
    }
    let payload = serde_json::to_vec(&HashInput {
        seq,
        prev_hash,
        event,
    })
    .map_err(|_| AuditError::Serialization {
        reason: Cow::Borrowed("failed to serialize audit record for hashing"),
    })?;
    let mut input = Vec::with_capacity(HASH_DOMAIN.len() + payload.len());
    input.extend_from_slice(HASH_DOMAIN);
    input.extend_from_slice(&payload);
    Ok(sha256_hex(&input))
}

/// Summary returned after verifying an entire audit hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Total number of verified records.
    pub record_count: u64,
    /// Timestamp of the first record (if non-empty).
    pub first_timestamp_utc_ms: Option<u64>,
    /// Timestamp of the last record (if non-empty).
    pub last_timestamp_utc_ms: Option<u64>,
    /// Digest of the latest record, or [`GENESIS_HASH`] when empty.
    pub head_hash: String,
    /// Count of `redacted` events.
    pub redacted: u64,
    /// Count of `blocked` events.
    pub blocked: u64,
    /// Count of `rehydrated` events.
    pub rehydrated: u64,
    /// Count of `allowed` events.
    pub allowed: u64,
}

impl VerifyReport {
    fn empty() -> Self {
        Self {
            record_count: 0,
            first_timestamp_utc_ms: None,
            last_timestamp_utc_ms: None,
            head_hash: GENESIS_HASH.to_owned(),
            redacted: 0,
            blocked: 0,
            rehydrated: 0,
            allowed: 0,
        }
    }

    fn observe(&mut self, record: &AuditRecord) {
        let ts = record.event.timestamp_utc_ms;
        if self.first_timestamp_utc_ms.is_none() {
            self.first_timestamp_utc_ms = Some(ts);
        }
        self.last_timestamp_utc_ms = Some(ts);
        match record.event.action {
            AuditAction::Redacted => self.redacted = self.redacted.saturating_add(1),
            AuditAction::Blocked => self.blocked = self.blocked.saturating_add(1),
            AuditAction::Rehydrated => self.rehydrated = self.rehydrated.saturating_add(1),
            AuditAction::Allowed => self.allowed = self.allowed.saturating_add(1),
        }

        self.record_count = record.seq;
        self.head_hash.clone_from(&record.entry_hash);
    }
}

/// Verifies raw JSONL audit bytes and returns both the summary report and parsed records.
///
/// Fails closed with [`AuditError::ChainBroken`] on any truncation, blank line,
/// invalid JSON, sequence gap, or digest mismatch. Raw line contents are never echoed
/// in error messages.
pub fn verify_bytes(bytes: &[u8]) -> Result<(VerifyReport, Vec<AuditRecord>), AuditError> {
    let mut records = Vec::new();
    let (report, _) = verify_stream(bytes, VerifyReport::empty(), |r| records.push(r))?;
    Ok((report, records))
}

// The same verifier serves full reads, constant-space checks and incremental
// verification of records appended by another process under the file lock.
// The final line buffer lets writers pin the tail without rereading the file.
fn verify_stream(
    mut reader: impl BufRead,
    mut report: VerifyReport,
    mut visit: impl FnMut(AuditRecord),
) -> Result<(VerifyReport, Vec<u8>), AuditError> {
    let mut buf = Vec::new();
    loop {
        if reader
            .fill_buf()
            .map_err(|_| io_error("failed to read audit log file"))?
            .is_empty()
        {
            return Ok((report, buf));
        }
        buf.clear();
        reader
            .by_ref()
            .take(MAX_RECORD_BYTES)
            .read_until(b'\n', &mut buf)
            .map_err(|_| io_error("failed to read audit log file"))?;
        let line = buf.strip_suffix(b"\n").ok_or(AuditError::ChainBroken {
            reason: Cow::Borrowed("audit record too large or truncated (missing trailing newline)"),
        })?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line_no = report
            .record_count
            .checked_add(1)
            .ok_or(AuditError::ChainBroken {
                reason: Cow::Borrowed("audit sequence number overflow"),
            })?;
        if line.is_empty() {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!("empty line detected at line {line_no}")),
            });
        }

        let record: AuditRecord =
            serde_json::from_slice(line).map_err(|_| AuditError::ChainBroken {
                reason: Cow::Owned(format!("invalid audit record JSON at line {line_no}")),
            })?;

        if record.seq != line_no {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!(
                    "sequence mismatch at line {line_no}: expected {line_no}, got {}",
                    record.seq
                )),
            });
        }
        if !is_valid_sha256_hex(&record.prev_hash) {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!("invalid prev_hash format at line {line_no}")),
            });
        }
        if !is_valid_sha256_hex(&record.entry_hash) {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!("invalid entry_hash format at line {line_no}")),
            });
        }
        if record.prev_hash != report.head_hash {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!("prev_hash mismatch at line {line_no}")),
            });
        }

        let computed = compute_entry_hash(record.seq, &record.prev_hash, &record.event)?;
        if record.entry_hash != computed {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!("entry_hash mismatch at line {line_no}")),
            });
        }

        report.observe(&record);
        visit(record);
    }
}

fn read_log(path: &Path, visit: impl FnMut(AuditRecord)) -> Result<VerifyReport, AuditError> {
    let file = File::open(path).map_err(|_| io_error("failed to open audit log file"))?;
    lock_log(&file, false, &|| Ok(()))?;
    verify_stream(BufReader::new(file), VerifyReport::empty(), visit).map(|(report, _)| report)
}

/// Verifies a consistent snapshot line by line without retaining parsed records.
pub fn verify_file(path: &Path) -> Result<VerifyReport, AuditError> {
    read_log(path, |_| {})
}

/// Reads, verifies and returns all records from `path`.
pub fn read_records(path: &Path) -> Result<Vec<AuditRecord>, AuditError> {
    let (_, records) = read_verified_records(path)?;
    Ok(records)
}

/// Reads the log once and returns the verified chain report and its records.
/// This keeps the head hash consistent with the records during concurrent appends.
pub fn read_verified_records(path: &Path) -> Result<(VerifyReport, Vec<AuditRecord>), AuditError> {
    let mut records = Vec::new();
    let report = read_log(path, |r| records.push(r))?;
    Ok((report, records))
}

// Pin the last verified line, including its delimiter. A size check alone
// cannot detect a changed tail if a different writer replaced it in place.
struct Tail {
    size: usize,
    digest: String,
}

impl Tail {
    fn new(line: &[u8]) -> Self {
        Self {
            size: line.len(),
            digest: sha256_hex(line),
        }
    }

    fn verify(&self, file: &mut File, verified_len: u64) -> Result<(), AuditError> {
        let start = verified_len
            .checked_sub(self.size as u64)
            .ok_or_else(|| io_error("invalid audit tail position"))?;
        let mut line = vec![0; self.size];
        file.seek(SeekFrom::Start(start))
            .and_then(|_| file.read_exact(&mut line))
            .map_err(|_| io_error("failed to read audit log tail"))?;
        if sha256_hex(&line) != self.digest {
            return Err(AuditError::ChainBroken {
                reason: Cow::Borrowed("audit tail changed since last verification"),
            });
        }
        Ok(())
    }
}

struct SinkState {
    file: File,
    verified_len: u64,
    tail: Tail,
    report: VerifyReport,
    poisoned: bool,
}

impl SinkState {
    // Caller holds both the in-process mutex and the inter-process writer
    // lock through tail verification, append, sync, and any rollback.
    fn append(
        &mut self,
        event: &AuditEvent,
        check: &dyn Fn() -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        let before_len = self
            .file
            .metadata()
            .map_err(|_| io_error("failed to inspect audit log metadata"))?
            .len();
        if before_len < self.verified_len {
            return Err(AuditError::ChainBroken {
                reason: Cow::Borrowed("audit log truncated since last verification"),
            });
        }
        self.tail.verify(&mut self.file, self.verified_len)?;
        if before_len > self.verified_len {
            let (report, line) =
                verify_stream(BufReader::new(&mut self.file), self.report.clone(), |_| {})?;
            self.report = report;
            self.tail = Tail::new(&line);
            self.verified_len = before_len;
        }

        let seq = self
            .report
            .record_count
            .checked_add(1)
            .ok_or(AuditError::ChainBroken {
                reason: Cow::Borrowed("audit sequence number overflow"),
            })?;
        let record = AuditRecord {
            seq,
            prev_hash: self.report.head_hash.clone(),
            entry_hash: compute_entry_hash(seq, &self.report.head_hash, event)?,
            event: event.clone(),
        };
        let mut buf = serde_json::to_vec(&record).map_err(|_| AuditError::Serialization {
            reason: Cow::Borrowed("failed to serialize audit record"),
        })?;
        buf.push(b'\n');
        if buf.len() as u64 > MAX_RECORD_BYTES {
            return Err(AuditError::Serialization {
                reason: Cow::Borrowed("audit record exceeds size limit"),
            });
        }
        let after_len = before_len
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io_error("audit log size overflow"))?;
        let tail = Tail::new(&buf);
        check()?;
        let result = self
            .file
            .write_all(&buf)
            .and_then(|()| self.file.sync_data())
            .map_err(|_| io_error("failed to append or sync audit record"))
            .and_then(|()| check());
        if let Err(error) = result {
            if self
                .file
                .set_len(before_len)
                .and_then(|()| self.file.sync_data())
                .is_err()
            {
                self.poisoned = true;
            }
            return Err(error);
        }
        self.verified_len = after_len;
        self.tail = tail;
        self.report.observe(&record);
        Ok(())
    }
}

/// Thread-safe, append-only, hash-chained JSONL implementation of [`AuditSink`].
///
/// Opens with strict verification: if an existing file is truncated or tampered,
/// [`JsonlAuditSink::open`] fails closed with [`AuditError::ChainBroken`] without
/// modifying the file.
pub struct JsonlAuditSink {
    path: PathBuf,
    state: Mutex<SinkState>,
}

impl fmt::Debug for JsonlAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonlAuditSink")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl JsonlAuditSink {
    /// Opens an existing audit log (verifying its full hash chain) or creates a new one.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        if path.as_os_str().is_empty() {
            return Err(AuditError::Io {
                reason: Cow::Borrowed("audit log path must not be empty"),
            });
        }
        if path.is_dir() {
            return Err(AuditError::Io {
                reason: Cow::Borrowed("audit log path points to a directory"),
            });
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent).map_err(|_| AuditError::Io {
                    reason: Cow::Borrowed("failed to create audit log parent directory"),
                })?;
            }
        }

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("failed to open audit log file"),
        })?;

        lock_log(&file, false, &|| Ok(()))?;
        let (report, line) =
            verify_stream(BufReader::new(&mut file), VerifyReport::empty(), |_| {})?;
        let verified_len = file
            .stream_position()
            .map_err(|_| io_error("invalid audit file position"))?;
        FileExt::unlock(&file).map_err(|_| io_error("failed to unlock audit log"))?;

        Ok(Self {
            path,
            state: Mutex::new(SinkState {
                file,
                verified_len,
                tail: Tail::new(&line),
                report,
                poisoned: false,
            }),
        })
    }

    /// Returns the filesystem path of this audit log.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditSink for JsonlAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.record_guarded(event, &|| Ok(()))
    }

    fn record_guarded(
        &self,
        event: &AuditEvent,
        check: &dyn Fn() -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        let mut state = self.state.lock().map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("audit sink lock poisoned"),
        })?;
        if state.poisoned {
            return Err(AuditError::Io {
                reason: Cow::Borrowed("audit sink poisoned after unrecoverable I/O failure"),
            });
        }
        lock_log(&state.file, true, check)?;
        let result = state.append(event, check);
        if FileExt::unlock(&state.file).is_err() {
            state.poisoned = true;
            return Err(io_error("failed to unlock audit log"));
        }
        result
    }

    fn flush(&self) -> Result<(), AuditError> {
        let state = self.state.lock().map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("audit sink lock poisoned"),
        })?;
        state.file.sync_data().map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("failed to flush audit log to storage"),
        })
    }
}
