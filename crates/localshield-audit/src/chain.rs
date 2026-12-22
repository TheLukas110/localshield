//! Append-only, SHA-256 hash-chained JSONL audit log (ADR-006).
//!
//! Every written record is chained to the previous record's digest so broken
//! links, gaps, reordering, duplication and partial records fail verification.
//! Detecting removal of complete tail records or a recomputed chain requires a
//! previously trusted head hash (e.g. from a receipt).

use std::borrow::Cow;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use localshield_core::{AuditAction, AuditError, AuditEvent, AuditSink};
use serde::{Deserialize, Serialize};

use crate::sha256::sha256_hex;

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
}

/// Verifies raw JSONL audit bytes and returns both the summary report and parsed records.
///
/// Fails closed with [`AuditError::ChainBroken`] on any truncation, blank line,
/// invalid JSON, sequence gap, or digest mismatch. Raw line contents are never echoed
/// in error messages.
pub fn verify_bytes(bytes: &[u8]) -> Result<(VerifyReport, Vec<AuditRecord>), AuditError> {
    if bytes.is_empty() {
        return Ok((VerifyReport::empty(), Vec::new()));
    }
    if !bytes.ends_with(b"\n") {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("audit log is truncated (missing trailing newline)"),
        });
    }

    let content = std::str::from_utf8(bytes).map_err(|_| AuditError::ChainBroken {
        reason: Cow::Borrowed("audit log contains invalid UTF-8"),
    })?;

    let mut report = VerifyReport::empty();
    let mut records = Vec::new();
    let mut expected_prev = GENESIS_HASH.to_owned();
    let mut expected_seq: u64 = 1;

    for (idx, line) in content
        .strip_suffix('\n')
        .unwrap_or(content)
        .split('\n')
        .enumerate()
    {
        let line_no = idx + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!("empty line detected at line {line_no}")),
            });
        }

        let record: AuditRecord =
            serde_json::from_str(line).map_err(|_| AuditError::ChainBroken {
                reason: Cow::Owned(format!("invalid audit record JSON at line {line_no}")),
            })?;

        if record.seq != expected_seq {
            return Err(AuditError::ChainBroken {
                reason: Cow::Owned(format!(
                    "sequence mismatch at line {line_no}: expected {expected_seq}, got {}",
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
        if record.prev_hash != expected_prev {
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

        let ts = record.event.timestamp_utc_ms;
        if report.first_timestamp_utc_ms.is_none() {
            report.first_timestamp_utc_ms = Some(ts);
        }
        report.last_timestamp_utc_ms = Some(ts);
        match record.event.action {
            AuditAction::Redacted => report.redacted = report.redacted.saturating_add(1),
            AuditAction::Blocked => report.blocked = report.blocked.saturating_add(1),
            AuditAction::Rehydrated => report.rehydrated = report.rehydrated.saturating_add(1),
            AuditAction::Allowed => report.allowed = report.allowed.saturating_add(1),
        }

        expected_prev = record.entry_hash.clone();
        expected_seq = expected_seq.checked_add(1).ok_or(AuditError::ChainBroken {
            reason: Cow::Borrowed("audit sequence number overflow"),
        })?;
        report.record_count = record.seq;
        report.head_hash = expected_prev.clone();
        records.push(record);
    }

    Ok((report, records))
}

/// Reads and verifies the complete hash chain of `path`.
pub fn verify_file(path: &Path) -> Result<VerifyReport, AuditError> {
    let (report, _) = read_verified_records(path)?;
    Ok(report)
}

/// Reads, verifies and returns all records from `path`.
pub fn read_records(path: &Path) -> Result<Vec<AuditRecord>, AuditError> {
    let (_, records) = read_verified_records(path)?;
    Ok(records)
}

/// Reads the log once and returns the verified chain report and its records.
/// This keeps the head hash consistent with the records during concurrent appends.
pub fn read_verified_records(path: &Path) -> Result<(VerifyReport, Vec<AuditRecord>), AuditError> {
    let bytes = fs::read(path).map_err(|_| AuditError::Io {
        reason: Cow::Borrowed("failed to read audit log file"),
    })?;
    verify_bytes(&bytes)
}

struct SinkState {
    file: File,
    last_seq: u64,
    last_hash: String,
    poisoned: bool,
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

        let mut existing = Vec::new();
        file.read_to_end(&mut existing)
            .map_err(|_| AuditError::Io {
                reason: Cow::Borrowed("failed to read existing audit log contents"),
            })?;
        let (report, _) = verify_bytes(&existing)?;

        Ok(Self {
            path,
            state: Mutex::new(SinkState {
                file,
                last_seq: report.record_count,
                last_hash: report.head_hash,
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
        let mut state = self.state.lock().map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("audit sink lock poisoned"),
        })?;
        if state.poisoned {
            return Err(AuditError::Io {
                reason: Cow::Borrowed("audit sink poisoned after unrecoverable I/O rollback"),
            });
        }
        let seq = state
            .last_seq
            .checked_add(1)
            .ok_or(AuditError::ChainBroken {
                reason: Cow::Borrowed("audit sequence number overflow"),
            })?;
        let entry_hash = compute_entry_hash(seq, &state.last_hash, event)?;
        let record = AuditRecord {
            seq,
            prev_hash: state.last_hash.clone(),
            entry_hash: entry_hash.clone(),
            event: event.clone(),
        };

        let mut buf = serde_json::to_vec(&record).map_err(|_| AuditError::Serialization {
            reason: Cow::Borrowed("failed to serialize audit record"),
        })?;
        buf.push(b'\n');

        let before_len = state
            .file
            .metadata()
            .map_err(|_| AuditError::Io {
                reason: Cow::Borrowed("failed to inspect audit log metadata"),
            })?
            .len();

        state
            .file
            .seek(SeekFrom::End(0))
            .map_err(|_| AuditError::Io {
                reason: Cow::Borrowed("failed to seek to end of audit log"),
            })?;

        if state.file.write_all(&buf).is_err() {
            if state.file.set_len(before_len).is_err() {
                state.poisoned = true;
            }
            return Err(AuditError::Io {
                reason: Cow::Borrowed("failed to append audit record"),
            });
        }
        if state.file.sync_data().is_err() {
            if state.file.set_len(before_len).is_err() {
                state.poisoned = true;
            }
            return Err(AuditError::Io {
                reason: Cow::Borrowed("failed to sync audit log to storage"),
            });
        }

        state.last_seq = seq;
        state.last_hash = entry_hash;
        Ok(())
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
