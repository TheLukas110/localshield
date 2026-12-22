//! # localshield-audit
//!
//! Append-only, SHA-256 hash-chained, plaintext-free JSONL audit log (ADR-006)
//! implementing [`localshield_core::AuditSink`].
//!
//! * [`JsonlAuditSink`] verifies the entire chain on open (fail-closed) and
//!   appends sequenced, hash-chained JSONL records with `sync_data()`.
//! * [`verify_bytes`], [`verify_file`] and [`read_records`] detect tampering,
//!   deletion, reordering, duplication and truncation.
//! * [`filter_records`] and [`export_records`] produce JSON, CSV (formula-safe)
//!   and Markdown DSGVO Art. 25/32 compliance receipts without plaintext.

mod chain;
mod export;
mod sha256;
mod time;

pub use chain::{
    AuditRecord, GENESIS_HASH, JsonlAuditSink, VerifyReport, compute_entry_hash,
    is_valid_sha256_hex, read_records, verify_bytes, verify_file,
};
pub use export::{AuditFilter, ExportFormat, export_records, filter_records};
pub use sha256::salted_hash_prefix;
pub use time::format_utc_ms;
