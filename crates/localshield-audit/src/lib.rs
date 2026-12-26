//! # localshield-audit
//!
//! Append-only, SHA-256 hash-chained, plaintext-free JSONL audit log (ADR-006)
//! implementing [`localshield_core::AuditSink`], plus cryptographically signed
//! monthly compliance evidence for Data Protection Officers (P4.3).
//!
//! * [`JsonlAuditSink`] verifies the entire chain on open (fail-closed) and
//!   appends sequenced, hash-chained JSONL records with `sync_data()`.
//! * [`verify_bytes`], [`verify_file`] and [`read_records`] check record digests,
//!   chain links and sequences. An independently trusted head hash is needed
//!   to detect removal of a complete suffix or a recomputed chain.
//! * [`filter_records`] and [`export_records`] produce JSON, CSV (formula-safe),
//!   Markdown and HTML DSGVO Art. 25/32 compliance receipts without plaintext.
//! * [`generate_signed_monthly_report_from_file`], [`verify_signed_monthly_report`],
//!   [`verify_monthly_report_against_log`], and [`export_signed_monthly_report`]
//!   generate and verify Ed25519-signed monthly DPO compliance reports covering
//!   GDPR Art. 25/32 and EU AI Act Art. 50.

mod chain;
mod export;
mod monthly;
mod sha256;
mod signing;
mod time;

pub use chain::{
    AuditRecord, GENESIS_HASH, JsonlAuditSink, VerifyReport, compute_entry_hash,
    is_valid_sha256_hex, read_records, read_verified_records, verify_bytes, verify_file,
};
pub use export::{AuditFilter, ExportFormat, export_records, filter_records};
pub use monthly::{
    ChainIntegrityEvidence, EuAiActArt50Summary, GdprTechnicalMeasuresSummary, LegalDisclaimers,
    MONTHLY_REPORT_SCHEMA_VERSION, MONTHLY_REPORT_SIGNING_DOMAIN, MonthlyComplianceReport,
    MonthlyExportFormat, MonthlyVerificationSummary, OrganizationMetadata, ReportSignature,
    SignedMonthlyReport, build_signed_monthly_report, export_signed_monthly_report,
    generate_signed_monthly_report_from_file, verify_monthly_report_against_log,
    verify_signed_monthly_report, verify_signed_monthly_report_json,
};
pub use sha256::salted_hash_prefix;
pub use signing::{
    ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, KEY_ID_HEX_LEN, SigningKey, VerifyingKey,
    is_valid_ed25519_pubkey_hex, is_valid_ed25519_sig_hex,
};
pub use time::{CompliancePeriod, format_utc_ms};
