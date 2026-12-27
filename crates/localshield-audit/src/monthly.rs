//! Signed monthly compliance evidence for Data Protection Officers (DPOs),
//! covering GDPR Art. 25/32 technical measures and EU AI Act Art. 50
//! transparency & governance documentation (P4.3).
//!
//! All reports are:
//! * **Zero-plaintext by construction:** built strictly from verified
//!   [`AuditRecord`] metadata without secrets or PII.
//! * **Fail-closed:** source hash chains are verified completely before
//!   filtering to the target month; any tampered record, invalid key, or
//!   signature mismatch returns [`AuditError`].
//! * **Offline-verifiable:** signed with Ed25519 over a domain-separated
//!   canonical JSON payload and cross-verifiable against the source audit log.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::str::FromStr;

use localshield_core::{AuditAction, AuditError, DetectorStage, Gate};
use serde::{Deserialize, Serialize};

use crate::chain::{
    AuditRecord, GENESIS_HASH, VerifyReport, is_valid_sha256_hex, read_verified_records,
};
use crate::sha256::sha256_hex;
use crate::signing::{
    SigningKey, VerifyingKey, is_valid_ed25519_pubkey_hex, is_valid_ed25519_sig_hex,
};
use crate::time::{CompliancePeriod, format_utc_ms};

/// Canonical schema version for signed monthly compliance reports.
pub const MONTHLY_REPORT_SCHEMA_VERSION: &str = "localshield.monthly_compliance.v1";

/// Domain separator for Ed25519 signing and payload SHA-256 digests.
pub const MONTHLY_REPORT_SIGNING_DOMAIN: &[u8] = b"localshield-monthly-compliance-v1\0";

/// Domain separator for the period-level record commitment digest.
const PERIOD_MERKLE_DOMAIN: &[u8] = b"localshield-period-merkle-v1\0";

const MAX_ORG_FIELD_LEN: usize = 200;
const MAX_AI_SYSTEMS: usize = 64;

const GDPR_NOTICE_DE: &str = "Technische Datenminimierungs- und Pseudonymisierungsmaßnahme gemäß Art. 25 & Art. 32 DSGVO. Dieser Nachweis dokumentiert technische Egress-Kontrollen und ersetzt keinen Auftragsverarbeitungsvertrag (AVV). Es sind keine Klartext-Secrets oder Klartext-PII enthalten.";
const GDPR_NOTICE_EN: &str = "Technical data minimization and pseudonymization measure under GDPR Art. 25 & Art. 32. This evidence documents technical egress controls and does not replace a Data Processing Agreement (DPA). Zero plaintext secrets or PII are stored.";
const EU_AI_ACT_NOTICE_DE: &str = "Technische Transparenz- und Governance-Dokumentation zur Unterstützung von Art. 50 EU AI Act (durchsetzbar seit 2. August 2026; Ablauf der Übergangsfrist für Bestands-Kennzeichnung am 2. Dezember 2026). Dokumentiert beobachtete KI-Clients, Upstream-Ziele und Egress-Prüfungen über alle 5 Daten-Tore; ersetzt keine rechtliche Konformitätsbewertung oder organisatorische Kennzeichnungspflichten.";
const EU_AI_ACT_NOTICE_EN: &str = "Technical transparency and governance documentation supporting EU AI Act Art. 50 (enforceable since August 2, 2026; transition period for legacy machine-readable labeling ended December 2, 2026). Documents observed AI clients, upstream hosts, and egress checks across all 5 data gates; does not replace legal conformity assessment or organizational labeling obligations.";

/// Supported export formats for signed monthly compliance reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MonthlyExportFormat {
    /// Machine-verifiable canonical JSON containing both report and Ed25519 signature.
    Json,
    /// Human-readable bilingual (DE/EN) Markdown certificate for DPOs.
    Markdown,
    /// Self-contained, print-friendly bilingual (DE/EN) HTML5 certificate with strict CSP.
    Html,
}

impl MonthlyExportFormat {
    /// Canonical lowercase format name.
    pub const fn as_str(self) -> &'static str {
        match self {
            MonthlyExportFormat::Json => "json",
            MonthlyExportFormat::Markdown => "markdown",
            MonthlyExportFormat::Html => "html",
        }
    }
}

impl FromStr for MonthlyExportFormat {
    type Err = AuditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(MonthlyExportFormat::Json),
            "markdown" | "md" => Ok(MonthlyExportFormat::Markdown),
            "html" => Ok(MonthlyExportFormat::Html),
            _ => Err(AuditError::Serialization {
                reason: Cow::Borrowed(
                    "unsupported monthly report format (expected json, markdown or html)",
                ),
            }),
        }
    }
}

/// Organizational header metadata attached to a monthly compliance report.
///
/// Must contain only organizational/governance identifiers — never scanned PII
/// or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationMetadata {
    /// Legal entity or team name (non-empty).
    pub organization_name: String,
    /// Optional DPO / Data Controller contact or organizational unit.
    pub controller_contact: Option<String>,
    /// Optional deployment scope (e.g. `engineering-workstations`).
    pub environment: Option<String>,
    /// Optional active policy preset name (e.g. `dach-kmu-dsgvo`, `kanzlei-203-stgb`).
    pub policy_preset: Option<String>,
    /// Optional declared AI coding tools / systems in scope for EU AI Act Art. 50.
    pub ai_systems_in_scope: Vec<String>,
}

impl OrganizationMetadata {
    /// Creates minimal validated metadata with just the organization name.
    pub fn new(organization_name: impl Into<String>) -> Result<Self, AuditError> {
        let meta = Self {
            organization_name: organization_name.into(),
            controller_contact: None,
            environment: None,
            policy_preset: None,
            ai_systems_in_scope: Vec::new(),
        };
        meta.validate_and_normalize()
    }

    fn validate_and_normalize(mut self) -> Result<Self, AuditError> {
        self.organization_name = validate_non_empty_field(
            &self.organization_name,
            "organization_name",
            MAX_ORG_FIELD_LEN,
        )?;
        self.controller_contact = validate_optional_field(
            self.controller_contact.as_deref(),
            "controller_contact",
            MAX_ORG_FIELD_LEN,
        )?;
        self.environment = validate_optional_field(
            self.environment.as_deref(),
            "environment",
            MAX_ORG_FIELD_LEN,
        )?;
        self.policy_preset =
            validate_optional_field(self.policy_preset.as_deref(), "policy_preset", 64)?;
        if self.ai_systems_in_scope.len() > MAX_AI_SYSTEMS {
            return Err(AuditError::Serialization {
                reason: Cow::Borrowed("ai_systems_in_scope exceeds maximum allowed entries"),
            });
        }
        let mut dedup = BTreeSet::new();
        for sys in &self.ai_systems_in_scope {
            let clean = validate_non_empty_field(sys, "ai_systems_in_scope entry", 120)?;
            dedup.insert(clean);
        }
        self.ai_systems_in_scope = dedup.into_iter().collect();
        Ok(self)
    }
}

/// Embedded bilingual legal notices per HANDOFF.md §1.3 (legal realism).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegalDisclaimers {
    /// German GDPR Art. 25/32 notice including explicit AVV disclaimer.
    pub gdpr_art_25_32_de: String,
    /// English GDPR Art. 25/32 notice including explicit DPA disclaimer.
    pub gdpr_art_25_32_en: String,
    /// German EU AI Act Art. 50 scope & limitation notice.
    pub eu_ai_act_art_50_de: String,
    /// English EU AI Act Art. 50 scope & limitation notice.
    pub eu_ai_act_art_50_en: String,
}

impl LegalDisclaimers {
    fn standard() -> Self {
        Self {
            gdpr_art_25_32_de: GDPR_NOTICE_DE.to_owned(),
            gdpr_art_25_32_en: GDPR_NOTICE_EN.to_owned(),
            eu_ai_act_art_50_de: EU_AI_ACT_NOTICE_DE.to_owned(),
            eu_ai_act_art_50_en: EU_AI_ACT_NOTICE_EN.to_owned(),
        }
    }
}

/// Cryptographic linkage between the monthly compliance report, the underlying
/// append-only hash-chained audit log, and (optionally) the preceding month's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainIntegrityEvidence {
    /// Total verified records in the source audit log at report generation time.
    pub source_total_records: u64,
    /// SHA-256 head hash of the complete source audit log before period filtering.
    pub source_chain_head_hash: String,
    /// Number of verified records whose `timestamp_utc_ms` fell in `period`.
    pub period_record_count: u64,
    /// Sequence number of the first record in `period` (if non-empty).
    pub period_first_seq: Option<u64>,
    /// Sequence number of the last record in `period` (if non-empty).
    pub period_last_seq: Option<u64>,
    /// Entry hash of the first record in `period` (if non-empty).
    pub period_first_entry_hash: Option<String>,
    /// Entry hash of the last record in `period` (if non-empty).
    pub period_last_entry_hash: Option<String>,
    /// Deterministic SHA-256 digest over every `(seq, entry_hash)` in `period`,
    /// or [`GENESIS_HASH`] when `period_record_count == 0`.
    pub period_records_merkle_root: String,
    /// Optional `payload_sha256` of the preceding month's signed report to form
    /// an unbroken month-to-month compliance chain.
    pub previous_month_report_hash: Option<String>,
}

/// Aggregated GDPR Art. 25 (data protection by design) & Art. 32 (security of
/// processing) technical metrics for the reporting month.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GdprTechnicalMeasuresSummary {
    /// Total audit events processed in the reporting month.
    pub total_events: u64,
    /// Event counts keyed by action (`redacted`, `blocked`, `rehydrated`, `allowed`).
    pub by_action: BTreeMap<String, u64>,
    /// Event counts across all 5 mandatory data gates.
    pub by_gate: BTreeMap<String, u64>,
    /// Sum of finding occurrences keyed by canonical entity tag (e.g. `IBAN`, `API_KEY`).
    pub by_entity_type: BTreeMap<String, u64>,
    /// Sum of finding occurrences keyed by detector stage (`deterministic`, `dictionary`, `ner`).
    pub by_detector_stage: BTreeMap<String, u64>,
    /// Count of requests blocked before egress (fail-closed secret/policy enforcement).
    pub secrets_blocked_events: u64,
    /// Count of requests where PII was pseudonymized before egress.
    pub pii_redacted_events: u64,
    /// Distinct session count observed in the period (count only, no raw IDs).
    pub unique_session_count: u64,
    /// Median (P50) pipeline latency in microseconds across period events.
    pub latency_us_p50: Option<u64>,
    /// 95th percentile (P95) pipeline latency in microseconds across period events.
    pub latency_us_p95: Option<u64>,
    /// Maximum pipeline latency in microseconds across period events.
    pub latency_us_max: Option<u64>,
}

/// Aggregated EU AI Act Art. 50 transparency & governance summary for the
/// reporting month.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EuAiActArt50Summary {
    /// Event counts per observed coding-agent/client identifier (e.g. `claude-code`).
    pub observed_clients: BTreeMap<String, u64>,
    /// Event counts per observed upstream LLM/API host (e.g. `api.anthropic.com`).
    pub observed_upstream_hosts: BTreeMap<String, u64>,
    /// Declared AI systems in scope (from [`OrganizationMetadata`], or observed clients
    /// when none were declared explicitly).
    pub declared_ai_systems: Vec<String>,
    /// All 5 mandatory data gates monitored by the local firewall proxy.
    pub gates_monitored: Vec<String>,
    /// Invariant assertion: must always be `false` (zero plaintext stored).
    pub plaintext_stored: bool,
}

/// Unsigned canonical monthly compliance report body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonthlyComplianceReport {
    /// Schema version (`"localshield.monthly_compliance.v1"`).
    pub schema_version: String,
    /// Generator identifier (`"localshield"`).
    pub generated_by: String,
    /// Report generation timestamp in Unix epoch milliseconds (UTC).
    pub generated_at_utc_ms: u64,
    /// Report generation timestamp formatted as RFC 3339 UTC.
    pub generated_at_utc: String,
    /// Target UTC calendar month.
    pub period: CompliancePeriod,
    /// Canonical `YYYY-MM` label matching `period`.
    pub period_label: String,
    /// Inclusive UTC start of `period` (`YYYY-MM-01T00:00:00.000Z`).
    pub period_start_utc: String,
    /// Inclusive UTC end of `period` (`YYYY-MM-DDT23:59:59.999Z`).
    pub period_end_utc: String,
    /// Organizational governance metadata.
    pub organization: OrganizationMetadata,
    /// Embedded bilingual GDPR & EU AI Act legal disclaimers.
    pub legal_disclaimers: LegalDisclaimers,
    /// Cryptographic audit-chain & period-record integrity bindings.
    pub chain_integrity: ChainIntegrityEvidence,
    /// GDPR Art. 25 & Art. 32 technical evidence.
    pub gdpr_art_25_32: GdprTechnicalMeasuresSummary,
    /// EU AI Act Art. 50 transparency & governance evidence.
    pub eu_ai_act_art_50: EuAiActArt50Summary,
}

/// Cryptographic Ed25519 signature envelope binding a [`MonthlyComplianceReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportSignature {
    /// Signature algorithm identifier (`"ed25519"`).
    pub algorithm: String,
    /// 16-character lowercase hex key fingerprint matching [`VerifyingKey::key_id`].
    pub key_id: String,
    /// 64-character lowercase hex Ed25519 public key.
    pub public_key_hex: String,
    /// 64-character lowercase hex SHA-256 digest of `MONTHLY_REPORT_SIGNING_DOMAIN || canonical_json(report)`.
    pub payload_sha256: String,
    /// 128-character lowercase hex Ed25519 signature over `MONTHLY_REPORT_SIGNING_DOMAIN || canonical_json(report)`.
    pub signature_hex: String,
}

/// Complete, cryptographically signed monthly compliance evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMonthlyReport {
    /// Canonical compliance report body.
    pub report: MonthlyComplianceReport,
    /// Ed25519 signature envelope over `report`.
    pub signature: ReportSignature,
}

/// Summary returned after successful cryptographic (and optionally log-backed)
/// verification of a [`SignedMonthlyReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonthlyVerificationSummary {
    /// Verified reporting month.
    pub period: CompliancePeriod,
    /// Verified signing key fingerprint.
    pub key_id: String,
    /// Verified SHA-256 payload digest (can be passed as `previous_month_report_hash` next month).
    pub payload_sha256: String,
    /// Verified record count within `period`.
    pub period_record_count: u64,
    /// Verified source audit log chain head hash.
    pub source_chain_head_hash: String,
    /// Optional link to the preceding month's report digest.
    pub previous_month_report_hash: Option<String>,
}

/// Reads and verifies the complete audit log at `path`, extracts records for
/// `period`, and produces a cryptographically signed [`SignedMonthlyReport`].
///
/// Fails closed if any record in the entire audit log (even outside `period`)
/// fails hash-chain verification.
pub fn generate_signed_monthly_report_from_file(
    path: &Path,
    period: CompliancePeriod,
    organization: OrganizationMetadata,
    generated_at_utc_ms: u64,
    previous_month_report_hash: Option<&str>,
    signing_key: &SigningKey,
) -> Result<SignedMonthlyReport, AuditError> {
    let (source_report, records) = read_verified_records(path)?;
    build_signed_monthly_report(
        &source_report,
        &records,
        period,
        organization,
        generated_at_utc_ms,
        previous_month_report_hash,
        signing_key,
    )
}

/// Builds and signs a [`SignedMonthlyReport`] from an already-verified audit
/// report and record slice.
///
/// Re-checks consistency between `source_report` and `verified_records` before
/// signing (fail-closed).
pub fn build_signed_monthly_report(
    source_report: &VerifyReport,
    verified_records: &[AuditRecord],
    period: CompliancePeriod,
    organization: OrganizationMetadata,
    generated_at_utc_ms: u64,
    previous_month_report_hash: Option<&str>,
    signing_key: &SigningKey,
) -> Result<SignedMonthlyReport, AuditError> {
    let period = period.validate()?;
    let organization = organization.validate_and_normalize()?;

    if !is_valid_sha256_hex(&source_report.head_hash) {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("source_report head_hash is not a valid SHA-256 digest"),
        });
    }
    if verified_records.len() as u64 != source_report.record_count {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed(
                "verified_records length does not match source_report record_count",
            ),
        });
    }
    let expected_head = verified_records
        .last()
        .map(|r| r.entry_hash.as_str())
        .unwrap_or(GENESIS_HASH);
    if source_report.head_hash != expected_head {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("source_report head_hash does not match verified_records tail"),
        });
    }

    let prev_month_hash = match previous_month_report_hash {
        Some(h) => {
            if !is_valid_sha256_hex(h) {
                return Err(AuditError::Serialization {
                    reason: Cow::Borrowed(
                        "previous_month_report_hash is not a valid lowercase SHA-256 hex digest",
                    ),
                });
            }
            Some(h.to_owned())
        }
        None => None,
    };

    let start_ms = period.start_utc_ms()?;
    let end_ms = period.end_utc_ms()?;
    let period_records: Vec<&AuditRecord> = verified_records
        .iter()
        .filter(|r| r.event.timestamp_utc_ms >= start_ms && r.event.timestamp_utc_ms <= end_ms)
        .collect();

    let merkle_root = compute_period_merkle_root(&period_records);
    let chain_integrity = ChainIntegrityEvidence {
        source_total_records: source_report.record_count,
        source_chain_head_hash: source_report.head_hash.clone(),
        period_record_count: period_records.len() as u64,
        period_first_seq: period_records.first().map(|r| r.seq),
        period_last_seq: period_records.last().map(|r| r.seq),
        period_first_entry_hash: period_records.first().map(|r| r.entry_hash.clone()),
        period_last_entry_hash: period_records.last().map(|r| r.entry_hash.clone()),
        period_records_merkle_root: merkle_root,
        previous_month_report_hash: prev_month_hash,
    };

    let (gdpr_art_25_32, eu_ai_act_art_50) =
        summarize_period(&period_records, &organization.ai_systems_in_scope);

    let report = MonthlyComplianceReport {
        schema_version: MONTHLY_REPORT_SCHEMA_VERSION.to_owned(),
        generated_by: "localshield".to_owned(),
        generated_at_utc_ms,
        generated_at_utc: format_utc_ms(generated_at_utc_ms),
        period,
        period_label: period.label(),
        period_start_utc: format_utc_ms(start_ms),
        period_end_utc: format_utc_ms(end_ms),
        organization,
        legal_disclaimers: LegalDisclaimers::standard(),
        chain_integrity,
        gdpr_art_25_32,
        eu_ai_act_art_50,
    };

    let canonical_payload = canonical_report_bytes(&report)?;
    let payload_sha256 = compute_payload_digest(&canonical_payload);
    let signature_hex = signing_key.sign(MONTHLY_REPORT_SIGNING_DOMAIN, &canonical_payload)?;
    let verifying_key = signing_key.verifying_key();

    Ok(SignedMonthlyReport {
        report,
        signature: ReportSignature {
            algorithm: "ed25519".to_owned(),
            key_id: verifying_key.key_id(),
            public_key_hex: verifying_key.to_hex(),
            payload_sha256,
            signature_hex,
        },
    })
}

/// Cryptographically verifies a [`SignedMonthlyReport`] against a trusted
/// [`VerifyingKey`].
///
/// Fails closed on any schema, period, digest, key-substitution, or Ed25519
/// signature mismatch.
pub fn verify_signed_monthly_report(
    signed: &SignedMonthlyReport,
    trusted_key: &VerifyingKey,
) -> Result<MonthlyVerificationSummary, AuditError> {
    if signed.signature.algorithm != "ed25519" {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("unsupported monthly report signature algorithm"),
        });
    }
    if !is_valid_ed25519_pubkey_hex(&signed.signature.public_key_hex) {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("invalid public_key_hex encoding in monthly report signature"),
        });
    }
    if signed.signature.public_key_hex != trusted_key.to_hex() {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("monthly report public key does not match trusted verifying key"),
        });
    }
    if signed.signature.key_id != trusted_key.key_id() {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("monthly report key_id does not match trusted verifying key"),
        });
    }
    if !is_valid_sha256_hex(&signed.signature.payload_sha256) {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("invalid payload_sha256 format in monthly report signature"),
        });
    }
    if !is_valid_ed25519_sig_hex(&signed.signature.signature_hex) {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("invalid signature_hex format in monthly report signature"),
        });
    }

    let report = &signed.report;
    if report.schema_version != MONTHLY_REPORT_SCHEMA_VERSION {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("unexpected monthly compliance report schema_version"),
        });
    }
    if report.eu_ai_act_art_50.plaintext_stored {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("monthly compliance report violates zero-plaintext invariant"),
        });
    }

    let period = report.period.validate()?;
    let expected_start = format_utc_ms(period.start_utc_ms()?);
    let expected_end = format_utc_ms(period.end_utc_ms()?);
    if report.period_label != period.label()
        || report.period_start_utc != expected_start
        || report.period_end_utc != expected_end
        || report.generated_at_utc != format_utc_ms(report.generated_at_utc_ms)
    {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("monthly report timestamps do not match canonical period bounds"),
        });
    }

    let ci = &report.chain_integrity;
    if !is_valid_sha256_hex(&ci.source_chain_head_hash)
        || !is_valid_sha256_hex(&ci.period_records_merkle_root)
    {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("invalid SHA-256 hash in monthly report chain_integrity"),
        });
    }
    if let Some(prev) = ci.previous_month_report_hash.as_deref() {
        if !is_valid_sha256_hex(prev) {
            return Err(AuditError::ChainBroken {
                reason: Cow::Borrowed("invalid previous_month_report_hash format"),
            });
        }
    }
    if ci.period_record_count == 0 {
        if ci.period_first_seq.is_some()
            || ci.period_last_seq.is_some()
            || ci.period_first_entry_hash.is_some()
            || ci.period_last_entry_hash.is_some()
            || ci.period_records_merkle_root != GENESIS_HASH
        {
            return Err(AuditError::ChainBroken {
                reason: Cow::Borrowed("inconsistent empty-period chain_integrity metadata"),
            });
        }
    } else if ci.period_first_seq.is_none()
        || ci.period_last_seq.is_none()
        || ci.period_first_entry_hash.is_none()
        || ci.period_last_entry_hash.is_none()
    {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("incomplete non-empty period chain_integrity metadata"),
        });
    }

    let canonical_payload = canonical_report_bytes(report)?;
    let expected_digest = compute_payload_digest(&canonical_payload);
    if signed.signature.payload_sha256 != expected_digest {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("monthly report payload_sha256 mismatch"),
        });
    }

    trusted_key.verify(
        MONTHLY_REPORT_SIGNING_DOMAIN,
        &canonical_payload,
        &signed.signature.signature_hex,
    )?;

    Ok(MonthlyVerificationSummary {
        period,
        key_id: trusted_key.key_id(),
        payload_sha256: expected_digest,
        period_record_count: ci.period_record_count,
        source_chain_head_hash: ci.source_chain_head_hash.clone(),
        previous_month_report_hash: ci.previous_month_report_hash.clone(),
    })
}

/// Parses a serialized JSON [`SignedMonthlyReport`] and verifies it against
/// `trusted_key` (fail-closed).
pub fn verify_signed_monthly_report_json(
    json_bytes: &[u8],
    trusted_key: &VerifyingKey,
) -> Result<(SignedMonthlyReport, MonthlyVerificationSummary), AuditError> {
    let signed: SignedMonthlyReport =
        serde_json::from_slice(json_bytes).map_err(|_| AuditError::Serialization {
            reason: Cow::Borrowed("failed to parse signed monthly compliance report JSON"),
        })?;
    let summary = verify_signed_monthly_report(&signed, trusted_key)?;
    Ok((signed, summary))
}

/// Verifies both the Ed25519 signature of `signed` AND cross-checks its
/// cryptographic bindings against the actual verified audit log at `log_path`.
///
/// Supports logs that continued appending records in subsequent months: the
/// report's `source_chain_head_hash` must match the log at `source_total_records`,
/// and the set of all records in `log_path` belonging to `signed.report.period`
/// must match `period_record_count`, boundary hashes, and `period_records_merkle_root`
/// identically (detecting tampering, truncation, or backdated insertions).
pub fn verify_monthly_report_against_log(
    signed: &SignedMonthlyReport,
    log_path: &Path,
    trusted_key: &VerifyingKey,
) -> Result<MonthlyVerificationSummary, AuditError> {
    let summary = verify_signed_monthly_report(signed, trusted_key)?;
    let (log_report, log_records) = read_verified_records(log_path)?;

    let ci = &signed.report.chain_integrity;
    if ci.source_total_records > log_report.record_count {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("audit log has fewer records than attested in monthly report"),
        });
    }

    if ci.source_total_records == 0 {
        if ci.source_chain_head_hash != GENESIS_HASH {
            return Err(AuditError::ChainBroken {
                reason: Cow::Borrowed("empty source log must reference GENESIS_HASH"),
            });
        }
    } else {
        let idx =
            usize::try_from(ci.source_total_records - 1).map_err(|_| AuditError::ChainBroken {
                reason: Cow::Borrowed("source_total_records exceeds addressable index"),
            })?;
        let anchor = log_records.get(idx).ok_or(AuditError::ChainBroken {
            reason: Cow::Borrowed("source chain anchor record missing from audit log"),
        })?;
        if anchor.seq != ci.source_total_records || anchor.entry_hash != ci.source_chain_head_hash {
            return Err(AuditError::ChainBroken {
                reason: Cow::Borrowed(
                    "monthly report source_chain_head_hash does not match audit log chain",
                ),
            });
        }
    }

    let start_ms = signed.report.period.start_utc_ms()?;
    let end_ms = signed.report.period.end_utc_ms()?;
    let period_records: Vec<&AuditRecord> = log_records
        .iter()
        .filter(|r| r.event.timestamp_utc_ms >= start_ms && r.event.timestamp_utc_ms <= end_ms)
        .collect();

    if period_records.len() as u64 != ci.period_record_count {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed(
                "audit log record count for period does not match monthly report",
            ),
        });
    }
    if period_records.first().map(|r| r.seq) != ci.period_first_seq
        || period_records.last().map(|r| r.seq) != ci.period_last_seq
        || period_records.first().map(|r| r.entry_hash.as_str())
            != ci.period_first_entry_hash.as_deref()
        || period_records.last().map(|r| r.entry_hash.as_str())
            != ci.period_last_entry_hash.as_deref()
    {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("audit log period boundaries do not match monthly report"),
        });
    }
    let recomputed_merkle = compute_period_merkle_root(&period_records);
    if recomputed_merkle != ci.period_records_merkle_root {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed("audit log period merkle root does not match monthly report"),
        });
    }

    let (expected_gdpr, expected_ai_act) = summarize_period(
        &period_records,
        &signed.report.organization.ai_systems_in_scope,
    );
    if signed.report.gdpr_art_25_32 != expected_gdpr {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed(
                "monthly report gdpr_art_25_32 summary does not match audit log records",
            ),
        });
    }
    if signed.report.eu_ai_act_art_50 != expected_ai_act {
        return Err(AuditError::ChainBroken {
            reason: Cow::Borrowed(
                "monthly report eu_ai_act_art_50 summary does not match audit log records",
            ),
        });
    }

    Ok(summary)
}

/// Verifies `signed` against `trusted_key` and renders it in `format`.
///
/// Fails closed: a tampered or untrusted report is never rendered.
pub fn export_signed_monthly_report(
    signed: &SignedMonthlyReport,
    trusted_key: &VerifyingKey,
    format: MonthlyExportFormat,
) -> Result<String, AuditError> {
    verify_signed_monthly_report(signed, trusted_key)?;
    match format {
        MonthlyExportFormat::Json => {
            let mut json =
                serde_json::to_string_pretty(signed).map_err(|_| AuditError::Serialization {
                    reason: Cow::Borrowed("failed to serialize signed monthly compliance report"),
                })?;
            json.push('\n');
            Ok(json)
        }
        MonthlyExportFormat::Markdown => Ok(render_monthly_markdown(signed)),
        MonthlyExportFormat::Html => Ok(render_monthly_html(signed)),
    }
}

fn canonical_report_bytes(report: &MonthlyComplianceReport) -> Result<Vec<u8>, AuditError> {
    serde_json::to_vec(report).map_err(|_| AuditError::Serialization {
        reason: Cow::Borrowed("failed to serialize monthly compliance report canonically"),
    })
}

fn compute_payload_digest(canonical_payload: &[u8]) -> String {
    let mut input =
        Vec::with_capacity(MONTHLY_REPORT_SIGNING_DOMAIN.len() + canonical_payload.len());
    input.extend_from_slice(MONTHLY_REPORT_SIGNING_DOMAIN);
    input.extend_from_slice(canonical_payload);
    sha256_hex(&input)
}

fn compute_period_merkle_root(records: &[&AuditRecord]) -> String {
    if records.is_empty() {
        return GENESIS_HASH.to_owned();
    }
    let mut acc = Vec::with_capacity(PERIOD_MERKLE_DOMAIN.len() + records.len() * 73);
    acc.extend_from_slice(PERIOD_MERKLE_DOMAIN);
    for rec in records {
        acc.extend_from_slice(&rec.seq.to_be_bytes());
        acc.push(b':');
        acc.extend_from_slice(rec.entry_hash.as_bytes());
        acc.push(b'\n');
    }
    sha256_hex(&acc)
}

fn summarize_period(
    records: &[&AuditRecord],
    declared_ai_systems: &[String],
) -> (GdprTechnicalMeasuresSummary, EuAiActArt50Summary) {
    let mut by_action: BTreeMap<String, u64> = BTreeMap::from([
        ("redacted".to_owned(), 0),
        ("blocked".to_owned(), 0),
        ("rehydrated".to_owned(), 0),
        ("allowed".to_owned(), 0),
    ]);
    let mut by_gate: BTreeMap<String, u64> = BTreeMap::new();
    for gate in Gate::ALL {
        by_gate.insert(gate.as_str().to_owned(), 0);
    }
    let mut by_entity_type: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_detector_stage: BTreeMap<String, u64> = BTreeMap::new();
    let mut observed_clients: BTreeMap<String, u64> = BTreeMap::new();
    let mut observed_upstream_hosts: BTreeMap<String, u64> = BTreeMap::new();
    let mut sessions: BTreeSet<&str> = BTreeSet::new();
    let mut latencies: Vec<u64> = Vec::with_capacity(records.len());

    let mut secrets_blocked_events: u64 = 0;
    let mut pii_redacted_events: u64 = 0;

    for rec in records {
        let ev = &rec.event;
        let action_key = match ev.action {
            AuditAction::Redacted => {
                pii_redacted_events = pii_redacted_events.saturating_add(1);
                "redacted"
            }
            AuditAction::Blocked => {
                secrets_blocked_events = secrets_blocked_events.saturating_add(1);
                "blocked"
            }
            AuditAction::Rehydrated => "rehydrated",
            AuditAction::Allowed => "allowed",
        };
        if let Some(slot) = by_action.get_mut(action_key) {
            *slot = slot.saturating_add(1);
        }
        if let Some(slot) = by_gate.get_mut(ev.gate.as_str()) {
            *slot = slot.saturating_add(1);
        }
        for finding in &ev.findings {
            let count = u64::from(finding.count);
            *by_entity_type
                .entry(finding.entity_type.tag().to_owned())
                .or_insert(0) += count;
            *by_detector_stage
                .entry(stage_str(finding.detector_stage).to_owned())
                .or_insert(0) += count;
        }
        sessions.insert(ev.session_id.as_str());
        latencies.push(ev.latency_us);

        if let Some(client) = ev.client_id.as_deref() {
            if !client.is_empty() {
                *observed_clients.entry(client.to_owned()).or_insert(0) += 1;
            }
        }
        if let Some(host) = ev.upstream_host.as_deref() {
            if !host.is_empty() {
                *observed_upstream_hosts.entry(host.to_owned()).or_insert(0) += 1;
            }
        }
    }

    latencies.sort_unstable();
    let (latency_us_p50, latency_us_p95, latency_us_max) = if latencies.is_empty() {
        (None, None, None)
    } else {
        (
            Some(percentile(&latencies, 50)),
            Some(percentile(&latencies, 95)),
            latencies.last().copied(),
        )
    };

    let effective_ai_systems = if declared_ai_systems.is_empty() {
        observed_clients.keys().cloned().collect()
    } else {
        declared_ai_systems.to_vec()
    };

    let gdpr = GdprTechnicalMeasuresSummary {
        total_events: records.len() as u64,
        by_action,
        by_gate,
        by_entity_type,
        by_detector_stage,
        secrets_blocked_events,
        pii_redacted_events,
        unique_session_count: sessions.len() as u64,
        latency_us_p50,
        latency_us_p95,
        latency_us_max,
    };

    let ai_act = EuAiActArt50Summary {
        observed_clients,
        observed_upstream_hosts,
        declared_ai_systems: effective_ai_systems,
        gates_monitored: Gate::ALL.iter().map(|g| g.as_str().to_owned()).collect(),
        plaintext_stored: false,
    };

    (gdpr, ai_act)
}

fn percentile(sorted: &[u64], p: usize) -> u64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len();
    let rank = (p * n).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx]
}

const fn stage_str(stage: DetectorStage) -> &'static str {
    match stage {
        DetectorStage::Deterministic => "deterministic",
        DetectorStage::Dictionary => "dictionary",
        DetectorStage::Ner => "ner",
    }
}

fn validate_non_empty_field(
    raw: &str,
    field_name: &'static str,
    max_len: usize,
) -> Result<String, AuditError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuditError::Serialization {
            reason: Cow::Owned(format!("{field_name} must not be empty")),
        });
    }
    if trimmed.len() > max_len {
        return Err(AuditError::Serialization {
            reason: Cow::Owned(format!("{field_name} exceeds maximum length ({max_len})")),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AuditError::Serialization {
            reason: Cow::Owned(format!("{field_name} must not contain control characters")),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_optional_field(
    raw: Option<&str>,
    field_name: &'static str,
    max_len: usize,
) -> Result<Option<String>, AuditError> {
    match raw {
        None => Ok(None),
        Some(val) if val.trim().is_empty() => Ok(None),
        Some(val) => Ok(Some(validate_non_empty_field(val, field_name, max_len)?)),
    }
}

fn render_monthly_markdown(signed: &SignedMonthlyReport) -> String {
    let r = &signed.report;
    let s = &signed.signature;
    let ci = &r.chain_integrity;
    let g = &r.gdpr_art_25_32;
    let ai = &r.eu_ai_act_art_50;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# localshield Signierter Monats-Compliance-Nachweis / Signed Monthly Compliance Report ({})",
        r.period_label
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> **DSGVO Art. 25 & 32:** {}",
        r.legal_disclaimers.gdpr_art_25_32_de
    );
    let _ = writeln!(out, ">");
    let _ = writeln!(
        out,
        "> **GDPR Art. 25 & 32:** {}",
        r.legal_disclaimers.gdpr_art_25_32_en
    );
    let _ = writeln!(out, ">");
    let _ = writeln!(
        out,
        "> **EU AI Act Art. 50 (DE):** {}",
        r.legal_disclaimers.eu_ai_act_art_50_de
    );
    let _ = writeln!(out, ">");
    let _ = writeln!(
        out,
        "> **EU AI Act Art. 50 (EN):** {}",
        r.legal_disclaimers.eu_ai_act_art_50_en
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Organisation & Zeitraum / Organization & Period");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Organisation / Organization:** {}",
        md_escape(&r.organization.organization_name)
    );
    if let Some(contact) = r.organization.controller_contact.as_deref() {
        let _ = writeln!(
            out,
            "- **Datenschutz / DPO Contact:** {}",
            md_escape(contact)
        );
    }
    if let Some(env) = r.organization.environment.as_deref() {
        let _ = writeln!(out, "- **Umgebung / Environment:** {}", md_code_span(env));
    }
    if let Some(preset) = r.organization.policy_preset.as_deref() {
        let _ = writeln!(out, "- **Policy-Preset:** {}", md_code_span(preset));
    }
    let _ = writeln!(
        out,
        "- **Berichtsmonat / Period:** `{}` (`{}` – `{}`)",
        r.period_label, r.period_start_utc, r.period_end_utc
    );
    let _ = writeln!(
        out,
        "- **Erstellt / Generated (UTC):** `{}`",
        r.generated_at_utc
    );
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## Kryptografische Signatur & Kettenintegrität / Cryptographic Signature & Chain Integrity"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Signaturalgorithmus / Algorithm:** `{}`",
        s.algorithm
    );
    let _ = writeln!(out, "- **Key-ID:** `{}`", s.key_id);
    let _ = writeln!(
        out,
        "- **Public Key (Ed25519 hex):** `{}`",
        s.public_key_hex
    );
    let _ = writeln!(out, "- **Payload SHA-256:** `{}`", s.payload_sha256);
    let _ = writeln!(out, "- **Ed25519 Signature:** `{}`", s.signature_hex);
    let _ = writeln!(
        out,
        "- **Quellprotokoll-Einträge / Source Log Records:** {}",
        ci.source_total_records
    );
    let _ = writeln!(
        out,
        "- **Quellkette Head (SHA-256):** `{}`",
        ci.source_chain_head_hash
    );
    let _ = writeln!(
        out,
        "- **Monats-Einträge / Period Records:** {}",
        ci.period_record_count
    );
    let _ = writeln!(
        out,
        "- **Perioden-Merkle-Root (SHA-256):** `{}`",
        ci.period_records_merkle_root
    );
    if let Some(prev) = ci.previous_month_report_hash.as_deref() {
        let _ = writeln!(
            out,
            "- **Vormonats-Nachweis / Previous Month Digest:** `{prev}`"
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## DSGVO Art. 25 & 32 — Technische Maßnahmen / Technical Measures"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Ereignisse gesamt / Total Events:** {}",
        g.total_events
    );
    let _ = writeln!(
        out,
        "- **Blockierte Egress-Requests / Blocked Events:** {}",
        g.secrets_blocked_events
    );
    let _ = writeln!(
        out,
        "- **Pseudonymisierte Requests / Redacted Events:** {}",
        g.pii_redacted_events
    );
    let _ = writeln!(
        out,
        "- **Eindeutige Sitzungen / Unique Sessions:** {}",
        g.unique_session_count
    );
    if let (Some(p50), Some(p95), Some(max)) =
        (g.latency_us_p50, g.latency_us_p95, g.latency_us_max)
    {
        let _ = writeln!(
            out,
            "- **Latenz / Latency (µs):** P50={p50}, P95={p95}, Max={max}"
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "| Aktion / Action | Anzahl / Count |");
    let _ = writeln!(out, "|---|---:|");
    for (k, v) in &g.by_action {
        let _ = writeln!(out, "| {} | {v} |", md_code_span(k));
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "| Daten-Tor / Gate | Anzahl / Count |");
    let _ = writeln!(out, "|---|---:|");
    for (k, v) in &g.by_gate {
        let _ = writeln!(out, "| {} | {v} |", md_code_span(k));
    }
    let _ = writeln!(out);

    if !g.by_entity_type.is_empty() {
        let _ = writeln!(out, "| Entitätstyp / Entity Type | Funde / Findings |");
        let _ = writeln!(out, "|---|---:|");
        for (k, v) in &g.by_entity_type {
            let _ = writeln!(out, "| {} | {v} |", md_code_span(k));
        }
        let _ = writeln!(out);
    }

    if !g.by_detector_stage.is_empty() {
        let _ = writeln!(
            out,
            "| Detektor-Stufe / Detector Stage | Funde / Findings |"
        );
        let _ = writeln!(out, "|---|---:|");
        for (k, v) in &g.by_detector_stage {
            let _ = writeln!(out, "| {} | {v} |", md_code_span(k));
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "## EU AI Act Art. 50 — Transparenz & KI-System-Übersicht / Transparency & AI Systems"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Überwachte Daten-Tore / Monitored Gates:** {}",
        ai.gates_monitored.join(", ")
    );
    let _ = writeln!(
        out,
        "- **Klartext gespeichert / Plaintext Stored:** `false`"
    );
    if !ai.declared_ai_systems.is_empty() {
        let escaped: Vec<String> = ai
            .declared_ai_systems
            .iter()
            .map(|s| md_escape(s))
            .collect();
        let _ = writeln!(
            out,
            "- **KI-Systeme im Geltungsbereich / AI Systems in Scope:** {}",
            escaped.join(", ")
        );
    }
    let _ = writeln!(out);

    if !ai.observed_clients.is_empty() {
        let _ = writeln!(
            out,
            "| Beobachteter Client / Observed Client | Ereignisse / Events |"
        );
        let _ = writeln!(out, "|---|---:|");
        for (k, v) in &ai.observed_clients {
            let _ = writeln!(out, "| {} | {v} |", md_code_span(k));
        }
        let _ = writeln!(out);
    }
    if !ai.observed_upstream_hosts.is_empty() {
        let _ = writeln!(out, "| Upstream-Host | Ereignisse / Events |");
        let _ = writeln!(out, "|---|---:|");
        for (k, v) in &ai.observed_upstream_hosts {
            let _ = writeln!(out, "| {} | {v} |", md_code_span(k));
        }
        let _ = writeln!(out);
    }

    out
}

fn render_monthly_html(signed: &SignedMonthlyReport) -> String {
    let r = &signed.report;
    let s = &signed.signature;
    let ci = &r.chain_integrity;
    let g = &r.gdpr_art_25_32;
    let ai = &r.eu_ai_act_art_50;

    let mut out = String::from(
        "<!DOCTYPE html>\n<html lang=\"de\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <title>localshield Signierter Monats-Compliance-Nachweis / Signed Monthly Compliance Report</title>\n\
         <style>body{font-family:system-ui,sans-serif;max-width:76rem;margin:2rem auto;padding:0 1rem;color:#111}\
         .notice{border-left:4px solid #333;padding:.5rem 1rem;background:#f6f6f6;margin:1rem 0}\
         table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}\
         th,td{border:1px solid #999;padding:.4rem;text-align:left;overflow-wrap:anywhere}\
         th{background:#eee}code{overflow-wrap:anywhere}\
         @media print{body{margin:0;max-width:none}.notice{background:#fff}}</style>\n\
         </head>\n<body>\n",
    );

    let _ = writeln!(
        out,
        "<h1>localshield Signierter Monats-Compliance-Nachweis / Signed Monthly Compliance Report ({})</h1>",
        html_escape(&r.period_label)
    );
    out.push_str("<div class=\"notice\">\n");
    let _ = writeln!(
        out,
        "<p><strong>DSGVO Art. 25 &amp; 32:</strong> {}</p>",
        html_escape(&r.legal_disclaimers.gdpr_art_25_32_de)
    );
    let _ = writeln!(
        out,
        "<p lang=\"en\"><strong>GDPR Art. 25 &amp; 32:</strong> {}</p>",
        html_escape(&r.legal_disclaimers.gdpr_art_25_32_en)
    );
    let _ = writeln!(
        out,
        "<p><strong>EU AI Act Art. 50:</strong> {}</p>",
        html_escape(&r.legal_disclaimers.eu_ai_act_art_50_de)
    );
    let _ = writeln!(
        out,
        "<p lang=\"en\"><strong>EU AI Act Art. 50:</strong> {}</p>",
        html_escape(&r.legal_disclaimers.eu_ai_act_art_50_en)
    );
    out.push_str("</div>\n");

    out.push_str(
        "<h2>Organisation &amp; Zeitraum / Organization &amp; Period</h2>\n<table><tbody>\n",
    );
    let _ = writeln!(
        out,
        "<tr><th>Organisation / Organization</th><td>{}</td></tr>",
        html_escape(&r.organization.organization_name)
    );
    if let Some(contact) = r.organization.controller_contact.as_deref() {
        let _ = writeln!(
            out,
            "<tr><th>Datenschutz / DPO Contact</th><td>{}</td></tr>",
            html_escape(contact)
        );
    }
    if let Some(env) = r.organization.environment.as_deref() {
        let _ = writeln!(
            out,
            "<tr><th>Umgebung / Environment</th><td><code>{}</code></td></tr>",
            html_escape(env)
        );
    }
    if let Some(preset) = r.organization.policy_preset.as_deref() {
        let _ = writeln!(
            out,
            "<tr><th>Policy-Preset</th><td><code>{}</code></td></tr>",
            html_escape(preset)
        );
    }
    let _ = writeln!(
        out,
        "<tr><th>Berichtsmonat / Period</th><td><code>{}</code> (<code>{}</code> &ndash; <code>{}</code>)</td></tr>",
        html_escape(&r.period_label),
        html_escape(&r.period_start_utc),
        html_escape(&r.period_end_utc)
    );
    let _ = writeln!(
        out,
        "<tr><th>Erstellt / Generated (UTC)</th><td><code>{}</code></td></tr>",
        html_escape(&r.generated_at_utc)
    );
    out.push_str("</tbody></table>\n");

    out.push_str("<h2>Kryptografische Signatur &amp; Kettenintegrität / Cryptographic Signature &amp; Chain Integrity</h2>\n<table><tbody>\n");
    let _ = writeln!(
        out,
        "<tr><th>Algorithmus / Algorithm</th><td><code>{}</code></td></tr>",
        html_escape(&s.algorithm)
    );
    let _ = writeln!(
        out,
        "<tr><th>Key-ID</th><td><code>{}</code></td></tr>",
        html_escape(&s.key_id)
    );
    let _ = writeln!(
        out,
        "<tr><th>Public Key (Ed25519)</th><td><code>{}</code></td></tr>",
        html_escape(&s.public_key_hex)
    );
    let _ = writeln!(
        out,
        "<tr><th>Payload SHA-256</th><td><code>{}</code></td></tr>",
        html_escape(&s.payload_sha256)
    );
    let _ = writeln!(
        out,
        "<tr><th>Ed25519 Signature</th><td><code>{}</code></td></tr>",
        html_escape(&s.signature_hex)
    );
    let _ = writeln!(
        out,
        "<tr><th>Quellprotokoll / Source Log Records</th><td>{}</td></tr>",
        ci.source_total_records
    );
    let _ = writeln!(
        out,
        "<tr><th>Quellkette Head (SHA-256)</th><td><code>{}</code></td></tr>",
        html_escape(&ci.source_chain_head_hash)
    );
    let _ = writeln!(
        out,
        "<tr><th>Monats-Einträge / Period Records</th><td>{}</td></tr>",
        ci.period_record_count
    );
    let _ = writeln!(
        out,
        "<tr><th>Perioden-Merkle-Root (SHA-256)</th><td><code>{}</code></td></tr>",
        html_escape(&ci.period_records_merkle_root)
    );
    if let Some(prev) = ci.previous_month_report_hash.as_deref() {
        let _ = writeln!(
            out,
            "<tr><th>Vormonats-Nachweis / Previous Month Digest</th><td><code>{}</code></td></tr>",
            html_escape(prev)
        );
    }
    out.push_str("</tbody></table>\n");

    out.push_str("<h2>DSGVO Art. 25 &amp; 32 — Technische Maßnahmen / Technical Measures</h2>\n");
    out.push_str("<table><tbody>\n");
    let _ = writeln!(
        out,
        "<tr><th>Ereignisse gesamt / Total Events</th><td>{}</td></tr>",
        g.total_events
    );
    let _ = writeln!(
        out,
        "<tr><th>Blockierte Egress-Requests / Blocked Events</th><td>{}</td></tr>",
        g.secrets_blocked_events
    );
    let _ = writeln!(
        out,
        "<tr><th>Pseudonymisierte Requests / Redacted Events</th><td>{}</td></tr>",
        g.pii_redacted_events
    );
    let _ = writeln!(
        out,
        "<tr><th>Eindeutige Sitzungen / Unique Sessions</th><td>{}</td></tr>",
        g.unique_session_count
    );
    let fmt_opt = |v: Option<u64>| v.map_or_else(|| "&mdash;".to_owned(), |n| n.to_string());
    let _ = writeln!(
        out,
        "<tr><th>Latenz P50 / Latency P50 (&micro;s)</th><td>{}</td></tr>",
        fmt_opt(g.latency_us_p50)
    );
    let _ = writeln!(
        out,
        "<tr><th>Latenz P95 / Latency P95 (&micro;s)</th><td>{}</td></tr>",
        fmt_opt(g.latency_us_p95)
    );
    let _ = writeln!(
        out,
        "<tr><th>Latenz Max / Latency Max (&micro;s)</th><td>{}</td></tr>",
        fmt_opt(g.latency_us_max)
    );
    out.push_str("</tbody></table>\n");
    for (label, counts) in [
        ("Aktion / Action", &g.by_action),
        ("Daten-Tor / Gate", &g.by_gate),
        ("Entitätstyp / Entity Type", &g.by_entity_type),
        ("Detektor-Stufe / Detector Stage", &g.by_detector_stage),
    ] {
        if counts.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "<table><thead><tr><th>{label}</th><th>Anzahl / Count</th></tr></thead><tbody>"
        );
        for (name, count) in counts {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{count}</td></tr>",
                html_escape(name)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>EU AI Act Art. 50 — Transparenz &amp; KI-System-Übersicht / Transparency &amp; AI Systems</h2>\n");
    let _ = writeln!(
        out,
        "<p>Überwachte Daten-Tore / Monitored Gates: <code>{}</code> &middot; Klartext gespeichert / Plaintext Stored: <code>false</code></p>",
        html_escape(&ai.gates_monitored.join(", "))
    );
    if !ai.declared_ai_systems.is_empty() {
        let _ = writeln!(
            out,
            "<p>KI-Systeme im Geltungsbereich / AI Systems in Scope: {}</p>",
            html_escape(&ai.declared_ai_systems.join(", "))
        );
    }
    for (label, counts) in [
        (
            "Beobachteter Client / Observed Client",
            &ai.observed_clients,
        ),
        ("Upstream-Host", &ai.observed_upstream_hosts),
    ] {
        if counts.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "<table><thead><tr><th>{label}</th><th>Ereignisse / Events</th></tr></thead><tbody>"
        );
        for (name, count) in counts {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{count}</td></tr>",
                html_escape(name)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("</body>\n</html>\n");
    out
}

fn html_escape(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn md_escape(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => escaped.push(' '),
            '\\' => escaped.push_str("\\\\"),
            '|' => escaped.push_str("\\|"),
            '`' => escaped.push_str("\\`"),
            '[' => escaped.push_str("\\["),
            ']' => escaped.push_str("\\]"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn md_code_span(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => cleaned.push(' '),
            '|' => cleaned.push_str("\\|"),
            '<' => cleaned.push_str("&lt;"),
            '>' => cleaned.push_str("&gt;"),
            _ => cleaned.push(ch),
        }
    }
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in cleaned.chars() {
        if ch == '`' {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    let needs_pad = !cleaned.is_empty()
        && (cleaned.starts_with('`')
            || cleaned.ends_with('`')
            || cleaned.starts_with(' ')
            || cleaned.ends_with(' '));
    if needs_pad {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}
