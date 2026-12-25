//! Fail-closed visual policy and tenant dictionary editor backend (`policy.toml` / `.localshield.toml`).
//!
//! Security guarantees:
//! * Custom [`fmt::Debug`] implementations redact dictionary terms and allowlist values (Invariant 4).
//! * Every draft is validated through [`PolicyConfig::validate`], [`DictionaryDetector::new`],
//!   NER parameter checks, and a TOML round-trip **before** touching the target file (Invariant 2).
//! * Saves use an atomic temp-file write with Unix `0600` permissions + `sync_data()` + rename.
//! * Error diagnostics never echo raw TOML contents or dictionary terms.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use localshield_core::{Action, Confidence, EntityType, Gate, RuleId, SensitiveString};
use localshield_detector::DictionaryDetector;
use localshield_detector::ner::sha256::parse_sha256_hex;
use localshield_vault::{PolicyConfig, PolicyPreset};
use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::controller::TrayStateSnapshot;

const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Which configuration layer is being edited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    /// Global user policy (`~/.config/localshield/policy.toml`).
    Global,
    /// Project-local override (`<project_dir>/.localshield.toml`).
    Project,
}

/// Editable Stage 2 CPU ONNX NER settings (`[ner]` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NerEditorSettings {
    /// Enable Stage 2 CPU ONNX NER (disable for ultra-low-latency Stage-1-only mode).
    pub enabled: bool,
    /// Enable code-awareness filter to protect developer identifiers and syntax.
    pub code_awareness: bool,
    /// Maximum token sequence length per inference window (`16..=1024`).
    pub max_seq_len: usize,
    /// Optional custom local `.onnx` model path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_path: Option<PathBuf>,
    /// Optional custom local WordPiece `tokenizer.json` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokenizer_path: Option<PathBuf>,
    /// Optional mandatory 64-character SHA-256 hex digest for custom models.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

impl Default for NerEditorSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            code_awareness: true,
            max_seq_len: 192,
            model_path: None,
            tokenizer_path: None,
            expected_sha256: None,
        }
    }
}

/// Structured, editable representation of a `policy.toml` or `.localshield.toml` file.
///
/// [`fmt::Debug`] is redacted to avoid leaking tenant/customer dictionary entries into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyDraft {
    /// Selected built-in preset (`dev-strict`, `dach-kmu-dsgvo`, `kanzlei-203-stgb`).
    pub preset: PolicyPreset,
    /// Tenant / project dictionary terms (matched deterministically as `<KUNDE_N>`).
    pub dictionary: Vec<String>,
    /// Stage 2 CPU ONNX NER configuration.
    pub ner: NerEditorSettings,
    /// Default action for `EntityCategory::Secret` (`BLOCK` recommended).
    pub default_secret_action: Action,
    /// Default action for `EntityCategory::Pii` (`REDACT_REVERSIBLE` recommended).
    pub default_pii_action: Action,
    /// Per-entity action overrides.
    pub entity_actions: BTreeMap<EntityType, Action>,
    /// Per-gate and entity-type action overrides.
    pub gate_entity_actions: BTreeMap<Gate, BTreeMap<EntityType, Action>>,
    /// Fine-grained per-rule action overrides.
    pub rule_actions: BTreeMap<RuleId, Action>,
    /// Allowlist private/loopback/documentation IP ranges.
    pub allowlist_private_ips: bool,
    /// Allowlist common developer tech terms for Stage 2 NER.
    pub allowlist_tech_terms: bool,
    /// Custom NER tech-allowlist terms (when non-empty, replaces built-in list).
    pub tech_terms: BTreeSet<String>,
    /// Explicit per-entity value allowlists (PII only unless `allow_secret_allowlisting` is true).
    pub allowlist_values: BTreeMap<EntityType, BTreeSet<String>>,
    /// Explicit opt-in required to allowlist secret values (default `false`).
    pub allow_secret_allowlisting: bool,
    /// Optional minimum Stage 2 NER confidence in basis points (`0..=10_000`).
    pub min_ner_confidence_bp: Option<u16>,
}

impl Default for PolicyDraft {
    fn default() -> Self {
        Self::from_preset(PolicyPreset::DevStrict)
    }
}

impl PolicyDraft {
    /// Creates a new draft initialized from a built-in [`PolicyPreset`].
    pub fn from_preset(preset: PolicyPreset) -> Self {
        let cfg = preset.to_config();
        Self {
            preset,
            dictionary: Vec::new(),
            ner: NerEditorSettings::default(),
            default_secret_action: cfg.default_secret_action,
            default_pii_action: cfg.default_pii_action,
            entity_actions: cfg.entity_actions,
            gate_entity_actions: cfg.gate_entity_actions,
            rule_actions: cfg.rule_actions,
            allowlist_private_ips: cfg.allowlist_private_ips,
            allowlist_tech_terms: cfg.allowlist_tech_terms,
            tech_terms: cfg.tech_terms,
            allowlist_values: cfg.allowlist_values,
            allow_secret_allowlisting: cfg.allow_secret_allowlisting,
            min_ner_confidence_bp: cfg.min_ner_confidence_bp,
        }
    }

    /// Converts the policy fields into a [`PolicyConfig`] for validation.
    pub fn to_policy_config(&self) -> PolicyConfig {
        PolicyConfig {
            default_secret_action: self.default_secret_action,
            default_pii_action: self.default_pii_action,
            entity_actions: self.entity_actions.clone(),
            gate_entity_actions: self.gate_entity_actions.clone(),
            rule_actions: self.rule_actions.clone(),
            allowlist_private_ips: self.allowlist_private_ips,
            allowlist_tech_terms: self.allowlist_tech_terms,
            tech_terms: self.tech_terms.clone(),
            allowlist_values: self.allowlist_values.clone(),
            allow_secret_allowlisting: self.allow_secret_allowlisting,
            min_ner_confidence_bp: self.min_ner_confidence_bp,
        }
    }
}

impl fmt::Debug for PolicyDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyDraft")
            .field("preset", &self.preset)
            .field("dictionary_count", &self.dictionary.len())
            .field("ner", &self.ner)
            .field("default_secret_action", &self.default_secret_action)
            .field("default_pii_action", &self.default_pii_action)
            .field("entity_actions", &self.entity_actions)
            .field("gate_entity_actions", &self.gate_entity_actions)
            .field("allowlist_private_ips", &self.allowlist_private_ips)
            .field("allowlist_tech_terms", &self.allowlist_tech_terms)
            .field("allowlist_values_groups", &self.allowlist_values.len())
            .field("allow_secret_allowlisting", &self.allow_secret_allowlisting)
            .field("min_ner_confidence_bp", &self.min_ner_confidence_bp)
            .finish()
    }
}

/// Result of validating a [`PolicyDraft`] without persisting it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyValidationResult {
    /// Always `true` when returned via `Ok(...)`.
    pub valid: bool,
    /// Effective policy preset.
    pub effective_preset: PolicyPreset,
    /// Number of unique tenant dictionary entries after deduplication.
    pub dictionary_count: usize,
    /// Whether Stage 2 CPU ONNX NER is enabled.
    pub ner_enabled: bool,
    /// Non-fatal security advisories (plaintext-free).
    pub warnings: Vec<String>,
}

/// Result of validating, atomically saving, and optionally reloading a [`PolicyDraft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySaveResult {
    /// Scope that was saved.
    pub saved_scope: PolicyScope,
    /// Number of unique tenant dictionary entries saved.
    pub dictionary_count: usize,
    /// `true` when an active loopback proxy was reloaded with the saved policy.
    pub reloaded: bool,
    /// Updated tray state snapshot.
    pub snapshot: TrayStateSnapshot,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawNerLayer {
    enabled: Option<bool>,
    code_awareness: Option<bool>,
    max_seq_len: Option<usize>,
    model_path: Option<PathBuf>,
    tokenizer_path: Option<PathBuf>,
    expected_sha256: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTomlLayer {
    preset: Option<PolicyPreset>,
    dictionary: Vec<String>,
    policy: Table,
    ner: RawNerLayer,
}

#[derive(Serialize)]
struct SerializedNerLayer<'a> {
    enabled: bool,
    code_awareness: bool,
    max_seq_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_path: Option<&'a PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tokenizer_path: Option<&'a PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_sha256: Option<&'a String>,
}

#[derive(Serialize)]
struct SerializedTomlLayer<'a> {
    preset: PolicyPreset,
    dictionary: Vec<&'a str>,
    ner: SerializedNerLayer<'a>,
    policy: PolicyConfig,
}

/// Resolves the target file path for `scope`.
pub fn resolve_scope_path(
    scope: PolicyScope,
    global_path: Option<&Path>,
    project_dir: &Path,
) -> Result<PathBuf, String> {
    match scope {
        PolicyScope::Global => global_path
            .map(Path::to_path_buf)
            .or_else(localshield_cli::config::default_global_policy_path)
            .ok_or_else(|| "cannot resolve global policy path".to_owned()),
        PolicyScope::Project => {
            if project_dir.as_os_str().is_empty() {
                return Err("project directory must not be empty".into());
            }
            Ok(project_dir.join(".localshield.toml"))
        }
    }
}

fn merge_table(base: &mut Table, overrides: Table) {
    for (key, value) in overrides {
        match (base.get_mut(&key), value) {
            (Some(Value::Table(existing)), Value::Table(incoming)) => {
                merge_table(existing, incoming);
            }
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

/// Loads a [`PolicyDraft`] from `path`. If the file does not exist yet, returns default settings.
/// If the file exists and is malformed, fails closed with a plaintext-free error.
pub fn load_draft(path: &Path) -> Result<PolicyDraft, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PolicyDraft::default()),
        Err(_) => return Err("cannot inspect policy file".into()),
    }
    let meta = fs::metadata(path).map_err(|_| "cannot access policy file")?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return Err("policy file must be a regular file within the 2 MiB size limit".into());
    }
    let mut raw = String::new();
    let read = File::open(path)
        .map_err(|_| "cannot open policy file")?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut raw);
    let raw = SensitiveString::new(raw);
    read.map_err(|_| "cannot read UTF-8 policy file")?;
    if raw.len() as u64 > MAX_CONFIG_BYTES {
        return Err("policy file exceeds 2 MiB size limit".into());
    }

    let layer: RawTomlLayer =
        toml::from_str(raw.expose()).map_err(|_| "invalid TOML policy configuration")?;
    let preset = layer.preset.unwrap_or(PolicyPreset::DevStrict);

    let mut merged =
        Table::try_from(preset.to_config()).map_err(|_| "cannot initialize preset defaults")?;
    merge_table(&mut merged, layer.policy);
    let cfg: PolicyConfig = Value::Table(merged)
        .try_into()
        .map_err(|_| "invalid policy rules in TOML file")?;
    cfg.validate().map_err(|e| e.to_string())?;

    let ner = NerEditorSettings {
        enabled: layer.ner.enabled.unwrap_or(true),
        code_awareness: layer.ner.code_awareness.unwrap_or(true),
        max_seq_len: layer.ner.max_seq_len.unwrap_or(192),
        model_path: layer.ner.model_path,
        tokenizer_path: layer.ner.tokenizer_path,
        expected_sha256: layer.ner.expected_sha256,
    };

    Ok(PolicyDraft {
        preset,
        dictionary: layer.dictionary,
        ner,
        default_secret_action: cfg.default_secret_action,
        default_pii_action: cfg.default_pii_action,
        entity_actions: cfg.entity_actions,
        gate_entity_actions: cfg.gate_entity_actions,
        rule_actions: cfg.rule_actions,
        allowlist_private_ips: cfg.allowlist_private_ips,
        allowlist_tech_terms: cfg.allowlist_tech_terms,
        tech_terms: cfg.tech_terms,
        allowlist_values: cfg.allowlist_values,
        allow_secret_allowlisting: cfg.allow_secret_allowlisting,
        min_ner_confidence_bp: cfg.min_ner_confidence_bp,
    })
}

fn validate_ner_settings(ner: &NerEditorSettings) -> Result<(), String> {
    if !(16..=1024).contains(&ner.max_seq_len) {
        return Err("NER max_seq_len must be within 16..=1024".into());
    }
    match (
        ner.model_path.as_ref(),
        ner.tokenizer_path.as_ref(),
        ner.expected_sha256.as_deref(),
    ) {
        (None, None, None) => Ok(()),
        (Some(model), Some(tok), Some(sha))
            if !model.as_os_str().is_empty() && !tok.as_os_str().is_empty() =>
        {
            parse_sha256_hex(sha)
                .map_err(|_| "invalid NER SHA-256 digest (expected 64 hex digits)".to_owned())?;
            Ok(())
        }
        _ => Err("custom NER model requires model_path, tokenizer_path and expected_sha256".into()),
    }
}

fn dedup_preserve_order(entries: &[String]) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(entries.len());
    for entry in entries {
        if seen.insert(entry.as_str()) {
            unique.push(entry.as_str());
        }
    }
    unique
}

fn validate_and_serialize(
    draft: &PolicyDraft,
) -> Result<(PolicyValidationResult, SensitiveString), String> {
    validate_ner_settings(&draft.ner)?;

    let cfg = draft.to_policy_config();
    cfg.validate().map_err(|e| e.to_string())?;
    if let Some(bp) = cfg.min_ner_confidence_bp {
        Confidence::from_basis_points(bp).map_err(|_| "invalid NER confidence basis points")?;
    }

    let unique_dict = dedup_preserve_order(&draft.dictionary);
    let sensitive_entries: Vec<SensitiveString> = unique_dict
        .iter()
        .map(|s| SensitiveString::new(*s))
        .collect();
    DictionaryDetector::new(sensitive_entries)
        .map_err(|_| "invalid tenant dictionary (blank entry or size limit exceeded)")?;

    let payload = SerializedTomlLayer {
        preset: draft.preset,
        dictionary: unique_dict.clone(),
        ner: SerializedNerLayer {
            enabled: draft.ner.enabled,
            code_awareness: draft.ner.code_awareness,
            max_seq_len: draft.ner.max_seq_len,
            model_path: draft.ner.model_path.as_ref(),
            tokenizer_path: draft.ner.tokenizer_path.as_ref(),
            expected_sha256: draft.ner.expected_sha256.as_ref(),
        },
        policy: cfg,
    };

    let serialized = SensitiveString::new(
        toml::to_string_pretty(&payload)
            .map_err(|_| "failed to serialize policy configuration to TOML")?,
    );
    if serialized.len() as u64 > MAX_CONFIG_BYTES {
        return Err("serialized policy configuration exceeds 2 MiB size limit".into());
    }

    // Round-trip check against the strict TOML layer schema before accepting.
    let _: RawTomlLayer = toml::from_str(serialized.expose())
        .map_err(|_| "serialized policy failed TOML round-trip validation")?;

    let mut warnings = Vec::new();
    if draft.default_secret_action != Action::Block {
        warnings.push(
            "default_secret_action is not BLOCK; secrets will not be hard-blocked by default"
                .to_owned(),
        );
    }
    if !draft.ner.enabled {
        warnings.push(
            "Stage 2 CPU ONNX NER is disabled (only Stage 1 deterministic and dictionary detectors are active)"
                .to_owned(),
        );
    }
    if draft.allow_secret_allowlisting {
        warnings.push(
            "allow_secret_allowlisting is enabled; verify allowlist entries carefully".to_owned(),
        );
    }

    let result = PolicyValidationResult {
        valid: true,
        effective_preset: draft.preset,
        dictionary_count: unique_dict.len(),
        ner_enabled: draft.ner.enabled,
        warnings,
    };
    Ok((result, serialized))
}

/// Validates a [`PolicyDraft`] without modifying any files on disk.
pub fn validate_draft(draft: &PolicyDraft) -> Result<PolicyValidationResult, String> {
    let (result, _toml) = validate_and_serialize(draft)?;
    Ok(result)
}

/// Validates and atomically persists a [`PolicyDraft`] to `target_path` with Unix `0600` permissions.
pub fn save_draft_to_path(
    target_path: &Path,
    draft: &PolicyDraft,
) -> Result<PolicyValidationResult, String> {
    let (result, serialized) = validate_and_serialize(draft)?;

    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|_| "cannot create policy configuration directory")?;
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".localshield-policy.{}.{seq}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(serialized.expose().as_bytes())?;
        file.sync_data()?;
        drop(file);
        fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err("failed to atomically write policy configuration".into());
    }

    Ok(result)
}
