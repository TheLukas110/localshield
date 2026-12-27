//! Fail-closed visual policy and tenant dictionary editor backend (`policy.toml` / `.localshield.toml`).
//!
//! Security guarantees:
//! * Custom [`fmt::Debug`] implementations redact dictionary terms and allowlist values (Invariant 4).
//! * Every draft is validated through [`PolicyConfig::validate`], [`DictionaryDetector::new`],
//!   NER parameter checks, and a TOML round-trip **before** touching the target file (Invariant 2).
//! * Sparse configuration layers remain sparse across load/save round-trips so editing a project
//!   policy never silently materializes defaults that would override global security settings.
//! * Switching presets rebuilds preset-derived defaults while preserving tenant dictionary entries
//!   and explicit user customizations.
//! * Saves use an atomic temp-file write with Unix `0600` permissions + `sync_data()` + rename.
//! * Error diagnostics never echo raw TOML contents or dictionary terms.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use localshield_cli::audit_cmd::write_restricted_file;
use localshield_cli::config::LoadedPolicy;
use localshield_core::{
    Action, Confidence, EntityCategory, EntityType, Gate, RuleId, SensitiveString,
};
use localshield_detector::DictionaryDetector;
use localshield_detector::ner::sha256::{parse_sha256_hex, sha256_hex};
use localshield_vault::{PolicyConfig, PolicyPreset};
use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::controller::TrayStateSnapshot;

const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_DICTIONARY_ENTRIES: usize = 10_000;
const MAX_DICTIONARY_BYTES: usize = 1024 * 1024;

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
///
/// [`fmt::Debug`] is redacted to avoid leaking local model/tokenizer paths into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl fmt::Debug for NerEditorSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NerEditorSettings")
            .field("enabled", &self.enabled)
            .field("code_awareness", &self.code_awareness)
            .field("max_seq_len", &self.max_seq_len)
            .field("has_model_path", &self.model_path.is_some())
            .field("has_tokenizer_path", &self.tokenizer_path.is_some())
            .field("has_expected_sha256", &self.expected_sha256.is_some())
            .finish()
    }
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

/// Tracks which fields were explicitly configured in the edited TOML layer.
/// Contains only field flags and enum keys — never plaintext dictionary or allowlist values.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct ExplicitLayerFields {
    preset: bool,
    ner_enabled: bool,
    ner_code_awareness: bool,
    ner_max_seq_len: bool,
    default_secret_action: bool,
    default_pii_action: bool,
    allowlist_private_ips: bool,
    allowlist_tech_terms: bool,
    tech_terms: bool,
    allow_secret_allowlisting: bool,
    min_ner_confidence_bp: bool,
    entity_actions: BTreeSet<EntityType>,
    gate_entity_actions: BTreeMap<Gate, BTreeSet<EntityType>>,
    rule_actions: BTreeSet<RuleId>,
    allowlist_values: BTreeSet<EntityType>,
}

/// Non-sensitive policy overrides inherited from a lower layer (e.g., global when editing project).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct InheritedPolicyOverrides {
    default_secret_action: Option<Action>,
    default_pii_action: Option<Action>,
    entity_actions: BTreeMap<EntityType, Action>,
    gate_entity_actions: BTreeMap<Gate, BTreeMap<EntityType, Action>>,
    rule_actions: BTreeMap<RuleId, Action>,
    allowlist_private_ips: Option<bool>,
    allowlist_tech_terms: Option<bool>,
    has_tech_terms: bool,
    allow_secret_allowlisting: Option<bool>,
    min_ner_confidence_bp: Option<u16>,
    /// Secret entity types that have non-empty `allowlist_values` in the inherited global layer
    /// (enum keys only — zero plaintext). Used to validate cross-layer `allow_secret_allowlisting`.
    secret_allowlist_entities: BTreeSet<EntityType>,
    /// Raw number of dictionary entries in the inherited global layer (zero plaintext).
    dictionary_entry_count: usize,
    /// Raw total UTF-8 byte length of dictionary entries in the inherited global layer (zero plaintext).
    dictionary_total_bytes: usize,
}

impl InheritedPolicyOverrides {
    fn from_raw_layer(raw_layer: &RawTomlLayer, raw: &RawPolicyLayer) -> Self {
        let secret_allowlist_entities = raw
            .allowlist_values
            .iter()
            .filter(|(entity, values)| {
                entity.category() == EntityCategory::Secret && !values.is_empty()
            })
            .map(|(entity, _)| entity.clone())
            .collect();
        let dictionary_entry_count = raw_layer.dictionary.len();
        let dictionary_total_bytes = raw_layer.dictionary.iter().map(String::len).sum();
        Self {
            default_secret_action: raw.default_secret_action,
            default_pii_action: raw.default_pii_action,
            entity_actions: raw.entity_actions.clone(),
            gate_entity_actions: raw.gate_entity_actions.clone(),
            rule_actions: raw.rule_actions.clone(),
            allowlist_private_ips: raw.allowlist_private_ips,
            allowlist_tech_terms: raw.allowlist_tech_terms,
            has_tech_terms: raw.tech_terms.is_some(),
            allow_secret_allowlisting: raw.allow_secret_allowlisting,
            min_ner_confidence_bp: raw.min_ner_confidence_bp,
            secret_allowlist_entities,
            dictionary_entry_count,
            dictionary_total_bytes,
        }
    }

    fn apply_to(&self, cfg: &mut PolicyConfig) {
        if let Some(v) = self.default_secret_action {
            cfg.default_secret_action = v;
        }
        if let Some(v) = self.default_pii_action {
            cfg.default_pii_action = v;
        }
        for (entity, &action) in &self.entity_actions {
            cfg.entity_actions.insert(entity.clone(), action);
        }
        for (gate, map) in &self.gate_entity_actions {
            let entry = cfg.gate_entity_actions.entry(*gate).or_default();
            for (entity, &action) in map {
                entry.insert(entity.clone(), action);
            }
        }
        for (rule, &action) in &self.rule_actions {
            cfg.rule_actions.insert(rule.clone(), action);
        }
        if let Some(v) = self.allowlist_private_ips {
            cfg.allowlist_private_ips = v;
        }
        if let Some(v) = self.allowlist_tech_terms {
            cfg.allowlist_tech_terms = v;
        }
        if let Some(v) = self.allow_secret_allowlisting {
            cfg.allow_secret_allowlisting = v;
        }
        if let Some(v) = self.min_ner_confidence_bp {
            cfg.min_ner_confidence_bp = Some(v);
        }
    }
}

/// Snapshot of the non-sensitive baseline values loaded into [`PolicyDraft`] so sparse
/// serialization can detect which non-explicit fields were intentionally modified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DraftBaseline {
    preset: PolicyPreset,
    ner_enabled: bool,
    ner_code_awareness: bool,
    ner_max_seq_len: usize,
    default_secret_action: Action,
    default_pii_action: Action,
    entity_actions: BTreeMap<EntityType, Action>,
    gate_entity_actions: BTreeMap<Gate, BTreeMap<EntityType, Action>>,
    rule_actions: BTreeMap<RuleId, Action>,
    allowlist_private_ips: bool,
    allowlist_tech_terms: bool,
    tech_terms_hash: String,
    allow_secret_allowlisting: bool,
    min_ner_confidence_bp: Option<u16>,
}

impl DraftBaseline {
    fn from_parts(preset: PolicyPreset, ner: &NerEditorSettings, cfg: &PolicyConfig) -> Self {
        Self {
            preset,
            ner_enabled: ner.enabled,
            ner_code_awareness: ner.code_awareness,
            ner_max_seq_len: ner.max_seq_len,
            default_secret_action: cfg.default_secret_action,
            default_pii_action: cfg.default_pii_action,
            entity_actions: cfg.entity_actions.clone(),
            gate_entity_actions: cfg.gate_entity_actions.clone(),
            rule_actions: cfg.rule_actions.clone(),
            allowlist_private_ips: cfg.allowlist_private_ips,
            allowlist_tech_terms: cfg.allowlist_tech_terms,
            tech_terms_hash: tech_terms_digest(&cfg.tech_terms),
            allow_secret_allowlisting: cfg.allow_secret_allowlisting,
            min_ner_confidence_bp: cfg.min_ner_confidence_bp,
        }
    }
}

/// Keys in a verified legacy fully-materialized file that matched its declared preset defaults.
/// Kept intact on no-op saves, and migrated (stripped) when the user explicitly switches presets.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct LegacyPresetDerivedFields {
    entity_actions: BTreeSet<EntityType>,
    gate_entity_actions: BTreeMap<Gate, BTreeSet<EntityType>>,
    rule_actions: BTreeSet<RuleId>,
}

/// Round-tripped sparse layer metadata attached to [`PolicyDraft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DraftLayerMeta {
    #[serde(default)]
    explicit: ExplicitLayerFields,
    #[serde(default)]
    legacy_preset_derived: LegacyPresetDerivedFields,
    #[serde(default)]
    inherited: InheritedPolicyOverrides,
    base: DraftBaseline,
}

impl DraftLayerMeta {
    fn from_preset_defaults(preset: PolicyPreset, explicit_preset: bool) -> Self {
        let ner = NerEditorSettings::default();
        let cfg = preset.to_config();
        let explicit = ExplicitLayerFields {
            preset: explicit_preset,
            ..ExplicitLayerFields::default()
        };
        Self {
            explicit,
            legacy_preset_derived: LegacyPresetDerivedFields::default(),
            inherited: InheritedPolicyOverrides::default(),
            base: DraftBaseline::from_parts(preset, &ner, &cfg),
        }
    }

    fn from_untracked_draft(draft: &PolicyDraft) -> Self {
        Self::from_preset_defaults(draft.preset, true)
    }

    /// Promotes any in-memory edits made to `draft` relative to `self.base` into `self.explicit`
    /// and removes explicit markers for map entries that the caller deleted.
    fn absorb_in_memory_edits(&mut self, draft: &PolicyDraft) {
        if draft.ner.enabled != self.base.ner_enabled {
            self.explicit.ner_enabled = true;
        }
        if draft.ner.code_awareness != self.base.ner_code_awareness {
            self.explicit.ner_code_awareness = true;
        }
        if draft.ner.max_seq_len != self.base.ner_max_seq_len {
            self.explicit.ner_max_seq_len = true;
        }
        if draft.default_secret_action != self.base.default_secret_action {
            self.explicit.default_secret_action = true;
        }
        if draft.default_pii_action != self.base.default_pii_action {
            self.explicit.default_pii_action = true;
        }
        if draft.allowlist_private_ips != self.base.allowlist_private_ips {
            self.explicit.allowlist_private_ips = true;
        }
        if draft.allowlist_tech_terms != self.base.allowlist_tech_terms {
            self.explicit.allowlist_tech_terms = true;
        }
        if tech_terms_digest(&draft.tech_terms) != self.base.tech_terms_hash {
            self.explicit.tech_terms = true;
        }
        if draft.allow_secret_allowlisting != self.base.allow_secret_allowlisting {
            self.explicit.allow_secret_allowlisting = true;
        }
        if draft.min_ner_confidence_bp != self.base.min_ner_confidence_bp {
            self.explicit.min_ner_confidence_bp = true;
        }

        self.explicit
            .entity_actions
            .retain(|entity| draft.entity_actions.contains_key(entity));
        self.legacy_preset_derived
            .entity_actions
            .retain(|entity| draft.entity_actions.contains_key(entity));
        for (entity, action) in &draft.entity_actions {
            if self.base.entity_actions.get(entity) != Some(action) {
                self.explicit.entity_actions.insert(entity.clone());
                self.legacy_preset_derived.entity_actions.remove(entity);
            }
        }

        self.explicit.gate_entity_actions.retain(|gate, entities| {
            let Some(current) = draft.gate_entity_actions.get(gate) else {
                return false;
            };
            entities.retain(|entity| current.contains_key(entity));
            !entities.is_empty()
        });
        self.legacy_preset_derived
            .gate_entity_actions
            .retain(|gate, entities| {
                let Some(current) = draft.gate_entity_actions.get(gate) else {
                    return false;
                };
                entities.retain(|entity| current.contains_key(entity));
                !entities.is_empty()
            });
        for (gate, map) in &draft.gate_entity_actions {
            let base_map = self.base.gate_entity_actions.get(gate);
            for (entity, action) in map {
                if base_map.and_then(|m| m.get(entity)) != Some(action) {
                    self.explicit
                        .gate_entity_actions
                        .entry(*gate)
                        .or_default()
                        .insert(entity.clone());
                    if let Some(legacy_entities) =
                        self.legacy_preset_derived.gate_entity_actions.get_mut(gate)
                    {
                        legacy_entities.remove(entity);
                    }
                }
            }
        }

        self.explicit
            .rule_actions
            .retain(|rule| draft.rule_actions.contains_key(rule));
        self.legacy_preset_derived
            .rule_actions
            .retain(|rule| draft.rule_actions.contains_key(rule));
        for (rule, action) in &draft.rule_actions {
            if self.base.rule_actions.get(rule) != Some(action) {
                self.explicit.rule_actions.insert(rule.clone());
                self.legacy_preset_derived.rule_actions.remove(rule);
            }
        }

        self.explicit
            .allowlist_values
            .retain(|entity| draft.allowlist_values.contains_key(entity));
        for entity in draft.allowlist_values.keys() {
            self.explicit.allowlist_values.insert(entity.clone());
        }
    }
}

fn tech_terms_digest(terms: &BTreeSet<String>) -> String {
    let mut bytes = Vec::new();
    for term in terms {
        let len = u64::try_from(term.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(term.as_bytes());
    }
    sha256_hex(&bytes)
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
    /// `true` when this draft is a read-only view of an active P4.1 signed team policy.
    #[serde(default)]
    pub managed_by_team_policy: bool,
    /// Sparse layer metadata preserved across UI round-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layer: Option<DraftLayerMeta>,
}

impl Default for PolicyDraft {
    fn default() -> Self {
        let mut draft = Self::from_preset(PolicyPreset::DevStrict);
        if let Some(meta) = draft.layer.as_mut() {
            meta.explicit.preset = false;
        }
        draft
    }
}

impl PolicyDraft {
    /// Creates a new draft initialized from a built-in [`PolicyPreset`].
    pub fn from_preset(preset: PolicyPreset) -> Self {
        let cfg = preset.to_config();
        let ner = NerEditorSettings::default();
        let layer = DraftLayerMeta::from_preset_defaults(preset, true);
        Self {
            preset,
            dictionary: Vec::new(),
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
            managed_by_team_policy: false,
            layer: Some(layer),
        }
    }

    /// Builds a read-only draft view reflecting an active P4.1 signed team policy.
    pub fn from_loaded_team_policy(loaded: &LoadedPolicy) -> Self {
        let cfg = loaded.policy.config().clone();
        let ner = NerEditorSettings {
            enabled: loaded.ner_enabled(),
            code_awareness: loaded.ner_code_awareness,
            max_seq_len: loaded.ner_max_seq_len,
            model_path: None,
            tokenizer_path: None,
            expected_sha256: None,
        };
        Self {
            preset: loaded.preset,
            dictionary: Vec::new(),
            ner,
            default_secret_action: cfg.default_secret_action,
            default_pii_action: cfg.default_pii_action,
            entity_actions: cfg.entity_actions,
            gate_entity_actions: cfg.gate_entity_actions,
            rule_actions: cfg.rule_actions,
            allowlist_private_ips: cfg.allowlist_private_ips,
            allowlist_tech_terms: cfg.allowlist_tech_terms,
            tech_terms: cfg.tech_terms,
            allowlist_values: BTreeMap::new(),
            allow_secret_allowlisting: cfg.allow_secret_allowlisting,
            min_ner_confidence_bp: cfg.min_ner_confidence_bp,
            managed_by_team_policy: true,
            layer: None,
        }
    }

    /// Rebuilds preset-derived policy fields for `preset` while preserving tenant dictionary
    /// entries, NER settings, inherited lower-layer overrides, and independent user customizations.
    pub fn apply_preset(&mut self, preset: PolicyPreset) {
        let mut meta = self
            .layer
            .take()
            .unwrap_or_else(|| DraftLayerMeta::from_untracked_draft(self));

        meta.absorb_in_memory_edits(self);

        // Migrate any untouched preset-derived map entries carried over from a verified
        // legacy fully-materialized file so switching presets cleanly replaces old defaults.
        for entity in std::mem::take(&mut meta.legacy_preset_derived.entity_actions) {
            meta.explicit.entity_actions.remove(&entity);
        }
        for (gate, entities) in std::mem::take(&mut meta.legacy_preset_derived.gate_entity_actions)
        {
            if let Some(explicit_entities) = meta.explicit.gate_entity_actions.get_mut(&gate) {
                for entity in entities {
                    explicit_entities.remove(&entity);
                }
                if explicit_entities.is_empty() {
                    meta.explicit.gate_entity_actions.remove(&gate);
                }
            }
        }
        for rule_id in std::mem::take(&mut meta.legacy_preset_derived.rule_actions) {
            meta.explicit.rule_actions.remove(&rule_id);
        }

        let mut next_base_cfg = preset.to_config();
        meta.inherited.apply_to(&mut next_base_cfg);

        self.preset = preset;
        meta.explicit.preset = true;

        if !meta.explicit.default_secret_action {
            self.default_secret_action = next_base_cfg.default_secret_action;
        }
        if !meta.explicit.default_pii_action {
            self.default_pii_action = next_base_cfg.default_pii_action;
        }
        if !meta.explicit.allowlist_private_ips {
            self.allowlist_private_ips = next_base_cfg.allowlist_private_ips;
        }
        if !meta.explicit.allowlist_tech_terms {
            self.allowlist_tech_terms = next_base_cfg.allowlist_tech_terms;
        }
        if !meta.explicit.tech_terms && !meta.inherited.has_tech_terms {
            self.tech_terms = next_base_cfg.tech_terms.clone();
        }
        if !meta.explicit.allow_secret_allowlisting {
            self.allow_secret_allowlisting = next_base_cfg.allow_secret_allowlisting;
        }
        if !meta.explicit.min_ner_confidence_bp {
            self.min_ner_confidence_bp = next_base_cfg.min_ner_confidence_bp;
        }

        let mut next_entity_actions = next_base_cfg.entity_actions.clone();
        for entity in &meta.explicit.entity_actions {
            if let Some(&action) = self.entity_actions.get(entity) {
                next_entity_actions.insert(entity.clone(), action);
            }
        }
        self.entity_actions = next_entity_actions;

        let mut next_gate_actions = next_base_cfg.gate_entity_actions.clone();
        for (gate, entities) in &meta.explicit.gate_entity_actions {
            if let Some(current_map) = self.gate_entity_actions.get(gate) {
                let target_map = next_gate_actions.entry(*gate).or_default();
                for entity in entities {
                    if let Some(&action) = current_map.get(entity) {
                        target_map.insert(entity.clone(), action);
                    }
                }
            }
        }
        self.gate_entity_actions = next_gate_actions;

        let mut next_rule_actions = next_base_cfg.rule_actions.clone();
        for rule_id in &meta.explicit.rule_actions {
            if let Some(&action) = self.rule_actions.get(rule_id) {
                next_rule_actions.insert(rule_id.clone(), action);
            }
        }
        self.rule_actions = next_rule_actions;

        // Baseline tracks the resulting effective draft values so subsequent
        // `absorb_in_memory_edits()` calls only promote actual post-switch edits.
        meta.base = DraftBaseline::from_parts(preset, &self.ner, &self.to_policy_config());

        self.layer = Some(meta);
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
            .field("managed_by_team_policy", &self.managed_by_team_policy)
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
struct RawPolicyLayer {
    default_secret_action: Option<Action>,
    default_pii_action: Option<Action>,
    entity_actions: BTreeMap<EntityType, Action>,
    gate_entity_actions: BTreeMap<Gate, BTreeMap<EntityType, Action>>,
    rule_actions: BTreeMap<RuleId, Action>,
    allowlist_private_ips: Option<bool>,
    allowlist_tech_terms: Option<bool>,
    tech_terms: Option<BTreeSet<String>>,
    allowlist_values: BTreeMap<EntityType, BTreeSet<String>>,
    allow_secret_allowlisting: Option<bool>,
    min_ner_confidence_bp: Option<u16>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTomlLayer {
    preset: Option<PolicyPreset>,
    dictionary: Vec<String>,
    policy: Table,
    ner: RawNerLayer,
}

#[derive(Default, Serialize)]
struct SerializedNerLayer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_awareness: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_seq_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_path: Option<&'a PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tokenizer_path: Option<&'a PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_sha256: Option<&'a String>,
}

impl SerializedNerLayer<'_> {
    fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.code_awareness.is_none()
            && self.max_seq_len.is_none()
            && self.model_path.is_none()
            && self.tokenizer_path.is_none()
            && self.expected_sha256.is_none()
    }
}

#[derive(Default, Serialize)]
struct SerializedPolicyLayer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    default_secret_action: Option<Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_pii_action: Option<Action>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    entity_actions: BTreeMap<EntityType, Action>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    gate_entity_actions: BTreeMap<Gate, BTreeMap<EntityType, Action>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    rule_actions: BTreeMap<RuleId, Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowlist_private_ips: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowlist_tech_terms: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tech_terms: Option<&'a BTreeSet<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    allowlist_values: BTreeMap<EntityType, BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_secret_allowlisting: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_ner_confidence_bp: Option<u16>,
}

impl SerializedPolicyLayer<'_> {
    fn is_empty(&self) -> bool {
        self.default_secret_action.is_none()
            && self.default_pii_action.is_none()
            && self.entity_actions.is_empty()
            && self.gate_entity_actions.is_empty()
            && self.rule_actions.is_empty()
            && self.allowlist_private_ips.is_none()
            && self.allowlist_tech_terms.is_none()
            && self.tech_terms.is_none()
            && self.allowlist_values.is_empty()
            && self.allow_secret_allowlisting.is_none()
            && self.min_ner_confidence_bp.is_none()
    }
}

#[derive(Serialize)]
struct SerializedTomlLayer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    preset: Option<PolicyPreset>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dictionary: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ner: Option<SerializedNerLayer<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<SerializedPolicyLayer<'a>>,
}

/// Resolves the target file path for `scope`.
///
/// For [`PolicyScope::Project`], uses the same ancestor discovery as runtime config loading
/// (`localshield_cli::config::discover_project_policy_path`) so opening the editor in a
/// subdirectory edits the active parent `.localshield.toml` instead of silently creating a
/// shadowing child file.
pub fn resolve_scope_path(
    scope: PolicyScope,
    global_path: Option<&Path>,
    project_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    match scope {
        PolicyScope::Global => global_path
            .map(Path::to_path_buf)
            .or_else(localshield_cli::config::default_global_policy_path)
            .ok_or_else(|| "cannot resolve global policy path".to_owned()),
        PolicyScope::Project => {
            let dir = project_dir.ok_or_else(|| {
                "no project directory configured; select a project directory in Settings first"
                    .to_owned()
            })?;
            if dir.as_os_str().is_empty() {
                return Err("project directory must not be empty".into());
            }
            if let Some(discovered) = localshield_cli::config::discover_project_policy_path(dir)? {
                return Ok(discovered);
            }
            Ok(dir.join(".localshield.toml"))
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

fn read_raw_layer(path: &Path) -> Result<Option<(RawTomlLayer, RawPolicyLayer)>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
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
    let policy_layer: RawPolicyLayer = Value::Table(layer.policy.clone())
        .try_into()
        .map_err(|_| "invalid policy rules in TOML file")?;
    Ok(Some((layer, policy_layer)))
}

fn materialize_config(preset: PolicyPreset, policy: Table) -> Result<PolicyConfig, String> {
    let mut merged =
        Table::try_from(preset.to_config()).map_err(|_| "cannot initialize preset defaults")?;
    merge_table(&mut merged, policy);
    let cfg: PolicyConfig = Value::Table(merged)
        .try_into()
        .map_err(|_| "invalid policy rules in TOML file")?;
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

/// Loads a [`PolicyDraft`] from `path`. If the file does not exist yet, returns default settings
/// with sparse layer tracking so an unchanged save does not materialize unrelated overrides.
/// If the file exists and is malformed, fails closed with a plaintext-free error.
pub fn load_draft(path: &Path) -> Result<PolicyDraft, String> {
    load_draft_with_inherited(path, None)
}

fn validate_raw_ner_layer(ner: &RawNerLayer) -> Result<(), String> {
    if ner.max_seq_len.is_some_and(|n| !(16..=1024).contains(&n)) {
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

fn validate_dictionary_entries(entries: &[String]) -> Result<(), String> {
    // Validate the raw, un-deduplicated sequence identically to runtime `DictionaryDetector::new`
    // (which enforces `MAX_ENTRIES` and `MAX_DICTIONARY_BYTES` before deduplication).
    let sensitive: Vec<SensitiveString> = entries.iter().map(SensitiveString::new).collect();
    DictionaryDetector::new(sensitive)
        .map_err(|_| "invalid tenant dictionary (blank entry or size limit exceeded)".to_owned())?;
    Ok(())
}

fn validate_combined_dictionary_slices(first: &[String], second: &[String]) -> Result<(), String> {
    let mut combined: Vec<SensitiveString> = Vec::with_capacity(first.len() + second.len());
    for entry in first {
        combined.push(SensitiveString::new(entry));
    }
    for entry in second {
        combined.push(SensitiveString::new(entry));
    }
    DictionaryDetector::new(combined).map_err(|_| {
        "combined global and project tenant dictionary exceeds limits or contains invalid entries"
            .to_owned()
    })?;
    Ok(())
}

/// Identifies legacy files produced by the pre-sparse desktop policy editor, which always
/// materialized `preset`, all three `[ner]` scalars, and all five scalar `[policy]` defaults.
/// Hand-authored sparse files (e.g. `preset = "kanzlei-203-stgb"` with only an explicit
/// `KREDITKARTE = "BLOCK"`) return `false` so deliberate user hard-blocks are never dropped.
fn is_legacy_materialized_layer(raw: &RawTomlLayer, policy: &RawPolicyLayer) -> bool {
    raw.preset.is_some()
        && raw.ner.enabled.is_some()
        && raw.ner.code_awareness.is_some()
        && raw.ner.max_seq_len.is_some()
        && policy.default_secret_action.is_some()
        && policy.default_pii_action.is_some()
        && policy.allowlist_private_ips.is_some()
        && policy.allowlist_tech_terms.is_some()
        && policy.allow_secret_allowlisting.is_some()
}

/// Loads a [`PolicyDraft`] from `path`, optionally using `inherited_path` (e.g. the global
/// `policy.toml` when editing a project `.localshield.toml`) as the display baseline while
/// keeping every inherited field non-explicit so sparse project overrides stay sparse.
pub fn load_draft_with_inherited(
    path: &Path,
    inherited_path: Option<&Path>,
) -> Result<PolicyDraft, String> {
    let (inherited_raw, inherited_policy) = match inherited_path {
        Some(base_path) => read_raw_layer(base_path)
            .map_err(|e| format!("global policy: {e}"))?
            .unwrap_or_default(),
        None => (RawTomlLayer::default(), RawPolicyLayer::default()),
    };
    if inherited_path.is_some() {
        materialize_config(
            inherited_raw.preset.unwrap_or(PolicyPreset::DevStrict),
            inherited_raw.policy.clone(),
        )
        .map_err(|e| format!("global policy: {e}"))?;
        validate_raw_ner_layer(&inherited_raw.ner).map_err(|e| format!("global policy: {e}"))?;
        validate_dictionary_entries(&inherited_raw.dictionary)
            .map_err(|e| format!("global policy: {e}"))?;
    }

    let (own_raw, own_policy) = read_raw_layer(path)?.unwrap_or_default();
    validate_raw_ner_layer(&own_raw.ner)?;
    validate_dictionary_entries(&own_raw.dictionary)?;
    if inherited_path.is_some() {
        validate_combined_dictionary_slices(&inherited_raw.dictionary, &own_raw.dictionary)?;
    }

    let effective_preset = own_raw
        .preset
        .or(inherited_raw.preset)
        .unwrap_or(PolicyPreset::DevStrict);

    // Validate the COMPLETE merged effective policy (including global `allowlist_values`),
    // so both valid inherited secret allowlists and invalid global+project combinations are
    // evaluated identically to the runtime CLI loader.
    let mut full_effective_table = inherited_raw.policy.clone();
    merge_table(&mut full_effective_table, own_raw.policy.clone());
    materialize_config(effective_preset, full_effective_table)?;

    let mut inherited_display_table = inherited_raw.policy.clone();
    // Do not copy global `allowlist_values` into a project draft (keep layer-scoped).
    inherited_display_table.remove("allowlist_values");
    let _base_cfg = materialize_config(effective_preset, inherited_display_table.clone())?;

    let mut combined_display_table = inherited_display_table;
    merge_table(&mut combined_display_table, own_raw.policy.clone());
    let effective_cfg = materialize_config(effective_preset, combined_display_table)?;

    let base_ner = NerEditorSettings {
        enabled: inherited_raw.ner.enabled.unwrap_or(true),
        code_awareness: inherited_raw.ner.code_awareness.unwrap_or(true),
        max_seq_len: inherited_raw.ner.max_seq_len.unwrap_or(192),
        model_path: None,
        tokenizer_path: None,
        expected_sha256: None,
    };
    let effective_ner = NerEditorSettings {
        enabled: own_raw.ner.enabled.unwrap_or(base_ner.enabled),
        code_awareness: own_raw
            .ner
            .code_awareness
            .unwrap_or(base_ner.code_awareness),
        max_seq_len: own_raw.ner.max_seq_len.unwrap_or(base_ner.max_seq_len),
        model_path: own_raw.ner.model_path.clone(),
        tokenizer_path: own_raw.ner.tokenizer_path.clone(),
        expected_sha256: own_raw.ner.expected_sha256.clone(),
    };

    let own_preset_cfg = own_raw.preset.map(PolicyPreset::to_config);
    let legacy_materialized = is_legacy_materialized_layer(&own_raw, &own_policy);
    let mut explicit = ExplicitLayerFields {
        preset: own_raw.preset.is_some(),
        ner_enabled: own_raw.ner.enabled.is_some(),
        ner_code_awareness: own_raw.ner.code_awareness.is_some(),
        ner_max_seq_len: own_raw.ner.max_seq_len.is_some(),
        default_secret_action: own_policy.default_secret_action.is_some(),
        default_pii_action: own_policy.default_pii_action.is_some(),
        allowlist_private_ips: own_policy.allowlist_private_ips.is_some(),
        allowlist_tech_terms: own_policy.allowlist_tech_terms.is_some(),
        tech_terms: own_policy.tech_terms.is_some(),
        allow_secret_allowlisting: own_policy.allow_secret_allowlisting.is_some(),
        min_ner_confidence_bp: own_policy.min_ner_confidence_bp.is_some(),
        entity_actions: own_policy.entity_actions.keys().cloned().collect(),
        gate_entity_actions: own_policy
            .gate_entity_actions
            .iter()
            .map(|(gate, map)| (*gate, map.keys().cloned().collect()))
            .collect(),
        rule_actions: own_policy.rule_actions.keys().cloned().collect(),
        allowlist_values: own_policy.allowlist_values.keys().cloned().collect(),
    };

    let mut legacy_preset_derived = LegacyPresetDerivedFields::default();
    if legacy_materialized {
        if let Some(preset_cfg) = own_preset_cfg.as_ref() {
            for (entity, action) in &own_policy.entity_actions {
                if preset_cfg.entity_actions.get(entity) == Some(action) {
                    legacy_preset_derived.entity_actions.insert(entity.clone());
                }
            }
            for (gate, map) in &own_policy.gate_entity_actions {
                for (entity, action) in map {
                    if preset_cfg
                        .gate_entity_actions
                        .get(gate)
                        .and_then(|m| m.get(entity))
                        == Some(action)
                    {
                        legacy_preset_derived
                            .gate_entity_actions
                            .entry(*gate)
                            .or_default()
                            .insert(entity.clone());
                    }
                }
            }
            for (rule_id, action) in &own_policy.rule_actions {
                if preset_cfg.rule_actions.get(rule_id) == Some(action) {
                    legacy_preset_derived.rule_actions.insert(rule_id.clone());
                }
            }
        }
    }
    // Keep `explicit` mutable only if needed above; bind cleanly.
    let _ = &mut explicit;

    let layer_meta = DraftLayerMeta {
        explicit,
        legacy_preset_derived,
        inherited: InheritedPolicyOverrides::from_raw_layer(&inherited_raw, &inherited_policy),
        // Baseline matches the loaded effective draft so `absorb_in_memory_edits()` only
        // promotes fields actually modified after loading.
        base: DraftBaseline::from_parts(effective_preset, &effective_ner, &effective_cfg),
    };

    Ok(PolicyDraft {
        preset: effective_preset,
        dictionary: own_raw.dictionary,
        ner: effective_ner,
        default_secret_action: effective_cfg.default_secret_action,
        default_pii_action: effective_cfg.default_pii_action,
        entity_actions: effective_cfg.entity_actions,
        gate_entity_actions: effective_cfg.gate_entity_actions,
        rule_actions: effective_cfg.rule_actions,
        allowlist_private_ips: effective_cfg.allowlist_private_ips,
        allowlist_tech_terms: effective_cfg.allowlist_tech_terms,
        tech_terms: effective_cfg.tech_terms,
        allowlist_values: effective_cfg.allowlist_values,
        allow_secret_allowlisting: effective_cfg.allow_secret_allowlisting,
        min_ner_confidence_bp: effective_cfg.min_ner_confidence_bp,
        managed_by_team_policy: false,
        layer: Some(layer_meta),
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

fn normalize_draft(draft: &PolicyDraft) -> (PolicyDraft, DraftLayerMeta) {
    let mut normalized = draft.clone();
    let preset_changed = normalized
        .layer
        .as_ref()
        .is_some_and(|meta| meta.base.preset != normalized.preset);
    if preset_changed {
        let target_preset = normalized.preset;
        normalized.apply_preset(target_preset);
    }
    let mut meta = normalized
        .layer
        .clone()
        .unwrap_or_else(|| DraftLayerMeta::from_untracked_draft(&normalized));
    meta.absorb_in_memory_edits(&normalized);
    (normalized, meta)
}

fn validate_and_serialize(
    draft: &PolicyDraft,
) -> Result<(PolicyValidationResult, SensitiveString), String> {
    let (normalized, meta) = normalize_draft(draft);

    validate_ner_settings(&normalized.ner)?;

    let mut cfg = normalized.to_policy_config();
    // Account for inherited secret allowlist keys when evaluating cross-layer secret
    // allowlisting invariants (without storing or echoing inherited allowlist values).
    if !cfg.allow_secret_allowlisting {
        for entity in &meta.inherited.secret_allowlist_entities {
            let cleared_by_layer = normalized
                .allowlist_values
                .get(entity)
                .is_some_and(BTreeSet::is_empty);
            if !cleared_by_layer {
                cfg.allowlist_values
                    .entry(entity.clone())
                    .or_default()
                    .insert("<inherited>".to_owned());
            }
        }
    }
    cfg.validate().map_err(|e| e.to_string())?;
    if let Some(bp) = cfg.min_ner_confidence_bp {
        Confidence::from_basis_points(bp).map_err(|_| "invalid NER confidence basis points")?;
    }

    validate_dictionary_entries(&normalized.dictionary)?;
    let unique_dict = dedup_preserve_order(&normalized.dictionary);
    let unique_dict_bytes: usize = unique_dict.iter().map(|s| s.len()).sum();
    if meta
        .inherited
        .dictionary_entry_count
        .saturating_add(unique_dict.len())
        > MAX_DICTIONARY_ENTRIES
        || meta
            .inherited
            .dictionary_total_bytes
            .saturating_add(unique_dict_bytes)
            > MAX_DICTIONARY_BYTES
    {
        return Err(
            "combined global and project tenant dictionary exceeds runtime entry or byte limit"
                .into(),
        );
    }

    let ner_layer = SerializedNerLayer {
        enabled: meta.explicit.ner_enabled.then_some(normalized.ner.enabled),
        code_awareness: meta
            .explicit
            .ner_code_awareness
            .then_some(normalized.ner.code_awareness),
        max_seq_len: meta
            .explicit
            .ner_max_seq_len
            .then_some(normalized.ner.max_seq_len),
        model_path: normalized.ner.model_path.as_ref(),
        tokenizer_path: normalized.ner.tokenizer_path.as_ref(),
        expected_sha256: normalized.ner.expected_sha256.as_ref(),
    };

    let mut entity_actions = BTreeMap::new();
    for entity in &meta.explicit.entity_actions {
        if let Some(&action) = normalized.entity_actions.get(entity) {
            entity_actions.insert(entity.clone(), action);
        }
    }

    let mut gate_entity_actions = BTreeMap::new();
    for (gate, entities) in &meta.explicit.gate_entity_actions {
        if let Some(current_map) = normalized.gate_entity_actions.get(gate) {
            let mut filtered = BTreeMap::new();
            for entity in entities {
                if let Some(&action) = current_map.get(entity) {
                    filtered.insert(entity.clone(), action);
                }
            }
            if !filtered.is_empty() {
                gate_entity_actions.insert(*gate, filtered);
            }
        }
    }

    let mut rule_actions = BTreeMap::new();
    for rule_id in &meta.explicit.rule_actions {
        if let Some(&action) = normalized.rule_actions.get(rule_id) {
            rule_actions.insert(rule_id.clone(), action);
        }
    }

    let mut allowlist_values = BTreeMap::new();
    for entity in &meta.explicit.allowlist_values {
        if let Some(values) = normalized.allowlist_values.get(entity) {
            // Preserve explicit empty sets (e.g. `EMAIL = []`) because they intentionally
            // clear inherited global allowlist exceptions in project layering.
            allowlist_values.insert(entity.clone(), values.clone());
        }
    }

    let policy_layer = SerializedPolicyLayer {
        default_secret_action: meta
            .explicit
            .default_secret_action
            .then_some(normalized.default_secret_action),
        default_pii_action: meta
            .explicit
            .default_pii_action
            .then_some(normalized.default_pii_action),
        entity_actions,
        gate_entity_actions,
        rule_actions,
        allowlist_private_ips: meta
            .explicit
            .allowlist_private_ips
            .then_some(normalized.allowlist_private_ips),
        allowlist_tech_terms: meta
            .explicit
            .allowlist_tech_terms
            .then_some(normalized.allowlist_tech_terms),
        tech_terms: meta.explicit.tech_terms.then_some(&normalized.tech_terms),
        allowlist_values,
        allow_secret_allowlisting: meta
            .explicit
            .allow_secret_allowlisting
            .then_some(normalized.allow_secret_allowlisting),
        min_ner_confidence_bp: if meta.explicit.min_ner_confidence_bp {
            normalized.min_ner_confidence_bp
        } else {
            None
        },
    };

    let payload = SerializedTomlLayer {
        preset: meta.explicit.preset.then_some(normalized.preset),
        dictionary: unique_dict.clone(),
        ner: (!ner_layer.is_empty()).then_some(ner_layer),
        policy: (!policy_layer.is_empty()).then_some(policy_layer),
    };

    let serialized = SensitiveString::new(
        toml::to_string_pretty(&payload)
            .map_err(|_| "failed to serialize policy configuration to TOML")?,
    );
    if serialized.len() as u64 > MAX_CONFIG_BYTES {
        return Err("serialized policy configuration exceeds 2 MiB size limit".into());
    }

    // Round-trip check against the strict TOML layer schema + inherited context before accepting.
    let parsed: RawTomlLayer = toml::from_str(serialized.expose())
        .map_err(|_| "serialized policy failed TOML round-trip validation")?;
    let _: RawPolicyLayer = Value::Table(parsed.policy.clone())
        .try_into()
        .map_err(|_| "serialized policy rules failed schema round-trip validation")?;
    let mut roundtrip_cfg = parsed.preset.unwrap_or(normalized.preset).to_config();
    meta.inherited.apply_to(&mut roundtrip_cfg);
    let mut roundtrip_table =
        Table::try_from(roundtrip_cfg).map_err(|_| "cannot initialize round-trip policy")?;
    merge_table(&mut roundtrip_table, parsed.policy);
    let roundtrip_effective: PolicyConfig = Value::Table(roundtrip_table)
        .try_into()
        .map_err(|_| "serialized policy failed effective round-trip validation")?;
    roundtrip_effective.validate().map_err(|e| e.to_string())?;

    let mut warnings = Vec::new();
    if normalized.default_secret_action != Action::Block {
        warnings.push(
            "default_secret_action is not BLOCK; secrets will not be hard-blocked by default"
                .to_owned(),
        );
    }
    if !normalized.ner.enabled {
        warnings.push(
            "Stage 2 CPU ONNX NER is disabled (only Stage 1 deterministic and dictionary detectors are active)"
                .to_owned(),
        );
    }
    if normalized.allow_secret_allowlisting {
        warnings.push(
            "allow_secret_allowlisting is enabled; verify allowlist entries carefully".to_owned(),
        );
    }

    let result = PolicyValidationResult {
        valid: true,
        effective_preset: normalized.preset,
        dictionary_count: unique_dict.len(),
        ner_enabled: normalized.ner.enabled,
        warnings,
    };
    Ok((result, serialized))
}

/// Validates a [`PolicyDraft`] without modifying any files on disk.
pub fn validate_draft(draft: &PolicyDraft) -> Result<PolicyValidationResult, String> {
    let (result, _toml) = validate_and_serialize(draft)?;
    Ok(result)
}

/// Pre-write aggregate validation combining the serialized candidate layer with the fresh
/// peer layer on disk (`global` when saving `project`, or discovered `project` when saving
/// `global`), matching runtime `load_from_with_ner` dictionary and policy checks before
/// touching the target file.
pub(crate) fn validate_combined_layers_pre_write(
    scope: PolicyScope,
    global_path: Option<&Path>,
    project_dir: Option<&Path>,
    draft: &PolicyDraft,
) -> Result<(), String> {
    let (_result, serialized) = validate_and_serialize(draft)?;
    let candidate: RawTomlLayer = toml::from_str(serialized.expose())
        .map_err(|_| "serialized candidate policy failed TOML parse")?;

    let (global_layer, project_layer) = match scope {
        PolicyScope::Global => {
            let project = match project_dir {
                Some(dir) => match localshield_cli::config::discover_project_policy_path(dir)? {
                    Some(project_path) => read_raw_layer(&project_path)?
                        .map(|(layer, _)| layer)
                        .unwrap_or_default(),
                    None => RawTomlLayer::default(),
                },
                None => RawTomlLayer::default(),
            };
            (candidate, project)
        }
        PolicyScope::Project => {
            let global = match global_path {
                Some(path) => read_raw_layer(path)
                    .map_err(|e| format!("global policy: {e}"))?
                    .map(|(layer, _)| layer)
                    .unwrap_or_default(),
                None => RawTomlLayer::default(),
            };
            (global, candidate)
        }
    };

    validate_combined_dictionary_slices(&global_layer.dictionary, &project_layer.dictionary)?;

    let effective_preset = project_layer
        .preset
        .or(global_layer.preset)
        .unwrap_or(PolicyPreset::DevStrict);
    let mut merged_policy = global_layer.policy;
    merge_table(&mut merged_policy, project_layer.policy);
    materialize_config(effective_preset, merged_policy)?;
    Ok(())
}

/// Validates and atomically persists a [`PolicyDraft`] to `target_path` with Unix `0600`
/// permissions and `O_NOFOLLOW` symlink protection.
pub fn save_draft_to_path(
    target_path: &Path,
    draft: &PolicyDraft,
) -> Result<PolicyValidationResult, String> {
    let (result, serialized) = validate_and_serialize(draft)?;
    write_restricted_file(target_path, serialized.expose().as_bytes())
        .map_err(|_| "failed to atomically write policy configuration".to_owned())?;
    Ok(result)
}
