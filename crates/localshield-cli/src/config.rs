//! Local policy loading for CLI and protocol entry points.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use localshield_core::{Confidence, Detector, Gate, ScanInput, SensitiveString};
use localshield_detector::ner::sha256::parse_sha256_hex;
use localshield_detector::{
    DictionaryDetector, IpMode, NerConfig, NerMode, Stage1Detector, Stage2NerDetector,
};
use localshield_vault::{PolicyConfig, PolicyPreset, RulePolicyEngine};
use serde::{Deserialize, Deserializer};
use toml::{Table, Value};

pub(crate) const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

/// CLI overrides for Stage 2 CPU ONNX NER (`--no-ner`, `--ner`, custom ONNX model + SHA-256).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NerCliOverrides {
    /// Explicit enable/disable override (`Some(false)` for `--no-ner`, `Some(true)` for `--ner`).
    pub enabled: Option<bool>,
    /// Optional path to a custom local `.onnx` NER model file.
    pub model_path: Option<PathBuf>,
    /// Optional path to a custom HuggingFace WordPiece `tokenizer.json` file.
    pub tokenizer_path: Option<PathBuf>,
    /// Mandatory 64-character hexadecimal SHA-256 digest when using a custom model.
    pub expected_sha256: Option<String>,
}

impl fmt::Debug for NerCliOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NerCliOverrides")
            .field("enabled", &self.enabled)
            .field("custom_model", &self.model_path.is_some())
            .finish()
    }
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NerLayer {
    enabled: Option<bool>,
    code_awareness: Option<bool>,
    max_seq_len: Option<usize>,
    model_path: Option<PathBuf>,
    tokenizer_path: Option<PathBuf>,
    expected_sha256: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Layer {
    preset: Option<PolicyPreset>,
    dictionary: Vec<DictionaryEntry>,
    policy: Table,
    ner: NerLayer,
}

struct DictionaryEntry(SensitiveString);

impl<'de> Deserialize<'de> for DictionaryEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(SensitiveString::new(value)))
    }
}

/// Validated configuration shared by the dry-run scanner, HTTP proxy and MCP proxy.
#[derive(Debug)]
pub struct LoadedPolicy {
    pub(crate) team_expiry: Option<crate::team::Expiry>,
    /// Effective built-in preset before policy field overrides.
    pub preset: PolicyPreset,
    /// Configured policy engine.
    pub policy: RulePolicyEngine,
    /// Compiled project/tenant dictionary detector.
    pub dictionary: DictionaryDetector,
    /// Validated Stage 2 CPU ONNX NER detector (or disabled noop in `--no-ner` mode).
    pub ner: Stage2NerDetector,
    /// Effective Stage 2 NER code-awareness setting.
    pub ner_code_awareness: bool,
    /// Effective Stage 2 NER maximum token sequence window (`16..=1024`).
    pub ner_max_seq_len: usize,
}

impl LoadedPolicy {
    /// Returns `true` when Stage 2 CPU ONNX NER is active.
    pub const fn ner_enabled(&self) -> bool {
        self.ner.is_enabled()
    }

    /// Masks configured dictionary values in paths displayed in local scan reports and logs.
    pub(crate) fn path_label(&self, path: &Path) -> Result<String, String> {
        let raw = path.to_string_lossy();
        if self.dictionary.is_empty() {
            return Ok(raw.into_owned());
        }
        let mut findings = self
            .dictionary
            .detect(&ScanInput::new(&raw, Gate::RagChunk))
            .map_err(|_| "cannot safely render path metadata")?;
        findings.sort_by_key(|finding| finding.span.start());
        let mut label = String::new();
        let mut end = 0;
        for finding in findings {
            if finding.span.start() >= end {
                label.push_str(&raw[end..finding.span.start()]);
                label.push_str("[redacted]");
            }
            end = end.max(finding.span.end());
        }
        label.push_str(&raw[end..]);
        Ok(label)
    }

    /// Overrides `default_secret_action` from a CLI flag (`--secrets block|redact`).
    ///
    /// Fails closed when a signed team policy is active so local flags can never weaken
    /// enforced enterprise policy rules.
    pub fn with_secret_action(mut self, action: localshield_core::Action) -> Result<Self, String> {
        if self.team_expiry.is_some() {
            return Err("unsigned policy layers and overrides conflict with team policy".into());
        }
        let mut cfg = self.policy.config().clone();
        cfg.default_secret_action = action;
        self.policy = RulePolicyEngine::new(cfg).map_err(|e| e.to_string())?;
        Ok(self)
    }

    /// Builds the unified multi-stage detector chain (`Stage 1 -> Dictionary -> Stage 2 NER`).
    pub fn detectors(self) -> (Vec<Arc<dyn Detector>>, RulePolicyEngine) {
        let (mut detectors, ner, policy) = self.detectors_for_scan();
        if let Some(ner) = ner {
            detectors.push(Arc::new(ner));
        }
        (detectors, policy)
    }

    /// Splits Stage 1 / expiry / dictionary detectors from the optional Stage 2 NER
    /// detector so `localshield scan` can attach an ephemeral, scan-scoped RAM cache.
    pub fn detectors_for_scan(
        self,
    ) -> (
        Vec<Arc<dyn Detector>>,
        Option<Stage2NerDetector>,
        RulePolicyEngine,
    ) {
        let stage1 = if self.policy.config().allowlist_private_ips {
            Stage1Detector::default()
        } else {
            Stage1Detector::default().with_ip_mode(IpMode::All)
        };
        let mut detectors: Vec<Arc<dyn Detector>> = vec![Arc::new(stage1)];
        if let Some(expiry) = self.team_expiry {
            detectors.insert(0, Arc::new(expiry));
        }
        if !self.dictionary.is_empty() {
            detectors.push(Arc::new(self.dictionary));
        }
        let ner = self.ner.is_enabled().then_some(self.ner);
        (detectors, ner, self.policy)
    }
}

/// Resolves the default global policy configuration path (`~/.config/localshield/policy.toml`
/// or `$XDG_CONFIG_HOME/localshield/policy.toml`, with `USERPROFILE` fallback on Windows).
pub fn default_global_policy_path() -> Option<PathBuf> {
    global_path()
}

/// Resolves the default localshield configuration directory (`~/.config/localshield` or
/// `$XDG_CONFIG_HOME/localshield`, with `USERPROFILE` fallback on Windows).
pub fn default_config_dir() -> Option<PathBuf> {
    global_path().and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Resolves the current user's home directory (`HOME` / `USERPROFILE`), if set.
pub fn user_home_dir() -> Option<PathBuf> {
    crate::home_path()
}

/// P4.1 signed team-policy management mode for a given global policy path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamPolicyMode {
    /// Local global/project policies are allowed (`team/` absent and `LOCALSHIELD_REQUIRE_TEAM` unset).
    Unmanaged,
    /// A signed team policy directory exists next to the global policy path.
    ManagedDirectory,
    /// `LOCALSHIELD_REQUIRE_TEAM` is set in the process environment.
    RequiredByEnv,
}

/// Checks whether P4.1 signed team policy management is active for `global` without writing
/// to the filesystem. Fails closed if the `team` path exists as a symlink or non-directory.
pub fn team_policy_mode(global: Option<&Path>) -> Result<TeamPolicyMode, String> {
    if let Some(path) = global {
        if crate::team::is_present(path).map_err(str::to_owned)? {
            return Ok(TeamPolicyMode::ManagedDirectory);
        }
    }
    if std::env::var_os("LOCALSHIELD_REQUIRE_TEAM").is_some() {
        return Ok(TeamPolicyMode::RequiredByEnv);
    }
    Ok(TeamPolicyMode::Unmanaged)
}

/// Returns `true` if P4.1 signed team policy management is active (`team/` present or
/// `LOCALSHIELD_REQUIRE_TEAM` set). Fails closed on invalid `team` storage state.
pub fn is_team_policy_managed(global: Option<&Path>) -> Result<bool, String> {
    Ok(team_policy_mode(global)? != TeamPolicyMode::Unmanaged)
}

/// Loads the verified signed team policy when team management is active, or returns `Ok(None)`
/// when unmanaged. Fails closed if team policy is required/present but missing, invalid, or expired.
pub fn load_team_policy(global: Option<&Path>) -> Result<Option<LoadedPolicy>, String> {
    match team_policy_mode(global)? {
        TeamPolicyMode::Unmanaged => Ok(None),
        TeamPolicyMode::ManagedDirectory => {
            let path = global.ok_or_else(|| "cannot resolve global policy path".to_owned())?;
            crate::team::load(path).map_err(str::to_owned)
        }
        TeamPolicyMode::RequiredByEnv => Err("required team policy is missing".into()),
    }
}

/// Discovers the nearest ancestor `.localshield.toml` starting from `project_dir`.
///
/// Returns `Ok(None)` when no ancestor contains `.localshield.toml`, and fails closed
/// if `project_dir` cannot be canonicalized or a candidate path cannot be inspected.
pub fn discover_project_policy_path(project_dir: &Path) -> Result<Option<PathBuf>, String> {
    let canonical = project_dir
        .canonicalize()
        .map_err(|_| "cannot resolve project directory")?;
    for dir in canonical.ancestors() {
        let candidate = dir.join(".localshield.toml");
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return Ok(Some(candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err("cannot inspect policy configuration".into()),
        }
    }
    Ok(None)
}

fn global_path() -> Option<PathBuf> {
    crate::env_path("XDG_CONFIG_HOME")
        .or_else(|| crate::home_path().map(|p| p.join(".config")))
        .map(|p| p.join("localshield").join("policy.toml"))
}

fn resolve_relative_to(base_dir: Option<&Path>, candidate: PathBuf) -> PathBuf {
    if candidate.as_os_str().is_empty() || candidate.is_absolute() {
        return candidate;
    }
    match base_dir {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(candidate),
        _ => candidate,
    }
}

fn validate_ner_layer(ner: &NerLayer) -> Result<Option<NerMode>, String> {
    if ner.max_seq_len.is_some_and(|n| !(16..=1024).contains(&n)) {
        return Err("NER max_seq_len must be within 16..=1024".into());
    }
    validate_model(
        ner.model_path.as_ref(),
        ner.tokenizer_path.as_ref(),
        ner.expected_sha256.as_deref(),
    )
}

pub(crate) fn validate_ner_cli(cli: &NerCliOverrides) -> Result<Option<NerMode>, String> {
    let model = validate_model(
        cli.model_path.as_ref(),
        cli.tokenizer_path.as_ref(),
        cli.expected_sha256.as_deref(),
    )?;
    if cli.enabled == Some(false) && model.is_some() {
        return Err("cannot combine --no-ner with custom NER model options".into());
    }
    Ok(model)
}

fn validate_model(
    model: Option<&PathBuf>,
    tokenizer: Option<&PathBuf>,
    sha: Option<&str>,
) -> Result<Option<NerMode>, String> {
    match (model, tokenizer, sha) {
        (None, None, None) => Ok(None),
        (Some(model), Some(tokenizer), Some(sha))
            if !model.as_os_str().is_empty() && !tokenizer.as_os_str().is_empty() =>
        {
            parse_sha256_hex(sha)
                .map_err(|_| "invalid NER SHA-256 digest (expected 64 hex digits)")?;
            Ok(Some(NerMode::CustomFile {
                model_path: model.clone(),
                tokenizer_path: tokenizer.clone(),
                expected_sha256: sha.trim().to_owned(),
            }))
        }
        _ => {
            Err("custom NER model requires a model path, tokenizer path and SHA-256 digest".into())
        }
    }
}

fn read_layer(path: &Path) -> Result<Option<Layer>, String> {
    // Distinguish an absent config from a broken symlink or unreadable file.
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot inspect policy configuration".into()),
    }
    let meta = fs::metadata(path).map_err(|_| "cannot access policy configuration")?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return Err("policy configuration must be a regular file within the size limit".into());
    }
    let mut raw = String::new();
    let read = File::open(path)
        .map_err(|_| "cannot open policy configuration")?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut raw);
    let raw = SensitiveString::new(raw);
    read.map_err(|_| "cannot read UTF-8 policy configuration")?;
    if raw.len() as u64 > MAX_CONFIG_BYTES {
        return Err("policy configuration exceeds size limit".into());
    }
    let mut layer: Layer =
        toml::from_str(raw.expose()).map_err(|_| "invalid TOML policy configuration".to_owned())?;
    let base_dir = path.parent();
    layer.ner.model_path = layer
        .ner
        .model_path
        .map(|p| resolve_relative_to(base_dir, p));
    layer.ner.tokenizer_path = layer
        .ner
        .tokenizer_path
        .map(|p| resolve_relative_to(base_dir, p));
    Ok(Some(layer))
}

fn merge(base: &mut Table, overrides: Table) {
    for (key, value) in overrides {
        match (base.get_mut(&key), value) {
            (Some(Value::Table(existing)), Value::Table(incoming)) => merge(existing, incoming),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

fn materialize(preset: PolicyPreset, overrides: &Table) -> Result<PolicyConfig, String> {
    let mut base = Table::try_from(preset.to_config()).map_err(|_| "cannot initialize preset")?;
    merge(&mut base, overrides.clone());
    let config: PolicyConfig = Value::Table(base)
        .try_into()
        .map_err(|_| "invalid policy rules")?;
    config.validate().map_err(|e| e.to_string())?;
    Ok(config)
}

/// Loads the global config and closest project config, starting at `project_dir`.
/// CLI preset selection overrides file preset selection; file rules override preset defaults.
/// Missing files are optional; any present invalid file fails closed.
pub fn load(
    project_dir: &Path,
    preset_override: Option<PolicyPreset>,
) -> Result<LoadedPolicy, String> {
    load_with_ner(project_dir, preset_override, &NerCliOverrides::default())
}

/// Loads configuration with explicit CLI Stage 2 NER overrides.
pub fn load_with_ner(
    project_dir: &Path,
    preset_override: Option<PolicyPreset>,
    ner_cli: &NerCliOverrides,
) -> Result<LoadedPolicy, String> {
    load_from_with_ner(
        global_path().as_deref(),
        project_dir,
        preset_override,
        ner_cli,
    )
}

/// Explicit global path variant for isolated callers and offline tests.
pub fn load_from(
    global: Option<&Path>,
    project_dir: &Path,
    preset_override: Option<PolicyPreset>,
) -> Result<LoadedPolicy, String> {
    load_from_with_ner(
        global,
        project_dir,
        preset_override,
        &NerCliOverrides::default(),
    )
}

/// Explicit global path variant with CLI Stage 2 NER overrides.
pub fn load_from_with_ner(
    global: Option<&Path>,
    project_dir: &Path,
    preset_override: Option<PolicyPreset>,
    ner_cli: &NerCliOverrides,
) -> Result<LoadedPolicy, String> {
    load_from_optional_project(global, Some(project_dir), preset_override, ner_cli)
}

/// Explicit global path variant with optional project directory discovery.
///
/// A missing project directory disables project policy discovery.
pub fn load_from_optional_project(
    global: Option<&Path>,
    project_dir: Option<&Path>,
    preset_override: Option<PolicyPreset>,
    ner_cli: &NerCliOverrides,
) -> Result<LoadedPolicy, String> {
    if let Some(path) = global {
        if let Some(team) = crate::team::load(path)? {
            let has_project_policy = match project_dir {
                Some(dir) => discover_project_policy_path(dir)?.is_some(),
                None => false,
            };
            if preset_override.is_some()
                || ner_cli != &NerCliOverrides::default()
                || !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                || has_project_policy
            {
                return Err(
                    "unsigned policy layers and overrides conflict with team policy".into(),
                );
            }
            return Ok(team);
        }
    }
    // A managed launcher can require enrollment independently of filesystem discovery.
    if std::env::var_os("LOCALSHIELD_REQUIRE_TEAM").is_some() {
        return Err("required team policy is missing".into());
    }
    let cli_custom_model = validate_ner_cli(ner_cli)?;
    let global = match global {
        Some(path) => read_layer(path)
            .map_err(|e| format!("global policy: {e}"))?
            .unwrap_or_default(),
        None => Layer::default(),
    };
    // Validate each layer before applying overrides so invalid rules cannot be hidden.
    materialize(
        global.preset.unwrap_or(PolicyPreset::DevStrict),
        &global.policy,
    )
    .map_err(|e| format!("global policy: {e}"))?;

    let mut project = Layer::default();
    if let Some(dir) = project_dir {
        if let Some(project_path) = discover_project_policy_path(dir)? {
            if let Some(layer) =
                read_layer(&project_path).map_err(|e| format!("project policy: {e}"))?
            {
                project = layer;
            }
        }
    }
    compile(global, project, preset_override, ner_cli, cli_custom_model)
}

pub(crate) fn compile_team(raw: &str) -> Result<LoadedPolicy, &'static str> {
    let team: Layer = toml::from_str(raw).map_err(|_| "invalid team policy")?;
    // Signed policies must be self-contained. Never open remote-selected local paths.
    if team.preset.is_none()
        || team.ner.model_path.is_some()
        || team.ner.tokenizer_path.is_some()
        || team.ner.expected_sha256.is_some()
    {
        return Err("team policy requires a preset and bundled NER assets");
    }
    compile(
        team,
        Layer::default(),
        None,
        &NerCliOverrides::default(),
        None,
    )
    .map_err(|_| "invalid team policy")
}

fn compile(
    mut global: Layer,
    project: Layer,
    preset_override: Option<PolicyPreset>,
    ner_cli: &NerCliOverrides,
    cli_custom_model: Option<NerMode>,
) -> Result<LoadedPolicy, String> {
    let global_custom_model =
        validate_ner_layer(&global.ner).map_err(|e| format!("global policy: {e}"))?;
    let project_custom_model =
        validate_ner_layer(&project.ner).map_err(|e| format!("project policy: {e}"))?;

    let preset = preset_override
        .or(project.preset)
        .or(global.preset)
        .unwrap_or(PolicyPreset::DevStrict);
    merge(&mut global.policy, project.policy);
    let config =
        materialize(preset, &global.policy).map_err(|e| format!("effective policy: {e}"))?;

    let ner_enabled = ner_cli
        .enabled
        .or(cli_custom_model.as_ref().map(|_| true))
        .or(project.ner.enabled)
        .or(global.ner.enabled)
        .unwrap_or(true);
    let code_awareness = project
        .ner
        .code_awareness
        .or(global.ner.code_awareness)
        .unwrap_or(true);
    let max_seq_len = project
        .ner
        .max_seq_len
        .or(global.ner.max_seq_len)
        .unwrap_or(192);
    let custom_model = cli_custom_model
        .or(project_custom_model)
        .or(global_custom_model);

    let mut ner_cfg = NerConfig::default()
        .with_code_awareness(code_awareness)
        .with_max_seq_len(max_seq_len);
    if let Some(bp) = config.min_ner_confidence_bp {
        ner_cfg.min_confidence =
            Confidence::from_basis_points(bp).map_err(|_| "invalid NER confidence")?;
        ner_cfg.min_code_confidence = ner_cfg.min_code_confidence.max(ner_cfg.min_confidence);
    }
    if !config.allowlist_tech_terms || global.policy.contains_key("tech_terms") {
        ner_cfg.tech_allowlist.clear();
    }
    if config.allowlist_tech_terms {
        ner_cfg
            .tech_allowlist
            .extend(config.tech_terms.iter().cloned());
    }
    ner_cfg.mode = if ner_enabled {
        custom_model.unwrap_or(NerMode::Bundled)
    } else {
        NerMode::Disabled
    };
    let ner = Stage2NerDetector::new(ner_cfg).map_err(|e| format!("stage2 NER: {e}"))?;

    let policy = RulePolicyEngine::new(config).map_err(|e| e.to_string())?;
    let dictionary = DictionaryDetector::new(
        global
            .dictionary
            .drain(..)
            .chain(project.dictionary)
            .map(|entry| entry.0)
            .collect(),
    )
    .map_err(|e| e.to_string())?;
    Ok(LoadedPolicy {
        team_expiry: None,
        preset,
        policy,
        dictionary,
        ner,
        ner_code_awareness: code_awareness,
        ner_max_seq_len: max_seq_len,
    })
}
