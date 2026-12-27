//! Fail-closed rule-based policy engine (`localshield_core::PolicyEngine`).
//!
//! Responsibilities (HANDOFF.md §2, §4.3, §6 P1.2):
//! * Deterministic per-entity, per-gate and per-rule actions:
//!   `BLOCK`, `REDACT_REVERSIBLE`, `REDACT_ONEWAY`, `ALLOW`.
//! * Secure defaults: `EntityCategory::Secret` → `BLOCK`, `EntityCategory::Pii` → `REDACT_REVERSIBLE`.
//! * All 5 data gates (`Gate::ALL`, including `Gate::SystemPrompt`) are always evaluated;
//!   there is intentionally no "skip gate" setting (Invariant 3).
//! * Built-in allowlists for non-public IPs (RFC 1918, loopback, link-local, ULA,
//!   RFC 5737 / RFC 3849 documentation ranges) and NER tech terms.
//! * Fail-closed config validation (`PolicyError::InvalidConfig`) and evaluation
//!   (`PolicyError::Evaluation`), never echoing sensitive values.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use localshield_core::{
    Action, Confidence, DetectorStage, EntityCategory, EntityType, Finding, Gate, PolicyEngine,
    PolicyError, RuleId,
};
use serde::{Deserialize, Serialize};

/// Built-in default tech-term allowlist for Stage 2 NER findings (lowercase).
///
/// Prevents common developer libraries, runtimes and cloud/AI vendor names from being
/// misclassified as `<PERSON_N>` or `<KUNDE_N>` in code contexts (HANDOFF.md §4.3 Stufe 2).
/// Never applied to secrets or deterministic checksum-validated PII.
const DEFAULT_TECH_TERMS: &[&str] = &[
    "anthropic",
    "antigravity",
    "apache",
    "axum",
    "cargo",
    "claude",
    "cloudflare",
    "codex",
    "cursor",
    "docker",
    "github",
    "gitlab",
    "golang",
    "grafana",
    "graphql",
    "hyper",
    "javascript",
    "json",
    "kafka",
    "kubernetes",
    "linux",
    "localshield",
    "macos",
    "mongodb",
    "mysql",
    "nginx",
    "nodejs",
    "onnx",
    "openai",
    "opencode",
    "postgresql",
    "postgres",
    "prometheus",
    "python",
    "react",
    "redis",
    "rust",
    "serde",
    "sqlite",
    "stripe",
    "tauri",
    "terraform",
    "tokio",
    "toml",
    "typescript",
    "windows",
    "yaml",
];

/// Returns the default set of lowercase NER tech-allowlist terms.
pub fn default_tech_terms() -> BTreeSet<String> {
    DEFAULT_TECH_TERMS.iter().map(|s| (*s).to_owned()).collect()
}

/// Built-in policy presets (HANDOFF.md §6 P2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyPreset {
    /// Strict developer default: block all secrets, redact PII reversibly,
    /// allowlist private/documentation IPs and NER tech terms. Materializes
    /// [`PolicyConfig::default`].
    DevStrict,
    /// DACH SMB GDPR preset (Art. 25 / Art. 32 DSGVO): block secrets, reversible
    /// DACH/EU PII pseudonymization. Currently materializes the same rules as
    /// [`PolicyPreset::DevStrict`] and serves as the semantic label for
    /// GDPR-oriented setups.
    DachKmuDsgvo,
    /// German professional secrecy preset (§ 203 StGB): blocks all secrets and
    /// payment cards, and pseudonymizes all DACH/EU PII reversibly. The Stage 2
    /// NER confidence threshold is NOT relaxed: `min_ner_confidence_bp` stays
    /// unset, so the detector's built-in default thresholds apply unchanged.
    #[serde(rename = "kanzlei-203-stgb", alias = "kanzlei203-stgb")]
    Kanzlei203Stgb,
}

impl PolicyPreset {
    /// Materializes the preset into a [`PolicyConfig`].
    pub fn to_config(self) -> PolicyConfig {
        match self {
            PolicyPreset::DevStrict | PolicyPreset::DachKmuDsgvo => PolicyConfig::default(),
            PolicyPreset::Kanzlei203Stgb => {
                PolicyConfig::default().with_entity_action(EntityType::CreditCard, Action::Block)
            }
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_secret_action() -> Action {
    EntityCategory::Secret.default_action()
}

fn default_pii_action() -> Action {
    EntityCategory::Pii.default_action()
}

/// Serializable configuration for [`RulePolicyEngine`].
///
/// Resolution precedence (highest to lowest):
/// 1. `rule_actions` (exact [`RuleId`])
/// 2. `gate_entity_actions` (`(Gate, EntityType)`)
/// 3. `entity_actions` (`EntityType`)
/// 4. Category defaults (`default_secret_action` / `default_pii_action`)
///
/// Allowlists (`allowlist_values`, `allowlist_private_ips`, `allowlist_tech_terms`,
/// `min_ner_confidence_bp`) are checked afterwards with strict scope guards.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Default action for `EntityCategory::Secret`. Default: `BLOCK`.
    #[serde(default = "default_secret_action")]
    pub default_secret_action: Action,
    /// Default action for `EntityCategory::Pii`. Default: `REDACT_REVERSIBLE`.
    #[serde(default = "default_pii_action")]
    pub default_pii_action: Action,
    /// Per-entity-type action overrides.
    #[serde(default)]
    pub entity_actions: BTreeMap<EntityType, Action>,
    /// Per-gate and entity-type action overrides.
    #[serde(default)]
    pub gate_entity_actions: BTreeMap<Gate, BTreeMap<EntityType, Action>>,
    /// Fine-grained per-rule action overrides.
    #[serde(default)]
    pub rule_actions: BTreeMap<RuleId, Action>,
    /// Allowlist private (RFC 1918), loopback, link-local, ULA and documentation
    /// (RFC 5737 / RFC 3849) IP addresses. Default: `true`.
    #[serde(default = "default_true")]
    pub allowlist_private_ips: bool,
    /// Allowlist well-known developer/tech terms for Stage 2 NER findings. Default: `true`.
    #[serde(default = "default_true")]
    pub allowlist_tech_terms: bool,
    /// Tech terms (matched case-insensitively) used when `allowlist_tech_terms` is enabled.
    #[serde(default = "default_tech_terms")]
    pub tech_terms: BTreeSet<String>,
    /// Explicit normalized values allowlisted per entity type (e.g. a public support email).
    #[serde(default)]
    pub allowlist_values: BTreeMap<EntityType, BTreeSet<String>>,
    /// Explicit opt-in required to place `EntityCategory::Secret` entries in `allowlist_values`.
    /// Default: `false` (fail-closed against accidental secret allowlisting).
    #[serde(default)]
    pub allow_secret_allowlisting: bool,
    /// Optional minimum confidence in basis points (`0..=10_000`) for `DetectorStage::Ner`
    /// findings. Findings strictly below this threshold resolve to `Action::Allow`.
    #[serde(default)]
    pub min_ner_confidence_bp: Option<u16>,
}

impl std::fmt::Debug for PolicyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyConfig").finish_non_exhaustive()
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            default_secret_action: default_secret_action(),
            default_pii_action: default_pii_action(),
            entity_actions: BTreeMap::new(),
            gate_entity_actions: BTreeMap::new(),
            rule_actions: BTreeMap::new(),
            allowlist_private_ips: true,
            allowlist_tech_terms: true,
            tech_terms: default_tech_terms(),
            allowlist_values: BTreeMap::new(),
            allow_secret_allowlisting: false,
            min_ner_confidence_bp: None,
        }
    }
}

impl PolicyConfig {
    /// Overrides the action for an [`EntityType`].
    pub fn with_entity_action(mut self, entity: EntityType, action: Action) -> Self {
        self.entity_actions.insert(entity, action);
        self
    }

    /// Overrides the action for an [`EntityType`] at a specific [`Gate`].
    pub fn with_gate_entity_action(
        mut self,
        gate: Gate,
        entity: EntityType,
        action: Action,
    ) -> Self {
        self.gate_entity_actions
            .entry(gate)
            .or_default()
            .insert(entity, action);
        self
    }

    /// Overrides the action for a specific [`RuleId`].
    pub fn with_rule_action(mut self, rule_id: RuleId, action: Action) -> Self {
        self.rule_actions.insert(rule_id, action);
        self
    }

    /// Adds an exact normalized value to the per-entity allowlist.
    pub fn with_allowlist_value(
        mut self,
        entity: EntityType,
        normalized_value: impl Into<String>,
    ) -> Self {
        self.allowlist_values
            .entry(entity)
            .or_default()
            .insert(normalized_value.into());
        self
    }

    /// Enables or disables private/documentation IP allowlisting.
    pub fn with_private_ip_allowlist(mut self, enabled: bool) -> Self {
        self.allowlist_private_ips = enabled;
        self
    }

    /// Enables or disables Stage 2 NER tech-term allowlisting.
    pub fn with_tech_term_allowlist(mut self, enabled: bool) -> Self {
        self.allowlist_tech_terms = enabled;
        self
    }

    /// Sets the minimum confidence for `DetectorStage::Ner` findings.
    pub fn with_min_ner_confidence(mut self, confidence: Confidence) -> Self {
        self.min_ner_confidence_bp = Some(confidence.basis_points());
        self
    }

    /// Validates configuration invariants (fail-closed on invalid config).
    pub fn validate(&self) -> Result<(), PolicyError> {
        if let Some(bp) = self.min_ner_confidence_bp {
            if Confidence::from_basis_points(bp).is_err() {
                return Err(PolicyError::InvalidConfig {
                    reason: Cow::Borrowed("min_ner_confidence_bp must be <= 10000"),
                });
            }
        }
        for term in &self.tech_terms {
            if term.trim().is_empty() {
                return Err(PolicyError::InvalidConfig {
                    reason: Cow::Borrowed("tech_terms must not contain empty entries"),
                });
            }
        }
        for (entity, values) in &self.allowlist_values {
            if entity.category() == EntityCategory::Secret
                && !values.is_empty()
                && !self.allow_secret_allowlisting
            {
                return Err(PolicyError::InvalidConfig {
                    reason: Cow::Borrowed(
                        "allowlisting Secret entities requires allow_secret_allowlisting = true",
                    ),
                });
            }
            for value in values {
                if value.is_empty() {
                    return Err(PolicyError::InvalidConfig {
                        reason: Cow::Borrowed("allowlist_values must not contain empty strings"),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Deterministic, fail-closed implementation of [`PolicyEngine`].
#[derive(Clone)]
pub struct RulePolicyEngine {
    config: PolicyConfig,
    tech_terms_lower: BTreeSet<String>,
}

impl std::fmt::Debug for RulePolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RulePolicyEngine").finish_non_exhaustive()
    }
}

impl RulePolicyEngine {
    /// Builds and validates a [`RulePolicyEngine`] from `config`.
    pub fn new(config: PolicyConfig) -> Result<Self, PolicyError> {
        config.validate()?;
        let tech_terms_lower = config
            .tech_terms
            .iter()
            .map(|term| term.trim().to_lowercase())
            .collect();
        Ok(Self {
            config,
            tech_terms_lower,
        })
    }

    /// Builds a [`RulePolicyEngine`] from a built-in [`PolicyPreset`].
    pub fn from_preset(preset: PolicyPreset) -> Self {
        let config = preset.to_config();
        let tech_terms_lower = config
            .tech_terms
            .iter()
            .map(|term| term.trim().to_lowercase())
            .collect();
        Self {
            config,
            tech_terms_lower,
        }
    }

    /// Returns the active policy configuration.
    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    fn resolve_base_action(&self, finding: &Finding, gate: Gate) -> Action {
        if let Some(&action) = self.config.rule_actions.get(&finding.rule_id) {
            return action;
        }
        if let Some(&action) = self
            .config
            .gate_entity_actions
            .get(&gate)
            .and_then(|map| map.get(&finding.entity_type))
        {
            return action;
        }
        if let Some(&action) = self.config.entity_actions.get(&finding.entity_type) {
            return action;
        }
        match finding.entity_type.category() {
            EntityCategory::Secret => self.config.default_secret_action,
            EntityCategory::Pii => self.config.default_pii_action,
        }
    }
}

impl Default for RulePolicyEngine {
    fn default() -> Self {
        Self::from_preset(PolicyPreset::DevStrict)
    }
}

impl PolicyEngine for RulePolicyEngine {
    fn decide(&self, finding: &Finding, gate: Gate) -> Result<Action, PolicyError> {
        let normalized = finding.normalized.expose();
        if normalized.is_empty() {
            return Err(PolicyError::Evaluation {
                reason: Cow::Borrowed("finding has an empty normalized value"),
            });
        }

        let base = self.resolve_base_action(finding, gate);

        // Explicit per-entity value allowlist (validated at construction).
        if self
            .config
            .allowlist_values
            .get(&finding.entity_type)
            .is_some_and(|set| set.contains(normalized))
        {
            return Ok(Action::Allow);
        }

        // Private, loopback, link-local, ULA and RFC documentation IP allowlist.
        if self.config.allowlist_private_ips
            && finding.entity_type == EntityType::IpAddress
            && is_non_public_ip(normalized)
        {
            return Ok(Action::Allow);
        }

        // Stage 2 NER code-awareness allowlist (never applies to secrets or deterministic PII).
        if finding.stage == DetectorStage::Ner {
            if self.config.allowlist_tech_terms
                && matches!(
                    finding.entity_type,
                    EntityType::Person | EntityType::Organization | EntityType::Location
                )
                && self
                    .tech_terms_lower
                    .contains(&normalized.trim().to_lowercase())
            {
                return Ok(Action::Allow);
            }
            if let Some(min_bp) = self.config.min_ner_confidence_bp {
                if finding.confidence.basis_points() < min_bp {
                    return Ok(Action::Allow);
                }
            }
        }

        Ok(base)
    }
}

/// Returns `true` when `raw` parses as a non-public IPv4 or IPv6 address
/// (loopback, RFC 1918 private, link-local, ULA, CGNAT, RFC 5737 / RFC 3849
/// documentation, unspecified, multicast or reserved).
///
/// Unparseable strings always return `false` (fail-closed: never allowlisted).
pub fn is_non_public_ip(raw: &str) -> bool {
    let trimmed = raw.trim();
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let Ok(ip) = candidate.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (this network / unspecified)
    o[0] == 0
        // 10.0.0.0/8 (RFC 1918)
        || o[0] == 10
        // 100.64.0.0/10 (RFC 6598 shared / CGNAT)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (RFC 3927 link-local)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.0.0.0/24 (RFC 6890 IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 192.0.2.0/24 (RFC 5737 TEST-NET-1)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        // 192.168.0.0/16 (RFC 1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (RFC 2544 benchmarking)
        || (o[0] == 198 && (18..=19).contains(&o[1]))
        // 198.51.100.0/24 (RFC 5737 TEST-NET-2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        // 203.0.113.0/24 (RFC 5737 TEST-NET-3)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved / broadcast
        || o[0] >= 224
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    let seg = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // fc00::/7 (RFC 4193 unique local)
        || (seg[0] & 0xfe00) == 0xfc00
        // fe80::/10 (RFC 4291 link-local unicast)
        || (seg[0] & 0xffc0) == 0xfe80
        // 2001:db8::/32 (RFC 3849 documentation)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::{SensitiveString, Span};

    fn make_finding(
        entity_type: EntityType,
        stage: DetectorStage,
        rule: &str,
        normalized: &str,
        confidence: Confidence,
    ) -> Finding {
        Finding {
            entity_type,
            span: Span::new(0, 4).unwrap(),
            stage,
            confidence,
            rule_id: RuleId::new(rule.to_owned()).unwrap(),
            normalized: SensitiveString::new(normalized),
        }
    }

    #[test]
    fn default_actions_cover_all_builtin_entities_and_all_five_gates() {
        let engine = RulePolicyEngine::default();
        for entity in EntityType::BUILTIN {
            let normalized = match entity {
                EntityType::IpAddress => "85.214.132.117",
                _ => "synthetic-value",
            };
            let finding = make_finding(
                entity.clone(),
                DetectorStage::Deterministic,
                "test.rule",
                normalized,
                Confidence::CERTAIN,
            );
            let expected = entity.category().default_action();
            for gate in Gate::ALL {
                assert_eq!(
                    engine.decide(&finding, gate).unwrap(),
                    expected,
                    "entity={entity} gate={gate}"
                );
            }
        }
    }

    #[test]
    fn private_and_doc_ips_allowlisted_while_public_ips_redacted() {
        let engine = RulePolicyEngine::default();
        let allowed_ips = [
            "127.0.0.1",
            "::1",
            "[::1]",
            "0.0.0.0",
            "::",
            "10.0.12.34",
            "172.16.5.10",
            "172.31.255.254",
            "192.168.178.1",
            "169.254.1.2",
            "100.64.0.1",
            "fe80::1",
            "fd12:3456:789a::1",
            "192.0.2.10",
            "198.51.100.42",
            "203.0.113.99",
            "2001:db8::42",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
        ];
        for ip in allowed_ips {
            let f = make_finding(
                EntityType::IpAddress,
                DetectorStage::Deterministic,
                "pii.ip",
                ip,
                Confidence::CERTAIN,
            );
            assert_eq!(
                engine.decide(&f, Gate::UserPrompt).unwrap(),
                Action::Allow,
                "expected allow for {ip}"
            );
        }

        let public_ips = [
            "85.214.132.117",
            "1.1.1.1",
            "172.32.0.1",
            "192.167.1.1",
            "2a01:4f8:c17:b8f::2",
            "::ffff:85.214.132.117",
            "not-an-ip", // malformed -> fail-closed (never allowlisted)
        ];
        for ip in public_ips {
            let f = make_finding(
                EntityType::IpAddress,
                DetectorStage::Deterministic,
                "pii.ip",
                ip,
                Confidence::CERTAIN,
            );
            assert_eq!(
                engine.decide(&f, Gate::UserPrompt).unwrap(),
                Action::RedactReversible,
                "expected redact for {ip}"
            );
        }

        // Disabling private IP allowlist redacts 127.0.0.1 too.
        let strict_ip =
            RulePolicyEngine::new(PolicyConfig::default().with_private_ip_allowlist(false))
                .unwrap();
        let loopback = make_finding(
            EntityType::IpAddress,
            DetectorStage::Deterministic,
            "pii.ip",
            "127.0.0.1",
            Confidence::CERTAIN,
        );
        assert_eq!(
            strict_ip.decide(&loopback, Gate::UserPrompt).unwrap(),
            Action::RedactReversible
        );
    }

    #[test]
    fn precedence_rule_over_gate_over_entity_over_default() {
        let rule_id = RuleId::new("secret.high_entropy").unwrap();
        let cfg = PolicyConfig::default()
            .with_entity_action(EntityType::HighEntropySecret, Action::RedactOneWay)
            .with_gate_entity_action(
                Gate::ToolResult,
                EntityType::HighEntropySecret,
                Action::Block,
            )
            .with_rule_action(rule_id.clone(), Action::RedactReversible);
        let engine = RulePolicyEngine::new(cfg).unwrap();

        let other_rule = make_finding(
            EntityType::HighEntropySecret,
            DetectorStage::Deterministic,
            "secret.other",
            "xyz",
            Confidence::CERTAIN,
        );
        // Entity override applies on UserPrompt.
        assert_eq!(
            engine.decide(&other_rule, Gate::UserPrompt).unwrap(),
            Action::RedactOneWay
        );
        // Gate+entity override beats entity override on ToolResult.
        assert_eq!(
            engine.decide(&other_rule, Gate::ToolResult).unwrap(),
            Action::Block
        );

        // Rule override beats gate+entity override.
        let matching_rule = make_finding(
            EntityType::HighEntropySecret,
            DetectorStage::Deterministic,
            rule_id.as_str(),
            "xyz",
            Confidence::CERTAIN,
        );
        assert_eq!(
            engine.decide(&matching_rule, Gate::ToolResult).unwrap(),
            Action::RedactReversible
        );
    }

    #[test]
    fn tech_term_allowlist_only_applies_to_ner_contextual_pii() {
        let engine = RulePolicyEngine::default();

        // NER Organization "PostgreSQL" -> Allow.
        let ner_org = make_finding(
            EntityType::Organization,
            DetectorStage::Ner,
            "ner.org",
            "PostgreSQL",
            Confidence::from_probability(0.92).unwrap(),
        );
        assert_eq!(
            engine.decide(&ner_org, Gate::RagChunk).unwrap(),
            Action::Allow
        );

        // NER Organization "Muster GmbH" -> RedactReversible.
        let real_org = make_finding(
            EntityType::Organization,
            DetectorStage::Ner,
            "ner.org",
            "Muster GmbH",
            Confidence::from_probability(0.92).unwrap(),
        );
        assert_eq!(
            engine.decide(&real_org, Gate::RagChunk).unwrap(),
            Action::RedactReversible
        );

        // Dictionary match for "Anthropic" (explicit tenant dictionary!) is NOT overridden by NER allowlist.
        let dict_org = make_finding(
            EntityType::Organization,
            DetectorStage::Dictionary,
            "dict.customer",
            "Anthropic",
            Confidence::CERTAIN,
        );
        assert_eq!(
            engine.decide(&dict_org, Gate::UserPrompt).unwrap(),
            Action::RedactReversible
        );

        // Secret named "React" is NEVER allowlisted by tech terms.
        let secret = make_finding(
            EntityType::ApiKey,
            DetectorStage::Ner,
            "secret.fake",
            "React",
            Confidence::CERTAIN,
        );
        assert_eq!(
            engine.decide(&secret, Gate::UserPrompt).unwrap(),
            Action::Block
        );
    }

    #[test]
    fn invalid_configs_and_empty_findings_fail_closed() {
        // Secret allowlisting rejected unless explicitly opted in.
        let bad_secret_allow =
            PolicyConfig::default().with_allowlist_value(EntityType::ApiKey, "sk-ant-FAKE");
        let err = RulePolicyEngine::new(bad_secret_allow).unwrap_err();
        assert!(matches!(err, PolicyError::InvalidConfig { .. }));
        assert!(!err.to_string().contains("sk-ant"));

        // Invalid confidence basis points rejected.
        let bad_conf = PolicyConfig {
            min_ner_confidence_bp: Some(10_001),
            ..PolicyConfig::default()
        };
        assert!(matches!(
            RulePolicyEngine::new(bad_conf),
            Err(PolicyError::InvalidConfig { .. })
        ));

        // Empty allowlist string rejected.
        let empty_allow = PolicyConfig::default().with_allowlist_value(EntityType::Email, "");
        assert!(matches!(
            RulePolicyEngine::new(empty_allow),
            Err(PolicyError::InvalidConfig { .. })
        ));

        // Empty normalized finding fails closed during evaluation.
        let engine = RulePolicyEngine::default();
        let empty_finding = make_finding(
            EntityType::Email,
            DetectorStage::Deterministic,
            "pii.email",
            "",
            Confidence::CERTAIN,
        );
        assert!(matches!(
            engine.decide(&empty_finding, Gate::SystemPrompt),
            Err(PolicyError::Evaluation { .. })
        ));
    }

    #[test]
    fn config_serde_roundtrip_and_presets() {
        let cfg = PolicyPreset::Kanzlei203Stgb
            .to_config()
            .with_allowlist_value(EntityType::Email, "info@kanzlei.example")
            .with_min_ner_confidence(Confidence::from_basis_points(6_500).unwrap());
        let json = serde_json::to_string(&cfg).unwrap();
        let back: PolicyConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);

        let engine = RulePolicyEngine::new(back).unwrap();
        let card = make_finding(
            EntityType::CreditCard,
            DetectorStage::Deterministic,
            "pii.card",
            "4242424242424242",
            Confidence::CERTAIN,
        );
        assert_eq!(
            engine.decide(&card, Gate::UserPrompt).unwrap(),
            Action::Block
        );

        let low_ner = make_finding(
            EntityType::Person,
            DetectorStage::Ner,
            "ner.person",
            "Maybe Name",
            Confidence::from_basis_points(6_499).unwrap(),
        );
        assert_eq!(
            engine.decide(&low_ner, Gate::UserPrompt).unwrap(),
            Action::Allow
        );

        let high_ner = make_finding(
            EntityType::Person,
            DetectorStage::Ner,
            "ner.person",
            "Max Mustermann",
            Confidence::from_basis_points(6_500).unwrap(),
        );
        assert_eq!(
            engine.decide(&high_ner, Gate::UserPrompt).unwrap(),
            Action::RedactReversible
        );
    }

    /// BS-23 (BeforeShipping.md): the preset Rustdoc and `docs/policy.md` must
    /// describe exactly what the presets materialize. This test pins the
    /// implemented semantics so the documentation cannot silently drift again:
    /// * `dev-strict` and `dach-kmu-dsgvo` share the secure defaults,
    /// * `kanzlei-203-stgb` only hardens credit cards to `BLOCK`,
    /// * no preset lowers the Stage 2 NER confidence threshold
    ///   (`min_ner_confidence_bp` stays `None`, so the detector defaults apply).
    #[test]
    fn bs_23_preset_materialization_matches_documentation() {
        assert_eq!(PolicyPreset::DevStrict.to_config(), PolicyConfig::default());
        assert_eq!(
            PolicyPreset::DachKmuDsgvo.to_config(),
            PolicyConfig::default()
        );

        let kanzlei = PolicyPreset::Kanzlei203Stgb.to_config();
        assert_eq!(
            kanzlei,
            PolicyConfig::default().with_entity_action(EntityType::CreditCard, Action::Block)
        );
        assert_eq!(kanzlei.min_ner_confidence_bp, None);
        assert_eq!(PolicyConfig::default().min_ner_confidence_bp, None);

        // Credit-card hardening is observable through the engine.
        let card = make_finding(
            EntityType::CreditCard,
            DetectorStage::Deterministic,
            "credit_card.synthetic",
            "synthetic-card",
            Confidence::CERTAIN,
        );
        let kanzlei_engine = RulePolicyEngine::from_preset(PolicyPreset::Kanzlei203Stgb);
        assert_eq!(
            kanzlei_engine.decide(&card, Gate::UserPrompt).unwrap(),
            Action::Block
        );
        let dev_engine = RulePolicyEngine::from_preset(PolicyPreset::DevStrict);
        assert_eq!(
            dev_engine.decide(&card, Gate::UserPrompt).unwrap(),
            Action::RedactReversible
        );
    }
}
