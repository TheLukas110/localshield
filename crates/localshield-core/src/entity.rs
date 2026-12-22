//! Entity taxonomy: what kind of sensitive value a finding represents.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::InvalidValue;
use crate::placeholder::PlaceholderTag;
use crate::policy::Action;

/// Coarse category of an entity, used for policy defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityCategory {
    /// Developer secrets (keys, tokens, credentials). Default: [`Action::Block`].
    Secret,
    /// Personal / business data. Default: [`Action::RedactReversible`].
    Pii,
}

impl EntityCategory {
    /// Default policy action for this category (HANDOFF.md §4.3, Kategorie A/B).
    pub const fn default_action(self) -> Action {
        match self {
            EntityCategory::Secret => Action::Block,
            EntityCategory::Pii => Action::RedactReversible,
        }
    }
}

/// The kind of a detected entity.
///
/// The canonical (serialized) representation is the placeholder tag, e.g.
/// `"IBAN"` or `"KUNDE"`, so the audit log, policy files and placeholders all use
/// the same vocabulary. Unknown tags (tenant dictionaries such as `PROJEKT`)
/// become [`EntityType::Custom`].
///
/// Construct custom types via [`EntityType::from_tag`] or [`EntityType::custom`];
/// both canonicalise built-in tags to their dedicated variant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum EntityType {
    // --- Category A: developer secrets ---
    /// Cloud / SaaS API keys (Anthropic, OpenAI, AWS, GCP, Stripe, GitHub, GitLab, Slack, HF, …).
    ApiKey,
    /// JSON Web Token.
    Jwt,
    /// PEM / SSH private key material.
    PrivateKey,
    /// Database URI with embedded credentials (`postgres://user:pass@host`, …).
    DatabaseUri,
    /// URL with HTTP basic-auth credentials.
    BasicAuthUrl,
    /// `.env` assignment of a sensitive variable (`*_SECRET`, `*_TOKEN`, `DATABASE_URL`, …).
    EnvSecret,
    /// Context-confirmed high-entropy secret without a known format.
    HighEntropySecret,

    // --- Category B: EU / DACH PII (deterministic, checksum-validated) ---
    /// IBAN (ISO 13616, MOD-97-10).
    Iban,
    /// German tax identification number (IdNr, ISO 7064 Mod 11,10).
    SteuerId,
    /// German tax number (Steuernummer, Länder formats + ELSTER 13-digit).
    Steuernummer,
    /// VAT ID (USt-IdNr.: DE, ATU, CHE … MWST).
    VatId,
    /// Austrian social security number (AT-SVNR).
    SvnrAt,
    /// Swiss AHV number (756.NNNN.NNNN.NC).
    AhvCh,
    /// E-mail address.
    Email,
    /// Phone number (DACH formats).
    Phone,
    /// Payment card number (Luhn).
    CreditCard,
    /// IPv4 / IPv6 address (private/documentation ranges allowlisted by policy).
    IpAddress,

    // --- Category B: contextual PII (Stage 2 NER) ---
    /// Natural person.
    Person,
    /// Organisation / customer / company.
    Organization,
    /// Location / postal address.
    Location,

    /// Tenant- or project-defined type (e.g. dictionary entry `PROJEKT`). Always PII.
    Custom(PlaceholderTag),
}

impl EntityType {
    /// All built-in (non-custom) entity types.
    pub const BUILTIN: [EntityType; 20] = [
        EntityType::ApiKey,
        EntityType::Jwt,
        EntityType::PrivateKey,
        EntityType::DatabaseUri,
        EntityType::BasicAuthUrl,
        EntityType::EnvSecret,
        EntityType::HighEntropySecret,
        EntityType::Iban,
        EntityType::SteuerId,
        EntityType::Steuernummer,
        EntityType::VatId,
        EntityType::SvnrAt,
        EntityType::AhvCh,
        EntityType::Email,
        EntityType::Phone,
        EntityType::CreditCard,
        EntityType::IpAddress,
        EntityType::Person,
        EntityType::Organization,
        EntityType::Location,
    ];

    /// Placeholder tag used for this entity type (ADR-003).
    pub fn tag(&self) -> &str {
        match self {
            EntityType::ApiKey => "API_KEY",
            EntityType::Jwt => "JWT",
            EntityType::PrivateKey => "PRIVATE_KEY",
            EntityType::DatabaseUri => "DB_URI",
            EntityType::BasicAuthUrl => "BASIC_AUTH_URL",
            EntityType::EnvSecret => "ENV_SECRET",
            EntityType::HighEntropySecret => "SECRET",
            EntityType::Iban => "IBAN",
            EntityType::SteuerId => "STEUER_ID",
            EntityType::Steuernummer => "STEUERNUMMER",
            EntityType::VatId => "UST_ID",
            EntityType::SvnrAt => "SVNR_AT",
            EntityType::AhvCh => "AHV_CH",
            EntityType::Email => "EMAIL",
            EntityType::Phone => "TELEFON",
            EntityType::CreditCard => "KREDITKARTE",
            EntityType::IpAddress => "IP",
            EntityType::Person => "PERSON",
            EntityType::Organization => "KUNDE",
            EntityType::Location => "ADRESSE",
            EntityType::Custom(tag) => tag.as_str(),
        }
    }

    /// Placeholder tag as validated [`PlaceholderTag`].
    pub fn placeholder_tag(&self) -> PlaceholderTag {
        match self {
            EntityType::Custom(tag) => tag.clone(),
            // Built-in tags are constants verified by `builtin_tags_are_valid_and_unique`.
            builtin => PlaceholderTag::new_unchecked(builtin.tag()),
        }
    }

    /// Category of this entity type.
    pub const fn category(&self) -> EntityCategory {
        match self {
            EntityType::ApiKey
            | EntityType::Jwt
            | EntityType::PrivateKey
            | EntityType::DatabaseUri
            | EntityType::BasicAuthUrl
            | EntityType::EnvSecret
            | EntityType::HighEntropySecret => EntityCategory::Secret,
            _ => EntityCategory::Pii,
        }
    }

    /// Resolves a tag to its built-in variant, or a [`EntityType::Custom`] type.
    pub fn from_tag(tag: &str) -> Result<Self, InvalidValue> {
        if let Some(builtin) = Self::BUILTIN.iter().find(|e| e.tag() == tag) {
            return Ok(builtin.clone());
        }
        Ok(EntityType::Custom(PlaceholderTag::new(tag)?))
    }

    /// Creates a custom type, canonicalising built-in tags (e.g. `KUNDE` → `Organization`).
    pub fn custom(tag: PlaceholderTag) -> Self {
        Self::BUILTIN
            .iter()
            .find(|e| e.tag() == tag.as_str())
            .cloned()
            .unwrap_or(EntityType::Custom(tag))
    }
}

impl fmt::Display for EntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

impl FromStr for EntityType {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_tag(s)
    }
}

impl TryFrom<String> for EntityType {
    type Error = InvalidValue;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_tag(&value)
    }
}

impl From<EntityType> for String {
    fn from(e: EntityType) -> Self {
        e.tag().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn builtin_tags_are_valid_and_unique() {
        let mut seen = HashSet::new();
        for e in &EntityType::BUILTIN {
            assert!(
                PlaceholderTag::new(e.tag()).is_ok(),
                "invalid tag {}",
                e.tag()
            );
            assert_eq!(e.placeholder_tag().as_str(), e.tag());
            assert!(seen.insert(e.tag()), "duplicate tag {}", e.tag());
        }
    }

    #[test]
    fn tags_roundtrip_to_builtin_variants() {
        for e in EntityType::BUILTIN {
            assert_eq!(EntityType::from_tag(e.tag()).unwrap(), e);
            let json = serde_json::to_string(&e).unwrap();
            assert_eq!(json, format!("\"{}\"", e.tag()));
            assert_eq!(serde_json::from_str::<EntityType>(&json).unwrap(), e);
        }
    }

    #[test]
    fn custom_types_and_canonicalisation() {
        let projekt = EntityType::from_tag("PROJEKT").unwrap();
        assert_eq!(
            projekt,
            EntityType::Custom(PlaceholderTag::new("PROJEKT").unwrap())
        );
        assert_eq!(projekt.category(), EntityCategory::Pii);
        assert_eq!(
            EntityType::custom(PlaceholderTag::new("KUNDE").unwrap()),
            EntityType::Organization
        );
        assert!(EntityType::from_tag("kunde").is_err());
    }

    #[test]
    fn categories_and_defaults() {
        assert_eq!(EntityType::ApiKey.category(), EntityCategory::Secret);
        assert_eq!(EntityType::Iban.category(), EntityCategory::Pii);
        assert_eq!(EntityCategory::Secret.default_action(), Action::Block);
        assert_eq!(
            EntityCategory::Pii.default_action(),
            Action::RedactReversible
        );
    }
}
