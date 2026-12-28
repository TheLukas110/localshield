//! Synthetic fixtures only. Assertions report redacted findings and offsets.
use super::*;
use EntityType::*;
use localshield_core::{ContentHint, Gate, ShieldError};

fn detect(text: &str) -> Vec<Finding> {
    Stage1Detector::default()
        .detect(&ScanInput::new(text, Gate::SystemPrompt))
        .unwrap()
}

fn check(raw: &str, kind: EntityType, canonical: &str) {
    let found = detect(raw);
    assert_eq!(found.len(), 1, "expected {kind}, got {found:?}");
    assert_eq!(found[0].entity_type, kind);
    assert_eq!(found[0].span, Span::within(raw, 0, raw.len()).unwrap());
    assert_eq!(found[0].normalized, SensitiveString::new(canonical));
}

#[test]
fn checksums_and_adjacent_words() {
    for (kind, raw, canonical, bad) in [
        (
            Iban,
            "de89-3704 0044 0532 0130 00",
            "DE89370400440532013000",
            "DE88370400440532013000",
        ),
        (SteuerId, "86-095-742-719", "86095742719", "86095742710"),
        (SteuerId, "31324567383", "31324567383", "31324567384"),
        (SvnrAt, "1237\u{a0}010180", "1237010180", "1238010180"),
        (AhvCh, "756.1234.5678.97", "7561234567897", "7561234567898"),
        (VatId, "de 123 456 788", "DE123456788", "DE123456789"),
        (VatId, "atu-13585627", "ATU13585627", "ATU13585628"),
        (
            VatId,
            "che-116.281.710 MWST",
            "CHE116281710",
            "CHE116281711",
        ),
        (
            CreditCard,
            "4242-4242 4242 4242",
            "4242424242424242",
            "4242424242424241",
        ),
    ] {
        check(raw, kind.clone(), canonical);
        let text = format!("🧪vor{raw}Überweisung");
        let found = detect(&text);
        assert_eq!(found.len(), 1, "expected {kind}");
        assert_eq!(found[0].entity_type, kind);
        assert_eq!(found[0].span.start(), "🧪vor".len());
        assert_eq!(found[0].span.byte_len(), raw.len());
        assert!(detect(bad).is_empty(), "invalid {kind}");
    }
}

#[test]
fn rejects_bad_lengths_and_invalid_digit_distributions() {
    for bad in [
        "DE8937040044053201300",
        "DE893704004405320130001",
        "ZZ89370400440532013000",
        "12345678901",
        "11123456789",
        "0000000000000000",
        "1111111111111111",
    ] {
        assert!(detect(bad).is_empty());
    }
}

#[test]
fn tax_numbers_require_regional_shape_or_elster_context() {
    for raw in ["143/123/45678", "11/222/33333", "123/4567/8910"] {
        check(raw, Steuernummer, raw);
    }
    for raw in ["12/3456/7890", "123/456/7890", "2893081508152"] {
        assert!(detect(raw).is_empty());
    }
    let findings = detect("StNr.: 2893081508152");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].entity_type, Steuernummer);
}

#[test]
fn adjacent_identifiers_remain_separate() {
    let findings = detect("1237010180 86095742719 7561234567897");
    assert_eq!(
        findings
            .into_iter()
            .map(|f| f.entity_type)
            .collect::<Vec<_>>(),
        [SvnrAt, SteuerId, AhvCh]
    );
}

#[test]
fn contact_formats() {
    check("0049 (0)30 5550192", Phone, "+49305550192");
    check("030/555-0192", Phone, "0305550192");
    check("+43 1 5550188", Phone, "+4315550188");
    check("+41 44 555 01 77", Phone, "+41445550177");
    check("Support+QA@EXAMPLE.TEST", Email, "Support+QA@example.test");
    let found = detect("mail='fixture@example.test'");
    assert_eq!(found[0].span.start(), 6);
    assert_eq!(found[0].span.end(), 26);
}

#[test]
fn configurable_ip_exclusions_and_utf8_offsets() {
    let input = ScanInput::new(
        "🧪 [::1]:80 127.0.0.1 192.0.2.1 2001:db8::1 10.1.1.2 85.214.132.117:443",
        Gate::UserPrompt,
    );
    let found = Stage1Detector::default().detect(&input).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].span.slice(input.text), Some("85.214.132.117"));
    assert_eq!(
        Stage1Detector::default()
            .with_ip_mode(IpMode::All)
            .detect(&input)
            .unwrap()
            .len(),
        6
    );
    assert!(
        Stage1Detector::default()
            .with_ip_mode(IpMode::Disabled)
            .detect(&input)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn every_provider_prefix_and_short_non_matches() {
    for prefix in [
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "sk_live_",
        "rk_live_",
        "ghp_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "hf_",
    ] {
        let raw = format!("{prefix}SyntheticFixture00000001");
        check(&raw, ApiKey, &raw);
        assert!(detect(&format!("{prefix}short")).is_empty());
    }
    for raw in [
        "AKIASYNTHETIC0000001",
        "ASIASYNTHETIC0000001",
        "AIzaSyFakeLocalShieldSynthTestKey000001",
    ] {
        check(raw, ApiKey, raw);
        assert!(detect(&raw[1..]).is_empty());
    }
    let found = detect("aws_secret_access_key = Synthetic0000000000000000000000000000000");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_type, ApiKey);
    assert_eq!(found[0].span.byte_len(), 40);
}

#[test]
fn jwt_requires_algorithm_and_object_claims() {
    let raw = "eyJhbGciOiJIUzI1NiJ9.e30.ZmFrZQ";
    check(raw, Jwt, raw);
    for bad in [
        "eyJhbGciOiJIUzI1NiJ9.W10.ZmFrZQ",
        "eyJ4IjoxfQ.e30.ZmFrZQ",
        "eyJhbGciOiJIUzI1NiJ9.e30.",
        "eyJhbGciOiJIUzI1NiJ9.e3g.ZmFrZQ",
    ] {
        assert!(detect(bad).is_empty());
    }
}

#[test]
fn private_key_armor() {
    for label in [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    ] {
        let raw = format!("-----BEGIN {label}-----\r\nRkFLRQ==\r\n-----END {label}-----");
        check(&raw, PrivateKey, &raw);
    }
    assert!(detect("-----BEGIN PUBLIC KEY-----\nRkFLRQ==\n-----END PUBLIC KEY-----").is_empty());
}

#[test]
fn embedded_credentials_win_over_email_and_environment() {
    for scheme in [
        "postgres",
        "postgresql",
        "mysql",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "http",
        "https",
    ] {
        let raw = format!("{scheme}://fixture:synthetic@db.example.test:1234/app");
        let kind = if scheme.starts_with("http") {
            BasicAuthUrl
        } else {
            DatabaseUri
        };
        check(&raw, kind.clone(), &raw);
        let found = detect(&format!("DATABASE_URL=\"{raw}\""));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].entity_type, kind);
        assert_eq!(found[0].normalized, SensitiveString::new(raw));
        assert!(detect(&format!("{scheme}://db.example.test")).is_empty());
    }
}

#[test]
fn dotenv_quotes_empty_values_and_entropy_context() {
    for key in [
        "APP_SECRET",
        "APP_TOKEN",
        "APP_PASSWORD",
        "APP_API_KEY",
        "DATABASE_URL",
    ] {
        let raw = format!("{key} = 'synthetic fixture'");
        check(&raw, EnvSecret, &raw);
    }
    assert!(detect("APP_TOKEN=\n🧪").is_empty());
    let raw = "aBcd0123!Efgh4567-Ijkl890";
    assert!(detect(raw).is_empty());
    assert!(detect("const secret = \"aaaaaaaaaaaaaaaaaaaaaaaa\"").is_empty());
    let found = detect(&format!("const secret = \"{raw}\""));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_type, HighEntropySecret);
    assert_eq!(found[0].normalized, SensitiveString::new(raw));
}

#[test]
fn all_gates_and_hints_are_scanned_and_debug_is_redacted() {
    let text = "sk-ant-SyntheticFixture00000001";
    let expected = detect(text);
    assert_eq!(expected.len(), 1);
    assert!(!format!("{expected:?}").contains("SyntheticFixture"));
    for gate in Gate::ALL {
        for hint in [
            ContentHint::Unknown,
            ContentHint::Prose,
            ContentHint::Code,
            ContentHint::Structured,
        ] {
            let input = ScanInput::new(text, gate).with_hint(hint);
            assert_eq!(Stage1Detector::default().detect(&input).unwrap(), expected);
        }
    }
}

#[test]
fn fail_closed_with_no_partial_results_or_plaintext_errors() {
    for bad in [
        "-----BEGIN RSA PRIVATE KEY-----\nSyntheticFixture",
        "APP_SECRET=\"SyntheticFixture",
    ] {
        let text = format!("fixture@example.test\n{bad}");
        let err = Stage1Detector::default()
            .detect(&ScanInput::new(&text, Gate::ToolResult))
            .unwrap_err();
        assert!(!format!("{err:?} {err}").contains("SyntheticFixture"));
        assert_eq!(ShieldError::from(err).http_status(), 503);
    }
}

#[test]
fn normalized_allowlist_is_scoped_and_redacted() {
    let mut detector = Stage1Detector::default();
    let input = ScanInput::new(
        "de89 3704 0044 0532 0130 00, DE44500105175407324931",
        Gate::McpToolArgs,
    );
    detector.allow(Email, "DE89370400440532013000".into());
    assert_eq!(detector.detect(&input).unwrap().len(), 2);
    detector.allow(Iban, "DE89370400440532013000".into());
    assert!(!format!("{detector:?}").contains("DE89"));
    let found = detector.detect(&input).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].normalized,
        SensitiveString::new("DE44500105175407324931")
    );
}

#[test]
fn overlaps_are_order_independent_and_conflicting_secrets_fail_closed() {
    let make = |entity_type, stage, start, end| Finding {
        entity_type,
        stage,
        span: Span::new(start, end).unwrap(),
        confidence: Confidence::CERTAIN,
        rule_id: RuleId::new("fixture.test").unwrap(),
        normalized: "fixture".into(),
    };
    use DetectorStage::*;
    let a = make(Iban, Deterministic, 3, 25);
    let b = make(ApiKey, Deterministic, 25, 48);
    let mut candidates = vec![
        make(Email, Deterministic, 26, 60),
        b.clone(),
        make(Person, Ner, 0, 50),
        make(Organization, Dictionary, 0, 30),
        a.clone(),
        make(Phone, Deterministic, 5, 15),
    ];
    let expected = vec![a, b.clone()];
    assert_eq!(resolve_overlaps(candidates.clone()).unwrap(), expected);
    candidates.reverse();
    assert_eq!(resolve_overlaps(candidates).unwrap(), expected);
    assert!(resolve_overlaps(vec![b, make(Jwt, Deterministic, 30, 55)]).is_err());
}

/// Run with cargo test --release -p localshield-detector latency -- --nocapture.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "latency target requires an optimized build"
)]
fn latency_for_50_kib_of_synthetic_logs() {
    use std::time::{Duration, Instant};
    let line = "2026-12-22 INFO example fixture@example.test amount=23 EUR, reference DE89 3704 0044 0532 0130 00\n";
    let size = 50 * 1024;
    let repeats = size / line.len();
    let mut text = line.repeat(repeats);
    text.push_str(&" ".repeat(size - text.len()));
    let detector = Stage1Detector::default();
    let input = ScanInput::new(&text, Gate::ToolResult);
    let mut timings = Vec::new();
    for _ in 0..31 {
        let start = Instant::now();
        let found = detector.detect(&input).unwrap();
        timings.push(start.elapsed());
        assert_eq!(found.len(), 2 * repeats);
    }
    timings.sort_unstable();
    let median = timings[timings.len() / 2];
    eprintln!("50 KiB median {median:?}");
    assert!(median < Duration::from_millis(5));
}

#[test]
fn iban_country_lengths_and_grouping() {
    check(
        "DE 89 3704 0044 0532 0130 00",
        Iban,
        "DE89370400440532013000",
    );
    // Generate independent MOD-97 check digits for synthetic, zero-filled BBANs.
    for (codes, len) in [
        ("NO", 15),
        ("BE", 16),
        ("DK FI NL", 18),
        ("MK SI", 19),
        ("AT EE LT LU", 20),
        ("CH HR LI LV", 21),
        ("BG DE GB IE ME RS VA", 22),
        ("GI", 23),
        ("AD CZ ES MD RO SE SK", 24),
        ("PT", 25),
        ("IS", 26),
        ("FR GR IT MC SM", 27),
        ("AL CY HU PL", 28),
        ("MT", 31),
    ] {
        for code in codes.split_whitespace() {
            let letter = |b: u8| u32::from(b - b'A' + 10);
            let cc = letter(code.as_bytes()[0]) * 100 + letter(code.as_bytes()[1]);
            let check_digits = 98 - cc * 100 % 97;
            let raw = format!("{code}{check_digits:02}{}", "0".repeat(len - 4));
            check(&raw, Iban, &raw);
            assert!(
                !detect(&format!("{raw}0"))
                    .iter()
                    .any(|f| f.entity_type == Iban)
            );
        }
    }
}

#[test]
fn contextual_entropy_and_token_boundaries() {
    let value = "aBcd0123!Efgh4567-Ijkl890";
    let found = detect(&format!("Authorization: Bearer {value}"));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_type, HighEntropySecret);
    assert_eq!(found[0].normalized, SensitiveString::new(value));
    assert!(detect("task-synthetic-test-description").is_empty());
}

#[test]
fn cards_near_country_names_are_not_iban_suffixes() {
    let found = detect("NL 4242 4242 4242 4242");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_type, CreditCard);
}

#[test]
fn nested_allowlist_does_not_silence_a_different_secret() {
    let input = ScanInput::new(
        "APP_SECRET='prefix sk-ant-SyntheticFixture00000001'",
        Gate::ToolResult,
    );
    let mut detector = Stage1Detector::default();
    detector.allow(EnvSecret, input.text.into());
    let found = detector.detect(&input).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_type, ApiKey);
}

#[test]
fn entropy_requires_a_keyword_and_not_a_partial_word() {
    assert!(detect("const monkey = \"aBcd0123!Efgh4567-Ijkl890\"").is_empty());
}

#[test]
fn unquoted_password_punctuation_belongs_to_the_secret() {
    check(
        "APP_PASSWORD=synthetic;",
        EnvSecret,
        "APP_PASSWORD=synthetic;",
    );
}

#[test]
fn malformed_utf8_adjacent_candidates_do_not_panic_or_split_text() {
    for prefix in ["", "🧪", "ö", "ä:", "٣"] {
        for middle in [
            "DE89", "CHE-", "123/", "+49 ", "0", "eyJ", "APP_KEY=", "123/456/", "://", "@", "2001:",
        ] {
            for suffix in ["ä", "🧪", "6🧪", "\n🧪", "🧪1/", "\u{a0}4"] {
                let text = format!("{prefix}{middle}{suffix}");
                let findings = detect(&text);
                assert!(findings.iter().all(|f| f.span.check_against(&text).is_ok()));
            }
        }
    }
}

#[test]
fn adjacent_grouped_cards_have_complete_spans() {
    let found = detect("4242 4242 4242 4242 5555 5555 5555 4444");
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].span, Span::new(0, 19).unwrap());
    assert_eq!(found[1].span, Span::new(20, 39).unwrap());
}

#[test]
fn nested_assignments_have_bounded_memory_cost() {
    let text = "APP_SECRET=".repeat(64);
    let error = Stage1Detector::default()
        .detect(&ScanInput::new(&text, Gate::ToolResult))
        .unwrap_err();
    assert_eq!(ShieldError::from(error).http_status(), 503);
}

#[test]
fn pem_doc_placeholders_do_not_crash_while_real_unterminated_keys_still_fail_closed() {
    // Documentation references (such as HANDOFF.md) mention placeholder PEM markers without a key body.
    for doc in [
        "Detects `-----BEGIN ... PRIVATE KEY-----` blocks in Stage 1.",
        "Format: -----BEGIN <TYPE> PRIVATE KEY-----",
        "Pattern: -----BEGIN * PRIVATE KEY-----",
    ] {
        let found = Stage1Detector::default()
            .detect(&ScanInput::new(doc, Gate::ToolResult))
            .unwrap();
        assert!(found.is_empty(), "unexpected finding for doc text: {doc}");
    }

    // Real unterminated PEM headers/blocks or placeholder headers followed by base64 key material
    // or an END marker MUST still fail closed with HTTP 503.
    for real_or_malformed in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nSyntheticFixture",
        "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKg=",
        "-----BEGIN ... PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKg=",
        "-----BEGIN ... PRIVATE KEY-----\n-----END PRIVATE KEY-----",
    ] {
        let err = Stage1Detector::default()
            .detect(&ScanInput::new(real_or_malformed, Gate::ToolResult))
            .unwrap_err();
        assert_eq!(
            ShieldError::from(err).http_status(),
            503,
            "expected fail-closed 503 for: {real_or_malformed}"
        );
    }
}
