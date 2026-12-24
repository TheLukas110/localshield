//! Independent counterexamples and controls. All fixtures are synthetic.
use super::*;

#[test]
fn every_check_digit_has_only_one_accepted_value_in_annotated_identifiers() {
    // The verified corpus is the oracle, not the implementation's checksum code.
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../testdata/dach-corpus/wavect_regression.json"
    ))
    .unwrap();
    let detector = Stage1Detector::default();
    let mut total = 0;
    for case in corpus["cases"].as_array().unwrap() {
        for (index, label) in case["expected"].as_array().unwrap().iter().enumerate() {
            let tag = label["entity_type"].as_str().unwrap();
            let raw = label["raw"].as_str().unwrap();
            let id = case["id"].as_str().unwrap();
            let positions = match tag {
                "IBAN" => vec![2, 3],
                "SVNR_AT" => vec![3],
                "AHV_CH" | "STEUER_ID" | "UST_ID" | "KREDITKARTE" => {
                    vec![raw.rfind(|c: char| c.is_ascii_digit()).unwrap()]
                }
                _ => continue,
            };
            for at in positions {
                assert!(raw.as_bytes()[at].is_ascii_digit());
                for digit in '0'..='9' {
                    let mut sample = raw.to_owned();
                    sample.replace_range(at..at + 1, &digit.to_string());
                    for (left, right) in [
                        ("// 🧪 ", "\r\n"),
                        ("let item = \"", "\";"),
                        ("{\n  \"value\": \"", "\"\n}"),
                        ("| 🧾 | ", " | 1 |"),
                    ] {
                        let text = format!("{left}{sample}{right}");
                        for gate in Gate::ALL {
                            let input = ScanInput::new(&text, gate).with_hint(HINTS[total % 4]);
                            let found = detector.detect(&input).unwrap();
                            validate_findings(&detector, &input, &found).unwrap();
                            // A changed AHV may independently pass Luhn. Test the
                            // annotated type, and forbid any spurious secret block.
                            assert!(
                                found
                                    .iter()
                                    .all(|f| f.entity_type.category() == EntityCategory::Pii)
                            );
                            let mut same = found.iter().filter(|f| f.entity_type.tag() == tag);
                            let valid = sample == raw;
                            let first = same.next();
                            assert_eq!(first.is_some(), valid, "{id}/{index}/{at}/{total}");
                            assert!(same.next().is_none());
                            if let Some(f) = first {
                                assert_eq!(found.len(), 1);
                                assert_eq!(f.span.start(), left.len());
                                assert_eq!(f.span.end(), left.len() + raw.len());
                                assert!(
                                    f.normalized.expose() == label["normalized"].as_str().unwrap()
                                );
                            }
                            total += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(total >= 13_400);
    eprintln!("Check digits: {total} checks");
}

#[test]
fn near_miss_and_exact_provider_shapes_in_the_same_source_line() {
    let detector = Stage1Detector::default();
    let mut count = 0;
    for (provider, suffix) in [
        ("AKIA", "SYNTHETIC0000001"),
        ("ASIA", "SYNTHETIC0000001"),
        ("AIza", "SyFakeLocalShieldSynthTestKey000001"),
        ("sk-ant-", "SyntheticFixture"),
        ("sk-proj-", "SyntheticFixture"),
        ("sk-", "SyntheticFixture"),
        ("sk_live_", "SyntheticFixture"),
        ("rk_live_", "SyntheticFixture"),
        ("ghp_", "SyntheticFixture"),
        ("github_pat_", "SyntheticFixture"),
        ("glpat-", "SyntheticFixture"),
        ("xoxb-", "SyntheticFixture"),
        ("xoxp-", "SyntheticFixture"),
        ("hf_", "SyntheticFixture"),
    ] {
        let exact = format!("{provider}{suffix}");
        for n in 0..suffix.len() {
            let short = format!("{provider}{}", &suffix[..n]);
            for sep in ["\r\n// ", " 🧪 ", "\t", " | ", "\u{a0}", ", ", "、", "\n+ "] {
                for (left, right) in [
                    (format!("{short}{sep}"), String::new()),
                    (String::new(), format!("{sep}{short}")),
                ] {
                    let prefix = format!("// Δ {left}");
                    let text = format!("{prefix}{exact}{right}");
                    for gate in Gate::ALL {
                        let input = ScanInput::new(&text, gate).with_hint(HINTS[count % 4]);
                        let found = detector.detect(&input).unwrap();
                        validate_findings(&detector, &input, &found).unwrap();
                        assert_eq!(found.len(), 1, "provider pair {count}");
                        let hit = &found[0];
                        assert_eq!(hit.entity_type.tag(), "API_KEY");
                        assert_eq!(hit.span.start(), prefix.len());
                        assert_eq!(hit.span.end(), prefix.len() + exact.len());
                        assert!(hit.normalized.expose() == exact);
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 19_440);
    eprintln!("Provider pairs: {count} checks");
}

#[test]
fn source_windows_preserve_separate_contact_and_credential_offsets() {
    let mut m = Matrix::new();
    for (i, n) in [
        0, 1, 14, 15, 16, 17, 31, 32, 63, 64, 127, 128, 189, 190, 191, 192, 193, 255, 256, 383,
        384, 385, 511, 512, 1023,
    ]
    .into_iter()
    .enumerate()
    {
        let pad = "let x = n;\r\n".repeat(n);
        for (j, label) in ["Zoë Fiktiv", "Zoe\u{308} Fiktiv", "Tessa O’Fiktiv"]
            .iter()
            .enumerate()
        {
            let contact = format!("// 🧪 Kontakt: {label}\r\n");
            let text = format!("{pad}{contact}let msg = \"{KEY}\";\r\n// {IBAN}\r\n{contact}");
            m.check(
                &format!("window/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                HINTS[(i + j) % 4],
                &text,
                &[
                    ("PERSON", label),
                    ("API_KEY", KEY),
                    ("IBAN", IBAN),
                    ("PERSON", label),
                ],
            );
        }
    }
    m.finish("Contacts across source windows");
}

// Enforce the transport corpus directly at the detector boundary as well.
// File hints must not change any of these explicit field annotations.
#[test]
fn review_goals_across_hints() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../../../testdata/code-safety/review.json")).unwrap();
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for case in corpus["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let text = case["text"].as_str().unwrap();
        let goal = &case["goal"];
        if let Some(raw) = goal["block"].as_str() {
            c.check(id, Gate::ToolResult, text, &[raw]);
        } else {
            let expected: Vec<_> = if goal == "keep" {
                vec![]
            } else {
                goal["redact"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|pair| (pair[0].as_str().unwrap(), pair[1].as_str().unwrap()))
                    .collect()
            };
            for hint in HINTS {
                m.check(id, Gate::ToolResult, hint, text, &expected);
            }
        }
    }
    c.finish("Credential coverage across hints");
    m.finish("Personal fields and unchanged controls across hints");
}

#[test]
fn review_value_slots_are_scoped_to_their_own_binding() {
    let mut m = Matrix::new();
    for (i, (source, values)) in [
        (
            "user, token, role = pair('a,b', 1), 'Fixture!17', 'public'",
            &["Fixture!17"][..],
        ),
        (
            "(password, mode, api_key) = ('Fixture!17', f(1,2), 'Fixture!18')",
            &["Fixture!17", "Fixture!18"],
        ),
        (
            "cfg['Service:Db:Password'] = 'Fixture!17';",
            &["Fixture!17"],
        ),
        (
            r#"{"headers":[["Accept","a,b"],["X-Api-\u004bey","Fixture!17"]]}"#,
            &["Fixture!17"],
        ),
        ("rows.insert('db.password', getenv('APP_PASSWORD'));", &[]),
        ("const fields = [[\"password\", \"title\"]];", &[]),
        (
            "INSERT INTO t (id, password) VALUES (f(1,2),'Fi''x,t!17'),(2,'Fixture!18');",
            &["Fi''x,t!17", "Fixture!18"],
        ),
        (
            "INSERT INTO t (password, id) VALUES (:pw,1), (?,2), (NULL,3), ($2,4);",
            &[],
        ),
        (
            "id,\"password\",role\r\n\"qa,1\",\"Fixture,\"\"17\",a\r\n2,Fixture!18,b\r\n",
            &["Fixture,\"\"17", "Fixture!18"],
        ),
        (
            "<property value='Fixture!17' name='db.password'/>",
            &["Fixture!17"],
        ),
        (
            "<property name='password' value='${env.DB_PASSWORD}'/><item value='public'/>",
            &[],
        ),
        (
            "curl -u \"$USER:Fixture!17\" https://example.test/",
            &["Fixture!17"],
        ),
        (
            "curl -u '$USER:$PASSWORD' https://example.test/",
            &["$PASSWORD"],
        ),
        (
            "password: &pw !!str 'Fixture!17' # sample\ncopy_password: *pw",
            &["Fixture!17"],
        ),
        (
            "password: !!str >-\n  Fixture!17\n  next\nflag: true",
            &["Fixture!17\n  next"],
        ),
    ]
    .iter()
    .enumerate()
    {
        let expected: Vec<_> = values.iter().map(|s| ("ENV_SECRET", *s)).collect();
        m.check(
            &format!("slot-{i}"),
            Gate::ToolResult,
            ContentHint::Code,
            source,
            &expected,
        );
    }
    m.finish("Scoped synthetic literals");
}

#[test]
fn review_references_with_literal_fallbacks_remain_protected() {
    let mut c = Coverage::default();
    for (i, source) in [
        r#"password: "{{ vault_db_password | default('Fixture!17') }}""#,
        r#"{"password":"{{ Fixture!17 }}"}"#,
        "DB_PASSWORD := $(shell echo Fixture!17)",
        "curl --user \"$USER:${PASS:-Fixture!17}\"",
        "db.password Fixture!17",
        "variable \"service_password\" {\n type = string\n default = \"Fixture!17\"\n}",
        "machine qa.invalid\n login user\n password Fixture!17\n",
        "val password: String? = System.getenv(\"PW\") ?: \"Fixture!17\"",
        "user, password = ctx.user, os.getenv('APP_PASSWORD', 'Fixture!17')",
        "db:\n  password: !!str Fixture!17 more\n  retry: true",
        "INSERT INTO users (password) VALUES ('Fixture!17');",
        "<input type='password' :value=\"password || 'Fixture!17'\">",
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("fallback-{i}"),
            Gate::UserPrompt,
            source,
            &["Fixture!17"],
        );
    }
    c.finish("Literal fallback coverage");
}

#[test]
fn review_contacts_keep_delimiters_and_neighboring_columns() {
    let mut m = Matrix::new();
    for (i, (text, tag, value)) in [
        (
            "mail='fixture@example.test'",
            "EMAIL",
            "fixture@example.test",
        ),
        (
            "email=fixture@example.test",
            "EMAIL",
            "fixture@example.test",
        ),
        (
            "Mail: 'qa'lab@example.test'",
            "EMAIL",
            "qa'lab@example.test",
        ),
        (
            "[**qa'lab@prüftest.example**]",
            "EMAIL",
            "qa'lab@prüftest.example",
        ),
        (
            "|field|qa=lab@example.test|next|",
            "EMAIL",
            "qa=lab@example.test",
        ),
        (
            "\u{1f9ea} Tel.: +43.1.55501234. 12 EUR",
            "TELEFON",
            "+43.1.55501234",
        ),
        (
            "Tel.: +49\t30\t5550192\t42 EUR",
            "TELEFON",
            "+49\t30\t5550192",
        ),
        (
            "IBAN DE89 3704\r\n  0044 0532 0130 00",
            "IBAN",
            "DE89 3704\r\n  0044 0532 0130 00",
        ),
        ("SVNR 1237 010180. 2025", "SVNR_AT", "1237 010180"),
        (
            "card 4242 4242 4242 4242    42 EUR",
            "KREDITKARTE",
            "4242 4242 4242 4242",
        ),
    ]
    .iter()
    .enumerate()
    {
        m.check(
            &format!("contact-{i}"),
            Gate::ToolResult,
            ContentHint::Code,
            text,
            &[(tag, value)],
        );
    }
    m.finish("Synthetic punctuation and column boundaries");
}

#[test]
fn review_people_and_addresses_keep_independent_fields() {
    let mut m = Matrix::new();
    for hint in HINTS {
        for (i, connector) in [", ", " und ", " & ", " and "].into_iter().enumerate() {
            let text =
                format!("CLAUDE.md\nKontakt: Tessa Fiktiv{connector}Zoë Fiktiv; Mail: {EMAIL}");
            m.check(
                &format!("people-{i}"),
                Gate::SystemPrompt,
                hint,
                &text,
                &[
                    ("PERSON", "Tessa Fiktiv"),
                    ("PERSON", "Zoë Fiktiv"),
                    ("EMAIL", EMAIL),
                ],
            );
        }
        let address = "Musterweg 14–16\r\n  12345 Teststadt";
        m.check(
            "address-lines",
            Gate::SystemPrompt,
            hint,
            &format!("Adresse: {address}\nKontakt: Tessa Fiktiv"),
            &[("ADRESSE", address), ("PERSON", "Tessa Fiktiv")],
        );
        m.check(
            "ui-siblings",
            Gate::ToolResult,
            hint,
            r#"[{"name":"Open File","kind":"ui_action"},{"kind":"contact","name":"Zoë Fiktiv"}]"#,
            &[("PERSON", "Zoë Fiktiv")],
        );
        m.check(
            "ui-with-person",
            Gate::ToolResult,
            hint,
            "kind: ui_action\nname: Tessa Fiktiv",
            &[("PERSON", "Tessa Fiktiv")],
        );
    }
    m.finish("Synthetic contacts and metadata");
}

#[test]
fn review_nested_and_escaped_data_retain_full_coverage() {
    let mut c = Coverage::default();
    for (i, text) in [
        "machine qa.invalid login guest password \"Fixture more!17\"",
        "machine qa.invalid\n  password \"Fixture more!17\"\n",
        "curl -uqa:'Fixture more!17' https://example.test/",
        "curl -s \\\n --user 'qa:Fixture more!17' https://example.test/",
        "credentials {\n  username 'qa'\n  password 'Fixture more!17'\n}",
        "variable \"default_password\" { default = \"Fixture more!17\" }",
        "defaults: &source |-\n  Fixture more!17\ndb:\n  password: *source",
        "defaults: !!str &source 'Fixture more!17'\ndb:\n  password: *source",
        "password: !!str &source 'Fixture more!17'\ndb:\n  password: *source",
        "db:\n  password: &source !!str |-\n    Fixture more!17\n  retry: 5",
        r#"{"heade\u0072s":[["Content-Type","text/plain"],["Authorization","Fixture more!17"]]}"#,
        r#"{"headers":[{"name":"Accept","value":"application/json"},["X-Api-Key","Fixture more!17"]]}"#,
        r#"{"db.password":"Fixture more!17"}"#,
        r#"{"Db:Password":"Fixture more!17"}"#,
        r#"{"env":[{"name":"APP_TOKEN","value":"Fixture more!17"}]}"#,
        "<property value='Fixture more!17' name='Db:Password'/>",
        "user, api_key, region := lookup(1,2), \"Fixture more!17\", \"qa\"",
        "user, password = ('qa', 'Fixture more!17')",
        "insert into t(usr,passwd) values ('a,b','Fixture more!17');",
        "login,password,role\r\nqa,\"Fixture more!17\",user\r\n",
    ].iter().enumerate() {
        c.check(&format!("extended-{i}"), Gate::ToolResult, text, &["Fixture more!17"]);
    }
    c.finish("Synthetic nested configuration and data formats");
}

#[test]
fn review_malformed_credential_data_fails_closed() {
    let stage1 = Stage1Detector::default();
    for (i, text) in [
        "INSERT INTO users (login,password) VALUES ('qa','Fixture!17",
        "INSERT INTO users (login,password) VALUES ('qa','Fixture!17',2);",
        "id,password,role\n1,ok,dev\n2,Fixture!17\n",
        "id,password,role\n1,\"Fixture!17,dev\n",
        "COPY users (id,password) FROM stdin;\n1\tFixture!17\tadmin\n\\.",
        "<password><![CDATA[Fixture!17",
        "password: !!str 'Fixture!17",
        "user, password = 'qa', 'Fixture!17",
        r#"{"headers":[["X-Api-Key","Fixture!17]]}"#,
    ]
    .iter()
    .enumerate()
    {
        let input = ScanInput::new(text, Gate::ToolResult);
        let err = stage1
            .detect(&input)
            .err()
            .unwrap_or_else(|| panic!("accepted malformed case {i}"));
        assert!(!format!("{err:?}").contains("Fixture!17"));
        assert_eq!(ShieldError::from(err).http_status(), 503);
    }
}

#[test]
fn review_mixed_grouping_never_exposes_the_last_digits() {
    let mut m = Matrix::new();
    for (i, (tag, value, tail)) in [
        ("TELEFON", "+49\t30\t555\t01\t92", ""),
        ("TELEFON", "+49\t30\t555\t01\t92", "\t42 EUR"),
        ("TELEFON", "+49 30 555 01 92", "    42 EUR"),
        ("KREDITKARTE", "4242 4242 4242  4242", ""),
        ("KREDITKARTE", "4242\t4242\t4242\t4242", "\t42 EUR"),
        ("KREDITKARTE", "4242  4242  4242  4242", "  42 EUR"),
        ("STEUER_ID", "86\t095\t742\t719", "\t42 EUR"),
        ("SVNR_AT", "1237  010180", "  42 EUR"),
    ]
    .into_iter()
    .enumerate()
    {
        let text = format!("// {value}{tail}");
        m.check(
            &format!("groups-{i}"),
            Gate::ToolResult,
            ContentHint::Code,
            &text,
            &[(tag, value)],
        );
    }
    m.finish("Mixed separators with and without adjacent amounts");
}
