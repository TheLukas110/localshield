//! Deterministic generated inputs. All data is synthetic. Use a fixed integer
//! sequence so failures can always be replayed by case number without logs.
use super::*;

struct Sequence(u64);

impl Sequence {
    fn index(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) as usize % n
    }

    fn pick<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.index(values.len())]
    }
}

#[test]
fn utf8_data_and_operators_around_provider_tokens_preserve_the_whole_token_or_fail_closed() {
    // Includes non-ASCII spaces, directional markers, escaped quotes,
    // combining marks, non-BMP letters, malformed calls and truncated fields.
    let mut seq = Sequence(0xa6f1_7e21);
    let atoms = [
        "a",
        "Ω",
        "ß",
        "\u{301}",
        "例",
        "名",
        "🧪",
        "🦖",
        "ä",
        "12",
        "17/06",
        "91",
        "A",
        "\0",
        "\n",
        "\r",
        "\r\n",
        " ",
        "\t",
        "\u{a0}",
        "\u{2009}",
        "\u{202f}",
        "\u{200b}",
        "\u{202e}",
        "\u{2069}",
        "\u{feff}",
        "\u{10ffff}",
        ":",
        "=",
        "==",
        "=>",
        "::",
        "?",
        "??=",
        "+=",
        "&&",
        "\\",
        "\\\\",
        "\\\"",
        "\"",
        "'",
        "`",
        "```",
        "r#\"",
        "\"#",
        "b'",
        "/*",
        "*/",
        "//",
        "///",
        "#",
        "@",
        ";",
        ",",
        "-",
        "/",
        "_",
        "%2F",
        ".",
        "!",
        "<",
        ">",
        "{",
        "}",
        "(",
        ")",
        "[",
        "]",
        "*",
        "$",
        "$(",
        "+",
        "let ",
        "const ",
        "pub ",
        "use ",
        "if ",
        "match ",
        "else ",
        ".unwrap_or(",
        "Some(",
        "Option<",
        "format!(\"",
        "format_args!(",
        "0x",
        "0b",
        "0o",
        "i32",
        "u8",
        "0000",
        "0123456789",
        "2024-02-29",
        "=>",
        ": ",
        "token",
        "SECRET",
        "APP_PASSWORD",
        "awsSecretAccessKey",
        "private_key",
        "key",
        "cred",
        "Authorization: ",
        "Bearer ",
        "data",
        "default",
        "password=",
        "user:",
        "\"token\":",
        r#""\u0070assword":"#,
        "://",
        "https:",
        "x86_64",
        "<API_KEY_1>",
        "<PERSON_9>",
    ];
    let mut checked = 0;
    let mut inferred = 0;
    let mut errors = 0;
    let mut rejected = BTreeMap::new();
    let stage1 = Stage1Detector::default();
    let ner = Stage2NerDetector::bundled().unwrap();
    const CASES: usize = 24576;
    for i in 0..CASES {
        let n = 1 + seq.index(64);
        let mut text = String::new();
        let slot = seq.index(n + 1);
        for p in 0..=n {
            if p == slot {
                text.push_str("\n// ");
                text.push_str(KEY);
                text.push('\n');
            }
            text.push_str(seq.pick(&atoms));
        }
        let start = text.find(KEY).unwrap();
        let input = ScanInput::new(&text, Gate::ALL[i % 5]).with_hint(HINTS[(i / 5) % 4]);
        match stage1.detect(&input) {
            Ok(found) => {
                validate_findings(&stage1, &input, &found).unwrap();
                assert!(
                    found
                        .windows(2)
                        .all(|p| p[0].span.end() <= p[1].span.start()),
                    "overlap {i}"
                );
                assert!(
                    found
                        .iter()
                        .any(|f| f.entity_type.category() == EntityCategory::Secret
                            && f.span.start() <= start
                            && f.span.end() >= start + KEY.len()),
                    "missing provider case {i}"
                );
                checked += 1;
            }
            Err(error) => {
                assert!(
                    !format!("{error} {error:?}").contains(KEY),
                    "plaintext error {i}"
                );
                let localshield_core::DetectorError::Failed { detector, reason } = &error else {
                    panic!("invalid failure mode {i}");
                };
                assert_eq!(detector, stage1.id());
                assert!(
                    matches!(
                        reason.as_ref(),
                        "unterminated credential assignment"
                            | "unterminated credential expression comment"
                            | "unterminated initializer comment"
                            | "invalid structured credential field"
                            | "invalid credential array"
                            | "invalid credential delimiter"
                            | "conflicting secret spans"
                    ),
                    "unexpected failure mode {i}"
                );
                *rejected.entry(reason.clone()).or_insert(0usize) += 1;
                assert_eq!(
                    ShieldError::from(error).http_status(),
                    503,
                    "fail-closed {i}"
                );
                errors += 1;
            }
        }
        if i % 16 == 0 {
            let findings = ner.detect(&input).unwrap();
            validate_findings(&ner, &input, &findings).unwrap();
            inferred += 1;
        }
        if i == 16383 {
            assert!(
                checked >= 13064,
                "original UTF-8 fragments: {checked} scanned, {rejected:?}"
            );
        }
    }
    assert_eq!(checked + errors, CASES);
    assert_eq!(inferred, CASES / 16);
    assert_eq!(rejected.values().sum::<usize>(), errors);
    assert!(
        checked >= 15000,
        "too few successful random scans ({checked})"
    );
    eprintln!(
        "Generated UTF-8 fragments: {} checks, 0 failures ({checked} scanned, {inferred} NER, {errors} fail-closed: {rejected:?})",
        checked + inferred + errors
    );
}

#[test]
fn independent_complete_source_fragments_survive_punctuation_noisy_comments_and_utf8() {
    let mut seq = Sequence(0xafe2_1435);
    let clean = [
        "let key = cache.get(&index);",
        "let password = std::env::var(\"EXAMPLE_PASSWORD\")?;",
        "let token = state.next_token();",
        "let authorization = format!(\"Bearer {}\", current);",
        "let token = raw.trim_end_matches([',', ';']);",
        "use serde::de::{self, Error};",
        "let mut bits = 0x0504010203;",
        "fn parse(key: Option<KeyOrIdx<'de>>) {}",
        "let id = vec![E::A, E::B];",
        "type Key = Option<&'static str>;",
        "const msg = `Authorization: Bearer ${current}`;",
        "const password = current ?? fallback;",
        "let token = current.unwrap_or_default();",
        "let value = [4, 8, 15, 16, 23, 42];",
        "let token = if enabled { current } else { read() };",
        "const token = new Credential(source);",
    ];
    let punctuation = [
        "#", "/", "?", "=", "+", "-", "::", "_", "()", ",", "@", "Ø", "λ", "🧪", "🦖", "漢", "ß",
        "\u{301}", "\u{202f}", "\u{200b}",
    ];
    let mut m = Matrix::new();
    for i in 0..2048 {
        let newline = seq.pick(&["\n", "\r\n"]);
        let mut code = String::new();
        for _ in 0..(1 + seq.index(5)) {
            code.push_str(seq.pick(&["", " ", "    ", "\t"]));
            code.push_str(seq.pick(&clean));
            code.push_str(" // ");
            for _ in 0..(1 + seq.index(12)) {
                code.push_str(seq.pick(&punctuation));
            }
            code.push_str(newline);
        }
        let gate = Gate::ALL[i % 5];
        let hint = HINTS[(i / 5) % 4];
        m.check(&format!("complete/{i}"), gate, hint, &code, &[]);
        let (tag, value) = [
            ("API_KEY", KEY),
            ("EMAIL", EMAIL),
            ("IBAN", IBAN),
            ("ENV_SECRET", "APP_PASSWORD=FixturePwd!42"),
            ("SVNR_AT", "1237010180"),
            ("KREDITKARTE", "4242424242424242"),
            ("TELEFON", "0504010203"),
            ("IP", "dead::beef"),
        ][i % 8];
        let data = format!("// {value}{newline}");
        // The same digits may already occur in a hex integer. Always check
        // the exact offset in the added comment and reject *any* other hit.
        let (mixed, at) = if seq.index(2) == 0 {
            (format!("{code}{data}"), code.len())
        } else {
            (format!("{data}{code}"), 0)
        };
        m.check_from(
            &format!("complete-neighbor/{i}"),
            gate,
            hint,
            &mixed,
            at,
            &[(tag, value)],
        );
    }
    m.finish("Randomized complete sources with and without adjacent data");
}

#[test]
fn nested_block_comments_cannot_separate_a_credential_from_its_value() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();
    for (i, comment) in [
        "/* outer /* nested */ end */",
        "/** /** two */ 🧪 */",
        "/* /* */ /* deeper /* inner */ */ */",
        "/*\n /* 相 */\n */",
        "/**/ /* /* nested */ */ /**/",
        "/* 🦀 */ /* λ */",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "let password COMMENT = VALUE;",
            "let client_secret COMMENT : &str = VALUE;",
            "let api_key: &str COMMENT = VALUE;",
            "let token = COMMENT VALUE;",
            "let APP_TOKEN: &str = COMMENT VALUE;",
            "req.set_password(COMMENT VALUE);",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("COMMENT", comment);
            let gate = Gate::ALL[(i + j) % 5];
            let id = format!("nested-comment/{i}/{j}");
            for (p, raw) in ["demo", "FixturePwd!42", KEY, ENTROPY].iter().enumerate() {
                c.check(
                    &format!("{id}/{p}"),
                    gate,
                    &code.replace("VALUE", &format!("\"{raw}\"")),
                    &[raw],
                );
            }
            for hint in HINTS {
                m.check(&id, gate, hint, &code.replace("VALUE", "current"), &[]);
                let protected = format!("{}\n// {KEY}", code.replace("VALUE", "current"));
                m.check(
                    &format!("provider/{id}"),
                    gate,
                    hint,
                    &protected,
                    &[("API_KEY", KEY)],
                );
            }
        }
    }
    c.finish("Credentials behind block comments");
    m.finish("Commented code and independent provider checks");
}

#[test]
fn repeated_stray_comment_terminators_preserve_neighbor_spans() {
    // Exercise the backwards search on a long damaged excerpt without a
    // machine-dependent timing assertion. No NER work is needed here.
    let detector = Stage1Detector::default();
    let start = std::time::Instant::now();
    for (i, fragment) in [" */ = ", " λ */ : ", "/*a*/ = "].iter().enumerate() {
        let text = format!(
            "{}\nlet password = \"FixturePwd42\";\n// {KEY}",
            fragment.repeat(4096)
        );
        let input = ScanInput::new(&text, Gate::ALL[i]).with_hint(ContentHint::Code);
        let found = detector.detect(&input).unwrap();
        validate_findings(&detector, &input, &found).unwrap();
        assert_eq!(found.len(), 2);
        for (f, secret) in found.iter().zip(["FixturePwd42", KEY]) {
            assert!(f.entity_type.category() == EntityCategory::Secret);
            assert!(text[f.span.start()..f.span.end()].contains(secret));
        }
    }
    eprintln!(
        "Damaged comment runs: 3 checks, 0 failures ({:?})",
        start.elapsed()
    );
}

#[test]
fn nested_comments_inside_an_expression_preserve_the_fallback_and_array_end() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();
    for (i, body) in [
        "/* outer /* nested */ end */",
        "/** /* */ ] */",
        "/* /* */ } ) ] */",
        "/* /* 文 */ ] \" */",
        "/* x /* y /* z */ */ 🧪 */",
    ]
    .iter()
    .enumerate()
    {
        let gate = Gate::ALL[i];
        for (j, code) in [
            "let password = current COMMENT .unwrap_or(VALUE);",
            "let token = env::var(\"APP_TOKEN\").ok() COMMENT .unwrap_or(VALUE);",
            "let secret = fallback(current, COMMENT VALUE);",
            "req.set_password(current COMMENT .unwrap_or(VALUE));",
        ]
        .iter()
        .enumerate()
        {
            let code = code.replace("COMMENT", body);
            for (p, value) in ["FixturePwd42", "xy", ENTROPY].iter().enumerate() {
                c.check(
                    &format!("expr-comment/{i}/{j}/{p}"),
                    gate,
                    &code.replace("VALUE", &format!("\"{value}\"")),
                    &[value],
                );
            }
        }
        let array = format!("[25, {body} 37, 49, 51]");
        c.check(
            &format!("array-comment/{i}"),
            gate,
            &format!("let password = {array};"),
            &[&array],
        );
        let text = format!("let token = current {body} .unwrap_or_default();");
        for hint in HINTS {
            m.check(&format!("dynamic-comment/{i}"), gate, hint, &text, &[]);
        }
    }
    c.finish("Inner comments before values and array delimiters");
    m.finish("Commented dynamic fallback");
}

#[test]
fn line_comments_end_at_the_newline_in_multi_line_fallbacks() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();
    for (i, operand) in [
        "current",
        "env::var(\"APP_TOKEN\").ok()",
        "cfg.token",
        "read()",
        "session.current()",
    ]
    .iter()
    .enumerate()
    {
        for (j, continuation) in [
            " // reason\n   ",
            "\t// λ\r\n  ",
            " // heading\n // note\n   ",
            " /* note */\n // comment\n    ",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("let password = {operand}{continuation}");
            let gate = Gate::ALL[i];
            for (p, suffix) in [
                ".unwrap_or(\"FixturePwd42\");",
                ".unwrap_or_else(|| \"FixturePwd42\".into());",
                ".or(Some(\"FixturePwd42\"));",
            ]
            .iter()
            .enumerate()
            {
                c.check(
                    &format!("line-comment/default/{i}/{j}/{p}"),
                    gate,
                    &format!("{code}{suffix}"),
                    &["FixturePwd42"],
                );
            }
            for (p, suffix) in [
                ".unwrap_or_default();",
                ".unwrap_or(other);",
                ";\nlet label = \"a public label\";",
                "let label = \"a public label\";",
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{code}{suffix}");
                for hint in HINTS {
                    m.check(
                        &format!("line-comment/clean/{i}/{j}/{p}"),
                        gate,
                        hint,
                        &text,
                        &[],
                    );
                }
            }
        }
    }
    c.finish("Multiline fallback after a line comment");
    m.finish("Comment boundaries and dynamic multiline continuations");
}
