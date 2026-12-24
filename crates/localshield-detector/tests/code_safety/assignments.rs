//! Synthetic developer syntax and look-alike secrets.
use super::*;

#[test]
fn rust_fields_destructuring_and_macro_expressions_are_local_to_their_value() {
    let mut m = Matrix::new();
    for (i, key) in [
        "semi_token",
        "type_token",
        "brace_token",
        "group_token",
        "shared_secret",
        "master_secret",
        "secret",
        "private_key",
        "preshared_key",
        "dec_key",
        "api_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, expression) in [
            "_",
            "ref value",
            "ref mut value",
            "ref foo_bar",
            "part",
            "other_field",
            "Some(input.parse()?)",
            "Some(node.value)",
            "Some(value.clone())",
            "Token![;](span)",
            "Token![,](span)",
            "Token![...](span)",
            "Token![...](sp)",
            "input.parse::<Token![;]>()?",
            "input.parse::<Token![,]>()?",
            "input.parse::<Token![=]>()?",
            "input.parse::<Token![<]>()?",
            "kw::whatever(sp)",
            "source.map(|idx| idx as u16)",
            "selected_entry_index.map(|id| id as u32)",
            "thing.as_ref().map(|value| &value.inner)",
            "aead::RecordOpeningKey::new(value)",
            "aead::RecordOpeningKey::new(\n        value,\n    )",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("    {key}: {expression},"),
                format!("    ///      {key}: {expression},"),
                format!("Self {{ {key}: {expression}, value: item }}"),
                format!("let Fields {{ {key}: {expression}, .. }} = self;"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("field-grammar/{i}/{j}/{p}"),
                    Gate::ALL[(p + i) % 5],
                    HINTS[(p + j) % 4],
                    code,
                    &[],
                );
            }
        }
        for (j, expression) in [
            "None",
            "Some(input.parse()?)",
            "Some(stream.next()?)",
            "Some(source.clone())",
            "input.parse::<Token![;]>()?",
            "Token![;](span)",
            "Token![,](span)",
        ]
        .into_iter()
        .enumerate()
        {
            for (p, prefix) in ["let ", "///         let ", "/// `let ", "//! - `let "]
                .into_iter()
                .enumerate()
            {
                let text = if prefix.contains('`') {
                    format!("{prefix}{key} = {expression}`\n")
                } else {
                    format!("{prefix}{key} = {expression};")
                };
                m.check(
                    &format!("macro-assignment/{i}/{j}/{p}"),
                    Gate::ToolResult,
                    HINTS[p],
                    &text,
                    &[],
                );
            }
        }
    }
    for (i, key) in [
        "eq_token",
        "semi_token",
        "colon_token",
        "brace_token",
        "type_token",
    ]
    .iter()
    .enumerate()
    {
        for (j, expr) in [
            "None",
            "Some(input.parse()?)",
            "Some(stream.next()?)",
            "Some(token)",
            "Some(token.clone())",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("        {key} = {expr};");
            m.check(
                &format!("parser-option/{i}/{j}"),
                Gate::ALL[i],
                HINTS[j % 4],
                &code,
                &[],
            );
        }
    }
    m.finish("Rust field, pattern and macro expressions");
}

#[test]
fn markdown_examples_and_documented_calls_end_before_their_neighbor() {
    let mut m = Matrix::new();
    for (i, code) in [
        "/// Used when parsing `key = \"value\"` syntax.",
        "/// Used when parsing `key = \"value\"` syntax.\n/// And `another = \"field\"`.",
        "//! - Create from a span — `let whatever_token = kw::whatever(sp)`",
        "//! - New: `let the_token = Token![...](sp)`",
        "/// `let field_token = input.parse::<Token![;]>()?`",
        "//   shared_secret = Extract(param, value)",
        "//   shared_secret = Decap(enc, skR)",
        "//   shared_secret = Encap(pkR, key_info)",
        "//   shared_secret = LabeledExpand(eae_prk, \"shared_secret\",\n//                                kem_context, Nsecret)",
        "//   session_secret = Derive(source, \"session_secret\", context)",
        "/// Examples: `key = \"small\"` and `key = \"v\"`.",
        "/// Example: `let key = builder::next_signing_key::<Credential>(ctx)?`.",
        "/// Example: `let password = std::env::var(\"DB_PASSWORD\")?`.",
        "/// `let token = request.headers.get(\"X-API-Key\")`",
        "let mut_token = input.parse::<Token![;]>()?;",
        "let colon_token = Some(input.parse()?);",
    ].iter().enumerate() {
        for (j,hint) in HINTS.into_iter().enumerate() {
            let gate=Gate::ALL[(i+j)%5];
            let adjacent = "APP_PASSWORD=FixturePwd!42";
            m.check(&format!("md/{i}/{j}"),gate,hint,code,&[]);
            m.check(&format!("md-after/{i}/{j}"),gate,hint,&format!("{code}\n{adjacent}"),&[("ENV_SECRET",adjacent)]);
            m.check(&format!("md-before/{i}/{j}"),gate,hint,&format!("{KEY}\n{code}"),&[("API_KEY",KEY)]);
        }
    }
    m.finish("Markdown, comments and adjacent secrets");
}

#[test]
fn payloads_which_look_like_syntax_still_have_full_secret_coverage() {
    let mut c = Coverage::default();
    for (i, template) in [
        "/// `password = \"@\"`",
        "/// `let token = \"@\"`",
        "/// `token = Some(\"@\")`",
        "// shared_secret = Extract(param, \"@\")",
        "// shared_secret = LabeledExpand(prk, \"@\", ctx)",
        "// shared_secret = \"@\"",
        "///     field_token: Some(\"@\"),",
        "    colon_token = Some(\"@\");",
        "    colon_token = \"@\";",
        "private_key: Some(\"@\"),\n    api_key: \"@\",",
        "APP_PASSWORD=Some(@)",
        "APP_TOKEN=None;@",
        "APP_SECRET=Token![;](@)",
        "APP_TOKEN=input.parse::<@>()?",
        "APP_PASSWORD=Extract(param,@)",
        "APP_SECRET=Derived(\"@\")",
        "APP_TOKEN=`@`",
        "APP_TOKEN=> @",
        "APP_PASSWORD== @",
        "export APP_PASSWORD=> @",
        "const api_key =\n    \"@\";",
        "let password: &str =\r\n   \"@\";",
        "password:\n    \"@\"",
        "{\"password\":\n \"@\"}",
        "{ \"token\" :\r\n\"@\" }",
        "let password = r#\"prefix\"@\"#;",
        "let password = r##\"a\"#@\"##;",
        "let password = br#\"@\"#;",
        "let token = b\"@\";",
        "let token = b'@';",
        "let password = Some(\n    \"@\",\n);",
        "let token = Some(r##\"prefix\"@\"##);",
        "const token = process.env.APPLICATION_TOKEN\n    ?? \"@\";",
        "const password = get_password()\n  || \"@\";",
        "password: [\"@\"]",
        "password: [ \"@\" ]",
        "{\"token\":[\"@\"]}",
        "{\"token\": {\"value\": \"@\"}}",
        "{\"password\": {\"literal\": \"@\"}}",
        "APP_TOKEN=\"prefix\"@",
        "APP_PASSWORD='prefix'@",
        "// token: \"@\" // public\nlet next = 9;",
        "field_token: \"@\",",
        "name: example\npassword: \"@\",",
        "let Authorization = \"@\";",
    ]
    .iter()
    .enumerate()
    {
        for (j, value) in ["FixturePwd!42", ENTROPY].iter().enumerate() {
            let text = template.replace('@', value);
            let protected = vec![*value; template.matches('@').count()];
            c.check(
                &format!("payload/{i}/{j}"),
                Gate::ALL[i % 5],
                &text,
                &protected,
            );
        }
    }
    c.finish("Multiline, literal, container and punctuation coverage");
}

#[test]
fn weak_syntax_indicators_cannot_waive_high_entropy_credentials() {
    let mut c = Coverage::default();
    for (i, name) in [
        "key",
        "credential",
        "password",
        "api_key",
        "secret",
        "token",
        "Authorization",
        "AWS_SECRET_ACCESS_KEY",
    ]
    .iter()
    .enumerate()
    {
        for (j, value) in [
            "aBcd0123::Efgh4567::Ijkl890",
            "aBcd0123.Efgh4567.Ijkl890",
            "aBcd0123(Efgh4567)Ijkl890",
            "aBcd0123!Efgh4567-Ijkl890()",
            "aBcd0123!Efgh4567-Ijkl890::suffix",
            "aBcd0123!Efgh4567-Ijkl890",
            "aBcd0123(Efgh4567_Ijkl890)",
            "ZbaGtoBfKjminuTzyeUDrswR",
            "aBcd0123_Efgh4567_Ijkl890",
            "aBcd0123-Efgh4567-Ijkl890",
        ]
        .into_iter()
        .enumerate()
        {
            for (k, shape) in ["@", "@,", "@;", "\"@\"", "'@'", "`@`"].iter().enumerate() {
                let text = format!("{name}: {}", shape.replace('@', value));
                c.check(
                    &format!("ambiguous-entropy/{i}/{j}/{k}"),
                    Gate::ALL[(i + j) % 5],
                    &text,
                    &[value],
                );
            }
        }
    }
    c.finish("High entropy values adjacent to syntax");
}

#[test]
fn malformed_raw_or_multiline_credentials_block() {
    let stage1 = Stage1Detector::default();
    let mut count = 0;
    for (i, text) in [
        "let token = r##\"FixturePwd\"#;",
        "let password = br#\"FixturePwd\";",
        "const api_key =\n \"FixturePwd",
        "{\"password\":\n\"FixturePwd}",
        "let token = Some(\n \"FixturePwd",
        "let token = r#\"x\"FixturePwd",
        "let secret = \"\"\"FixturePwd\"\"",
    ]
    .iter()
    .enumerate()
    {
        for gate in Gate::ALL {
            for hint in HINTS {
                let result = stage1.detect(&ScanInput::new(text, gate).with_hint(hint));
                let Err(err) = result else {
                    panic!("missing fail-closed error for malformed fixture {i} {gate}/{hint:?}")
                };
                assert!(!format!("{err:?} {err}").contains("FixturePwd"));
                assert_eq!(ShieldError::from(err).http_status(), 503);
                count += 1;
            }
        }
    }
    eprintln!("Malformed literal delimiters: {count} checks, 0 failures");
}

#[test]
fn work_for_nested_ambiguous_values_is_bounded_but_independent_fields_are_not_lost() {
    let stage1 = Stage1Detector::default();
    let code = "let key=input.next();".repeat(512);
    let ok = stage1
        .detect(&ScanInput::new(&code, Gate::ToolResult))
        .unwrap();
    assert!(ok.is_empty());
    let nested = format!("{}x{}", "key=foo(".repeat(128), ")".repeat(128));
    let err = stage1
        .detect(&ScanInput::new(&nested, Gate::ToolResult))
        .unwrap_err();
    assert_eq!(ShieldError::from(err).http_status(), 503);
}

#[test]
fn literal_numbers_are_protected_under_sensitive_json_keys_without_treating_indexes_as_passwords() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "userPassword",
        "access_token",
        "secret",
        "apiKey",
    ]
    .into_iter()
    .enumerate()
    {
        for (j, val) in ["142573", "-193142857", "67040", "1234"]
            .into_iter()
            .enumerate()
        {
            for (p, template) in [
                r#"{"KEY":V}"#,
                r#"{"KEY":V,"i":0}"#,
                r#"{"i":1,"KEY": V}"#,
                r#"{"KEY":[V]}"#,
                r#"{"KEY":{"value":V}}"#,
            ]
            .into_iter()
            .enumerate()
            {
                let text = template.replace("KEY", key).replace('V', val);
                c.check(&format!("number/{i}/{j}/{p}"), Gate::ALL[i], &text, &[val]);
            }
        }
        for (j, data) in [
            r#"{"KEY":[]}"#,
            r#"{"KEY":null}"#,
            r#"{"KEY":false}"#,
            r#"{"KEY":true}"#,
            r#"{"KEY":{"type":"number"}}"#,
            r#"{"KEY":[null,""]}"#,
            r#"{"key":1234,"index":0}"#,
        ]
        .iter()
        .enumerate()
        {
            let text = data.replace("KEY", key);
            m.check(
                &format!("numeric-type/{i}/{j}"),
                Gate::ALL[i],
                HINTS[j % 4],
                &text,
                &[],
            );
        }
    }
    m.finish("Empty or schema values");
    c.finish("Numeric JSON credentials");
}

#[test]
fn raw_compound_fields_distinguish_value_wrappers_from_schema_metadata() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "userPassword",
        "access_token",
        "secret",
        "apiKey",
        "privateKey",
    ]
    .into_iter()
    .enumerate()
    {
        for (j, shape) in [
            r#"{"KEY":{"type":"number","value":142573}}"#,
            r#"{"KEY":[null,"",142573]}"#,
            r#"{"KEY":[[142573]]}"#,
            r#"{"KEY":[{"label":"field","literal":"142573"}]}"#,
            r#"{"KEY":{"literal":[142573]}}"#,
            "{\n  \"KEY\": [\n    null,\n    \"142573\"\n  ]\n}",
            r#"{"KEY":"142573","description":"Optional text"}"#,
        ]
        .into_iter()
        .enumerate()
        {
            let text = shape.replace("KEY", key);
            c.check(
                &format!("compound-values/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                &text,
                &["142573"],
            );
        }
        for (j, shape) in [
            r#"{"KEY":[null,false,""]}"#,
            r#"{"KEY":{"type":"string","format":"password"}}"#,
            r#"{"KEY":{"type":"string","description":"Optional text"}}"#,
            r#"{"KEY":{"literal":""}}"#,
            r#"{"KEY":{"value":null}}"#,
            r#"{"KEY":[{"type":"string","required":true}]}"#,
            r#"{"KEY": [null, {"value":""}]}"#,
        ]
        .into_iter()
        .enumerate()
        {
            m.check(
                &format!("compound-schema/{i}/{j}"),
                Gate::ALL[i % 5],
                HINTS[j % 4],
                &shape.replace("KEY", key),
                &[],
            );
        }
    }
    m.finish("Empty compound fields and schema metadata");
    c.finish("Compound field literals");
}

#[test]
fn format_strings_enum_lookalikes_and_registry_syntax_cannot_hide_data() {
    let mut c = Coverage::default();
    for (i, (text, value)) in [
        (
            "enum Kind { Password = \"FixturePwd!42\", Basic = \"basic\" }",
            "FixturePwd!42",
        ),
        ("enum Kind { Token = \"FixturePwd!42\" }", "FixturePwd!42"),
        ("enum Kind { Hello = 0x10 }\nAPP_TOKEN=0x11,", "0x11"),
        ("// enum Kind { Token = 0x01,\nAPP_TOKEN=0x27,", "0x27"),
        ("let error = \"enum Kind {\";\nAPP_TOKEN=0x07,", "0x07"),
        (
            "const token = r\"SOFTWARE\\Example\\Fixture Studio\\Toolchains\\v9.0\";",
            "SOFTWARE\\Example\\Fixture Studio\\Toolchains\\v9.0",
        ),
        (
            "let key = r\"SOFTWARE\\Product\\aBcd0123!Efgh4567-Ijkl890\";",
            ENTROPY,
        ),
        (
            "let key = \"aBcd0123!Efgh4567-Ijkl890\".parse().expect(\"error\");",
            ENTROPY,
        ),
        (
            "let password = \"FixturePwd!42\".parse().expect(\"error\");",
            "FixturePwd!42",
        ),
        (
            "const KEY: &[u8] = b\"aBcd0123!Efgh4567-Ijkl890\\0\";",
            ENTROPY,
        ),
        ("let key = format!(\"aBcd0123!Efgh4567-Ijkl890\");", ENTROPY),
        (
            "let header = format!(\"Authorization: Bearer FixturePwd!42\");",
            "FixturePwd!42",
        ),
        (
            "write!(out, \"Authorization: Basic FixturePwd!42\\r\\n\");",
            "FixturePwd!42",
        ),
        ("Authorization: Bearer {token}", "{token}"),
        (
            "let header = format!(\"Authorization: Bearer {token}FixturePwd!42\");",
            "{token}FixturePwd!42",
        ),
        (
            "let header = format!(\"Authorization: Bearer FixturePwd!42{}\", suffix);",
            "FixturePwd!42",
        ),
        ("    session_token: [0xab; RESET_SIZE].into(),", "0xab"),
        ("    private_key: [0xf8; KEY_SIZE],", "0xf8"),
        ("let private_key = [0x1f; 32];", "0x1f"),
        (
            "    session_token: Some(\"FixturePwd!42\"),",
            "FixturePwd!42",
        ),
        ("let token = quote! { \"FixturePwd!42\" };", "FixturePwd!42"),
        ("APP_TOKEN=quote!{}", "quote!{}"),
        (
            "    private_key: \"x25519_generate_private_key\",",
            "x25519_generate_private_key",
        ),
        (
            "secret: \"1*<any CHAR except separators>\"",
            "1*<any CHAR except separators>",
        ),
        ("// token = <FixturePwd!42>", "<FixturePwd!42>"),
        (
            "let token = raw_value().unwrap_or(\"FixturePwd!42\");",
            "FixturePwd!42",
        ),
        ("pub type Token = \"FixturePwd!42\";", "FixturePwd!42"),
        (
            "pub const TOKEN: &str = \"FixturePwd!42\";",
            "FixturePwd!42",
        ),
        (
            "pub const SESSION_SECRET: &'static str = \"ExampleToken\";",
            "ExampleToken",
        ),
        ("APP_PASSWORD=[0;0]", "[0;0]"),
    ]
    .into_iter()
    .enumerate()
    {
        c.check(
            &format!("context-data/{i}"),
            Gate::ALL[i % 5],
            text,
            &[value],
        );
    }
    c.finish("Credentials that resemble metadata or formatting placeholders");
}

#[test]
fn punctuation_does_not_turn_standalone_data_into_type_grammar() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "APP_TOKEN",
        "apiKey",
        "DATABASE_URL",
        "secret",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, val) in [
            "ExamplePwd42",
            "TEST_42",
            "ServicePassword",
            "LongPassword",
            "Synthetic",
            "FixtureToken",
            "ABCDEF",
            "TestKey42",
            "B1C2",
            "Abc-Def",
            "example",
            "k5L90Q",
        ]
        .iter()
        .enumerate()
        {
            for (p, tail) in ["", ",", ";", "}", ")"].iter().enumerate() {
                for (q, prefix) in ["", "// ", "# ", "Notes: ", "- "].iter().enumerate() {
                    let text = format!("{prefix}{key}: {val}{tail}");
                    c.check(
                        &format!("punctuation-data/{i}/{j}/{p}/{q}"),
                        Gate::ALL[(p + q) % 5],
                        &text,
                        &[val],
                    );
                }
            }
        }
    }
    for (i, key) in [
        "key",
        "credential",
        "password",
        "api_key",
        "secret",
        "token",
        "Authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, val) in [
            ENTROPY,
            "aBcd0123!Efgh4567-Ijkl890::suffix()",
            "aBcd0123!Efgh4567-Ijkl890()",
            "aBcd0123.Efgh4567.Ijkl890",
            "aBcd0123::Efgh4567::Ijkl890",
        ]
        .into_iter()
        .enumerate()
        {
            for (k, shape) in [
                "K=V",
                "K: V",
                "K=V;",
                "K = V;",
                "K: V,",
                "// K=V",
                "    K: V,",
                "# K=V",
            ]
            .iter()
            .enumerate()
            {
                let text = shape.replace('K', key).replace('V', val);
                c.check(
                    &format!("raw-assignment/{i}/{j}/{k}"),
                    Gate::ALL[i % 5],
                    &text,
                    &[val],
                );
            }
        }
    }
    c.finish("Standalone credential punctuation");
}

#[test]
fn explicit_indirection_keeps_fallbacks_and_quoted_data_separate() {
    let mut m = Matrix::new();
    for (i, text) in [
        "export APP_PASSWORD=$OTHER_PASSWORD",
        "export APP_PASSWORD=${other_password}",
        "export APP_PASSWORD=\"${other_password}\"",
        "export APP_PASSWORD=\"$other_password\"",
        "#!/bin/sh\nexport APP_PASSWORD=$name",
        "# ! syntax\nexport APP_PASSWORD=${name}",
        "let x = LibraryKey::from_value(left, right);",
        "let key = builder::next_signing_key::<Credential>(ctx)?;",
        "let token = Some(row.value);",
    ]
    .iter()
    .enumerate()
    {
        m.check(
            &format!("reference/{i}"),
            Gate::ALL[i % 5],
            HINTS[i % 4],
            text,
            &[],
        );
    }
    m.finish("Explicit references");
}

#[test]
fn assignments_in_logs_strings_patches_and_comments_retain_short_literals() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "userPassword",
        "access_token",
        "secret",
        "apiKey",
        "clientSecret",
        "database_url",
        "api-key",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("Info: ", ""),
            ("configuration: ", ""),
            ("Example: ", "."),
            ("🧪 example ", ""),
            ("// ", ""),
            ("/* ", " */"),
            ("/// ", ""),
            ("    # ", ""),
            ("  - ", ""),
            ("+", ""),
            ("-", ""),
            ("GET /?", "&page=1"),
            ("let sample = \"", "\";"),
            ("const sample = '", "';"),
            ("let sample = r#\"", "\"#;"),
            ("text: `", "`"),
            ("/// `", "`"),
            ("String field = \"", "\";"),
            ("<!-- ", " -->"),
            ("tool(output=\"", "\")"),
            ("x=1; ", ""),
            ("🔎 ", ""),
            ("set ", ""),
        ]
        .into_iter()
        .enumerate()
        {
            for (p, value) in [
                "FixturePwd!42",
                "Fixture#20",
                "Fixture*3",
                "synthetic!",
                "Fixture=XYZ",
                "f+4@x",
            ]
            .into_iter()
            .enumerate()
            {
                let text = format!("{before}{key}={value}{after}");
                c.check(
                    &format!("embedded-credential/{i}/{j}/{p}"),
                    Gate::ALL[(p + j) % 5],
                    &text,
                    &[value],
                );
            }
        }
    }
    c.finish("Short credentials in strings, comments and logs");
}

#[test]
fn one_way_actions_have_full_values_for_multiword_and_repeated_secrets() {
    let mut c = Coverage::default();
    for (i, value) in [
        "short phrase",
        "Fixture secret value",
        "two\tparts",
        "two 👩‍💻 parts",
        "first second third",
        "two spaces  here",
        "a b c d",
    ]
    .iter()
    .enumerate()
    {
        for (j, key) in [
            "API_KEY",
            "APP_PASSWORD",
            "APP_TOKEN",
            "DATABASE_URL",
            "CLIENT_SECRET",
        ]
        .iter()
        .enumerate()
        {
            for (p, suffix) in ["", "\n", "\r\n", "   # comment", " \t# comment\nOTHER=1"]
                .iter()
                .enumerate()
            {
                let text = format!("{key}={value}{suffix}");
                c.check(
                    &format!("multiword/{i}/{j}/{p}"),
                    Gate::ALL[j],
                    &text,
                    &[value],
                );
            }
        }
    }
    for (i, value) in [
        "x",
        "z2",
        "4444",
        "999999",
        "AA",
        "aaaa",
        "11111111",
        "test",
        "0",
        "00000000000000000000",
    ]
    .iter()
    .enumerate()
    {
        for (j, key) in [
            "password",
            "token",
            "secret",
            "api_key",
            "private_key",
            "client_secret",
        ]
        .iter()
        .enumerate()
        {
            for (p, text) in [
                format!("let {key} = \"{value}\";"),
                format!("{{\"{key}\":\"{value}\"}}"),
                format!("const {key} = \"{value}\";"),
                format!("{{ {key}: \"{value}\" }}"),
                format!("let {key} = Some(\"{value}\");"),
                format!("const {key}: &str = \"{value}\";"),
            ]
            .iter()
            .enumerate()
            {
                c.check(
                    &format!("repeat/{i}/{j}/{p}"),
                    Gate::ALL[i % 5],
                    text,
                    &[value],
                );
            }
        }
    }
    c.finish("Complete multiword and repeated values");
}

#[test]
fn code_operators_flag_tests_and_dynamic_references_are_not_embedded_passwords() {
    let mut m = Matrix::new();
    for (i, code) in [
        "if (password === other.password) { return; }",
        "if password != old_password: return False",
        "if (state.token==expected) send(req);",
        "if (secret!=configured) return;",
        "let is_token = !items.is_empty();",
        "let has_password = !user.password.is_empty();",
        "let api_key = input.api_key.unwrap_or_default();",
        "let token = state.next_token();",
        "options.password = config.password;",
        "return {token: state.current_token, secret: config.secret};",
        "fn parse(password: &str, token: Token) {",
        "let opts = Params { password: user.password.clone(), token: None };",
        "if key == 'token' { println!(\"field\"); }",
        "let url = format!(\"/v1?token={token}&page={page}\");",
        "format!(\"user={user}&password={password}\")",
        "const uri = `/v1?token=${accessToken}&page=2`;",
        "const url = `/v1?apiKey=${config.apiKey}`;",
        "const header = `Authorization: Bearer ${token}`;",
        "let msg = format!(\"token={}\", current);",
        "let msg = format!(\"password={value}\");",
        "let msg = format!(\"auth_token={:?}\", mode);",
        "const log = `password=${config.password}`;",
        "let label = \"password=\";",
        "let snippet = \"?password=&token=\";",
        "let label = 'token=';",
        "req.headers().get(\"X-API-Key\");",
        "fn fetch(key: impl AsRef<str>) -> Option<Token> {",
        "fn f(input: Token, secret: Secret) -> Result<(), E> {",
        "match field { Field::Token => Some(token), _ => None }",
        "const hasPassword = user.password !== undefined;",
        "const isSecret = entry.kind === 'secret';",
        "let error = Error::MissingPassword;",
        "if token.is_empty() { return Err(error); }",
        "pub fn load_secret(secret: impl Into<ClientSecret>) -> ClientSecret { secret.into() }",
        "if (hasPassword && password.length < 8) displayHelp();",
        "int check_password(const char *password);",
        "if (!password || password[0] == 0) return false;",
    ]
    .iter()
    .enumerate()
    {
        for (j, hint) in HINTS.into_iter().enumerate() {
            m.check(
                &format!("dynamic/{i}/{j}"),
                Gate::ALL[i % 5],
                hint,
                code,
                &[],
            );
            let data = format!("{code}\n// password=FixturePwd!42");
            m.check(
                &format!("dynamic-data/{i}/{j}"),
                Gate::ALL[i % 5],
                hint,
                &data,
                &[("ENV_SECRET", "password=FixturePwd!42")],
            );
        }
    }
    m.finish("Operators, dynamic references and format-only labels");
}

#[test]
fn partial_or_non_code_interpolations_do_not_create_blind_spots() {
    let mut c = Coverage::default();
    for (i, (text, value)) in [
        ("POST /?password={token}&x=3", "{token}"),
        (
            "https://example.test/?apiKey=${accessToken}",
            "${accessToken}",
        ),
        (
            "const url = `/v1?token=${value}FixturePwd!42`;",
            "${value}FixturePwd!42",
        ),
        (
            "const url = `/v1?secret=FixturePwd!42${value}`;",
            "FixturePwd!42${value}",
        ),
        (
            "let u = format!(\"?password={}FixturePwd!42\", value);",
            "{}FixturePwd!42",
        ),
        (
            "let u = format!(\"?token=FixturePwd!42{}\");",
            "FixturePwd!42{}",
        ),
        (
            "const log = `password=${token || 'FixturePwd!42'}`;",
            "FixturePwd!42",
        ),
        (
            "const h = `Authorization: Bearer ${token || 'FixturePwd!42'}`;",
            "FixturePwd!42",
        ),
        ("password=${name:-FixturePwd!42}", "FixturePwd!42"),
        ("// password={token}", "{token}"),
        ("password=FixturePwd!42", "FixturePwd!42"),
        ("password=FixturePwd!42 # comment", "FixturePwd!42"),
    ]
    .into_iter()
    .enumerate()
    {
        c.check(
            &format!("format-data/{i}"),
            Gate::ALL[i % 5],
            text,
            &[value],
        );
    }
    c.finish("Ambiguous interpolation and fallback coverage");
}

#[test]
fn sensitive_arrays_are_fully_covered_when_they_are_not_empty_buffers() {
    let mut c = Coverage::default();
    for (i, code) in [
        "let private_key = VALUE;",
        "const PASSWORD: [u8; 16] = VALUE;",
        "    session_token: VALUE,",
        "let mut private_key = VALUE;",
        "let mut token = VALUE;",
        "    secret: VALUE.into(),",
    ]
    .iter()
    .enumerate()
    {
        for (j, value) in [
            "[0xab; 16]",
            "[42u8; 32]",
            "[1, 2, 3, 4]",
            "[0x12, 0x34, 0xab, 0xcd]",
        ]
        .iter()
        .enumerate()
        {
            c.check(
                &format!("sensitive-array/{i}/{j}"),
                Gate::ALL[i % 5],
                &code.replace("VALUE", value),
                &[value],
            );
        }
    }
    c.finish("Whole numeric credential arrays");
}

#[test]
fn short_plain_credentials_inside_strings_logs_and_diff_lines_are_still_data() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "userPassword",
        "session_token",
        "secret",
        "apiKey",
        "clientSecret",
        "api-key",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("Info: ", ""),
            ("configuration: ", ""),
            ("// ", ""),
            ("# ", ""),
            ("  - ", ""),
            ("+", ""),
            ("-", ""),
            ("GET /?", "&page=1"),
            ("let line = \"", "\";"),
            ("const line = '", "';"),
            ("text: `", "`"),
            ("String field = \"", "\";"),
            ("tool(output=\"", "\")"),
            ("x=1; ", ""),
            ("📋 ", ""),
            ("set ", ""),
        ]
        .into_iter()
        .enumerate()
        {
            for (p, value) in ["demo", "abc", "00", "1234", "Fixture123", "q", "a-b", "a_b"]
                .iter()
                .enumerate()
            {
                let text = format!("{before}{key}={value}{after}");
                c.check(
                    &format!("plain/{i}/{j}/{p}"),
                    Gate::ALL[(p + j) % 5],
                    &text,
                    &[value],
                );
            }
        }
    }
    c.finish("Short opaque values inside data");
}

#[test]
fn enum_and_buffer_exceptions_require_the_full_source_context() {
    let mut c = Coverage::default();
    for (i, (text, value)) in [
        ("config! {\n    SESSION_TOKEN=0x01,\n}", "0x01"),
        (
            "config! {\n    MODE = true,\n    APP_TOKEN = 1234,\n}",
            "1234",
        ),
        (
            "config! {\n    MODE = 1,\n    APP_TOKEN = \"FixturePwd!42\",\n}",
            "FixturePwd!42",
        ),
        ("// tags! { PING = 0x01,\nSESSION_TOKEN=0x03,", "0x03"),
        (
            "let mut token = [42u8; 32];\nzeroize::zeroize_bytes(&mut other);",
            "[42u8; 32]",
        ),
        (
            "let mut token = [3u8; 32];\n// zeroize::zeroize_bytes(&mut token);",
            "[3u8; 32]",
        ),
        ("APP_TOKEN=[0;32]", "[0;32]"),
        ("let token = [0; 32];", "[0; 32]"),
        ("let mut token = [0, 0, 1, 0];", "[0, 0, 1, 0]"),
        (
            "let mut token = [0xab; 32];\nconsume(&token);\nzeroize::zeroize_bytes(&mut token);",
            "[0xab; 32]",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        c.check(&format!("array-data/{i}"), Gate::ALL[i % 5], text, &[value]);
    }
    c.finish("Numeric enum and buffer lookalikes");
}
