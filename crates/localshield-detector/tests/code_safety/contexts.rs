//! Synthetic look-alike data in embedded source, patches and logs.
use super::*;

#[test]
fn spaced_data_assignments_remain_protected_in_logs_patches_and_code_strings() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "userPassword",
        "access_token",
        "secret",
        "clientSecret",
        "api-key",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("INFO ", ""),
            ("Configuration: ", ""),
            ("  - ", ""),
            ("+", ""),
            ("-", ""),
            ("let message = \"", "\";"),
            ("const example = '", "';"),
            ("x=1; ", ""),
            ("📋 ", ""),
            ("set ", ""),
            ("// ", ""),
            ("/* ", " */"),
            ("    # ", ""),
            ("tool(output=\"", "\")"),
            ("text: `", "`"),
            ("<!-- ", " -->"),
        ]
        .into_iter()
        .enumerate()
        {
            for (p, gap) in [" = ", "= ", " =", "\t=\t"].iter().enumerate() {
                for (v, value) in ["FixturePwd!42", "abc", "00", "a-b", "a_b"]
                    .iter()
                    .enumerate()
                {
                    let text = format!("{before}{key}{gap}{value}{after}");
                    c.check(
                        &format!("spaced/{i}/{j}/{p}/{v}"),
                        Gate::ALL[(p + v) % 5],
                        &text,
                        &[value],
                    );
                }
            }
        }
    }
    c.finish("Indented and embedded data assignments");
}

#[test]
fn padding_and_braces_are_not_blanket_exemptions_for_secret_values() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "secret",
        "session_token",
        "clientSecret",
        "apiKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "let K = \"@\";",
            "let K = Some(\"@\");",
            "this.K = \"@\";",
            "const opts = {K: \"@\"};",
            "var K = \"@\";",
            "K: {@}",
            "K: { @ }",
            "K: {value: \"@\"}",
            "K: {literal: \"@\"}",
            "K: {data: \"@\"}",
            "K: {raw: \"@\"}",
            "K: {other: 3, value: \"@\"}",
            "{\"K\":{\"data\":\"@\"}}",
            "{\"K\":{\"raw\":\"@\"}}",
            "{\"K\":[{\"data\":[{\"value\":\"@\"}]}]}",
            "{\"K\":{\"bytes\":[\"@\"]}}",
        ]
        .into_iter()
        .enumerate()
        {
            for (p, val) in [
                "FixturePwd!42",
                "aaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbb",
                "abc",
            ]
            .iter()
            .enumerate()
            {
                let text = template.replace('K', key).replace('@', val);
                c.check(
                    &format!("brace-data/{i}/{j}/{p}"),
                    Gate::ALL[(i + j) % 5],
                    &text,
                    &[val],
                );
            }
        }
    }
    c.finish("Opaque data and values in object wrappers");
}

#[test]
fn format_macros_must_protect_the_literal_bound_to_a_credential_placeholder() {
    let mut c = Coverage::default();
    for (i, mac) in [
        "format!",
        "format_args!",
        "print!",
        "println!",
        "debug!",
        "trace!",
        "info!",
        "warn!",
        "error!",
    ]
    .iter()
    .enumerate()
    {
        for (j, key) in [
            "token=",
            "access_token=",
            "password=",
            "Authorization: Bearer ",
            "?password=",
        ]
        .iter()
        .enumerate()
        {
            for (k, body) in [
                r#""K{}", "@""#,
                r#""K{:?}", "@""#,
                r#""K{0}", "@""#,
                r#""K{val}", val = "@""#,
                r#""id={} K{}", user, "@""#,
                r#""K{1}", user, "@""#,
                r#""K{}", config.current().unwrap_or("@")"#,
                "\"K{}\",\n    \"@\"",
                r#""K{}&page={}", "@", page"#,
            ]
            .into_iter()
            .enumerate()
            {
                let text = format!("{mac}({body});")
                    .replace('K', key)
                    .replace('@', "FixturePwd!42");
                c.check(
                    &format!("macro-data/{i}/{j}/{k}"),
                    Gate::ALL[(i + j + k) % 5],
                    &text,
                    &["FixturePwd!42"],
                );
            }
        }
    }
    c.finish("String literals passed to formatting macros");
}

#[test]
fn symbolic_format_arguments_and_unrelated_text_are_not_credentials() {
    let mut m = Matrix::new();
    for (i, mac) in [
        "format!",
        "format_args!",
        "print!",
        "println!",
        "debug!",
        "trace!",
        "info!",
        "warn!",
        "error!",
    ]
    .iter()
    .enumerate()
    {
        for (j, body) in [
            r#""token={}", current"#,
            r#""token={:?}", current"#,
            r#""token={0}", state.token"#,
            r#""password={val}", val = ctx.password"#,
            r#""id={} token={}", user, current"#,
            r#""token={1}", "other", current"#,
            r#""token={} id={}", current, "other""#,
            r#""token={value} id={}", "other""#,
            r#""token={value}""#,
            r#""password={}", lookup() "#,
            r#""registering source with poll: token={:?}, interests={:?}", token, interests"#,
            r#""Authorization: Bearer {value}""#,
            r#""Authorization: Bearer {}\r\n", current"#,
            r#""/v2?token={token}&page={page}""#,
            r#""password={:?}, id={}", current, "not a credential""#,
        ]
        .into_iter()
        .enumerate()
        {
            let code = format!("{mac}({body});");
            let id = format!("macro/{i}/{j}");
            for hint in HINTS {
                m.check(&id, Gate::ALL[(i + j) % 5], hint, &code, &[]);
                let data = format!("{code}\n// password=FixturePwd!42");
                m.check(
                    &format!("{id}/neighbor"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &data,
                    &[("ENV_SECRET", "password=FixturePwd!42")],
                );
            }
        }
    }
    m.finish("Symbolic format arguments");
}

#[test]
fn sql_bind_parameters_and_column_references_do_not_disable_literal_value_checks() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "access_token",
        "secret",
        "clientSecret",
        "apiKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, prefix) in [
            "UPDATE users SET ",
            "update customers set ",
            "SELECT * FROM users WHERE ",
            "update a set v=1, ",
            "where ",
            "AND ",
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in [
                "?",
                "?1",
                "$1",
                ":param",
                "@name",
                "%s",
                "excluded.password",
                "users.current_password",
                "u.current_secret",
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{prefix}{key} = {value} WHERE id = $2;");
                for hint in HINTS {
                    m.check(
                        &format!("sql/{i}/{j}/{p}"),
                        Gate::ALL[(p + j) % 5],
                        hint,
                        &text,
                        &[],
                    );
                }
            }
            for (p, value) in [
                "FixturePwd!42",
                "$1",
                "?",
                "excluded.password",
                ":param",
                "@name",
                "%s",
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{prefix}{key} = '{value}' WHERE id = $2;");
                c.check(
                    &format!("sql-data/{i}/{j}/{p}"),
                    Gate::ALL[(p + j) % 5],
                    &text,
                    &[value],
                );
            }
        }
        for (j, value) in [
            "?",
            "?1",
            "$1",
            ":param",
            "@name",
            "%s",
            "excluded.password",
            "users.current_password",
        ]
        .iter()
        .enumerate()
        {
            let text = format!("Info: {key} = {value}");
            c.check(
                &format!("opaque-sql/{i}/{j}"),
                Gate::ALL[j % 5],
                &text,
                &[value],
            );
        }
    }
    c.finish("SQL data controls");
    m.finish("SQL references");
}

#[test]
fn macro_shaped_data_and_explicit_literal_arguments_are_still_protected() {
    let mut c = Coverage::default();
    for (i, (text, secret)) in [
        ("format!(\"password={}\", 142573);", "142573"),
        ("format!(\"password={value}\", value = 142573);", "142573"),
        (
            "format!(\"password={}\", r#\"FixturePwd!42\"#);",
            "FixturePwd!42",
        ),
        (
            "format!(\"password={}\", String::from(\"FixturePwd!42\"));",
            "FixturePwd!42",
        ),
        (
            "write!(out, \"password={}\", \"FixturePwd!42\");",
            "FixturePwd!42",
        ),
        (
            "writeln!(out, \"password={}\", \"FixturePwd!42\");",
            "FixturePwd!42",
        ),
        (
            "println!(\"password={0} id=42\", \"FixturePwd!42\");",
            "FixturePwd!42",
        ),
        (
            "log::warn!(\"password={0}\", \"FixturePwd!42\");",
            "FixturePwd!42",
        ),
        ("let line = \"password={token}\";", "{token}"),
        ("// password={token}", "{token}"),
        ("mimicformat!(\"password={value}\");", "{value}"),
        ("format!(\"password={token}tail\");", "{token}tail"),
        ("format!(\"password=prefix{token}\");", "prefix{token}"),
        ("format!(\"password={{token}}\");", "{{token}}"),
    ]
    .into_iter()
    .enumerate()
    {
        c.check(
            &format!("format-controls/{i}"),
            Gate::ALL[i % 5],
            text,
            &[secret],
        );
    }
    c.finish("Macros and look-alike data");
}

#[test]
fn rust_type_parameters_multiline_logs_and_zeroed_buffers_are_source_syntax() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["Token", "Secret", "Password", "ApiKey"].iter().enumerate() {
        for (j, prefix) in [
            "    Input: Stream<",
            "    Input: Clone + Stream<",
            "where T: Debug + crate::Stream<",
        ]
        .iter()
        .enumerate()
        {
            for (p, suffix) in [
                ">,",
                "> + Clone,",
                "> + Clone + Debug,",
                "> + Sync + 'static,",
            ]
            .iter()
            .enumerate()
            {
                let code = format!("{prefix}{key} = u8{suffix}");
                for hint in HINTS {
                    m.check(
                        &format!("generic/{i}/{j}/{p}"),
                        Gate::ALL[(p + i) % 5],
                        hint,
                        &code,
                        &[],
                    );
                }
                let data = format!("{prefix}{key} = \"FixturePwd!42\"{suffix}");
                c.check(
                    &format!("generic-value/{i}/{j}/{p}"),
                    Gate::ALL[(p + i) % 5],
                    &data,
                    &["FixturePwd!42"],
                );
            }
        }
        for (j, template) in [
            "//! let guard: feature_flags::K = feature_flags::init();",
            "let item: crate::enums::K = crate::enums::init();",
            "let item: crate::enums::K = Self::initialize();",
            "let item: crate::enums::K = core::mem::take(value);",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace('K', key);
            for hint in HINTS {
                m.check(
                    &format!("qualified-let/{i}/{j}"),
                    Gate::ALL[j],
                    hint,
                    &code,
                    &[],
                );
            }
        }
    }
    for (i, mac) in [
        "trace!",
        "format!",
        "println!",
        "log::debug!",
        "tracing::info!",
    ]
    .iter()
    .enumerate()
    {
        for (j, newline) in ["\r\n", "\n"].iter().enumerate() {
            for (p, (body, args)) in [
                (
                    "new request: token={:?}, status={:?}",
                    "state.token, status",
                ),
                ("failed to load private key: {err}", ""),
                ("user={:?} password={}", "u, value"),
                ("Authorization: Bearer {}", "current"),
                ("token={}", "value"),
            ]
            .iter()
            .enumerate()
            {
                let code = format!("{mac}({newline}    \"{body}\",{newline}    {args}{newline});");
                for hint in HINTS {
                    m.check(
                        &format!("multiline/{i}/{j}/{p}"),
                        Gate::ALL[p],
                        hint,
                        &code,
                        &[],
                    );
                }
            }
            let data = format!(
                "{mac}({newline}    \"new request: token={{:?}}, status={{:?}}\",{newline}    \"FixturePwd!42\", status{newline});"
            );
            c.check(
                &format!("multiline-value/{i}/{j}"),
                Gate::ALL[i],
                &data,
                &["FixturePwd!42"],
            );
        }
    }
    for (i, code) in [
        "let mut key = Self {\n    rd_key: [0; 4 * (MAX_ROUNDS + 1)],\n};",
        "let mut buf = Buffer {\n    rd_key: [0u32; 4 * (MAX_ROUNDS + 1)],\n};",
        "let zeros: SharedSecret = [0; SHARED_SECRET_LEN];",
        "let mut scratch: SharedSecret = [0; SHARED_SECRET_LEN];",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(&format!("scratch/{i}"), Gate::ALL[i], hint, code, &[]);
        }
    }
    c.finish("Multiline logs and generic arguments with literal data");
    m.finish("Type parameters, multiline macros, zeroed buffers");
}

#[test]
fn numeric_literals_and_nested_array_values_get_full_secret_coverage() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "clientSecret",
        "access_token",
        "private_key",
        "apiKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "const K = V;",
            "let K = V;",
            "K: V,",
            "const opts = { K: V };",
            "options.K = V;",
            "let K: uint = V;",
            "config[\"K\"] = V;",
        ]
        .iter()
        .enumerate()
        {
            for (p, val) in [
                "142573",
                "31337",
                "9876543210",
                "[1, [2, 3], 4, 5]",
                "[[1, 2], [3, 4]]",
                "[b'A'; 32 * 1024]",
                "[0x42, 0x11, 0x22]",
                "[7u8; 32]",
                "[1, \"]\", 2]",
            ]
            .iter()
            .enumerate()
            {
                let data = template.replace('K', key).replace('V', val);
                c.check(
                    &format!("numeric-literal/{i}/{j}/{p}"),
                    Gate::ALL[(p + i + j) % 5],
                    &data,
                    &[val],
                );
            }
        }
    }
    c.finish("Numeric and nested source literals");
}

#[test]
fn malformed_nested_arrays_fail_closed_without_exposing_the_value() {
    let d = Stage1Detector::default();
    let mut count = 0;
    for (i, bad) in [
        "let password = [1, [2, 3];",
        "let access_token = [[1, 2], [3, 4];",
        "let password = [1, \"unclosed, 2];",
        "let apiKey = [b'F'; 16;",
        "let apiKey = [2, [1, 2), 3];",
    ]
    .iter()
    .enumerate()
    {
        for gate in Gate::ALL {
            for hint in HINTS {
                let result = d.detect(&ScanInput::new(bad, gate).with_hint(hint));
                let Err(error) = result else {
                    panic!("missing array failure at {i}/{gate}/{hint:?}");
                };
                assert!(!format!("{error} {error:?}").contains("unclosed"));
                assert_eq!(ShieldError::from(error).http_status(), 503);
                count += 1;
            }
        }
    }
    eprintln!("Malformed nested array syntax: {count} checks, 0 failures");
}

#[test]
fn multiline_blocks_do_not_hide_fallback_literals_or_treat_parser_arms_as_data() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "colon_token",
        "semi_token",
        "access_token",
        "password",
        "secret",
        "apiKey",
    ]
    .iter()
    .enumerate()
    {
        for (j,template) in [
            "    KEY: {\n        if input.peek(Token![:]) {\n            has_colon = true;\n            Some(input.parse()?)\n        } else {\n            has_colon = false;\n            None\n        }\n    },",
            "    KEY: {\n        let t = parser.read()?;\n        Some(t)\n    },",
            "let KEY = {\n    let t = env::var(\"APP_TOKEN\")?;\n    t\n};",
            "    KEY: {\n        match input.read() {\n            Some(t) => t,\n            None => Default::default(),\n        }\n    },",
            "    KEY: { input.parse()? },",
            "    KEY: {\n        current.clone()\n    },",
        ].iter().enumerate() {
            let code=template.replace("KEY",key);
            for hint in HINTS {
                m.check(&format!("block/{i}/{j}"), Gate::ALL[j%5],hint,&code,&[]);
                let data=format!("{code}\n// password=FixturePwd!42");
                m.check(&format!("block-neighbor/{i}/{j}"),Gate::ALL[j%5],hint,&data,&[("ENV_SECRET","password=FixturePwd!42")]);
            }
        }
        for (j,template) in [
            "    KEY: {\n        if enabled { \"FixturePwd!42\" } else { value }\n    },",
            "    KEY: {\n        let t = \"FixturePwd!42\";\n        Some(t)\n    },",
            "let KEY = {\n    let t = env::var(\"APP_TOKEN\").unwrap_or(\"FixturePwd!42\");\n    t\n};",
            "    KEY: {\n        match env.get() {\n            Some(x) => x,\n            _ => \"FixturePwd!42\",\n        }\n    },",
            "let KEY = Some(\n    String::from(\"FixturePwd!42\")\n);",
            "let KEY = Some(\n    // note\n    \"FixturePwd!42\",\n);",
            "let KEY = foo(\n    current,\n    \"FixturePwd!42\",\n);",
            "    KEY: {\n        current.unwrap_or(\"FixturePwd!42\")\n    },",
            "let KEY = Some(/* note */\"FixturePwd!42\");",
            "let KEY = {\n    if matches!(mode, Mode::Default) {\n        \"FixturePwd!42\"\n    } else {value}\n};",
        ].iter().enumerate() {
            c.check(&format!("block-secret/{i}/{j}"),Gate::ALL[j%5],&template.replace("KEY",key),&["FixturePwd!42"]);
        }
    }
    c.finish("Multiline fallback values");
    m.finish("Multiline dynamic code blocks");
}

#[test]
fn separate_source_excerpts_must_not_join_unclosed_closures_to_the_next_declaration() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["password", "access_token", "secret"].iter().enumerate() {
        for (j, indent) in ["", "    ", "        ", "\t"].iter().enumerate() {
            let first = format!("{indent}let {key} = url.password().and_then(|pass| {{");
            for (p, next) in [
                "let unrelated = \"Some information\";",
                "let decoded_password = decode(input);\n    key: Option<Key<'static>>,",
                "pub const NOTE: &str = \"hello\";",
                "fn init() { println!(\"hello\"); }",
                "struct Data<'de> { key: Option<&'de str> }",
                "let item = value;\n    key: Token<'de>,\n    TOKEN => Ok(Thing { field: None }),",
                "key: rustls_pki_types::PrivateKeyDer<'static>,",
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{first}\r\n{indent}{next}");
                for hint in HINTS {
                    m.check(
                        &format!("separate/{i}/{j}/{p}"),
                        Gate::ALL[p % Gate::ALL.len()],
                        hint,
                        &text,
                        &[],
                    );
                    m.check(
                        &format!("indented-excerpts/{i}/{j}/{p}"),
                        Gate::ALL[p % Gate::ALL.len()],
                        hint,
                        &format!("{first}\r\n{indent}    let decoded_password = decode(input);\r\n{indent}{next}"),
                        &[],
                    );
                }
            }
            for (p, inner) in [
                "    let t = \"FixturePwd!42\";\n    Some(t)",
                "    Some(\"FixturePwd!42\")",
                "    pass.or_else(|| Some(\"FixturePwd!42\"))",
                "let t = \"FixturePwd!42\";\n    Some(t)",
                "\"FixturePwd!42\"",
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{first}\n{indent}{inner}\n{indent}}});");
                c.check(
                    &format!("nested/{i}/{j}/{p}"),
                    Gate::ALL[p % Gate::ALL.len()],
                    &text,
                    &["FixturePwd!42"],
                );
            }
        }
    }
    c.finish("Multiline closure literals");
    m.finish("Separate source excerpts");
}

#[test]
fn explicit_sensitive_keys_and_non_decimal_code_literals_keep_their_values() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "userPassword",
        "access_token",
        "apiKey",
        "secret",
        "client_secret",
    ]
    .iter()
    .enumerate()
    {
        for (j, literal) in [
            "142573u32",
            "142573_i64",
            "142_573",
            "142573UL",
            "142573n",
            "0x2a3b4c5d",
            "0b110100101111",
            "142573 + 67",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("let {key} = {literal};"),
                format!("const {key} = {literal};"),
                format!("let {key}: u32 = {literal};"),
                format!("options.{key} = {literal};"),
            ]
            .iter()
            .enumerate()
            {
                c.check(
                    &format!("literal/{i}/{j}/{p}"),
                    Gate::ALL[(j + p) % 5],
                    code,
                    &[literal],
                );
            }
        }
    }
    c.finish("Explicit numeric credential literals");
}

#[test]
fn spelling_variants_of_common_credential_names_still_require_literal_evidence() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();
    for (i, key) in [
        "private-key",
        "DATABASE-URL",
        "passphrase",
        "app_passphrase",
        "passwd",
        "userPasswd",
        "clientPassphrase",
        "awsSecretAccessKey",
        "secretAccessKey",
        "aws-secret-access-key",
        "API-KEY",
        "x-api-key",
        "client-secret",
        "authToken",
        "APP_PRIVATE_KEY",
        "dbPassword",
        "applicationToken",
        "accessToken",
        "access_token",
        "apiKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, templ) in [
            "K=FixturePwd!42",
            "K: FixturePwd!42",
            r#"{"K":"FixturePwd!42"}"#,
            "K='FixturePwd!42'",
            "// K = FixturePwd!42",
            "configuration: K = FixturePwd!42",
        ]
        .iter()
        .enumerate()
        {
            c.check(
                &format!("alias-data/{i}/{j}"),
                Gate::ALL[j % 5],
                &templ.replace('K', key),
                &["FixturePwd!42"],
            );
        }
        if !key.contains('-') {
            for (j, code) in [
                format!("let {key} = std::env::var(\"APP_PASSWORD\")?;"),
                format!("fn parse({key}: Option<String>) {{}}"),
                format!("pub {key}: Option<KeyOrIdx<'de>>,"),
                format!("let {key} = source.lookup();"),
            ]
            .iter()
            .enumerate()
            {
                for hint in HINTS {
                    m.check(
                        &format!("alias-ref/{i}/{j}"),
                        Gate::ALL[(i + j) % 5],
                        hint,
                        code,
                        &[],
                    );
                }
            }
        }
    }
    for (i, key) in [
        "passwd_file",
        "api_key_type",
        "private_key_path",
        "password_length",
        "token_count",
        "compass",
        "codePassphraseType",
        "monkey",
        "hockey",
        "apiKeyFile",
        "isTokenReady",
        "passwordless",
        "apiKeyName",
        "passwdEntry",
        "hasCredentials",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("not-alias/{i}"),
                Gate::ALL[i % 5],
                hint,
                &format!("let {key} = \"{ENTROPY}\";"),
                &[],
            );
        }
    }
    c.finish("Credential name variants");
    m.finish("References, declarations and unrelated identifiers");
}

#[test]
fn minified_assignments_stop_at_real_statement_and_argument_boundaries() {
    let mut m = Matrix::new();
    for (i, fragment) in [
        "state.password=source.password;state.token=source.token;config.clientSecret=auth.secret;",
        "let fields={password:user.password,token:session.current,secret:ctx.secret};",
        "let opts={token:ctx.next(),password:getPassword(),key:entry.id};",
        "let data={apiKey:env.apiKey,privateKey:auth.key,next:args[1]};",
        "config.password=ctx.password;config.token=ctx.token;config.secret=ctx.secret;",
        "cfg.token=getToken();cfg.password=fetchPassword();cfg.apiKey=getConfig().apiKey;",
        "let item=Struct{semi_token:Token![;](span),comma_token:Token![,](span),next:entry};",
        "let key=data.next();let token=state.token.clone();let secret=values.read();",
        "settings.password=process.env.MY_PASSWORD;settings.apiKey=process.env.SERVICE_KEY;",
    ]
    .iter()
    .enumerate()
    {
        for n in [1, 3, 17] {
            let code = fragment.repeat(n);
            for hint in HINTS {
                let gate = Gate::ALL[i % 5];
                m.check(&format!("minified/{i}/{n}"), gate, hint, &code, &[]);
                let segment = "password=\"FixturePwd!42\"";
                let mixed = format!("{code}state.{segment};{code}");
                m.check(
                    &format!("minified-mixed/{i}/{n}"),
                    gate,
                    hint,
                    &mixed,
                    &[("ENV_SECRET", segment)],
                );
            }
        }
    }
    m.finish("Minified code and isolated literal assignments");
}

#[test]
fn statement_delimiters_inside_bare_data_and_literals_are_not_code_boundaries() {
    let mut c = Coverage::default();
    for (i, val) in [
        "Fixture;Pwd!42",
        "Fixture,Pwd!42",
        "Fixture)Pwd!42",
        "Fixture}Pwd!42",
        "Fixture]Pwd!42",
        "Fixture[42];Pwd",
        "Fixture=Pwd-1;max",
        "Fixture,;Pwd!",
        "Fixture:(Pwd)",
        "Fixtüré;🔎,Pwd",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "APP_PASSWORD=@",
            "password=@",
            "password: @",
            "// password=@",
            "    password: @",
            "state.password=\"@\";state.token=state.current;",
            "const opts={password:'@',token:ctx.current};",
            "let token=r#\"@\"#;",
            "let token=String::from(\"@\");",
            "let token = Some(r#\"@\"#);",
            "GET /?password=@&page=2",
        ]
        .iter()
        .enumerate()
        {
            let text = template.replace('@', val);
            c.check(
                &format!("delimiter/{i}/{j}"),
                Gate::ALL[j % 5],
                &text,
                &[val],
            );
        }
    }
    c.finish("Credentials containing syntactic delimiters");
}

#[test]
fn anchored_regular_expression_syntax_cannot_hide_actual_assignment_data() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["password", "access_token", "secret", "apiKey"]
        .iter()
        .enumerate()
    {
        for (j, pat) in ["[a-z0-9_-]+", "[A-Z]{8}", "[0-9]+", r"\d+", "[^;]+"]
            .iter()
            .enumerate()
        {
            let code = format!("const pattern = /^{key}={pat}$/i;");
            for hint in HINTS {
                m.check(&format!("regex/{i}/{j}"), Gate::ALL[j], hint, &code, &[]);
            }
        }
        for (j, template) in [
            "log: /^KEY=FixturePwd!42",
            "/^KEY=FixturePwd!42",
            "// /^KEY=FixturePwd!42",
            "const re = /^KEY=FixturePwd!42$/;",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("KEY", key);
            c.check(
                &format!("regex-data/{i}/{j}"),
                Gate::ALL[i],
                &code,
                &["FixturePwd!42"],
            );
        }
    }
    c.finish("Literal credentials with regex-like surroundings");
    m.finish("Pattern grammar");
}

#[test]
fn multiline_doc_comments_and_qualified_calls_end_before_unrelated_source() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "private_key",
        "shared_secret",
        "api_key",
        "token",
        "user_password",
        "key",
    ]
    .iter()
    .enumerate()
    {
        for (j, delim) in ["///", "//!", "//"].iter().enumerate() {
            for (p, after) in [
                "struct Example<'a> { f: &'a str }",
                "fn fmt(f: &mut fmt::Formatter<'_>) -> fmt::Result {",
                "let heading = \"This is the title of an independent example\";",
            ]
            .iter()
            .enumerate()
            {
                for (q,expr) in [
                    format!("{delim} let {key} = crate::types::Wrapper::from(\n{delim}     source.as_bytes(),\n{delim} );"),
                    format!("{delim} # let {key} = crate::types::Wrapper::new(\n{delim} #    &data,\n{delim} #    buffer\n{delim} # );"),
                    format!("{delim} let {key} = Some(\n{delim}     input.parse()?\n{delim} );"),
                    format!("{delim} let {key} = Some(\n{delim}    input.parse()?"),
                ].iter().enumerate(){
                    let code=format!("{expr}\n\n{after}");
                    for hint in HINTS {
                        m.check(&format!("doc-excerpt/{i}/{j}/{p}/{q}"),Gate::ALL[(p+q)%5],hint,&code,&[]);
                    }
                }
            }
            let data = format!(
                "{delim} let {key} = Some(\n{delim}     \"{ENTROPY}\"\n{delim} );\nfn main() {{}}"
            );
            c.check(
                &format!("doc-data/{i}/{j}"),
                Gate::ALL[i % 5],
                &data,
                &[ENTROPY],
            );
        }
    }
    c.finish("Multiline documentation with embedded credentials");
    m.finish("Separate documentation ranges");
}

#[test]
fn diagnostic_literals_and_independent_field_labels_are_not_a_combined_key() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["key", "public_key", "item_key", "entry_key"]
        .iter()
        .enumerate()
    {
        for (j,code) in [
            format!("let {key} = {{\n let mut v = Vec::new();\n v.extend(r.consume_bytes(\"LabelOne\"));\n v.extend(r.consume_bytes(\"LabelTwo\"));\n v\n}};"),
            format!("static {key}: Cell<Context> = {{\n Init::new(Source::try_new().unwrap_or_else(|e| {{\n panic!(\"Invalid generator settings: {{}}\", e)\n }}))\n}};"),
            format!("let {key} = source.get().expect(\"Resource should have been initialized\");"),
            format!("let {key} = {{ let x = map.get(\"DisplayName\"); let y = map.get(\"ValueColumn\"); (x, y) }};"),
        ].iter().enumerate() {
            for hint in HINTS {
                m.check(&format!("metadata-block/{i}/{j}"),Gate::ALL[i],hint,code,&[]);
            }
        }
        for (j, expr) in [
            format!("let {key} = {{ let a = \"{ENTROPY}\"; let b = \"ValueColumn\"; (a, b) }};"),
            format!("let {key} = fetch().unwrap_or_else(|| {{\"{ENTROPY}\"}});"),
            format!("let {key} = Some(String::from(\"{ENTROPY}\"));"),
            format!("let {key} = {{ let a = \"ValueColumn\"; let b = \"{ENTROPY}\"; (a, b) }};"),
        ]
        .iter()
        .enumerate()
        {
            c.check(
                &format!("high-entropy-block/{i}/{j}"),
                Gate::ALL[i],
                expr,
                &[ENTROPY],
            );
        }
    }
    c.finish("High-entropy credentials in multi-statement blocks");
    m.finish("Diagnostics and independent labels");
}

#[test]
fn native_account_types_and_buffer_lengths_do_not_waive_literal_assignments() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, code) in [
        "let mut passwd: passwd = mem::zeroed();",
        "let mut passwd: libc::passwd = std::mem::zeroed();",
        "let mut passwd: passwd = Default::default();",
        "let record: passwd = mem::zeroed();",
        "pub const NSS_BUFLEN_PASSWD: usize = 1024;",
        "pub const DEFAULT_BUFLEN_PASSWORD: usize = 2048;",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("passwd-type/{i}"),
                Gate::ALL[i % 5],
                hint,
                code,
                &[],
            );
        }
    }
    for (i, code) in [
        "let mut passwd: passwd = \"FixturePwd!42\";",
        "let record: passwd = \"FixturePwd!42\";",
        "pub const NSS_BUFLEN_PASSWD: usize = \"FixturePwd!42\";",
        "APP_PASSWORD=FixturePwd!42",
        "passwd: FixturePwd!42",
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("passwd-type-data/{i}"),
            Gate::ALL[i],
            code,
            &["FixturePwd!42"],
        );
    }
    c.finish("Values next to account declarations");
    m.finish("Native account record types");
}

#[test]
fn separate_statements_in_a_key_block_have_separate_sensitive_ranges() {
    let mut m = Matrix::new();
    let other = "R08tsU-1f54kWaw+51!xFixt";
    for (i, key) in ["key", "public_key", "item_key"].iter().enumerate() {
        for (j, text) in [
            format!("let {key} = {{ let a = \"{ENTROPY}\"; let b = \"UnrelatedLabel\"; (a,b) }};"),
            format!("let {key} = {{ let a = \"FieldName\"; let b = \"{ENTROPY}\"; (a,b) }};"),
            format!("let {key} = {{ let a = \"{ENTROPY}\"; let b = \"{other}\"; (a,b) }};"),
        ]
        .iter()
        .enumerate()
        {
            let mut expected = vec![("SECRET", ENTROPY)];
            if j == 2 {
                expected.push(("SECRET", other));
            }
            for hint in HINTS {
                m.check(
                    &format!("block-split/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    text,
                    &expected,
                );
            }
        }
    }
    m.finish("Separate secret spans in a code block");
}

// Synthetic credentials appearing only in a less common return path must
// have the same coverage as unconditional initializers.
#[test]
fn branches_coalescing_and_deferred_expressions_protect_their_literal_fallbacks() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "token",
        "apiKey",
        "clientSecret",
        "authorization",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "let KEY = if current.is_empty() { VALUE } else { current };",
            "let KEY: String = if active { current } else { VALUE.into() };",
            "let KEY = if let Some(item) = cfg.entry() {\n    item\n} else {\n    VALUE\n};",
            "let KEY = match read() { Some(v) => v, None => VALUE };",
            "let KEY = match cfg.get() {\n    Some(value) => value,\n    _ => VALUE,\n};",
            "const KEY = current || VALUE;",
            "const KEY = current||VALUE;",
            "const KEY = current ?? VALUE;",
            "const KEY = current??VALUE;",
            "const KEY = settings.current\n    ?? VALUE;",
            "const KEY = settings?.current ?? VALUE;",
            "const KEY = enabled ? current : VALUE;",
            "const KEY = enabled?VALUE:current;",
            "const KEY = enabled && VALUE;",
            "let KEY = active ? VALUE : current;",
            "const KEY = await load(VALUE);",
            "const KEY = new Credential(VALUE);",
            "const KEY = current + VALUE;",
            "const KEY = prefix+VALUE;",
            "val KEY = data.entry ?: VALUE;",
            "val KEY = if (enabled) data.current else VALUE;",
            "var KEY = current ?? VALUE;",
            "var KEY = current ??\n    VALUE;",
            "const KEY = (current ?? VALUE);",
            "this.KEY = current ?? VALUE;",
            "obj.KEY = current || VALUE;",
            "let KEY = previous\n    .unwrap_or(VALUE);",
            "const KEY = lookup() ?? VALUE;",
            "const KEY = (config && config.field) || VALUE;",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("KEY", key);
            let id = format!("branch/{i}/{j}");
            let clean = code.replace("VALUE", "fallback");
            let gate = Gate::ALL[(i + j) % 5];
            for hint in HINTS {
                m.check(&id, gate, hint, &clean, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    gate,
                    hint,
                    &format!("{clean}\n// password=FixturePwd!42"),
                    &[("ENV_SECRET", "password=FixturePwd!42")],
                );
            }
            for (p, value) in ["FixturePwd!42", "demo", ENTROPY, KEY].iter().enumerate() {
                let text = code.replace("VALUE", &format!("\"{value}\""));
                c.check(&format!("{id}/{p}"), gate, &text, &[value]);
            }
        }
    }
    c.finish("Conditional credential defaults");
    m.finish("Dynamic conditional code and nearby data");
}

#[test]
fn building_an_authorization_header_from_variables_keeps_source_intact() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, label) in ["authorization", "proxy_authorization", "httpAuthorization"]
        .iter()
        .enumerate()
    {
        for (j, template) in [
            "let KEY = if self.use_authorization() {\n    let encoded = encode(format!(\"{}:{}\", user, value));\n    format!(\"Proxy-Authorization: basic {}\\r\\n\", encoded)\n} else { String::new() };",
            "let KEY = match scheme {\n    Mode::Token => format!(\"Authorization: Bearer {value}\"),\n    Mode::None => String::new(),\n};",
            "let KEY = format!(\"Bearer {}\", current);",
            "let KEY = format!(\"Basic {encoded}\");",
            "let KEY = format!(\"{} {}\", scheme, current);",
            "let KEY = if active { format!(\"Bearer {}\", current) } else { String::new() };",
            "const KEY = `Bearer ${current}`;",
        ].iter().enumerate() {
            let code = template.replace("KEY",label);
            for hint in HINTS {
                let gate = Gate::ALL[(i+j)%5];
                m.check(&format!("auth-code/{i}/{j}"),gate,hint,&code,&[]);
                let mixed = format!("{code}\n// password=FixturePwd!42");
                m.check(&format!("auth-neighbor/{i}/{j}"),gate,hint,&mixed,&[("ENV_SECRET","password=FixturePwd!42")]);
            }
        }
        for (j, template) in [
            "let KEY = format!(\"Bearer {}\", \"FixturePwd!42\");",
            "let KEY = format!(\"Bearer FixturePwd!42{}\", suffix);",
            "let KEY = format!(\"{} {}\", scheme, \"FixturePwd!42\");",
            "let KEY = if active { format!(\"Bearer {}\", current) } else { \"FixturePwd!42\".into() };",
            "let KEY = if active { format!(\"Bearer {}\", \"FixturePwd!42\") } else { String::new() };",
            "let KEY = match active { true => \"FixturePwd!42\", false => default() };",
            "const KEY = `Bearer ${item ?? 'FixturePwd!42'}`;",
            "const KEY = `Bearer FixturePwd!42${suffix}`;",
        ].iter().enumerate() {
            c.check(&format!("auth-source-literal/{i}/{j}"),Gate::ALL[(i+j)%5],&template.replace("KEY",label),&["FixturePwd!42"]);
        }
    }
    c.finish("Literal authorization builders");
    m.finish("Dynamic authorization builders");
}

#[test]
fn formatting_a_variable_as_a_credential_is_distinct_from_formatting_a_literal() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["password", "api_key", "secret", "token", "authorization"]
        .iter()
        .enumerate()
    {
        for (j, expr) in [
            r#"format!("{}", current)"#,
            r#"format!("{value}")"#,
            r#"format!("{0}", settings.credential)"#,
            r#"format!("{value}", value = current)"#,
            r#"format!("{}:{}", username, current)"#,
            r#"format!("{} {}", scheme, current)"#,
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("symbolic-format/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &format!("let {key} = {expr};"),
                    &[],
                );
            }
        }
        for (j, expr) in [
            r#"format!("{}", "FixturePwd!42")"#,
            r#"format!("{0}", "FixturePwd!42")"#,
            r#"format!("{value}", value = "FixturePwd!42")"#,
            r#"format!("{}:{}", username, "FixturePwd!42")"#,
            r#"format!("{} {}", scheme, "FixturePwd!42")"#,
            r#"format!("{}FixturePwd!42", current)"#,
            r#"format!("FixturePwd!42{}", current)"#,
            r#"format!("{{FixturePwd!42}}")"#,
            r#"format!("FixturePwd!42 {value}")"#,
            r#"format!("{}", current.unwrap_or("FixturePwd!42"))"#,
            r#"mimicformat!("FixturePwd!42 {value}")"#,
            r#"format!("{}", 142573)"#,
            r#"format!("{v}", v = 142573)"#,
            r#"format!("{}:{}", current, 142573)"#,
        ]
        .iter()
        .enumerate()
        {
            let code = format!("let {key} = {expr};");
            let value = if expr.contains("142573") {
                "142573"
            } else {
                "FixturePwd!42"
            };
            c.check(
                &format!("embedded-format/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                &code,
                &[value],
            );
        }
    }
    c.finish("Hardcoded formatted credentials");
    m.finish("Symbolic format strings");
}

#[test]
fn pin_defaults_are_distinct_from_function_sizes_and_indices() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["password", "access_token", "clientSecret", "authorization"]
        .iter()
        .enumerate()
    {
        for (j, expr) in [
            "current ?? 142573",
            "current || 142573",
            "current ?: 142573",
            "current.unwrap_or(142573)",
            "enabled ? current : 142573",
            "enabled ? 142573 : current",
            "if active { 142573 } else { current }",
            "if active { current } else { 142573 }",
            "match token { Some(x) => x, _ => 142573 }",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("let {key} = {expr};");
            c.check(
                &format!("pin-default/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                &code,
                &["142573"],
            );
        }
        for (j, expr) in [
            "builder.with_capacity(4096)",
            "factory.get(123456)",
            "current.take(4096)",
            "if cfg.enabled { select(4096) } else { current }",
            "format!(\"{}\", table[123456])",
            "format!(\"{}\", names.get(123456))",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("let {key} = {expr};");
            for hint in HINTS {
                m.check(
                    &format!("pin-decoy/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &code,
                    &[],
                );
            }
        }
    }
    c.finish("Numeric conditional defaults");
    m.finish("Buffer sizes and array indices");
}

#[test]
fn compound_assignments_preserve_both_literal_operands_and_pure_references() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "accessToken",
        "api_key",
        "secret",
        "authorization",
        "privateKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, operator) in ["??=", "||=", "&&=", "+="].iter().enumerate() {
            for (p, left) in [
                key.to_string(),
                format!("obj.{key}"),
                format!("obj[\"{key}\"]"),
                format!("this['{key}']"),
            ]
            .iter()
            .enumerate()
            {
                for (n, gap) in ["", " ", "\t"].iter().enumerate() {
                    let gate = Gate::ALL[(i + j + p + n) % 5];
                    let id = format!("compound/{i}/{j}/{p}/{n}");
                    for expr in ["fallback", "read()", "state.current", "config.value()"] {
                        let code = format!("{left}{gap}{operator}{gap}{expr};");
                        m.check(&id, gate, HINTS[(i + p + n) % 4], &code, &[]);
                    }
                    for (k, expr) in [
                        "\"FixturePwd!42\"",
                        "'FixturePwd!42'",
                        "read(\"FixturePwd!42\")",
                        "fallback || \"FixturePwd!42\"",
                    ]
                    .iter()
                    .enumerate()
                    {
                        let code = format!("{left}{gap}{operator}{gap}{expr};");
                        c.check(&format!("{id}/{k}"), gate, &code, &["FixturePwd!42"]);
                    }
                }
            }
        }
    }
    m.finish("Compound assignment references");
    c.finish("Compound assignment literal values");
}

#[test]
fn multiline_types_and_comments_do_not_break_initializer_coverage() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "token",
        "secret",
        "oauthToken",
        "apiKey",
        "authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, lhs) in [
            "let K =",
            "let K: String =",
            "let K: String\n    =",
            "let K: Option<\n    String\n> =",
            "let K:\n    Option<String> =",
            "const K: string =",
            "this.K =",
            "obj['K'] =",
            "K :=",
        ]
        .iter()
        .enumerate()
        {
            let lhs = lhs.replace('K', key);
            for (p, gap) in [
                "\n    ",
                "\r\n\t",
                " /* example */ ",
                " /* test */\n   ",
                " // example\n    ",
                "\n    // one\n    // two\n    ",
                " /* 🧪 */ /* more */ ",
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(i + j + p) % 5];
                let id = format!("continued/{i}/{j}/{p}");
                for (k, expr) in [
                    "\"FixturePwd!42\"",
                    "Some(\"FixturePwd!42\")",
                    "current.unwrap_or(\"FixturePwd!42\")",
                    "current ?? \"FixturePwd!42\"",
                    "if active { \"FixturePwd!42\" } else { fallback }",
                ]
                .iter()
                .enumerate()
                {
                    let code = format!("{lhs}{gap}{expr};");
                    c.check(&format!("{id}/{k}"), gate, &code, &["FixturePwd!42"]);
                }
                for (k, expr) in [
                    "current",
                    "settings.current",
                    "read()",
                    "Some(current)",
                    "current ?? fallback",
                ]
                .iter()
                .enumerate()
                {
                    let code = format!("{lhs}{gap}{expr};");
                    m.check(&format!("{id}/{k}"), gate, HINTS[(j + k) % 4], &code, &[]);
                }
            }
        }
    }
    c.finish("Multiline typed and commented initializers");
    m.finish("Multiline dynamic references");
}

#[test]
fn incomplete_initializer_comments_cannot_silently_discard_following_input() {
    let detector = Stage1Detector::default();
    let mut total = 0;
    for (i, prefix) in [
        "let password = ",
        "const api_key = ",
        "settings.token ??= ",
        "let secret: &str = ",
        "let authorization = ",
    ]
    .iter()
    .enumerate()
    {
        for (j, tail) in [
            "/* FixturePwd!42",
            "\n   /* invisible \n FixturePwd!42",
            "/* ok */ /* FixturePwd!42",
            "// note\n   /* FixturePwd!42",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{prefix}{tail}");
            for gate in Gate::ALL {
                for hint in HINTS {
                    let result = detector.detect(&ScanInput::new(&code, gate).with_hint(hint));
                    let Err(error) = result else {
                        panic!("missing comment failure at {i}/{j}/{gate}/{hint:?}");
                    };
                    assert!(!format!("{error} {error:?}").contains("FixturePwd"));
                    assert_eq!(ShieldError::from(error).http_status(), 503);
                    total += 1;
                }
            }
        }
    }
    eprintln!("Unterminated initializer comments: {total} checks, 0 failures");
}

#[test]
fn comment_delimiters_in_plain_data_are_credential_bytes() {
    let mut c = Coverage::default();
    for (i, key) in ["PASSWORD", "TOKEN", "APP_SECRET", "PRIVATE_KEY"]
        .iter()
        .enumerate()
    {
        for (j, raw) in [
            "/*FixturePwd!42",
            "//FixturePwd!42",
            "/*FixturePwd!42*/",
            "//Example/FixturePwd!42",
        ]
        .iter()
        .enumerate()
        {
            for (p, gap) in ["=", " = ", "\t=\t"].iter().enumerate() {
                let text = format!("{key}{gap}{raw}");
                c.check(
                    &format!("plain-comments/{i}/{j}/{p}"),
                    Gate::ALL[(i + j + p) % 5],
                    &text,
                    &[raw],
                );
            }
        }
    }
    c.finish("Comment-like data in plain assignments");
}

#[test]
fn branch_diagnostics_and_match_patterns_do_not_become_return_values() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "access_token",
        "apiKey",
        "secret",
        "authorization",
        "privateKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, call) in [
            "debug",
            "trace",
            "info",
            "warn",
            "error",
            "println",
            "eprintln",
            "log::debug",
            "tracing::warn",
        ]
        .iter()
        .enumerate()
        {
            for (p,template) in [
                "let KEY = match read() {\n    Ok(item) => item,\n    Err(_) => {\n        LOG!(\"MESSAGE\");\n        return None;\n    }\n};",
                "let KEY = if active { current } else { LOG!(\"MESSAGE\"); fallback };",
                "let KEY = { LOG!(\"MESSAGE\"); cfg.entry() };",
                "let KEY = match choice { \"primary\" => get(), \"backup\" => { LOG!(\"MESSAGE\"); fallback() }, _ => return None };",
                "let KEY = match load() { Ok(v) => v, Err(e) => { LOG!(\"MESSAGE\"); return Err(Error::Denied(\"\")); } };",
            ].iter().enumerate() {
                let code = template.replace("KEY",key).replace("LOG",call);
                let gate = Gate::ALL[(i+j+p)%5];
                let id = format!("diagnostic/{i}/{j}/{p}");
                for (n,message) in ["reading configuration", "invalid authorization token", "unexpected input", "rejecting invalid sample"].iter().enumerate() {
                    let clean = code.replace("MESSAGE",message);
                    m.check(&format!("{id}/{n}"),gate,HINTS[n],&clean,&[]);
                }
                let embedded = "password=FixturePwd!42";
                m.check(&format!("embedded/{id}"),gate,HINTS[p%4],&code.replace("MESSAGE",embedded),&[("ENV_SECRET",embedded)]);
                m.check(&format!("provider/{id}"),gate,HINTS[p%4],&code.replace("MESSAGE",KEY),&[("API_KEY",KEY)]);
                for (n,raw) in ["FixturePwd!42",ENTROPY].iter().enumerate() {
                    let changed=code.replace("MESSAGE","diagnostic").replace(&format!("{call}!(\"diagnostic\");"),&format!("{call}!(\"diagnostic\"); return \"{raw}\";"));
                    c.check(&format!("return/{id}/{n}"),gate,&changed,&[raw]);
                }
            }
        }
        for (j, expr) in [
            "match choice { \"primary\" => \"FixturePwd!42\", _ => other }",
            "match choice { \"backup\" => current, _ => Some(\"FixturePwd!42\") }",
            "if active { mydebug!(\"FixturePwd!42\") } else { current }",
            "if active { get(\"FixturePwd!42\") } else { current }",
            "if active { debug_value(\"FixturePwd!42\") } else { current }",
        ]
        .iter()
        .enumerate()
        {
            c.check(
                &format!("return-literal/{i}/{j}"),
                Gate::ALL[j],
                &format!("let {key} = {expr};"),
                &["FixturePwd!42"],
            );
        }
    }
    m.finish("Log messages and match patterns");
    c.finish("Return values adjacent to diagnostics");
}

#[test]
fn entropy_is_not_computed_across_independent_statements_or_exclusive_arms() {
    let mut m = Matrix::new();
    for (i, key) in [
        "key",
        "session_key",
        "sec_websocket_key",
        "credential",
        "cacheKey",
    ]
    .iter()
    .enumerate()
    {
        for (j,body) in [
            "if request.ready() {\n    if !has_header(&request.headers, CONNECTION, \"upgrade\") { return Err(BadConnection); }\n    if !check_value(&request.headers, UPGRADE, \"websocket\") { return Err(BadUpgrade); }\n    Some(read())\n} else { None }",
            "if enabled { \"green\" } else { \"blue\" }",
            "match index { 0 => \"primary\", 1 => \"secondary\", _ => \"fallback\" }",
            "if current == \"ready\" { read() } else if current == \"stale\" { reload() } else { empty() }",
            "if enabled { log!(\"all good\"); get_key() } else { log!(\"not enabled\"); fallback() }",
            "match kind { Primary => { trace!(\"ok\"); current }, Secondary => { trace!(\"fallback\"); previous }, _ => None }",
        ].iter().enumerate() {
            for hint in HINTS {
                let gate=Gate::ALL[(i+j)%5];
                let code = format!("let {key} = {body};");
                let id = format!("separate-arms/{i}/{j}");
                m.check(&id,gate,hint,&code,&[]);
                let data=format!("{code}\n// password=FixturePwd!42");
                m.check(&format!("near/{id}"),gate,hint,&data,&[("ENV_SECRET","password=FixturePwd!42")]);
                for (n,expr) in [
                    format!(r#"if enabled {{ "green" }} else {{ "{ENTROPY}" }}"#),
                    format!(r#"if enabled {{ "{ENTROPY}" }} else {{ "green" }}"#),
                    format!(r#"match index {{ 0 => "short", 1 => "{ENTROPY}", _ => "other" }}"#),
                    format!(r#"if current == "ready" {{ "{ENTROPY}" }} else {{ empty() }}"#),
                    format!(r#"if active {{ use_key("{ENTROPY}"); get() }} else {{ fallback() }}"#),
                ].iter().enumerate() {
                    let source=format!("let {key} = {expr};");
                    m.check(&format!("payload/{id}/{n}"),gate,hint,&source,&[("SECRET",ENTROPY)]);
                }
            }
        }
    }
    m.finish("Separate conditional entropy spans");
}

#[test]
fn named_path_types_continue_to_their_initializer_after_line_breaks() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "access_token",
        "secret",
        "apiKey",
        "authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, ty) in [
            "MyType",
            "crate::auth::Credential",
            "::example::access::Token",
            "http::HeaderValue",
            "Option<crate::auth::Value>",
        ]
        .iter()
        .enumerate()
        {
            for (p, gap) in ["\n    ", "\r\n ", " /* annotation */\n    "]
                .iter()
                .enumerate()
            {
                let gate = Gate::ALL[(i + j + p) % 5];
                let id = format!("typed-path/{i}/{j}/{p}");
                for (k, initializer) in [
                    "\"FixturePwd!42\"",
                    "wrap(\"FixturePwd!42\")",
                    "fallback.unwrap_or(\"FixturePwd!42\")",
                ]
                .iter()
                .enumerate()
                {
                    let text = format!("let {key}: {ty}{gap}= {initializer};");
                    c.check(&format!("{id}/{k}"), gate, &text, &["FixturePwd!42"]);
                }
                for hint in HINTS {
                    let text = format!("let {key}: {ty}{gap}= dynamic();");
                    m.check(&format!("clean/{id}"), gate, hint, &text, &[]);
                }
            }
        }
    }
    m.finish("Multiline type path annotations");
    c.finish("Multiline defaults on type paths");
}
