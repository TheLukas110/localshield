//! Configuration access, wrappers and multiline data. All values are synthetic.
use super::*;

#[test]
fn runtime_config_reads_and_empty_defaults_have_no_embedded_credential() {
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "client_secret",
        "APP_TOKEN",
        "apiKey",
        "privateKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            r#"let FIELD = std::env::var("APP_PASSWORD").unwrap();"#,
            r#"let FIELD = env::var("APP_PASSWORD").ok()?;"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").expect("missing APP_PASSWORD");"#,
            r#"let FIELD = env::var("APP_PASSWORD")?.trim().to_owned();"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").ok().unwrap_or_default();"#,
            r#"let FIELD = option_env!("APP_PASSWORD").unwrap_or("");"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").unwrap_or_else(|_| String::new());"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").unwrap_or(default_value);"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").unwrap_or_else(|_| fallback());"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").unwrap_or_else(|_| fallback.clone());"#,
            r#"let FIELD = env!("APP_PASSWORD").to_string();"#,
            r#"let FIELD = std::env::var_os("APP_PASSWORD").unwrap_or_default();"#,
            r#"let FIELD = std::env::var_os("APP_PASSWORD")?;"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").ok().as_deref();"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").map_err(Error::Env)?;"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").ok().map(String::from);"#,
            r#"let FIELD = std::env::var("APP_PASSWORD").ok().filter(|s| !s.is_empty());"#,
            r#"FIELD = os.getenv('APP_PASSWORD', '')"#,
            r#"FIELD = os.environ.get("APP_PASSWORD", None)"#,
            r#"FIELD = os.environ.get("APP_PASSWORD", default_value)"#,
            r#"FIELD = os.environ.get("APP_PASSWORD", default=None)"#,
            r#"FIELD = os.getenv('APP_PASSWORD') or ''"#,
            r#"FIELD = os.getenv('APP_PASSWORD') or existing"#,
            r#"FIELD = os.environ['APP_PASSWORD'].strip()"#,
            r#"FIELD = os.environ.get('APP_PASSWORD', '').strip()"#,
            r#"FIELD = os.environ.get('APP_PASSWORD', default='')"#,
            r#"FIELD = os.environ.get('APP_PASSWORD', default=default_value)"#,
            r#"FIELD = ENV.fetch('APP_PASSWORD', nil)"#,
            r#"FIELD = ENV.fetch('APP_PASSWORD', '')"#,
            r#"const FIELD = process.env["APP_PASSWORD"]!;"#,
            r#"const FIELD = process.env['APP_PASSWORD'] ?? '';"#,
            r#"const FIELD = process.env.APP_PASSWORD ?? '';"#,
            r#"const FIELD = process.env['APP_PASSWORD'] ?? existing;"#,
            r#"const FIELD = process.env['APP_PASSWORD'] || process.env.OTHER_PASSWORD;"#,
            r#"const FIELD = process.env["APP_PASSWORD"]?.trim();"#,
            r#"const FIELD = process.env['APP_PASSWORD']?.trim() || '';"#,
            r#"const FIELD = Deno.env.get("APP_PASSWORD");"#,
            r#"const FIELD = import.meta.env.APP_PASSWORD;"#,
            r#"String FIELD = System.getenv("APP_PASSWORD").trim();"#,
            r#"String FIELD = System.getProperty("app.password");"#,
            r#"String FIELD = System.getProperty("app.password","");"#,
            r#"FIELD := os.Getenv("APP_PASSWORD")"#,
            r#"FIELD := strings.TrimSpace(os.Getenv("APP_PASSWORD"))"#,
            r#"let FIELD = request.headers.get("Authorization").unwrap();"#,
            r#"let FIELD = request.headers().get("Authorization")?;"#,
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("FIELD", key);
            for (p, snippet) in [
                code.clone(),
                format!("// {code}"),
                format!("  {code}\n// end"),
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[i];
                let hint = HINTS[(i + j + p) % 4];
                m.check(
                    &format!("config-read/{j}/{i}/{p}"),
                    gate,
                    hint,
                    snippet,
                    &[],
                );
                let mixed = format!("{snippet}\n// APP_TOKEN=FixturePwd!42");
                m.check(
                    &format!("config-read-mixed/{j}/{i}/{p}"),
                    gate,
                    hint,
                    &mixed,
                    &[("ENV_SECRET", "APP_TOKEN=FixturePwd!42")],
                );
            }
        }
    }
    m.finish("Runtime configuration reads and empty defaults");
}

#[test]
fn configuration_accessors_must_never_waive_literal_credential_fallbacks() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "APP_TOKEN",
        "apiKey",
        "clientSecret",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            r#"let FIELD = std::env::var("FIELD").unwrap_or("DATA");"#,
            r#"let FIELD = std::env::var("FIELD").unwrap_or_else(|_| "DATA".into());"#,
            r#"let FIELD = env::var("FIELD").ok().unwrap_or("DATA");"#,
            r#"let FIELD = std::env::var_os("FIELD").unwrap_or_else(|| OsString::from("DATA"));"#,
            r#"let FIELD = std::env::var("FIELD").ok().as_deref().unwrap_or("DATA");"#,
            r#"let FIELD = std::env::var("FIELD").ok().or(Some("DATA"));"#,
            r#"let FIELD = option_env!("FIELD").unwrap_or("DATA");"#,
            r#"let FIELD = defaults.get("FIELD").expect("no field").unwrap_or("DATA");"#,
            r#"let FIELD = source().expect("FIELD").unwrap_or("DATA");"#,
            r#"let FIELD = source()?.trim().to_owned() + "DATA";"#,
            r#"let FIELD = std::env::var("FIELD").unwrap_or_else(|_| fallback("DATA"));"#,
            r#"let FIELD = std::env::var("FIELD").ok().and_then(|_| Some("DATA"));"#,
            r#"let FIELD = env!("FIELD").to_owned() + "DATA";"#,
            r#"FIELD = os.environ.get("FIELD", "DATA")"#,
            r#"FIELD = os.environ.get("FIELD", default="DATA")"#,
            r#"FIELD = os.environ.get("FIELD", default=read("DATA"))"#,
            r#"FIELD = os.getenv("FIELD", "DATA").strip()"#,
            r#"FIELD = os.getenv("FIELD") or "DATA""#,
            r#"FIELD = os.environ["FIELD"].strip() or "DATA""#,
            r#"FIELD = ENV.fetch('FIELD', 'DATA')"#,
            r#"FIELD = ENV.fetch("FIELD") { "DATA" }"#,
            r#"const FIELD = process.env.FIELD ?? "DATA";"#,
            r#"const FIELD = process.env['FIELD'] || "DATA";"#,
            r#"const FIELD = process.env['FIELD']?.trim() ?? "DATA";"#,
            r#"const FIELD = Deno.env.get("FIELD") ?? "DATA";"#,
            r#"const FIELD = import.meta.env.FIELD || "DATA";"#,
            r#"String FIELD = System.getProperty("app.FIELD","DATA");"#,
            r#"String FIELD = System.getenv("FIELD").trim() + "DATA";"#,
            r#"FIELD := strings.TrimSpace(os.Getenv("FIELD")) + "DATA""#,
            r#"let FIELD = request.headers().get("Authorization").unwrap_or("DATA");"#,
            r#"let FIELD = env::var("FIELD").unwrap_or_else(|_| {
    #[cfg(test)]
    return "DATA";
});"#,
            r#"let FIELD = source() /* optional */ .unwrap_or("DATA");"#,
            r#"let FIELD = source()
    .ok()
    .unwrap_or("DATA");"#,
            r#"const FIELD = source()
    ?.trim()
    ?? "DATA";"#,
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in ["FixturePwd!42", "opaque", "ß-🧪", "a", ENTROPY]
                .iter()
                .enumerate()
            {
                let base = template.replace("FIELD", key);
                let at = base.find("DATA").unwrap();
                let code = base.replace("DATA", value);
                c.check_from(
                    &format!("config-fallback/{j}/{i}/{p}"),
                    Gate::ALL[i],
                    &code,
                    at,
                    &[value],
                );
            }
        }
    }
    c.finish("Configuration fallbacks across code and multiline expressions");
}

#[test]
fn mixed_case_value_wrappers_are_distinct_from_unrelated_schema_keywords() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "private_key",
        "apiKey",
        "client_secret",
        "TOKEN",
    ]
    .iter()
    .enumerate()
    {
        for (j, wrapper) in [
            "value",
            "VALUE",
            "Value",
            "VaLuE",
            "values",
            "Values",
            "RAW",
            "Data",
            "Bytes",
            "Content",
            "Text",
            "Literal",
            "Default",
            "defaultValue",
            "default_value",
            "DEFAULT-VALUE",
            "plainText",
            "plain_text",
            "PLAINTEXT",
            "secretString",
            "secret_string",
        ]
        .iter()
        .enumerate()
        {
            for (p, shape) in [
                r#"{"KEY":{"WRAPPER":"FixturePwd!42"}}"#,
                r#"{"KEY":{"WRAPPER":142573}}"#,
                r#"{"KEY":{"WRAPPER":[{"Text":"FixturePwd!42"}]}}"#,
                r#"{"KEY":[{"WRAPPER":{"vALue":["FixturePwd!42"]}}]}"#,
                r#"{"KEY":{"WRAPPER":{"\u0056aLue":"FixturePwd!42"}}}"#,
            ]
            .iter()
            .enumerate()
            {
                let value = if p == 1 { "142573" } else { "FixturePwd!42" };
                c.check(
                    &format!("case-wrapper/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    &shape.replace("KEY", key).replace("WRAPPER", wrapper),
                    &[value],
                );
            }
            for (p, shape) in [
                r#"{"KEY":{"WRAPPER":null,"Description":"Optional text","Type":"string"}}"#,
                r#"{"KEY":{"WRAPPER":[null,false,""],"Format":"password"}}"#,
                r#"{"KEY":{"WRAPPER":{},"Title":"Project Settings"}}"#,
                r#"{"KEY":{"WRAPPER_FILE":"settings.toml","setWRAPPER":"string"}}"#,
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("case-wrapper-schema/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    HINTS[(p + j) % 4],
                    &shape.replace("KEY", key).replace("WRAPPER", wrapper),
                    &[],
                );
            }
        }
    }
    c.finish("Case variants of structured credential wrappers");
    m.finish("Schema defaults, metadata and empty values");
}

#[test]
fn quoted_configuration_labels_can_precede_dash_prefixed_plain_scalars() {
    // Unlike JSON fields, a quoted key in a log or in a block mapping may
    // be followed by a plain string. A dash alone does not start a number.
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "API_TOKEN",
        "app-secret",
        "Authorization",
        "privateKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, prefix) in ["", "  ", "env:\n    ", "log: ", "// ", "# ", "- "]
            .iter()
            .enumerate()
        {
            for (p, value) in ["-Demo", "--demo--", "-abc_123", "-Mühle", "-🧪", "-"]
                .iter()
                .enumerate()
            {
                let field = format!("\"{key}\": {value}");
                for (n, end) in ["", "\nother: ok", "\r\nother: ok"].iter().enumerate() {
                    let text = format!("{prefix}{field}{end}");
                    m.check(
                        &format!("dash-scalar/{i}/{j}/{p}/{n}"),
                        Gate::ALL[i],
                        HINTS[(p + j + n) % 4],
                        &text,
                        &[("ENV_SECRET", &field)],
                    );
                }
            }
        }
    }
    m.finish("Dash-prefixed values outside JSON containers");
}

#[test]
fn malformed_json_numbers_and_containers_in_explicit_objects_fail_closed() {
    let detector = Stage1Detector::default();
    let mut count = 0;
    for (i, name) in [
        "password",
        "apiKey",
        "APP_TOKEN",
        "client_secret",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, broken) in [
            "-oops",
            "--",
            "-",
            "-}",
            "-nope",
            "142573abc",
            "05",
            "4.",
            "12e",
            "[broken",
            "{\"value\":",
        ]
        .iter()
        .enumerate()
        {
            for (p, head) in ["{", "{\"id\":1,", "{\n  ", "{\"id\":1,\n  "]
                .iter()
                .enumerate()
            {
                let text = format!("{head}\"{name}\": {broken}}}");
                let error = detector
                    .detect(&ScanInput::new(&text, Gate::ALL[i]).with_hint(HINTS[p]))
                    .unwrap_err();
                assert_eq!(
                    ShieldError::from(error).http_status(),
                    503,
                    "json syntax {i}/{j}/{p}"
                );
                count += 1;
            }
        }
    }
    eprintln!("Malformed numeric JSON fields: {count} checks, 0 failures");
}

// Synthetic YAML block scalars. A policy may redact secrets instead of
// blocking the whole request, so matching just the indicator is unsafe.
#[test]
fn literal_and_folded_block_scalars_keep_all_lines_without_eating_the_next_key() {
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "APP_TOKEN",
        "apiKey",
        "client_secret",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, indicator) in [
            "|", "|-", "|+", "|2", "|2-", "|-2", "|+2", ">", ">-", ">+", ">2", ">-2", ">2+",
        ]
        .iter()
        .enumerate()
        {
            for (p, nl) in ["\n", "\r\n"].iter().enumerate() {
                for (n, (prefix, indent)) in
                    [("", ""), ("  ", "  "), ("- ", "  "), ("    - ", "      ")]
                        .iter()
                        .enumerate()
                {
                    let inner = format!("{indent}  ");
                    let field = format!("{key}: {indicator}{nl}{inner}Abc{nl}{inner}Xyz");
                    let text = format!("{prefix}{field}{nl}{indent}public: ok{nl}# {EMAIL}");
                    m.check(
                        &format!("block-scalar/{i}/{j}/{p}/{n}"),
                        Gate::ALL[i],
                        HINTS[(n + p + j) % 4],
                        &text,
                        &[("ENV_SECRET", &field), ("EMAIL", EMAIL)],
                    );
                }
            }
        }
    }
    m.finish("Literal and folded block scalar offsets");
}

#[test]
fn multiline_configuration_must_ensure_complete_coverage_across_nested_text_and_blank_lines() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "APP_TOKEN",
        "api-key",
        "clientSecret",
        "access_token",
    ]
    .iter()
    .enumerate()
    {
        for (j, header) in ["|", "|- # note", ">", "|2+", "| # example", ">-2"]
            .iter()
            .enumerate()
        {
            for (p, body) in [
                "    FixturePwd!42",
                "    FixturePwd!42\n    MoreData!",
                "    🦖\n\n    Straße",
                "    # inline\n    alpha\n    beta",
                "    abcd\n      deeper\n    efgh",
                "    142573\n    784125",
                "    a: b\n    c: d",
                "    'body'\n    \"second line\"",
                "    first part\n      : !\n    final part",
            ]
            .iter()
            .enumerate()
            {
                for (n, nl) in ["\n", "\r\n"].iter().enumerate() {
                    let body = body.replace('\n', nl);
                    let text =
                        format!("env:{nl}  {key}: {header}{nl}{nl}{body}{nl}  public: here{nl}");
                    c.check(
                        &format!("multiline-data/{i}/{j}/{p}/{n}"),
                        Gate::ALL[i],
                        &text,
                        &[body.trim_start()],
                    );
                }
            }
        }
        for (j, raw) in [
            "FixturePwd!42",
            "123456",
            "a phrase",
            "Übung🦖",
            "plain",
            "A1B2C3",
            "hashed-looking_1122",
            "demo-token-2",
        ]
        .iter()
        .enumerate()
        {
            for (p, indent) in ["", "  ", "    "].iter().enumerate() {
                let multiline = format!("{indent}{key}:\n{indent}  {raw}\n{indent}public: yes");
                c.check(
                    &format!("next-line/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    &multiline,
                    &[raw],
                );
            }
        }
    }
    c.finish("Multiline configuration values with blank lines and Unicode");
}

#[test]
fn absent_block_scalars_types_and_yaml_metadata_stay_clean() {
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "app_token",
        "apiKey",
        "client_secret",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, shape) in [
            "KEY: |\npublic: ok",
            "KEY: >-\n\npublic: ok",
            "KEY: |+\n  \npublic: ok",
            "env:\n  KEY: >\n\n  public: ok",
            "KEY:\nnext: ready",
            "KEY:\n  type: string\n  format: password\n  description: Optional text",
            "KEY:\n  type: string\n  default: null",
            "KEY:\n  ${{ secrets.SERVICE_TOKEN }}\npublic: ok",
            "struct Settings {\n    KEY:\n        Option<String>,\n}",
            "interface Settings {\n    KEY:\n        string;\n}",
            "fn update(KEY:\n    Option<String>) {}",
            "    KEY:\n        source.token(),\n",
            "    KEY:\n        Default::default(),\n",
            "pub KEY:\n    crate::data::Value,\n",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("block-empty/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    &shape.replace("KEY", key),
                    &[],
                );
            }
        }
    }
    m.finish("Empty blocks, multiline declarations and metadata");
}

#[test]
fn labeled_environment_entries_and_authentication_headers_preserve_credential_literals() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "APP_TOKEN",
        "dbPassword",
        "client-secret",
        "apiKey",
        "Authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, shape) in [
            r#"{"name":"LABEL","value":"PAYLOAD"}"#,
            r#"{"key":"LABEL","Value":"PAYLOAD"}"#,
            r#"{"Name":"LABEL","VALUE":"PAYLOAD"}"#,
            r#"{"name":"LABEL","default":"PAYLOAD"}"#,
            r#"{"name":"LABEL","type":"string","defaultValue":"PAYLOAD"}"#,
            r#"{"name":"LABEL","values":["PAYLOAD"]}"#,
            r#"{"value":"PAYLOAD","name":"LABEL"}"#,
            r#"{"Value":"PAYLOAD","Key":"LABEL"}"#,
            r#"{"name":"LABEL","value":{"raw":"PAYLOAD"}}"#,
            r#"{"NAME":"LABEL","value":[{"literal":"PAYLOAD"}]}"#,
            r#"{"other":{},"name":"LABEL","notes":{"ignored":true},"value":"PAYLOAD"}"#,
            r#"[{"name":"MODE","value":"prod"},{"name":"LABEL","value":"PAYLOAD"}]"#,
            r#"{"env":[{"name":"LABEL","value":"PAYLOAD"}],"version":"1"}"#,
            r#"{"\u006eame":"LABEL","\u0076alue":"PAYLOAD"}"#,
            "    {\n  \"name\": \"LABEL\",\n  \"value\": \"PAYLOAD\"\n}",
            "let input = r#\"{\"key\":\"LABEL\",\"value\":\"PAYLOAD\"}\"#;",
            "// {\"name\":\"LABEL\", \"value\": \"PAYLOAD\"}",
            "name: LABEL\nvalue: PAYLOAD",
            "key: LABEL\nvalue: PAYLOAD",
            "- name: LABEL\n  value: PAYLOAD",
            "env:\n  - name: LABEL\n    value: PAYLOAD",
            "parameters:\n  - name: LABEL\n    type: string\n    default: \"PAYLOAD\"",
            "  - name: \"LABEL\"\n    value: 'PAYLOAD'",
            "  - name: 'LABEL'\n    value: |-\n      PAYLOAD",
            "  - name: LABEL\n    value: >\n      PAYLOAD",
            "LABEL:\n  value: PAYLOAD",
            "LABEL:\n    type: string\n    default: PAYLOAD",
            "LABEL:\n    # note\n    PAYLOAD",
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in ["FixturePwd!42", "opaque", "142573", "kurz", "Grüße🧪"]
                .iter()
                .enumerate()
            {
                let body = shape.replace("LABEL", key).replace("PAYLOAD", value);
                c.check(
                    &format!("environment-entry/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    &body,
                    &[value],
                );
            }
        }
        for (j,shape) in [
            r#"{"name":"LABEL","value":null}"#,
            r#"{"name":"LABEL","type":"string","description":"Optional text","default":""}"#,
            r#"{"name":"LABEL","type":"string","Value":{"type":"string"}}"#,
            r#"{"name":"LABEL","valueFrom":{"secretKeyRef":{"name":"settings","key":"token"}}}"#,
            r#"{"env":[{"name":"LABEL"},{"name":"MODE","value":"test"}]}"#,
            r#"{"name":"LABEL","options":{"value":"test"}}"#,
            r#"{"name":"LABEL","content":"Optional text","text":"Documentation"}"#,
            r#"{"name":"SCREEN_NAME","value":"LABEL"}"#,
            r#"{"name":"read","input_schema":{"type":"object","properties":{"LABEL":{"type":"string"}}}}"#,
            r#"{"key":"LABEL","type":"string","required":true,"description":"configuration"}"#,
            "env:\n  - name: LABEL\n    valueFrom:\n      secretKeyRef:\n        name: settings\n        key: value",
            "env:\n  - name: LABEL\n    value: ${{ secrets.SOME_KEY }}",
            "env:\n  - name: LABEL\n  - name: MODE\n    value: debug",
            "LABEL:\n  valueFrom:\n    secretKeyRef:\n      name: example\n      key: token",
            "LABEL:\n  value: null",
            "LABEL:\n  type: string\n  default: ''",
            "LABEL:\n  value: ${{ secrets.SOME_KEY }}",
        ].iter().enumerate(){
            for hint in HINTS {
                m.check(&format!("environment-reference/{i}/{j}"),Gate::ALL[i],hint,&shape.replace("LABEL",key),&[]);
            }
        }
    }
    m.finish("External environment and header references without data");
    c.finish("Configuration name/value pairs and defaults");
}

#[test]
fn raw_configuration_pairs_do_not_merge_adjacent_objects_or_waive_the_second_entry() {
    let mut m = Matrix::new();
    for (i, label) in [
        "password",
        "APP_TOKEN",
        "private_key",
        "Authorization",
        "x-api-key",
    ]
    .iter()
    .enumerate()
    {
        for (j, shape) in [
            r#"{"name":"LABEL","value":"VALUE"}"#,
            r#"{"env":[{"name":"LABEL","value":"VALUE"}]}"#,
            r#"{"headers":[{"name":"LABEL","value":"VALUE"},{"name":"option","value":"ok"}]}"#,
            r#"{"name":"LABEL","value":"VALUE","description":"Settings"}"#,
            r#"{"value":"VALUE","name":"LABEL"}"#,
            r#"{"\u006eame":"LABEL","\u0076alue":"VALUE"}"#,
        ]
        .iter()
        .enumerate()
        {
            for (tag, value) in [("ENV_SECRET", "FixturePwd!42"), ("API_KEY", KEY)] {
                let text = shape.replace("LABEL", label).replace("VALUE", value);
                for hint in HINTS {
                    m.check(
                        &format!("pair-exact/{i}/{j}"),
                        Gate::ALL[i],
                        hint,
                        &text,
                        &[(tag, value)],
                    );
                }
            }
        }
    }
    m.finish("Exact credential bytes and provider priority in name/value pairs");
}

#[test]
fn quoted_delimiters_and_escaped_field_names_do_not_change_json_siblings() {
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "APP_TOKEN",
        "x-api-key",
        "Authorization",
        r"APP_\u0054OKEN",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            r#"{"name":"LABEL","value":false}"#,
            r#"{"name":"LABEL","values":[null, "", true, false]}"#,
            r#"{"name":"LABEL","value":{"description":"some details","type":"string"}}"#,
            r#"{"name":"LABEL","extra":{"value":"different"}}"#,
            r#"[{"name":"LABEL","default":null},{"name":"mode","value":"different"}]"#,
            r#"{"value":"different","setup":{"name":"LABEL"}}"#,
            r#"{"value":"different","name":"MODE","extra":{"key":"LABEL"}}"#,
            r#"{"value":"different","comment":"{\"name\":\"LABEL\"}"}"#,
            r#"{"value":"different","note":"\\","entries":[{"name":"LABEL"}]}"#,
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("json-control/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    &template.replace("LABEL", key),
                    &[],
                );
            }
        }
        for (j, template) in [
            r#"{"value":"DATA","context":{"value":"different"},"name":"LABEL"}"#,
            r#"{"value":"DATA","note":"{}} {","name":"LABEL"}"#,
            r#"{"value":"DATA","note":"},{\"a\":\"b\"}","name":"LABEL"}"#,
            r#"{"value":"DATA","note":"\\","name":"LABEL"}"#,
            r#"{"others":[{"note":"{","array":["}","{"]}],"value":"DATA","name":"LABEL"}"#,
            r#"{"name":"LABEL","value":"DATA","extra":[{"value":"other"}]}"#,
            r#"{"name":"LABEL","payload":{"value":"other"},"value":"DATA"}"#,
            r#"{"\u006B\u0065\u0079":"LABEL","\u0076\u0061\u006c\u0075\u0065":"DATA"}"#,
            "{\n  \"value\" \r\n : \"DATA\", \n\"name\"\r\n:\r\n\"LABEL\"\n}",
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in [
                r#"A\"Bc"#,
                r#"A\nB"#,
                r#"Ü,{}\\😃"#,
                "null",
                "false",
                "opaque",
                "142573",
                KEY,
            ]
            .iter()
            .enumerate()
            {
                let body = template.replace("LABEL", key).replace("DATA", value);
                let tag = if *value == KEY {
                    "API_KEY"
                } else {
                    "ENV_SECRET"
                };
                m.check(
                    &format!("json-sibling/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    HINTS[(i + j + p) % 4],
                    &body,
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("JSON entry boundaries, escaped strings and label order");
}

#[test]
fn yaml_sibling_entries_respect_indentation_comments_and_reversed_labels() {
    let mut m = Matrix::new();
    for (i, label) in [
        "password",
        "APP_TOKEN",
        "apiKey",
        "client-secret",
        "Authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "name: LABEL # option\nvalue: DATA",
            "name: LABEL\nvalue: DATA  # selected",
            "name: LABEL\nvalue: 'DATA' # selected",
            "name: LABEL\nvalue: \"DATA\" # selected",
            "name: LABEL\n# note\n\nvalue: DATA\nmode: test",
            "name: LABEL\nvalue: DATA\nname: MODE\nvalue: other",
            "value: DATA\nname: LABEL",
            "value: DATA\n# note\ntype: string\nname: LABEL",
            "- value: DATA\n  name: LABEL",
            "env:\n  - value: DATA\n    name: LABEL\n  - name: MODE\n    value: other",
            "headers:\n  - value: DATA\n    kind: text\n    name: LABEL",
            "env:\n  - \"name\": \"LABEL\"\n    \"value\": \"DATA\"",
            "env:\n  - 'name': 'LABEL'\n    'value': 'DATA'",
            "env:\n  - name: LABEL\n    value:\n      DATA\n  - name: MODE\n    value: other",
            "env:\n  - name: LABEL\n    value: |-\n      DATA\n  - name: MODE\n    value: other",
            "env:\n  - value: |+\n      DATA\n    name: LABEL",
            "name: LABEL\ntype: string\ndefault: DATA",
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in [
                "FixturePwd!42",
                "opaque",
                "142573",
                "mit#zeichen",
                "Grüße🧪",
                KEY,
            ]
            .iter()
            .enumerate()
            {
                for (n, nl) in ["\n", "\r\n"].iter().enumerate() {
                    let body = template
                        .replace("LABEL", label)
                        .replace("DATA", value)
                        .replace('\n', nl);
                    let tag = if *value == KEY {
                        "API_KEY"
                    } else {
                        "ENV_SECRET"
                    };
                    m.check(
                        &format!("yaml-sibling/{i}/{j}/{p}/{n}"),
                        Gate::ALL[i],
                        HINTS[(i + j + p + n) % 4],
                        &body,
                        &[(tag, value)],
                    );
                }
            }
        }
        for (j, template) in [
            "name: LABEL\nvalue: null # note",
            "name: LABEL\nvalue: ~",
            "name: LABEL\nvalue: '' # note",
            "name: LABEL\nvalue: \"\" # note",
            "name: LABEL\nvalue: # note\nother: ok",
            "name: LABEL\nvalue:\n  type: string\n  format: password",
            "name: LABEL\noptions:\n  value: other",
            "name: LABEL\nvalue: ${{ secrets.NAME }} # comment",
            "- value: other\n- name: LABEL",
            "- name: MODE\n  value: other\n- name: LABEL",
            "env:\n  - name: MODE\n    value: dev\n  - name: LABEL\n    valueFrom: settings",
            "value: other\nnested:\n  name: LABEL",
            "nested:\n  value: other\nname: LABEL",
            "name: MODE\nvalue: other\n---\nname: LABEL",
            "name: LABEL\n---\nvalue: other",
            "name: LABEL\n...\nvalue: other",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("yaml-reference/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    &template.replace("LABEL", label),
                    &[],
                );
            }
        }
    }
    m.finish("YAML entry boundaries, comments and label order");
}

#[test]
fn javascript_and_python_config_entries_distinguish_lookups_and_fallback_values() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "APP_TOKEN",
        "apiKey",
        "clientSecret",
        "Authorization",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, shape) in [
            r#"const env = { name: "LABEL", value: EXPR };"#,
            r#"const env = { name: 'LABEL', value: EXPR };"#,
            r#"const env = {"name":"LABEL","value":EXPR};"#,
            r#"let env = {"name":"LABEL", value: EXPR};"#,
            r#"let env = { name: "LABEL", "value": EXPR };"#,
            r#"var item = { value: EXPR, name: "LABEL" };"#,
            r#"let item = { key: 'LABEL', Value: EXPR };"#,
            r#"const input = {name:"LABEL", type:"string", defaultValue: EXPR};"#,
            r#"const env = {name: "LABEL", attributes: {value:"public"}, value: EXPR};"#,
            r#"const env = {notes: "{x}",value: EXPR,name: "LABEL", other: "{}"};"#,
            r#"const env = {notes: '{x}',value: EXPR,name: 'LABEL', other: '{}'};"#,
            r#"const env = { "name": "LABEL", "value": EXPR, "other": getValue() };"#,
            r#"const env = [{name: "MODE", value: "test"}, {name: "LABEL", value: EXPR}];"#,
            r#"headers.push({name: "LABEL", value: EXPR});"#,
            r#"return { name: 'LABEL', value: EXPR };"#,
            "const env = {\n  name: \"LABEL\",\n  value: EXPR,\n};",
            "env = {'name': 'LABEL', 'value': EXPR}",
            "env = {\"name\": \"LABEL\", \"value\": EXPR}",
            "env = {'value': EXPR, 'name': 'LABEL'}",
            "options = {'key': 'LABEL', 'type': str, 'default': EXPR}",
        ]
        .iter()
        .enumerate()
        {
            let code = shape.replace("LABEL", key);
            let gate = Gate::ALL[i];
            for (p, expr) in [
                "process.env.APP_TOKEN",
                "process.env['APP_TOKEN']",
                "os.getenv('APP_TOKEN')",
                "os.environ['APP_TOKEN']",
                "os.environ.get('APP_TOKEN', '')",
                "config.token",
                "getValue()",
                "null",
                "None",
                "''",
                "\"\"",
            ]
            .iter()
            .enumerate()
            {
                let text = code.replace("EXPR", expr);
                m.check(
                    &format!("source-entry/{i}/{j}/{p}"),
                    gate,
                    HINTS[(i + j + p) % 4],
                    &text,
                    &[],
                );
            }
            for (p, expr) in [
                r#""DATA""#,
                "'DATA'",
                "process.env.APP_TOKEN || 'DATA'",
                "process.env.APP_TOKEN ?? \"DATA\"",
                "os.getenv('APP_TOKEN', 'DATA')",
                "os.environ.get('APP_TOKEN') or 'DATA'",
                "fallback('DATA')",
            ]
            .iter()
            .enumerate()
            {
                let text = code.replace("EXPR", &expr.replace("DATA", "FixturePwd!42"));
                c.check(
                    &format!("source-entry-secret/{i}/{j}/{p}"),
                    gate,
                    &text,
                    &["FixturePwd!42"],
                );
            }
            for (p, expr) in ["142573", "config.token ?? 142573", "sessionToken || 142573"]
                .iter()
                .enumerate()
            {
                c.check(
                    &format!("source-entry-number/{i}/{j}/{p}"),
                    gate,
                    &code.replace("EXPR", expr),
                    &["142573"],
                );
            }
        }
    }
    m.finish("Source entries with references and empty values");
    c.finish("Source entries with literals and fallback values");
}

#[test]
fn source_entry_names_are_local_and_malformed_structured_credentials_still_fail_closed() {
    let mut m = Matrix::new();
    for (i, label) in [
        "password",
        "APP_TOKEN",
        "client-secret",
        "apiKey",
        "Authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, shape) in [
            r#"const items = [{name:"LABEL"},{name:"MODE",value:"test"}];"#,
            r#"const config = {name:"LABEL", other:{value:"sample"}};"#,
            r#"const field = {name:"LABEL",type:"string",description:"help text"};"#,
            r#"const item = {name:"LABEL", valueFrom: {secretKeyRef: {name:"cfg",key:"other"}}};"#,
            r#"const items = [{name: "MODE",value: "test"},{name: "LABEL"}];"#,
            r#"const key = {name:"LABEL", value: process.env.APP_TOKEN};"#,
            r#"form = {'name': 'LABEL', 'details': {'value':'sample'}}"#,
            r#"items = [{'value':'sample'}, {'name':'LABEL'}]"#,
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("source-entry-boundary/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    &shape.replace("LABEL", label),
                    &[],
                );
            }
        }
        let stage1 = Stage1Detector::default();
        for (j, shape) in [
            r#"{"name":"LABEL","value":"invalid}"#,
            r#"{"name":"LABEL","value":-}"#,
            r#"{"name":"LABEL","value":1.}"#,
            r#"{"name":"LABEL","value":[}"#,
            r#"{"name":"LABEL","value":{"raw":"unclosed"}"#.trim_end_matches('}'),
            r#"{"name":"LABEL","value":unquoted}"#,
        ]
        .iter()
        .enumerate()
        {
            let body = shape.replace("LABEL", label);
            for hint in HINTS {
                let err = stage1
                    .detect(&ScanInput::new(&body, Gate::ALL[i]).with_hint(hint))
                    .err();
                assert!(
                    matches!(err.map(ShieldError::from), Some(ShieldError::Detector(_))),
                    "malformed config {i}/{j}/{hint:?}"
                );
            }
        }
    }
    m.finish("Source entry isolation");
}

#[test]
fn enclosing_arrays_cannot_turn_malformed_json_credentials_into_source_identifiers() {
    let mut total = 0;
    let mut failed = Vec::new();
    let detector = Stage1Detector::default();
    for (i, key) in [
        "APP_TOKEN",
        "apiKey",
        "clientSecret",
        "Authorization",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, payload) in [
            "unquoted",
            "9.",
            ".2",
            "01",
            "-",
            "0e",
            "[}",
            "[1,]",
            "[null,,]",
            "{bad}",
            "undefined",
        ]
        .iter()
        .enumerate()
        {
            for (p, shape) in [
                r#"{"name":"LABEL","value":PAYLOAD}"#,
                r#"[{"name":"LABEL","value":PAYLOAD}]"#,
                r#"{"env":[{"name":"LABEL","value":PAYLOAD}]}"#,
                r#"{"headers":[  { "name" : "LABEL", "value" : PAYLOAD } ]}"#,
                r#"[{"name":"MODE","value":"read"},{"name":"LABEL","value":PAYLOAD}]"#,
                r#"{"items":[{"value":PAYLOAD,"name":"LABEL"}]}"#,
            ]
            .iter()
            .enumerate()
            {
                let body = shape.replace("LABEL", key).replace("PAYLOAD", payload);
                for hint in HINTS {
                    let result =
                        detector.detect(&ScanInput::new(&body, Gate::ALL[i]).with_hint(hint));
                    total += 1;
                    if result
                        .err()
                        .map(|error| ShieldError::from(error).http_status())
                        != Some(503)
                    {
                        failed.push((i, j, p, hint));
                    }
                }
            }
        }
    }
    eprintln!(
        "Invalid JSON at different nesting levels: {total} checks, {} failures",
        failed.len()
    );
    assert!(
        failed.is_empty(),
        "invalid JSON entry {:?}",
        &failed[..failed.len().min(20)]
    );
}
