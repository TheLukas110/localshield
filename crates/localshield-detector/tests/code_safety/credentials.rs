//! Developer credentials, lookup syntax, fallbacks and malformed literals.
use super::*;

#[test]
fn type_syntax_and_match_operators_do_not_assign_credentials() {
    let mut m = Matrix::new();
    for key in [
        "key",
        "session_key",
        "idToken",
        "apiKey",
        "password",
        "secret",
        "credential",
        "authorization",
        "AUTH_TOKEN",
        "API_KEY",
        "AWS_SECRET_ACCESS_KEY",
    ] {
        for (idx, ty) in [
            "Option<KeyOrIdx<'de>>",
            "std::option::Option<crate::auth::HeaderValue>",
            "rustls_pki_types::PrivateKeyDer<'static>",
            "Cow<'a, [u8]>",
            "Option<Result<&'a SigningKey, Error>>",
            "ReadonlyArray<Partial<AccessCredential>>",
            "Optional[Mapping[str, Any]]",
            "std::sync::Arc<parking_lot::RwLock<SecretString>>",
        ]
        .iter()
        .enumerate()
        {
            for (before, after) in [
                ("", ","),
                ("pub ", ","),
                ("fn load(", ") {}"),
                ("interface Params { ", "; }"),
            ] {
                for gap in [" ", "\t", ""] {
                    let text = format!("{before}{key}:{gap}{ty}{after}");
                    m.check(
                        &format!("type/{key}/{idx}/{before:?}/{gap:?}"),
                        Gate::ToolResult,
                        ContentHint::Unknown,
                        &text,
                        &[],
                    );
                }
            }
        }
    }
    for key in [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "APP_TOKEN",
        "DATABASE_URL",
        "API_KEY",
        "SERVICE_PASSWORD",
        "AWS_SECRET_ACCESS_KEY",
    ] {
        for (i, (left, op, right)) in [
            ("crate::kind::", " => ", "Ok(Kind::Field),"),
            ("crate::kind::", "=>", "true,"),
            ("", " => ", "Self::Next,"),
            ("match field { ", " => ", "1, _ => 0 }"),
            ("if ", " == ", "expected { return true; }"),
            ("if(", "===", "other) return true;"),
            ("if ", "!=", "candidate { return false; }"),
            ("assert!(", "==", "expected);"),
            ("const f = ", " => ", "parse(item);"),
        ]
        .iter()
        .enumerate()
        {
            let text = format!("{left}{key}{op}{right}");
            m.check(
                &format!("operator/{key}/{i}"),
                Gate::ToolResult,
                ContentHint::Unknown,
                &text,
                &[],
            );
        }
    }
    m.finish("Type and operator matrix");
}

#[test]
fn env_assignments_remain_protected_independent_of_hint_and_gate() {
    let mut m = Matrix::new();
    for key in [
        "TOKEN",
        "SERVICE_TOKEN",
        "SECRET",
        "APP_SECRET",
        "USER_PASSWORD",
        "PASSWORD",
        "API_KEY",
        "FOO_API_KEY",
        "DATABASE_URL",
        "app_password",
        "accessToken",
    ] {
        for (idx, value) in [
            "synthetic",
            "Synthet!c@42",
            ">fixture",
            "=fixture",
            "fixture=>",
            "fixture;",
            "a::b",
            "'synthetic value'",
            "\"synthetic value\"",
            "`fixture`",
            "\"fixture\\\"more\"",
            "'Option<KeyOrIdx<fixture>>'",
            "synthetic.password()",
            "fixture/${VAR}",
        ]
        .iter()
        .enumerate()
        {
            for (i, sep) in ["=", " = ", "\t=\t"].iter().enumerate() {
                let assignment = format!("{key}{sep}{value}");
                for (j, prefix) in ["", "export ", "  ", "# fixture\r\nexport "]
                    .iter()
                    .enumerate()
                {
                    let text = format!("{prefix}{assignment}\r\n");
                    for gate in Gate::ALL {
                        let hint = HINTS[(idx + i + j) % HINTS.len()];
                        m.check(
                            &format!("env/{key}/{idx}/{i}/{j}"),
                            gate,
                            hint,
                            &text,
                            &[("ENV_SECRET", &assignment)],
                        );
                    }
                }
            }
        }
    }
    m.finish("Environment assignments");
}

#[test]
fn high_entropy_boundaries_and_known_credential_shapes() {
    let mut m = Matrix::new();
    for key in [
        "key",
        "secret",
        "password",
        "accessToken",
        "clientSecret",
        "credential",
        "authorization",
        "ACCESS_KEY",
        "session_key",
    ] {
        for (i, value) in [
            ENTROPY,
            "E01aBcd+23/Efgh4567-Ijkl890==",
            "0123456789abcdefghij",
            "Option<KeyOrIdx<'de>>,",
            "url.password().and_then(|pass|",
            "aBcd0123!Efgh4567-Ijkl890::suffix",
        ]
        .iter()
        .enumerate()
        {
            for (j, quote) in ["\"", "`"].iter().enumerate() {
                let text = format!("const {key} = {quote}{value}{quote};");
                m.check(
                    &format!("entropy/{key}/{i}/{j}"),
                    Gate::UserPrompt,
                    ContentHint::Code,
                    &text,
                    &[("SECRET", value)],
                );
            }
        }
    }
    for key in [
        "monkey",
        "turkey",
        "keyring",
        "tokenizer",
        "passwordless",
        "secretary",
        "credentialed",
        "authorizationCode",
        "apiKeyId",
        "session_key_id",
    ] {
        for sep in ["=", ":", " = ", ": "] {
            let text = format!("{key}{sep}\"{ENTROPY}\"");
            m.check(
                &format!("boundary/{key}"),
                Gate::SystemPrompt,
                ContentHint::Unknown,
                &text,
                &[],
            );
        }
    }
    m.finish("Entropy and word boundaries");
}

#[test]
fn all_provider_credentials_inside_code_and_comments_keep_exact_spans() {
    let mut credentials = vec![
        ("API_KEY", "AKIASYNTHETIC0000001".to_owned()),
        ("API_KEY", "ASIASYNTHETIC0000001".to_owned()),
        (
            "API_KEY",
            "AIzaSyFakeLocalShieldSynthTestKey000001".to_owned(),
        ),
        ("JWT", "eyJhbGciOiJIUzI1NiJ9.e30.ZmFrZQ".to_owned()),
    ];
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
        for length in [16, 17, 32, 64, 127] {
            let suffix = "SyntheticFixture".repeat(8);
            credentials.push(("API_KEY", format!("{prefix}{}", &suffix[..length])));
        }
    }
    for scheme in [
        "postgres",
        "postgresql",
        "mysql",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "mariadb",
        "mssql",
        "http",
        "https",
    ] {
        let kind = if scheme.starts_with("http") {
            "BASIC_AUTH_URL"
        } else {
            "DB_URI"
        };
        credentials.push((
            kind,
            format!("{scheme}://fixture:synthetic@db.example.test:1234/app"),
        ));
    }
    for label in [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    ] {
        credentials.push((
            "PRIVATE_KEY",
            format!("-----BEGIN {label}-----\r\nRkFLRQ==\r\n-----END {label}-----"),
        ));
    }
    let mut m = Matrix::new();
    for (i, (tag, value)) in credentials.iter().enumerate() {
        for (j, (before, after)) in [
            ("", ""),
            ("// ", "\r\n"),
            ("/* ", " */"),
            ("# ", "\n"),
            ("---\n+  ", "\n"),
            ("let v = \"", "\";"),
            ("foo('", "');"),
            ("const v = `", "`;"),
            ("let s = r#\"", "\"#;"),
            ("{\"value\":\"", "\"}"),
            ("```rust\n// ", "\n```"),
            ("\t🧪: ", "\n"),
            ("crate::kind::TOKEN => Ok(\"", "\"),"),
            ("let key = Some(\"", "\");"),
        ]
        .iter()
        .enumerate()
        {
            let text = format!("{before}{value}{after}");
            for gate in Gate::ALL {
                m.check(
                    &format!("provider/{i}/{j}"),
                    gate,
                    HINTS[(i + j) % 4],
                    &text,
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("Credentials embedded in code");
}

#[test]
fn malformed_credentials_still_fail_closed_even_next_to_code_syntax() {
    let stage1 = Stage1Detector::default();
    let mut count = 0;
    for prefix in [
        "",
        "key: Option<KeyOrIdx<'de>>,\n",
        "TOKEN => Ok(()),\n",
        "// ",
        "```rust\n",
    ] {
        for broken in [
            "APP_TOKEN=\"SyntheticFixture",
            "APP_SECRET='SyntheticFixture",
            "APP_PASSWORD=`SyntheticFixture",
            "-----BEGIN RSA PRIVATE KEY-----\nSyntheticFixture",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSyntheticFixture",
        ] {
            let text = format!("{prefix}{broken}");
            for hint in HINTS {
                for gate in Gate::ALL {
                    let err = stage1
                        .detect(&ScanInput::new(&text, gate).with_hint(hint))
                        .unwrap_err();
                    assert!(!format!("{err:?} {err}").contains("SyntheticFixture"));
                    assert_eq!(ShieldError::from(err).http_status(), 503);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 500);
    eprintln!("Malformed credentials: {count} checks, 0 failures");
}

#[test]
fn ambiguous_assignments_must_cover_the_whole_sensitive_value() {
    let stage1 = Stage1Detector::default();
    let mut failures = vec![];
    let mut count = 0;
    for (i, (text, secret)) in [
        (
            "const password = getOrDefault(\"FixturePwd!42\");",
            "FixturePwd!42",
        ),
        (
            "let token = Some(\"SyntheticFixtureToken42\");",
            "SyntheticFixtureToken42",
        ),
        ("let key = Some(\"aBcd0123!Efgh4567-Ijkl890\");", ENTROPY),
        (
            "const token = process.env.TOKEN || \"FixtureFallback!42\";",
            "FixtureFallback!42",
        ),
        (
            "API_TOKEN = os.getenv('API_TOKEN', 'FixtureFallback!42')",
            "FixtureFallback!42",
        ),
        (
            "APP_TOKEN=\"${SERVICE_API_KEY:-FixtureFallback!42}\"",
            "FixtureFallback!42",
        ),
        ("password = r#\"FixturePwd!42\"#;", "FixturePwd!42"),
        (
            "APP_PASSWORD=\"abc\\\"FixturePwd!42\"",
            "abc\\\"FixturePwd!42",
        ),
        ("APP_SECRET=synthetic::password()", "synthetic::password()"),
        ("APP_TOKEN=TOKEN=>synthetic", "TOKEN=>synthetic"),
        ("APP_PASSWORD=std::env::var(abc)", "std::env::var(abc)"),
        ("APP_PASSWORD=\"std::env::var(abc)\"", "std::env::var(abc)"),
        ("{\"password\":\"$VARIABLE\"}", "$VARIABLE"),
        ("{\"accessToken\":\"fixtureToken42!\"}", "fixtureToken42!"),
        (
            "const password = 'FixturePwd!42'; // TOKEN => Ok(())",
            "FixturePwd!42",
        ),
        ("password: \"FixturePwd!42\"", "FixturePwd!42"),
        ("DB_PASSWORD: FixturePwd!42", "FixturePwd!42"),
        ("// API_KEY=FixturePwd!42", "FixturePwd!42"),
        ("// password=FixturePwd!42", "FixturePwd!42"),
        ("APP_TOKEN=r#\"FixturePwd!42\"#", "FixturePwd!42"),
    ]
    .into_iter()
    .enumerate()
    {
        let start = text.find(secret).unwrap();
        for hint in HINTS {
            count += 1;
            let input = ScanInput::new(text, Gate::ToolResult).with_hint(hint);
            let found = stage1.detect(&input).unwrap();
            if !found.iter().any(|f| {
                f.entity_type.category() == EntityCategory::Secret
                    && f.span.start() <= start
                    && f.span.end() >= start + secret.len()
            }) {
                failures.push((i, hint));
            }
        }
    }
    eprintln!(
        "Ambiguous assignments: {count} checks, {} failures",
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "unprotected synthetic case indices: {failures:?}"
    );
}

#[test]
fn query_strings_end_before_the_next_argument_or_method_chain() {
    let mut m = Matrix::new();
    for (i, code) in [
        r#"let uri: Uri = "/hello/world?key=value&foo=bar".parse().unwrap();"#,
        r#"let url = "/a?monkey=value&key=small".parse::<Url>().unwrap();"#,
        r#"let params = "?key=hello&data=not-a-credential-or-a-key";"#,
        r#"const redirect = "?key=page&next=/a/very/long/public/path";"#,
    ]
    .iter()
    .enumerate()
    {
        m.check(
            &format!("query/{i}"),
            Gate::RagChunk,
            ContentHint::Unknown,
            code,
            &[],
        );
    }
    for (i, (key, value, tag)) in [
        ("key", ENTROPY, "SECRET"),
        ("token", KEY, "API_KEY"),
        ("api_key", KEY, "API_KEY"),
        ("password", "FixturePwd!42", "ENV_SECRET"),
    ]
    .into_iter()
    .enumerate()
    {
        for prefix in ["?", "?id=abc&"] {
            for suffix in ["&other=value", ""] {
                let param = format!("{key}={value}");
                let source = format!(
                    "let u = \"https://example.test/{prefix}{param}{suffix}\".parse().unwrap();"
                );
                let wanted = if tag == "ENV_SECRET" {
                    param.as_str()
                } else {
                    value
                };
                m.check(
                    &format!("url-credential/{i}"),
                    Gate::RagChunk,
                    ContentHint::Code,
                    &source,
                    &[(tag, wanted)],
                );
            }
        }
    }
    m.finish("Query parameters");
}

#[test]
fn generated_unicode_and_punctuation_boundaries_never_hide_a_key() {
    let mut m = Matrix::new();
    for left in [
        "", " ", "\t", "\r\n", "'", "\"", "`", "(", "[", "{", ":", "=", "#", "🧪", "ß", "𐍈", "é",
        "φ", "中", "\u{a0}", "\u{200d}", "🦀:",
    ] {
        for right in [
            "", " ", "\r\n", "'", "\"", "`", ")", "]", "}", ",", ";", ".", "!", ":", "\u{a0}",
            "🐈", "ä", "ß", "अ", "中",
        ] {
            for (i, prefix) in [
                "TOKEN => Ok(())",
                "key: Option<KeyOrIdx<'de>>,",
                "0x0504010203",
                "use de::*;",
                "/// This is safe.",
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{prefix}\n// {left}{KEY}{right}");
                m.check(
                    &format!("boundary/{i}/{left:?}/{right:?}"),
                    Gate::ToolResult,
                    ContentHint::Unknown,
                    &text,
                    &[("API_KEY", KEY)],
                );
            }
        }
    }
    m.finish("Unicode and punctuation");
}

#[test]
fn syntax_does_not_mask_real_credentials_or_neighbors() {
    // All values are synthetic. One-way redaction needs the entire literal,
    // even when a lookup or another literal is part of the expression.
    let mut m = Matrix::new();
    for (i, code) in [
        "const API_TOKEN = process.env.APPLICATION_TOKEN; // use the header",
        "const API_TOKEN = process.env.APPLICATION_TOKEN; next(\"tag\");",
        "token := request.Header.Get(\"Authorization\")",
        "def check(password: Optional[str] = None, token: str | None = None): ...",
        "const opts = { password: process.env.PASSWORD, apiKey: process.env.API_KEY };",
        "let fields = {'password': os.getenv('APP_PASSWORD'), 'token': session.token}",
        "const headers = { Authorization: `Bearer ${accessToken}` };",
        "pub const TOKEN: &str = \"$format::private::Number\";",
        "pub(crate) const TOKEN: &str = \"$crate_name::internal::RawValue\";",
        "match key { Fields::TOKEN=>1, Fields::SECRET=>0 }",
        "if (TOKEN === previousToken || SECRET !== other) { return false; }",
        "if(SECRET==previous && APP_PASSWORD==input) return;",
        "let password = credentials.password().map(|p| p.trim());",
        "let key = builder::next_signing_key::<Credential>(ctx)?;",
        "const secret = config?.store?.clientSecret;",
        "const password = request.headers.get('Authorization');",
        r#"options["token"] = process.env.TOKEN;"#,
        "type ResponseKey = std::borrow::Cow<'static, str>;",
        "type Token = AuthToken<VerificationClaim>;",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("expression/{i}"),
                Gate::ToolResult,
                hint,
                code,
                &[],
            );
        }
    }

    for (i, key) in [
        "key",
        "credential",
        "secret",
        "authToken",
        "api_key",
        "Authorization",
    ]
    .iter()
    .enumerate()
    {
        for (j, value) in [
            "aBcd0123!Efgh4567-Ijkl890::suffix",
            "aBcd0123!Efgh4567-Ijkl890()",
            "aBcd0123!Efgh4567-Ijkl890::chain()",
            "aBcd0123.Efgh4567.Ijkl890",
            "aBcd0123::Efgh4567::Ijkl890",
            "aBcd0123(Efgh4567)Ijkl890",
            "aBcd0123.Efgh4567.Ijkl890;more",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                let text = format!("{key}: {value}");
                m.check(
                    &format!("bare/{i}/{j}"),
                    Gate::UserPrompt,
                    hint,
                    &text,
                    &[("SECRET", value)],
                );
            }
        }
    }
    m.finish("Data resembling syntax");
}

#[test]
fn fallbacks_and_short_credentials_are_covered_in_full() {
    let stage1 = Stage1Detector::default();
    let mut failures = vec![];
    let mut count = 0;
    for (i, template) in [
        "const token = process.env.TOKEN || \"@\";",
        "const token = process.env.TOKEN ?? \"@\";",
        "const token = process.env.TOKEN + \"@\";",
        "let password = std::env::var(\"APP_PASSWORD\").unwrap_or(\"@\");",
        "let password = std::env::var(\"APP_PASSWORD\").unwrap_or_else(|_| \"@\".to_owned());",
        "token = os.getenv('TOKEN') or '@'",
        "token = os.getenv('TOKEN', '@')",
        "token = os.environ.get('TOKEN', '@')",
        "String password = settings.getOrDefault(\"APP_PASSWORD\", \"@\");",
        "password = get_password() or '@'",
        "const token = \"prefix\" + \"@\";",
        "const token = \"@\" + \"suffix\";",
        "APP_PASSWORD=\"@\"suffix",
        "APP_TOKEN='prefix'@",
        "let password = r##\"@\"##;",
        "let password = Some(\"@\");",
        "password = '''@'''",
        "password: '@'",
        "password: @",
        "API_KEY: @",
        "API_KEY:=\"@\"",
        r#"options["password"] = "@";"#,
        "Authorization: Bearer @",
        "Proxy-Authorization: Basic @",
        "authorization: bearer\t@",
        r#"{"Authorization":"Bearer @"}"#,
        r#"{"apikey":"@"}"#,
        r#"{"databaseUrl":"@"}"#,
        r#"{"token":"$format::private::@"}"#,
        "PASSWORD=\"$format::private::@\"",
        "export APP_PASSWORD='${@}'",
        "let password: &str = \"$format::private::@\";",
        "let api_key: &str = \"@\";",
        "const authToken: string = \"@\";",
        "export APP_SECRET=token=>@",
        "APP_PASSWORD=std::env::var(@)",
        "APP_PASSWORD=foo::bar(@)",
        "APP_PASSWORD=abc.123.@",
        "APP_PASSWORD=env(@)",
        "APP_PASSWORD=@; // no change",
        "APP_PASSWORD=\u{03c3}@",
        "APP_PASSWORD=>>@",
        "const password = @",
    ]
    .iter()
    .enumerate()
    {
        for (j, secret) in ["FixturePwd!42", ENTROPY].into_iter().enumerate() {
            let text = template.replace('@', secret);
            let start = text.find(secret).unwrap();
            for hint in HINTS {
                count += 1;
                let input = ScanInput::new(&text, Gate::UserPrompt).with_hint(hint);
                let found = stage1.detect(&input).unwrap();
                if !found.iter().any(|f| {
                    f.entity_type.category() == EntityCategory::Secret
                        && f.span.start() <= start
                        && f.span.end() >= start + secret.len()
                }) {
                    failures.push((i, j, hint));
                }
            }
        }
    }
    eprintln!(
        "Fallbacks and short credentials: {count} checks, {} failures",
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "unprotected synthetic case indices: {failures:?}"
    );
}

// Synthetic header fixtures. In particular, replacing just the scheme would
// leave the credentials exposed under a policy that redacts instead of blocking.
#[test]
fn header_schemes_protect_payloads_and_preserve_the_next_header() {
    let mut m = Matrix::new();
    for (i, scheme) in [
        "Basic",
        "bearer",
        "Token",
        "ApiKey",
        "API-Key",
        "Negotiate",
        "NTLM",
        "DPoP",
        "OAuth",
        "SharedKey",
        "SharedAccessSignature",
        "PRIVATE-TOKEN",
    ]
    .iter()
    .enumerate()
    {
        for (j, label) in ["Authorization", "proxy-authorization", "AUTHORIZATION"]
            .iter()
            .enumerate()
        {
            for (k, gap) in [" ", "\t", "   "].iter().enumerate() {
                let key = format!("{label}:{gap}{scheme}{gap}");
                for (n, (lead, tail)) in [
                    ("", "\r\nContent-Type: text/plain"),
                    ("// ", "\nlet token = env!(\"TOKEN\");"),
                    ("let data = b\"", "\\r\\nAccept: application/json\";"),
                    ("const line = '", "';"),
                    ("curl -H \"", "\" /"),
                ]
                .iter()
                .enumerate()
                {
                    let id = format!("scheme/{i}/{j}/{k}/{n}");
                    for hint in HINTS {
                        let gate = Gate::ALL[(i + j + k + n) % 5];
                        let low = format!("{key}FixturePwd!42");
                        m.check(
                            &id,
                            gate,
                            hint,
                            &format!("{lead}{low}{tail}"),
                            &[("ENV_SECRET", &low)],
                        );
                        m.check(
                            &id,
                            gate,
                            hint,
                            &format!("{lead}{key}{KEY}{tail}"),
                            &[("API_KEY", KEY)],
                        );
                        m.check(
                            &id,
                            gate,
                            hint,
                            &format!("{lead}{key}{ENTROPY}{tail}"),
                            &[("SECRET", ENTROPY)],
                        );
                    }
                }
            }
        }
    }
    m.finish("Authorization payloads");
}

#[test]
fn compound_header_credentials_cover_all_parameters() {
    let mut coverage = Coverage::default();
    for (i, body) in [
        r#"Digest username="fixture", realm="demo", nonce="tokenvalue", response="FixturePwd!42""#,
        "AWS4-HMAC-SHA256 Credential=fixture/region, SignedHeaders=host, Signature=FixturePwd!42",
        r#"Signature keyId="fixture", algorithm="example", signature="FixturePwd!42""#,
        r#"OAuth oauth_consumer_key="fixture", oauth_signature="FixturePwd!42""#,
        "CustomAuth api=fixture, signed=FixturePwd!42",
        r#"Token token="FixturePwd!42""#,
    ]
    .iter()
    .enumerate()
    {
        for (j, key) in ["Authorization", "Proxy-Authorization"].iter().enumerate() {
            for (k, sep) in [" ", "\t", ""].iter().enumerate() {
                let line = format!("🧪\n{key}:{sep}{body}\r\nX-Version: v1");
                coverage.check(
                    &format!("compound/{i}/{j}/{k}"),
                    Gate::ALL[(i + j + k) % 5],
                    &line,
                    &["FixturePwd!42"],
                );
            }
        }
    }
    coverage.finish("Compound authentication fields");
}

#[test]
fn empty_and_dynamic_header_builders_do_not_supply_credentials() {
    let mut m = Matrix::new();
    for (i, scheme) in [
        "Bearer",
        "Basic",
        "token",
        "ApiKey",
        "DPoP",
        "NTLM",
        "Negotiate",
        "SharedKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, key) in ["Authorization", "Proxy-Authorization"].iter().enumerate() {
            let prefix = format!("{key}: {scheme} ");
            for (k, text) in [
                format!("let label = \"{prefix}\";"),
                format!("bytes.extend_from_slice(b\"{prefix}\");"),
                format!("write!(out, \"{prefix}{{}}\\r\\n\", token)?;"),
                format!("let request = format!(\"{prefix}{{current}}\");"),
                format!("const msg = `{prefix}${{auth.token}}`;"),
            ]
            .iter()
            .enumerate()
            {
                let id = format!("header-ref/{i}/{j}/{k}");
                for hint in HINTS {
                    m.check(&id, Gate::ALL[(i + j + k) % 5], hint, text, &[]);
                    let literal = match k {
                        0 => format!(r#"let msg = format!("{prefix}{{}}", "FixturePwd!42");"#),
                        1 => format!(r#"write!(out, "{prefix}{{0}}\r\n", "FixturePwd!42");"#),
                        2 => format!(r#"write!(out, "{prefix}{{}}\r\n", "FixturePwd!42");"#),
                        3 => format!(
                            r#"let request = format!("{prefix}{{current}}", current="FixturePwd!42");"#
                        ),
                        _ => {
                            format!(r#"println!("{prefix}{{1}} {{0}}", current, "FixturePwd!42");"#)
                        }
                    };
                    m.check(
                        &id,
                        Gate::ALL[(i + j + k) % 5],
                        hint,
                        &literal,
                        &[("ENV_SECRET", "FixturePwd!42")],
                    );
                }
            }
        }
    }
    m.finish("Header builders and literal arguments");
}

#[test]
fn authorization_type_fields_and_unknown_schemes_are_distinct() {
    let mut m = Matrix::new();
    for (i, code) in [
        "pub authorization: Option<HeaderValue>,",
        "let authorization: String = current.into();",
        "struct Request { authorization: String }",
        "interface Request { authorization: string | null }",
        "fn parse(authorization: Value) -> Option<String> { None }",
        "trait Authorization: Clone + Send {}",
        "pub authorization: Value, // header",
        "pub authorization: Value /* header */,",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            let gate = Gate::ALL[i % 5];
            let line = "Authorization: Example-Scheme FixturePwd!42";
            m.check(&format!("auth-type/{i}"), gate, hint, code, &[]);
            m.check(
                &format!("auth-type-mixed/{i}"),
                gate,
                hint,
                &format!("{code}\n{line}\n"),
                &[("ENV_SECRET", line)],
            );
        }
    }
    m.finish("Authorization code fields and extension schemes");
}

#[test]
fn compound_header_spacing_and_escapes_keep_the_full_value() {
    let mut coverage = Coverage::default();
    for (i, label) in ["Authorization", "Proxy-Authorization"].iter().enumerate() {
        for (j, name) in ["Digest", "OAuth", "Signature", "Vendor-Authentication"]
            .iter()
            .enumerate()
        {
            for (k, sep) in ["=", " = ", "= ", "  =", "\t=\t"].iter().enumerate() {
                for (p, key) in ["user", "signed-key-id", "keyId", "oauth_key"]
                    .iter()
                    .enumerate()
                {
                    let field =
                        format!(r#"{label}: {name} {key}{sep}"fixture", response="FixturePwd!42""#);
                    let code = format!(
                        "let line = \"{}\\r\\nAccept: text/plain\";",
                        field.replace('"', "\\\"")
                    );
                    let gate = Gate::ALL[(i + j + k + p) % 5];
                    for (n, item) in [&field, &code].iter().enumerate() {
                        let id = format!("header-ws/{i}/{j}/{k}/{p}/{n}");
                        coverage.check(&id, gate, item, &["FixturePwd!42"]);
                    }
                }
            }
        }
    }
    coverage.finish("Header parameter separators");
}

#[test]
fn inline_comments_on_type_annotations_cannot_hide_initializers() {
    let mut m = Matrix::new();
    for (i, key) in ["authorization", "password", "secret", "apiKey", "token"]
        .iter()
        .enumerate()
    {
        for (j, ty) in ["String", "Custom", "Option<&'a str>", "string", "&str"]
            .iter()
            .enumerate()
        {
            for (k, comment) in ["/* type */", "/* 🦕 */", "/* heading: sample */"]
                .iter()
                .enumerate()
            {
                let annotation = format!("{key}: {ty} {comment}");
                let assigned = format!(r#"{annotation} = "FixturePwd!42""#);
                for hint in HINTS {
                    let gate = Gate::ALL[(i + j + k) % 5];
                    let id = format!("arg-comment/{i}/{j}/{k}");
                    m.check(&id, gate, hint, &format!("pub {annotation},"), &[]);
                    m.check(
                        &id,
                        gate,
                        hint,
                        &format!("let {assigned};"),
                        &[("ENV_SECRET", &assigned)],
                    );
                }
            }
        }
    }
    m.finish("Inline annotations and defaults");
}

// Fixture keys are encoded in the input, but the reported span must use
// the original byte offsets so that the wire replacement covers every byte.
#[test]
fn unicode_escaped_json_labels_use_the_same_rules_as_decoded_labels() {
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "token",
        "private_key",
        "appSecret",
        "AUTHORIZATION",
        "X-API-Key",
        "apiKey",
        "databaseUrl",
        "refresh_token",
        "passwd",
        "passphrase",
    ]
    .iter()
    .enumerate()
    {
        for j in 0..=key.len() {
            let encoded: String = key
                .bytes()
                .enumerate()
                .map(|(index, c)| {
                    if index == j || j == key.len() {
                        format!("\\u{c:04X}")
                    } else {
                        char::from(c).to_string()
                    }
                })
                .collect();
            for (k, (data, protected)) in [
                (r#""FixturePwd!42""#, true),
                (r#""Fixture\u0020Pwd""#, true),
                (r#"{"value":"secret"}"#, true),
                ("72942", true),
                (r#"["short","demo"]"#, true),
                (r#"{"type":"string","format":"password"}"#, false),
                ("null", false),
                (r#""""#, false),
                ("[]", false),
            ]
            .iter()
            .enumerate()
            {
                let field = format!(r#""{encoded}":{data}"#);
                let text = format!(r#"🦕 {{"meta":{{{field}}},"ok":true}}"#);
                let expected = [("ENV_SECRET", field.as_str())];
                for hint in HINTS {
                    m.check(
                        &format!("escaped/{i}/{j}/{k}"),
                        Gate::ALL[(i + j + k) % 5],
                        hint,
                        &text,
                        if *protected { &expected } else { &[] },
                    );
                }
            }
        }
    }
    m.finish("Escaped JSON keys");
}

#[test]
fn escaped_json_metadata_and_unrelated_suffixes_stay_clean() {
    let mut m = Matrix::new();
    for (i, key) in [
        r#"pass\u0077ord_length"#,
        r#"api\u004beyType"#,
        r#"notpa\u0073sword"#,
        r#"password\u0048ash"#,
        r#"to\u006benize"#,
        r#"secr\u0065tsManager"#,
        r#"authorization\u005fheader"#,
        r#"pass\\u0077ord"#,
        r#"pass\u005cu0077ord"#,
        r#"X\u002dAPI-Key-Id"#,
    ]
    .iter()
    .enumerate()
    {
        for (j, data) in [
            r#""string""#,
            r#""test""#,
            "122",
            "null",
            r#"{"type":"string"}"#,
        ]
        .iter()
        .enumerate()
        {
            let id = format!("escaped-meta/{i}/{j}");
            let clean = format!(r#"{{"{key}":{data}}}"#);
            let field = r#""\u0070assword":"FixturePwd!42""#;
            let mixed = format!("🧪\n[{clean},{{{field}}}]");
            for hint in HINTS {
                let gate = Gate::ALL[(i + j) % 5];
                m.check(&id, gate, hint, &clean, &[]);
                m.check(&id, gate, hint, &mixed, &[("ENV_SECRET", field)]);
            }
        }
    }
    m.finish("Escaped JSON non-credentials");
}

#[test]
fn single_opaque_header_values_remain_protected_with_trailing_whitespace() {
    let mut m = Matrix::new();
    for (i, label) in ["Authorization", "Proxy-Authorization"].iter().enumerate() {
        for (j, token) in [
            "FixturePwd42",
            "fixture",
            "opaque_1",
            "demo-token-2",
            "secret.42",
        ]
        .iter()
        .enumerate()
        {
            for (k, gap) in ["", " ", "\t", "    ", " \t "].iter().enumerate() {
                let field = format!("{label}: {token}");
                for (n, (lead, tail)) in [
                    ("", ""),
                    ("", "\r\nAccept: text/plain"),
                    ("// ", "\nlet n = 2;"),
                    ("let data = b\"", "\";"),
                    ("curl -H '", "' /"),
                ]
                .iter()
                .enumerate()
                {
                    let text = format!("{lead}{field}{gap}{tail}");
                    for hint in HINTS {
                        m.check(
                            &format!("opaque-header/{i}/{j}/{k}/{n}"),
                            Gate::ALL[(i + j + k + n) % 5],
                            hint,
                            &text,
                            &[("ENV_SECRET", &field)],
                        );
                    }
                }
            }
        }
    }
    m.finish("Opaque single header words");
}

#[test]
fn json_whitespace_and_escaped_names_preserve_exact_offsets_and_provider_priority() {
    let mut m = Matrix::new();
    for (i, label) in [
        "password",
        "X-API-Key",
        r#"p\u0061ssword"#,
        r#"app\u0054oken"#,
    ]
    .iter()
    .enumerate()
    {
        for (j, before) in ["", " ", "\r\n", "\n\t"].iter().enumerate() {
            for (k, after) in ["", " \t", "\n", " \r\n "].iter().enumerate() {
                for (n, (value, tag)) in [
                    (r#""FixturePwd!42""#.to_string(), Some("ENV_SECRET")),
                    ("73429".into(), Some("ENV_SECRET")),
                    ("-6.02e-23".into(), Some("ENV_SECRET")),
                    (r#"{"value":"low"}"#.into(), Some("ENV_SECRET")),
                    (format!(r#""{KEY}""#), Some("API_KEY")),
                    (format!(r#""{ENTROPY}""#), Some("SECRET")),
                    ("null".into(), None),
                    ("true".into(), None),
                    ("false".into(), None),
                    (r#"{"type":"string"}"#.into(), None),
                ]
                .iter()
                .enumerate()
                {
                    let field = format!(r#""{label}"{before}:{after}{value}"#);
                    let text = format!("🧪\n{{\"meta\": {{ {field}, \"ok\": true }} }}");
                    let wanted = tag.map(|t| {
                        (
                            t,
                            match t {
                                "API_KEY" => KEY,
                                "SECRET" => ENTROPY,
                                _ => field.as_str(),
                            },
                        )
                    });
                    for hint in HINTS {
                        m.check(
                            &format!("json-whitespace/{i}/{j}/{k}/{n}"),
                            Gate::ALL[(i + j + k + n) % 5],
                            hint,
                            &text,
                            wanted.as_slice(),
                        );
                    }
                }
            }
        }
    }
    m.finish("JSON whitespace and provider priority");
}

#[test]
fn quoted_authentication_payloads_include_the_entire_literal() {
    let mut coverage = Coverage::default();
    for (i, label) in ["Authorization", "Proxy-Authorization"].iter().enumerate() {
        for (j, scheme) in ["Bearer", "Client-Token", "Digest", "Key", "Vendor"]
            .iter()
            .enumerate()
        {
            for (k, gap) in [" ", "   ", "\t"].iter().enumerate() {
                let header = format!(r#"{label}: {scheme}{gap}"fixture word!42""#);
                for (n, item) in [
                    format!("{header}\r\nAccept: text/plain"),
                    format!("curl -H '{header}' /"),
                    format!(
                        "let h = \"{}\\r\\nAccept: text/plain\";",
                        header.replace('"', "\\\"")
                    ),
                    format!("// {header}\nconst OK: usize = 0;"),
                ]
                .iter()
                .enumerate()
                {
                    let gate = Gate::ALL[(i + j + k + n) % 5];
                    coverage.check(
                        &format!("quote-header/{i}/{j}/{k}/{n}"),
                        gate,
                        item,
                        &["fixture word!42"],
                    );
                }
            }
        }
    }
    coverage.finish("Quoted authentication payloads");
}
