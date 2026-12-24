//! Source snippets from the independent review and paired synthetic data.
use super::*;

#[test]
fn secondary_source_review_and_sensitive_controls() {
    // Additional reproductions from a package-wide review with the same
    // syntax, using synthetic data and independently calculated progressions.
    let mut m = Matrix::new();
    for (i, snippet) in [
        "///       token          = 1*tchar",
        "// token = 1*tchar",
        "/// token = 1*ALPHA",
        "// token = 1*( ALPHA / DIGIT )",
        "/// token = 1*VCHAR",
        "fn login<T,U>(username: T, password: U) {}",
        "        password: U,",
        "    api_key: K,",
        "pub(crate) token: AccessToken,",
        "fn check(password: UserPassword, token: LoginToken) {}",
        "fn check(aws_secret_access_key: Option<String>) {}",
        r#"let msg = format!("duplicate key: `{key}`");
        return Err(de::Error::custom(msg));
        }
        Ok("ok")"#,
        r#"let msg = format!("unknown key: `{field}`");"#,
        r#"return Err(format!("invalid key: `{name}`"));"#,
        "    //  0      1      2      3      4      5      6      7      8      9",
        "    /// 0  1  2  3  4  5  6  7  8  9",
        "    //  0   1   2   3   4   5   6   7   8   9   A   B   C   D   E   F",
        r#"(303, SEE_OTHER, "See Other");"#,
        r#"(304, NOT_MODIFIED, "Not Modified");"#,
        "pub const TOKEN: &str = \"$format::private::Number\";",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("secondary-clean/{i}"),
                Gate::ToolResult,
                hint,
                snippet,
                &[],
            );
            let mixed = format!("{snippet}\n// {KEY}\n// {EMAIL}");
            m.check(
                &format!("secondary-mixed/{i}"),
                Gate::ToolResult,
                hint,
                &mixed,
                &[("API_KEY", KEY), ("EMAIL", EMAIL)],
            );
        }
    }
    for (i, (text, tag, value)) in [
        (
            "raw_form(\"user=fixture&password=synth%20value\").await;",
            "ENV_SECRET",
            "password=synth%20value",
        ),
        ("// password = 1*tchar", "ENV_SECRET", "password = 1*tchar"),
        ("APP_TOKEN=1*tchar", "ENV_SECRET", "APP_TOKEN=1*tchar"),
        (
            "let token = \"1*tchar\";",
            "ENV_SECRET",
            "token = \"1*tchar\"",
        ),
        ("password: \"U\",", "ENV_SECRET", "password: \"U\""),
        (
            "password: \"AccessToken\",",
            "ENV_SECRET",
            "password: \"AccessToken\"",
        ),
        (
            "let password: UserPassword = \"FixturePwd!42\";",
            "ENV_SECRET",
            "password: UserPassword = \"FixturePwd!42\"",
        ),
        (
            "// Telefon: 0 5 0 4 0 1 0 2 0 3",
            "TELEFON",
            "0 5 0 4 0 1 0 2 0 3",
        ),
        ("// 0 5 0 4 0 1 0 2 0 3", "TELEFON", "0 5 0 4 0 1 0 2 0 3"),
        (
            "//! street: \"10 Example Street\".to_owned(),",
            "ADRESSE",
            "10 Example Street",
        ),
        (
            "/// {\"street\":\"10 Example Street\"}",
            "ADRESSE",
            "10 Example Street",
        ),
        (
            "//! {\"name\": \"Sabine Richter\"},",
            "PERSON",
            "Sabine Richter",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("secondary-data/{i}"),
                Gate::RagChunk,
                hint,
                text,
                &[(tag, value)],
            );
        }
    }
    m.finish("Follow-up source review");
}

#[test]
fn rust_parser_tokens_and_lookups_are_syntax_even_with_sensitive_names() {
    let mut m = Matrix::new();
    for (i, key) in [
        "token",
        "struct_token",
        "eq_token",
        "semi_token",
        "bracket_token",
        "group_token",
        "type_token",
        "api_token",
        "service_password",
        "secret",
        "key",
        "session_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, ty) in [
            "Token![struct]",
            "Token![;]",
            "Token![=]",
            "Token![<]",
            "Token![>]",
            "Token![:]",
            "Token![=>]",
            "Token![.]",
            "TokenTree",
            "Option<Token![;]>",
            "Token![..]",
            "Option<Token![::]>",
            "Option<Token![=]>",
            "Option<Token![<]>",
            "Option<Token![>]>",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("    pub {key}: {ty},"),
                format!("fn parse({key}: {ty}) -> Self {{"),
                format!("/// {key}: {ty},"),
                format!("let {key}: {ty} = input.parse()?;"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("rust-type/{i}/{j}/{p}"),
                    Gate::ToolResult,
                    HINTS[p],
                    code,
                    &[],
                );
            }
        }
        for (j, expr) in [
            "input.parse()?",
            "self.inner.clone()",
            "current.token",
            "self.field.clone()",
            "input.parse::<kw::string>()?",
            "input.parse::<Token![struct]>()?",
            "Token![.](dot_token.span)",
            "<Token![:]>::default()",
            "<Token![<]>::default()",
            "bracketed!(content in input)",
            "parenthesized!(content in input)",
            "Token![<](span)",
            "Default::default()",
            "self.eq_token",
            "stream.next().unwrap_or_default()",
            "group.span()",
            "source.map(Into::into)",
            "None",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("    {key}: {expr},"),
                format!("    ///  {key}: {expr},"),
                format!("let {key} = {expr};"),
                format!("Self {{ {key}: {expr}, other: true }}"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("rust-expr/{i}/{j}/{p}"),
                    Gate::RagChunk,
                    HINTS[p],
                    code,
                    &[],
                );
            }
        }
        for (j, value) in [
            "Token![struct]",
            "input.parse()?",
            "self.inner.clone()",
            "self.eq_token",
            "<Token![:]>::default()",
            "None",
        ]
        .iter()
        .enumerate()
        {
            for name in ["APP_PASSWORD", "APP_TOKEN", "APP_SECRET"] {
                let env = format!("{name}={value}");
                let code = format!("pub {key}: Token![struct],\n{env}\n");
                m.check(
                    &format!("rust-adjacent/{i}/{j}"),
                    Gate::ToolResult,
                    ContentHint::Code,
                    &code,
                    &[("ENV_SECRET", &env)],
                );
            }
        }
    }
    m.finish("Rust parser type and expression syntax");
}

#[test]
fn header_builders_paths_and_flags_keep_literal_and_malformed_credentials_visible() {
    let mut m = Matrix::new();
    for (i,code) in [
        r#"buf.extend_from_slice(b"Proxy-Authorization: ");"#,
        r#"let key = "Authorization: ";"#,
        r#"let scheme = "Authorization: Bearer ";"#,
        r#"buf.extend_from_slice(b"Authorization: Basic ");"#,
        r#"let label = 'API_KEY=';"#,
        r#"let text = "failed to parse RSA private key: InvalidEncoding".into();"#,
        r#"let key = PrivatePkcs8KeyDer::from(&include_bytes!("../../testdata/edwards-key.der")[..]);"#,
        r#"let key = PrivateKeyDer::from(include_bytes!("../synthetic/fixture-key.der"));"#,
        "let has_username_or_password = self.byte_at(self.host_start - 1) == b'@';",
        "    has_password = true;",
        "let has_password = !user_info.is_empty();",
        "let has_api_token = request.headers().contains_key(\"Authorization\");",
        "if has_password == false { return; }",
        "let password = header.get(\"Authorization\");",
        "let token = request.headers.get(\"X-API-Key\");",
        "const apiKey = request.headers.get('X-Api-Key');",
        "let password = std::env::var(\"APP_PASSWORD\")?; // valid lookup",
        "let secret = std::env::var(\"APP_SECRET\").unwrap_or_default();",
        "const token = process.env[\"APPLICATION_TOKEN\"];",
        "return {token: process.env.TOKEN, password: process.env.PASSWORD};",
        "let api_key = input.api_key.clone().unwrap_or_default();",
    ].iter().enumerate() {
        for hint in HINTS {
            m.check(&format!("builders/{i}"),Gate::ToolResult,hint,code,&[]);
            let mixed=format!("{code}\n// {KEY}");
            m.check(&format!("builders-mixed/{i}"),Gate::ToolResult,hint,&mixed,&[("API_KEY",KEY)]);
        }
    }
    for (i, (code, tag, raw)) in [
        (
            "has_password = \"FixturePwd!42\"",
            "ENV_SECRET",
            "has_password = \"FixturePwd!42\"",
        ),
        ("HAS_PASSWORD=true", "ENV_SECRET", "HAS_PASSWORD=true"),
        (
            "APP_TOKEN=header.get(foo)",
            "ENV_SECRET",
            "APP_TOKEN=header.get(foo)",
        ),
        (
            "let key = include_bytes!(\"sk_live_SyntheticFixture00001234\");",
            "API_KEY",
            KEY,
        ),
        (
            "let password = \"include_bytes!(file)\";",
            "ENV_SECRET",
            "password = \"include_bytes!(file)\"",
        ),
        (
            "Authorization: Basic Rml4dHVyZQ==",
            "ENV_SECRET",
            "Authorization: Basic Rml4dHVyZQ==",
        ),
        (
            "let msg = \"Authorization: Bearer FixturePwd!42\";",
            "ENV_SECRET",
            "Authorization: Bearer FixturePwd!42",
        ),
        (
            "let msg = \"API_KEY=FixturePwd!42\";",
            "ENV_SECRET",
            "API_KEY=FixturePwd!42",
        ),
        (
            "let msg = 'APP_PASSWORD=FixturePwd!42';",
            "ENV_SECRET",
            "APP_PASSWORD=FixturePwd!42",
        ),
        (
            "// password: FixturePwd!42",
            "ENV_SECRET",
            "password: FixturePwd!42",
        ),
        (
            "const token = getter.get(\"FixturePwd!42\");",
            "ENV_SECRET",
            "token = getter.get(\"FixturePwd!42\"",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("builder-data/{i}"),
                Gate::UserPrompt,
                hint,
                code,
                &[(tag, raw)],
            );
        }
    }
    for bad in [
        "password: \"FixturePwd",
        "let token = Some(\"FixturePwd",
        "let token = \"FixturePwd",
        "APP_TOKEN=\"FixturePwd",
        "Authorization: \"FixturePwd",
    ] {
        let err = m
            .stage1
            .detect(&ScanInput::new(bad, Gate::ToolResult))
            .unwrap_err();
        assert_eq!(ShieldError::from(err).http_status(), 503);
    }
    eprintln!("Unterminated headers: 5 checks, 0 failures");
    m.finish("Header builders and literal data");
}

#[test]
fn rust_and_ffi_types_are_declarations_and_do_not_waive_value_assignments() {
    let mut m = Matrix::new();
    for (i, key) in [
        "key",
        "access_key",
        "auth_token",
        "Key",
        "Token",
        "Password",
        "Secret",
        "PrivateKey",
        "user_password",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, ty) in [
            "u16",
            "i16",
            "i32",
            "isize",
            "i128",
            "u128",
            "c_uint",
            "c_int",
            "c_void",
            "*mut *mut c_void",
            "*const *const u8",
            "HANDLE",
            "ULONG_PTR",
            "USER_ACCESS_HANDLE",
            "KEY_SCHEDULE_HANDLE",
            "WLAN32_CREDENTIAL_HANDLE",
            "UINT32",
            "DWORD64",
            "PaddedBlockEncryptingKey",
            "PaddedBlockDecryptingKey",
            "(u8, u8)",
            "(u8, u8, u8)",
            "(Option<AccessKey>, Token<'a>)",
            "&'a (u16, u32)",
            "Result<(u8, u8), Error>",
            "Token + Copy",
            "Clone + Send + Sync + 'static",
            "Option<&'static mut **const i16>",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("    {key}: {ty},"),
                format!("fn parse({key}: {ty}, x: &[u8]) -> Result<(), E>"),
                format!("pub(crate) {key}: {ty},"),
                format!("struct Example {{ {key}: {ty}, next: () }}"),
                format!("///     {key}: {ty},"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("ffi-type/{i}/{j}/{p}"),
                    Gate::ALL[p],
                    HINTS[(i + j + p) % 4],
                    code,
                    &[],
                );
            }
        }
        for (j, ty) in [
            "PrivateKey",
            "AccessToken",
            "PaddedBlockDecryptingKey",
            "RegistryKey",
            "TOKEN_TYPE",
            "USER_ACCESS_HANDLE",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("pub const {key}: {ty} = {ty}(Value::Empty);"),
                format!("let {key}: {ty} = {ty}::from_parts(kind, data);"),
                format!("pub type {key} = {ty};"),
                format!("/// impl Trait for {key} {{ type Item = {ty}; }}"),
                format!("fn parse<T>(item: T) where <T as Stream>::{key}: Clone + Copy, {{ }}"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("ffi-expr/{i}/{j}/{p}"),
                    Gate::ALL[p],
                    HINTS[(i + j + p) % 4],
                    code,
                    &[],
                );
            }
        }
        for (j, ty) in [
            "&str",
            "&'static str",
            "Option<String>",
            "Result<(u8, u8), E>",
            "USER_ACCESS_HANDLE",
            "PaddedBlockDecryptingKey",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("pub const {key}: {ty} = \"{ENTROPY}\";");
            m.check(
                &format!("ffi-value/{i}/{j}"),
                Gate::ALL[j % 5],
                HINTS[i % 4],
                &code,
                &[("SECRET", ENTROPY)],
            );
        }
    }
    m.finish("Rust traits, FFI types and initializers");
}

#[test]
fn calls_indexes_patterns_and_enum_tags_have_data_controls() {
    let mut m = Matrix::new();
    for (i, code) in [
        "pub trait Token: private::Sealed {",
        "trait Token: Sealed {",
        "/// `token: Token`: caller-chosen index",
        "    where_token: Where {\n         span: Span::call_site(),\n    },",
        "    colon_token: Colon {\n        spans: [Span::call_site()],\n    },",
        "    token: match &conn.side {\n        Side::Client { token } => token.clone(),\n    },",
        "    key: table.entries[entry_index][i],",
        "    private_key: $private_key,",
        "    generate_private_key: x12345_generate_private_key,",
        "    generate_private_key: $generate_private_key,",
        "    session_key: &*current.key.as_ref(),",
        "    key = PrivateServiceKey::from_parts(kind, data);",
        "    key = Member::from_parts(kind, data);",
        "let key = &*self.lookup_or_insert_with(|| self.build_internal_value(id));",
        "let slab_key = *self.lookup.get(server_name)?;",
        "let mut where_token = quote! { where };",
        "let token = quote! { #input };",
        "pub(crate) const LOCAL_STORE: RegistryKey = RegistryKey(Repr::LocalStore);",
        "pub const META_PUBLIC: CREDENTIAL_TOKEN = 1;",
        "pub type HIDDEN_PRIVATE_KEY = PUBLIC_HANDLE;",
        "enum Entry { Alpha = 0x01,\n    NEW_TOKEN = 0x07,\n    Next = 0x08,\n}",
        "enum Access {\n    Basic = 0,\n    UserPassword = 1,\n    Other = 2,\n}",
        "ENUM!{enum Type {\n    AccessToken = 0x1,\n    SessionToken = 0x2,\n}}",
        "pub enum Kind {\n    Password = \"password\",\n    Token = \"token\",\n}",
        "pub enum Credential { Password = \"password\", Token = \"token\" }",
        "/// token = <token, defined in [RFC1234], Section 2.2>",
        "// token          = 1*<any CHAR except CTLs or separators>",
        "let line = format!(\"Proxy-Authorization: basic {}\\r\\n\", value);",
        "write!(out, \"Authorization: Bearer {}\\r\\n\", token)?;",
        "let req = format!(\"Authorization: Bearer {token}\");",
        "let key: Key = \"ab\".parse().expect(\"Parsing the identifier should succeed.\");",
        "/// let key: Key = \"k0\".parse().expect(\"Invalid input for a Key.\");",
        "let key = r\"SOFTWARE\\Example\\Fixture Studio\\Toolchains\\v9.0\";",
        "let key = r\"SOFTWARE\\WOW6432Node\\Example\\FixtureStudio\\SxS\\VS9\";",
        "const KEY: &[u8] = b\"runtime.dynamic.workload_type\\0\";",
    ]
    .iter()
    .enumerate()
    {
        for (j, hint) in HINTS.into_iter().enumerate() {
            m.check(
                &format!("call-position/{i}/{j}"),
                Gate::ALL[i % 5],
                hint,
                code,
                &[],
            );
            let data = format!("{code}\n// password: FixturePwd!42");
            m.check(
                &format!("call-adjacent/{i}/{j}"),
                Gate::ALL[i % 5],
                hint,
                &data,
                &[("ENV_SECRET", "password: FixturePwd!42")],
            );
        }
    }
    for (i, raw) in [
        "APP_TOKEN=0x07,",
        "APP_TOKEN=0x17",
        "PASSWORD=1,",
        "TOKEN=1",
        "APP_SECRET=REGISTRY_HANDLE",
        "APP_SECRET=PrivateServiceKey::from_parts(kind,data)",
        "APP_SECRET=entry.other[index]",
        "SECRET=$name",
        "SECRET=quote!{}",
        "TOKEN=0x01",
        "PASSWORD=\"password\"",
        "TOKEN=\"token\"",
        "APP_PASSWORD=\"SOFTWARE\\\\Example\\\\LongRegistry\\\\Key\"",
        "TOKEN=1*<any>",
        "TOKEN={}",
        "APP_SECRET=--",
        "PRIVATE_KEY=FixturePwd!42",
    ]
    .iter()
    .enumerate()
    {
        for (j, lead) in ["", "export ", "    ", "# config\n"].iter().enumerate() {
            let text = format!("{lead}{raw}\n");
            m.check(
                &format!("ambiguous-call/{i}/{j}"),
                Gate::ALL[i % 5],
                HINTS[j],
                &text,
                &[("ENV_SECRET", raw)],
            );
        }
    }
    m.finish("Calls, declarations, enum tags and neighboring values");
}

#[test]
fn parameter_modifiers_associated_types_and_macro_discriminants_are_not_data() {
    let mut m = Matrix::new();
    for (i, key) in [
        "secret",
        "password",
        "api_key",
        "token",
        "user_token",
        "private_key",
    ]
    .iter()
    .enumerate()
    {
        for (j, ty) in ["u8", "TokenTree", "Credential", "H_CRED", "AuthToken"]
            .iter()
            .enumerate()
        {
            for (p, code) in [
                format!("fn parse(mut {key}: {ty}, span: Span) -> Result<()> {{"),
                format!("fn parse(ref {key}: {ty}, span: Span) -> Result<()> {{"),
                format!("where T::{key}: {ty},"),
                format!("        P::{key}: {ty},"),
                format!("    <Input as Stream>::{key}: {ty},"),
                format!("    <I as Stream>::{key}: {ty} + Clone,"),
                format!("let mut {key} = [0; BYTE_LEN];"),
                format!("let mut {key}: [u8; 32] = [0u8; 32];"),
                format!("let mut {key} = [42u8; 32];\nzeroize::zeroize_bytes(&mut {key});"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("modifier/{i}/{j}/{p}"),
                    Gate::ALL[j],
                    HINTS[p % 4],
                    code,
                    &[],
                );
            }
        }
        let name = key.to_ascii_uppercase();
        for (j, code) in [
            format!("variants! {{\n    PING = 0x01,\n    RESET = 0x02,\n    {name} = 0x03,\n}}"),
            format!("variants! {{\n    FIRST = 1,\n    {name} = 2,\n    LAST = 3,\n}}"),
            format!("pub enum Foo {{\n    A = 10,\n    {name} = 20,\n    C = 30,\n}}"),
            format!("pub enum Foo {{ {name} = 0x00, }}"),
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("enum-context/{i}/{j}"),
                Gate::ALL[i % 5],
                HINTS[j % 4],
                code,
                &[],
            );
        }
    }
    m.finish("Modified arguments, trait bounds, buffer initialization and enum tags");
}

#[test]
fn absolute_paths_and_long_generated_discriminants_stay_code() {
    let mut m = Matrix::new();
    let mut long = "pub enum Attr {\n".to_owned();
    for n in 0..330 {
        long.push_str(&format!("EXAMPLE_NETWORK_OFFLOAD_FIELD_{n} = {n},\n"));
    }
    for (i, key) in ["password", "user_token", "Secret", "PrivateKey", "API_KEY"]
        .iter()
        .enumerate()
    {
        for (j, ty) in [
            "::std::ffi::c_void",
            "::example::core::OPAQUE_HANDLE",
            "::core::ffi::c_char",
            "::vendor::SDK::Security::ACCESS_HANDLE",
        ]
        .iter()
        .enumerate()
        {
            for (p, code) in [
                format!("pub {key}: {ty},"),
                format!("    pub {key}: {ty},"),
                format!("fn process({key}: {ty}) -> bool {{"),
                format!("let mut {key}: {ty} = [0; BYTE_LEN];"),
                format!(
                    "{long}EXAMPLE_NETWORK_{} = 330,\nEXAMPLE_NETWORK_FLAGS = 331,\n}}",
                    key.to_ascii_uppercase()
                ),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("qualified/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    HINTS[j],
                    code,
                    &[],
                );
            }
        }
    }
    m.finish("Absolute Rust paths and generated enumerations");
}

#[test]
fn chained_string_trimming_never_exempts_literal_defaults() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["token", "password", "api_key", "clientSecret"]
        .iter()
        .enumerate()
    {
        let gate = Gate::ALL[i];
        for (j, separator) in ["", "\n        ", "\r\n "].iter().enumerate() {
            let chain = format!(
                "let {key} = token{separator}.trim_start_matches(['&', '*']){separator}.trim_end_matches([';', ',', '}}', '?'])"
            );
            for hint in HINTS {
                m.check(
                    &format!("trim/{i}/{j}"),
                    gate,
                    hint,
                    &format!("{chain};"),
                    &[],
                );
            }
            for (p, value) in ["FixturePwd!42", "demo", KEY, ENTROPY].iter().enumerate() {
                for (n, src) in [
                    format!("{chain}.unwrap_or(\"{value}\");"),
                    format!("{chain}.trim_matches(\"{value}\");"),
                    format!("{chain};\n// password={value}"),
                    format!("let {key} = token.trim_matches(\"{value}\").trim_end_matches('!');"),
                ]
                .iter()
                .enumerate()
                {
                    c.check(&format!("trim-data/{i}/{j}/{p}/{n}"), gate, src, &[value]);
                }
            }
        }
    }
    c.finish("String trim arguments and fallbacks");
    m.finish("Chained string trimming");
}

#[test]
fn string_delimiters_are_not_secrets_but_fallbacks_and_opaque_arguments_are() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "token",
        "password",
        "api_key",
        "authorization",
        "clientSecret",
        "accessToken",
    ]
    .iter()
    .enumerate()
    {
        for (j, method) in [
            "strip_prefix",
            "strip_suffix",
            "split",
            "split_once",
            "rsplit_once",
            "trim_start_matches",
            "trim_end_matches",
            "trim_matches",
        ]
        .iter()
        .enumerate()
        {
            for (p, symbol) in [
                "\"::\"",
                "\"=\"",
                "':'",
                "'&'",
                "\"/\"",
                "\".\"",
                "['&', '*']",
                "[',', ';']",
                "[';', ',', '}', '?']",
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(i + j + p) % 5];
                let id = format!("delimiter/{i}/{j}/{p}");
                for (n, suffix) in ["", ".unwrap_or(current)", "?", ".unwrap_or_default()"]
                    .iter()
                    .enumerate()
                {
                    let text = format!("let {key} = value.{method}({symbol}){suffix};");
                    m.check(&format!("{id}/{n}"), gate, HINTS[n], &text, &[]);
                    let data = format!("{text}\n// password=FixturePwd!42");
                    m.check(
                        &format!("{id}/{n}-data"),
                        gate,
                        HINTS[n],
                        &data,
                        &[("ENV_SECRET", "password=FixturePwd!42")],
                    );
                }
                let fallback =
                    format!("let {key} = value.{method}({symbol}).unwrap_or(\"FixturePwd!42\");");
                c.check(
                    &format!("fallback/{id}"),
                    gate,
                    &fallback,
                    &["FixturePwd!42"],
                );
            }
            for (p, raw) in ["FixturePwd!42", ENTROPY, KEY, "demo", "!!!!!!!!!!!!!!"]
                .iter()
                .enumerate()
            {
                let text = format!("let {key} = value.{method}(\"{raw}\");");
                c.check(
                    &format!("opaque-argument/{i}/{j}/{p}"),
                    Gate::ALL[p],
                    &text,
                    &[raw],
                );
            }
        }
        for (j, tag) in ["::", "=", "/", "&", "."].iter().enumerate() {
            for (n, expr) in [
                format!("\"{tag}\""),
                format!("Some(\"{tag}\")"),
                format!("build(\"{tag}\")"),
                format!("value.prefix(\"{tag}\")"),
            ]
            .iter()
            .enumerate()
            {
                let code = format!("let {key} = {expr};");
                // Start after the assignment for delimiters like '='.
                let full = format!("\"{tag}\"");
                let expected = format!(
                    "{key} = {}",
                    &expr[..expr.rfind(&full).unwrap() + full.len()]
                );
                m.check(
                    &format!("opaque-separator/{i}/{j}/{n}"),
                    Gate::ALL[j],
                    HINTS[n],
                    &code,
                    &[("ENV_SECRET", &expected)],
                );
            }
        }
    }
    m.finish("Delimiter methods, neighbors, and identical literals");
    c.finish("Opaque string method arguments and actual defaults");
}

#[test]
fn dynamic_width_and_radix_formatting_keep_hardcoded_arguments_visible() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ["token", "apiKey", "password", "secret", "authorization"]
        .iter()
        .enumerate()
    {
        for (j, control) in [
            "{:032x}",
            "{:02X}",
            "{:016b}",
            "{:?}",
            "{:#x}",
            "{0:06}",
            "{0:x?}",
            "{value:08X}",
            "{:o}",
            "{:e}",
        ]
        .iter()
        .enumerate()
        {
            for (p, expr) in [
                "format!(FORMAT)",
                "String::from(format!(FORMAT))",
                "HeaderValue::from_str(&format!(FORMAT)).map_err(|_| invalid())?",
                "encode(&format!(FORMAT))",
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(i + j + p) % 5];
                let id = format!("format-control/{i}/{j}/{p}");
                let code = |input: &str| {
                    let named = if control.starts_with("{value") {
                        "value = "
                    } else {
                        ""
                    };
                    let args = format!("\"{control}\", {named}{input}");
                    format!("let mut {key} = {};", expr.replace("FORMAT", &args))
                };
                for (n, input) in [
                    "value",
                    "u128::from_be_bytes(random)",
                    "item.code()",
                    "state.current",
                ]
                .iter()
                .enumerate()
                {
                    m.check(&format!("{id}/{n}"), gate, HINTS[n], &code(input), &[]);
                }
                for (n, input) in [
                    "\"FixturePwd!42\"",
                    "142573",
                    "fallback.unwrap_or(\"FixturePwd!42\")",
                ]
                .iter()
                .enumerate()
                {
                    let literal = if n == 1 { "142573" } else { "FixturePwd!42" };
                    c.check(
                        &format!("format-arg/{id}/{n}"),
                        gate,
                        &code(input),
                        &[literal],
                    );
                }
            }
        }
    }
    m.finish("Dynamic widths and formatting controls");
    c.finish("Hardcoded formatting arguments");
}

#[test]
fn tokenizer_sentinels_are_metadata_only_in_matching_source_fields() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, name) in ["unk", "pad", "cls", "sep", "mask", "bos", "eos"]
        .iter()
        .enumerate()
    {
        let marker = format!("[{}]", name.to_ascii_uppercase());
        for (j, suffix) in [".to_owned()", ".to_string()", ".into()"]
            .iter()
            .enumerate()
        {
            let code = format!(
                "let tokenizer = Tokenizer {{\n    {name}_token: \"{marker}\"{suffix},\n}};"
            );
            let gate = Gate::ALL[(i + j) % 5];
            let id = format!("tokenizer/{i}/{j}");
            for hint in HINTS {
                m.check(&id, gate, hint, &code, &[]);
                let data = format!("{code}\n// password=FixturePwd!42");
                m.check(
                    &format!("neighbor/{id}"),
                    gate,
                    hint,
                    &data,
                    &[("ENV_SECRET", "password=FixturePwd!42")],
                );
            }
            for (p, entry) in [
                (format!("APP_TOKEN={marker}"), marker.as_str()),
                (format!("{name}_token=\"{marker}\""), marker.as_str()),
                (
                    format!("let {name}_token = \"{marker}\"{suffix};"),
                    marker.as_str(),
                ),
                (
                    format!("{{\"{name}_token\":\"{marker}\"}}"),
                    marker.as_str(),
                ),
                (
                    format!("    session_token: \"{marker}\"{suffix},"),
                    marker.as_str(),
                ),
                (code.replace(&marker, "FixturePwd!42"), "FixturePwd!42"),
                (code.replace(&marker, ENTROPY), ENTROPY),
            ]
            .iter()
            .enumerate()
            {
                c.check(
                    &format!("tokenizer-data/{i}/{j}/{p}"),
                    gate,
                    &entry.0,
                    &[entry.1],
                );
            }
        }
    }
    m.finish("Tokenizer metadata");
    c.finish("Credentials near tokenizer fields and in external data");
}
