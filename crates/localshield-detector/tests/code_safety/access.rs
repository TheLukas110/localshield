//! Synthetic developer workflows that read or write credentials. Accessor
//! names and field selectors alone must not trigger a block. Literal values,
//! fallback operands and independently embedded data must still be covered.
use super::*;

const BINDINGS: [&str; 5] = ["password", "token", "client_secret", "APP_TOKEN", "apiKey"];

const READS: [&str; 32] = [
    r#"localStorage.getItem("access_token")"#,
    r#"sessionStorage.getItem("token")"#,
    r#"localStorage.getItem("auth_token") ?? """#,
    r#"request.body["password"]"#,
    r#"response.data["token"]"#,
    r#"data["password"]"#,
    r#"request.POST.get("token")"#,
    r#"request.GET.get("token")"#,
    r#"request.args.get("token")"#,
    r#"request.form.get("client_secret")"#,
    r#"config.get("password")"#,
    r#"settings.get("APP_TOKEN", None)"#,
    r#"properties.getProperty("password")"#,
    r#"properties.getProperty("db.password")"#,
    r#"cookies.get("token")"#,
    r#"request.cookies.get("accessToken")?.value"#,
    r#"request.cookies.get("access_token").value"#,
    r#"request.getHeader("Authorization")"#,
    r#"req.get("authorization")"#,
    r#"req.header("X-Api-Key")"#,
    r#"req.headers().get("authorization")"#,
    r#"req.headers.get("authorization")"#,
    r#"req.headers["authorization"]"#,
    r#"request.headers.get("Proxy-Authorization")"#,
    r#"request.Header.Get("X-Auth-Token")"#,
    r#"await secretManager.getSecret("MY_TOKEN")"#,
    r#"storage.read("access_token")?"#,
    r#"read_secret_from_env("TOKEN")"#,
    r#"cli.get_one::<String>("token")"#,
    r#"document.querySelector("input").value"#,
    r##"document.querySelector("#password").value"##,
    r#"document.getElementById("password").value"#,
];

#[test]
fn reading_a_runtime_field_is_distinct_from_assigning_a_literal() {
    let mut m = Matrix::new();
    for (i, key) in BINDINGS.iter().enumerate() {
        for (j, read) in READS.iter().enumerate() {
            for (p, lead) in ["let ", "const ", "", "String ", "// let "]
                .iter()
                .enumerate()
            {
                let text = format!("{lead}{key} = {read};");
                let gate = Gate::ALL[(i + j + p) % 5];
                let hint = HINTS[(i + p) % 4];
                let id = format!("getter/{i}/{j}/{p}");
                m.check(&id, gate, hint, &text, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    gate,
                    hint,
                    &format!("{text}\n// password=FixturePwd!42\n// {KEY}"),
                    &[("ENV_SECRET", "password=FixturePwd!42"), ("API_KEY", KEY)],
                );
            }
        }
    }
    m.finish("Reading fields in applications and comments");
}

#[test]
fn a_field_lookup_must_never_hide_a_literal_default() {
    let mut c = Coverage::default();
    for (i, key) in BINDINGS.iter().enumerate() {
        for (j, read) in READS.iter().enumerate() {
            for (p, tail) in [
                r#" ?? "DATA""#,
                r#" || "DATA""#,
                r#".unwrap_or("DATA")"#,
                r#".unwrap_or_else(|| "DATA".into())"#,
                r#" + "DATA""#,
                "\n   .unwrap_or(\"DATA\")",
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(i + p) % 5];
                let raw = ["demo", "FixturePwd!42", ENTROPY, KEY][(i + j + p) % 4];
                let text = format!("let {key} = {read}{};", tail.replace("DATA", raw));
                c.check(&format!("getter-default/{i}/{j}/{p}"), gate, &text, &[raw]);
            }
        }
    }
    for (i, call) in [
        "settings.get",
        "config.get",
        "request.form.get",
        "properties.getProperty",
        "cookies.get",
    ]
    .iter()
    .enumerate()
    {
        for (j, key) in BINDINGS.iter().enumerate() {
            for (p, raw) in ["demo", "FixturePwd!42", KEY, ENTROPY].iter().enumerate() {
                let text = format!("let {key} = {call}(\"{key}\", \"{raw}\");");
                c.check(
                    &format!("getter-arg/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    &text,
                    &[raw],
                );
            }
        }
    }
    c.finish("Application getters with a literal fallback");
}

#[test]
fn interactive_prompts_and_errors_are_distinct_from_returned_credentials() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in BINDINGS.iter().enumerate() {
        for (j,template) in [
            "FIELD = getpass.getpass(\"Enter your password: \")",
            "FIELD = getpass('Password: ')",
            "FIELD = input(\"Password: \")",
            "FIELD = input(\"Token: \")",
            "let FIELD = stdin.read_password(\"Password: \")?;",
            "let FIELD = prompt_password(\"Password: \")?;",
            "let FIELD = read_password(\"Enter token: \")?;",
            "let FIELD = input.trim_start_matches(\"Bearer \");",
            "let FIELD = input.strip_prefix(\"Bearer \").unwrap_or(\"\");",
            "let FIELD = input.strip_prefix(\"Basic \")?;",
            "let FIELD = input.split_once(\"=\").map(|(_, v)| v);",
            "let FIELD = items.next().ok_or(\"Missing token\")?;",
            "let FIELD = match opt { Some(v) => v, None => return Err(\"Missing token\"), };",
            "let FIELD = match opt { Some(v) => v, None => return Err(\"Invalid password\"), };",
            "let FIELD = match opt { Some(v) => v, None => return Err(\"Missing authorization\"), };",
        ].iter().enumerate() {
            let code = template.replace("FIELD",key);
            for (p,lead) in ["","  ","/// ", "// "].iter().enumerate() {
                let id = format!("prompt/{i}/{j}/{p}");
                let text = format!("{lead}{code}");
                let gate = Gate::ALL[(i+j)%5];
                m.check(&id,gate,HINTS[p],&text,&[]);
                m.check(&format!("mixed/{id}"),gate,HINTS[p],&format!("{text}\n// {KEY}"),&[("API_KEY",KEY)]);
            }
        }
        for (j, expr) in [
            r#"getpass("DATA")"#,
            r#"input("DATA")"#,
            r#"read_password("DATA")"#,
            r#"stdin.read_password("DATA")?"#,
            r#"prompt_password("Password: ").unwrap_or("DATA")"#,
            r#"v.trim_start_matches("Bearer ").unwrap_or("DATA")"#,
            r#"v.strip_prefix("Bearer ").unwrap_or("DATA")"#,
            r#"v.split_once("=").map(|(_,v)| "DATA")"#,
            r#"items.next().ok_or("Missing token").unwrap_or("DATA")"#,
            r#"match input { None => return Err("Missing token"), Some(_) => "DATA" }"#,
            r#"match input { None => "DATA", Some(_) => return Err("Invalid password") }"#,
            r#""Enter your password: DATA""#,
        ]
        .iter()
        .enumerate()
        {
            for (p, data) in ["demo", "FixturePwd!42", KEY, ENTROPY].iter().enumerate() {
                let text = format!("let {key} = {};", expr.replace("DATA", data));
                c.check(
                    &format!("prompt-data/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    &text,
                    &[data],
                );
            }
        }
    }
    c.finish("Prompts and diagnostics with literals");
    m.finish("Prompt labels, header prefixes and error diagnostics");
}

const HEADERS: [&str; 16] = [
    r#"request.header("Authorization", VALUE)"#,
    r#"request.header("Proxy-Authorization", VALUE)"#,
    r#"req.headers.set("Authorization", VALUE);"#,
    r#"headers.insert("Authorization", VALUE);"#,
    r#".header(AUTHORIZATION, VALUE)"#,
    r#"headers.insert(http::header::AUTHORIZATION, VALUE);"#,
    r#"headers.append("Authorization", VALUE);"#,
    r#"request.addHeader("Authorization", VALUE);"#,
    r#"request.setHeader("Authorization", VALUE);"#,
    r#"xhr.setRequestHeader("Authorization", VALUE);"#,
    r#"req.Header.Set("Authorization", VALUE)"#,
    r#"req.Header.Add("Authorization", VALUE)"#,
    r#"const headers = new Headers([["authorization", VALUE]]);"#,
    r#"let headers = [("authorization", VALUE)];"#,
    r#"client.header('Authorization', VALUE)"#,
    "request.header(\n    \"authorization\",\n    VALUE,\n)",
];

#[test]
fn credential_headers_cover_actual_arguments_including_derived_fallbacks() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();
    for (i, call) in HEADERS.iter().enumerate() {
        // "AUTHORIZATION" also contains a Z. Only the argument is data.
        let text = call.replace("VALUE", "\"Z\"");
        for hint in HINTS {
            m.check_from(
                &format!("header-letter/{i}"),
                Gate::ALL[i % 5],
                hint,
                &text,
                call.find("VALUE").unwrap(),
                &[("ENV_SECRET", "Z")],
            );
        }
        for (j, payload) in [
            r#""Bearer DATA""#,
            "'Basic DATA'",
            r#""DATA""#,
            r#"HeaderValue::from_static("Bearer DATA")"#,
            r#"HeaderValue::from_str("Bearer DATA")?"#,
            r#"format!("Bearer {}", "DATA")"#,
            r#"format!("Basic {user}:{}", "DATA")"#,
            r#""Bearer " + "DATA""#,
            r#"current.unwrap_or("DATA")"#,
            r#"current ?? "DATA""#,
            "`Bearer ${current ?? 'DATA'}`",
            "f'Bearer DATA{current}'",
        ]
        .iter()
        .enumerate()
        {
            for (p, raw) in ["FixturePwd42", "opaque", "Z", KEY, ENTROPY]
                .iter()
                .enumerate()
            {
                let template = call.replace("VALUE", payload);
                let text = template.replace("DATA", raw);
                c.check_from(
                    &format!("header-arg/{i}/{j}/{p}"),
                    Gate::ALL[(p + i) % 5],
                    &text,
                    template.find("DATA").unwrap(),
                    &[raw],
                );
            }
        }
    }
    c.finish("Hardcoded authorization header arguments");
    m.finish("No header name was consumed with the credential");
}

#[test]
fn dynamic_header_builders_and_ordinary_calls_preserve_every_source_byte() {
    let mut m = Matrix::new();
    for (i, call) in HEADERS.iter().enumerate() {
        for (j, payload) in [
            "current",
            "config.auth",
            "header.clone()",
            "&token",
            "format!(\"Bearer {}\", token)",
            "format!(\"Basic {encoded}\")",
            "`Bearer ${auth.token}`",
            "f'Bearer {session.token}'",
            "\"Bearer \" + token",
            "'Basic ' + encoded",
            "process.env.AUTHORIZATION",
            "getenv(\"AUTHORIZATION\")",
            "os.getenv(\"AUTHORIZATION\", \"\")",
            "HeaderValue::from_str(&current)?",
        ]
        .iter()
        .enumerate()
        {
            let code = call.replace("VALUE", payload);
            for (p, text) in [
                code.clone(),
                format!("// {code}"),
                format!("  {code}\n// end"),
            ]
            .iter()
            .enumerate()
            {
                let id = format!("dynamic-header/{i}/{j}/{p}");
                let gate = Gate::ALL[(i + j + p) % 5];
                let hint = HINTS[(i + p) % 4];
                m.check(&id, gate, hint, text, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    gate,
                    hint,
                    &format!("{text}\n// {KEY}"),
                    &[("API_KEY", KEY)],
                );
            }
        }
    }
    for (i, code) in [
        r#"let required = ["password", "token", "authorization"];"#,
        r#"const fields = [["Authorization", "Authentication"]];"#,
        r#"{"required":["password","token","api_key"]}"#,
        r#"{"type":"array","enum":["APP_TOKEN","APP_PASSWORD"]}"#,
        r#"let options = [("password","description"), ("token","type")];"#,
        r#"client.header("Content-Type","application/json")"#,
        r#"client.addHeader("X-Api-Key-Id","lookup")"#,
        r#"log("password", "missing")"#,
        r#"let token_type = Token::new("EOF");"#,
        r#"assert_eq!("Authorization", "Authorization");"#,
        r#"headers.set("X-Token-Count", "10000")"#,
        r#"request.setHeader("Cache-Control", "immutable");"#,
        r#"settings.get("password")"#,
        r#"setting.setPasswordLength("short");"#,
        r#"builder.setTokenType("word");"#,
        r#"let path = ("token", "document");"#,
        r#"const categories = ["Authorization", "Authentication"];"#,
        r#"new Headers([["Accept", "application/json"]])"#,
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("unrelated-call/{i}"),
                Gate::ALL[i % 5],
                hint,
                code,
                &[],
            );
        }
    }
    m.finish("Dynamic header builders, metadata lists and unrelated calls");
}

const WRITES: [&str; 24] = [
    r#"std::env::set_var("APP_TOKEN", VALUE);"#,
    r#"env::set_var("APP_PASSWORD", VALUE);"#,
    r#"os.Setenv("APP_TOKEN", VALUE)"#,
    r#"os.environ.setdefault("DB_PASSWORD", VALUE)"#,
    r#"os.getenv("PASSWORD", VALUE)"#,
    r#"os.environ.get("APP_TOKEN", VALUE)"#,
    r#"getenv("PASSWORD", VALUE)"#,
    r#"setenv("API_KEY", VALUE, 1);"#,
    r#"System.setProperty("db.password", VALUE);"#,
    r#"System.getProperty("app.password", VALUE);"#,
    r#"config.get("password", VALUE)"#,
    r#"settings.get("client_secret", VALUE)"#,
    r#"properties.setProperty("service.apiKey", VALUE);"#,
    r#"settings.set("access_token", VALUE)"#,
    r#"request.addHeader("X-Api-Key", VALUE);"#,
    r#"headers.insert("X-Auth-Token", VALUE);"#,
    r#"config.setPassword(VALUE);"#,
    r#"config.set_api_key(VALUE);"#,
    r#"config.setAccessToken(VALUE);"#,
    r#"client.setClientSecret(VALUE);"#,
    r#"user.set_password(VALUE)"#,
    r#"let params = [("password",VALUE)];"#,
    r#"let params: [(&str, &str);1] = [("password",VALUE)];"#,
    "os.environ.setdefault(\n    'APP_TOKEN',\n    VALUE,\n)",
];

#[test]
fn setters_and_default_arguments_have_local_credential_context() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, call) in WRITES.iter().enumerate() {
        for (j, raw) in ["demo", "FixturePwd!42", ENTROPY, KEY, "🧪", "42"]
            .iter()
            .enumerate()
        {
            let gate = Gate::ALL[(i + j) % 5];
            let literal = format!("\"{raw}\"");
            let code = call.replace("VALUE", &literal);
            let tag = if *raw == KEY {
                "API_KEY"
            } else if *raw == ENTROPY {
                "SECRET"
            } else {
                "ENV_SECRET"
            };
            for hint in HINTS {
                m.check(
                    &format!("literal-write/{i}/{j}"),
                    gate,
                    hint,
                    &code,
                    &[(tag, raw)],
                );
            }
            for (p, expr) in [
                format!("'{}'", raw),
                format!("read().unwrap_or({literal})"),
                format!("current || {literal}"),
                format!("config.value ?? {literal}"),
                format!("String::from({literal})"),
                format!("format!(\"{{}}\", {literal})"),
            ]
            .iter()
            .enumerate()
            {
                c.check(
                    &format!("derived-write/{i}/{j}/{p}"),
                    gate,
                    &call.replace("VALUE", expr),
                    &[raw],
                );
            }
        }
    }
    c.finish("Credentials assembled in setter or fallback arguments");
    m.finish("Literal setter and fallback arguments");
}

#[test]
fn setters_and_defaults_containing_no_literal_stay_clean() {
    let mut m = Matrix::new();
    for (i, call) in WRITES.iter().enumerate() {
        for (j, expr) in [
            "default_value",
            "existing.value",
            "None",
            "null",
            "\"\"",
            "&current",
            "process.env.MY_TOKEN",
            "env::var(\"APP_PASSWORD\")?",
            "os.getenv('MY_TOKEN')",
            "get_token()",
            "format!(\"{}\", token)",
            "item.clone()",
        ]
        .iter()
        .enumerate()
        {
            let code = call.replace("VALUE", expr);
            let id = format!("dynamic-write/{i}/{j}");
            for hint in HINTS {
                let gate = Gate::ALL[(i + j) % 5];
                m.check(&id, gate, hint, &code, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    gate,
                    hint,
                    &format!("{code}\n// APP_TOKEN=FixturePwd!42"),
                    &[("ENV_SECRET", "APP_TOKEN=FixturePwd!42")],
                );
            }
        }
    }
    m.finish("Symbolic setter and default arguments");
}

#[test]
fn spaced_indices_comments_and_destructuring_preserve_typed_and_untyped_values() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in BINDINGS.iter().enumerate() {
        for (j, template) in [
            "settings[ \"FIELD\" ] = VALUE;",
            "config[ 'FIELD' ] ??= VALUE;",
            "data[\"FIELD\"  ] = VALUE;",
            "data[   'FIELD'] = VALUE;",
            "config[ \n 'FIELD' \n] = VALUE;",
            "os.environ[ 'FIELD' ] = VALUE",
            "let FIELD /* comment */ = VALUE;",
            "let FIELD /* 1 */ /* 2 */ = VALUE;",
            "let FIELD /* 🧪 */: &str = VALUE;",
            "let FIELD: &str /* label */ = VALUE;",
            "let fields = { FIELD /* label */ : VALUE };",
            "let fields = { \"FIELD\" /* label */ : VALUE };",
            "let fields = { 'FIELD' /* label */ : VALUE };",
            "let FIELD /* comment */ = /* initializer */ VALUE;",
            "let FIELD /* comment */ =\n  VALUE;",
            "const [FIELD] = [VALUE];",
            "let [ FIELD ] = [VALUE];",
            "const [FIELD] = [VALUE, other];",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("FIELD", key);
            for (p, value) in ["current", "config.value", "read()", "process.env.MY_TOKEN"]
                .iter()
                .enumerate()
            {
                let gate = Gate::ALL[(p + j) % 5];
                let text = code.replace("VALUE", value);
                let id = format!("left-side/{i}/{j}/{p}");
                m.check(&id, gate, HINTS[p], &text, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    gate,
                    HINTS[p],
                    &format!("{text}\n// password=FixturePwd!42"),
                    &[("ENV_SECRET", "password=FixturePwd!42")],
                );
            }
            for (p, raw) in ["demo", "FixturePwd!42", ENTROPY, KEY, "🧪"]
                .iter()
                .enumerate()
            {
                for (n, expr) in [
                    format!("\"{raw}\""),
                    format!("'{raw}'"),
                    format!("current ?? \"{raw}\""),
                    format!("read().unwrap_or(\"{raw}\")"),
                ]
                .iter()
                .enumerate()
                {
                    let gate = Gate::ALL[(p + i) % 5];
                    c.check(
                        &format!("annotated-data/{i}/{j}/{p}/{n}"),
                        gate,
                        &code.replace("VALUE", expr),
                        &[raw],
                    );
                }
            }
        }
    }
    c.finish("Literals after index whitespace, comments or deconstruction");
    m.finish("Symbolic access with variable declaration comments and indices");
}

#[test]
fn a_concatenated_password_or_header_cannot_lose_the_second_operand() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, label) in [
        "password=",
        "APP_TOKEN=",
        "client_secret=",
        "password: ",
        "api_key: ",
        "Authorization: Bearer ",
        "Proxy-Authorization: Basic ",
        "X-Api-Key: ",
    ]
    .iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("let msg = \"", "\" + VALUE;"),
            ("const msg = '", "' + VALUE;"),
            ("header(\"", "\" + VALUE);"),
            ("const msg = \"", "\"\n  + VALUE;"),
            ("let msg = \"", "\" +\n   VALUE;"),
            ("// let msg = \"", "\" + VALUE;"),
        ]
        .iter()
        .enumerate()
        {
            let gate = Gate::ALL[(i + j) % 5];
            let code = format!("{before}{label}{after}");
            for (p, expr) in [
                "current",
                "settings.current",
                "get_token()",
                "process.env.TOKEN",
            ]
            .iter()
            .enumerate()
            {
                let text = code.replace("VALUE", expr);
                m.check(&format!("concat/{i}/{j}/{p}"), gate, HINTS[p], &text, &[]);
                m.check(
                    &format!("concat-mixed/{i}/{j}/{p}"),
                    gate,
                    HINTS[p],
                    &format!("{text}\n// {KEY}"),
                    &[("API_KEY", KEY)],
                );
            }
            for (p, raw) in ["FixturePwd!42", KEY, ENTROPY, "a", "🧪"]
                .iter()
                .enumerate()
            {
                for (n, expr) in [
                    format!("\"{raw}\""),
                    format!("'{raw}'"),
                    format!("get().unwrap_or(\"{raw}\")"),
                    format!("(current ?? \"{raw}\")"),
                    format!("current + \"{raw}\""),
                ]
                .iter()
                .enumerate()
                {
                    c.check_from(
                        &format!("concat-data/{i}/{j}/{p}/{n}"),
                        gate,
                        &code.replace("VALUE", expr),
                        code.find("VALUE").unwrap() + expr.rfind(raw).unwrap(),
                        &[raw],
                    );
                }
            }
        }
    }
    c.finish("Concatenated credential and authorization payloads");
    m.finish("Header and assignment builder variables");
}

#[test]
fn pure_interpolations_never_waive_prefixes_suffixes_or_fallbacks() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "APP_TOKEN",
        "api_key",
        "Authorization",
        "Proxy-Authorization",
    ]
    .iter()
    .enumerate()
    {
        let start = if i >= 3 { "Bearer " } else { "" };
        for (j, (open, close, variable)) in [
            ("f'", "'", "{settings.token}"),
            ("f\"", "\"", "{current}"),
            ("`", "`", "${user.value}"),
        ]
        .iter()
        .enumerate()
        {
            let gate = Gate::ALL[(i + j) % 5];
            for (p, template) in [
                "let FIELD = VALUE;",
                "FIELD = VALUE",
                "data = {'FIELD': VALUE}",
                "const info = { FIELD: VALUE };",
            ]
            .iter()
            .enumerate()
            {
                let code = template.replace("FIELD", key);
                let expr = format!("{open}{start}{variable}{close}");
                let id = format!("interpolated/{i}/{j}/{p}");
                let text = code.replace("VALUE", &expr);
                m.check(&id, gate, HINTS[p], &text, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    gate,
                    HINTS[p],
                    &format!("{text}\n// {EMAIL}"),
                    &[("EMAIL", EMAIL)],
                );
                for (n, expr) in [
                    format!("{open}{start}FixturePwd!42{variable}{close}"),
                    format!("{open}{start}{variable}FixturePwd!42{close}"),
                    format!("{open}{start}FixturePwd!42{close}"),
                    format!(
                        "{open}{start}{}FixturePwd!42{close}",
                        &variable[..variable.len() - 1]
                    ),
                    format!("{open}{start}{variable}{close} + 'FixturePwd!42'"),
                ]
                .iter()
                .enumerate()
                {
                    c.check(
                        &format!("literal/{id}/{n}"),
                        gate,
                        &code.replace("VALUE", expr),
                        &["FixturePwd!42"],
                    );
                }
            }
        }
        if i >= 3 {
            for (p, template) in [
                "let FIELD = 'Bearer ' + current;",
                "data = {'FIELD': 'Bearer ' + token}",
                "const data = { FIELD: \"Basic \" + item.auth };",
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("scheme-name/{i}/{p}"),
                    Gate::ALL[i],
                    HINTS[p],
                    &template.replace("FIELD", key),
                    &[],
                );
            }
        }
    }
    c.finish("Partial or extended template credentials");
    m.finish("Complete symbolic source interpolations");
}

#[test]
fn the_credential_argument_can_be_a_number_or_byte_array_but_never_an_index() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, call) in WRITES.iter().chain(HEADERS.iter()).enumerate() {
        for (j, arg) in [
            "142573",
            "7552u32",
            "0xFA17",
            "0o1010111",
            "[65, 66, 67, 68]",
            "[0x54, 0x78, 0x5D]",
            "[b'A'; 16]",
            "[[65, 66], [67, 68]]",
            "[b']', b'Z', b'!']",
        ]
        .iter()
        .enumerate()
        {
            let code = call.replace("VALUE", arg);
            c.check_from(
                &format!("setter-array/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                &code,
                call.find("VALUE").unwrap(),
                &[arg],
            );
        }
        for (j, expr) in [
            "table[142573]",
            "lookup(142573)",
            "bytes.take(4096)",
            "data.get(142573)",
            "v[0]",
            "Vec::with_capacity(4096)",
        ]
        .iter()
        .enumerate()
        {
            let code = call.replace("VALUE", expr);
            for hint in HINTS {
                m.check(
                    &format!("setter-index/{i}/{j}"),
                    Gate::ALL[i % 5],
                    hint,
                    &code,
                    &[],
                );
            }
        }
    }
    c.finish("Numeric and binary values at credential call sites");
    m.finish("Buffer sizes and access indices at credential call sites");
}

#[test]
fn malformed_array_or_string_arguments_never_receive_a_partial_span() {
    let detector = Stage1Detector::default();
    let mut count = 0;
    for (i, call) in WRITES.iter().chain(HEADERS.iter()).enumerate() {
        let start = call.split_once("VALUE").unwrap().0;
        for (j, expr) in [
            "[65, 66",
            "[b'A'; 4",
            "[[1,2], [3,4])",
            "[1, 2, /* missing",
            "\"FixturePwd!42",
            "'FixturePwd!42",
        ]
        .iter()
        .enumerate()
        {
            let text = format!("{start}{expr}");
            for hint in HINTS {
                let input = ScanInput::new(&text, Gate::ALL[i % 5]).with_hint(hint);
                let result = detector.detect(&input);
                let Err(error) = result else {
                    panic!("missing error for argument {i}/{j}");
                };
                assert!(!format!("{error} {error:?}").contains("FixturePwd!42"));
                assert_eq!(ShieldError::from(error).http_status(), 503);
                count += 1;
            }
        }
    }
    eprintln!("Malformed setter and header arguments: {count} checks, 0 failures");
}

#[test]
fn header_and_parameter_tuples_keep_their_own_slots_regardless_of_order() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, (start, end, item)) in [
        ("let headers = [", "];", "(\"KEY\", VALUE)"),
        ("const headers = new Headers([", "]);", "['KEY', VALUE]"),
        ("let params = [", "];", "(\"KEY\", VALUE)"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, key) in ["password", "Authorization", "X-Api-Key", "access_token"]
            .iter()
            .enumerate()
        {
            for (p, sep) in [", ", ",", ",\n   ", ",\r\n"].iter().enumerate() {
                let other = item
                    .replace("KEY", "mode")
                    .replace("VALUE", "\"description\"");
                let value = item.replace("KEY", key);
                for (n, items) in [
                    format!("{other}{sep}{value}"),
                    format!("{other}{sep}{value}{sep}{other}"),
                    format!("{other}{sep}{other}{sep}{value}"),
                ]
                .iter()
                .enumerate()
                {
                    let gate = Gate::ALL[(i + j + p + n) % 5];
                    let id = format!("tuple-slot/{i}/{j}/{p}/{n}");
                    let text = format!("{start}{items}{end}");
                    let literal = text.replace("VALUE", "\"FixturePwd!42\"");
                    c.check(&id, gate, &literal, &["FixturePwd!42"]);
                    for hint in HINTS {
                        m.check(
                            &id,
                            gate,
                            hint,
                            &literal,
                            &[("ENV_SECRET", "FixturePwd!42")],
                        );
                        m.check(
                            &format!("variable/{id}"),
                            gate,
                            hint,
                            &text.replace("VALUE", "current"),
                            &[],
                        );
                    }
                }
            }
        }
    }
    c.finish("Credential tuples after ordinary parameters");
    m.finish("Exact tuple values in multi-element parameter collections");
}

#[test]
fn explicit_authentication_builders_distinguish_username_from_password() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, template) in [
        r#"let login = Login::new("fixture", VALUE);"#,
        r#"let login = Credentials::new("fixture", VALUE);"#,
        r#"let auth = BasicAuth::new("fixture", VALUE);"#,
        r#".basic_auth("fixture", VALUE)"#,
        r#"req.basic_auth("fixture", Some(VALUE))"#,
        r#"client.basic_auth(user, VALUE)"#,
        r#"req.SetBasicAuth("fixture", VALUE)"#,
        r#"client.bearer_auth(VALUE)"#,
        r#"let data = HTTPBasicAuth("fixture", VALUE)"#,
        r#"let pwd = Password::new(VALUE);"#,
        r#"let s = SecretString::new(VALUE.into());"#,
        r#"let s = SecretString::from(VALUE);"#,
    ]
    .iter()
    .enumerate()
    {
        for (j, raw) in ["FixturePwd!42", "opaque", "🧪", ENTROPY, KEY]
            .iter()
            .enumerate()
        {
            let code = template.replace("VALUE", &format!("\"{raw}\""));
            let tag = if *raw == KEY {
                "API_KEY"
            } else if *raw == ENTROPY {
                "SECRET"
            } else {
                "ENV_SECRET"
            };
            for hint in HINTS {
                let gate = Gate::ALL[(i + j) % 5];
                m.check(
                    &format!("auth-builder/{i}/{j}"),
                    gate,
                    hint,
                    &code,
                    &[(tag, raw)],
                );
            }
            for (p, arg) in [
                format!("current.unwrap_or(\"{raw}\")"),
                format!("current ?? \"{raw}\""),
                format!("format!(\"{{}}\", \"{raw}\")"),
            ]
            .iter()
            .enumerate()
            {
                c.check(
                    &format!("auth-arg/{i}/{j}/{p}"),
                    Gate::ALL[i % 5],
                    &template.replace("VALUE", arg),
                    &[raw],
                );
            }
        }
        for (j, expr) in [
            "None",
            "current",
            "config.token",
            "get_password()",
            "token.clone()",
            "String::new()",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("auth-dynamic/{i}/{j}"),
                    Gate::ALL[i % 5],
                    hint,
                    &template.replace("VALUE", expr),
                    &[],
                );
            }
        }
    }
    for (i, text) in [
        "let login = Login::new(\"fixture\", current);",
        "req.basic_auth(\"fixture\", None::<String>)",
        "req.basic_auth(\"fixture\", Some(password))",
        "let cred = Credentials::new(\"username\", env::var(\"PASSWORD\")?);",
        "let text = Example::new(\"password\", \"description\");",
        "let code = Token::new(\"if\");",
        "let name = PasswordField::new(\"Password\");",
        "let item = Option::from(\"password\");",
        "let text = SensitiveString::from(\"name\");",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("auth-decoy/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[],
            );
        }
    }
    c.finish("Static defaults in authentication methods");
    m.finish("Authentication arguments and unrelated builder calls");
}

#[test]
fn marker_symbols_and_lexer_tokens_must_be_proven_by_the_call() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, label) in ["token", "TOKEN", "password", "APP_TOKEN", "CLIENT_SECRET"]
        .iter()
        .enumerate()
    {
        for (j, ctor) in ["Symbol", "Symbol.for"].iter().enumerate() {
            for (p, raw) in [label.to_string(), label.to_ascii_lowercase()]
                .iter()
                .enumerate()
            {
                let text = format!("const {label} = {ctor}(\"{raw}\");");
                for hint in HINTS {
                    m.check(
                        &format!("symbol/{i}/{j}/{p}"),
                        Gate::ALL[i],
                        hint,
                        &text,
                        &[],
                    );
                    m.check(
                        &format!("symbol-mixed/{i}/{j}/{p}"),
                        Gate::ALL[i],
                        hint,
                        &format!("{text}\n// {KEY}"),
                        &[("API_KEY", KEY)],
                    );
                }
            }
        }
        for (j, ctor) in ["Symbol", "Symbol.for", "Token::new", "Token::from"]
            .iter()
            .enumerate()
        {
            for (p, raw) in ["FixturePwd!42", "demo", "opaque", KEY, ENTROPY]
                .iter()
                .enumerate()
            {
                let text = format!("const {label} = {ctor}(\"{raw}\");");
                c.check(
                    &format!("symbol-data/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    &text,
                    &[raw],
                );
            }
        }
    }
    for (i, keyword) in [
        "if", "else", "while", "match", "for", "let", "fn", "return", "struct", "enum",
    ]
    .iter()
    .enumerate()
    {
        for (p, ctor) in ["Token::new", "Token::from"].iter().enumerate() {
            let text = format!("let token = {ctor}(\"{keyword}\");");
            for hint in HINTS {
                m.check(
                    &format!("lexer/{i}/{p}"),
                    Gate::ALL[i % 5],
                    hint,
                    &text,
                    &[],
                );
            }
            for (j, code) in [
                text.replace("let token", "let password"),
                text.replace("let token", "let access_token"),
                text.replace(ctor, "Secret::new"),
                text.replace(ctor, "AuthToken::new"),
            ]
            .iter()
            .enumerate()
            {
                c.check_from(
                    &format!("lexer-data/{i}/{p}/{j}"),
                    Gate::ALL[i % 5],
                    code,
                    code.find('"').unwrap(),
                    &[keyword],
                );
            }
        }
    }
    c.finish("Data inside marker-shaped expressions");
    m.finish("Declaration symbols and language token constructors");
}

#[test]
fn multiple_symbolic_interpolations_can_be_separated_by_punctuation_only() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in BINDINGS.iter().enumerate() {
        for (j, sep) in ["", "_", ":", "-", "."].iter().enumerate() {
            for (p, t) in [
                "let FIELD = f'{value}SEP{item.name}';",
                "FIELD = f\"{user.name}SEP{item.value}\"",
                "const FIELD = `${user.name}SEP${item.value}`;",
                "const FIELD = `${first}SEP${second}SEP${third}`;",
            ]
            .iter()
            .enumerate()
            {
                let text = t.replace("FIELD", key);
                let gate = Gate::ALL[(i + j + p) % 5];
                for hint in HINTS {
                    m.check(
                        &format!("multi-var/{i}/{j}/{p}"),
                        gate,
                        hint,
                        &text.replace("SEP", sep),
                        &[],
                    );
                }
                for (n, raw) in ["FixturePwd!42", "demo", KEY, "42"].iter().enumerate() {
                    let mixed = text.replace("SEP", &format!("{sep}{raw}"));
                    c.check(
                        &format!("multi-var-literal/{i}/{j}/{p}/{n}"),
                        gate,
                        &mixed,
                        &[raw],
                    );
                }
            }
        }
    }
    c.finish("Static data between symbolic expressions");
    m.finish("Values composed exclusively from variables and delimiters");
}

#[test]
fn template_schemes_cannot_conceal_static_credentials_before_a_dynamic_operand() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, format) in [
        "const Authorization = `PAYLOAD ${current}`;",
        "let proxyAuthorization = `PAYLOAD ${auth.token}`;",
        "const h = `Authorization: PAYLOAD ${current}`;",
        "const h = `Proxy-Authorization: PAYLOAD ${auth.token}`;",
        "let h = format!(\"Authorization: PAYLOAD {}\", current);",
        "let h = format!(\"Proxy-Authorization: PAYLOAD {token}\");",
        "headers.set('Authorization', `PAYLOAD ${current}`);",
        "req.header(\"Authorization\", format!(\"PAYLOAD {token}\"));",
        "const opts = { Authorization: `PAYLOAD ${current}` };",
        "auth = {'Authorization': f'PAYLOAD {session.token}'}",
    ]
    .iter()
    .enumerate()
    {
        for (j, prefix) in [
            "FixturePwd42",
            "token-42",
            "demo",
            "Ab.Cd",
            "Bearer123",
            KEY,
        ]
        .iter()
        .enumerate()
        {
            c.check(
                &format!("opaque-prefix/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                &format.replace("PAYLOAD", prefix),
                &[prefix],
            );
        }
        for (j, scheme) in [
            "Bearer",
            "basic",
            "Token",
            "DPoP",
            "ApiKey",
            "NTLM",
            "Negotiate",
            "SharedKey",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("symbolic-scheme/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &format.replace("PAYLOAD", scheme),
                    &[],
                );
            }
        }
    }
    for (i, value) in ["$literal", "$FIXTURE", "$TOKEN", "${a:-}", "\\${current}"]
        .iter()
        .enumerate()
    {
        c.check(
            &format!("js-not-shell/{i}"),
            Gate::ALL[i],
            &format!("const Authorization = `Bearer {value}`;"),
            &[value],
        );
    }
    c.finish("Static credentials mixed with scheme-like prefixes");
    m.finish("Recognized scheme and symbolic arguments");
}
