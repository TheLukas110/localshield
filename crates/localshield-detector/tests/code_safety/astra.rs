//! Synthetic regression suite for AstraTest Klasse 1 (135 core cases) and
//! Klasse 2 (62 contextual/policy cases + 19 checksum-collision matrix rows),
//! including explicit counter-examples in both error directions.
use super::*;

#[test]
fn astra_k1_credentials_urls_protobuf_and_cli_cover_values_without_fp() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();

    // 1.1 URLs with RFC 3986 apostrophe in userinfo.
    for (i, (text, secret)) in [
        ("https://qa:Astra'Fake!72@example.test/", "Astra'Fake!72"),
        ("https://qa:Astra'Fake!72@localhost/", "Astra'Fake!72"),
        ("postgres://qa:Astra'Fake!72@localhost/db", "Astra'Fake!72"),
        (
            "mysql://qa:Astra'Fake!72@db.example.test/demo",
            "Astra'Fake!72",
        ),
        (
            r#"url = "https://qa:Astra'Fake!72@example.test/""#,
            "Astra'Fake!72",
        ),
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("k1-url-quote/{i}"),
            Gate::ALL[i % 5],
            text,
            &[secret],
        );
    }

    // 1.2 Protobuf field tags stay clean while `[default = ...]` is blocked.
    for hint in HINTS {
        m.check(
            "k1-proto-tag",
            Gate::ToolResult,
            hint,
            "message Auth { optional string password = 2; }",
            &[],
        );
    }
    c.check(
        "k1-proto-default",
        Gate::ToolResult,
        r#"message Auth { optional string password = 2 [default = "AstraFake!72z"]; }"#,
        &["AstraFake!72z"],
    );

    // 1.3–1.4 Named credential fields, Go MySQL DSN, YAML flow/lists, CSV variants, CLI flags.
    for (i, (text, secret)) in [
        (
            r#"{"headers":[{"header":"Authorization","value":"Bearer AstraFake!72z"}]}"#,
            "AstraFake!72z",
        ),
        ("data: password=AstraFake!72z", "AstraFake!72z"),
        (
            r#"{"auth":{"username":"qa","pwd":"AstraFake!72z"}}"#,
            "AstraFake!72z",
        ),
        (
            r#"{"credentials":{"user":"qa","pass":"AstraFake!72z"}}"#,
            "AstraFake!72z",
        ),
        (r#"{"dbPassword2":"AstraFake!72z"}"#, "AstraFake!72z"),
        (r#"{"DBPassword":"AstraFake!72z"}"#, "AstraFake!72z"),
        (r#"{"app2Token":"AstraFake!72z"}"#, "AstraFake!72z"),
        (r#"{"userIDToken":"AstraFake!72z"}"#, "AstraFake!72z"),
        (r#"{"passwort":"AstraFake!72z"}"#, "AstraFake!72z"),
        (
            "Server=db.example.test;User Id=qa;Pwd=AstraFake!72z;",
            "AstraFake!72z",
        ),
        ("qa:AstraFake!72z@tcp(127.0.0.1:3306)/demo", "AstraFake!72z"),
        (
            "env: [{name: DB_PASSWORD, value: 'AstraFake!72z'}]",
            "AstraFake!72z",
        ),
        (
            "env:\n  - {name: DB_PASSWORD, value: 'AstraFake!72z'}",
            "AstraFake!72z",
        ),
        ("passwords:\n  - AstraFake!72z", "AstraFake!72z"),
        ("PGPASSWORD=AstraFake!72z psql -U qa", "AstraFake!72z"),
        (
            "REDISCLI_AUTH=AstraFake!72z redis-cli ping",
            "AstraFake!72z",
        ),
        (
            "curl --oauth2-bearer AstraFake!72z https://example.test/",
            "AstraFake!72z",
        ),
        ("redis-cli -a AstraFake!72z ping", "AstraFake!72z"),
        ("mysql -u qa -pAstraFake!72z demo", "AstraFake!72z"),
        (
            "docker login -u qa -p AstraFake!72z registry.example.test",
            "AstraFake!72z",
        ),
        (
            r#"{"args":["--password","AstraFake!72z"]}"#,
            "AstraFake!72z",
        ),
        (
            "\u{feff}password,login\r\nAstraFake!72z,qa\r\n",
            "AstraFake!72z",
        ),
        ("login;password\r\nqa;AstraFake!72z\r\n", "AstraFake!72z"),
        ("user\tpassword\nqa\tAstraFake!72z\n", "AstraFake!72z"),
        ("login,db.password\nqa,AstraFake!72z\n", "AstraFake!72z"),
        (
            "id,user,password,last login\n1,qa,AstraFake!72z,today\n",
            "AstraFake!72z",
        ),
        (
            "\"User Name\",\"password\"\n\"qa\",\"AstraFake!72z\"\n",
            "AstraFake!72z",
        ),
    ]
    .iter()
    .enumerate()
    {
        c.check(&format!("k1-cred/{i}"), Gate::ALL[i % 5], text, &[secret]);
    }

    // Counter-examples: non-secret CLI flags, Unix PWD, max_tokens, SSE JSON must stay clean.
    for (i, text) in [
        "docker run -p 8080:80 nginx",
        "mysql -u qa -p demo",
        "PWD=/home/dev/project",
        r#"{"max_tokens":2048,"model":"claude-test"}"#,
        r#"data: {"ok":true}"#,
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(&format!("k1-clean/{i}"), Gate::ALL[i % 5], hint, text, &[]);
        }
    }

    c.finish("Astra Klasse 1 credentials");
    m.finish("Astra Klasse 1 credential controls");
}

#[test]
fn astra_k1_dach_pii_boundaries_and_invalid_checksum_controls() {
    let mut m = Matrix::new();

    for (i, (text, tag, expected)) in [
        (
            "IBAN: DE89 3704 0044 0532 0130 00 42 EUR",
            "IBAN",
            "DE89 3704 0044 0532 0130 00",
        ),
        (
            "Steuer-ID: 65 929 970 489 42 EUR",
            "STEUER_ID",
            "65 929 970 489",
        ),
        ("SVNR: 1237 010180 42 EUR", "SVNR_AT", "1237 010180"),
        ("AHV: 756.9876.5432.17 2027", "AHV_CH", "756.9876.5432.17"),
        (
            "Karte: 4242 4242 4242 4242 04/28",
            "KREDITKARTE",
            "4242 4242 4242 4242",
        ),
        ("Tel: (030) 5550184", "TELEFON", "(030) 5550184"),
        ("Tel: 030.5550184", "TELEFON", "030.5550184"),
        ("Tel: 044.555.01.73", "TELEFON", "044.555.01.73"),
        ("Tel: 01.555.01.82", "TELEFON", "01.555.01.82"),
        ("Steuer-Nr.: 143/123/45678", "STEUERNUMMER", "143/123/45678"),
        (
            "Steuernummer: 143 / 123 / 45678",
            "STEUERNUMMER",
            "143 / 123 / 45678",
        ),
        ("Client: 2001:4860:4860::8888", "IP", "2001:4860:4860::8888"),
        (
            "src: 2001:4860:4860:0000:0000:0000:0000:8888",
            "IP",
            "2001:4860:4860:0000:0000:0000:0000:8888",
        ),
        (
            "https://example.test/reset?recipient=qa.lab@example.test&step=2",
            "EMAIL",
            "qa.lab@example.test",
        ),
        ("+qa.lab@example.test", "EMAIL", "qa.lab@example.test"),
        ("_qa.lab@example.test_", "EMAIL", "qa.lab@example.test"),
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("k1-pii/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[(tag, expected)],
            );
        }
    }

    // Invalid IBAN/AHV checksums must NOT downgrade to SVNR/Luhn/Phone substrings.
    for (i, text) in [
        "IBAN: DE00 3704 0044 0532 0130 00",
        "IBAN: CH00 0076 2011 6238 5295 7",
        "AHV: 756.9876.5432.18",
        "Datum: 24.12.2026",
        "ratio = 0.123456789",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("k1-invalid/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[],
            );
        }
    }

    m.finish("Astra Klasse 1 DACH PII and invalid checksum controls");
}

#[test]
fn astra_k1_ner_postprocessing_and_code_fp_controls() {
    let mut m = Matrix::new();

    // 1.6 Signoff + DACH legal forms + D-/A- postcodes.
    for (i, (text, tag, expected)) in [
        ("Viele Grüße\nLiora Fiktiva", "PERSON", "Liora Fiktiva"),
        ("Firma: Beispielwerk GesmbH", "KUNDE", "Beispielwerk GesmbH"),
        ("Firma: Helvetia Sàrl", "KUNDE", "Helvetia Sàrl"),
        (
            "Firma: Beispiel UG (haftungsbeschränkt)",
            "KUNDE",
            "Beispiel UG (haftungsbeschränkt)",
        ),
        ("Firma: Northbridge Limited", "KUNDE", "Northbridge Limited"),
        (
            "Adresse: Musterstraße 12\nD-12345 Teststadt",
            "ADRESSE",
            "Musterstraße 12\nD-12345 Teststadt",
        ),
        (
            "Adresse: Ringstraße 8, A-9999 Teststadt",
            "ADRESSE",
            "Ringstraße 8, A-9999 Teststadt",
        ),
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("k1-ner/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[(tag, expected)],
            );
        }
    }

    // 1.7 Severe code false positives must stay clean across all 4 hints.
    for (i, text) in [
        "docs/sk-ant-migration-guide.md",
        ".sk-skeleton-loading-card { opacity: 0.5; }",
        "git checkout -b sk-fix-header-alignment",
        "from hf_transfer_utils import download",
        "fn ghp_parse_header_value(raw: &str) {}",
        r#"token: ${{ github.token }}"#,
        r#"APP_PASSWORD="$(cat /run/secrets/db_password)""#,
        r#"const password = await prompt("Password: ");"#,
        r#"var pw = config.GetValue<string>("Db:Password");"#,
        r#"val token = sys.env("API_TOKEN")"#,
        r#"$pw = $_ENV['DB_PASSWORD'];"#,
        r#"curl -H "Authorization: Bearer ${TOKEN}" https://example.test/"#,
        r#"url = f"https://{user}:{password}@{host}/""#,
        r#"let url = format!("postgres://{}:{}@{}/db", user, pass, host);"#,
        r#"psql "postgres://${DB_USER}:${DB_PASSWORD}@db.example.test/app""#,
        "const url = `https://${user}:${pass}@${host}/`;",
        "type LoginInput { password: String! }",
        "const schema = { password: { type: String, required: true } };",
        r#"raise ValueError("Invalid password: too short")"#,
        "Password: must contain at least 12 characters.",
        "Use flag --password to configure credentials.",
        "token = \"INDENT\"  # lexer token kind",
        r#"let token = Token::new("return");"#,
        r#"const token: Token = { kind: "Identifier", text: "return" };"#,
        r#"{"bos_token":"<s>","eos_token":"</s>","pad_token":"[PAD]"}"#,
        r#"assemblyVersion = "4.2.3.0""#,
        "indices: 0 1 2 3 4 5 6 7 8 9",
        r#"{"kind":"ui_action","name":"Save Changes"}"#,
        r#"{"kind":"menu","name":"Export Report"}"#,
        "name: Build Documentation\non: push",
        "- name: Run Tests\n  run: cargo test",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(&format!("k1-fp/{i}"), Gate::ALL[i % 5], hint, text, &[]);
        }
    }

    m.finish("Astra Klasse 1 NER post-processing and code FP controls");
}

#[test]
fn astra_k2_ner_prose_and_structured_contact_triggers() {
    let mut m = Matrix::new();

    // 2.1 Prose sentence triggers, expanded contact keys, lowercase/comma formats, XML/SQL/CSV.
    for (i, (text, expected)) in [
        ("Ich heiße Ava Kunstfall.", "Ava Kunstfall"),
        ("My name is Nils Probewald.", "Nils Probewald"),
        ("Guten Tag, ich heiße Liora Fiktiva.", "Liora Fiktiva"),
        ("Frau Liora Fiktiva hat gestern angerufen.", "Liora Fiktiva"),
        ("Please contact Liora Fiktiva today.", "Liora Fiktiva"),
        ("Signed by Liora Fiktiva on Friday.", "Liora Fiktiva"),
        ("Der Name lautet `Liora Fiktiva`.", "Liora Fiktiva"),
        (r#"{"contactName":"Liora Fiktiva"}"#, "Liora Fiktiva"),
        (r#"{"billing_name":"Liora Fiktiva"}"#, "Liora Fiktiva"),
        ("Mitarbeiterin: Liora Fiktiva", "Liora Fiktiva"),
        ("Author: Liora Fiktiva", "Liora Fiktiva"),
        ("Co-authored-by: Liora Fiktiva", "Liora Fiktiva"),
        (r#"let customer_name = "Liora Fiktiva";"#, "Liora Fiktiva"),
        ("Kontakt: liora fiktiva", "liora fiktiva"),
        ("Kontakt: Fiktiva, Liora", "Fiktiva, Liora"),
        ("id,contact\n7,Liora Fiktiva", "Liora Fiktiva"),
        (
            "INSERT INTO users (full_name) VALUES ('Liora Fiktiva');",
            "Liora Fiktiva",
        ),
        ("<fullName>Liora Fiktiva</fullName>", "Liora Fiktiva"),
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("k2-ner/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[("PERSON", expected)],
            );
        }
    }

    // Counter-examples: tech terms, non-person labels, UI titles stay clean.
    for (i, text) in [
        "name: Dependency Graph",
        "Author: The Rust Team",
        "Kontakt: none available",
        "Please contact Visual Studio Code today.",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("k2-ner-clean/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[],
            );
        }
    }

    m.finish("Astra Klasse 2.1 NER triggers and negative controls");
}

#[test]
fn astra_k2_numeric_collisions_policies_and_positional_credentials() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();

    // 2.2 Explicit size/power-of-two and timestamp/epoch bindings stay clean.
    for (i, text) in [
        "let size = 1073741824;",
        "let size = 35184372088832;",
        "timestamp = 1767657600",
        "timestamp = 1768780800000",
        // 2.3 Masks, ADR-003 placeholders, Authorization doc placeholders, pure templates, SSH/Git.
        "DB_PASSWORD=********",
        "DB_PASSWORD=<ENV_SECRET_7>",
        r#"{"password":"<ENV_SECRET_7>"}"#,
        "Authorization: Bearer <access_token>",
        "password: {{ .Values.password | quote }}",
        r#"db_password: "{{ vault_service_password | trim }}""#,
        "git clone git@example.test:mock/demo.git",
        "git clone ssh://git@code.example.test/team/project.git",
        "ssh -p 2222 deploy@build.example.test",
        // 2.4 Symbolic counter-example stays clean.
        "requests.get(url, auth=(user, password))",
        "new NetworkCredential(user, password);",
        "const [user, password] = [u, p];",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(&format!("k2-clean/{i}"), Gate::ALL[i % 5], hint, text, &[]);
        }
    }

    // Counter-examples: unrelated constants / non-powers-of-two / real emails stay detected!
    for (i, (text, tag, expected)) in [
        (
            "const CUSTOMER_ID: i32 = 1073741824;",
            "SVNR_AT",
            "1073741824",
        ),
        ("let size = 1237010180;", "SVNR_AT", "1237010180"),
        (
            "Mail: deploy@build.example.test",
            "EMAIL",
            "deploy@build.example.test",
        ),
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("k2-control-pii/{i}"),
                Gate::ALL[i % 5],
                hint,
                text,
                &[(tag, expected)],
            );
        }
    }

    // 2.3 Counter-examples (must still block) & 2.4 Positional credentials (must block).
    for (i, (text, secret)) in [
        ("DB_PASSWORD=****abc", "****abc"),
        ("DB_PASSWORD=***", "***"),
        ("APP_PASSWORD='<Fake72!>'", "<Fake72!>"),
        ("Authorization: Bearer <Fake72!>", "<Fake72!>"),
        (
            r#"password: {{ .Values.password | default "AstraFake!72z" }}"#,
            "AstraFake!72z",
        ),
        (
            r#"DB_PASSWORD: "{{ vault_service_password }}-AstraFake!72z""#,
            "AstraFake!72z",
        ),
        (
            r#"requests.get(url, auth=("qa", "AstraFake!72z"))"#,
            "AstraFake!72z",
        ),
        (
            r#"new NetworkCredential("qa", "AstraFake!72z");"#,
            "AstraFake!72z",
        ),
        (
            "const [user, password] = ['qa', 'AstraFake!72z'];",
            "AstraFake!72z",
        ),
    ]
    .iter()
    .enumerate()
    {
        c.check(&format!("k2-block/{i}"), Gate::ALL[i % 5], text, &[secret]);
    }

    m.finish("Astra Klasse 2.2-2.4 policies and controls");
    c.finish("Astra Klasse 2.3-2.4 credential blocks");
}

// Synthetic follow-up cases, including near misses for each syntax exception.
#[test]
fn recheck_credential_coverage() {
    let mut c = Coverage::default();
    for (i, text) in [
        r#"{"dsn": "postgres://qa:$Fake72@localhost/app"}"#,
        r#"const url = "https://qa:$Fake72@service.example.test/app";"#,
        r#"psql 'postgres://qa:$Fake72@localhost/app'"#,
        r#"PGPASSWORD='$Fake72' psql -U qa"#,
        r#"REDISCLI_AUTH="$Fake72!" redis-cli ping"#,
        r#"var cs = "Server=localhost;User Id=qa;Pwd=$Fake72;";"#,
        r#"const string cs = "Server=db;Pwd=$Fake72;Database=app;";"#,
        r#"{"credentials":{"host":"localhost","pwd":"$Fake72"}}"#,
        r#"{"auth":{"data":{"note":"}"},"p\u0077d":"$Fake72"}}"#,
        r#"{"pass":"$Fake72","metadata":[{"a":1}],"USER":"qa"}"#,
        "Benutzer;Passwort;Geändert\nqa;$Fake72;2026-01-01",
        "Benutzer;Passwort;Gea\u{0308}ndert\nqa;$Fake72;2026-01-01",
        "args:\n  - --password\n  - >-\n    $Fake72\n  - --verbose",
        "args:\n  - \"--password\"\n  - \"$Fake72\"",
        "args:\n- --password\n- $Fake72",
        "- run: docker login -u qa -p '$Fake72' registry.example.test",
        "docker exec -it redis redis-cli -a '$Fake72' ping",
        r#"session.auth = ("qa", "$Fake72")"#,
        r#"let url = format!("postgres://{}:{}@{}/db", user, "$Fake72", host);"#,
        r#"let url = format!("postgres://{user}:{pw}@db", pw = "$Fake72");"#,
        r#"dsn := fmt.Sprintf("%s:%s@tcp(%s:3306)/%s", user, "$Fake72", host, db)"#,
        r#"dsn := fmt.Sprintf("postgres://qa:%s@db/app", "$Fake72")"#,
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("recheck/{i}"),
            Gate::ALL[i % 5],
            text,
            &["$Fake72"],
        );
    }
    c.finish("recheck credential coverage");
}

#[test]
fn recheck_boundaries() {
    let mut m = Matrix::new();
    for hint in HINTS {
        for (i, text) in [
            r#"PGPASSWORD="$DB_PASSWORD" psql -U qa"#,
            r#"REDISCLI_AUTH="${REDIS_PASSWORD}" redis-cli ping"#,
            r#"dsn := fmt.Sprintf("%s:%s@tcp(%s:3306)/%s", user, password, host, db)"#,
            r#"{"pass":"success","nested":{"user":"qa"}}"#,
            r#"{"user":"qa","nested":{"pass":"success"}}"#,
            r#"session.auth = (user, password)"#,
            "- run: docker run -p 8080:80 demo",
            "- name: Checkout Repository\n  uses: actions/checkout@v4",
            "Please contact Customer Support for help.",
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("recheck-keep/{i}"),
                Gate::ToolResult,
                hint,
                text,
                &[],
            );
        }
        m.check(
            "extension",
            Gate::ToolResult,
            hint,
            "Telefon: +49 30 55555-2026",
            &[("TELEFON", "+49 30 55555-2026")],
        );
        m.check(
            "git-author",
            Gate::ToolResult,
            hint,
            "Author: Liora Fiktiva <qa@example.test>",
            &[("PERSON", "Liora Fiktiva"), ("EMAIL", "qa@example.test")],
        );
    }
    m.finish("recheck boundaries");
}

#[test]
fn recheck_neighboring_values_and_long_extensions() {
    let mut m = Matrix::new();
    for hint in HINTS {
        for phone in ["+49 30 55555555-2026", "030 5555555-2026"] {
            m.check(
                "long-extension",
                Gate::ToolResult,
                hint,
                &format!("Telefon: {phone}"),
                &[("TELEFON", phone)],
            );
        }
        m.check(
            "identifier-year",
            Gate::ToolResult,
            hint,
            "SVNR: 1767657600-2026",
            &[("SVNR_AT", "1767657600")],
        );
        m.check(
            "phone-year",
            Gate::ToolResult,
            hint,
            "Telefon: +49 30 55555 2026",
            &[("TELEFON", "+49 30 55555")],
        );
    }
    m.finish("extension and year boundaries");
}

#[test]
fn recheck_format_and_connection_string_literals() {
    let mut c = Coverage::default();
    for (i, (text, secret)) in [
        (
            r#"var cs = "Server=localhost;Pwd=/AstraFake!72z;Database=app";"#,
            "/AstraFake!72z",
        ),
        (
            r#"var cs = "Server=localhost;Pwd=Astra Fake!72z;Database=app";"#,
            "Astra Fake!72z",
        ),
        (
            r#"var cs = "Server=localhost;Pwd='Astra;Fake!72z';Database=app";"#,
            "Astra;Fake!72z",
        ),
        (
            r#"session.auth = (os.getenv("USER"), "AstraFake!72z")"#,
            "AstraFake!72z",
        ),
        (
            r#"let url = format!("postgres://{}:prefix{}@{}/db", user, "AstraFake!72z", host);"#,
            "AstraFake!72z",
        ),
        (
            r#"dsn := fmt.Sprintf("%s:%s-suffix@tcp(%s)/db", user, "AstraFake!72z", host)"#,
            "AstraFake!72z",
        ),
        (
            r#"dsn := fmt.Sprintf("%s:%s@tcp(%s)/db", user, []byte{65,66,67,68}, host)"#,
            "65,66,67,68",
        ),
        (
            r#"let url = format!("postgres://{}:{}@{}/db", user, 1234_u32, host);"#,
            "1234_u32",
        ),
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("recheck-literal/{i}"),
            Gate::ToolResult,
            text,
            &[secret],
        );
    }
    c.finish("DSN and tuple literal boundaries");
}

#[test]
fn recheck_nested_auth_and_quoted_dsn() {
    let mut c = Coverage::default();
    for (i, (text, secret)) in [
        (
            r#"{"credential":{"host":"local","pwd":"FixturePwd!42"}}"#,
            "FixturePwd!42",
        ),
        (
            r#"{"pass":"FixturePwd!42","items":[{"x":"}\""}],"u\u0073er":"qa"}"#,
            "FixturePwd!42",
        ),
        (r#"PGPASSWORD = "$Fake72" psql -U qa"#, "$Fake72"),
        (
            r#"var cs = "Server=local;Pwd=\"Fixture;Pwd!42\";Uid=qa";"#,
            "Fixture;Pwd!42",
        ),
        (
            r#"var cs = "Server=local;Pwd={Fixture;Pwd!42};Uid=qa";"#,
            "Fixture;Pwd!42",
        ),
        (
            r#"var cs = "Server=local;Pwd=Fixture\"Pwd!42;Uid=qa";"#,
            r#"Fixture\"Pwd!42"#,
        ),
        (
            r#"var cs = "Server=local;Uid='qa';Pwd=FixturePwd!42;";"#,
            "FixturePwd!42",
        ),
        (
            r#"var cs = "Pwd=FixturePwd!42;Server=local;Uid=qa";"#,
            "FixturePwd!42",
        ),
        (
            r#"var cs = "Server=local;Password=get_password();Uid=qa";"#,
            "get_password()",
        ),
        (
            r#"let a = true; password = get_password("FixturePwd!42");"#,
            "FixturePwd!42",
        ),
        (
            r#"let a = true; password = get_password() + "FixturePwd!42";"#,
            "FixturePwd!42",
        ),
        (
            r#"let a = true; password = "FixturePwd!42";"#,
            "FixturePwd!42",
        ),
        (
            r#"var cs = @"Server=local;Pwd=""Fixture;Pwd!42"";Uid=qa";"#,
            "Fixture;Pwd!42",
        ),
        (
            "args:\n  - --password\n  - Fixture\n    Pwd!42\n  - --verbose",
            "Fixture\n    Pwd!42",
        ),
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("recheck-auth/{i}"),
            Gate::ToolResult,
            text,
            &[secret],
        );
    }
    c.finish("auth and DSN parsing");
}

#[test]
fn recheck_ambiguous_contexts() {
    let mut m = Matrix::new();
    for hint in HINTS {
        m.check(
            "conversion-ip",
            Gate::ToolResult,
            hint,
            r#"{"conversion":"4.2.3.0"}"#,
            &[("IP", "4.2.3.0")],
        );
        for text in [
            "let a = true; password = get_password();",
            "export NAME=demo; PWD=/home/example",
            r#"{"pass":"ok","metadata":{"login":"qa"}}"#,
            "args:\n  - --password\nother:\n  - harmless",
        ] {
            m.check("neighbor", Gate::ToolResult, hint, text, &[]);
        }
    }
    m.finish("ambiguous context boundaries");
}

#[test]
fn recheck_malformed_credential_context_fails_closed() {
    let detector = Stage1Detector::default();
    for (i, text) in [
        r#"{"pass":"FixturePwd!42","broken":, "user":"qa"}"#,
        r#"var cs = "Server=local;Pwd={FixturePwd!42;Uid=qa";"#,
        "args:\n  - --password\n  - \"FixturePwd!42",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            detector
                .detect(&ScanInput::new(text, Gate::ToolResult))
                .is_err(),
            "case {i}"
        );
    }
}

#[test]
fn recheck_format_literals_and_symbolic_lookups() {
    let mut c = Coverage::default();
    for (i, (text, secret)) in [
        (r##"let url = format!(r#"postgres://{}:{}@{}/db"#, user, "FixturePwd!42", host);"##, "FixturePwd!42"),
        (r#"dsn := fmt.Sprintf(`%s:%s@tcp(%s)/db`, user, "FixturePwd!42", host)"#, "FixturePwd!42"),
        (r#"dsn := fmt.Sprintf("%[1]s:%[2]s@tcp(%[3]s)/db", user, "FixturePwd!42", host)"#, "FixturePwd!42"),
        (r#"dsn := fmt.Sprintf("%s:%s@tcp(%s)/db", user, string([]byte{80,87,68,33}), host)"#, "80,87,68,33"),
        (r#"let url = format!("postgres://{}:{}@db", user, std::env::var("DB_PASSWORD").unwrap_or("FixturePwd!42".into()));"#, "FixturePwd!42"),
        (r#"let cs = format!("Server=local;Uid={};Pwd={};", user, "FixturePwd!42");"#, "FixturePwd!42"),
        (r#"cs := fmt.Sprintf("Server=local;Uid=%s;Password=%s;", user, "FixturePwd!42")"#, "FixturePwd!42"),
        (r#"url := `postgres://qa:${Fake72}@local/db`"#, "${Fake72}"),
        (r#"let url = format!("postgres://qa:{}@db", pass.unwrap_or(1234));"#, "1234"),
        (r#"var cs = "Server=local;Pwd=" + "FixturePwd!42" + ";Uid=qa";"#, "FixturePwd!42"),
        (r#"var cs = "Server=local;Password=" + "FixturePwd!42" + ";Uid=qa";"#, "FixturePwd!42"),
        (r#"let url = format!("postgres://{}:{}@{}/db", user, /* password */ "FixturePwd!42", host);"#, "FixturePwd!42"),
        (r#"let url = format!("postgres://{user}:{pw}@db", pw = pass.unwrap_or(1234));"#, "1234"),
    ].iter().enumerate() {
        c.check(&format!("recheck-format/{i}"), Gate::ToolResult, text, &[secret]);
    }
    c.finish("format lookup fallbacks");
}

#[test]
fn recheck_format_references_without_literal_defaults() {
    let mut m = Matrix::new();
    for text in [
        r#"dsn := fmt.Sprintf("%s:%s@tcp(%s)/db", user, os.Getenv("DB_PASSWORD"), host)"#,
        r#"let url = format!("postgres://{}:{}@db", user, std::env::var("DB_PASSWORD").unwrap());"#,
        r##"let url = format!(r#"postgres://{}:{}@db"#, user, password);"##,
        r#"dsn := fmt.Sprintf(`%s:%s@tcp(%s)/db`, user, password, host)"#,
        r#"let cs = format!("Server=local;Uid={};Pwd={};", user, password);"#,
        r#"cs := fmt.Sprintf("Server=local;Uid=%s;Password=%s;", user, password)"#,
    ] {
        for hint in HINTS {
            m.check(
                "recheck-format-reference",
                Gate::ToolResult,
                hint,
                text,
                &[],
            );
        }
    }
    m.finish("symbolic format arguments");
}

#[test]
fn recheck_exec_options_and_rust_format_delimiters() {
    let mut c = Coverage::default();
    for (i, text) in [
        "docker exec -itu qa redis redis-cli -a FixturePwd!42 ping",
        "- run: docker exec -itw /app redis redis-cli -a FixturePwd!42 ping",
        r#"let url = format!("postgres://{}:{:?}@db/app", user, "FixturePwd!42");"#,
        r#"let url = format!("postgres://{:?}:{}@db/app", user, "FixturePwd!42");"#,
        r#"let url = format!("postgres://{}:{:>8}@db/app", user, "FixturePwd!42");"#,
        r#"let url = format!("postgres://{}:{:#x}@db/app", user, "FixturePwd!42");"#,
        r#"let url = format!("postgres://{}:{}@db/app", user, pass /* source */ + "FixturePwd!42");"#,
        r#"dsn := fmt.Sprintf("%s:%s@tcp(%s)/db", user, os.Getenv("PW") /* source */ + "FixturePwd!42", host)"#,
        "let url = format!(\"postgres://{}:{}@db/app\", user, pass\n + \"FixturePwd!42\");",
        r#"let url = format!("postgres://{}:{}@db/app", user, pass /* note */ .unwrap_or("FixturePwd!42"));"#,
        r#"const url = "postgres://{qa:FixturePwd!42}@db/app";"#,
        r#"let url = format!("postgres://{{qa:FixturePwd!42}}@{host}/app");"#,
        r#"let url = format!("postgres://{{qa}}:{}@db/app", "FixturePwd!42");"#,
        r#"let url = format!("postgres://{user:?}:{pw:?}@db/app", pw = "FixturePwd!42");"#,
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("recheck-delimiters/{i}"),
            Gate::ToolResult,
            text,
            &["FixturePwd!42"],
        );
    }
    c.finish("exec options and format delimiters");
}

#[test]
fn recheck_dynamic_arguments_with_adjacent_comments() {
    let mut m = Matrix::new();
    for text in [
        r#"let url = format!("postgres://{:?}:{:?}@db/app", user, password);"#,
        r#"let url = format!("postgres://{}:{}@db/app", user, /* source */ password);"#,
        r#"dsn := fmt.Sprintf("%s:%s@tcp(%s)/db", user, /* source */ password, host)"#,
        "docker exec -itu qa instance docker run -p 8080:80 demo",
    ] {
        for hint in HINTS {
            m.check("commented-reference", Gate::ToolResult, hint, text, &[]);
        }
    }
    m.finish("symbolic argument delimiters");
}

#[test]
fn recheck_symbolic_uri_hosts_and_real_mailboxes_are_distinct() {
    let mut m = Matrix::new();
    for hint in HINTS {
        for text in [
            r#"psql "postgres://qa:$DB_PASSWORD@db.example.test/app""#,
            r#"url := fmt.Sprintf("https://%s:%s@svc.example.test", user, password)"#,
            r#"let url = format!("postgres://{}:{}@db.example.test/app", user, password);"#,
        ] {
            m.check("symbolic-domain", Gate::ToolResult, hint, text, &[]);
        }
        for text in [
            r#"url := fmt.Sprintf("https://%s:%s@svc.example.test", user, "FixturePwd!42")"#,
            r#"let url = format!("https://{}:{}@svc.example.test", user, "FixturePwd!42");"#,
        ] {
            m.check(
                "literal-domain",
                Gate::ToolResult,
                hint,
                text,
                &[("BASIC_AUTH_URL", "FixturePwd!42")],
            );
        }
        for mail in ["%s@svc.example.test", "$DB_PASSWORD@db.example.test"] {
            m.check(
                "standalone-mailbox",
                Gate::ToolResult,
                hint,
                &format!("Mail: {mail}"),
                &[("EMAIL", mail)],
            );
        }
        m.check(
            "independent-mailbox",
            Gate::ToolResult,
            hint,
            "psql \"postgres://qa:$DB_PASSWORD@db.example.test/app\"\nMail: qa@example.test",
            &[("EMAIL", "qa@example.test")],
        );
    }
    m.finish("symbolic hosts and contact addresses");
}

#[test]
fn recheck_comments_around_dsn_templates_preserve_argument_positions() {
    let mut m = Matrix::new();
    for (i, code) in [
        r#"let url = format!(/* template */ "postgres://{}:{}@db/app", user, "FixturePwd!42");"#,
        r#"let url = format! /* DSN */ ("postgres://{}:{}@db/app", user, "FixturePwd!42");"#,
        r#"let url = format!("postgres://{user}:{pw}@db/app", pw /* = source */ = "FixturePwd!42");"#,
        r#"let url = format!("postgres://{}:{}@db/app" /* URL */, user, "FixturePwd!42");"#,
        r#"dsn := fmt.Sprintf(/* template */ "%s:%s@tcp(%s)/db", user, "FixturePwd!42", host)"#,
        r#"dsn := fmt.Sprintf /* DSN */ ("%s:%s@tcp(%s)/db", user, "FixturePwd!42", host)"#,
        r#"dsn := fmt.Sprintf("%s:%s@tcp(%s)/db" /* DSN */, user, "FixturePwd!42", host)"#,
        "let url = format!(\n  // template\n  \"postgres://{:?}:{}@db/app\",\n  user, \"FixturePwd!42\");",
        r##"let url = format!(/* note (db) */ r#"postgres://{}:{}@db/app"#, user, "FixturePwd!42");"##,
        "let url = format!( // note (db)\n \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format! // note (db)\n (\"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        r#"let url = format! /*outer /* nested */ */ ( /* ( */ "postgres://{}:{}@db", user, "FixturePwd!42");"#,
        "let site = \"https://docs.example.test\"; let url = format!(\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let site = \"https://docs.example.test\"; let url = format!( // note\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "site := \"//docs.example.test\"; url := fmt.Sprintf(\n \"%s:%s@tcp(%s)/db\", user, \"FixturePwd!42\", host)",
        "let url = format! /* see https://docs.example.test */ (\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format!( // db (https://docs.example.test)\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let tag = r#\"\"//docs\"#; let url = format!( // note /* db */\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "site := `//docs.example.test`; url := fmt.Sprintf( // (db)\n \"%s:%s@tcp(%s)/db\", user, \"FixturePwd!42\", host)",
        "let label = \"\\\"//docs\"; let url = format!(\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format!( /* see\n https://docs.example.test */\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format! /* see\n https://docs.example.test */ (\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format!( // db (https://docs.example.test) /* ( */\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format! /* see\n https://docs.example.test */ ( // note (db)\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format! /* see\n https://docs.example.test */ (\n  // note (db)\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format!( // note (\r\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let label = '\"'; let url = format!( // note (db)\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "let url = format!(/* template */\n // note (db)\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
    ]
    .iter()
    .enumerate()
    {
        let variable = code.replace("\"FixturePwd!42\"", "password");
        for hint in HINTS {
            m.check(
                &format!("comment-literal/{i}"),
                Gate::ToolResult,
                hint,
                code,
                &[("DB_URI", "FixturePwd!42")],
            );
            m.check(
                &format!("comment-variable/{i}"),
                Gate::ToolResult,
                hint,
                &variable,
                &[],
            );
        }
    }
    m.finish("format comments and argument positions");
}

#[test]
fn recheck_quoted_yaml_command_keys_and_sibling_boundaries() {
    let mut c = Coverage::default();
    for (i, text) in [
        "\"args\":\n  - --password\n  - \"FixturePwd!42\"",
        "'command' : # container arguments\n  - '--password'\n  - FixturePwd!42",
        "- 'args':\n  - --password\n  - FixturePwd!42",
        "- \"run\": docker login -u qa -p FixturePwd!42 registry.example.test",
        "run: 'docker login -u qa -p FixturePwd!42 registry.example.test' # fixture",
    ]
    .iter()
    .enumerate()
    {
        c.check(
            &format!("quoted-key/{i}"),
            Gate::ToolResult,
            text,
            &["FixturePwd!42"],
        );
    }
    c.finish("quoted YAML command keys");
    let mut m = Matrix::new();
    for text in [
        "\"args\":\n  - --password\nother:\n  - harmless",
        "\"build args\":\n  - --password\n  - harmless",
        "\"args:\":\n  - --password\n  - harmless",
        "'run': docker run -p 8080:80 demo",
    ] {
        m.check(
            "quoted-key-boundary",
            Gate::ToolResult,
            ContentHint::Unknown,
            text,
            &[],
        );
    }
    m.finish("YAML command key boundaries");
}

#[test]
fn recheck_yaml_argument_comments_are_not_passwords() {
    let mut m = Matrix::new();
    for hint in HINTS {
        for text in [
            "args:\n  - --password # flag\n  - FixturePwd!42 # fixture",
            "- 'command' : # list\r\n    - --password # flag\r\n    - 'FixturePwd!42'",
            "\"args\":\n- --password  # flag\n# description\n- \"FixturePwd!42\"",
        ] {
            m.check(
                "commented-flag",
                Gate::ToolResult,
                hint,
                text,
                &[("ENV_SECRET", "FixturePwd!42")],
            );
        }
        m.check(
            "sibling-after-commented-flag",
            Gate::ToolResult,
            hint,
            "args:\n  - --password # flag\nother:\n  - harmless",
            &[],
        );
        m.check(
            "hash-in-quoted-value",
            Gate::ToolResult,
            hint,
            "command:\n  - --password # flag\n  - '#FixturePwd!42' # fixture",
            &[("ENV_SECRET", "#FixturePwd!42")],
        );
    }
    m.finish("YAML argument comments");

    let mut c = Coverage::default();
    for text in [
        "cli --password '#FixturePwd!42'",
        "cli --password #FixturePwd!42",
        "args:\n  - --password # flag\n  - mode#FixturePwd!42",
        "args:\n  - --password # password=FixturePwd!42\nother:\n  - harmless",
    ] {
        c.check(
            "independent-value",
            Gate::ToolResult,
            text,
            &["FixturePwd!42"],
        );
    }
    c.finish("hash values and independent assignments in comments");
}
