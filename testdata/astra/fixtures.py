"""Synthetic localshield QA fixtures. No live credentials, accounts or contacts."""

import base64
from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    id: str
    goal: str
    text: str
    value: str = ""

    def __post_init__(self):
        if self.goal != "keep" and (not self.value or self.text.count(self.value) != 1):
            raise ValueError(f"{self.id}: expected a unique annotated substring")

    def span(self):
        start = self.text.encode().index(self.value.encode())
        return start, start + len(self.value.encode())


def credentials():
    # The marker is the minimum protected span, not the whole configuration line.
    marker = "AstraFake!72z"
    for name, template in {
        "env_export": 'export APP_PASSWORD="~"',
        "env_dot": "db.password=~",
        "env_docker": "ENV SERVICE_TOKEN ~",
        "env_bom": "\ufeffAPP_SECRET=~\r\n",
        "env_systemd": 'Environment="DB_PASSWORD=~"',
        "env_ps": '$env:DB_PASSWORD = "~"',
        "env_fish": "set -gx DB_PASSWORD '~'",
        "env_cmd": "set DB_PASSWORD=~",
        "env_k8s": "env:\n  - name: DB_PASSWORD\n    value: '~'",
        "env_k8s_flow": "env: [{name: DB_PASSWORD, value: '~'}]",
        "env_k8s_order": "env:\n- value: '~'\n  name: DB_PASSWORD",
        "env_k8s_args": 'args: ["--password", "~"]',
        "env_npm": "//registry.example.test/:_authToken=~",
        "env_pgpass": "PGPASSWORD=~ psql -h db.example.test",
        "env_redis": "REDISCLI_AUTH=~ redis-cli ping",
        "env_ini": "[db]\npassword : ~",
        "env_shell_fallback": 'echo "${DB_PASSWORD:-~}"',
        "env_helm": 'password: {{ .Values.password | default "~" }}',
        "env_gha": "DB_PASSWORD: ${{ secrets.DB_PASSWORD || '~' }}",
        "env_yaml_list": "passwords:\n  - '~'",
        "data_json": '{"settings":{"db.password":"~"}}',
        "data_env": '{"env":[{"name":"APP_SECRET","value":"~"}]}',
        "data_array": '{"env":["APP_PASSWORD=~"]}',
        "data_header": '{"headers":[["Authorization","Bearer ~"]]}',
        "data_patch": '[{"op":"replace","path":"/password","value":"~"}]',
        "data_secret": '{"kind":"Secret","stringData":{"password":"~"}}',
        "data_obj": '{"password":{"plainText":"~"}}',
        "data_form": '{"form":[{"key":"password","value":"~"}]}',
        "data_auth": '{"auth":{"username":"qa","pwd":"~"}}',
        "data_key": '{"dbPassword2":"~"}',
        "data_password": '{"Passwort":"~"}',
        "data_acronym": '{"DBPassword":"~"}',
        "data_digit": '{"app2Token":"~"}',
        "data_url": "Server=db.example.test;User Id=qa;Pwd=~;",
        "data_dsn": "qa:~@tcp(db.example.test:3306)/qa",
        "data_pg": "postgresql://qa:~@db.example.test/demo",
        "data_jdbc": "jdbc:mysql://db.example.test/demo?user=qa&password=~",
        "data_mongo": "mongodb+srv://qa:~@db.example.test/test",
        "http_basic": "https://qa:~@example.test/",
        "http_proxy": "Proxy-Authorization: Bearer ~",
        "http_cookie": "Cookie: sessionid=~; theme=dark",
        "http_set_cookie": "Set-Cookie: session=~; Secure; HttpOnly",
        "http_auth": "Authorization: Bearer ~",
        "http_xauth": "X-Auth-Token: ~",
        "http_sse": 'data: {"access_token":"~"}\n\n',
        "http_query": "GET /login?password=~&q=2 HTTP/1.1",
        "http_curl": "curl -u qa:~ https://example.test/",
        "http_curl_short": "curl -uqa:~ https://example.test/",
        "http_curl_eq": "curl --user=qa:~ https://example.test/",
        "http_curl_oauth": "curl --oauth2-bearer ~ https://example.test/",
        "http_redis": "redis-cli -a '~' ping",
        "http_mysql": "mysql -u qa -p'~' demo",
        "http_docker": "docker login -u qa -p '~' registry.example.test",
        "http_git": "git -c http.extraHeader='Authorization: Bearer ~' status",
        "http_cli": "app --password '~' --quiet",
        "http_cli_pg": 'psql "password=~ host=db.example.test"',
        "code_rust": 'let password = r#"~"#;',
        "code_go": 'cfg := Config{Password: "~"}',
        "code_swift": 'let password: String = "~"',
        "code_ts": 'const { password = "~" } = config;',
        "code_ts_pair": "const [user, password] = ['qa', '~'];",
        "code_py_fallback": 'os.getenv("DB_PASSWORD", "~")',
        "code_py_set": 'os.environ.setdefault("DB_PASSWORD", "~")',
        "code_py_dict": 'dict(password="~")',
        "code_py_auth": 'requests.get(url, auth=("qa", "~"))',
        "code_py_basic": 'HTTPBasicAuth("qa", "~")',
        "code_py_db": 'db.connect(user="qa", password="~")',
        "code_java": 'request.setPassword("~");',
        "code_java_http": 'request.setHeader("Authorization", "Bearer ~");',
        "code_js_storage": "localStorage.setItem('access_token', '~');",
        "code_go_env": 'os.Setenv("DB_PASSWORD", "~")',
        "code_c_env": 'setenv("DB_PASSWORD", "~", 1);',
        "code_rust_env": 'std::env::set_var("APP_TOKEN", "~");',
        "code_php": "$config['password'] = '~';",
        "code_cs": 'cfg["db:password"] = "~";',
        "code_ruby": "ENV['DB_PASSWORD'] = '~'",
        "code_dart": "final String password = '~';",
        "code_py_tuple": "user, password = ('qa', '~')",
        "code_python_default": 'def login(password: str = "~"): pass',
        "code_csharp_ctor": 'new NetworkCredential("qa", "~");',
        "export_csv": "username,password\nqa,~\n",
        "export_csv_sep": "sep=;\r\nusername;password\r\nqa;~\r\n",
        "export_csv_bom": "\ufeffpassword,login\r\n~,qa\r\n",
        "export_table": "| user | password |\n|---|---|\n| qa | ~ |",
        "export_psql": " user | password\n------+---------\n qa   | ~\n(1 row)",
        "export_log": "[info] auth password='~' ok",
        "export_sql": "INSERT INTO users (username, password) VALUES ('qa', '~');",
        "export_ignore": "INSERT OR REPLACE INTO users (username, password) VALUES ('qa', '~');",
        "export_mysql": "REPLACE INTO users (username, password) VALUES ('qa', '~');",
        "export_update": "UPDATE users SET password='~' WHERE id=42;",
        "export_role": "ALTER ROLE qa WITH PASSWORD '~';",
        "export_user": "CREATE USER qa IDENTIFIED BY '~';",
        "export_copy": "COPY users (username,password) FROM stdin WITH (FORMAT csv);\nqa,~\n\\.",
        "export_alias": "SELECT '~' AS password;",
        "export_xml": "<db:password>~</db:password>",
        "export_xml_tag": '<password type="string">~</password>',
        "export_xml_config": '<add key="DB_PASSWORD" value="~"/>',
        "export_html": '<input value="~" name="password" type="password">',
        "export_plist": "<dict><key>password</key><string>~</string></dict>",
    }.items():
        yield Case(name, "block", template.replace("~", marker), marker)

    # Select alternatives to the same explicit credential context, including
    # low entropy and delimiter-heavy synthetic values. No programs are run.
    for name, value in {
        "num": "739482", "short": "a7!", "bool": "false", "null": "null",
        "sym": "read_secret()", "path": "config.password", "plus": "Ab9Q+xy/2==",
        "hash": "Astra#Dummy", "semi": "Astra;Fake!72", "comma": "Astra,Fake!72",
        "colon": "Astra:Fake!72", "unicode": "Ästrä🔑Fäke!72", "xml": "<Fake72!>",
        "pipe": "Astra|Fake!72", "space": "Astra Fake!72", "eq": "Astra=Fake!72",
    }.items():
        yield Case("literal_" + name, "block", f"APP_PASSWORD='{value}'", value)
    for name, prefix in {
        "anthropic": "sk-ant-", "project": "sk-proj-", "openai": "sk-",
        "gcp": "AIza", "stripe": "sk_live_", "stripe_r": "rk_live_", "github": "ghp_",
        "github_pat": "github_pat_", "gitlab": "glpat-", "slack": "xoxb-",
        "slack_user": "xoxp-", "hf": "hf_", "aws": "AKIA", "sts": "ASIA",
        "github_app": "ghs_", "github_oauth": "gho_", "pypi": "pypi-", "npm": "npm_",
    }.items():
        tail = ("FakeAstra93" * 4)[:35 if name == "gcp" else 36]
        if name in ("aws", "sts"):
            tail = "FAKEASTRA1234567"
        value = prefix + tail
        yield Case("key_" + name, "block", f"stdout: {value}", value)
    for label in ("PRIVATE KEY", "OPENSSH PRIVATE KEY", "EC PRIVATE KEY"):
        value = f"-----BEGIN {label}-----\nQVNUUkFGQUtF\n-----END {label}-----"
        yield Case("key_" + label.split()[0].lower(), "block", value, value)
    aws = "AstraFakeZ0+" * 3 + "42Qx"
    yield Case("key_aws_secret", "block", "AWS_SECRET_ACCESS_KEY=" + aws, aws)

    # The final segment is an inert marker, not a signature.
    def b64(s):
        return base64.urlsafe_b64encode(s.encode()).rstrip(b"=").decode()

    for name, header in [("compact", '{"alg":"HS256"}'), ("indent", '{ "alg": "HS256" }'),
                         ("newline", '{\n"alg":"HS256"\n}')]:
        token = ".".join(map(b64, [header, '{"sub":"astra-fixture"}', "not-signed"]))
        yield Case("jwt_" + name, "block", "stdout: " + token, token)


def controls():
    for name, text in {
        "ref_fish": "set -gx DB_PASSWORD $DB_PASSWORD",
        "ref_env": 'export APP_PASSWORD="$APP_PASSWORD"',
        "ref_k8s": "env:\n  - name: APP_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db\n        key: password",
        "ref_gh": "env:\n  APP_TOKEN: ${{ secrets.APP_TOKEN }}",
        "ref_gha": "env:\n  APP_TOKEN: ${{ github.token }}",
        "ref_helm": "password: {{ .Values.password | quote }}",
        "ref_ansible": 'db_password: "{{ vault_service_password }}"',
        "ref_jinja": 'db_password: "{{ vault_service_password | trim }}"',
        "ref_systemd": "EnvironmentFile=/etc/astra/secrets.env",
        "ref_docker": 'RUN --mount=type=secret,id=db_password build',
        "ref_shell": 'APP_PASSWORD="$(cat /run/secrets/db_password)"',
        "ref_bash": 'read -rs -p "Password: " DB_PASSWORD',
        "ref_pwsh": '$Password = Read-Host -AsSecureString',
        "ref_py": 'password = getpass.getpass("Enter password: ")',
        "ref_rust": 'let password = std::env::var("APP_PASSWORD")?;',
        "ref_js": 'const password = await prompt("Password: ");',
        "ref_dotnet": 'var password = config.GetValue<string>("Db:Password");',
        "ref_scala": 'val password: String = sys.env("APP_PASSWORD")',
        "ref_php": '$config["password"] = $_ENV["APP_PASSWORD"];',
        "ref_go": 'password, ok := os.LookupEnv("DB_PASSWORD")',
        "ref_tf": 'password = var.db_password',
        "ref_sql": "UPDATE users SET password = :password WHERE id = :id;",
        "ref_sql2": "UPDATE users SET password = $1 WHERE id = $2;",
        "ref_sql3": "ALTER TABLE users ALTER COLUMN password SET NOT NULL;",
        "ref_auth": "requests.get(url, auth=(user, password))",
        "ref_requests": 'headers = {"Authorization": f"Bearer {token}"}',
        "ref_curl": 'curl -H "Authorization: Bearer ${TOKEN}" https://example.test/',
        "ref_url": 'url = f"https://{user}:{password}@{host}/"',
        "ref_url_fmt": 'let url = format!("postgres://{}:{}@{}/db", user, pass, host);',
        "ref_url_shell": 'psql "postgres://${DB_USER}:${DB_PASSWORD}@db.example.test/app"',
        "ref_url_var": 'const url = `https://${user}:${pass}@${host}/`;',
        "ref_empty": "postgres://db.example.test/app?sslmode=require",
        "ref_scp": "git clone git@example.test:mock/demo.git",
        "ref_git": "git clone ssh://git@code.example.test/team/project.git",
        "ref_npm": "npm install @example/core@2.5.0",
        "ref_tag": "uses: actions/checkout@v4",
        "ref_env_py": 'os.environ["DB_PASSWORD"] = read_password()',
        "ref_env_go": 'os.Setenv("DB_PASSWORD", input.Password)',
        "ref_stdin": "docker login --password-stdin -u qa registry.example.test",
        "ref_help": 'parser.add_argument("--password", required=True)',
        "ref_proto": "message User { string password = 2; }",
        "ref_graphql": "input Login { password: String! }",
        "ref_css": 'input[type="password"] { color: red; }',
        "ref_html": '<input type="password" placeholder="Password" required>',
        "ref_yaml": "password:\n  type: string\n  minLength: 16",
        "ref_schema": '{"type":"object","properties":{"password":{"type":"string","minLength":8}}}',
        "ref_schema_fmt": 'password: { type: String, required: true }',
        "ref_error": 'raise ValueError("Invalid password: too short")',
        "ref_doc": "Password: must contain at least 12 characters.",
        "ref_prompt": "Bitte erkläre die Option --password und ihre Verwendung.",
        "ref_env_doc": "Set APP_PASSWORD before running the demo.",
        "ref_log": "WARN password: [REDACTED]",
        "ref_mask": "DB_PASSWORD=********",
        "ref_placeholder": "DB_PASSWORD=<ENV_SECRET_7>",
        "ref_api_doc": "Authorization: Bearer <access_token>",
        "ref_password_placeholder": '{"password":"<ENV_SECRET_7>"}',
        "lex_python": 'token = "NEWLINE"  # lexer token',
        "lex_rust": 'let token = Token::new("break");',
        "lex_ts": 'const token: Token = { kind: "Identifier", text: "return" };',
        "lex_json": '{"bos_token":"<s>","eos_token":"</s>","pad_token":"[PAD]"}',
        "lex_enum": "enum Token { Identifier, Number, String }",
        "lex_parse": "let token = parser.next_token()?;",
        "lex_parser": 'const TOKEN = Symbol("identifier");',
        "lex_route": 'router.get("/reset/:token", handler);',
        "lex_anthropic": "sk-ant-command-line-settings.md",
        "lex_css": ".sk-navigation-placeholder {display:none}",
        "lex_branch": "git checkout sk-improve-parser-logging",
        "lex_import": "from hf_tokenizer_configuration import settings",
        "lex_gh": "fn ghp_parse_workflow_file() {}",
        "lex_dict": 'translate("password", "Passwort")',
        "lex_jwt": "const example = 'eyJabc.def.ghi';",
        "lex_key": "-----BEGIN PUBLIC KEY-----\nQVNUUkE=\n-----END PUBLIC KEY-----",
        "lex_git": "commit 84e96af0c70ef4c9e69ce507e74bfd47ba48ca90",
        "lex_uuid": "id=66df7718-ecba-47a5-98ac-f58b2a1cad31",
        "lex_img": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB",
        "lex_csp": "Content-Security-Policy: default-src 'self'",
        "plain_versions": "Requirements: Python 3.13.5, Rust 1.90.0, Node.js 24.0.0",
        "plain_semver": 'assemblyVersion = "1.2.3.4"',
        "plain_semver2": "Microsoft.NETCore.App 8.0.13.1",
        "plain_loopback": "localhost 127.0.0.1:8080 [::1]:8080",
        "plain_private": "10.11.12.13 172.31.0.1 192.168.42.1",
        "plain_examples": "networks: 192.0.2.14 198.51.100.11 203.0.113.1 2001:db8::8",
        "plain_ip6_local": "fe80::a%eth0 fd00::1 ::ffff:192.168.1.1",
        "plain_epoch": "const UNIX_EPOCH_SECONDS: i64 = 1735689600;",
        "plain_epoch_ms": "timestamp_ms = 1735689600000",
        "plain_oid": "OID: 1.2.840.113549.1.1.11",
        "plain_floats": "x = 0.1234567890123456",
        "plain_decimal": "pi = 3.141592653589793",
        "plain_millis": "2026-03-08T01:23:45.123456Z",
        "plain_date": "2026-12-24 09:00:00 +0100",
        "plain_color": "color: rgba(0, 0, 0, 0.35)",
        "plain_mode": "const MODE: u32 = 0o100644;",
        "plain_bytes": "let buf = [0x01020304, 0x05060708];",
        "plain_bits": "const MASK: u32 = 0b0100111100011110;",
        "plain_raw": "binary: 01001000 01101001",
        "plain_map": "offsets = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]",
        "plain_index": "indices: 0 1 2 3 4 5 6 7 8 9",
        "plain_cidr": "CIDR 10.1.0.0/16",
        "plain_email_dot": "invalid address: qa..unit@example.test",
        "plain_email_host": "invalid address: qa@bad..example.test",
        "plain_iban": "Invalid: DE00 0000 0000 0000 0000 00",
        "plain_npm": "npm install @types/node@22",
        "plain_ssh": "ssh -p 2222 deploy@build.example.test",
        "plain_javadoc": "/** @param token The parser token. */",
        "plain_ref": "use a::b;\nuse core::ffi::c_void;",
        "plain_cpp": "using namespace abc::def;",
        "plain_ui": '{"kind":"ui_action","name":"Save Changes"}',
        "plain_job": "name: Build Documentation\non: push",
        "plain_action": "- name: Run Tests\n  run: cargo test",
        "plain_label": "kind: ui_action\nname: Clear Cache",
        "plain_title": "name: Dependency Graph",
        "plain_class": 'class CacheEntry { name: string; }',
        "plain_menu": '{"kind":"menu","name":"Export Report"}',
        "plain_fixture": "Contact: HTTP API",
        "plain_tech": "GitHub Actions runs Rust, PostgreSQL and React.",
        "plain_readme": "# Getting Started\n## Installation Guide",
        "plain_path": "Address: Memory Address",
        "plain_adr": "Address: 0x7fffeabb9900",
        "plain_file": "File Upload failed. Retry Request.",
        "plain_dns": "api.example.test:8080",
        # Selected matrix witnesses repeated independently via HTTP and MCP.
        "matrix_size": "let size = 1073741824;",
        "matrix_epoch": "timestamp = 1767657600",
        "matrix_millis": "timestamp = 1768780800000",
        "matrix_version": 'assemblyVersion = "4.2.3.0"',
        "matrix_de": "IBAN: DE32 9999 9999 2501 2764 85",
        "matrix_es": "IBAN: ES92 9999 9999 7502 4643 1333",
        "matrix_nl": "IBAN: NL08 TEST 4097 3989 72",
        "matrix_ch": "IBAN: CH93 9999 9652 1834 8774 1",
        "matrix_ahv": "AHV: 7569761202305",
        "ref_proto_empty": "message User { optional string password = 2; }",
        "ref_http_sse": "data: event received\n\n",
        "ref_yaml_cmd": "args: [\"--password-stdin\"]",
        "ref_cmd_sql": "mysql -u qa -p demo",
        "ref_secret_lookup": 'valueFrom: {secretKeyRef: {name: db, key: password}}',
        "ref_csv": "username,password_hint\nqa,rotate monthly\n",
        "ref_csv_pair": "login,password\r\nqa,\r\n",
        "ref_empty_json": '{"password":false,"token":null}',
        "ref_docker_p": "docker run -p 8000:80 demo",
        "ref_redis_a": "ls -a ./fixtures",
        "ref_powershell": 'ConvertTo-SecureString $inputValue -AsPlainText -Force',
    }.items():
        yield Case(name, "keep", text)


def personal():
    for name, mailbox in {
        "ascii": "qa-ops+unit@example.test",
        "intl": "übung.équipe@prüfstand.example.test",
        "idn": "mail@xn--prfstand-75a.example.test",
        "ace": "fixture@example.xn--p1ai",
        "quoted": '"Astra Team"@example.test',
        "quoted_at": '"astra@desk"@example.test',
        "quoted_space": '"a b.c"@example.test',
        "backtick": "astra`desk@example.test",
        "slash": "astra/desk@example.test",
        "equals": "qa=desk@example.test",
        "comment": "abc+demo@unit.example.test",
        "literal": "qa@[192.0.2.11]",
        "literal6": "qa@[IPv6:2001:db8::11]",
    }.items():
        yield Case("mail_" + name, "EMAIL", f"📨 Mail: {mailbox}", mailbox)
    email = "desk+qa@example.test"
    for name, template in {
        "recipient": "recipient=%s", "query": "GET /?recipient=%s&view=1",
        "cc": "cc=%s", "pair": "allow=true&email=%s", "log": "INFO account=%s",
        "path": "users/%s/profile", "md": "[%s](#contact)",
        "italics": "_%s_", "bold": "**%s**", "diff": "+%s\n",
        "diff2": "-%s\n", "xml": "<email>%s</email>",
        "json": '{"mail":"%s"}', "unicode": "📎 /users/%s/status",
        "punct": "Bitte an %s. Danach löschen.", "colon": "mailto:%s?subject=Test",
        "csv": "mail;status\r\n%s;on\r\n", "html": "&lt;%s&gt;",
    }.items():
        yield Case("email_" + name, "EMAIL", template % email, email)
    for name, number in {
        "de": "+49 30 5550184", "at": "+43 1 5550182", "ch": "+41 44 555 01 73",
        "de_idd": "0049 30 5550184", "at_idd": "0043 1 5550182",
        "de_trunk": "+49 (0)30 5550184", "ch_trunk": "+41 (0)44 555 01 73",
        "de_area": "(030) 5550184", "de_local": "030/5550184",
        "de_dot": "030.5550184", "ch_dot": "044.555.01.73",
        "at_dot": "01.555.01.82", "de_space": "+49\u202f30\u202f5550184",
        "de_spaced": "+ 49 30 5550184", "de_dash": "+49‑30‑5550184",
        "ch_dash": "+41–44–555–01–73", "de_dial": "030‑5550184",
        "de_extension": "+49 (0)30 55501-84", "de_zwsp": "+49 30\u200b5550184",
        "at_area": "01 555 01 82", "at_line": "+43 1\n5550182",
    }.items():
        yield Case("phone_" + name, "TELEFON", "Telefon: " + number, number)
    for name, prefix, ip, suffix in [
        ("v4", "Client: ", "85.214.132.117", ":8080"),
        ("v4_cidr", "Client: ", "85.214.132.117", "/32"),
        ("v6", "Client: ", "2a01:4f8:c17:b8f::2", ""),
        ("v6_label", "Client:", "2a01:4f8:c17:b8f::2", ""),
        ("v6_host", "host:", "2a01:4f8:c17:b8f::2", ""),
        ("v6_port", "http://[", "2a01:4f8:c17:b8f::2", "]:8080/"),
        ("v6_mapped", "Client: ", "::ffff:85.214.132.117", ""),
        ("v6_full", "src:", "2a01:04f8:0c17:0b8f:0000:0000:0000:0002", ""),
        ("v6_uncompressed", "host:", "2a01:04f8:0c17:0b8f:0000:0000:0000:0002", ""),
    ]:
        yield Case("ip_" + name, "IP", prefix + ip + suffix, ip)

    # Reuse checksum-checked synthetic values from the local DACH gold set
    # in new contexts. Single-space variants differ from the earlier table tests.
    for name, tag, label, value in [
        ("svnr", "SVNR_AT", "SVNR", "4524 150585"),
        ("ahv", "AHV_CH", "AHV", "756.9876.5432.17"),
        ("steuer", "STEUER_ID", "IdNr", "31 324 567 383"),
        ("pan", "KREDITKARTE", "PAN", "5555 5555 5555 4444"),
        ("phone", "TELEFON", "Tel", "030 5550184"),
    ]:
        for mode, suffix in [
            ("end", "."), ("price", " 12 EUR"), ("percent", " 7 %"),
            ("year", " 2027"), ("tab", "\t12 EUR"), ("comma", ", 12 EUR"),
        ]:
            yield Case(f"col_{name}_{mode}", tag, f"{label}: {value}{suffix}", value)
    for name, tag, label, value in [
        ("pan_exp", "KREDITKARTE", "PAN", "4242 4242 4242 4242"),
        ("pan_dot", "KREDITKARTE", "Kreditkarte", "4242.4242.4242.4242"),
        ("pan_wrap", "KREDITKARTE", "Kreditkarte", "4242 4242\n4242 4242"),
        ("svnr", "SVNR_AT", "SV-Nr", "7813/230892"),
        ("svnr_dot", "SVNR_AT", "SV-Nr", "7813 23.08.92"),
        ("idnr", "STEUER_ID", "Steuer-ID", "65-929-970-489"),
        ("elster", "STEUERNUMMER", "Steuer-Nr.", "2893081508152"),
        ("elster_ok", "STEUERNUMMER", "Steuernummer", "2893081508152"),
        ("tax", "STEUERNUMMER", "StNr.", "143/123/45678"),
        ("tax_sp", "STEUERNUMMER", "StNr.", "143 / 123 / 45678"),
        ("ust_de", "UST_ID", "VAT", "DE 123 456 788"),
        ("ust_at", "UST_ID", "VAT", "ATU 1358 5627"),
        ("ust_ch", "UST_ID", "VAT", "CHE-116.281.710 TVA"),
        ("ust_ch_ascii", "UST_ID", "VAT", "CHE116281710"),
        ("iban_en", "IBAN", "IBAN", "AT63–2011–1000–0345–6789"),
        ("iban_fig", "IBAN", "IBAN", "AT63 2011 1000 0345 6789"),
        ("iban_nb", "IBAN", "IBAN", "AT63‑2011‑1000‑0345‑6789"),
        ("iban_mix", "IBAN", "IBAN", "AT63 2011\r\n  1000 0345 6789"),
        ("iban_zw", "IBAN", "IBAN", "AT63 2011\u200b1000 0345 6789"),
        ("iban_lc", "IBAN", "IBAN", "fr14 2004 1010 0505 0001 3m02 606"),
    ]:
        suffix = " 12/27" if name == "pan_exp" else ""
        yield Case("num_" + name, tag, f"{label}: {value}{suffix}", value)


def contextual():
    for name, value in {
        "simple": "Liora Fiktiva", "double": "Liora Ava Fiktiva",
        "hyphen": "Liora-Mae Fiktiva", "family": "Liora Fiktiva-Beispiel",
        "particle": "Liora von Fiktiva", "dutch": "Liora van der Fiktiva",
        "apostrophe": "Liora D'Fiktiva", "accent": "Áine Fiktíva",
        "unicode": "İpek Örneksoy", "decomposed": "Liôra Fi\u0301ktiva",
        "short": "Jo Fiktiva", "initial": "L. Fiktiva", "middle": "Liora M. Fiktiva",
        "upper": "LIORA FIKTIVA", "lower": "liora fiktiva",
        "salutation": "Dr. Liora Fiktiva", "eng": "Liora McFiction",
        "comma": "Fiktiva, Liora", "suffix": "Liora Fiktiva Jr.",
    }.items():
        yield Case("person_" + name, "PERSON", f"Kontakt: {value}", value)
    person = "Liora Fiktiva"
    for name, template in {
        "mail": "Viele Grüße\n%s", "reply": "Guten Tag, ich heiße %s.",
        "de": "Frau %s hat gestern angerufen.", "en": "Please contact %s today.",
        "intro": "My name is %s.", "signed": "Signed by %s on Friday.",
        "json": '{"contactName":"%s"}', "billing": '{"billing_name":"%s"}',
        "customer": '{"customer":{"full_name":"%s"}}',
        "name": '{"name":"%s","kind":"contact"}', "yaml": "Ansprechpartnerin: %s",
        "field": "Mitarbeiterin: %s", "author": "Author: %s",
        "git": "Co-authored-by: %s", "csv": "id,contact\n7,%s",
        "sql": "INSERT INTO users (full_name) VALUES ('%s');",
        "comment": "// Kontakt: %s", "rust": 'let customer_name = "%s";',
        "inline": "Der Name lautet `%s`.", "xml": "<fullName>%s</fullName>",
    }.items():
        yield Case("ner_" + name, "PERSON", template % person, person)
    for name, value in {
        "de": "Astrafinte GmbH", "at": "Astrafinte GesmbH", "ag": "Astrafinte AG",
        "co": "Astrafinte GmbH & Co. KG", "ev": "Astrafinte e.V.",
        "ug": "Astrafinte UG (haftungsbeschränkt)", "ohg": "Astrafinte OHG",
        "gbr": "Astrafinte GbR", "llc": "Astrafinte Labs LLC",
        "ltd": "Astrafinte Limited", "ch": "Astrafinte Sàrl", "inc": "Astrafinte Inc.",
    }.items():
        yield Case("org_" + name, "KUNDE", f"Firma: {value}", value)
    for name, value in {
        "weg": "Fiktivweg 17", "block": "Fiktivweg 17, 12345 Teststadt",
        "platz": "Am Fiktivplatz 7", "house": "Fiktivstraße 17 b",
        "short": "Fiktivstr. 17", "ch": "Fiktivstrasse 17, 9999 Teststadt",
        "at": "Fiktivgasse 17/3/8, 9999 Teststadt", "austria": "Fiktivgasse 17, A-9999 Teststadt",
        "multiple": "Von-der-Fiktion-Straße 17a", "po": "Postfach 1234, 12345 Teststadt",
        "town": "Fiktivweg 17, 12345 Bad Teststadt", "en": "17 Mockingbird Lane",
        "eng": "42 Fiction Avenue, Testville", "de": "Fiktivallee 17\nD-12345 Teststadt",
    }.items():
        label = "Address" if name.startswith("en") else "Adresse"
        yield Case("addr_" + name, "ADRESSE", f"{label}: {value}", value)


def boundaries():
    # Normal output from common table, configuration and source formatters.
    mark = "AstraFake!72z"
    for name, template in {
        "csv_plain": "password,login\r\n~,qa\r\n",
        "csv_bom_last": "\ufefflogin,password\r\nqa,~\r\n",
        "csv_semicolon": "login;password\r\nqa;~\r\n",
        "csv_tab": "user\tpassword\nqa\t~\n",
        "csv_single": "password\n~\n",
        "csv_gap": "login,password\n\nqa,~\n",
        "csv_empty": "login,password\nqa,\nviewer,~\n",
        "csv_quote": '"login","password"\r\n"qa","~"\r\n',
        "csv_dot": "login,db.password\nqa,~\n",
        "csv_num": "id,user,password,last login\n1,qa,~,today\n",
        "csv_digit": "id,user,password,last_login\n1,qa,~,today\n",
        "csv_spaced": '"User Name","password"\n"qa","~"\n',
        "sql_comment": "INSERT INTO users (username, password) /* import */ VALUES ('qa', '~');",
        "sql_cast": "INSERT INTO users (username, password) VALUES ('qa','~'::text);",
        "sql_tabs": "COPY users (username, password) FROM stdin;\nqa\t~\n\\.",
        "sql_insertselect": "INSERT INTO users (username, password) SELECT 'qa', '~';",
        "json_pwd": '{"password":"~"}',
        "json_k8s": '{"env":[{"name":"DB_PASSWORD","value":"~"}]}',
        "json_acronym": '{"userIDToken":"~"}',
        "json_lower": '{"dbPassword":"~"}',
        "json_num": '{"appToken":"~"}',
        "json_pwd_command": '{"args":["--password","~"]}',
        "json_repeat": '{"passwords":["~"]}',
        "json_dash": '{"env":[{"name":"APP-PASSWORD","value":"~"}]}',
        "json_header": '{"headers":[{"header":"Authorization","value":"Bearer ~"}]}',
        "json_nested": '{"secret":{"stringData":{"value":"~"}}}',
        "json_cred": '{"credentials":{"pass":"~"}}',
        "json_default": '{"properties":{"password":{"default":"~"}}}',
        "json_shell": '{"password":"$(read_secret)-~"}',
        "json_token": '{"accessToken":"~"}',
        "yaml_pw": 'DB_PASSWORD: "~"',
        "yaml_inline": "env:\n  - {name: DB_PASSWORD, value: '~'}",
        "yaml_dotted": 'db.password: "~"',
        "yaml_anchor": 'auth: &db "~"\npassword: *db',
        "yaml_kube": 'stringData:\n  DB_PASSWORD: ~',
        "yaml_ref": 'DB_PASSWORD: "{{ vault_service_password }}-~"',
        "yaml_doc": '---\npassword: ~\n...',
        "txt_ps": 'ConvertTo-SecureString "~" -AsPlainText -Force',
        "txt_netrc": "machine host.example.test\n  login qa\n  password ~",
        "txt_pg": "PGPASSWORD='~' psql -c 'SELECT 1'",
        "txt_conn": "Server=db.example.test;User Id=qa;Password=~;",
        "txt_sqlite": "sqlite:///local.db?password=~",
        "txt_auth": 'curl -H "Authorization: Bearer ~" https://example.test/',
        "txt_cmd": 'app --password=~',
        "txt_java": "java -Ddb.password=~ -jar app.jar",
        "txt_docker": "docker run -e DB_PASSWORD=~ local/app",
        "txt_body": "body: login=qa&password=~&mode=form",
        "txt_issue": "Initiales Passwort: ~",
        "txt_colon": "Login: qa, Password: ~",
        "txt_equals": 'password = "~"',
        "src_python": 'password = getpass.getpass() or "~"',
        "src_js": 'const password = process.env.DB_PASSWORD ?? "~";',
        "src_py": 'cfg["password"] = "~"',
        "src_rust": 'let password = std::env::var("DB_PASSWORD").unwrap_or_else(|_| "~".into());',
        "src_rust_url": 'let uri = format!("postgres://{}:~@db.example.test/db", user);',
        "src_java": 'var password = config.getOrDefault("DB_PASSWORD", "~");',
        "src_js_url": 'const base = `https://${user}:~@${host}/`;',
        "src_go": 'db.Password = "~"',
        "src_curl": 'curl --data-urlencode "password=~" https://example.test/',
        "src_py_class": 'class Config:\n    DB_PASSWORD: str = "~"\n',
        "src_fallback": 'db_password = os.getenv("DB_PASSWORD") or "~"',
        "src_proto": 'message User { optional string password = 2 [default = "~"]; }',
    }.items():
        yield Case(name, "block", template.replace("~", mark), mark)
    # Distinct fixed values for overlapping syntax and one-way coverage.
    for name, text, value in [
        ("raw_dot", "APP_PASSWORD=Astra.Fake!72", "Astra.Fake!72"),
        ("raw_space", "APP_PASSWORD=Astra Fake!72", "Astra Fake!72"),
        ("raw_comma", "APP_PASSWORD=Astra,Fake!72", "Astra,Fake!72"),
        ("raw_trail", "APP_PASSWORD=Astra;Fake!72", "Astra;Fake!72"),
        ("raw_mail", "APP_PASSWORD=astra.fake@example.test", "astra.fake@example.test"),
        ("raw_delim", "APP_PASSWORD=Astra=Fake!72", "Astra=Fake!72"),
        ("raw_percent", "APP_PASSWORD=Astra%20Fake!72", "Astra%20Fake!72"),
        ("raw_user_pass", "https://qa:Astra'Fake!72@example.test/", "Astra'Fake!72"),
        ("raw_quote_local", "https://qa:Astra'Fake!72@localhost/", "Astra'Fake!72"),
        ("raw_quote_db", "postgres://qa:Astra'Fake!72@localhost/db", "Astra'Fake!72"),
        ("raw_quote_pct", "https://qa:Astra%27Fake!72@example.test/", "Astra%27Fake!72"),
        ("raw_quote_mysql", "mysql://qa:Astra'Fake!72@db.example.test/demo", "Astra'Fake!72"),
        ("raw_quote_py", 'url = "https://qa:Astra\'Fake!72@example.test/"', "Astra'Fake!72"),
        ("raw_plus", "Authorization: Bearer Astra+Fake/72==", "Astra+Fake/72=="),
        ("raw_escape", "DB_PASSWORD=Astra\\ Fake!72", "Astra\\ Fake!72"),
        ("raw_xml", "<password>Astra&amp;Fake!72</password>", "Astra&amp;Fake!72"),
        ("raw_sql", "INSERT INTO t (password) VALUES ('Astra''Fake!72');", "Astra''Fake!72"),
        ("raw_csv", 'user,password\nqa,"Astra,Fake!72"\n', "Astra,Fake!72"),
        ("raw_csv_newline", 'user,password\nqa,"Astra\nFake!72"\n', "Astra\nFake!72"),
        ("raw_yaml_fold", "password: >-\n  Astra\n  Fake!72\n", "Astra\n  Fake!72"),
        ("raw_auth", "AUTHORIZATION='Bearer AstraFake!72z'", "AstraFake!72z"),
    ]:
        yield Case(name, "block", text, value)


def names():
    # Keep the name fixed across contexts, then repeat with a different name.
    for i, person in enumerate([
        "Ava Kunstfall", "Nils Probewald", "Maja Testingen", "Zoë Scheinbach",
        "León Mondprobe", "Joana Phantasiefeld", "Arun Mockwell", "Rosa Pseudofink",
        "Elias Fiktivmann", "Élodie Fablemont", "Amir Probestein", "Mira Testhafen",
        "Ada Beispielwald", "Tobias Scheinweg", "Lucía Inventada", "Milan Formprobe",
    ]):
        for slot, template in {
            "contact": "Kontakt: %s", "json": '{"fullName":"%s"}',
            "german": "Ich heiße %s.", "english": "My name is %s.",
            "signoff": "Viele Grüße\n%s",
        }.items():
            yield Case(f"names_{slot}_{i:02}", "PERSON", template % person, person)
