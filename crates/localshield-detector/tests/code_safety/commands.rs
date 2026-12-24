//! Synthetic command snippets and configuration fragments, never executed.
use super::*;

const ENV_NAMES: [&str; 5] = [
    "APP_PASSWORD",
    "APP_TOKEN",
    "CLIENT_SECRET",
    "SERVICE_API_KEY",
    "DATABASE_URL",
];

#[test]
fn command_options_and_declarations_protect_literal_values_and_keep_quoted_spaces() {
    let mut c = Coverage::default();
    for (i, key) in [
        "password",
        "token",
        "api-key",
        "access-token",
        "client-secret",
        "passphrase",
        "private-key",
    ]
    .iter()
    .enumerate()
    {
        for (j, cmd) in [
            "--KEY VALUE",
            "example login --KEY VALUE",
            "example --KEY VALUE --flag",
            "  example  --KEY\tVALUE\t--flag",
            "$ example --KEY VALUE",
            "# example --KEY VALUE",
            "RUN example --KEY VALUE",
            "example --KEY=VALUE",
            "example --KEY \\\n   VALUE",
            "example --KEY \\\r\n  VALUE",
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in [
                "FixturePwd!42",
                "opaque",
                "Z",
                "0007",
                KEY,
                ENTROPY,
                "\"short example phrase\"",
                "'test fixture with spaces'",
                "'$FIXTURE'",
                "\"${SERVICE_TOKEN:-fallback!}\"",
                "${TOKEN}-suffix",
            ]
            .iter()
            .enumerate()
            {
                let template = cmd.replace("KEY", key);
                let text = template.replace("VALUE", value);
                let protected = value.trim_matches(['"', '\'']);
                c.check_from(
                    &format!("command-option/{i}/{j}/{p}"),
                    Gate::ALL[(p + j) % 5],
                    &text,
                    template.find("VALUE").unwrap(),
                    &[protected],
                );
            }
        }
    }
    for (i, key) in ENV_NAMES.iter().enumerate() {
        for (j, decl) in [
            "ENV FIELD VALUE",
            "  ENV FIELD  VALUE",
            "ENV FIELD=VALUE",
            "ARG FIELD=VALUE",
            "FIELD ?= VALUE",
            "FIELD := VALUE",
            "FIELD?=VALUE",
            "FIELD:=VALUE",
            "FIELD = \\\n    VALUE",
            "export FIELD=\\\nVALUE",
            "export FIELD=\\\r\n   VALUE",
            "ENV FIELD \\\n   VALUE",
            "ENV FIELD=\\\n  VALUE",
        ]
        .iter()
        .enumerate()
        {
            for (p, value) in [
                "FixturePwd42",
                "opaque",
                "0007",
                KEY,
                ENTROPY,
                "\"short example phrase\"",
                "'fixture with spaces'",
                "'$FIXTURE'",
                "${SERVICE_TOKEN:-fallback!}",
                "${TOKEN}-suffix",
            ]
            .iter()
            .enumerate()
            {
                let template = decl.replace("FIELD", key);
                let text = template.replace("VALUE", value);
                c.check_from(
                    &format!("declaration/{i}/{j}/{p}"),
                    Gate::ALL[(i + p) % 5],
                    &text,
                    template.find("VALUE").unwrap(),
                    &[value.trim_matches(['\'', '"'])],
                );
            }
        }
    }
    c.finish("Options, Docker declarations, Makefile assignments and continuations");
}

#[test]
fn symbolic_commands_and_documented_flags_are_distinct_from_their_literal_arguments() {
    let mut m = Matrix::new();
    for (i, key) in [
        "password",
        "token",
        "api-key",
        "client-secret",
        "passphrase",
    ]
    .iter()
    .enumerate()
    {
        for (j, template) in [
            "example --KEY \"$AUTH_TOKEN\"",
            "example --KEY $AUTH_TOKEN --flag",
            "example --KEY \"${AUTH_TOKEN}\"",
            "example --KEY=${AUTH_TOKEN}",
            "example --KEY=\"$AUTH_TOKEN\"",
            "example --KEY",
            "example --KEY --help",
            "example --KEY-file ./file",
            "example --KEY-from-env APP_TOKEN",
            "example --KEY <VALUE>",
            "example --KEY <KEY>",
            "Usage: example [--KEY <VALUE>]",
            "example --KEY \"\"",
            "example --KEY ''",
            "example --KEY \\",
            "let flags = [\"--KEY\", \"--version\"];",
            "let cmd = \"example --KEY\";",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("KEY", key);
            for hint in HINTS {
                let id = format!("option-reference/{i}/{j}");
                let gate = Gate::ALL[(i + j) % 5];
                m.check(&id, gate, hint, &code, &[]);
                m.check(
                    &format!("mix/{id}"),
                    gate,
                    hint,
                    &format!("{code}\n// password=FixturePwd!42"),
                    &[("ENV_SECRET", "password=FixturePwd!42")],
                );
            }
        }
    }
    for (i, key) in ENV_NAMES.iter().enumerate() {
        for (j, template) in [
            "ENV FIELD ${INPUT_TOKEN}",
            "ENV FIELD=$INPUT_TOKEN",
            "ENV FIELD=\"${INPUT_TOKEN}\"",
            "ARG FIELD",
            "ARG FIELD=$INPUT_TOKEN",
            "FIELD := $(INPUT_TOKEN)",
            "FIELD ?= $(INPUT_TOKEN)",
            "export FIELD=\"$(get_secret)\"",
            "export FIELD=$(get_secret)",
            "export FIELD=${INPUT_TOKEN:?missing}",
            "export FIELD=\"${INPUT_TOKEN:?required}\"",
            "#!/bin/sh\nFIELD=$INPUT_TOKEN",
            "#!/bin/bash\nFIELD=\"${INPUT_TOKEN}\"",
            "FIELD := os.Getenv(\"APP_PASSWORD\")",
            "FIELD := settings.current()",
            "env:\n  FIELD: ${{ secrets.INPUT_TOKEN }}",
        ]
        .iter()
        .enumerate()
        {
            let code = template.replace("FIELD", key);
            for hint in HINTS {
                let id = format!("command-reference/{i}/{j}");
                m.check(&id, Gate::ALL[i], hint, &code, &[]);
                m.check(
                    &format!("mixed/{id}"),
                    Gate::ALL[i],
                    hint,
                    &format!("{code}\n// {KEY}"),
                    &[("API_KEY", KEY)],
                );
            }
        }
    }
    m.finish("Variable-only commands, flags, and build declarations");
}

#[test]
fn a_configuration_reference_never_waives_a_literal_part_of_the_same_value() {
    let mut c = Coverage::default();
    for (i, key) in ENV_NAMES.iter().enumerate() {
        for (j, template) in [
            "  FIELD: ${{ secrets.INPUT_TOKEN }}-DATA",
            "  FIELD: ${{ secrets.INPUT_TOKEN }} DATA",
            "  FIELD: DATA-${{ secrets.INPUT_TOKEN }}",
            "  FIELD: ${{ secrets.INPUT_TOKEN || 'DATA' }}",
            "  FIELD: ${{ secrets.INPUT_TOKEN }}${{ 'DATA' }}",
            "export FIELD=\"${INPUT_TOKEN}DATA\"",
            "export FIELD='DATA'",
            "export FIELD=$(echo DATA)",
            "export FIELD=\"$(echo DATA)\"",
            "export FIELD=${INPUT_TOKEN:-DATA}",
            "export FIELD=${INPUT_TOKEN:=DATA}",
            "FIELD := $(INPUT_TOKEN)DATA",
            "FIELD ?= DATA$(INPUT_TOKEN)",
            "ENV FIELD DATA${INPUT_TOKEN}",
            "ENV FIELD ${INPUT_TOKEN}DATA",
            "ENV FIELD ${INPUT_TOKEN:-DATA}",
            "ENV FIELD $INPUT_TOKEN-DATA",
            "#!/bin/sh\nFIELD='${DATA}'",
            "#!/bin/sh\nFIELD=$INPUT_TOKEN-DATA",
            "app --password=$INPUT_TOKEN-DATA",
            "app --token ${INPUT_TOKEN:-DATA}",
            "app --token '${DATA}'",
            "app --token $INPUT_TOKEN-DATA",
        ]
        .iter()
        .enumerate()
        {
            for (p, data) in ["FixturePwd!42", "demo", "🧪", ENTROPY, KEY]
                .iter()
                .enumerate()
            {
                let offset = template
                    .split_once("DATA")
                    .unwrap()
                    .0
                    .replace("FIELD", key)
                    .len();
                let text = template.replace("DATA", data).replace("FIELD", key);
                c.check_from(
                    &format!("augmented-ref/{i}/{j}/{p}"),
                    Gate::ALL[(j + p) % 5],
                    &text,
                    offset,
                    &[data],
                );
            }
        }
    }
    c.finish("References with static prefixes, suffixes or defaults");
}

#[test]
fn ambiguous_variables_in_plain_data_and_json_are_not_shell_commands() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ENV_NAMES.iter().enumerate() {
        for (j, value) in [
            "$lowercase",
            "$UPPER",
            "${INPUT}",
            "$(name)",
            "$$VARIABLE",
            "$INPUT_TOKEN-DATA",
        ]
        .iter()
        .enumerate()
        {
            for (n, t) in [
                "FIELD='DATA'",
                "{\"FIELD\":\"DATA\"}",
                "Notes: FIELD=DATA",
                "let FIELD = \"DATA\";",
                "const config = { FIELD: \"DATA\" };",
            ]
            .iter()
            .enumerate()
            {
                let text = t.replace("DATA", value).replace("FIELD", key);
                c.check(
                    &format!("literal-reference/{i}/{j}/{n}"),
                    Gate::ALL[i],
                    &text,
                    &[value],
                );
            }
        }
        for (p, call) in [
            "let arg = \"--password\";",
            "let flag = \"--api-key\";",
            "let arg = \"--token\";",
        ]
        .iter()
        .enumerate()
        {
            let decl = format!("{key}=FixturePwd!42");
            m.check(
                &format!("flag-and-data/{i}/{p}"),
                Gate::ALL[i],
                HINTS[p],
                &format!("{call}\n{decl}"),
                &[("ENV_SECRET", &decl)],
            );
        }
    }
    c.finish("Variable-like plaintext in code and JSON");
    m.finish("Flags near other independent credentials");
}

#[test]
fn sql_account_clauses_distinguish_passwords_from_column_names_and_parameters() {
    let mut c = Coverage::default();
    let mut m = Matrix::new();
    for (i, template) in [
        "CREATE USER example IDENTIFIED BY VALUE;",
        "create user example identified by VALUE;",
        "ALTER USER example IDENTIFIED BY VALUE;",
        "CREATE USER example WITH PASSWORD VALUE;",
        "CREATE ROLE example LOGIN PASSWORD VALUE;",
        "alter role example password VALUE;",
        "ALTER USER example WITH ENCRYPTED PASSWORD VALUE;",
        "CREATE USER \"example\" WITH PASSWORD VALUE;",
        "ALTER USER 'example'@'localhost' IDENTIFIED BY VALUE;",
        "create user example\n   identified by VALUE;",
    ]
    .iter()
    .enumerate()
    {
        let gate = Gate::ALL[i % 5];
        for (j, raw) in ["demo", "FixturePwd!42", KEY, ENTROPY, "two words", "🧪"]
            .iter()
            .enumerate()
        {
            for (p, q) in ["'", "\""].iter().enumerate() {
                let code = template.replace("VALUE", &format!("{q}{raw}{q}"));
                c.check(&format!("sql-user/{i}/{j}/{p}"), gate, &code, &[raw]);
            }
        }
        for (j, param) in ["?", ":password", "$1", "NULL", "''"].iter().enumerate() {
            for hint in HINTS {
                m.check(
                    &format!("sql-param/{i}/{j}"),
                    gate,
                    hint,
                    &template.replace("VALUE", param),
                    &[],
                );
            }
        }
    }
    for (i, code) in [
        "SELECT password FROM users WHERE name = 'example';",
        "UPDATE accounts SET password = :password WHERE username = 'fixture';",
        "let sql = \"ALTER USER example WITH PASSWORD $1;\";",
        "CREATE TABLE accounts (username TEXT, password TEXT DEFAULT NULL);",
        "const name = 'password'; let label = 'identified by';",
        "SELECT 'identified by', 'password' FROM users;",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(&format!("sql-decoy/{i}"), Gate::ALL[i % 5], hint, code, &[]);
        }
    }
    c.finish("Literal SQL account credentials");
    m.finish("SQL parameters, labels and data types");
}

#[test]
fn quoted_sql_values_with_doubled_delimiters_and_following_statements_keep_their_extents() {
    let mut m = Matrix::new();
    for (i, prefix) in [
        "ALTER USER example PASSWORD ",
        "create role example with password ",
        "CREATE USER example identified by ",
    ]
    .iter()
    .enumerate()
    {
        for (j, raw) in [
            "f''ix",
            "a''b''c",
            "''quoted''",
            "with spaces",
            "foo;bar",
            "🔎''🎁",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{prefix}'{raw}'; SELECT 'example';");
            for hint in HINTS {
                let gate = Gate::ALL[(i + j) % 5];
                m.check(
                    &format!("sql-extent/{i}/{j}"),
                    gate,
                    hint,
                    &code,
                    &[("ENV_SECRET", raw)],
                );
                m.check(
                    &format!("sql-neighbor/{i}/{j}"),
                    gate,
                    hint,
                    &format!("{code}\n// {KEY}"),
                    &[("ENV_SECRET", raw), ("API_KEY", KEY)],
                );
            }
        }
    }
    m.finish("Doubled SQL quotes and unrelated statements");
}

#[test]
fn standalone_bearer_values_require_an_opaque_payload_and_an_isolated_scheme() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, start) in [
        "Bearer ",
        "bearer ",
        "BEARER\t",
        "  Bearer   ",
        "// Bearer ",
        "# Bearer ",
        "/// Bearer ",
    ]
    .iter()
    .enumerate()
    {
        for (j, data) in [
            "FixturePwd42",
            "SyntheticTicket23",
            ENTROPY,
            "ab0Cdef1234==",
            KEY,
        ]
        .iter()
        .enumerate()
        {
            let text = format!("{start}{data}\r\n");
            c.check(
                &format!("standalone-bearer/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                &text,
                &[data],
            );
        }
    }
    for (i, label) in [
        "Bearer token",
        "Bearer TOKEN",
        "Bearer tokens provide access",
        "Bearer token12345 is an example of a scheme.",
        "/// Bearer authentication",
        "Bearer <TOKEN>",
        "Bearer {token}",
        "Bearer $TOKEN",
        "let tag = \"Bearer \";",
        "const header = `Bearer ${auth.token}`;",
        "let label = \"Bearer tokens\";",
        "let kind = Bearer;",
        "enum Scheme { Basic, Bearer }",
        "ExampleBearer FixturePwd42",
        "Bearer RFC6750",
    ]
    .iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("bearer-label/{i}"),
                Gate::ALL[i % 5],
                hint,
                label,
                &[],
            );
        }
    }
    c.finish("Standalone opaque bearer credentials");
    m.finish("Bearer terminology and symbolic references");
}

#[test]
fn file_reads_and_non_returning_errors_do_not_supply_any_default_secret() {
    let mut m = Matrix::new();
    let mut c = Coverage::default();
    for (i, key) in ENV_NAMES.iter().enumerate() {
        for (j, source) in [
            "export FIELD=$(cat ./token-file)",
            "export FIELD=$(cat /run/secrets/credential)",
            "export FIELD=\"$(cat ./token-file)\"",
            "FIELD = os.getenv('APP_PASSWORD') or sys.exit('Missing API key')",
            "FIELD = os.getenv(\"API_KEY\") or sys.exit(\"Missing token\")",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                let code = source.replace("FIELD", key);
                m.check(&format!("indirect/{i}/{j}"), Gate::ALL[i], hint, &code, &[]);
                m.check(
                    &format!("mixed/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    &format!("{code}\n// password=FixturePwd!42"),
                    &[("ENV_SECRET", "password=FixturePwd!42")],
                );
            }
        }
        for (j, source) in [
            "export FIELD=$(cat ./token-file)FixturePwd!42",
            "export FIELD=$(cat ./token-file || echo FixturePwd!42)",
            "export FIELD=\"$(cat ./token-file)FixturePwd!42\"",
            "export FIELD=$(echo FixturePwd!42)",
            "FIELD = os.getenv('APP_PASSWORD') or sys.exit('Missing API key') or 'FixturePwd!42'",
            "FIELD = os.getenv(\"APP_PASSWORD\") or fetch(\"FixturePwd!42\")",
        ]
        .iter()
        .enumerate()
        {
            c.check(
                &format!("indirect-data/{i}/{j}"),
                Gate::ALL[i],
                &source.replace("FIELD", key),
                &["FixturePwd!42"],
            );
        }
    }
    c.finish("Command and fallback operands");
    m.finish("Command file lookups and missing configuration diagnostics");
}

#[test]
fn incomplete_credential_literals_in_valid_account_clauses_fail_closed() {
    let detector = Stage1Detector::default();
    let mut total = 0;
    for (i, prefix) in [
        "ALTER USER example PASSWORD ",
        "create role example with password ",
        "CREATE USER example identified by ",
    ]
    .iter()
    .enumerate()
    {
        for (j, tail) in [
            "'FixturePwd",
            "\"FixturePwd",
            "'FixturePwd''",
            "'FixturePwd\\'",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{prefix}{tail}");
            for hint in HINTS {
                let input = ScanInput::new(&code, Gate::ALL[i]).with_hint(hint);
                let Err(error) = detector.detect(&input) else {
                    panic!("unterminated SQL clause {i}/{j}");
                };
                assert!(!format!("{error} {error:?}").contains("FixturePwd"));
                assert_eq!(ShieldError::from(error).http_status(), 503);
                total += 1;
            }
        }
    }
    eprintln!("Malformed SQL account clauses: {total} checks, 0 failures");
}
