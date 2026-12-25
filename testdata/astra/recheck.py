"""Offline regression probes after AstraTest. Only synthetic fixtures and loopback I/O."""

from collections import Counter
from http.server import HTTPServer
from pathlib import Path
import re
import sys
import tempfile
from threading import Thread

import check
from fixtures import Case
from matrix import scenarios

SECRET = "AstraFake!72z"
DOLLAR = "$Fiktiv2026"
PERSON = "Liora Fiktiva"
MAIL = "qa@example.test"
MARKERS = {s.encode() for s in (SECRET, DOLLAR, PERSON, MAIL)}


def fixtures():
    for name, template in {
        "url_json": '{"dsn": "postgres://qa:~@localhost/app"}',
        "url_compact": '{"dsn":"postgres://qa:~@localhost/app"}',
        "url_literal": 'const url = "postgres://qa:~@localhost/app";',
        "url_domain": '{"url": "https://qa:~@service.example.test/app"}',
    }.items():
        yield Case(name, "block", template.replace("~", DOLLAR), DOLLAR)

    for name, template in {
        "url_control": '{"dsn": "postgres://qa:~@localhost/app"}',
        "cs_pwd": 'var cs = "Server=localhost;Database=app;User Id=qa;Pwd=~;";',
        "cs_password": 'var cs = "Server=localhost;Database=app;User Id=qa;Password=~;";',
        "pwd_plain": "Server=localhost;Database=app;User Id=qa;Pwd=~;",
        "json_pwd_last": '{"credentials":{"host":"localhost","pwd":"~"}}',
        "json_pwd_first": '{"credentials":{"pwd":"~","host":"localhost"}}',
        "json_pass_first": '{"pass":"~","user":"qa"}',
        "json_user_first": '{"user":"qa","pass":"~"}',
        "csv_local": "Benutzer;Passwort;Geändert\nqa;~;2026-01-01",
        "csv_ascii": "Benutzer;Passwort;Geaendert\nqa;~;2026-01-01",
        "kube_list": 'args:\n  - "--password"\n  - "~"',
        "kube_inline": 'args: ["--password", "~"]',
        "ci_login": "- run: docker login -u qa -p ~ registry.example.test",
        "login": "docker login -u qa -p ~ registry.example.test",
        "docker_exec": "docker exec redis redis-cli -a ~ ping",
        "redis": "redis-cli -a ~ ping",
        "py_session": 'session.auth = ("qa", "~")',
        "py_call": 'requests.get(url, auth=("qa", "~"))',
        "rust_arg": 'let url = format!("postgres://{}:{}@{}/db", user, "~", host);',
        "go_arg": 'dsn := fmt.Sprintf("%s:%s@tcp(%s:3306)/%s", user, "~", host, db)',
        "go_literal": 'dsn := "qa:~@tcp(localhost:3306)/app"',
        "pg_literal": 'PGPASSWORD="~" psql -U qa',
        "redis_literal": 'REDISCLI_AUTH="~" redis-cli ping',
    }.items():
        yield Case(name, "block", template.replace("~", SECRET), SECRET)

    for name, text in {
        "shell_url": 'psql "postgres://${DB_USER}:${DB_PASSWORD}@db.example.test/app"',
        "pg_ref": 'PGPASSWORD="$DB_PASSWORD" psql -U qa',
        "redis_ref": 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping',
        "go_ref": 'dsn := fmt.Sprintf("%s:%s@tcp(%s:3306)/%s", user, password, host, db)',
        "rust_ref": 'let url = format!("postgres://{}:{}@{}/db", user, pass, host);',
        "workflow": "- name: Checkout Repository\n  uses: actions/checkout@v4",
        "support": "Please contact Customer Support for help.",
        "size": '{"size":1073741824,"path":"app.tar"}',
        "log": '{"timestamp":1767657600,"level":"info","message":"ok"}',
        "version": '{"assemblyVersion":"4.2.3.0"}',
    }.items():
        yield Case(name, "keep", text)

    for ending in ("2026", "3026"):
        number = "+49 30 55555-" + ending
        yield Case("phone_" + ending, "TELEFON", "Telefon: " + number, number)
    yield Case("author", "PERSON", "Author: " + PERSON, PERSON)


def responses(root):
    """Check a two-entity Git line and replay both timestamp series as tool outputs."""
    route, wrap = check.SLOTS["resp"]
    root.mkdir()
    with HTTPServer((check.HOST, 0), check.Mock) as server:
        server.sent = []
        server.echo = False
        server.answer = "ok"
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            origin = f"http://{check.HOST}:{server.server_port}"
            with check.client(root, origin, False, MARKERS) as connection:
                line = f"Author: {PERSON} <{MAIL}>"
                status, _ = check.post(connection, route, check.encode(wrap(line)))
                check.require(status == 200 and len(server.sent) == 1, "Git line blocked")
                path, body = server.sent[0]
                pattern = re.escape(check.encode(wrap("Author: NAME <MAIL>")))
                pattern = pattern.replace(b"NAME", rb"<PERSON_[1-9][0-9]*>")
                pattern = pattern.replace(b"MAIL", rb"<EMAIL_[1-9][0-9]*>")
                check.require(path == route, "wrong route")
                ok = bool(re.fullmatch(pattern, body))
                print("git_author", "ok" if ok else "mismatch",
                      "name_visible", PERSON.encode() in body, "mail_visible", MAIL.encode() in body)
                failures = int(not ok)
                for name, _, values, *_ in scenarios():
                    if not name.startswith("unix_x"):
                        continue
                    counts = Counter()
                    for value in values:
                        text = '{"timestamp":' + value + ',"level":"info","message":"ok"}'
                        case = Case(name, "keep", text)
                        counts[check.probe(server, connection, "resp", case, False)] += 1
                    failures += len(values) - counts["ok"]
                    print(name, dict(counts))
        finally:
            server.shutdown()
            thread.join()
    return failures


def main():
    cases = list(fixtures())
    rows = {case.id: {} for case in cases}
    check.require(len(rows) == len(cases), "duplicate fixture id")
    with tempfile.TemporaryDirectory(prefix="astra-recheck-") as directory:
        root = Path(directory)
        (root / "inputs").mkdir()
        for case in cases:
            (root / "inputs" / (case.id + ".txt")).write_bytes(case.text.encode())
        check.scan(root, cases, MARKERS, rows, True, False)
        check.wire(root / "default", cases, MARKERS, rows, False)
        check.wire(root / "oneway", cases, MARKERS, rows, True)
        failed = 0
        for name, row in rows.items():
            results = {k: v for k, v in row.items() if k != "scan_hits"}
            failed += int(any(v != "ok" for v in results.values()))
            print(name, *(f"{k}={v}" for k, v in results.items()))
        print(f"Paired fixtures: {len(cases) - failed}/{len(cases)} passed")
        extra = responses(root / "responses")
        return int(bool(failed or extra))


if __name__ == "__main__":
    sys.exit(main())
