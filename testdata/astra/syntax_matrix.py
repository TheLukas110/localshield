"""Offline synthetic controls for Rust/Go password arguments and YAML commands."""

from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

import check
from fixtures import Case


MARKER = "FixturePwd!42"


def format_calls():
    gap = ("", " /* (db) */ ", " /* https://docs.example.test */ ")
    before_template = (
        "", " /* entry */ ", " /* (db) */ ", " /* see https://docs.example.test */ ",
        " // (db)\n ", "\n // (db)\n ", "\r\n  // Überblick (db)\r\n ",
        " /* see\n https://docs.example.test */\n ",
    )
    before_value = (" ", " /* data */ ", " // (arg)\n ")
    calls = (
        ("let tag = ", "let dsn = format!", "postgres://{}:{}@{}/db"),
        ("tag := ", "dsn := fmt.Sprintf", "%s:%s@tcp(%s)/db"),
    )
    for binding, call, template in calls:
        prefix = ("", binding + '"https://docs.example.test"; ', binding + '"🧪 //"; ')
        for start, left, lead, right, space, literal in product(
            prefix, gap, before_template, gap, before_value, (False, True)
        ):
            value = f'"{MARKER}"' if literal else "password"
            text = f'{start}{call}{left}({lead}"{template}"{right}, user,{space}{value}, host);'
            yield text, "DB_URI" if literal else "keep"


def yaml_commands():
    quotes = ("", "'", '"')
    layouts = (("", "  "), ("- ", "    "), ("  ", "    "))
    for (head, indent), key_quote, quote, space, nl, literal in product(
        layouts, quotes, quotes, ("", " "), ("\n", "\r\n"), (False, True)
    ):
        goal = "ENV_SECRET" if literal else "keep"
        cmd = (
            f"docker login -u qa -p {MARKER} registry.example.test"
            if literal else "docker run -p 8080:80 demo"
        )
        yield f"{head}{key_quote}run{key_quote}{space}: {quote}{cmd}{quote} # fixture{nl}", goal

        # A new mapping at the parent indentation ends the flag's scope.
        boundary = "" if literal else " " * len(head) + "other:" + nl
        value = MARKER if literal else "harmless"
        for field, flag_quote, comment in product(("args", "command"), quotes, ("", " # flag")):
            text = (
                f"{head}{key_quote}{field}{key_quote}{space}: # args{nl}"
                f"{indent}- {flag_quote}--password{flag_quote}{comment}{nl}"
                f"{boundary}{indent}- {quote}{value}{quote} # fixture{nl}"
            )
            yield text, goal


def main():
    cases = {}
    for name, examples, count in (
        ("format", format_calls(), 2592),
        ("yaml", yaml_commands(), 2808),
    ):
        before = len(cases)
        for index, (text, goal) in enumerate(examples):
            key = f"{name}_{index:04}"
            check.require((MARKER in text) == (goal != "keep"), f"{key}: wrong control")
            cases[key] = Case(key, goal, text, "" if goal == "keep" else MARKER)
        check.require(len(cases) - before == count, f"{name}: wrong case count")
    check.require(len({c.text for c in cases.values()}) == len(cases), "duplicate input")
    markers = {MARKER.encode()}
    with TemporaryDirectory(prefix="astra-syntax-") as directory:
        root = Path(directory)
        (root / ".localshield.toml").write_text("", encoding="utf-8")
        (root / "inputs").mkdir()
        for case in cases.values():
            (root / "inputs" / (case.id + ".txt")).write_bytes(case.text.encode())
        for ner in (False, True):
            log = root / ("ner.jsonl" if ner else "stage1.jsonl")
            hits = check.file_hits(root, cases, markers, ner, "tool_result", "code", log)
            check.require(check.verify(root, log, markers) == len(cases), "wrong audit count")
            failures = []
            for key, case in cases.items():
                outcome = check.grade(case, [item[:3] for item in hits.get(key, [])])
                if outcome != "ok":
                    failures.append((key, outcome))
            print(f"NER={ner}: {len(cases)} scans, {len(failures)} deviations")
            check.require(not failures, f"unexpected spans: {failures[:10]}")


if __name__ == "__main__":
    main()
