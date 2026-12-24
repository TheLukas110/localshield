"""Offline cross-check of the synthetic review cases as files. Requires a release CLI."""

from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
GATES = ("tool_result", "system_prompt", "rag_chunk", "mcp_tool_args", "user_prompt")
HINTS = ("code", "unknown", "structured", "prose")


class FileReview(unittest.TestCase):
    def check_goal(self, case, hits, toggle, hint, gate):
        # Compare actual UTF-8 byte ranges with independent fixture annotations.
        where = (case["id"], toggle, hint, gate)
        goal = case["goal"]
        if goal == "keep":
            self.assertEqual(hits, [], where)
            return
        text = case["text"].encode()
        if "block" in goal:
            value = goal["block"].encode()
            start = text.index(value)
            self.assertTrue(any(
                action == "block" and a <= start and b >= start + len(value)
                for _, _, action, a, b in hits
            ), where)
            return
        expected = []
        for tag, raw in goal["redact"]:
            if toggle == "--no-ner" and tag in {"PERSON", "KUNDE", "ADRESSE"}:
                continue
            value = raw.encode()
            start = text.index(value)
            expected.append((tag, "redact_reversible", start, start + len(value)))
        self.assertEqual([hit[1:] for hit in hits], expected, where)

    def test_gate_consistency_and_stage_isolation(self):
        target = Path(os.environ.get("CARGO_TARGET_DIR", HERE.parents[1] / "target"))
        binary = target.resolve() / "release" / ("localshield.exe" if os.name == "nt" else "localshield")
        cases = json.loads((HERE / "review.json").read_text(encoding="utf-8"))["cases"]
        with tempfile.TemporaryDirectory(prefix="localshield-review-") as directory:
            root = Path(directory)
            source = root / "src"
            source.mkdir()
            env = dict(os.environ, XDG_CONFIG_HOME=directory, HOME=directory, APPDATA=directory)
            audit = root / "review.jsonl"
            markers = set()
            for case in cases:
                self.assertRegex(case["id"], r"^[A-Za-z0-9_]+$")
                path = source / (case["id"] + ".txt")
                self.assertFalse(path.exists())
                path.write_bytes(case["text"].encode())
                goal = case["goal"]
                if goal != "keep":
                    if "block" in goal:
                        markers.add(goal["block"].encode())
                    else:
                        markers.update(value.encode() for _, value in goal["redact"])

            def run(*args, expected):
                result = subprocess.run(
                    [binary, *args], cwd=root, env=env, capture_output=True, timeout=120
                )
                self.assertEqual(result.returncode, expected)
                for stream in (result.stdout, result.stderr):
                    self.assertFalse(any(value in stream for value in markers))
                return result.stdout

            totals = {}
            for toggle in ("--ner", "--no-ner"):
                for hint in HINTS:
                    for gate in GATES:
                        report = json.loads(run(
                            "scan", "src", "--gate", gate, "--hint", hint, toggle,
                            "--format", "json", "--audit-log", audit, expected=1,
                        ))
                        self.assertEqual(report["files_scanned"], len(cases))
                        self.assertEqual(report["skipped_binary"], 0)
                        hits = defaultdict(list)
                        for item in report["findings"]:
                            self.assertEqual(item["gate"], gate)
                            rule = item["rule_id"]
                            if toggle == "--no-ner":
                                self.assertFalse(rule.startswith("ner."))
                            hits[Path(item["file"]).stem].append(
                                (rule, item["entity_type"], item["action"], item["start_byte"], item["end_byte"])
                            )
                        for case in cases:
                            self.check_goal(case, hits.get(case["id"], []), toggle, hint, gate)
                        reference = totals.setdefault((toggle, hint), hits)
                        self.assertEqual(reference, hits, (toggle, hint, gate))
                    if toggle == "--no-ner":
                        self.assertEqual(hits, totals[toggle, "code"])
                    else:
                        base = totals[toggle, "code"]
                        changed = sorted(k for k in hits.keys() | base.keys() if hits.get(k) != base.get(k))
                        self.assertEqual(changed, [])
                        print(f"{hint}: {len(hits)} files with hits, differing from code: {changed}")

            run("audit", "verify", "--log", audit, expected=0)
            data = audit.read_bytes()
            self.assertFalse(any(value in data for value in markers))
            expected = len(cases) * len(GATES) * len(HINTS) * 2
            self.assertEqual(len(data.splitlines()), expected)
            print(f"{expected} file scans and verified audit records")


if __name__ == "__main__":
    unittest.main()
