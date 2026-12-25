"""Offline black-box tests. Only metadata and byte offsets go to stdout."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from threading import Thread

from fixtures import boundaries, contextual, controls, credentials, names, personal

ROOT = Path(__file__).resolve().parents[2]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
BIN = TARGET / "release" / ("localshield.exe" if os.name == "nt" else "localshield")
SECRET = {"ENV_SECRET", "SECRET", "API_KEY", "JWT", "PRIVATE_KEY", "DB_URI", "BASIC_AUTH_URL"}
TOKEN = re.compile(r"<([A-Z][A-Z0-9_]*?)_[1-9][0-9]*>")
HOST = "127.0.0.1"
MESSAGES = "/v1/messages"
CHAT = "/v1/chat/completions"
RESPONSES = "/v1/responses"
MCP = "/mcp"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def mcp_call(text):
    return {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"source": text}}}


def mcp_reply(text):
    return {"jsonrpc": "2.0", "id": 9, "result": {"content": [{"type": "text", "text": text}]}}


# Each function embeds exactly one probe. Re-encoding with the observed slot
# must reproduce all forwarded bytes, including surrounding syntax.
SLOTS = {
    "user": (MESSAGES, lambda t: {"messages": [{"role": "user", "content": t}]}),
    "system": (MESSAGES, lambda t: {
        "system": [{"type": "text", "text": "AGENTS.md\n" + t, "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": "ok"}]}),
    "doc": (MESSAGES, lambda t: {"messages": [{"role": "user", "content": [
        {"type": "document", "source": {"type": "text", "data": t}}]}]}),
    "args": (MESSAGES, lambda t: {"messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "name": "read", "id": "call", "input": {"source": t}}]}]}),
    "tool": (MESSAGES, lambda t: {"messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "call", "content": t}]}]}),
    "chat": (CHAT, lambda t: {"messages": [{"role": "tool", "tool_call_id": "call", "content": t}]}),
    "resp": (RESPONSES, lambda t: {"input": [
        {"type": "function_call_output", "call_id": "call", "output": t}]}),
    "mcp_in": (MCP, mcp_call),
    "mcp_out": (MCP, mcp_reply),
}


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Do not log bodies, URLs or headers.

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.sent.append((self.path, data))
        echo = json.loads(data)["messages"][0]["content"] if self.server.echo else "ok"
        response = {
            MESSAGES: {"content": [{"type": "text", "text": echo}]},
            CHAT: {"choices": [{"message": {"content": "ok"}}]},
            RESPONSES: {"output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}]},
            MCP: mcp_reply(self.server.answer),
        }[self.path]
        payload = encode(response)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def env(root):
    return dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root), APPDATA=str(root),
                USERPROFILE=str(root), NO_PROXY=HOST)


def verify(root, log, markers):
    result = subprocess.run([BIN, "audit", "verify", "--log", log], capture_output=True,
                            env=env(root), cwd=root, timeout=60)
    data = log.read_bytes()
    require(result.returncode == 0 and data, "audit chain failed or empty")
    require(all(marker not in data for marker in markers), "fixture in audit")
    return len(data.splitlines())


@contextmanager
def client(root, origin, mcp, markers):
    args = (["mcp-proxy", "--upstream", origin + MCP] if mcp else
            ["start", "--openai-upstream", origin, "--anthropic-upstream", origin])
    log = root / ("mcp.jsonl" if mcp else "http.jsonl")
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [BIN, *args, "--port", "0", "--audit-log", log], cwd=root,
        env=env(root), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as proc:
        try:
            first = pool.submit(proc.stderr.readline).result(timeout=15)
            match = re.search(rb"http://127\.0\.0\.1:(\d+)", first)
            require(match, "expected local listener")
            messages = pool.submit(proc.stderr.read)
            connection = HTTPConnection(HOST, int(match[1]), timeout=10)
            try:
                yield connection
            finally:
                connection.close()
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        diagnostics = first + messages.result()
        require(all(m not in diagnostics for m in markers), "fixture in stderr")
    count = verify(root, log, markers)
    print(f"{root.name}/{log.name}: {count} verified records", file=sys.stderr)


def post(connection, route, request):
    connection.request("POST", route, request, {
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    response = connection.getresponse()
    return response.status, response.read()


def grade(case, spans, one_way=False):
    """Classify replacements separately from blocks and complete misses."""
    if case.goal == "keep":
        return "changed" if spans else "ok"
    a, b = case.span()
    if not spans:
        return "raw"
    if case.goal == "block":
        covered = any(tag in SECRET and start <= a and end >= b for tag, start, end in spans)
        if covered and (not one_way or len(spans) == 1):
            return "ok"
    if spans == [(case.goal, a, b)]:
        return "ok"
    if any(start <= a and end >= b for _, start, end in spans):
        return "covered"
    if any(start < b and end > a for _, start, end in spans):
        return "partial"
    return "visible"


def forwarded(case, actual, one_way):
    if case.text == actual:
        return grade(case, [])
    if case.goal == "keep":
        return "changed"
    matches = list(TOKEN.finditer(actual))
    if len(matches) == 2 and actual.count("\n") == case.text.count("\n") == 1:
        # A sign-off and the name below it can each be replaced independently.
        first, second = actual.split("\n")
        if TOKEN.fullmatch(first) and TOKEN.fullmatch(second):
            return f"covered:{matches[0][1]}+{matches[1][1]}"
    if len(matches) != 1:
        return "visible" if case.value in actual else "inspect"
    token = matches[0]
    prefix, suffix = actual[:token.start()], actual[token.end():]
    require(case.text.startswith(prefix) and case.text.endswith(suffix), case.id + ": extra edits")
    span = token[1], len(prefix.encode()), len(case.text.encode()) - len(suffix.encode())
    status = grade(case, [span], one_way)
    if status == "ok":
        if case.goal != "block" or one_way:
            return "ok"
        status = "unblocked"
    return f"{status}:{span[0]}@{span[1]}..{span[2]}"


def probe(server, connection, slot, case, one_way):
    route, wrap = SLOTS[slot]
    inbound = slot == "mcp_out"
    request = encode(mcp_call("ok") if inbound else wrap(case.text))
    server.answer = case.text if inbound else "ok"
    server.echo = slot == "user" and case.goal == "block"
    server.sent.clear()
    status, reply = post(connection, route, request)
    if inbound:
        require(server.sent == [(route, request)], case.id + ": wrong MCP request")
    if status != 200:
        require(inbound or not server.sent, case.id + ": unexpected forwarding")
        require(status in (422, 503), f"{case.id}: unexpected status {status}")
        require(not case.value or case.value.encode() not in reply, case.id + ": fixture in error")
        code = re.search(rb"localshield_([a-z_]+)", reply)
        require(code, case.id + ": missing error code")
        if status == 422 and code[1] == b"blocked" and case.goal == "block" and not one_way:
            return "ok"
        return f"{status}:{code[1].decode()}"
    require(len(server.sent) == 1 and server.sent[0][0] == route, case.id + ": wrong mock count")
    observed = reply if inbound else server.sent[0][1]
    # Some MCP response envelopes reorder object keys, so compare those separately.
    if inbound:
        obj = json.loads(reply)
        actual = obj["result"]["content"][0]["text"]
        require(obj == wrap(actual), case.id + ": MCP envelope changed")
    else:
        left, right = encode(wrap("ASTRA_SLOT")).split(b"ASTRA_SLOT")
        require(observed.startswith(left) and observed.endswith(right), case.id + ": envelope changed")
        actual = json.loads(b'"' + observed[len(left):-len(right)] + b'"')
        require(observed == encode(wrap(actual)), case.id + ": byte mismatch")
    outcome = forwarded(case, actual, one_way)
    if server.echo:
        echo = json.loads(reply)["content"][0]["text"]
        if case.value not in actual and case.value in echo:
            return outcome + "+restored"
        require(echo == actual, case.id + ": unexpected echo edits")
    return outcome


def wire(root, cases, markers, rows, one_way):
    if one_way:
        cases = [c for c in cases if c.goal == "block"]
    if not cases:
        return
    root.mkdir()
    config = '[policy]\ndefault_secret_action = "REDACT_ONEWAY"\n' if one_way else ""
    (root / ".localshield.toml").write_text(config, encoding="utf-8")
    with HTTPServer((HOST, 0), Mock) as server, ExitStack() as stack:
        server.sent = []
        server.answer = "ok"
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        origin = f"http://{HOST}:{server.server_port}"
        clients = {mode: stack.enter_context(client(root, origin, mode, markers)) for mode in (False, True)}
        for case in cases:
            for slot, (route, _) in SLOTS.items():
                key = "ow_" + slot if one_way else slot
                rows[case.id][key] = probe(server, clients[route == MCP], slot, case, one_way)


def file_hits(root, rows, markers, ner, gate, hint, log=None):
    args = [BIN, "scan", "inputs", "--gate", gate, "--hint", hint,
            "--format", "json", "--ner" if ner else "--no-ner"]
    if log is not None:
        args.extend(["--audit-log", log])
    result = subprocess.run(args, cwd=root, env=env(root), capture_output=True, timeout=120)
    require(result.returncode in (0, 1), f"{gate}/{hint}: CLI error")
    report = json.loads(result.stdout)
    require(report["files_scanned"] == len(rows) and not report["skipped_binary"], "file count")
    require(result.returncode == int(bool(report["findings"])), "CLI exit code")
    diagnostics = result.stderr + result.stdout
    require(all(m not in diagnostics for m in markers), "fixture in CLI report")
    hits = defaultdict(list)
    for f in report["findings"]:
        tag = f["entity_type"]
        expected = "block" if tag in SECRET else "redact_reversible"
        require(f["gate"] == gate and f["action"] == expected, "gate / policy mismatch")
        require(ner or not f["rule_id"].startswith("ner."), "unexpected Stage 2 finding")
        name = Path(f["file"]).stem
        require(name in rows, "unknown file")
        hits[name].append((tag, f["start_byte"], f["end_byte"], f["rule_id"]))
    return hits


def scan(root, cases, markers, rows, ner, cross_check):
    key = "scan" if ner else "stage1"
    log = root / (key + ".jsonl")
    hits = file_hits(root, rows, markers, ner, "tool_result", "unknown", log)
    require(verify(root, log, markers) == len(cases), "wrong audit count")
    if cross_check:
        # A hint changes the context. Compare its results across gates first,
        # then report differences from unknown without conflating the two.
        for hint in ("unknown", "code", "prose", "structured"):
            reference = hits if hint == "unknown" else file_hits(
                root, rows, markers, ner, "tool_result", hint)
            for gate in ("user_prompt", "system_prompt", "rag_chunk", "mcp_tool_args"):
                current = file_hits(root, rows, markers, ner, gate, hint)
                require(reference == current, f"{key}/{hint}/{gate}: inconsistent findings")
            changes = [k for k in rows if hits.get(k) != reference.get(k)]
            print(f"{key}/{hint}: {len(changes)} differences vs unknown", *changes, file=sys.stderr)
    for case in cases:
        found = hits.get(case.id, [])
        rows[case.id][key] = grade(case, [item[:3] for item in found])
        rows[case.id][key + "_hits"] = ",".join(
            f"{rule}@{start}..{end}" for _, start, end, rule in found) or "-"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ids", nargs="*", help="case IDs to run (default: all)")
    parser.add_argument("--scan-only", action="store_true")
    parser.add_argument("--cross-check", action="store_true",
                        help="compare file scans across five gates and four content hints")
    args = parser.parse_args()
    cases = [*credentials(), *boundaries(), *controls(), *personal(), *contextual(), *names()]
    ids = {c.id for c in cases}
    require(len(ids) == len(cases) and len({c.text for c in cases}) == len(cases), "duplicate case")
    require(all(re.fullmatch("[a-z0-9_]+", v) for v in ids), "invalid case id")
    if args.ids:
        require(set(args.ids) <= ids, "unknown case id")
        cases = [c for c in cases if c.id in args.ids]
    markers = {m for c in cases if len(c.value.encode()) >= 8
               for m in (c.value.encode(), encode(c.value)[1:-1])}
    rows = {c.id: {"id": c.id, "goal": c.goal,
                   "span": "%d..%d" % c.span() if c.value else "-"} for c in cases}
    with tempfile.TemporaryDirectory(prefix="astra-") as directory:
        root = Path(directory)
        source = root / "inputs"
        source.mkdir()
        (root / ".localshield.toml").write_text("", encoding="utf-8")
        for case in cases:
            (source / (case.id + ".txt")).write_bytes(case.text.encode())
        for ner in (True, False):
            scan(root, cases, markers, rows, ner, args.cross_check)
        if not args.scan_only:
            wire(root / "default", cases, markers, rows, False)
            wire(root / "oneway", cases, markers, rows, True)
    columns = list(dict.fromkeys(k for row in rows.values() for k in row))
    print("\t".join(columns))
    totals = Counter()
    for row in rows.values():
        print("\t".join(row.get(k, "-") for k in columns))
        bad = any(row[k] != "ok" for k in row if k == "scan" or k in SLOTS or k.startswith("ow_"))
        totals["deviations" if bad else "passed"] += 1
    print(dict(totals), file=sys.stderr)
    return int(bool(totals["deviations"]))


if __name__ == "__main__":
    sys.exit(main())
