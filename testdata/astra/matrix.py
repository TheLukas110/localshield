"""Generate synthetic check-digit pairs and unrelated numeric controls offline.

Each row is bounded by an explicit separator. Run one Stage 1 CLI scan per
scenario to avoid dependence on model predictions or process startup times.
"""

import argparse
from collections import Counter
from datetime import date, timedelta
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

from check import BIN, env, require

COUNT = 128
SEED = 24122026


def mod11_10(value):
    p = 10
    for ch in value:
        p = 2 * ((p + int(ch)) % 10 or 10) % 11
    return value + str((11 - p) % 10)


def iban(code, bban):
    numeric = "".join(str(int(c, 36)) for c in bban + code + "00")
    return f"{code}{98 - int(numeric) % 97:02d}{bban}"


def luhn(value):
    total = sum(sum(map(int, str(int(c) * (2 if i % 2 == 0 else 1))))
                for i, c in enumerate(reversed(value)))
    return value + str(-total % 10)


def samples():
    # Keep the seed local. The IBAN fixtures test country length and MOD 97
    # only. There is no issuer, bank, account or identity lookup.
    rng = random.Random(SEED)

    def digits(n):
        return "".join(rng.choices("0123456789", k=n))

    def tax():
        while True:
            d = rng.sample("0123456789", 9)
            d.insert(rng.randrange(10), rng.choice(d))
            if d[0] != "0":
                return mod11_10("".join(d))

    def svnr():
        while True:
            head = str(rng.randrange(100, 1000))
            birth = date(1980, 1, 1) + timedelta(days=rng.randrange(7300))
            tail = birth.strftime("%d%m%y")
            weights = [3, 7, 9, 5, 8, 4, 2, 1, 6]
            check = sum(int(c) * w for c, w in zip(head + tail, weights)) % 11
            if check < 10:
                return head + str(check) + tail

    def ahv():
        data = "756" + digits(9)
        return data + str(-(sum(map(int, data[::2])) + 3 * sum(map(int, data[1::2]))) % 10)

    # The index is the position of the digit to change in the negative twin.
    yield "de", "IBAN", "IBAN", 3, lambda: iban("DE", "99999999" + digits(10))
    yield "es", "IBAN", "IBAN", 3, lambda: iban("ES", "99999999" + digits(12))
    yield "nl", "IBAN", "IBAN", 3, lambda: iban("NL", "TEST" + digits(10))
    yield "ch", "IBAN", "IBAN", 3, lambda: iban("CH", "99999" + digits(12))
    yield "idnr", "STEUER_ID", "IdNr", 10, tax
    yield "svnr", "SVNR_AT", "SVNR", 3, svnr
    yield "ahv", "AHV_CH", "AHV", 12, ahv
    yield "vat", "UST_ID", "VAT", 10, lambda: "DE" + mod11_10("9" + digits(7))
    yield "pan", "KREDITKARTE", "PAN", 15, lambda: luhn("424242" + digits(9))


def scenarios():
    for name, tag, label, check, generate in samples():
        raw = [generate() for _ in range(COUNT)]
        require(len(set(raw)) == COUNT, "duplicate synthetic input")
        for mode, suffix in [("alone", ""), ("tab", "\t12 EUR"), ("space", " 12 EUR"),
                             ("double", "  12 EUR"), ("word", "Buchungstext"),
                             ("invalid", "")]:
            values = raw
            if mode == "invalid":
                values = [v[:check] + str((int(v[check]) + 1) % 10) + v[check+1:] for v in raw]
            if tag == "IBAN":
                values = [" ".join(v[i:i + 4] for i in range(0, len(v), 4)) for v in values]
            yield name + "_" + mode, label + ": ", values, suffix, tag, mode != "invalid"
    start = date(2026, 1, 1)
    yield "iso", "release_date = ", [str(start + timedelta(days=i)) for i in range(COUNT)], "", None, False
    for scale in [1, 1000]:
        yield f"unix_x{scale}", "timestamp = ", [
            str((1767225600 + i * 86400) * scale) for i in range(COUNT)
        ], "", None, False
    yield "versions", 'assemblyVersion = "', [f"4.2.3.{i}" for i in range(COUNT)], '"', None, False
    yield "powers", "let size = ", [str(2**i) for i in range(COUNT)], ";", None, False


def measure(root, prefix, values, suffix, tag, positive):
    lines = [prefix + v + suffix for v in values]
    text = "\n|\n".join(lines)
    result = subprocess.run(
        [BIN, "scan", "-", "--format", "json", "--no-ner", "--hint", "unknown", "--gate", "tool_result"],
        cwd=root, env=env(root), input=text.encode(), capture_output=True, timeout=30)
    require(result.returncode in (0, 1), "matrix scan failed")
    report = json.loads(result.stdout)
    require(report["files_scanned"] == 1 and not report["skipped_binary"], "file count")
    hits = [[] for _ in values]
    for f in report["findings"]:
        i, gap = divmod(f["line"] - 1, 2)
        require(not gap and f["action"] == "redact_reversible", "invalid hit")
        hits[i].append((f["entity_type"], f["start_byte"], f["end_byte"]))
    pos = 0
    for value, line, row in zip(values, lines, hits):
        start = pos + len(prefix)
        end = start + len(value)
        require(all(pos <= a < b <= pos + len(line) for _, a, b in row), "cross-row match")
        if positive:
            if row == [(tag, start, end)]:
                state = "ok"
            elif not row:
                state = "raw"
            elif any(a <= start and b >= end for _, a, b in row):
                state = "covered"
            else:
                state = "partial"
        elif not row:
            state = "ok"
        elif any(t == tag for t, _, _ in row):
            state = "same_tag"
        else:
            state = "other_tag"
        yield state, [t for t, _, _ in row]
        pos += len(line) + 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("names", nargs="*", help="scenario names, e.g. idnr_space")
    args = parser.parse_args()
    states = ("ok", "raw", "partial", "covered", "same_tag", "other_tag")
    print("scenario", *states, "unexpected_tags", "first_deviation_0based", sep="\t")
    total = Counter()
    seen = set()
    with tempfile.TemporaryDirectory(prefix="astra-matrix-") as directory:
        root = Path(directory)
        (root / ".localshield.toml").write_text("", encoding="utf-8")
        for name, *params in scenarios():
            if args.names and name not in args.names:
                continue
            seen.add(name)
            counts = Counter()
            tags = Counter()
            failed = []
            for i, (state, hits) in enumerate(measure(root, *params)):
                counts[state] += 1
                if state != "ok":
                    tags.update(hits)
                    failed.append(i)
            total.update(counts)
            details = ",".join(f"{key}={n}" for key, n in sorted(tags.items()))
            print(name, *(counts[k] for k in states), details or "-", failed[0] if failed else "-", sep="\t")
    require(set(args.names) <= seen and seen, "unknown scenario")
    print(dict(total), file=sys.stderr)
    return int(total["ok"] != sum(total.values()))


if __name__ == "__main__":
    sys.exit(main())
