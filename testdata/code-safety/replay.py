"""Re-run the Gate 4 source sample using only locally cached Cargo packages.

The small sample has reviewed expectations. The optional wider scan is
descriptive only. No source, matched values or file paths are printed.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

# Package -> (text files, rule counts). Changes require reviewing the
# corresponding package version and the affected locations.
SAMPLE = {
    "axum-0.8.9": (79, {"secret.env": 4}),
    "bytes-1.12.2": (19, {}),
    "http-1.6.0": (21, {"contact.email": 12, "contact.ip": 1, "secret.basic_auth": 2}),
    "pin-project-lite-0.2.19": (1, {}),
    "reqwest-0.12.28": (40, {"secret.basic_auth": 3, "secret.private_key": 1, "secret.env": 10}),
    "serde_json-1.0.157": (37, {"ner.person": 9, "ner.location": 6}),
    "thiserror-2.0.21": (6, {}),
    "toml-0.8.23": (14, {}),
    "tracing-0.1.45": (8, {"ner.person": 1, "contact.email": 3}),
    "zeroize-1.9.2": (6, {}),
}

# Spots are (line, Unicode column, byte length). Compare every span and its
# action so a lost finding cannot be offset by a new false positive elsewhere.
SPOTS = {
    ("axum-0.8.9", "extract/raw_form.rs", "secret.env"): [(90, 36, 26)],
    ("axum-0.8.9", "middleware/from_extractor.rs", "secret.env"): [(358, 51, 6)],
    ("axum-0.8.9", "routing/tests/merge.rs", "secret.env"): [(385, 39, 15)],
    ("axum-0.8.9", "routing/tests/mod.rs", "secret.env"): [(498, 35, 15)],
    ("http-1.6.0", "uri/authority.rs", "contact.email"): [
        (125, 24, 20), (152, 24, 20), (696, 35, 16)
    ],
    ("http-1.6.0", "uri/authority.rs", "contact.ip"): [(505, 42, 39)],
    ("http-1.6.0", "uri/mod.rs", "contact.email"): [
        (72, 20, 20), (410, 24, 20), (455, 24, 20), (521, 24, 20),
        (563, 24, 20), (602, 24, 20), (665, 24, 20),
    ],
    ("http-1.6.0", "uri/path.rs", "contact.email"): [(116, 24, 20), (157, 24, 20)],
    ("http-1.6.0", "uri/tests.rs", "secret.basic_auth"): [(259, 6, 26), (272, 6, 21)],
    ("reqwest-0.12.28", "proxy.rs", "secret.basic_auth"): [
        (915, 29, 25), (920, 29, 24), (925, 29, 19)
    ],
    ("reqwest-0.12.28", "tls.rs", "secret.private_key"): [(784, 13, 76)],
    ("reqwest-0.12.28", "blocking/client.rs", "secret.env"): [(158, 81, 6)],
    ("reqwest-0.12.28", "async_impl/request.rs", "secret.env"): [
        (254, 40, 13), (842, 42, 11), (861, 27, 12)
    ],
    ("reqwest-0.12.28", "blocking/request.rs", "secret.env"): [
        (272, 40, 13), (292, 27, 5), (1060, 42, 11), (1079, 27, 12)
    ],
    ("reqwest-0.12.28", "proxy.rs", "secret.env"): [(284, 37, 11)],
    ("reqwest-0.12.28", "redirect.rs", "secret.env"): [(417, 61, 9)],
    ("serde_json-1.0.157", "lib.rs", "ner.person"): [
        (8, 18, 8), (69, 26, 8), (101, 63, 8), (135, 26, 8), (188, 22, 8), (216, 22, 8)
    ],
    ("serde_json-1.0.157", "lib.rs", "ner.location"): [(11, 24, 17), (255, 22, 17)],
    ("serde_json-1.0.157", "value/mod.rs", "ner.person"): [
        (14, 22, 8), (42, 22, 8), (68, 26, 8)
    ],
    ("serde_json-1.0.157", "value/mod.rs", "ner.location"): [
        (203, 57, 17), (207, 39, 17), (210, 48, 17), (216, 25, 17)
    ],
    ("tracing-0.1.45", "field.rs", "ner.person"): [(74, 16, 14)],
    ("tracing-0.1.45", "lib.rs", "contact.email"): [
        (287, 18, 20), (303, 17, 20), (306, 23, 20)
    ],
}


def expected_spots(package):
    return Counter(
        (path, rule, "block" if rule.startswith("secret.") else "redact_reversible", *spot)
        for (name, path, rule), spots in SPOTS.items() if name == package
        for spot in spots
    )


def actual_spots(source, hits):
    return Counter(
        (
            Path(item["file"]).relative_to(source).as_posix(), item["rule_id"],
            item["action"], item["line"], item["column"], item["end_byte"] - item["start_byte"],
        )
        for item in hits
    )


def run(args, env, expected=(0,)):
    result = subprocess.run(
        args, cwd=ROOT, env=env, capture_output=True, timeout=600, check=False
    )
    if result.returncode not in expected:
        raise RuntimeError(f"{args[1]} exited with status {result.returncode}")
    return result.stdout


def replay(include_all):
    env = dict(os.environ, CARGO_NET_OFFLINE="true")
    metadata = json.loads(
        run(["cargo", "metadata", "--offline", "--locked", "--format-version", "1"], env)
    )
    binary = Path(metadata["target_directory"]) / "release" / (
        "localshield.exe" if os.name == "nt" else "localshield"
    )
    if not binary.is_file():
        raise RuntimeError("Build localshield-cli in release mode first.")
    packages = {
        f"{p['name']}-{p['version']}": Path(p["manifest_path"]).parent / "src"
        for p in metadata["packages"]
        if (p["source"] or "").startswith("registry+")
    }
    if SAMPLE.keys() - packages.keys():
        raise RuntimeError("Sample versions differ from Cargo.lock.")
    selected = list(SAMPLE)
    if include_all:
        selected.extend(sorted(packages.keys() - SAMPLE.keys()))
    totals = Counter()
    failures = []
    with tempfile.TemporaryDirectory(prefix="localshield-replay-") as directory:
        env.update(XDG_CONFIG_HOME=directory, APPDATA=directory, HOME=directory)
        for package in selected:
            source = packages[package]
            if not source.is_dir() or (source / ".localshield.toml").exists():
                raise RuntimeError(f"{package} has missing sources or policy overrides")
            audit = Path(directory) / f"{package}.jsonl"
            data = run(
                [binary, "scan", source, "--format", "json", "--audit-log", audit],
                env,
                (0, 1),
            )
            report = json.loads(data)
            run([binary, "audit", "verify", "--log", audit], env)
            hits = report["findings"]
            counts = Counter(item["rule_id"] for item in hits)
            blocks = sum(item["action"] == "block" for item in hits)
            files = report["files_scanned"]
            print(f"{package:32} {files:5} files {len(hits):5} findings {blocks:4} blocks", flush=True)
            totals.update(files=files, skipped=report["skipped_binary"], findings=len(hits),
                          blocks=report["blocked_count"], audits=1)
            if len(hits) != report["total_findings"] or blocks != report["blocked_count"]:
                raise RuntimeError(f"Inconsistent findings count in {package}")
            if package in SAMPLE and (
                (files, dict(counts)) != SAMPLE[package]
                or report["skipped_binary"] != 0
                or actual_spots(source, hits) != expected_spots(package)
            ):
                failures.append(package)
    print("Totals", dict(totals))
    if failures:
        raise RuntimeError("Review sample changes in " + ", ".join(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="Also measure the other cached dependencies.")
    try:
        replay(parser.parse_args().all)
    except RuntimeError as err:
        sys.exit(str(err))
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as err:
        sys.exit(f"Offline replay failed ({type(err).__name__}). Check the build and Cargo cache.")
