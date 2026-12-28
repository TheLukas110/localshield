#!/usr/bin/env python3
"""Compare offline CLI directory scans on a frozen checkout and synthetic fixtures."""

import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def write_file(path, text):
    path.write_text(text, encoding="utf-8", newline="\n")


def build_corpora(corpus_root, source):
    rust = sorted(p for p in (source / "crates").glob("*/src/**/*.rs") if p.name != "tests.rs")
    docs = sorted((source / "docs").rglob("*.md"))
    dach = sorted(p for p in (source / "testdata/dach-corpus").rglob("*") if p.is_file())
    if not rust or not docs or not dach:
        raise SystemExit("--source must contain crates, docs and testdata/dach-corpus")
    for path in rust + docs + dach:
        dest = corpus_root / "real_repo" / path.relative_to(source)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
    rust_sources = [p.read_text(encoding="utf-8") for p in rust]
    doc_sources = [p.read_text(encoding="utf-8") for p in docs]

    # All generated names and identifiers below are synthetic test fixtures.
    # 2. Realistic mixed coding repository (1000 unique files: 750 code, 120 md, 80 json, 50 logs)
    mixed = corpus_root / "mixed_1000"
    mixed.mkdir(parents=True, exist_ok=True)
    first_names = ["Hannah", "Lukas", "Sabine", "Florian", "Claudia", "Johannes", "Mira", "Tobias", "Katrin", "Stefan"]
    last_names = ["Bergmann", "Lindner", "Richter", "Zimmermann", "Silberberger", "Vogelsang", "Hoffmann", "Weber", "Fischer", "Schneider"]
    companies = ["Musterwerk Software GmbH", "Alpenblick Logistik AG", "Nordstern Medizintechnik GmbH", "Kronenberg Maschinenbau AG", "Elbtal Logistik GmbH"]
    streets = ["Friedrichstraße", "Hauptplatz", "Kurfürstendamm", "Seestrasse", "Bahnhofstraße"]
    cities = ["10117 Berlin", "80331 München", "10719 Berlin", "8002 Zürich", "1010 Wien"]

    for i in range(1000):
        subdir = mixed / f"pkg_{i // 50:02d}"
        subdir.mkdir(parents=True, exist_ok=True)
        fn = first_names[i % len(first_names)]
        ln = last_names[(i * 3) % len(last_names)]
        comp = companies[i % len(companies)]
        st = streets[i % len(streets)]
        city = cities[i % len(cities)]
        if i < 750:
            # Varied Rust / TS / Python source file (~6-12 KiB each)
            base = rust_sources[i % len(rust_sources)]
            ext = [".rs", ".ts", ".py"][i % 3]
            if ext == ".rs":
                header = f"// Module mod_{i:04d} generated for batch {i}\n"
                if i % 10 == 0:
                    header += f"// Contact: Dr. {fn} {ln} at {comp}, {st} {10 + (i % 90)}, {city}\n"
                body = header + base.replace("pub fn ", f"pub fn f{i}_", 3)
            elif ext == ".ts":
                lines = [
                    f"// Service handler_{i:04d}",
                    f"export interface Config{i} {{ timeoutMs: number; retries: number; endpoint: string; }}",
                    f"export async function runTask{i}(cfg: Config{i}, items: string[]): Promise<number> {{",
                    "  let count = 0;",
                    f"  for (const item of items) {{ if (item.length > {i % 7 + 1}) count += item.length; }}",
                    "  return count + cfg.retries;",
                    "}",
                ]
                body = ("\n".join(lines) + "\n") * 20
            else:
                lines = [
                    f"# Worker pipeline_{i:04d}",
                    f"def process_batch_{i}(records, limit={100 + i}):",
                    "    total = 0",
                    "    for idx, rec in enumerate(records[:limit]):",
                    "        total += len(str(rec)) + idx",
                    "    return total",
                ]
                body = ("\n".join(lines) + "\n") * 25
            write_file(subdir / f"file_{i:04d}{ext}", body)
        elif i < 870:
            # Unique Markdown documentation (~6-10 KiB)
            base = doc_sources[i % len(doc_sources)]
            extra = (
                f"\n## Section {i}\n"
                f"Dokumentation für Modul {i:04d} im lokalen Proxy-Betrieb.\n"
                f"Verantwortlich: {fn} {ln} ({comp}, {st} {1 + (i % 99)}, {city}).\n"
                f"Kontakt: {fn.lower()}.{i}@example.test, Tel: +49 30 5550{1000 + i}.\n"
            )
            write_file(subdir / f"doc_{i:04d}.md", base[:6000] + extra)
        elif i < 950:
            # Unique JSON config / payload
            obj = {
                "service": f"svc-{i:04d}",
                "version": f"1.{i % 10}.{i % 50}",
                "retries": i % 5 + 1,
                "contact": f"{fn} {ln}" if i % 3 == 0 else "unassigned",
                "company": comp if i % 4 == 0 else "internal",
                "items": [{"id": f"item-{i}-{j}", "status": "active", "count": j * 10} for j in range(60)],
            }
            write_file(subdir / f"config_{i:04d}.json", json.dumps(obj, indent=2) + "\n")
        else:
            # Log / env file
            lines = [f"2026-12-28T03:{i%60:02d}:{j%60:02d}Z INFO worker={i} req={j} status=200 latency_ms={j%20}" for j in range(120)]
            if i % 2 == 0:
                lines.append(f"IBAN: DE89 3704 0044 0532 0130 00 ({fn} {ln})")
            write_file(subdir / f"app_{i:04d}.log", "\n".join(lines) + "\n")

    # 3. Pure prose/docs corpus (100 unique German/English markdown + invoice docs, ~800 KiB)
    prose = corpus_root / "prose_100"
    prose.mkdir(parents=True, exist_ok=True)
    for i in range(100):
        fn = first_names[i % len(first_names)]
        ln = last_names[(i * 7) % len(last_names)]
        comp = companies[i % len(companies)]
        st = streets[i % len(streets)]
        city = cities[i % len(cities)]
        base = doc_sources[i % len(doc_sources)]
        doc = (
            f"# Prüfbericht {i:04d}\n\n"
            f"Aussteller: {comp}, {st} {10 + i}, {city}\n"
            f"Ansprechpartner: Dr. {fn} {ln}, E-Mail: {fn.lower()}.{ln.lower()}.{i}@example.test\n\n"
            + base
        )
        write_file(prose / f"report_{i:04d}.md", doc)

    # 4. 100 distinct reports based on rotating sentence templates
    uprose = corpus_root / "unique_prose_100"
    uprose.mkdir(parents=True, exist_ok=True)
    topics = [
        "Authentifizierung", "Abrechnung", "Bestandsverwaltung", "Datenmigration", "Einsatzplanung",
        "Fehleranalyse", "Genehmigungsprozess", "Hardwareinventar", "Infrastruktur", "Jahresabschluss",
        "Kapazitätsplanung", "Lieferkette", "Meldewesen", "Netzwerksicherheit", "Objektverwaltung",
        "Personalplanung", "Qualitätssicherung", "Risikobewertung", "Schichtbetrieb", "Ticketbearbeitung",
    ]
    verbs = [
        "aktualisiert", "beschreibt", "dokumentiert", "erläutert", "koordiniert",
        "organisiert", "protokolliert", "strukturiert", "überprüft", "verwaltet",
    ]
    adjs = [
        "aktuelle", "automatisierte", "betriebliche", "detaillierte", "einheitliche",
        "fortlaufende", "interne", "konsistente", "lokale", "monatliche",
        "nachvollziehbare", "operative", "regelmäßige", "standardisierte", "technische",
    ]
    nouns = [
        "Abläufe", "Anforderungen", "Auswertungen", "Berichte", "Dokumente",
        "Einträge", "Freigaben", "Hinweise", "Konfigurationen", "Leitlinien",
        "Maßnahmen", "Nachweise", "Protokolle", "Regelungen", "Schnittstellen",
        "Übersichten", "Vorgänge", "Wartungsfenster", "Zeitpläne", "Zuständigkeiten",
    ]
    en_verbs = ["coordinates", "validates", "summarizes", "tracks", "audits", "monitors", "maintains", "reviews", "schedules", "verifies"]
    en_nouns = ["deployments", "workflows", "backups", "endpoints", "pipelines", "releases", "metrics", "policies", "snapshots", "queues"]
    for i in range(100):
        fn = first_names[(i * 3 + 1) % len(first_names)]
        ln = last_names[(i * 7 + 2) % len(last_names)]
        fn2 = first_names[(i * 5 + 3) % len(first_names)]
        ln2 = last_names[(i * 11 + 4) % len(last_names)]
        comp = companies[(i * 2 + 1) % len(companies)]
        st = streets[(i * 3) % len(streets)]
        city = cities[(i * 2) % len(cities)]
        lines = [
            f"# Projektbericht #{1000 + i}: {topics[i % len(topics)]}",
            "",
            f"Mandant: {comp}, {st} {10 + (i % 85)}a, {city}",
            f"Ansprechpartner: Dr. {fn} {ln} ({fn.lower()}.{ln.lower()}.{i}@example.test)",
            f"Stellvertretung: Frau {fn2} {ln2}, Telefon +49 30 5550{2000 + i}",
            "",
        ]
        for s in range(42):
            t1 = topics[(i + s) % len(topics)]
            v1 = verbs[(i * 3 + s) % len(verbs)]
            a1 = adjs[(i * 5 + s * 2) % len(adjs)]
            n1 = nouns[(i * 7 + s * 3) % len(nouns)]
            a2 = adjs[(i * 2 + s * 5 + 1) % len(adjs)]
            n2 = nouns[(i * 11 + s + 4) % len(nouns)]
            ev = en_verbs[(i + s * 3) % len(en_verbs)]
            en = en_nouns[(i * 2 + s * 5) % len(en_nouns)]
            lines.append(
                f"Abschnitt {i}.{s}: Dieser Bericht {v1} {a1} {n1} im Bereich {t1} und sichert {a2} {n2} "
                f"ohne externe Abhängigkeiten im laufenden Betrieb (Referenz ref-{i:03d}-{s:02d})."
            )
            lines.append(
                f"Note {i}.{s}: The local worker {ev} internal {en} under strict offline checks "
                f"with bounded latency budget {10 + ((i * 13 + s * 7) % 90)} ms per batch."
            )
        write_file(uprose / f"unique_{i:04d}.md", "\n".join(lines) + "\n")


def scan(binary, target, flags, env):
    start = time.perf_counter()
    proc = subprocess.run(
        [binary, "scan", target, "--format", "json", *flags],
        capture_output=True, env=env, cwd=target.parent, timeout=600,
    )
    elapsed = time.perf_counter() - start
    if proc.returncode not in (0, 1):
        raise SystemExit(f"{binary.name} failed on {target.name} (exit {proc.returncode})")
    return elapsed, proc.returncode, json.loads(proc.stdout)


def scaled_report(report, source, copies):
    """Expand the baseline in lexicographic scan order, preserving all finding metadata."""
    expected = report.copy()
    if report["skipped_binary"] or report["skipped_binary_files"]:
        raise SystemExit("unexpected binary in fixture")
    for key in ("files_scanned", "total_findings", "blocked_count", "redacted_count"):
        expected[key] *= len(copies)
    expected["by_entity_type"] = {
        tag: count * len(copies) for tag, count in report["by_entity_type"].items()
    }
    expected["findings"] = [
        dict(f, file=str(dest / Path(f["file"]).relative_to(source)))
        for dest in copies for f in report["findings"]
    ]
    return expected


def add_addresses(target):
    """Add one distinct synthetic address per mixed fixture and predict its exact finding."""
    extra = []
    for i, path in enumerate(sorted(p for p in target.rglob("*") if p.is_file())):
        data = path.read_bytes()
        email = f"fixture{i:06d}@example.test".encode()
        suffix = b"\n"
        if path.suffix == ".json":
            prefix = data[:data.rindex(b"}")].rstrip() + b',\n  "email": "'
            suffix = b'"\n}\n'
        else:
            marker = {".rs": b"// ", ".ts": b"// ", ".py": b"# "}.get(path.suffix, b"")
            prefix = data + b"\n" + marker
        path.write_bytes(prefix + email + suffix)
        extra.append(dict(file=str(path), line=prefix.count(b"\n") + 1,
                          column=len(prefix.rsplit(b"\n", 1)[-1]) + 1,
                          start_byte=len(prefix), end_byte=len(prefix) + len(email),
                          gate="rag_chunk", entity_type="EMAIL", rule_id="contact.email",
                          action="redact_reversible"))
    return extra


def add_expected(report, extra):
    for key in ("total_findings", "redacted_count"):
        report[key] += len(extra)
    report["by_entity_type"]["EMAIL"] += len(extra)
    report["findings"].extend(extra)
    report["findings"].sort(key=lambda f: (f["file"], f["start_byte"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--source", type=Path, required=True, help="frozen checkout")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--copies", type=int, default=1, help="scan N copies with the candidate")
    parser.add_argument("--distinct-mixed", action="store_true",
                        help="run only mixed_1000, adding a unique test email to every candidate file")
    parser.add_argument("--no-ner", action="store_true", help="run the Stage 1 control")
    parser.add_argument("--min-speedup", type=float, default=0.0)
    args = parser.parse_args()
    if args.runs < 1 or args.copies < 1:
        parser.error("--runs and --copies must be positive")
    if args.distinct_mixed and args.copies < 2:
        parser.error("--distinct-mixed requires --copies >= 2")
    flags = ["--no-ner"] if args.no_ner else []
    passed = True
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        env = dict(os.environ, XDG_CONFIG_HOME=tmp, HOME=tmp, APPDATA=tmp)
        build_corpora(root, args.source)
        print("corpus  files(base/new)  median_ms(base/new)  files_per_second_ratio")
        for name in ("real_repo", "prose_100", "unique_prose_100", "mixed_1000"):
            if args.distinct_mixed and name != "mixed_1000":
                continue
            source = root / name
            count = sum(p.is_file() for p in source.rglob("*"))
            target = source
            copies = []
            if args.copies > 1:
                target = root / ("scaled_" + name)
                for i in range(args.copies):
                    dest = target / f"{i:08d}"
                    shutil.copytree(source, dest)
                    copies.append(dest)
            extra = add_addresses(target) if args.distinct_mixed else []
            old, new = [], []
            for _ in range(args.runs):
                before, code, report = scan(args.baseline.resolve(), source, flags, env)
                after, status, actual = scan(args.candidate.resolve(), target, flags, env)
                if report["files_scanned"] != count:
                    raise SystemExit(f"incomplete baseline scan on {name}")
                expected = scaled_report(report, source, copies) if copies else report
                if extra:
                    add_expected(expected, extra)
                if status != code or actual != expected:
                    raise SystemExit(f"exit code or JSON mismatch on {name}")
                old.append(before)
                new.append(after)
            a, b = statistics.median(old), statistics.median(new)
            ratio = args.copies * a / b
            passed &= ratio >= args.min_speedup
            print(f"{name}  {count}/{count * args.copies}  {1000*a:.1f}/{1000*b:.1f}  {ratio:.2f}x", flush=True)
    if not passed:
        raise SystemExit("throughput threshold missed")


if __name__ == "__main__":
    main()
