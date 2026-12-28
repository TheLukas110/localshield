# Scan-Kapazität / Scan capacity

Linux x86_64 · Intel Core i5-7300U · 2 cores / 4 threads · Release · offline CPU

**Mit NER dauerte das Scannen der 50-fachen Dateimenge in allen vier Fällen
weniger als ein einfacher Scan mit der Referenz.** Bei gleicher Dateizahl
lag einer der vier Faktoren unter 50×.

**With NER the candidate scanned 50 times as many files in less time in all
four cases.** At equal file counts one of the four speedups was below 50×.

## Messwerte / Results

Referenz → neue Version / Baseline → candidate. Median aus drei Läufen /
median of three runs. 50 Kopien / 50 copies · ein Lauf / one run.

| Korpus / Corpus | Dateien / Files | NER | Faktor / Ratio | 50 Kopien / 50 copies | Ohne NER / No NER |
|---|---:|---:|---:|---:|---:|
| `real_repo` | 113 → 5650 | 6894.6 → 137.2 ms | 50.26x | 7289.5 → 2990.8 ms | 3.59x |
| `prose_100` | 100 → 5000 | 5719.7 → 137.0 ms | 41.74x | 5669.2 → 2929.5 ms | 3.23x |
| `unique_prose_100` | 100 → 5000 | 7945.4 → 121.8 ms | 65.21x | 7963.1 → 2972.2 ms | 2.92x |
| `mixed_1000` | 1000 → 50000 | 27513.4 → 419.0 ms | 65.67x | 27461.9 → 14182.8 ms | 3.63x |

Die Spalte **NER** vergleicht gleich große Bestände. **50 Kopien** vergleicht
die Referenzzeit für eine Kopie mit der Dauer des neuen Scans für alle 50.
Die Kontrolle ohne NER verwendet wieder gleich große Bestände.

**NER** compares equal file counts. **50 copies** compares the baseline time
for one tree with the candidate time for all 50. The control without NER
uses equal file counts again.

## Deutsch

Gemessen wird der Dateidurchsatz von `localshield scan <Verzeichnis> --format json`
mit der standardmäßig aktiven Namenserkennung (NER). Die Referenz ist
`4bc51f7` vor Beginn der Optimierung. Jeder Lauf startet einen neuen Prozess.
Die Zeit umfasst Modellstart, Einlesen, beide Erkennungsstufen, Policy und
JSON-Ausgabe. Dateisystem-Caches des Betriebssystems bleiben aktiv.

Das Skript verwendet für beide Programme dieselben Eingaben aus dem eingefrorenen
Quellstand. Es vergleicht bei jedem Lauf Exitcode und vollständigen JSON-Bericht
einschließlich Reihenfolge, Pfaden, Bytepositionen und Aktionen. Bei `--copies 50`
scannt die Referenz den einfachen Bestand und die neue Version 50 vollständige
Kopien in einem Verzeichnis. Der erwartete Bericht wird für alle Pfade erweitert.
Gleiche Inhalte profitieren vom RAM-Cache innerhalb eines Scans.

Ein zusätzlicher Lauf mit `--distinct-mixed` ergänzt jede der 50.000 Dateien um
eine eigene synthetische E-Mail-Adresse. Die übrigen Inhalte stammen aus 1.000
Vorlagen. Die Referenz brauchte 27,53 s für die 1.000 Vorlagen. Die neue Version
brauchte 14,40 s für die 50.000 Varianten (95,59× Dateien pro Sekunde). Alle
122.950 erwarteten Treffer stimmten, einschließlich der 50.000 neuen Adressen.

Die CLI plant bis zu 128 Dateien je Gruppe und verwendet 4 MiB als Richtwert
für die Gesamtgröße anhand der Metadaten. Eine größere Datei läuft einzeln.
Das geprüfte Limit je Datei bleibt standardmäßig bei 4 MiB. Die Messwerte hängen
von CPU, Texten, Wiederholungen und Systemlast ab. Identische Berichte belegen
die Übereinstimmung für diese Eingaben. Andere Texte können durch die geänderten
Kontextfenster anders klassifiziert werden.

## English

The benchmark measures files per second for `localshield scan <directory> --format json`
with the default named entity recognition (NER) enabled. The baseline is the
pre-optimization revision `4bc51f7`. Each sample starts a new process and includes
model initialization, file reads, both detection stages, policy and JSON output.
OS file caches stay active.

Both binaries scan fixtures generated from the same frozen source tree. Every run
checks exit status and the full JSON report, including order, paths, byte offsets
and actions. With `--copies 50` the baseline scans one tree and the candidate scans
50 complete copies in a directory. The expected report is expanded across all
paths. Repeated content benefits from the in-memory cache within that scan.

An additional `--distinct-mixed` run adds a unique synthetic email address to
each of 50,000 files. The remaining content comes from 1,000 templates.
The baseline took 27.53 s for 1,000 templates and the candidate took 14.40 s
for the 50,000 variants (95.59× files per second). All 122,950 expected findings
matched, including the 50,000 new addresses.

The CLI schedules up to 128 files per group with a 4 MiB target based on metadata.
It processes larger files individually. The enforced per-file limit still defaults
to 4 MiB. Throughput depends on CPU, content, repetition and system load. Matching
reports establish parity for these inputs. Changes to the context windows can
affect classification on other texts.

## Reproduktion / Reproduction

Run from the repository root with Python 3.10+ and cached Cargo dependencies.

```sh
work=$(mktemp -d)
git archive 4bc51f7521a0277a714784ac87532602176fc147 | tar -x -C "$work"
cargo build --offline --locked --release -p localshield-cli --manifest-path "$work/Cargo.toml"
cargo build --offline --locked --release -p localshield-cli
python3 docs/benchmarks/scan_capacity.py --source "$work" --runs 3 \
    "$work/target/release/localshield" target/release/localshield
python3 docs/benchmarks/scan_capacity.py --source "$work" --runs 1 --copies 50 --min-speedup 50 \
    "$work/target/release/localshield" target/release/localshield
python3 docs/benchmarks/scan_capacity.py --source "$work" --runs 1 --copies 50 --distinct-mixed --min-speedup 50 \
    "$work/target/release/localshield" target/release/localshield
python3 docs/benchmarks/scan_capacity.py --source "$work" --runs 3 --no-ner \
    "$work/target/release/localshield" target/release/localshield
```
