# Quellcode prüfen / Testing source code

## Erkennung nachprüfen

Die [Nachprüfung](../../Astra6.3Report.md) erfüllt alle
[182 synthetischen Sollfälle](review.json). Die [117 früheren Abweichungen](review-baseline.tsv)
dokumentieren den Ausgangszustand. Die [aktive Liste](review-open.tsv) ist leer.
Im normalen und im strikten Test führt damit jede Abweichung zum Fehler.
Für einen Einzelfall die ID statt `1` setzen.

```sh
LOCALSHIELD_QA_STRICT=1 cargo test -p localshield-cli --offline --locked --test code_safety -- wire::review:: --nocapture
LOCALSHIELD_QA_STRICT=sql_insert cargo test -p localshield-cli --offline --locked --test code_safety -- wire::review:: --nocapture
```

Nach dem Release-Build prüft `python3 testdata/code-safety/review_hints.py`
jede Datei mit vier Inhaltshinweisen, fünf Toren und beiden NER-Modi.
Es vergleicht die erkannten Bereiche und Aktionen mit den Sollwerten und
verifiziert das Audit. Bei `--no-ner` entfallen die Stufe-2-Annotationen.

## Schnelltest

Im Workspace mit vorbereitetem Cargo- und ONNX-Cache prüft dieser kurze Lauf die ursprünglichen Fehlalarme und direkt benachbarte sensible Daten.

```sh
cargo test --workspace --locked --offline --test code_safety -- gate4
```

Für die vollständige Prüfung beider Fehlerrichtungen einschließlich [snippets.json](snippets.json) genügt ein Befehl.

```sh
cargo test --workspace --locked --offline --test code_safety --no-fail-fast -- --nocapture
```

Die Tests laufen auf der CPU. Lokale HTTP- und MCP-Gegenstellen prüfen, welche Bytes das System wirklich verlassen würden. Eine separate Prüfung der Detektoren vergleicht die Fundstellen vor der Policy. Ein Zahlenpaar wie `640 checks, 0 failures` zählt Einzelprüfungen innerhalb eines Rust-Tests. Derselbe Ausschnitt kann an mehreren Toren oder mit mehreren erwarteten Fundstellen vorkommen. Der [Messbericht](../../docs/benchmarks/Gate-4-code-safety.md) erklärt die Auswertung und die Grenzen der Stichprobe.

Um zwei eigene Beispiele in einer POSIX-Shell zu vergleichen, lässt sich je ein UTF-8-Ausschnitt über die Standardeingabe senden. Die folgenden Werte sind synthetisch. Echte Zugangsdaten gehören weder in die Shell-Historie noch in die Testdateien.

```sh
cargo build --offline --locked -p localshield-cli
printf '%s\n' "    key: Option<KeyOrIdx<'de>>," |
  target/debug/localshield scan - --gate tool_result --hint code --format json

printf '%s\n' "    key: Option<KeyOrIdx<'de>>," 'APP_PASSWORD=FixturePwd!42' |
  target/debug/localshield scan - --gate tool_result --hint code --format json
```

Mit der Standardkonfiguration bleibt der erste Ausschnitt unverändert. Im zweiten meldet `secret.env` genau einen Block in Zeile 2. Die CLI gibt Fundstellen und Entscheidungen aus. Der erkannte Wert erscheint weder im Bericht noch im Audit. Bei Dateien können Pfade sichtbar sein.

| Exit-Code | Bedeutung |
|---|---|
| 0 | Kein Fund mit erforderlicher Aktion |
| 1 | Mindestens eine Maskierung oder Blockierung. Das Feld `action` unterscheidet beide Fälle. |
| 2 | Scan fehlgeschlagen, etwa wegen ungültigem UTF-8 auf stdin, NUL, Größenlimit, Detektor- oder Auditfehler |

- `-` liest bis EOF. Standard sind 4 MiB, `rag_chunk`, `unknown` und die Konfiguration im Arbeitsverzeichnis. Für einen Ordner oder eine Datei ersetzt der Pfad das `-`. Bei Datei-Scans stehen übersprungene Binärdateien im Bericht.
- `--gate` akzeptiert `user_prompt`, `system_prompt`, `rag_chunk`, `mcp_tool_args` und `tool_result`. `--hint` setzt `code`, `prose`, `structured` oder `unknown`. Ohne Vorgabe bestimmen bei Dateien Name und Pfad die Voreinstellungen.
- `line` und `column` beginnen bei 1. Spalten zählen Unicode-Skalarwerte. Das Intervall `[start_byte, end_byte)` beginnt bei Byte 0 des ursprünglichen UTF-8-Texts und endet vor `end_byte`.
- `--no-ner` dient zum Eingrenzen eines Fehlers in der zweiten Stufe. Die reguläre Prüfung läuft mit Namenserkennung. Bei einem Scan von Rohtext fehlt der Protokollkontext, den der Proxy für getrennte JSON-Felder und eingebettete Tool-Ausgaben hat.

## Einen Fall ergänzen

1. Im Abschnitt `clean` von [snippets.json](snippets.json) einen eindeutigen Bezeichner und den unbedenklichen Code ergänzen. Ein einziger unerwarteter Fund lässt den Test scheitern.
2. Unter `protected` die Gegenprobe mit synthetischen Werten ergänzen. Jedes Paar in `expected` nennt Typ und exakten Ausschnitt in Leserichtung. Für wiederholte identische Werte mit einem harmlosen Vorkommen gibt es `Matrix::check_from` in der [Detektorsuite](../../crates/localshield-detector/tests/code_safety.rs).
3. Die vollständige Prüfung zuerst am fehlerhaften Stand ausführen, anschließend die Logik ändern. [gate4.json](gate4.json) enthält die historischen Quellenstellen aus [Gate 4](../../docs/benchmarks/Gate-4.md). Der [Protokolltest](../../crates/localshield-cli/tests/code_safety/wire.rs) prüft unter anderem die exakten weitergeleiteten Bytes, die Wiederherstellung und ausbleibende Upstream-Aufrufe.

## Optionale Wiederholung der Paketstichprobe

Mit Python 3 und den festgelegten Paketquellen im lokalen Cargo-Cache lassen sich zusätzlich die zehn Pakete prüfen. Das Skript kontrolliert Dateizahlen, Regelsummen und jede temporäre Audit-Datei. Für alle 52 erwarteten Stellen einschließlich 20 Sperren vergleicht es Datei, Zeile, Spalte, Bytelänge, Regel und Aktion. `--all` misst auch die übrigen Registry-Pakete aus `Cargo.lock`. Für diese zusätzlichen Dateien liegen keine vollständigen Soll-Annotationen vor.

```sh
cargo build --release --locked --offline -p localshield-cli
python3 testdata/code-safety/replay.py
```

## English

The first two commands run the [strict review](../../Astra6.3Report.md) for all 182 cases or a single ID.
The [original findings](review-baseline.tsv) are archived. The [active list](review-open.tsv)
is empty, so regular CI also enforces every goal. After the release build,
`python3 testdata/code-safety/review_hints.py` checks the expected actions and
byte ranges for each file, gate, hint and NER setting, excluding Stage 2 annotations
when NER is disabled. It verifies the complete audit chain.

Run the commands under **Schnelltest** from the workspace root with populated Cargo and ONNX caches for the original Gate 4 cases and their sensitive counterparts. The longer run covers the full CPU-only suite, including [snippets.json](snippets.json), exact detector spans before policy, CLI tests and local HTTP and MCP counterparts. A check can cover a different gate, hint or expected span. One Rust test can run many checks. See the [previous results and limitations](../../docs/benchmarks/Gate-4-code-safety.md).

Use the two `printf` examples above for individual UTF-8 snippets. Keep real credentials out of shell history and fixtures. With default settings the first snippet is clean. The second triggers one `secret.env` block on line 2. The report and audit omit matched values. File paths may be visible.

- Exit 0 means no action. Exit 1 indicates at least one redaction or block. Inspect `action` to distinguish them. Exit 2 indicates a scan failure.
- `scan -` reads one snippet until EOF. Defaults are 4 MiB, `rag_chunk`, `unknown` and the current project's configuration. A file or directory can replace `-`. Binary files skipped by file scans are listed separately. Invalid UTF-8, NUL bytes and oversized snippets on stdin fail the scan.
- Use `--gate` and `--hint` as listed above. Line and Unicode scalar column numbers start at 1. UTF-8 byte offsets start at 0 and exclude `end_byte`. `--no-ner` isolates the first stage for diagnosis. Proxy tests also cover decoded JSON fields and serialized tool output.
- Add a unique `clean` snippet and a synthetic `protected` counterpart to [snippets.json](snippets.json). List each expected type and exact substring in source order. Reproduce the failure before changing the detector.
- The optional Python 3 replay above checks the ten pinned Gate 4 packages against file counts, per-rule totals and 52 exact locations including 20 blocks. It checks each file, line, column, byte length, rule and action and verifies every temporary audit log. Add `--all` to measure the remaining locally cached registry dependencies. Only the ten-package sample has reviewed expectations. Passing finite samples cannot establish a zero error rate for unfamiliar input.
