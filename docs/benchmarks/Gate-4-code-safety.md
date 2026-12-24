# Gate 4 · Quellcode und sensible Werte / Source code and sensitive values

24.12.2026 · Linux x86_64 · CPU · offline · [Ausgangsbefund](Gate-4.md) · [Testanleitung](../../testdata/code-safety/README.md)

## Ergebnis

Alle **15 ursprünglich blockierten Codezeilen** erreichen den lokalen Testserver auf
allen drei HTTP-Routen bytegenau. Über die 32 Ausschnitte der [Regressionstests](../../testdata/code-safety/gate4.json)
hinweg sank die Zahl der unerwarteten Sperren oder Änderungen von **93 auf 0 bei 96 Versuchen**.
Die 32 Ausschnitte enthalten die 15 Fundstellen einschließlich Wiederholungen und 17
weitere Fälle wie Modulpfade, Hexzahlen, Funktionssignaturen und Dokumentation.

Die beiden Testsuiten `code_safety` enthalten **236 Rust-Tests**. Im vollständigen
Lauf mit `--nocapture` meldeten die Testzähler **313.880 Einzelprüfungen ohne
Abweichung**, davon 310.901 im Detektor und 2.979 in den Protokolltests.
Die folgende Tabelle zeigt einen Ausschnitt.

| Prüfung | Soll | Ergebnis |
|---|---:|---:|
| 32 Ausschnitte × 5 Tore × 4 Inhaltshinweise | kein Fund | 640/640 |
| Je 5 sensible Gegenproben vor und hinter jedem Ausschnitt, 2 Inhaltshinweise | nur der erwartete Fund | 640/640 |
| 109 weitere harmlose Ausschnitte × 5 Tore × 4 Inhaltshinweise | kein Fund | 2.180/2.180 |
| 51 gemischte Ausschnitte × 5 Tore × 4 Inhaltshinweise | exakte Typen, Stufen und Bytebereiche | 1.020/1.020 |
| 109 harmlose Ausschnitte × 8 Protokollvarianten | unveränderte Anfrage | 872/872 |
| 37 Ausschnitte mit Zugangsdaten × 8 Varianten | HTTP 422, keine Weiterleitung | 296/296 |
| 14 Ausschnitte mit personenbezogenen Angaben × 8 Varianten | nur vorgesehene Platzhalter | 112/112 |

Die [Detektortests](../../crates/localshield-detector/tests/code_safety.rs) prüfen die
Fundstellen vor der Policy. Die [Protokolltests](../../crates/localshield-cli/tests/code_safety/wire.rs)
verwenden lokale Gegenstellen für Anthropic Messages, OpenAI Chat Completions,
OpenAI Responses und MCP. Acht Varianten ergeben sich aus fünf Toren über Messages,
zwei weiteren Formaten für Tool-Ergebnisse und einem MCP-Aufruf. Die erwarteten
Bytes folgen den [synthetischen Annotationen](../../testdata/code-safety/snippets.json).
Fehlerantworten und Audit-Dateien werden auf Klartext geprüft.

## Was sich geändert hat

- Die [Prüfung von Zuweisungen](../../crates/localshield-detector/src/secrets/assignment.rs)
  unterscheidet Typen, Operatoren, Variablenzugriffe und tatsächlich eingetragene
  Werte. Sie untersucht auch mehrzeilige Ausdrücke, Ausweichwerte, Header,
  SQL-Anweisungen, Umgebungsvariablen und Argumente von Anmeldefunktionen.
- Der [Zahlenfilter](../../crates/localshield-detector/src/numbers.rs) prüft
  Zahlensyntax und Tabellenstruktur. Zum Beispiel muss eine Potenztabelle den
  erwarteten Rechenzusammenhang erfüllen. Tests ersetzen einzelne Zahlen gezielt
  durch schützenswerte Werte. Kommentare, Zeichenketten und Arrays bleiben im Scan.
- Die [Namenserkennung](../../crates/localshield-detector/src/ner/values.rs) arbeitet
  mit dem unveränderten ONNX-Modell. Sie prüft kurze Werte auch isoliert und
  berücksichtigt explizite Kontaktfelder, Rechtsformen und Adressmerkmale.
  Für die zusätzliche Felderkennung gilt ein [fester Regelwert von 8000 Basispunkten](../policy.md).
- Der [Proxy](../../crates/localshield-proxy/src/request.rs) berücksichtigt zusammengehörige
  JSON-Felder nach der Dekodierung. Bei einem vollständig maskierten Zugangswert
  gilt die strengste Aktion aus Feldkontext und Einzelwert. In 48 von 60 Prüfungen
  stellte eine Zwischenversion das Feld trotz einer enthaltenen, nur einseitig
  zu maskierenden IBAN in der Antwort wieder her. Alle 60 Prüfungen bestehen jetzt.

## Dieselben zehn Pakete

Beide Läufe verwenden die gleichen 231 Textdateien aus den `src`-Verzeichnissen
der [ursprünglichen Paketversionen](Gate-4.md), mit Standard-Policy und aktivierter
CPU-NER. Die frühere Messung wurde am Ausgangsstand `6ab3433` wiederholt.

| Paket | Funde vorher | Funde jetzt | Sperren vorher | Sperren jetzt |
|---|---:|---:|---:|---:|
| axum | 17 | 4 | 4 | 4 |
| bytes | 9 | 0 | 0 | 0 |
| http | 32 | 15 | 5 | 2 |
| pin-project-lite | 0 | 0 | 0 | 0 |
| reqwest | 8 | 14 | 7 | 14 |
| serde_json | 151 | 15 | 9 | 0 |
| thiserror | 0 | 0 | 0 | 0 |
| toml | 0 | 0 | 0 | 0 |
| tracing | 10 | 4 | 0 | 0 |
| zeroize | 1 | 0 | 0 | 0 |
| **Gesamt** | **228** | **52** | **25** | **20** |

Die Zahl der Sperren allein würde den Effekt verdecken. Neben den 15 bestätigten
Fehlblockaden entfielen drei harmlose URL-Ausdrücke. Sieben bisherige Sperren
blieben erhalten. Hinzu kamen **13 zuvor übersehene fest eingetragene Werte**
in fünf Headern und acht Aufrufen zur Authentifizierung. Diese Beispiele werden
unabhängig von ihrer Gültigkeit geschützt. Für die übrigen 32 Funde erwartet der
Test eine reversible Maskierung. Das [Prüfskript](../../testdata/code-safety/replay.py)
vergleicht alle 52 Stellen nach Datei, Zeile, Spalte, Bytelänge, Regel und Aktion.
Es prüft außerdem die Audit-Kette je Paket.

Mit `--all` umfasste die Messung einschließlich dieser Stichprobe 178 Pakete,
6.986 Textdateien und 36 übersprungene Binärdateien. Alle 178 Audit-Ketten
waren gültig. Von 1.123 Funden waren 143 Sperren. Auf `winapi` und die beiden
Versionen von `windows-sys` entfielen 89 dieser Sperren. Für die zusätzlichen
168 Pakete gibt es keine vollständigen Soll-Annotationen. Die Zählung sagt
daher nichts darüber aus, welcher Anteil dieser Sperren berechtigt war.

## Verifikation und Laufzeit

Mit Rust 1.100.1 bestanden Formatprüfung, Clippy und Rustdoc mit strikten
Warnungen. Im Workspace bestanden **447 Debug-Tests** und **448 Release-Tests**.
Der Modellgenerator bleibt in beiden Profilen deaktiviert, ein zusätzlicher
Latenztest läuft nur im Release-Profil. Der bestehende DACH-Korpus erreichte
118/118 exakte Stufe-1-Treffer und 18/18 NER-Treffer. Bei allen sieben
Fehlerszenarien empfing die lokale Gegenstelle null Anfragen und null Bytes.

| CPU-Messung im Release-Profil | Läufe | P50 | P95 |
|---|---:|---:|---:|
| Stufe 1, 52.026 Bytes, parallel zu zwei Paketscans und der Debug-Suite | 101 | 3,798 ms | 8,194 ms |
| Stufe 1, gleiche Eingabe, ohne parallele Prüfläufe | 101 | 2,115 ms | 2,521 ms |
| Stufe 2, 291 Bytes, ohne parallele Prüfläufe | 51 | 1,356 ms | 1,666 ms |

Der erste Release-Lauf verfehlte das P95-Ziel von 5 ms unter Last. Die erneute
Ausführung des gesamten Workspace ohne parallele Prüfläufe bestand mit
unverändertem Code und Grenzwert. Der Messwert unter Last bleibt für den
Einsatz auf ausgelasteten Rechnern relevant.

```sh
cargo test --release --workspace --locked --offline --no-fail-fast -- --nocapture
```

## Aussagekraft

Die Einzelprüfungen zählen unter anderem Varianten derselben Eingabe, einzelne
erwartete Spannen und Fehlerfälle. Bei absichtlich beschädigten Eingaben prüft
die [Robustheitssuite](../../crates/localshield-detector/tests/code_safety/robustness.rs)
die vollständige Abdeckung eines synthetischen Schlüssels oder einen definierten
Abbruch. Ein solcher Abbruch ist kein erfolgreicher Scan.

Von 24.576 generierten UTF-8-Fragmenten mit jeweils einem synthetischen Schlüssel
deckte Stufe 1 den Schlüssel in 19.598 Fällen vollständig ab. 4.978 Eingaben
führten zum vorgesehenen Abbruch, etwa bei widersprüchlichen Fundstellen oder
nicht geschlossenen Zeichenketten. Hinzu kamen 1.536 Prüfungen der NER-Spannen.

Die Beispiele und die Paketstichprobe dienten zur Verbesserung der Regeln. Sie
liefern keine unabhängige Fehlerrate. Insbesondere können generierte Zahlenkonstanten,
unvollständige Codeausschnitte und mehrdeutige Namen weiterhin Fehlalarme auslösen.
Neue Schreibweisen oder fehlender Kontext können auch dazu führen, dass sensible
Werte unerkannt bleiben. Ein Test gegen lokale Gegenstellen belegt weder die
Nutzung in realen Projekten noch die Freigabe für Phase 3.

Zwei synthetische Beispiele zeigen die bewusst vorsichtige Entscheidung bei
unvollständigem Kontext. Bei `scan - --gate tool_result --hint code` wird eine
einzelne `u32`-Konstante mit dem Wert `2^30` in Dezimalschreibweise als mögliche
österreichische Sozialversicherungsnummer maskiert. Der Wert erfüllt die
Prüfziffernregel. Die isolierte Zeile `APP_TOKEN=$SERVICE_TOKEN` wird gesperrt,
weil der Wert in einer Konfigurationsdatei wörtlich gemeint sein kann. Eine
ausdrückliche Shell-Zuweisung mit `export APP_TOKEN=$SERVICE_TOKEN` in einem
Bash-Skript passiert ohne Fund. Ein fest eingetragenes Ersatzpasswort nach
einem Zugriff auf eine Umgebungsvariable löst dagegen eine Sperre aus.

## English

All 15 original false blocks now pass byte for byte on all three HTTP routes.
The 236 Rust tests in `code_safety` reported 313,880 individual checks with no
discrepancies. Of 24,576 generated fragments containing a synthetic key, 19,598
had full key coverage and 4,978 produced an expected fail-closed error.
The latter are counted separately from successful scans.
Across the 32 regression snippets the number of unexpected blocks or changes fell
from **93 to 0 in 96 attempts**. The first table shows exact detector checks and
local protocol tests. The extra 109 clean snippets passed 872 transport checks.
The 51 annotated cases produced 296 blocks without forwarding and 112 exact
redactions. The tests derive expected actions and spans from synthetic fixtures.

The scanner distinguishes syntax and lookups from literal credentials, including
fallbacks. It checks numeric structure, comments and string values. Stage 2 uses
the same ONNX model and adds field context with a fixed score of 8000 basis points.
For whole-field credential masking, the proxy keeps the strictest action across
the decoded value and its field context. All 60 mixed-policy checks pass.

The second table compares the same 231 files at `6ab3433` and after the fixes.
Eighteen code-only blocks disappeared, including three URL expressions. Seven
previous blocks remained. Five literal authorization headers and eight literal
authentication arguments now trigger protection. The [offline replay](../../testdata/code-safety/README.md)
checks each of the 52 expected findings, including 20 blocks, and verifies the audits.

The wider `--all` run included the sample and covered 6,986 text files in 178
packages. It skipped 36 binaries and verified all 178 audit chains. The 1,123
findings included 143 blocks. The additional 168 packages lack complete labels,
so those counts cannot measure accuracy.

The final workspace runs passed 447 debug tests and 448 release tests. The
model generator was skipped in both profiles and the debug run also skipped a
release-only latency test. All 118 deterministic and 18 NER gold annotations
matched. The seven injected failures sent zero requests and zero bytes upstream.
Stage 1 exceeded the 5 ms P95 target at 8.194 ms while two scans and the debug
suite were running. The full release rerun on its own passed at 2.521 ms P95
with the same code and threshold. The latency table above includes both runs.

Checks include repeated inputs, individual spans and expected fail-closed errors.
These regression samples informed development and cannot establish general
accuracy. Ambiguous names, generated constants, unfamiliar syntax and incomplete
snippets can still cause false alarms or missed values. Live providers and
day-to-day adoption were outside this test. Phase 3 approval remains pending.

Two synthetic boundary cases illustrate conservative handling. An isolated
`u32` constant containing the decimal representation of `2^30` passes the
Austrian social insurance checksum and is masked. A bare `APP_TOKEN=$SERVICE_TOKEN`
could contain a literal value in a configuration file and is blocked. An explicit
export of that variable in a Bash script passes. A literal fallback password
after an environment lookup is blocked.
