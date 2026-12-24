# Astra 6.3 · Nachprüfung der Erkennungslogik

24.12.2026 · [Ursprünglicher Fehlerbericht](docs/benchmarks/Gate-4-detection-review.md) · [English summary](#english-summary)

**Alle 182 synthetischen Fälle erfüllen die ursprünglichen Sollwerte.**
Die 117 Abweichungen ließen sich vor der Korrektur im strikten Test reproduzieren.
[Texte und Sollwerte](testdata/code-safety/review.json) blieben unverändert.
Die [ursprünglichen Messergebnisse](testdata/code-safety/review-baseline.tsv)
sind archiviert. Die [Liste offener Befunde](testdata/code-safety/review-open.tsv)
enthält nur noch die Kopfzeile.

| Prüfkriterium | Vorher erfüllt | Nachher erfüllt |
|---|---:|---:|
| Zugangswert sperren und bei Einwegmaskierung vollständig abdecken | 20/68 | 68/68 |
| Persönliche Daten mit richtigem Typ und exakten Bytegrenzen ersetzen | 21/60 | 60/60 |
| Harmlosen Text bytegenau erhalten | 24/54 | 54/54 |
| **Gesamt** | **65/182** | **182/182** |

Der [Protokolltest](crates/localshield-cli/tests/code_safety/review.rs) prüft
pro Fall den CLI-Scan, acht Anfragewege über die fünf Tore und eine MCP-Antwort.
Die 68 Zugangsdatenfälle ergeben 544 Sperren mit HTTP 422 vor dem ersten
Mock-Aufruf und weitere 544 Prüfungen der Einwegmaskierung. Dabei muss ein
einziger Secret-Platzhalter den gesamten markierten Zugangswert abdecken.
Die Tests prüfen auch Fehlermeldungen, Audit-Ketten und die unveränderten
Bytes außerhalb der Nutzdaten.

## Was sich geändert hat

- **A–C und K** · [Zuweisungen und Aufrufe](crates/localshield-detector/src/secrets/assignment/)
  ordnen Operanden nach Position zu, verfolgen YAML-Tags und lokale Anker und
  unterscheiden Literale von symbolischen Zugriffen. In JSON prüfen Detektor und
  [Protokolladapter](crates/localshield-proxy/src/request.rs) auch qualifizierte
  Schlüssel sowie Paare in `headers`, `params` und `env`.
- **D–F** · [Tabellen](crates/localshield-detector/src/secrets/assignment/exports.rs)
  verbinden benannte Spalten mit den passenden Werten in `INSERT … VALUES`,
  `COPY … FROM stdin` und CSV. Dazu kommen einfache SQL-Standardwerte,
  [Markup und CDATA](crates/localshield-detector/src/secrets/assignment/markup.rs)
  sowie [Kommando- und Konfigurationswerte](crates/localshield-detector/src/secrets/assignment/command.rs).
- **G–I** · [Kennnummern](crates/localshield-detector/src/identifiers.rs)
  berücksichtigen Satzenden, Tabellenspalten, umgebrochene IBAN-Gruppen und
  geschützte Bindestriche. [Kontakte](crates/localshield-detector/src/contacts.rs)
  erkennen weitere Telefonnummernformate und E-Mail-Adressen mit Unicode,
  Apostrophen, Gleichheitszeichen und Anführungszeichen.
- **J und L** · [Felderkennung](crates/localshield-detector/src/ner/values.rs)
  trennt mehrere Namen in Kontaktlisten und verbindet Straßen mit der
  nachfolgenden Postleitzahl und dem Ort. Technische Beschriftungen in
  `kind: ui_action` erhalten keine zusätzliche Personenwertung über `name`.
  Personennamen im selben Kontext und unabhängige Funde bleiben geschützt.
  Das ONNX-Modell blieb unverändert.

## Reproduktion

Mit lokal vorbereitetem Cargo- und ONNX-Cache im Workspace ausführen.
Für einen Einzelfall `1` durch eine ID aus `review.json` ersetzen, etwa `go_multi`.

```sh
LOCALSHIELD_QA_STRICT=1 cargo test -p localshield-cli --offline --locked --test code_safety -- wire::review:: --nocapture
cargo test -p localshield-detector --offline --locked --test code_safety -- review::review_
cargo build --release --locked --offline -p localshield-cli
python3 testdata/code-safety/review_hints.py
python3 testdata/code-safety/replay.py
```

[Zusätzliche Regressionstests](crates/localshield-detector/tests/code_safety/review.rs)
prüfen unter anderem verschachtelte Aufrufe, maskierte Anführungszeichen,
mehrere Spalten, gemischte Trennzeichen und Referenzen mit festen Zusätzen.
[Protokolltests](crates/localshield-cli/tests/code_safety/cross_protocol.rs)
verlangen bei den geprüften beschädigten Zugangsdaten HTTP 503 ohne
Mock-Aufruf. Der [Kontakttest](crates/localshield-cli/tests/code_safety/wire.rs)
meldet bei Abweichungen nun auch die Anzahl der Mock-Aufrufe und einen
bekannten Fehlercode. Die Zeitlimits bleiben unverändert.

## Weitere Messergebnisse

- Der [Dateitest](testdata/code-safety/review_hints.py) prüfte die 182 Fälle
  an fünf Toren mit vier Inhaltshinweisen und jeweils mit und ohne NER.
  Alle **7.280 Scans** erfüllten die zugehörigen Sollwerte. Die Audit-Kette
  enthielt genau 7.280 Einträge und bestand die Integritätsprüfung.
- Beim [Vergleich mit zehn lokalen Rust-Paketen](testdata/code-safety/replay.py)
  stimmten in 231 Dateien alle 52 Fundstellen einschließlich der 20 Sperren
  mit dem geprüften Vergleichsstand überein. Alle zehn Audit-Ketten waren gültig.
- Auf der lokalen CPU benötigte Stufe 1 im Release-Profil für 52.026 Bytes
  im Median 2,359 ms und im 95. Perzentil 3,138 ms bei 101 Messungen.
  Der [Benchmark](crates/localshield-cli/tests/empirical_benchmark.rs)
  bestand die bestehende Zeitvorgabe von 5 ms.

## Grenzen und Freigabe

**Gate 4 vor Phase 3 bleibt offen.** Die gezielt ausgewählten Fälle liefern
keine allgemeine Fehlerrate. Wiederkehrende Aufgaben und unabhängiges
Testerfeedback stehen aus. Der Kontakttest bestand bei niedriger Priorität
parallel zu laufenden Tests weitere 100 von 100 Prüfungen. Die frühere
[Lastbeobachtung mit drei unerwarteten HTTP 503](docs/benchmarks/Gate-4-detection-review.md#separater-befund-unter-last)
hat weiterhin keine gesicherte Ursache. Die damalige gleichzeitige
Release-Kompilierung war bei der Nachprüfung bereits abgeschlossen.

Die Regeln erkennen Ausschnitte. Sie führen weder Programme noch Vorlagen aus.
Bei einem isolierten YAML-Feld gilt eine vollständig zitierte Referenz der Form
`"{{ vault_db_password }}"` als Vorlagensyntax. In reinem YAML könnte genau
dieser Text ein wörtlicher Wert sein. Ein Filter, ein fester Zusatz oder ein
Standardwert hebt diese Ausnahme auf. SQL ohne Spaltenliste, beliebige
Verschachtelungen und freie Texte ohne erkennbare Feldstruktur sind durch
die neuen Fälle nicht abgedeckt.

## English summary

The strict offline review now passes all 182 original cases, up from 65.
All 68 credentials block before forwarding and are fully covered under
one-way masking. All 60 personal data cases match their expected byte ranges
and all 54 benign inputs remain unchanged. The original expectations and
[baseline](testdata/code-safety/review-baseline.tsv) are preserved.

All 7,280 file scans passed across five gates, four content hints and both
NER settings. All 52 findings in 231 files from ten local Rust packages
matched the reviewed baseline, including 20 blocks. The audit chains verified.
Stage 1 took 3.138 ms at the 95th percentile for 52,026 bytes on this CPU.

These are targeted regression tests. General accuracy and the cause of the
earlier 503 responses under load remain unknown. The recognizers operate on
snippets and assume that a complete quoted YAML vault reference is a template.
Plain YAML may instead treat it as literal data. Gate 4 still requires
independent use and feedback before Phase 3.
