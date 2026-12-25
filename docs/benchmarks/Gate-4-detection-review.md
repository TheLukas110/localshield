# Gate 4 · Fehlerreport zur erweiterten Erkennung

24.12.2026 · QA-Übergabe · Linux x86_64, CPU, offline · [English summary](#english-summary)

> **Nachprüfung am 24.12.2026** · [Astra 6.3](../../Astra6.3Report.md) erfüllt alle 182 Sollfälle.
> Die folgenden Messungen und Prioritäten beschreiben den Ausgangszustand.
> Die [aktuelle Liste](../../testdata/code-safety/review-open.tsv) enthält keine offenen Fälle.
> The follow-up passed all 182 cases. The report below records the original measurements.

**Ursprüngliche Empfehlung**

Zuerst die Fälle mit vollständiger Weiterleitung von Zugangsdaten und die falschen
Maskierungsbereiche beheben. Die Freigabe für Phase 3 bleibt offen. Der getestete
Arbeitsbaum enthält die lokalen [Gate-4-Änderungen](Gate-4-code-safety.md) auf Basis
von `6ab3433`. Ein Checkout allein dieses Commits enthält die Änderungen noch nicht.
Diese Prüfung hat ausschließlich Tests, synthetische Daten und Dokumentation ergänzt.

## Ergebnis

Im [gezielt zusammengestellten Prüfsatz](../../testdata/code-safety/review.json)
erfüllten **65 von 182 Fällen** alle Erwartungen. Die
[117 abweichenden Fälle](../../testdata/code-safety/review-baseline.tsv) umfassen
Varianten derselben Probleme. Mehrere Fälle können auf dieselbe Ursache
zurückgehen. Für eine Fehlerrate im Alltag fehlt eine repräsentative Stichprobe.

| Soll | Fälle | Vollständig erfüllt | Beobachtung bei Abweichungen |
|---|---:|---:|---|
| Zugangswert sperren und bei konfigurierter Einwegmaskierung vollständig abdecken | 68 | 20 | 40 unverändert weitergeleitet, 8 nur bei Einwegmaskierung sichtbar |
| PII exakt ersetzen | 60 | 21 | 23 auf allen Wegen unverändert, 15 durchgängig mit abweichenden Ersetzungen, 1 abhängig vom Kontext |
| Harmlosen Text bytegenau erhalten | 54 | 24 | 9 gesperrt, 21 als Person maskiert |
| **Gesamt** | **182** | **65** | **117 Abweichungen** |

Bei den 40 übersehenen Zugangswerten meldete `scan` keinen Fund. Der lokale
Mock empfing in **320 von 320** Versuchen dieser Gruppe den ursprünglichen
Anfragekörper mit HTTP 200. Als MCP-Ergebnis erreichten dieselben 40 Texte den
lokalen Client unverändert. Bei den acht falschen Bereichen verhinderte die
Standard-Policy alle **64 von 64** Anfragen. Mit `REDACT_ONEWAY` blieb der
vollständige Testwert bei allen 64 Anfragen im veränderten Körper stehen.
Es gab keine Kommunikation mit externen Diensten.

## Reproduktion für den Folgeagenten

Aus dem Workspace mit vorbereitetem Cargo- und ONNX-Cache. Der erste Befehl
prüft einen einzelnen Fall. Für andere Fälle die ID aus der ersten Spalte der
TSV einsetzen. Der zweite Befehl prüft die komplette Soll-Liste.

```sh
LOCALSHIELD_QA_STRICT=go_multi cargo test --offline --locked -p localshield-cli --test code_safety -- wire::review:: --nocapture
LOCALSHIELD_QA_STRICT=1 cargo test --offline --locked -p localshield-cli --test code_safety -- wire::review:: --nocapture
```

Der strikte Lauf liefert am Prüfstand **Exit 101**. Debug und Release
ergaben dieselben 117 TSV-Zeilen, einschließlich aller Bytebereiche und
Protokollvarianten. Einzelprüfungen mit
`sql_insert`, `go_multi` und `ner_and` reproduzieren die Abweichungen. Die
Gegenprobe `ner_label` liefert Exit 0. Der [Rust-Test](../../crates/localshield-cli/tests/code_safety/review.rs)
führt im regulären Workspace-Lauf ebenfalls alle 182 Fälle aus. Er meldet neue
oder veränderte Abweichungen als Fehler. Für bekannte Abweichungen lässt er
exakt die dokumentierte Ergebniszeile oder die vollständige Erfüllung des
Solls zu. **Ein grüner Workspace-Lauf allein belegt daher keine Behebung.**

Die [TSV](../../testdata/code-safety/review-baseline.tsv) enthält nur IDs und
Diagnosemetadaten. Die gleichnamige ID in [review.json](../../testdata/code-safety/review.json)
liefert Eingabe und Soll. `keep` fordert unveränderte Bytes, `block` benennt den
vollständig zu schützenden Wert, `redact` gibt Typen und Teilstrings in Reihenfolge vor.

| Spalte | Lesart |
|---|---|
| `scan` | `scan - --gate tool_result --hint code --format json`. Regel und UTF-8-Byteintervall ab 0, Ende exklusiv. `none` bedeutet kein Fund. |
| `requests` | Acht Prüfungen in der Reihenfolge Messages User, System mit `CLAUDE.md`, Dokument, Tool-Argument, Tool-Ergebnis, dann Chat- und Responses-Tool-Ergebnis und MCP-Argument. Ein Eintrag gilt für alle acht, sonst sind die acht Ergebnisse durch Kommata getrennt. |
| `result` | Separater MCP-Rückweg. Ein harmloser Auftrag muss zuerst genau einmal beim Tool ankommen. Geprüft wird die Antwort an den Client. |
| `one_way` | Dieselben acht Anfragewege mit Einwegmaskierung für Secrets. `-` bedeutet für dieses Soll nicht erhoben. |

`ok` erfüllt das jeweilige Soll, `raw` bezeichnet unveränderte Bytes,
`visible` einen trotz Maskierung vollständig enthaltenen Zugangswert und
`blocked` eine unerwartete Policy-Sperre. Bei abweichenden Ersetzungen stehen
Platzhalter und äußerer Bereich zwischen unverändertem Präfix und Suffix.
Bei mehreren Platzhaltern können dazwischen Zeichen erhalten bleiben.
Eine abweichende Ersetzung bedeutet daher nicht automatisch Klartextabfluss.

## Priorisierte Arbeitsliste

Die Prioritäten sind QA-Empfehlungen. Die genannten Codepfade sind Ansatzpunkte
für die Untersuchung. Die Messungen belegen die Auswirkungen am Teststand.
Zusätzliche Formate wie XML, CSV, internationale Mailboxen oder Vorlagensyntax
gehen teilweise über die expliziten Beispiele in HANDOFF §4.3 hinaus.
Für diese Varianten ist das Soll eine vorgeschlagene Erweiterung des Schutzes.

### P0 · Unvollständige Abdeckung und fehlende Sperren

| Gruppe | IDs und Umfang | Tatsächliches Verhalten und erste Prüfstelle |
|---|---|---|
| A · Mehrfachzuweisung und YAML | 8 Fälle. `go_multi`, `python_multi`, `yaml_tag`, `yaml_quoted`, `yaml_anchor`, `yaml_anchor_alias`, `yaml_multiline`, `yaml_nested` | Bei `go_multi` meldet `secret.env` Bytes 6..26, der Zugangswert liegt bei 29..41. Bei `yaml_tag` sind es 0..15 statt einer Abdeckung von 16..28. Die Maske ersetzt einen anderen Operanden oder das YAML-Präfix. [Wertgrenzen](../../crates/localshield-detector/src/secrets/assignment/value.rs#L59) und [YAML-Skalare](../../crates/localshield-detector/src/secrets/assignment/scalar.rs#L188) prüfen. |
| B · Zuordnung von Schlüsseln und Werten | 8 Fälle. `json_pair`, `rust_map`, `rust_hash`, `java_set`, `java_map`, `ts_map`, `ts_local`, `ts_form` | Schlüssel und Literal sind gemeinsam sichtbar. Das JSON-Headerpaar bleibt auch als Tool-Ergebnis unverändert. [Aufruf- und Paarkontext](../../crates/localshield-detector/src/secrets/assignment/calls.rs#L52) sowie [dekodierte Objekte und Arrays](../../crates/localshield-proxy/src/request.rs#L532) prüfen. Gegenproben `json_header`, `json_template`, `rust_ref`, `java_ref`, `ts_ref`. |
| C · Zuweisungen und Deklarationen | 10 Fälle. `go_lhs`, `python_tuple`, `python_pair`, `csharp_init`, `cs_prop`, `csharp_cfg`, `php_arr`, `ruby_rocket`, `elixir`, `erlang` | Keine Sperre. Zuordnung über Positionen, Initialisierer und sprachspezifische Operatoren in [Binding](../../crates/localshield-detector/src/secrets/assignment/binding.rs) und [Ausdrucksauswertung](../../crates/localshield-detector/src/secrets/assignment.rs) prüfen. Gegenproben `go_ref`, `csharp_ref`, `php_ref`, `ruby_ref`. |
| D · Datenbankexporte | 6 Fälle. `sql_insert`, `sql_multi`, `sql_typed`, `sql_default`, `sql_copy`, `csv_column` | Explizite Passwortspalte, dennoch kein Fund. Bei `sql_insert` liegen die erwarteten Bytes bei 57..69. [SQL-Kontext](../../crates/localshield-detector/src/secrets/assignment/sql.rs#L44) prüft Kontoanweisungen. Spalte und jeweilige Zeile gemeinsam betrachten. `sql_ref`, `sql_ref2`, `sql_select` müssen unverändert bleiben. |
| E · Markup und Konfiguration | 6 Fälle. `xml_tag`, `xml_pair`, `xml_bean`, `xml_elem`, `xml_token`, `ts_vuep` | Elementinhalt, CDATA und zusammengehörige Attribute bleiben sichtbar. Im Fall `xml_tag` soll der Bereich 10..22 geschützt sein. Gegenproben `dotnet_xml` mit Sperre und `xml_ref`, `html_input` ohne Sperre. |
| F · Konfigurations- und Kommandoformate | 10 Fälle. `curl_raw`, `curl_short`, `netrc`, `netrc_lines`, `psql_set`, `properties`, `ini_space`, `tf_variable`, `gradle`, `nginx` | Die fest eingetragenen Werte werden weitergeleitet. [Argumentposition und Trennzeichen](../../crates/localshield-detector/src/secrets/assignment/command.rs#L141) prüfen. `curl_ref` ist rein symbolisch. `http_header` muss gesperrt bleiben. |

**Abnahme für A–F**  
Der zur Sperre gemeldete Bytebereich muss den gesamten markierten Zugangswert enthalten. Die
Standard-Policy muss mit HTTP 422 und `localshield_blocked` vor dem ersten
Mock-Request abbrechen. Ein gesperrtes MCP-Ergebnis darf den Client nicht
im Klartext erreichen. Die Einwegprüfung verlangt bei diesen einzelnen
Werten einen Secret-Platzhalter, dessen Ersetzung den ganzen Marker abdeckt.
Die 20 erfolgreichen Zugangsdatenfälle als Gegenproben erhalten.

### P1 · Fehlende oder falsche PII-Maskierungen

| Gruppe | Umfang | Beobachtung und Gegenprobe |
|---|---:|---|
| G · DACH-IDs und Kreditkarten | 19 | Bei 16 Fällen verschwindet der Treffer mit nachfolgender Zahl, z. B. `number_cc`, `number_de2`, `cols_ahv_tab`, `cols_svnr_spaces`. In `cols_card_end` wird nur ein Teil als SVNR ersetzt. `cols_card_tab` und `cols_card_spaces` nehmen den Betrag in die Kartennummer auf. Dieselben Daten mit `_pipe` oder `_csv` bestehen. [Zahlengrenzen](../../crates/localshield-detector/src/identifiers.rs#L233) untersuchen. |
| H · Telefon und IBAN | 7 | `number_dot`, `number_telthin`, `number_teltab` und `iban_word` bleiben ungeschützt. `iban_word` enthält U+2011. Bei `iban_fold` wird nur das Ende als Telefon ersetzt. `number_fax` und `cols_tel_spaces` ziehen den Betrag ein. [Telefon](../../crates/localshield-detector/src/contacts.rs#L104) und [IBAN-Trenner](../../crates/localshield-detector/src/identifiers.rs#L28) prüfen. |
| I · E-Mail-Grenzen | 8 | `mail_mixed` und `mail_quoted` ohne Fund. `mail_apos`, `mail_equal` und `mail_utf8` behalten das Präfix im Klartext. Bei `mail_md2`, `mail_md3` und `mail_path` verschwinden Formatierung oder Pfadteile. [Lokalen Teil und Domäne](../../crates/localshield-detector/src/contacts.rs#L5) mit `mail_basic` vergleichen. |
| J · Mehrere Personen und Adressen | 5 | `ner_dual` bleibt unverändert. `ner_first` erhält nur den ersten Platzhalter. Bei `ner_and` bleiben im Systemblock beide Namen sichtbar, auf den sieben anderen Wegen der zweite Name. `ner_no` und `ner_format` erhalten zwei statt eines Adressplatzhalters. [Feldgrenzen](../../crates/localshield-detector/src/ner/values.rs#L228) mit `ner_label`, `ner_no2` und `ner_json_contact` prüfen. |

**Abnahme für G–J**  
Exakte Typen, UTF-8-Spannen und Platzhalter gemäß Annotation. Satzzeichen,
Beträge, Pfade und Tabellenstruktur müssen außerhalb der geschützten Werte
unverändert bleiben. Die vorhandenen Prüfziffern- und Zahlenfiltertests
parallel zur Korrektur ausführen.

### P2 · Unerwünschte Eingriffe in harmlosen Code

- **K · Neun Sperren durch `secret.env`.** Betroffen sind `kotlin_null`,
  `ts_vue`, `python_doc`, `py_hint`, `python_ref`, `bash_help`, `docker_ref`,
  `make_ref` und `yaml_template`. Alle neun wurden auf allen acht Anfragewegen
  mit HTTP 422 abgewiesen. Das Soll bei `yaml_template` setzt explizit eine
  Vorlagendatei voraus. Bei reinem YAML fehlt dieser Hinweis. Die Beispiele mit
  [Referenzen](../../crates/localshield-detector/src/secrets/assignment/lookup.rs)
  gegen `kotlin_get`, `kotlin_elvis` und die fest eingetragenen Werte aus A–F abgleichen.
- **L · 21 UI-Bezeichnungen als Personen.** 15 Textfelder und 6 JSON-Felder
  mit `kind=ui_action`, z. B. `ner_short` und `ui_json_open_file`.
  [Namenskontext](../../crates/localshield-detector/src/ner/values.rs) prüfen.
  Die Variante `ui_json_build_status` bleibt korrekt erhalten. Bei
  `ner_json_name` ist der Personenfund erwünscht. Keine pauschale Ausnahme für `name`.

**Abnahme für K und L**  
Kein Fund, HTTP 200 und exakte Bytes. Vor einer Ausnahme für mehrdeutige
Schreibweisen klären, welcher Kontext die Interpretation trägt.

## Testumfang und Grenzen

Die sechs neuen Rust-Tests und die Erweiterung der gemeinsamen Daten führen
**38.526 zusätzliche Einzelprüfungen** aus. Dabei zählt jede Eingabevariante,
jeder CLI-Aufruf oder Protokollweg einmal. Die separaten Datei-Scans sind
in dieser Zahl nicht enthalten.

- [Detektortests](../../crates/localshield-detector/tests/code_safety/review.rs)
  mit 13.400 Prüfziffernvarianten aus dem unabhängig annotierten DACH-Korpus,
  19.440 Paaren aus verkürztem und vollständigem synthetischen Schlüssel
  für 14 Präfixe und 75 Tests mit unterschiedlich langen Quelltexten.
  Alle bestanden. Bei ungültigen Prüfziffern wird der annotierte Typ verworfen.
  Eine andere unabhängig gültige PII-Klasse kann zutreffen.
- Die [gemeinsamen Referenzfälle](../../testdata/code-safety/snippets.json)
  wuchsen um 59 harmlose und 51 geschützte Beispiele. Alle 110 bestanden
  je 20 Detektor- und 8 Protokollprüfungen. Sieben davon dienen auch im
  182er-Prüfsatz als Kontrollen. Zusammen ergeben sich 285 unterschiedliche
  neu annotierte Texte.
- Im 182er-Prüfsatz wurden 182 CLI-Scans, 1.456 Anfragen, 182 MCP-Ergebnisse
  und 544 weitere Anfragen mit Einwegmaskierung geprüft. Dazu kamen
  [128 Prüfungen in aufeinanderfolgenden Aufrufen](../../crates/localshield-cli/tests/code_safety/cross_protocol.rs)
  und 36 doppelte JSON-Schlüssel mit drei anschließenden Erfolgskontrollen.
  Die 32 Fälle mit unvollständiger Zuweisung oder unvollständigem Schlüsselblock
  brachen mit 503 ab, die 36 mehrdeutigen JSON-Eingaben mit 422. Kein solcher
  Request erreichte den Mock. Die Kontrollen der Fehlerantworten, CLI-Ausgaben
  und Audit-Dateien fanden keinen der jeweils geprüften Klartextmarker.
- Der [Dateivergleich](../../testdata/code-safety/review_hints.py) erfasst
  182 synthetische Dateien, fünf Tore, vier Hinweise und beide NER-Einstellungen.
  Alle 7.280 Audit-Einträge waren verifizierbar. Der Wechsel des Tores allein
  änderte keinen Fund. Mit NER unterschieden sich `ner_format` und `ner_and`
  zwischen `code` und den anderen Hinweisen. Alle vier Hinweise ergaben mit
  deaktivierter NER dieselben Funde.
- Beim [erneuten Paketvergleich](../../testdata/code-safety/replay.py) stimmten
  alle 52 Fundstellen in 231 Dateien aus zehn lokalen Cargo-Paketen mit der
  bisherigen Referenz überein, einschließlich 20 Sperren. Alle zehn Audit-Ketten
  waren gültig.
- Die neuen Fälle verwenden synthetische Daten, CPU und lokale Gegenstellen.
  Die Fallauswahl nutzt auch Ergebnisse einer Voruntersuchung. Sie dient der
  Reproduktion. Ob die Regeln gegenüber früheren Versionen schlechter wurden,
  lässt sich daraus nicht ableiten.

```sh
cargo test --workspace --locked --offline --test code_safety --no-fail-fast -- --nocapture
cargo build --release --locked --offline -p localshield-cli
python3 testdata/code-safety/review_hints.py
python3 testdata/code-safety/replay.py
```

Formatprüfung und Clippy mit `-D warnings` bestanden. Im regulären
Workspace-Lauf bestanden 453 Debug-Tests und 454 Release-Tests. Der
Asset-Generator bleibt in beiden Profilen deaktiviert, ein Latenztest
läuft ausschließlich im Release-Profil. Beide Profile schließen alle
242 Rust-Tests der beiden `code_safety`-Suiten ein.

Nach erfolgreichen Einzelkorrekturen die erledigten Zeilen aus
`review-open.tsv` entfernen, die ursprünglichen Soll-Daten beibehalten und
den vollständigen strikten Lauf wiederholen. Die übrigen Fälle bleiben so
weiterhin einzeln reproduzierbar.

## Separater Befund unter Last

Ein Debug-Durchlauf mit niedriger Prozesspriorität (`nice -n 19`) parallel
zum Release-Build und dessen Tests ergab **3 von 20 unerwartete HTTP 503**
im bestehenden [Kontakttest](../../crates/localshield-cli/tests/code_safety/wire.rs#L1032).
Betroffen waren zwei MCP-Aufrufe und ein Messages-Tool-Ergebnis, im Test
die Paare `(0, 1)`, `(1, 1)` und `(1, 2)`. Der Test meldete jeweils
`exact=false`. Dieser Wert unterscheidet eine fehlende von einer veränderten
Anfrage nicht. Die konkrete Fehlerklasse wurde hier nicht protokolliert.
Eine Zeitüberschreitung ist deshalb nur eine mögliche Erklärung. Der
Release-Lauf und der separate Debug-Lauf bestanden diesen Test.
Fünf weitere isolierte Debug-Wiederholungen bestanden mit 100/100 Prüfungen.

**Nachmessung am 25.12.2026.** Bei einem weiteren Debug-Lauf mit
`nice -n 19` unter hoher Build-Last lieferten die Paare `(0, 0)` und
`(0, 1)` jeweils HTTP 503 mit `localshield_timeout`. Beide Male erhielt
der Mock **null Anfragen**. Die ursprünglich beobachteten drei Antworten
lassen sich mangels Fehlercode nicht rückwirkend zuordnen.

Eine separate Messkopie erfasste nur Stufe, Laufzeit, Wartezeit und
Fehlerstatus. Auf einem CPU-Kern bestanden ohne Konkurrenz alle 20 Prüfungen
in 0,58 s. Mit zwei konkurrierenden Prozessen auf demselben Kern und
gleichzeitigem Release-Build brachen die beiden Anfragen erneut vor dem
Versand ab. Das äußere Zwei-Sekunden-Limit griff nach 2.021 ms im
[HTTP-Worker](../../crates/localshield-proxy/src/http.rs#L78) und nach
2.137 ms im [MCP-Worker](../../crates/localshield-mcp/src/lib.rs#L201).
Die Stufenbezeichnungen `Parse` und `Detect` beziehen sich jeweils auf die
gesamte Aufbereitung der Anfrage. Die Worker beendeten ihre lokale Arbeit
später und konnten selbst keine Verbindung aufbauen. Die Zeitlimits
blieben unverändert. Bei fünf Wiederholungen mit `nice -n 19` während
des Release-Builds ohne zusätzliche Last auf einem festgelegten Kern
bestanden alle 100 Prüfungen.

```sh
cargo test --offline --locked -p localshield-cli --test code_safety -- labeled_contacts_keep_stricter_one_way_neighbors --nocapture
```

## English summary

The strict review found **117 deviations across 182 selected synthetic cases**.
With the default policy, 40 of 68 credential cases reached the loopback mock
unchanged on all eight request paths. Eight more blocked by default but left
the entire credential visible under one-way redaction. Investigate groups A–F
first, especially incorrect spans for parallel assignments and YAML metadata.
For PII, 39 of 60 cases missed the desired result. Of 54 harmless inputs, nine
were blocked and 21 UI labels were replaced as people. These are fixture counts.
General accuracy and regressions relative to previous versions were not measured.

Use the first two commands above with an individual fixture ID or `1` for all
goals. The default suite runs every case and flags deviations outside the
recorded TSV. Strict mode fails on all open cases, including known ones.
After a fix, keep the input and goal, remove its resolved TSV entry and rerun
strict mode. Debug and release produced identical strict reports. A separate
low-priority debug run under concurrent load returned three unexpected 503s
in an existing contact test. Five isolated repeats passed all 100 checks.
On 25 December a separate timing probe reproduced two request timeouts
under severe CPU contention. The outer HTTP and MCP worker deadlines fired
before either request reached the mock. The original three failures lack
the diagnostic data needed to classify them retrospectively. Five more
low-priority runs during a release build without extra processes pinned
to the same CPU passed all 100 checks.
