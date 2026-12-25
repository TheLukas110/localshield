# Gate 4 · Nachprüfung der AstraTest-Korrekturen

## Abnahme der Korrekturen am 25.12.2026

**Alle 40 Gegenproben bestehen.** Vor der Korrektur bestanden 17. Die
Messung umfasst 40 Dateiscans, 360 Prüfungen mit der Standard-Policy
und 243 mit einseitiger Maskierung. Alle 256 Zeitstempel-Logs erreichten
die lokale Gegenstelle unverändert. In der Git-Zeile waren Name und
E-Mail durch getrennte Platzhalter ersetzt. Die Audit-Ketten waren gültig,
die synthetischen Testmarker blieben aus Audit und Diagnosen heraus.

| Bereich | Geprüftes Verhalten |
|---|---|
| Zugangsdaten | URL-Passwörter mit führendem Dollarzeichen sind in JSON und Quelltext geschützt. Reine Shell-Verweise bleiben in den erkannten Aufrufen erhalten. Die Tests umfassen auch C#-Verbindungsstrings, beide JSON-Feldreihenfolgen, deutsche CSV-Kopfzeilen, CI, Container, YAML-Listen und Python-Sessions. |
| Formatargumente | Bei einfachen Rust- und Go-Aufrufen wird das tatsächliche Passwortargument ersetzt. Bei mehreren möglichen Quellen kann der gesamte Argumentbereich geschützt werden. Tests prüfen auch Kommentare, Formatangaben, Rückfallwerte und reine Variablen. |
| Strukturierte Logs | Der Proxy übergibt den Kontext eines einzelnen Skalars an den Detektor. Nur passende vollständige Zeit-, Größen- und Versionswerte erhalten die eng begrenzte Ausnahme. Nachbarfelder, Arrays, Zugangsdaten und IP-Adressen mit Port bleiben geschützt. |
| Kontakte | Eine Durchwahl wie `-2026` bleibt Teil der Telefonnummer. Die Git-Zeile liefert zwei Treffer. Symbolische oder formatierte URI-Hosts mit echter Domain (`$DB_PASSWORD@db.example.test`, `%s@svc.example.test`) werden von eigenständigen E-Mail-Adressen getrennt. Die getestete Workflow-Beschriftung und die Anrede an den Kundendienst bleiben unverändert. |

**Zusätzliche Abschlussprüfung.** Die [Regressionstests](../../crates/localshield-detector/tests/code_safety/astra.rs)
decken 28 Rust- und Go-Aufrufe jeweils mit Passwort und mit Variablenverweis
ab. Sie unterscheiden echte Zeilenkommentare von `//` in Zeichenketten
und Blockkommentaren. Hinzu kommen fünf YAML-Beispiele mit zitierten
Schlüsseln oder Befehlen und vier harmlose Kontrollen. Alle 65 Beispiele
bestanden über alle fünf Tore und vier Inhaltshinweise mit und ohne NER.
Auf den neun HTTP- und MCP-Wegen bestanden 585 Prüfungen mit der Standard-Policy
und 297 mit einseitiger Maskierung. Alle vier Audit-Ketten waren gültig.

Die bisherige Vergleichsmessung folgt weiter unten. Ihre Befunde und
Zeilenverweise beziehen sich auf den Stand **vor** dieser Korrektur.
Gate 4 vor Phase 3 bleibt bis zu unabhängigen Alltagstests offen.

### Weitere Prüfungen zum Nachvollziehen

Die [44 vorher ausgeklammerten IDs](../../testdata/astra/excluded.txt)
grenzen den [vereinbarten Umfang](../../AstraTest.md) gegenüber dem
unveränderten Archiv mit 619 Fällen ab. Der ungefilterte Aufruf von
`check.py` prüft weiterhin alle 619. Die folgenden Befehle setzen den
Release-Build aus [Reproduzieren](#reproduzieren) voraus.

```sh
set -e
ids=$(awk 'NR == FNR { excluded[$1] = 1; next }
           FNR > 1 && !($1 in excluded) { print $1 }' \
      testdata/astra/excluded.txt testdata/astra/observed.tsv)
test "$(printf '%s\n' "$ids" | wc -l)" -eq 575
python3 -B testdata/astra/check.py --cross-check $ids
python3 -B testdata/astra/matrix.py
python3 -B testdata/astra/syntax_matrix.py
python3 -B testdata/code-safety/replay.py
python3 -B testdata/code-safety/review_hints.py
```

Die [Syntaxprüfung](../../testdata/astra/syntax_matrix.py) kombiniert
2.592 Rust-/Go-Beispiele und 2.808 YAML-Beispiele. Sie prüft mit und ohne
NER jeweils die exakten Bytebereiche, den Typ und die Audit-Kette.
Eine zusätzliche Maskierung von `password #` bei `- --password # flag`
gilt als Fehler. Der Wert im folgenden Listeneintrag bleibt geschützt.
Vor der letzten YAML-Korrektur gab es schon ohne NER 432 Abweichungen.
Danach bestanden alle 10.800 Scans. Neun ergänzende YAML-Beispiele mit
Kommentaren und Raute im Wert bestanden außerdem 81 Standardprüfungen
und 54 Prüfungen mit einseitiger Maskierung über HTTP und MCP.

Bestanden haben 575/575 Astra-Fälle, 7.552/7.552 Zahlenproben und die
exakten 52 Fundstellen in 231 Dateien aus zehn lokalen Cargo-Paketen.
Die zusätzliche Prüfung der 182 früheren Fälle umfasst 7.280 Dateiscans
mit verifizierten Audit-Einträgen. Alle Tests liefen lokal auf der CPU.

**English update, 25 December 2026.** All 40 follow-up cases now pass,
up from 17. All 256 timestamped logs reached the loopback mock unchanged.
The Git author and email were masked separately. The fixes cover the
credential formats below, including the actual Rust and Go password
arguments, scalar context in JSON, phone extensions, distinct handling of
symbolic/formatted URI hosts versus standalone email addresses, and the two
label controls. The agreed 575 cases, 7,552 numeric checks, 52 expected sample
findings and 7,280 additional file scans passed. The 44 previously excluded
IDs remain outside the agreed set. The original findings below describe
the earlier build. Independent real-world feedback is still pending.

An additional 65 cases cover comments in Rust and Go calls, URLs in
preceding strings or block comments, variable references, quoted YAML keys
and commands, and benign controls. They passed across five gates and four
content hints with NER on and off. All 585 default and 297 one-way checks
across nine HTTP and MCP paths passed. All four audit chains were valid.

The separate `syntax_matrix.py` run checks exact byte spans, types and audit
records with and without NER for 2,592 Rust/Go examples and 2,808 YAML
examples. It rejects extra edits to YAML flags with trailing comments.
Before the final YAML fix, 432 cases failed with NER off. All 10,800
scans passed after the fix. Nine additional YAML controls passed 81
default and 54 one-way checks over HTTP and MCP.

## Ursprüngliche Nachprüfung

25.12.2026 · Vergleich von `006bd51` mit dem lokalen Arbeitsstand nach Gemini Neon · CPU und Loopback

**Die Freigabe sollte warten.** Der vereinbarte [AstraTest-Umfang](../../AstraTest.md) besteht vollständig. In acht zusätzlichen Beispielen gelangte das synthetische Passwort auf allen neun geprüften Wegen unverändert an die jeweilige Gegenstelle. Zwei dieser Beispiele funktionierten vor der Änderung. Die Untersuchung betrifft die Erkennung und die tatsächlich übertragenen Daten. Es gab keine Live-API-Aufrufe und keine Änderungen an der Produktivlogik.

## Was die Korrekturen leisten

- Alle 197 priorisierten Fälle und alle 378 früheren Kontrollen bestehen. Beim ungefilterten Lauf bestehen 577 von 619 Fällen. Die 42 verbleibenden Abweichungen liegen sämtlich in den 44 zuvor ausgeschlossenen Fällen. Sie zählen hier nicht als Befunde.
- Alle 7.552 Zeilen der Zahlenprobe sowie alle 52 erwarteten Fundstellen in 231 Dateien aus zehn lokalen Cargo-Paketen stimmen.
- Die neue [Gegenprobe](../../testdata/astra/recheck.py) enthält 40 gezielt ausgewählte Texte. 14 bestehen erstmals, drei bestehen in beiden Ständen, neun scheitern erstmals und 14 scheitern in beiden Ständen. Ein Fall zählt nur dann als bestanden, wenn alle zugehörigen Prüfungen stimmen. Mehrere Texte testen dieselbe Ursache. Daraus lässt sich keine Fehlerquote für den Alltag ableiten.

## Zuerst beheben

Die Tabelle nennt die Fall-IDs im Prüfskript. „Alle neun“ umfasst vier Eingaben als Text, drei HTTP-Tool-Ergebnisse sowie MCP-Argument und MCP-Rückgabe. Für MCP-Rückgaben ist der Empfänger der lokale Client. Die anderen acht Vergleiche prüfen den Request am lokalen Testserver.

| Befund | Messung und Gegenprobe | Ursache im Arbeitsstand |
|---|---|---|
| **Neu · festes URL-Passwort als Shell-Variable** | `url_json` und `url_literal` gehen mit führendem Dollarzeichen im Passwort bei einem lokalen DB-Host auf allen neun Wegen im Klartext durch. `url_compact` wird im Dateiscan erkannt, nach JSON-Dekodierung auf fünf Wegen übersehen. Bei `url_domain` wird der Wert als E-Mail behandelt und im getesteten Echo selbst unter `REDACT_ONEWAY` wiederhergestellt. Vorher bestanden alle vier Fälle. | [secrets.rs, Zeilen 182–195](../../crates/localshield-detector/src/secrets.rs#L182) lässt die Variablensyntax ohne nachgewiesenen Shell-Kontext zu. Das Ergebnis hängt sogar vom Leerzeichen nach dem JSON-Doppelpunkt ab. Die echte Shell-Referenz `shell_url` soll weiter funktionieren. |
| **C#-Verbindungsstring** | `cs_pwd` mit `var cs = "…;User Id=qa;Pwd=…;"` bleibt auf allen neun Wegen offen. Dieselbe Zeichenkette allein und die Schreibweise `Password` werden geschützt. | [binding.rs, Zeilen 95–109](../../crates/localshield-detector/src/secrets/assignment/binding.rs#L95) verwirft den Fund wegen `var` oder `const` vor dem String. |
| **JSON-Feldreihenfolge** | `json_pwd_last` und `json_pass_first` liefern Klartext im Dateiscan, in User- und System-Text, Dokument und textlichem Tool-Argument. Vertauscht man die Felder, bestehen beide Gegenproben. Geparste Tool-Ergebnisse und MCP schützen beide Reihenfolgen. | [structured.rs](../../crates/localshield-detector/src/secrets/assignment/structured.rs#L13) prüft nur vorangegangene Felder und erkennt das Elternobjekt nur beim ersten Feld. Der [Proxy](../../crates/localshield-proxy/src/request.rs#L624) sieht dagegen das ganze Objekt. |
| **Deutscher CSV-Export** | Bei `Benutzer;Passwort;Geändert` bleibt die komplette Passwortspalte in der Probe auf allen neun Wegen sichtbar. Allein der Wechsel zu `Geaendert` genügt für den Schutz. | [exports.rs](../../crates/localshield-detector/src/secrets/assignment/exports.rs#L159) verlangt für jede Spalte ASCII-Bezeichner. Eine unbeteiligte Spalte macht die gesamte Kopfzeile ungültig. |
| **Befehle in CI und Kubernetes** | `ci_login` mit `- run: docker login`, `docker_exec` mit `docker exec redis redis-cli` und `kube_list` mit mehrzeiligem `args` und `--password` liefern auf allen neun Wegen Klartext. Als Einzelbefehl bzw. Inline-Liste funktionieren die Kontrollen. | [command.rs](../../crates/localshield-detector/src/secrets/assignment/command.rs#L595) wählt das Programm anhand des ersten Wortes. [Argumentlisten](../../crates/localshield-detector/src/secrets/assignment/command.rs#L123) setzen eckige Klammern voraus. |
| **Python Requests** | `py_session` mit festem Passwort in `session.auth = (user, password)` bleibt auf allen neun Wegen offen. Das gleiche Wertepaar in `requests.get(…, auth=…)` wird geschützt. | [calls.rs](../../crates/localshield-detector/src/secrets/assignment/calls.rs#L58) erkennt das Schlüsselwortargument, übersieht die Zuweisung an die Session. |
| **Falsche Stelle maskiert** | Bei `rust_arg` und `go_arg` sperrt das Standardprofil. Unter `REDACT_ONEWAY` wird die Formatvorlage ersetzt und das separat übergebene Passwort bleibt auf allen neun Wegen sichtbar. `go_ref` mit ausschließlich Variablen wird seit der Änderung fälschlich komplett gesperrt. | [Rust](../../crates/localshield-detector/src/secrets/assignment.rs#L26) reduziert die Argumentauflösung auf einen Wahrheitswert. [Go](../../crates/localshield-detector/src/secrets.rs#L276) behandelt die Vorlage wie einen fertigen Verbindungsstring. Die sensible Spanne muss das zugehörige Literal einschließen. |

## Weitere reproduzierbare Auswirkungen

| Bereich | Ergebnis |
|---|---|
| **Neue Fehlblockaden in der Shell** | `pg_ref` und `redis_ref` lesen ausschließlich Umgebungsvariablen, etwa `PGPASSWORD="$DB_PASSWORD" psql -U qa`. Alle neun Prüfwege liefern 422 `blocked`. Die neuen [Feldnamen](../../crates/localshield-detector/src/secrets/assignment/binding.rs#L53) greifen auch bei diesen Kommandos. Die [Ausnahme für Shell-Referenzen](../../crates/localshield-detector/src/secrets/assignment/command.rs#L395) greift ohne Skriptkopf hier nicht. Beide Kontrollen mit Literal müssen weiter sperren. |
| **Gültige JSON-Logs blockieren** | `log` und `size` sind im Scan sauber. Drei HTTP-Tool-Ergebnisse und beide MCP-Wege liefern 422 `malformed_payload`. `version` wird auf diesen fünf Wegen verändert. Der [Proxy](../../crates/localshield-proxy/src/request.rs#L693) prüft Zahlen isoliert, der [Zahlenfilter](../../crates/localshield-detector/src/numbers/bindings.rs#L317) braucht den Feldnamen. Zusätzlich wurden die 128 Sekunden- und 128 Millisekundenwerte aus [matrix.py](../../testdata/astra/matrix.py) einzeln unter `timestamp` als Responses-Tool-Ergebnis gesendet. Je acht wurden in beiden Ständen abgelehnt. Schon eine betroffene Zeile blockierte auch die geprüfte zweizeilige JSONL-Ausgabe. |
| **Telefonnummer unvollständig** | Neu bleibt bei `phone_2026` die Durchwahl `-2026` auf allen neun Wegen sichtbar. Die gleich formatierte Kontrolle mit `-3026` besteht. [column_break](../../crates/localshield-detector/src/numbers.rs#L217) wertet die Durchwahl selbst nach Bindestrich als separates Jahr. |
| **Git-Autor bleibt sichtbar** | `author` mit dem Namen allein besteht jetzt. Bei der zusätzlich geprüften Git-Zeile mit `Author: Name <E-Mail>` blieb der Name im Responses-Tool-Ergebnis in beiden Ständen sichtbar. Nur die E-Mail wurde ersetzt. Die [Felderkennung](../../crates/localshield-detector/src/ner/values.rs#L417) muss den Abschluss des Namens vor der Mailadresse berücksichtigen. |
| **Geringere Priorität** | `workflow` markiert „Checkout Repository“ trotz direkt folgendem `uses:` weiterhin als Person. `support` markiert „Customer Support“ nach „Please contact“ neuerdings als Person. Beides verändert den Text ohne Sperre. |

## Reproduzieren

```sh
cargo build --offline --locked --release -p localshield-cli
python3 -B testdata/astra/recheck.py
```

Der [Zusatztest](../../testdata/astra/recheck.py) endet bei offenen Abweichungen mit Exit 1. Er verwendet ausschließlich synthetische Werte, getrennte temporäre Verzeichnisse und lokale HTTP-/MCP-Gegenstellen. Je Stand prüft er 40 Dateien, 360 Anfragen im Standardprofil, 243 Anfragen unter `REDACT_ONEWAY`, eine Git-Zeile und 256 JSON-Logs. Er prüft auch die Audit-Ketten und sucht in Diagnosen und Audit nach den Testmarkern. `raw` bezeichnet einen unveränderten Wert, `visible` einen trotz anderer Ersetzung sichtbaren Wert, `partial` einen unvollständigen Treffer und `restored` die Wiederherstellung im Echo. Die Ausgabe mit dem Präfix `ow_` betrifft nur die optionale einseitige Maskierung.

## English summary

The agreed 575 Astra cases, 7,552 numeric checks and 52 expected sample findings passed. Of 40 targeted follow-up fixtures, 14 improved, nine regressed, 14 still failed and three passed both builds. These counts describe the selected cases only. Prioritize literal URL passwords, C# connection strings, JSON field order, localized CSV headers, embedded commands and Python session credentials. In one-way mode, formatted database URLs can leave the actual password argument visible. The additional Responses tests reproduced 16 false rejections in 256 timestamped logs and a visible author name next to a masked email. Run the offline command above to verify fixes. Exit 1 means discrepancies remain.
