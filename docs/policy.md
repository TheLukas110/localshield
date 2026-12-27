# Projekt- und Mandanten-Policies / Project and tenant policies

## Deutsch

`localshield start`, `mcp-wrap` und `mcp-proxy` laden beim Start die globale Datei
`~/.config/localshield/policy.toml` (alternativ `$XDG_CONFIG_HOME/localshield/policy.toml`,
unter Windows mit `USERPROFILE` als Home-Fallback). Anschließend suchen sie vom aktuellen
Arbeitsverzeichnis aufwärts nach der nächsten `.localshield.toml`.
`localshield scan <path>` sucht vom Zielverzeichnis beziehungsweise vom Elternverzeichnis
der Zieldatei aus. Beide Dateien sind optional. Fehler beim Lesen oder Validieren führen
zu Exit-Code 2, bevor ein Proxy-Listener geöffnet wird. Änderungen werden beim nächsten
Start beziehungsweise Scan geladen.

Die Presets `dev-strict` (Standard), `dach-kmu-dsgvo` und `kanzlei-203-stgb` sind eingebaut.
Ein in der Projektdatei gewähltes Preset überschreibt das globale Preset. Ein explizites
`--preset` überschreibt die Preset-Auswahl beider Dateien. Die konkreten Policy-Regeln
überschreiben anschließend die Preset-Defaults. Projektregeln überschreiben bei gleichem
Schlüssel globale Regeln. Tabellen werden rekursiv zusammengeführt, einzelne Werte und
Listen unter `[policy]` werden ersetzt. Die beiden `dictionary`-Listen werden vereinigt.

Preset-Vergleich (BS-23, Stand der Implementierung):

| Preset | Secrets | DACH/EU-PII | Kreditkarten | NER-Konfidenzschwelle |
|---|---|---|---|---|
| `dev-strict` (Standard) | `BLOCK` | `REDACT_REVERSIBLE` | `REDACT_REVERSIBLE` | unverändert (Default 5800 bp Prosa / 8000 bp Code) |
| `dach-kmu-dsgvo` | `BLOCK` | `REDACT_REVERSIBLE` | `REDACT_REVERSIBLE` | unverändert — derzeit identische Regeln wie `dev-strict` |
| `kanzlei-203-stgb` | `BLOCK` | `REDACT_REVERSIBLE` | `BLOCK` | unverändert — `min_ner_confidence_bp` wird nicht abgesenkt |

Kein Preset senkt die NER-Konfidenzschwelle ab oder überspringt ein Daten-Tor;
`kanzlei-203-stgb` hebt zusätzlich Kreditkarten auf `BLOCK`. Die Zeilen der Tabelle
sind durch einen Regressionstest in `crates/localshield-vault/src/policy.rs` fixiert.

**Synthetisches Beispiel** für die globale `policy.toml`

```toml
preset = "dach-kmu-dsgvo"
dictionary = ["SynthBeispielfirma GmbH", "SynthCodename Atlas"]

[policy.entity_actions]
EMAIL = "REDACT_ONEWAY"

[policy.gate_entity_actions.system_prompt]
IBAN = "BLOCK"
```

Projektlokale `.localshield.toml`

```toml
dictionary = ["SynthProjekt Orion", "SynthMandant Nord"]

[policy.entity_actions]
EMAIL = "REDACT_REVERSIBLE"
```

Alle vier Wörterbucheinträge werden exakt, UTF-8- und groß-/kleinschreibungssensitiv
als Teilstrings in allen fünf Daten-Toren gesucht, einschließlich Code und Tool-Antworten.
Jeder Treffer wird standardmäßig als `<KUNDE_N>` pseudonymisiert. Der Session-Vault
verwendet wiederkehrende Werte konsistent. Die deterministischen Secret- und DACH-Detektoren
haben Vorrang. Überlappungen, bei denen ein geschützter Wörterbuchwert nur teilweise
ersetzt würde, blockieren den HTTP-Request (`503`). `scan` meldet die einzelnen Treffer
und ihre Policy-Aktionen. Wörterbucheinträge werden auch in angezeigten Dateipfaden maskiert.

`[policy]` unterstützt `default_secret_action`, `default_pii_action`, `entity_actions`,
`gate_entity_actions`, `rule_actions`, `allowlist_private_ips`, `allowlist_tech_terms`,
`tech_terms`, `allowlist_values`, `allow_secret_allowlisting`, `min_ner_confidence_bp`.
Entity-Schlüssel sind die Platzhalter-Typen (`KUNDE`, `EMAIL`, `IBAN`, `API_KEY` usw.).
Aktionen sind `BLOCK`, `REDACT_REVERSIBLE`, `REDACT_ONEWAY`, `ALLOW`. Die Policy-Engine
wertet Regel-ID vor Tor/Entity vor Entity vor Kategorie-Default aus und berücksichtigt
ihre expliziten Allowlists. Wörterbucheinträge haben die Regel-ID `dictionary.customer`.
Es gibt keinen Schalter zum Überspringen eines Daten-Tores.

### Zugangsdaten, Platzhalter, Vorlagen und SSH-/Zahlenkontext

Stufe 1 prüft auch Werte in Mehrfachzuweisungen, Array-Destrukturierungen,
benannten JSON-Paaren, YAML-Skalaren, einfachen Markup- und Kommandozeilen
(u. a. Argument-Arrays `["--password", "..."]`, `curl --oauth2-bearer`,
`redis-cli`, `mysql -p...`, `docker login -p`), positionalen Auth-Konstruktoren
(`auth=("...", "...")`, `NetworkCredential`) sowie SQL- und CSV-/TSV-Exporten
mit benannten Spalten.

Ein führendes `$` im URL-Passwort bleibt in JSON und gewöhnlichen
Zeichenketten geschützt. Bei erkannten Shell-Aufrufen wie
`psql "postgres://qa:$DB_PASSWORD@db/app"` gilt eine vollständige
Variablenreferenz als Quellcode. In einfachen Shell-Anführungszeichen
bleibt der Wert wörtlich. Für `PGPASSWORD` und `REDISCLI_AUTH` wird auch
das nachfolgende Programm geprüft. Bei einfachen Rust- und Go-Formatierungen
schützt die einseitige Maskierung das Passwortargument auch bei Kommentaren
um die Vorlage oder am Namen des Arguments. Bei gemischten Vorlagen kann
sie einen größeren Teil des Aufrufs ersetzen.

Die Kurzformen `pass` und `pwd` in JSON gelten unter `auth`,
`authentication`, `credential` oder `credentials` sowie neben einem
direkten Feld `user`, `username` oder `login` als Passwort. Die Reihenfolge
der Felder spielt keine Rolle. Weitere geprüfte Formen sind
C#-Verbindungszeichenketten, lokalisierte CSV-Kopfzeilen, `session.auth`,
CI-Schritte mit `run:`, `docker exec` und mehrzeilige YAML-Argumentlisten.
Die YAML-Schlüssel `args`, `command` und `run` dürfen in einfachen oder
doppelten Anführungszeichen stehen. Bei einem Listeneintrag wie
`- --password # Hinweis` steht das Passwort im nächsten Eintrag derselben
Liste. Ein `#` innerhalb des Passworts bleibt geschützt. Eigene Zuweisungen
im Kommentar werden weiterhin geprüft.

Für bewusst mehrdeutige Dokumentations- und Vorlagenmuster gilt verbindlich:
- **Masken & Platzhalter:** Einheitliche Maskierungen aus mindestens vier Sternen
  (`****`, `********`) bzw. Punkten (`••••`), gültige ADR-003-Platzhalter
  (`<ENV_SECRET_7>`, `<API_KEY_1>`) in Rohtext und JSON sowie dokumentierte
  Authorization-Platzhalter (`Authorization: Bearer <access_token>`) werden nicht
  als echte Zugangsdaten gesperrt. Gemischte Werte (`****abc`), kurze Sterne (`***`)
  oder Literale wie `<Fake72!>` bleiben gesperrt.
- **Vorlagen mit reinen Formatierungsfiltern:** Vollständige Helm-/Jinja-/Vault-Referenzen
  in isolierten YAML-Feldern (`{{ .Values.password | quote }}`,
  `"{{ vault_service_password | trim }}"`) mit ausschließlich argumentfreien
  Formatierungsfiltern gelten als Vorlage. Jeder Filter mit Argumenten oder
  Rückfallwert (`default "..."`), jede Konkatenation (`{{ ... }}-literal`) und
  jeder JSON-Rohwert bleiben gesperrt. Der Scanner wertet keine Vorlagen oder
  Programme aus.
- **SSH-/Git-Ziele:** Syntaktisch eindeutige Remote-Ziele (`ssh://user@host/...`,
  `git@host:org/repo.git`, `ssh -p 2222 user@host`) gelten nicht als E-Mail-Adresse.
  Sollen bestimmte SSH-Benutzernamen dennoch pseudonymisiert werden, können sie
  über `dictionary` geschützt werden.
- **Nackte Zahlen mit eindeutigem Variablenkontext:** Unformatierte Ziffernblöcke,
  die unter expliziten Zeitstempel-Variablen (`timestamp`, `epoch`, `created_at` usw.)
  im Unix-Sekunden-, Millisekunden- oder Mikrosekundenbereich liegen oder unter expliziten Größen-/Kapazitätsnamen
  (`size`, `buffer_size`, `capacity` usw.) eine exakte Zweierpotenz bilden, werden nicht
  als zufällige AT-SVNR- oder Luhn-Prüfziffernkollision gewertet. Formatierte Nummern
  und unbenannte/fachfremde Konstanten bleiben geschützt. In geparstem JSON
  gilt diese Regel nur für die unmittelbar zugeordnete ganze Zahl. Eine
  vierteilige Versionsangabe wie `"assemblyVersion":"4.2.3.0"` wird dort
  nur als ganzer Zeichenkettenwert von der IP-Erkennung ausgenommen.
  Ein Port, ein Netzpräfix oder ein Wert in einer Liste fällt nicht darunter.
  [Prüfumfang und Grenzen](../Astra6.3Report.md)

### Lokale Namenserkennung

Stufe 2 läuft standardmäßig offline auf der CPU. Sie erkennt Personen (`PERSON`,
`ner.person`), Firmen (`KUNDE`, `ner.organization`) und Postanschriften (`ADRESSE`,
`ner.location`). Wenn eine Überlappung einen Teil eines zu schützenden NER-Treffers
offenlassen würde, blockiert die Pipeline die Weiterleitung mit HTTP 503.

```toml
[ner]
enabled = true
code_awareness = true
max_seq_len = 192

[policy]
min_ner_confidence_bp = 5800
```

`max_seq_len` begrenzt das Fenster pro Inferenz auf 16 bis 1024 Tokens. Mit
`code_awareness` schont der Filter Bezeichner, Syntax, UI-/Workflow-Beschriftungen
und bekannte Technikbegriffe. Er prüft Kommentare, Inline-Code und Zeichenketten
mit mindestens 8000 Basispunkten Konfidenz. Ergänzend zum gebündelten ONNX-Modell
berücksichtigt Stufe 2 explizite Kontakt- und Autorenfelder (z. B. `Kontakt`,
`fullName`, `contactName`, `billing_name`, `customer_name`, `Mitarbeiterin`,
`Author`, `Co-authored-by`, auch in XML/SQL/CSV sowie `Nachname, Vorname` und
Kleinschreibung unter expliziten Kontakt-Labels), gezielte DE/EN-Satzkontexte
(`Ich heiße`, `My name is`, `Der Name lautet`, `Frau`/`Herr`, `Please contact`,
`Signed by`, Grußformel-Folgezeilen), Firmen mit Rechtsform (inkl. `GesmbH`,
`Sàrl`, `UG (haftungsbeschränkt)`, `Limited`) sowie Straßen mit Hausnummer und
DACH-PLZ-Fortsetzung (`D-`, `A-`, `CH-`). Diese strukturellen Regeln verwenden
einen festen Wert von 8000 Basispunkten. Eine höhere Schwelle in
`min_ner_confidence_bp` erfordert einen entsprechend sicheren Modelltreffer.
`--no-ner` deaktiviert auch diese ergänzende Erkennung. Unbekannte Personennamen
ohne jedes strukturelle Signal im völlig freien Fließtext bleiben durch das
kompakte gebündelte ONNX-Modell begrenzt (ADR-004); für mandantenspezifische
Namen steht zusätzlich `dictionary` bereit. [Beispiele und Tests](../testdata/code-safety/README.md)

`[policy].tech_terms` ersetzt bei aktiver Technik-Allowlist die mitgelieferte Liste.
`allowlist_tech_terms = false` schaltet diese Liste aus.

Bei `start`, `scan`, `mcp-wrap` und `mcp-proxy` überspringt `--no-ner` das Laden
des Modells. Stufe 1 und Wörterbuch bleiben aktiv. `--ner` überschreibt
`enabled = false`. Die gemeinsame Angabe von `--ner-model`, `--ner-tokenizer`
und `--ner-sha256` aktiviert ein eigenes Modell. Alternativ setzt man in derselben
`[ner]`-Tabelle `model_path`, `tokenizer_path` und `expected_sha256` (64 Hex-Zeichen).
Relative Pfade in TOML beziehen sich auf das Verzeichnis der jeweiligen Datei.

Der SHA-256-Wert gilt für die ONNX-Datei. Beim mitgelieferten Modell prüft
localshield zusätzlich die Prüfsumme des Tokenizers. Eigene Tokenizer werden
strukturell geprüft. Schütze sie und die Konfiguration vor Änderungen durch Dritte.
Bei einem Ladefehler endet der Befehl mit Exit-Code 2 vor dem Öffnen des Listeners
oder Starten des MCP-Kindprozesses. `localshield doctor` prüft das mitgelieferte Modell.
[Modellformat, Offline-Build, Messwerte und Grenzen](benchmarks/P2.2-cpu-ner.md)

### Schutz der Konfiguration

Die Dateien sind lokale Vertrauenskonfiguration und können Klartext-Mandantennamen enthalten.
Schütze sie mit Dateirechten und halte sie außerhalb gemeinsam genutzter Repositories.
`.localshield.toml` ist für neue Dateien in `.gitignore` eingetragen. Pro Datei sind maximal
2 MiB erlaubt, das zusammengeführte Wörterbuch akzeptiert bis zu 10.000 Einträge mit jeweils
höchstens 4096 UTF-8-Bytes und insgesamt 1 MiB. Leere/Leerraum-Einträge sind ungültig.
Über 8192 Treffer pro Textfragment oder übermäßige Match-Überlappungen werden fail-closed
behandelt. Diese technische Pseudonymisierungsmaßnahme ersetzt keinen AVV.

## English

`localshield start`, `mcp-wrap` and `mcp-proxy` load the global `~/.config/localshield/policy.toml` (or
`$XDG_CONFIG_HOME/localshield/policy.toml`, with `USERPROFILE` as a Windows home fallback),
then find the nearest `.localshield.toml` by walking up from the working directory.
`localshield scan <path>` starts that search at the target directory or file's parent.
Both files are optional. Read or validation errors cause exit code 2 before the proxy
binds. Changes take effect at the next start or scan.

The built-in presets are `dev-strict` (default), `dach-kmu-dsgvo` and `kanzlei-203-stgb`.
Preset selection precedence is CLI `--preset`, project, global, default. The `[policy]`
rules in the examples above overlay the selected preset. Project rules override matching
global keys, tables merge recursively, scalar and array values replace earlier values.
The two `dictionary` arrays are additive.

Preset comparison (BS-23, as implemented):

| Preset | Secrets | DACH/EU PII | Credit cards | NER confidence threshold |
|---|---|---|---|---|
| `dev-strict` (default) | `BLOCK` | `REDACT_REVERSIBLE` | `REDACT_REVERSIBLE` | unchanged (defaults: 5800 bp prose / 8000 bp code) |
| `dach-kmu-dsgvo` | `BLOCK` | `REDACT_REVERSIBLE` | `REDACT_REVERSIBLE` | unchanged — currently identical rules to `dev-strict` |
| `kanzlei-203-stgb` | `BLOCK` | `REDACT_REVERSIBLE` | `BLOCK` | unchanged — `min_ner_confidence_bp` is not lowered |

No preset lowers the NER confidence threshold or skips a data gate;
`kanzlei-203-stgb` additionally escalates credit cards to `BLOCK`. The table rows
are pinned by a regression test in `crates/localshield-vault/src/policy.rs`.

Dictionary terms are exact case-sensitive UTF-8 substring matches across all five gates.
The default action replaces them with session-consistent `<KUNDE_N>` placeholders.
Deterministic secret and DACH patterns have priority. Partial overlaps that would leave
protected dictionary bytes exposed fail closed with HTTP 503. `scan` reports individual
findings and their policy actions. Dictionary terms are also masked in displayed file paths. Dictionary findings use the `dictionary.customer`
rule ID. The `[policy]` keys and action names are listed in the German section above.
No gate can be disabled through the configuration.

### Credentials, placeholders, templates, and SSH/numeric context

Stage 1 also checks values in parallel assignments, array destructuring,
named JSON pairs, YAML scalars, simple markup and command lines (including
argument arrays `["--password", "..."]`, `curl --oauth2-bearer`, `redis-cli`,
`mysql -p...`, `docker login -p`), positional auth constructors
(`auth=("...", "...")`, `NetworkCredential`), and SQL and CSV/TSV exports
with explicit columns.

A leading `$` in a URL password remains protected in JSON and ordinary
string literals. In recognized shell commands such as
`psql "postgres://qa:$DB_PASSWORD@db/app"`, a complete variable reference
is treated as source code. Single-quoted shell values stay literal. For
`PGPASSWORD` and `REDISCLI_AUTH`, the following executable also matters.
For simple Rust and Go format calls, one-way redaction covers the password
argument even when comments surround the template or follow an argument
name. A mixed template can cause a larger part of the call to be masked.

In JSON, `pass` and `pwd` are password fields inside `auth`,
`authentication`, `credential` or `credentials` objects or alongside a
direct `user`, `username` or `login` field, in any order. Additional
checked forms include C# connection strings, localized CSV headers,
`session.auth`, CI `run:` steps, `docker exec` and multiline YAML argument lists.
The YAML keys `args`, `command` and `run` can be enclosed in single or double quotes.
For a list item such as `- --password # hint`, the next sibling holds the
password. A `#` within the password stays protected. The detector still
checks separate assignments in the comment.

For deliberately ambiguous documentation and template patterns, the policy is:
- **Masks & placeholders:** Uniform masks of at least four asterisks (`****`,
  `********`) or bullets (`••••`), valid ADR-003 placeholders (`<ENV_SECRET_7>`,
  `<API_KEY_1>`) in both raw text and JSON, and documented Authorization
  placeholders (`Authorization: Bearer <access_token>`) are not blocked as live
  credentials. Mixed strings (`****abc`), shorter runs (`***`), and literals
  such as `<Fake72!>` remain blocked.
- **Templates with pure formatting filters:** Complete Helm/Jinja/Vault template
  references in isolated YAML fields (`{{ .Values.password | quote }}`,
  `"{{ vault_service_password | trim }}"`) with zero-argument formatting filters
  only are treated as templates. Any filter with arguments or fallbacks
  (`default "..."`), any concatenation (`{{ ... }}-literal`), and JSON string
  literals remain blocked. The scanner never evaluates templates or programs.
- **SSH/Git targets:** Syntactically unambiguous remote targets
  (`ssh://user@host/...`, `git@host:org/repo.git`, `ssh -p 2222 user@host`) are
  excluded from email detection. Projects that want specific SSH usernames
  redacted can add them to `dictionary`.
- **Bare numbers with explicit variable context:** Unformatted digit runs bound
  to explicit timestamp variables (`timestamp`, `epoch`, `created_at`, etc.) in
  Unix seconds, milliseconds or microseconds ranges, or exact powers of two bound to explicit
  size/capacity names (`size`, `buffer_size`, `capacity`, etc.), are excluded
  from incidental AT-SVNR or Luhn checksum collisions. Formatted identifiers and
  unlabeled/unrelated constants remain protected. In parsed JSON the rule
  applies only to the integer directly bound to the field. A four-part
  version such as `"assemblyVersion":"4.2.3.0"` is excluded from IP detection
  only as an entire string value. A port, a network prefix or an element of
  an array does not qualify.
  [Coverage and limitations](../Astra6.3Report.md#english-summary)

### Local named entity recognition

Stage 2 runs offline on the CPU by default. It detects people (`PERSON`, `ner.person`),
companies (`KUNDE`, `ner.organization`) and postal addresses (`ADRESSE`, `ner.location`).
If an overlap would leave part of a protected NER finding exposed, the pipeline
blocks forwarding with HTTP 503.

The TOML example above shows the defaults. `[ner].max_seq_len` allows 16 to 1024
tokens per inference window. With `code_awareness` enabled, the filter protects
identifiers, syntax, UI/workflow labels and known technical terms. It scans
comments, inline code and string literals with a confidence threshold of at
least 8000 basis points. Alongside the bundled ONNX model, Stage 2 recognizes
explicit contact/author fields (such as `Kontakt`, `fullName`, `contactName`,
`billing_name`, `customer_name`, `Mitarbeiterin`, `Author`, `Co-authored-by`,
including XML/SQL/CSV formats and `Last, First` or lowercase names under explicit
contact labels), targeted DE/EN sentence cues (`Ich heiße`, `My name is`,
`Der Name lautet`, `Frau`/`Herr`, `Please contact`, `Signed by`, closing-signoff
follow-up lines), companies with legal suffixes (including `GesmbH`, `Sàrl`,
`UG (haftungsbeschränkt)`, `Limited`), and streets with house numbers and DACH
postcode continuations (`D-`, `A-`, `CH-`). These structural rules use a fixed
score of 8000 basis points. Raising `min_ner_confidence_bp` above 8000 requires
a model finding that meets the higher threshold. `--no-ner` also disables this
additional recognition. Arbitrary unseen personal names in unlabelled free prose
without structural cues remain bounded by the compact bundled ONNX model
(ADR-004); tenant-specific names can additionally be protected via `dictionary`.
[Examples and tests](../testdata/code-safety/README.md)

`[policy].tech_terms`
replaces the built-in list when enabled. `allowlist_tech_terms = false` disables the list.

For `start`, `scan`, `mcp-wrap` and `mcp-proxy`, `--no-ner` skips model loading.
Stage 1 and dictionary matching remain active. `--ner` overrides `enabled = false`.
Passing `--ner-model`, `--ner-tokenizer` and `--ner-sha256` together enables a custom
model. Alternatively, set `model_path`, `tokenizer_path` and `expected_sha256`
(64 hex digits) in a single `[ner]` table. Relative paths in TOML resolve from
the directory containing that file.

The SHA-256 digest covers the ONNX file. For the bundled model, localshield also
verifies the tokenizer digest. Custom tokenizers undergo structural validation.
Protect them and the configuration against unauthorized changes. Load errors cause
exit code 2 before binding a listener or starting the MCP child process.
`localshield doctor` checks the bundled model.
[Model format, offline build, measurements and limitations](benchmarks/P2.2-cpu-ner.md)

### Protecting the configuration

Policy files are trusted local configuration and may contain confidential customer names.
Restrict file access and keep them out of shared repositories. Newly created
`.localshield.toml` files are ignored by Git. Each file has a 2 MiB limit. Combined
dictionaries allow at most 10,000 entries, 4096 UTF-8 bytes per entry and 1 MiB total.
Empty and whitespace-only entries are invalid. More than 8192 matches per text fragment
or excessive overlapping matches fail closed. Pseudonymization is a technical data
minimization measure and does not replace a data processing agreement.
