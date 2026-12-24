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

### Zugangsdaten in Ausschnitten

Stufe 1 prüft auch Werte in Mehrfachzuweisungen, benannten JSON-Paaren,
YAML-Skalaren, einfachen Markup- und Kommandozeilen sowie SQL- und CSV-Exporten
mit benannten Spalten. Eine vollständig zitierte Referenz wie
`"{{ vault_db_password }}"` in einem einzelnen YAML-Feld gilt als Vorlage.
In reinem YAML könnte sie ein wörtlicher Wert sein. Ein fester Zusatz
oder Rückfallwert wird weiterhin geprüft. Der Scanner wertet keine Vorlagen
oder Programme aus. [Prüfumfang und Grenzen](../Astra6.3Report.md)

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
`code_awareness` schont der Filter Bezeichner, Syntax und bekannte Technikbegriffe.
Er prüft Kommentare und Zeichenketten mit mindestens 8000 Basispunkten Konfidenz.
Für kurze Werte berücksichtigt er zusätzlich die Feldstruktur. Ein ausdrückliches
Kontaktfeld mit passendem Namen, eine Firma mit Rechtsform oder eine Straße mit
Hausnummer können dadurch auch ohne vollständige Modellvorhersage erkannt werden.
Diese Regel verwendet einen festen Wert von 8000 Basispunkten. Er gibt die
Regelbewertung an. Eine höhere Schwelle in `min_ner_confidence_bp` erfordert
einen entsprechend sicheren Modelltreffer. `--no-ner` deaktiviert auch diese
ergänzende Erkennung. [Beispiele und Tests](../testdata/code-safety/README.md)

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

Dictionary terms are exact case-sensitive UTF-8 substring matches across all five gates.
The default action replaces them with session-consistent `<KUNDE_N>` placeholders.
Deterministic secret and DACH patterns have priority. Partial overlaps that would leave
protected dictionary bytes exposed fail closed with HTTP 503. `scan` reports individual
findings and their policy actions. Dictionary terms are also masked in displayed file paths. Dictionary findings use the `dictionary.customer`
rule ID. The `[policy]` keys and action names are listed in the German section above.
No gate can be disabled through the configuration.

### Credentials in snippets

Stage 1 also checks values in parallel assignments, named JSON pairs,
YAML scalars, simple markup and command lines, and SQL and CSV exports
with explicit columns. It treats a complete quoted reference such as
`"{{ vault_db_password }}"` in an isolated YAML field as a template.
Plain YAML may treat it as a literal. Static additions and fallback values
are still checked. The scanner never evaluates templates or programs.
[Coverage and limitations](../Astra6.3Report.md#english-summary)

### Local named entity recognition

Stage 2 runs offline on the CPU by default. It detects people (`PERSON`, `ner.person`),
companies (`KUNDE`, `ner.organization`) and postal addresses (`ADRESSE`, `ner.location`).
If an overlap would leave part of a protected NER finding exposed, the pipeline
blocks forwarding with HTTP 503.

The TOML example above shows the defaults. `[ner].max_seq_len` allows 16 to 1024
tokens per inference window. With `code_awareness` enabled, the filter protects
identifiers, syntax and known technical terms. It scans comments and string literals
with a confidence threshold of at least 8000 basis points. For short values,
an explicit contact label and a matching name, a company with a legal suffix
or a street with a house number can also trigger a finding independently of
a full model prediction. This rule uses a fixed score of 8000 basis points.
Raising `min_ner_confidence_bp` above 8000 requires a model finding that meets
the higher threshold. `--no-ner` also disables this additional recognition.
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
