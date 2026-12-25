# AstraTest · Bereinigtes Fehler-Backlog (Klasse 1 & Klasse 2)

25.12.2026 · Basis: Stand `006bd51` · [Rohdaten](testdata/astra/observed.tsv) · [Zahlenprobe](testdata/astra/matrix.tsv) · [Fixtures](testdata/astra/fixtures.py)

Dieses Dokument ist die bereinigte Arbeitsgrundlage für Korrekturen aus dem AstraTest-Lauf. **44 Scope-Creep- und Edge-Case-Fälle wurden gestrichen** (z. B. Pretty-Printed JWT-Header, Zero-Width-Spaces/Zeilenumbrüche mitten in Nummern, IP-Literal-Mails, exotische Export-/SQL-/Shell-Dialekte, generische Cookies, `Jr.`-Punkt, US-Adressen, neue Anbieterpräfixe und die gewollte MCP-Binärsperre `lex_img`). Die unveränderten Rohmesswerte bleiben in `testdata/astra/observed.tsv` und `matrix.tsv` archiviert.

**Verbleibender Umfang:** **197 Fälle**, aufgeteilt in zwei klar getrennte Arbeitspakete:
- **Klasse 1 (135 Fälle + 512 Matrix-Zeilen):** Echte Invarianten-Brüche, Sicherheits-/DACH-Moat-Bugs und schwere Coding-Alltags-Fehlalarme — **sofort beheben**.
- **Klasse 2 (62 Fälle + 19 Matrix-Zeilen):** Kontextabhängige Fälle, objektive Grenzen des gebündelten 189-KB-CPU-NER-Modells (ADR-004) sowie bewusste Policy-Entscheidungen — **nur nach expliziter Architektur-/Policy-Freigabe bearbeiten**.

---

## Arbeitsanweisung für Agenten

- Bei Auftrag **„Fixe Klasse 1“** ausschließlich die Abschnitte unter **Klasse 1** bearbeiten.
- Bei Auftrag **„Fixe Klasse 2“** zuerst die offenen Architektur-/Policy-Entscheidungen (ADR-004, Masken/Platzhalter/SSH) mit dem Projektverantwortlichen abstimmen oder gemäß erteilter Vorgabe umsetzen.
- **Regressionstest-first:** Vor jedem Fix den betroffenen Fall samt zugehöriger Gegenprobe aus [fixtures.py](testdata/astra/fixtures.py) in [crates/localshield-detector/tests/code_safety/](crates/localshield-detector/tests/code_safety/) bzw. [crates/localshield-cli/tests/code_safety/](crates/localshield-cli/tests/code_safety/) übernehmen.
- **Verifikation:** Alle 182 früheren [Astra-6.3-Fälle](Astra6.3Report.md) und alle bestehenden Workspace-Tests müssen grün bleiben. Da `check.py` ohne Argumente auch gestrichene Scope-Creep-IDs prüft, die behobenen IDs gezielt übergeben:

```sh
cargo build --offline --locked --release -p localshield-cli
python3 -B testdata/astra/check.py <ID_1> <ID_2> ...
python3 -B testdata/astra/matrix.py idnr_space svnr_space ahv_space pan_space

export CARGO_NET_OFFLINE=true
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
LOCALSHIELD_QA_STRICT=1 cargo test --workspace
LOCALSHIELD_QA_STRICT=1 cargo test --workspace --release --offline --locked
```

---

## Klasse 1 · Echte Invarianten-Brüche & Kern-Bugs (135 Fälle)

### 1.1 Apostroph in URLs degradiert Secrets zu reversibler PII oder leakt Klartext (5 Fälle · P0)

- **IDs:** `raw_quote_db`, `raw_quote_local`, `raw_user_pass`, `raw_quote_mysql`, `raw_quote_py`
- **Problem:** Ein Apostroph (`'`) im Passwort beendet den Authority-Teil vor `@`. Bei `localhost` erfolgt gar kein Treffer (Klartext auf allen 9 Wegen); bei Hosts mit Domain-Endung übernimmt `contact.email` den Bereich, wodurch das Passwort im reversiblen PII-Pfad landet und selbst unter `REDACT_ONEWAY` im Echo wieder im Klartext rehydriert wird.
- **Gegenproben erhalten:** `raw_quote_pct`, `http_basic`, `data_pg`, `src_rust_url`, `src_js_url` (sperren); `ref_url`, `ref_url_fmt`, `ref_url_shell`, `ref_url_var` (harmlos lassen, siehe 1.7).
- **Einstieg:** [`uri`](crates/localshield-detector/src/secrets.rs#L142), [`email`](crates/localshield-detector/src/contacts.rs#L61)

### 1.2 Protobuf-Feldnummer blockiert statt Default-Secret (3 Fälle · P0)

- **IDs:** `src_proto`, `ref_proto_empty`, `ref_proto`
- **Problem:** In `optional string password = 2 [default = "..."]` wird `= 2` als Secret eingestuft. Im Standardprofil sperrt das nur zufällig; unter `REDACT_ONEWAY` bleibt der eigentliche Default-Wert auf 9/9 Wegen im Klartext sichtbar. Gleichzeitig werden harmlose Felddefinitionen (`ref_proto`, `ref_proto_empty`) fälschlich gesperrt.
- **Vorgehen:** Zuerst den Default-Wert (`src_proto`) absichern, dann die falsche Sperre auf die Protobuf-Feldnummer entfernen.
- **Einstieg:** [`Binding::parse`](crates/localshield-detector/src/secrets/assignment/binding.rs#L97), [`inspect`](crates/localshield-detector/src/secrets/assignment.rs)

### 1.3 Tor-Inkonsistenz & MCP-SSE-Fehlablehnung (3 Fälle · P0)

- **IDs:** `json_header`, `http_sse`, `ref_http_sse`
- **Problem:**
  - `json_header` (`{"headers":[{"header":"Authorization","value":"Bearer ..."}]}`) rutscht im CLI-Scan sowie in `user`, `system`, `doc` und `args` im Klartext durch und wird nur in Tool-Ergebnissen/MCP erkannt (verletzt Invariante #3 „Alle 5 Tore“).
  - `http_sse` und `ref_http_sse` werden im MCP-Parser fälschlich mit `422:malformed_payload` abgelehnt, weil jeder Textanfang `data:` als Binär-Daten-URI gewertet wird.
- **Gegenproben erhalten:** `data_header` (sperren); echte Binär-URIs wie `data:image/png;base64,...` weiter fail-closed ablehnen.
- **Einstieg:** [Request-Adapter](crates/localshield-proxy/src/request.rs#L546), [Bearer-Erkennung](crates/localshield-detector/src/secrets/assignment/command.rs#L79), [MCP-Binärprüfung](crates/localshield-mcp/src/lib.rs#L132)

### 1.4 Standard-Zugangsdaten in CSV, YAML, JSON, CLI & Connection-Strings (29 Fälle · P0)

Alle 29 Fälle liefern derzeit vollständigen Klartext auf allen 9 Wegen:

| Untergruppe | Anzahl | IDs | Gegenproben | Einstieg |
|---|---:|---|---|---|
| CSV (BOM, `;`, `\t`, Spaltennamen) | 7 | `export_csv_bom`, `csv_bom_last`, `csv_semicolon`, `csv_tab`, `csv_dot`, `csv_num`, `csv_spaced` | `csv_plain`, `csv_digit`, `csv_quote`, `raw_csv_newline`, `ref_csv`, `ref_csv_pair` | [CSV-Parser](crates/localshield-detector/src/secrets/assignment/exports.rs#L109) |
| Benannte Felder & Connection-Strings | 10 | `data_auth`, `data_key`, `data_password`, `data_acronym`, `data_digit`, `data_url`, `data_dsn`, `json_acronym`, `json_cred`, `json_repeat` | `json_lower`, `json_num`, `data_json`, `txt_conn`, `ref_empty_json` | [Feldgrenzen](crates/localshield-detector/src/secrets/assignment/binding.rs#L26), [Wertfelder](crates/localshield-detector/src/secrets/assignment/structured.rs), [Paare](crates/localshield-detector/src/secrets/assignment/pairs.rs#L215) |
| K8s/YAML-Flow & Standard-CLI | 12 | `env_k8s_flow`, `yaml_inline`, `env_yaml_list`, `env_k8s_args`, `json_pwd_command`, `env_pgpass`, `txt_pg`, `env_redis`, `http_curl_oauth`, `http_redis`, `http_mysql`, `http_docker` | `env_k8s`, `json_k8s`, `ref_k8s`, `ref_secret_lookup`, `ref_yaml_cmd`, `ref_cmd_sql`, `ref_docker_p`, `ref_redis_a` | [YAML](crates/localshield-detector/src/secrets/assignment/scalar.rs), [Befehle](crates/localshield-detector/src/secrets/assignment/command.rs#L152) |

### 1.5 Strukturierte DACH-PII, Nachbarschaft & Grenzen (37 Fälle + 512 Matrix-Zeilen · P1)

| Untergruppe | Anzahl | IDs | Problem & Gegenproben | Einstieg |
|---|---:|---|---|---|
| Einzelnes Leerzeichen vor nächster Zahl | 15 (+ 512 Matrix-Zeilen) | `col_svnr_price`, `col_svnr_percent`, `col_svnr_year`, `col_ahv_price`, `col_ahv_percent`, `col_ahv_year`, `col_steuer_price`, `col_steuer_percent`, `col_steuer_year`, `col_pan_price`, `col_pan_percent`, `col_phone_price`, `col_phone_percent`, `col_phone_year`, `num_pan_exp` | `IdNr: 31 324 567 383 12 EUR` oder `PAN: 4242 ... 12/27` fallen durch (0/128 in `matrix.py`: `idnr_space`, `svnr_space`, `ahv_space`, `pan_space`) oder schlucken den Betrag. Gruppierte Kennungen (`col_*_tab`, `col_*_comma`, `col_*_end`) erhalten. | [`column_break`](crates/localshield-detector/src/numbers.rs#L168), [`numeric`](crates/localshield-detector/src/identifiers.rs#L272) |
| E-Mail-Span frisst umgebende Syntax | 8 | `email_recipient`, `email_query`, `email_cc`, `email_pair`, `email_log`, `email_italics`, `email_diff`, `email_diff2` | Z. B. `allow=true&email=desk+qa@example.test` ersetzt `[0,37)` statt `[17,37)`. Gegenproben: `mail_equals`, `mail_slash`, `email_bold`, `email_path`. | [Mailbox & Domain](crates/localshield-detector/src/contacts.rs) |
| DACH-Standardformate & IPv6-Label | 9 | `phone_de_area`, `phone_de_dot`, `phone_ch_dot`, `phone_at_dot`, `num_elster`, `num_tax_sp`, `ip_v6_label`, `ip_v6_full`, `ip_v6_uncompressed` | `(030) 5550184` lässt `(` stehen; nationale Punkt-Telefonnummern, `Steuer-Nr.` (vs. `Steuernummer`), `143 / 123 / 45678` und IPv6 direkt nach `Client:`/`host:`/`src:` fehlen. Gegenproben: `phone_de`, `num_elster_ok`, `num_tax`, `ip_v6_host`. | [Telefon](crates/localshield-detector/src/contacts.rs#L160), [IPv6](crates/localshield-detector/src/contacts.rs#L115), [`compact_label`](crates/localshield-detector/src/contacts/paths.rs#L29), [Kennungen](crates/localshield-detector/src/identifiers.rs) |
| Ungültige IBAN/AHV als SVNR/Luhn-Substring | 5 | `matrix_de`, `matrix_es`, `matrix_nl`, `matrix_ch`, `matrix_ahv` | Bei gekippter Prüfziffer wird ein Teilstring fälschlich als SVNR oder Kreditkarte erkannt (96 Zeilen in `matrix.tsv`). | [`iban_suffix`](crates/localshield-detector/src/identifiers.rs#L221) |

### 1.6 NER- & DACH-Nachbearbeitungs-Bugs (23 Fälle · P1)

- **Grußformel `Viele Grüße` als `<PERSON_1>` statt des Namens darunter (17 Fälle):**
  `ner_mail`, `names_signoff_00` bis `names_signoff_15` (bei `names_signoff_12` zusätzlich inkonsistent zwischen `system`-Tor und den übrigen Toren).
- **Fehlende DACH-Rechtsformen & Adressfortsetzung (6 Fälle):**
  `org_at` (`GesmbH`), `org_ch` (`Sàrl`), `org_ug` (`UG (haftungsbeschränkt)` lässt Zusatz stehen), `org_ltd` (`Limited` als `PERSON` statt `KUNDE`), `addr_de` (zweizeilige Adresse schneidet `D-12345 Teststadt` ab), `addr_austria` (`A-9999 Teststadt`).
- **Einstieg:** [Feldregeln & Adressfortsetzung](crates/localshield-detector/src/ner/values.rs#L27), [Rechtsformen](crates/localshield-detector/src/ner/code_awareness.rs#L923)

### 1.7 Schwere Fehlalarme in harmlosem Code (35 Fälle · P1)

Diese Fälle lösen im normalen Entwickler-Alltag fälschlich HTTP 422 (`localshield_blocked`) oder ungewollte Ersetzungen aus:

| Untergruppe | Anzahl | IDs | Problem & Gegenproben | Einstieg |
|---|---:|---|---|---|
| Präfix-Kollisionen auf normalem Code | 5 | `lex_anthropic`, `lex_css`, `lex_branch`, `lex_import`, `lex_gh` | Dateiname (`sk-ant-...md`), CSS-Klasse (`.sk-...`), Branch (`sk-...`), Python-Import (`hf_...`), Rust-Funktion (`ghp_...`) werden als API-Key gesperrt. Gegenproben: `key_anthropic`, `key_openai`, `key_hf`, `key_github`. | [Präfixprüfung](crates/localshield-detector/src/secrets.rs#L17) |
| Code-Referenzen, Schemas, Format-URLs & Lexer | 21 | `ref_gha`, `ref_shell`, `ref_js`, `ref_dotnet`, `ref_scala`, `ref_php`, `ref_curl`, `ref_url`, `ref_url_fmt`, `ref_url_shell`, `ref_url_var`, `ref_graphql`, `ref_schema_fmt`, `ref_error`, `ref_doc`, `ref_prompt`, `lex_python`, `lex_rust`, `lex_ts`, `lex_json`, `lex_parser` | Variablen-Lookups (`$_ENV`, `sys.env`, `GetValue`), Format-URLs (`format!("postgres://{}:{}@...")`), Schema-Typen, Fehlermeldungen und Tokenizer-Code lösen Secret-Blocks aus. Gegenproben: `src_rust_url`, `src_js_url`, `env_gha`, `env_shell_fallback`, `code_*`. | [Syntax](crates/localshield-detector/src/secrets/assignment/syntax.rs), [Zugriffe](crates/localshield-detector/src/secrets/assignment/lookup.rs), [Lexer-Marker](crates/localshield-detector/src/secrets/assignment/metadata.rs#L100), [`uri`](crates/localshield-detector/src/secrets.rs#L142) |
| Versionsnummern & Ziffernliste | 4 | `plain_semver`, `plain_semver2`, `matrix_version`, `plain_index` | 4-teilige Versionen (`assemblyVersion = "4.2.3.0"`) gelten als IPv4 (128/128 in `matrix.tsv`); `indices: 0 1 2 ... 9` gilt als Telefonnummer. Gegenproben: `ip_v4`, `phone_de`. | [IP- & Telefon-Filter](crates/localshield-detector/src/contacts.rs) |
| Eindeutige Workflow-/UI-Kontexte als `<PERSON_1>` | 5 | `plain_ui`, `plain_job`, `plain_action`, `plain_label`, `plain_menu` | `name: Run Tests` (mit `run:`), `name: Build Documentation` (mit `on: push`) und `kind: ui_action`/`menu` werden als Person markiert. Gegenproben: `ner_name`, `names_json_*`. | [UI-Beschriftungen](crates/localshield-detector/src/ner/values.rs#L373) |

---

## Klasse 2 · Kontextabhängige Fälle, Modell- & Policy-Grenzen (62 Fälle)

Diese Fälle sind **keine einfachen Detektor-Bugs**, sondern erfordern entweder eine Modell-Entscheidung (ADR-004), strengere Kontext-Heuristiken mit bewusstem Recall/Precision-Trade-off oder eine explizite Policy-Festlegung in [docs/policy.md](docs/policy.md).

### 2.1 Unbekannte Personennamen im freien Fließtext & ohne eindeutiges Label (46 Fälle)

- **IDs (Fließtext-Namensserie · 29 Fälle):**
  `names_german_00`..`12`, `names_german_14`, `names_german_15` (`Ich heiße …`);
  `names_english_00`..`05`, `names_english_07`..`12`, `names_english_14`, `names_english_15` (`My name is …`).
- **IDs (Weitere NER-Kontexte · 17 Fälle):**
  `person_lower`, `person_comma`, `ner_reply`, `ner_de`, `ner_en`, `ner_intro`, `ner_signed`, `ner_json`, `ner_billing`, `ner_field`, `ner_author`, `ner_git`, `ner_csv`, `ner_sql`, `ner_rust`, `ner_inline`, `ner_xml`.
- **Ursache:** Das gebündelte 189-KB-ONNX-Modell (ADR-004, `PROPOSED`) wurde auf einem kleinen synthetischen Korpus trainiert und generalisiert nicht auf neue/erfundene Namen ohne explizites Kontakt-Label (`Kontakt:`, `fullName`).
- **Lösungsoptionen:** Entweder (a) ADR-004 auf ein echtes vortrainiertes DE/EN-ONNX-NER-Modell (z. B. quantisiertes DistilBERT-/MiniLM-NER oder GLiNER-small, `< 30 ms` CPU) upgraden, oder (b) gezielte Satz-/Feld-Trigger (`Ich heiße`, `My name is`, `Frau`/`Herr`, `Co-authored-by:`, `contactName`, `billing_name`) ergänzen und die Restgrenze offen dokumentieren.

### 2.2 Mathematische Prüfziffern-Kollisionen bei nackten Zahlen (3 Fälle + 19 Matrix-Zeilen)

- **IDs:** `matrix_size` (`let size = 1073741824;`), `matrix_epoch` (`timestamp = 1767657600`), `matrix_millis` (`timestamp = 1768780800000`)
- **Ursache:** Jede 10-stellige Zahl erfüllt mit ~1/11 Wahrscheinlichkeit die AT-SVNR-Mod-11-Prüfziffer, jede 13-stellige Zahl mit 1/10 Luhn. Ohne Kontext-Pflicht für unformatierte Ziffernblöcke oder Variablennamen-Filter (`size`, `timestamp`, `epoch`) sind sie mathematisch nicht unterscheidbar.

### 2.3 Bewusst mehrdeutige Masken, Platzhalter, Templates, SSH-Logins & isolierte `name:`-Felder (10 Fälle)

Vor einer Code-Änderung die gewünschte Produkt-Policy in [docs/policy.md](docs/policy.md) festlegen:

- **Masken & Platzhalter (4):** `ref_mask` (`DB_PASSWORD=********`), `ref_placeholder` (`DB_PASSWORD=<ENV_SECRET_7>`), `ref_password_placeholder` (`{"password":"<ENV_SECRET_7>"}`), `ref_api_doc` (`Authorization: Bearer <access_token>`). *(Hinweis: `ref_password_placeholder` verhält sich zudem derzeit zwischen Rohtext und Tool-JSON/MCP inkonsistent.)*
- **Template-Ausdrücke mit Filtern (2):** `ref_helm` (`{{ .Values.password | quote }}`), `ref_jinja` (`{{ vault_service_password | trim }}`). Gegenproben: `env_helm`, `yaml_ref`.
- **SSH-/Git-Ziele (3):** `ref_scp` (`git@example.test:...`), `ref_git` (`ssh://git@...`), `plain_ssh` (`ssh -p 2222 deploy@...`). Syntaktisch identisch mit E-Mail; Login-Namen können je nach Projekt bewusst schützenswert sein.
- **Isoliertes `name:`-Feld (1):** `plain_title` (`name: Dependency Graph`) — ohne umgebende Schema-Felder objektiv nicht von einem Personennamen unterscheidbar.

### 2.4 Positionale Funktionsargumente ohne Schlüsselwort (3 Fälle)

- **IDs:** `code_py_auth` (`requests.get(url, auth=("qa", "..."))`), `code_csharp_ctor` (`new NetworkCredential("qa", "...")`), `code_ts_pair` (`const [user, password] = ['qa', '...']`)
- **Ursache:** Positionale String-Literale ohne direktes Key-Value-Binding erfordern gezielte API-/Destructuring-Muster; generische Regeln riskieren hohe Fehlalarmraten in normalem Code.
- **Gegenprobe erhalten:** `ref_auth` (`requests.get(url, auth=(user, password))`).
