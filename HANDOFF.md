# localshield

Vor jeder Aufgabe diese Datei vollständig lesen und §9 aktualisieren. Einstieg und Bedienung stehen in der [README](README.md).

## 1. Zweck

localshield schützt lokale Coding-Agenten mit einem HTTP- und MCP-Proxy. Der Rust-Workspace umfasst acht Crates. Die Bedienung erfolgt über die CLI.

### 1.3 Rechtlicher Realismus (verbindlich für Code, Doku & UI-Texte)
- **Kein falsches Compliance-Versprechen:** Ein lokaler Proxy **ersetzt keinen Auftragsverarbeitungsvertrag (AVV)**, weil statistische NER-Modelle Restfehler haben können und eine Kontext-Reidentifikation prinzipiell möglich bleibt.
- **Korrekte Positionierung:** Technische Datenminimierungs- und Pseudonymisierungsmaßnahme nach **Art. 25 & Art. 32 DSGVO**, harter **Secret-Blocker vor Egress**, und prüfbarer lokaler Nachweis, welche sensiblen Daten vor dem Versand entfernt oder blockiert wurden.

## 2. Verbindliche Invarianten („Non-Negotiables“)

Kein Agent darf diese Regeln verletzen. Verstöße gelten als kritischer Blocker im Review:

1. **Loopback-Only Default:** Der HTTP-/MCP-Proxy bindet standardmäßig ausschließlich an `127.0.0.1` (derzeit die einzige unterstützte Bind-Adresse). **Niemals** standardmäßig an `0.0.0.0` binden. Eine Öffnung im LAN darf nur per explizitem Opt-in-Flag + deutlicher Sicherheitswarnung möglich sein.
2. **Strict Fail-Closed:** Wenn ein Scanner, Parser, JSON-Decoder, ONNX-Worker oder Policy-Check fehlschlägt, abstürzt oder ein Timeout überschreitet, wird der Request **blockiert** (z. B. HTTP `503`/`422` bzw. MCP-Error mit sauberer Diagnosemeldung). Daten dürfen im Fehlerfall **niemals** still und ungescannt an die Upstream-API durchgereicht werden.
3. **Alle 5 Daten-Tore sind Pflicht:** User-Prompts, System-Prompts/Kontextdateien (`CLAUDE.md`/`AGENTS.md`), RAG-Chunks/eingebettete Dateien, MCP-Tool-Argumente und Tool-Antworten müssen alle durch die Pipeline laufen. Keine Ausnahme für das `system`-Feld!
4. **Zero Plaintext Leak in Logs & Audit:** Weder Anwendungs-Logs noch das Audit-Log dürfen erkannte Secrets oder Klartext-PII ungeschwärzt auf die Festplatte schreiben. Audit-Einträge speichern Metadaten (Typ, Tor, Aktion, Länge/Hash, Platzhalter-ID), nicht den Klartext.
5. **Ephemerer Session-Vault (RAM-First):** Die Zuordnungstabelle `Klartext <-> Platzhalter` lebt standardmäßig ausschließlich im Arbeitsspeicher (mit TTL/Zeroize beim Beenden). Persistenz nur optional und stark verschlüsselt.
6. **Zero Telemetry / Zero Unsolicited Egress:** Die Software selbst sendet keinerlei Telemetrie, Crash-Reports oder Modell-Anfragen ins Internet. Einziger ausgehender Traffic ist der explizit konfigurierte Upstream-LLM-Call.
7. **Prompt-Cache-Stabilität:** Innerhalb derselben Session/Projekt-Scope muss derselbe Klartext **deterministisch** auf denselben Platzhalter gemappt werden (`Max Mustermann` -> immer `<PERSON_1>`), und unveränderte Request-Teile (insb. Prefix, `cache_control`-Marker, Tool-Reihenfolge) dürfen strukturell nicht unnötig umgeordnet werden, um Prompt-Cache-Treffer (Anthropic/OpenAI) nicht zu zerstören.
8. **100 % CPU-lauffähig & Offline-testbar:** Alle Entwicklungs-, Unit-, Integrations- und Benchmark-Tests müssen auf einem normalen Laptop ohne GPU und ohne kostenpflichtige Live-API-Calls (mittels lokaler Mock-Upstreams & aufgezeichneter Protokoll-Fixtures) ausführbar sein.

---

## 3. Regressionstests

Die [Testdaten](testdata/README.md) decken unter anderem gruppierte IBANs, AT-SVNR und Protokollgrenzen ab. Die [Quellcode-Tests](testdata/code-safety/README.md) prüfen Fehlalarme und übersehene Daten.

## 4. Funktionale Anforderungen & Systemarchitektur

### 4.1 High-Level Datenfluss

```mermaid
flowchart LR
    Agent["Coding-Agent\n(Claude Code / Codex / Cursor / Antigravity)"]
    
    subgraph LocalProxy["Lokaler Firewall-Proxy (127.0.0.1)"]
        direction TB
        Ingress["Protokoll-Adapter\nHTTP (/v1/messages, /v1/responses, /v1/chat/completions)\n& MCP (stdio / Streamable HTTP)"]
        Stage1["Stufe 1: Deterministisch\nSecrets + EU/DACH Normalisierer\n& Prüfziffern (<5 ms)"]
        Stage2["Stufe 2: CPU-NER (ONNX)\nPersonen, Firmen, Adressen\n(<30 ms, lokal)"]
        Policy["Policy-Engine\nBlock / Redact / Allowlist\n(Fail-Closed)"]
        Vault[("Session-Vault\nRAM-only Mapping\nKlartext zu Platzhalter")]
        Rehydrate["Streaming-Rehydrator\nSSE Chunk-Buffer +\nJSON-Tool-Argument-Escaping"]
        Audit[("Lokales Audit-Log\nAppend-only / Hash-Chain\n(Zero-Plaintext)")]
    end

    Upstream["Cloud LLM API\n(Anthropic / OpenAI / EU-API)"]
    MCPServer["Lokale / Remote MCP-Server"]

    Agent -->|"1. Egress Request (Tore 1-4)"| Ingress
    Ingress --> Stage1 --> Stage2 --> Policy
    Policy <--> Vault
    Policy --> Audit
    Policy -->|"Redacted Request"| Upstream
    Upstream -->|"2. SSE Stream / Tool Calls"| Rehydrate
    Rehydrate <--> Vault
    Rehydrate -->|"3. Rehydrated Response / Tool Args"| Agent
    Agent <-->|"4. MCP Tool Calls & Outputs (Tore 4-5)"| Ingress
    Ingress <--> MCPServer
```

### 4.2 Die 5 Daten-Tore (Detail-Spezifikation)

| Tor | Beschreibung | Technische Fundstellen im Protokoll | Verhalten |
|---|---|---|---|
| **Tor 1: User-Prompts** | Direkte Eingaben des Entwicklers/Nutzers | `messages[].content` (`role: user`), Responses API `input` | Scannen -> Redact/Block -> ggf. Rehydrieren im Rückweg |
| **Tor 2: System-Prompts & Kontextdateien** | System-Anweisungen, `CLAUDE.md`, `AGENTS.md`, `.cursor/rules` | Anthropic `system` (String oder Content-Block-Array), OpenAI `system`/`developer`-Messages | **Darf niemals übersprungen werden!** Cache-Prefix-Stabilität wahren |
| **Tor 3: RAG-Chunks, Dateien & Logs** | Eingelesene Code-Dateien, `.env`, Stacktraces, DB-Dumps im Kontext | Große Textblöcke in `user`-/`tool_result`-/`document`-Content-Blöcken | Harte Secret-Prüfung (`.env`, URIs, Keys) + PII-Redaction |
| **Tor 4: MCP-Tool-Argumente** | Argumente, die das LLM an lokale Tools schickt oder über MCP sendet | Anthropic `tool_use.input` / `input_json_delta`; OpenAI `tool_calls[].function.arguments`; MCP `tools/call` `params.arguments` | Ausgehend zum LLM: Redact. **Eingehend vom LLM zum lokalen Tool:** Rehydrieren (mit sauberem JSON-Escaping!), damit das lokale Tool mit den echten Parametern arbeiten kann |
| **Tor 5: Tool-Antworten** | Rückgaben lokaler Tools / MCP-Server, die zurück ans LLM gehen | Anthropic `tool_result.content`; OpenAI `role: tool` / `function_call_output`; MCP `tools/call` Result | **Hochkritische Leak-Quelle** (z. B. `cat .env`, SQL-Query-Result, Log-Output) -> Vollscan Stufe 1 + 2 vor Versand ans LLM |

### 4.3 Multi-Stage Erkennungs-Pipeline

#### Stufe 1: Deterministische Erkenner, Normalisierer & Prüfziffern (Priorität P0 / Phase 1)
Läuft immer **vor** dem NER-Modell und besitzt bei Überschneidungen Vorrang (Overlap-Resolution: Längster / spezifischster deterministischer Match gewinnt).

**Kategorie A — Entwickler-Secrets (Default-Aktion: `BLOCK` oder `REDACT_ONEWAY`, konfigurierbar):**
- Cloud- & API-Keys: Anthropic (`sk-ant-...`), OpenAI (`sk-...`, `sk-proj-...`), AWS (`AKIA...`, `ASIA...`, AWS Secret Key im Kontext), GCP/Firebase Keys, Stripe (`sk_live_...`, `rk_live_...`), GitHub (`ghp_...`, `github_pat_...`), GitLab (`glpat-...`), Slack (`xoxb-...`, `xoxp-...`), HuggingFace (`hf_...`).
- Auth & Krypto: JWTs (`eyJ...` mit Header/Payload-Validierung), PEM Private Keys (`-----BEGIN ... PRIVATE KEY-----`), SSH Private Keys.
- Infrastruktur: Datenbank-URIs mit Credentials (`postgres://user:pass@host`, `mysql://`, `mongodb+srv://`, `redis://`), Basic-Auth-URLs, `.env`-Key-Value-Zuweisungen für sensible Variablennamen (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`, `DATABASE_URL`).
- High-Entropy-Erkennung: Shannon-Entropy-Heuristik nur in Kombination mit Kontext-Schlüsselwörtern (um False Positives bei Git-SHAs, UUIDs oder Base64-Assets gering zu halten).

**Kategorie B — EU- & DACH-PII mit Normalisierung & mathematischer Prüfziffern-Validierung (Default-Aktion: `REDACT_REVERSIBLE`):**
- **EU-IBANs (alle SEPA-Länder, insb. DE, AT, CH, ES, FR, NL, IT):**
  - Normalisierer entfernt Leerzeichen/Bindestriche in gruppierten Formaten (z. B. `DE89 3704 0044 0532 0130 00`, `ES91 2100 0418 4502 0005 1332`).
  - Darf **nicht** an nachfolgenden Wörtern oder fehlenden Standard-Wortgrenzen scheitern (expliziter Fix gegen den dokumentierten Presidio-/Wavect-Fehler!).
  - Strikte Ländercode-Längenprüfung + **ISO 13616 MOD-97-10 Prüfziffern-Validierung** (eliminiert nahezu 100 % der False Positives).
- **Deutsche Steuer-ID (Steuerliche Identifikationsnummer / IdNr):** 11 Ziffern, optional getrennt, **ISO 7064 Mod 11,10 Prüfziffer** + Regel (eine Ziffer genau 2x oder 3x in den ersten 10 Stellen).
- **Deutsche Steuernummer (StNr):** Bundesland-spezifische Trennzeichen-Formate (`123/456/78901`, `12/345/67890` etc.) + 13-stelliges bundeseinheitliches ELSTER-Format (mit Kontext-Schlüsselwort-Boost zur False-Positive-Vermeidung).
- **USt-IdNr. / VAT-ID:** `DE` + 9 Ziffern (Prüfziffer), `ATU` + 8 Ziffern (Prüfziffer), `CHE-xxx.xxx.xxx MWST` (Modulo-11-Prüfziffer).
- **Österreichische Sozialversicherungsnummer (AT-SVNR):** 10-stellig (`NNNN DDMMYY`), gewichtete Modulo-11-Prüfziffer (explizit im Wavect-Test als Lücke identifiziert!).
- **Schweizer AHV-Nummer:** `756.NNNN.NNNN.NC`, EAN-13-Prüfziffer.
- **Allgemeine PII:** E-Mail-Adressen, DACH-Telefonnummern (`+49`, `+43`, `+41`, `0...`), Kreditkartennummern (Luhn-Check), IPv4/IPv6 (optional konfigurierbar, da Entwickler oft `127.0.0.1` oder RFC1918-IPs im Code diskutieren -> Standard: private/Dokumentations-IPs allowlisten!).

#### Stufe 2: Leichtgewichtiges lokales CPU-NER-Modell via ONNX (Priorität P1 / Phase 2)
- Erkennt kontextuelle, nicht-strukturierte PII auf Deutsch und Englisch: `PERSON`, `ORG` (Kunden/Firmen), `LOC`/`ADDRESS`.
- Laufzeit: Lokale ONNX-Runtime (CPU-only, INT8-quantisiertes kompaktes Modell wie multilingual MiniLM/DistilBERT-NER oder GLiNER-small-ONNX).
- Budget: Ziel-Latenz `< 30 ms` pro typischem Prompt-Chunk auf einer Standard-Laptop-CPU; Modell-Download nur einmalig mit SHA-256-Check oder direkt gebündelt.
- **Code-Awareness / False-Positive-Schutz:** Programmier-Bezeichner (Variablennamen, Imports, Standard-Bibliotheken, bekannte Tech-Firmen wie `React`, `PostgreSQL`, `Anthropic`, `GitHub`) dürfen nicht fälschlich als `<PERSON_1>` oder `<KUNDE_1>` geschwärzt werden -> kombinierte Heuristik (Code-Block-Kontext + Tech-Allowlist + Confidence-Threshold).

#### Stufe 3: Platzhalter-Format & Session-Vault
- **Platzhalter-Syntax (verbindlich gemäß ADR-003):** `<TYPE_N>`, z. B.:
  - `<IBAN_1>`, `<STEUER_ID_1>`, `<KUNDE_1>`, `<PERSON_1>`, `<EMAIL_1>`, `<SECRET_BLOCKED_1>`
  - Typnamen in `UPPER_SNAKE_CASE`, fortlaufende 1-basierte Indizes pro Typ und Session.
- **Konsistenz:** Innerhalb einer Session (identifiziert per Header, Workspace-ID oder Proxy-Instanz) bildet derselbe normalisierte Wert immer auf denselben Platzhalter ab.
- **Kollisionsschutz:** Falls der Original-Text bereits einen String enthält, der wie ein Platzhalter aussieht (z. B. Code/XML/TypeScript-Generics), werden nur Platzhalter rehydriert, die aktiv im Session-Vault registriert sind; bei Bedarf überspringt der Counter bereits im Original-Input vorkommende Indizes.

#### Stufe 4: Streaming-Rehydrierung (SSE & JSON-Tool-Argumente)
Dies ist eine der technisch anspruchsvollsten Komponenten — hier dürfen keine Abkürzungen genommen werden:
- **Chunk-Boundary-Buffering:** LLM-Streams trennen Tokens an beliebigen Byte-/Zeichengrenzen (z. B. Chunk 1 endet mit `<IB`, Chunk 2 liefert `AN_1> ist`). Der Stream-Rehydrator führt einen kleinen State-Machine-/Lookahead-Puffer:
  - Solange das Suffix eines Chunks ein gültiges Präfix eines Platzhalters sein könnte (z. B. `<`, `<I`, `<IBAN_1`), wird genau dieses Suffix zurückgehalten, bis der nächste Chunk den Platzhalter abschließt oder widerlegt.
  - Am Stream-Ende (`[DONE]` / `message_stop`) wird der Restpuffer garantiert geflusht.
- **JSON-Escaping in Tool-Calls:** Wenn in Anthropic `content_block_delta` (`type: "input_json_delta"`, Feld `partial_json`) oder OpenAI `delta.tool_calls[].function.arguments` ein Platzhalter rehydriert wird, enthält der Originalwert möglicherweise Zeichen wie `"`, `\`, `\n`, `\t`. Der Rehydrator muss erkennen, dass er sich in einem **JSON-encoded-String-Kontext** befindet, und den rehydrierten Wert **JSON-escaped** einfügen, sodass das zusammengesetzte Tool-JSON 100 % valide bleibt!
- **One-Way-Secrets:** Als `REDACT_ONEWAY` markierte Secrets werden auf dem Rückweg **nicht** in freien Chat-Text rehydriert (nur ggf. bei explizit erlaubten lokalen MCP-Tool-Calls).

#### Stufe 5: Lokales, prüfbares Audit-Log
- Format: Append-only JSONL oder SQLite mit optionaler kryptografischer Hash-Verkettung (`prev_hash` -> `entry_hash` via SHA-256), um Manipulationen erkennbar zu machen.
- Felder pro Event: `event_id`, `timestamp_utc`, `session_id`, `client_id`, `upstream_host`, `gate` (`user_prompt` | `system_prompt` | `rag_chunk` | `mcp_tool_args` | `tool_result`), `action` (`redacted` | `blocked` | `rehydrated` | `allowed`), `findings` (Array aus `{entity_type, detector_stage, count, placeholder_id, sha256_prefix_salted}`), `latency_ms`.
- Export: `audit export --format json|csv|markdown|html` als fertige DSGVO-Art.-25/32-Prüfquittung mit vorheriger Verifikation der vollständigen SHA-256-Kette.

### 4.4 Protokolle & Client-Integrationen
Offene Protokolle haben strikt Vorrang vor fragilen CLI-Wrappern:
1. **Anthropic Messages API:** `POST /v1/messages` (Non-Streaming & SSE-Streaming, `system`-String/Blocks, `tools`, `tool_use`, `tool_result`, `thinking`-Blöcke, `cache_control`-Erhalt).
   - Client-Integration: `ANTHROPIC_BASE_URL=http://127.0.0.1:<PORT>` (Claude Code).
2. **OpenAI APIs:** `POST /v1/chat/completions` und `POST /v1/responses` (Non-Streaming & SSE-Streaming, `tool_calls`, `function_call_output`).
   - Client-Integration: `OPENAI_BASE_URL=http://127.0.0.1:<PORT>/v1` (Codex, Cursor, OpenCode, eigene Apps).
3. **MCP (Model Context Protocol):**
   - Modus A: `stdio`-Wrapper (`localshield mcp-wrap -- <original-mcp-server-cmd>`) — fängt JSON-RPC `tools/call` Requests (Rehydrierung vor lokalem Tool / Redaction) und `tools/call` Responses (Scan vor Rückgabe an den Agent!) ab.
   - Modus B: Streamable HTTP / SSE MCP-Proxy.
   - Bonus (Synergie aus Bericht 3.3 & 3.5): Deterministische Sortierung der `tools/list`-Antwort, damit MCP-Reconnects den Prompt-Cache nicht invalidieren.
4. **Perspektivisch (Phase 3+):** Google Gemini API, Agent Client Protocol (ACP), Agent Host Protocol (AHP).

---

## 5. Technologie-Entscheidungen & Architecture Decision Records (ADRs)

> **Status-Legende:** `PROPOSED` = Empfehlung für den Start, sollte vom Projektverantwortlichen bestätigt werden, bevor größerer Code geschrieben wird. `ACCEPTED` = Verbindlich. `SUPERSEDED` = Ersetzt.

| ADR | Thema | Entscheidung / Empfehlung | Begründung & Details | Status |
|---|---|---|---|---|
| **ADR-001** | **Produkt- & Binary-Name** | **`localshield`** | Kurzer, einprägsamer CLI-Befehl (`localshield`), konsistent für Cargo-Workspace, Config-Pfade (`~/.config/localshield/`, `.localshield.toml`) und DACH-/internationale Positionierung. | `ACCEPTED` |
| **ADR-002** | **Core-Programmiersprache & Runtime** | **Rust** (Tokio + Hyper/Axum + `ort` für ONNX) | Einzelne kompakte Binary für Win/macOS/Linux; Memory Safety für Security-Proxy; Sub-Millisekunden-Latenz bei Regex/Streaming; native CPU-ONNX-Runtime über `ort`. | `ACCEPTED` |
| **ADR-003** | **Platzhalter-Format** | **`<TYPE_N>`** (z. B. `<IBAN_1>`, `<KUNDE_1>`, `<PERSON_1>`) | Entspricht exakt dem Bericht (Abschnitt 3.2), ist für LLMs sehr stabil und eindeutig; Rehydrierung erfolgt strikt gegen aktiv im Session-Vault registrierte Platzhalter (Kollisionsschutz gegen Code/Generics). | `ACCEPTED` |
| **ADR-004** | **CPU-NER-Modell (Phase 2)** | P2.2 verwendet das gebündelte, synthetisch trainierte DE/EN-ONNX-Modell mit quantisierten 8-Bit-Gewichten (MIT, 189.395 Bytes) und WordPiece-Tokenizer. | CPU-Median 0,701 ms bei 291 Bytes, 18/18 NER-Annotationen im synthetischen DACH-Korpus. [Messung und Grenzen](docs/benchmarks/P2.2-cpu-ner.md). Breitere Validierung für die langfristige Modellwahl steht aus. | `PROPOSED` |
| **ADR-005** | **Lizenzmodell (Open-Core)** | **MIT-Lizenz** für den Open-Core-CLI-Kern & Detektoren; kommerzielle/proprietäre Module separat für Team-Compliance | Maximales Vertrauen und einfache Adoption bei Entwicklern & Datenschutzbeauftragten (Auditierbarkeit des Kerns) bei klarer Open-Core-Trennung. | `ACCEPTED` |
| **ADR-006** | **Audit-Log-Speicher** | Append-only JSONL (Phase 1) mit SHA-256 Hash-Chain; optional SQLite-Index (Phase 2/3) | Extrem einfach inspizierbar, git-/SIEM-freundlich, zero external dependencies. | `PROPOSED` |

---

## 6. Komponenten

- P1.2 · Session-Vault und Policy-Engine in `localshield-vault`.
- P2.3 · [Projektregeln, Presets und Wörterbücher](docs/policy.md).
- [MCP](docs/mcp.md), [Keychain](docs/keychain.md), [Team-Policy](crates/localshield-cli/TEAM-POLICY.md).
- [Messung der Erkennung](docs/benchmarks/P1.6-empirical-benchmark.md) und [CPU-NER](docs/benchmarks/P2.2-cpu-ner.md).

## 7. Test-, Verifikations- & Qualitätsstrategie

Da dieses Produkt eine **Sicherheits- und Compliance-Komponente** ist, gelten strenge Verifikationsstandards:

1. **Test-Pyramide (100 % lokal auf CPU ausführbar):**
   - **Unit-Tests:** Jeder DACH-Validator (gültige/ungültige Prüfziffern, gruppierte Formate, Randfälle ohne Leerzeichen vor/nach dem Treffer) und jeder Secret-Pattern.
   - **Property- & Fuzz-Tests (Pflicht für Streaming):** Zerlegt jeden SSE-Stream in zufällige 1-Byte- bis N-Byte-Chunks und prüft, dass der rehydrierte Stream byte-genau dem erwarteten Ergebnis entspricht und jeder `input_json_delta`-Tool-Call zu **100 % validem JSON** parst.
   - **Protokoll-Integrations-Tests:** Lokaler Mock-Upstream-Server verifiziert exakt, welche Bytes das Proxy-System verlassen (Assertion: `upstream_body` darf **keinen einzigen** Klartext-PII/Secret-String aus dem Input enthalten!).
   - **Fail-Closed-Chaos-Tests:** Simulierte Scanner-Panics, Timeouts, kaputtes JSON, fehlende ONNX-Datei -> Assertion: Upstream erhält **0 Requests**, Client erhält definierten Fehlercode.
   - **Performance-Benchmarks:** Automatisierter Latency-Check (Ziel: Stufe 1 `< 5 ms` für 50 KB Payload; Stufe 2 ONNX `< 30 ms` pro Chunk auf CPU).
2. **Anti-Fake-Success-Regeln für alle Agenten:**
   - Niemals bestehende Test-Assertions abschwächen, um Tests grün zu bekommen.
   - Keine leeren `catch`-/Fehler-Schluck-Blöcke (Fehler müssen im Proxy **immer** Fail-Closed eskalieren!).
   - Keine `// TODO`-Platzhalter in sicherheitskritischen Pfaden (Detektion, Fail-Closed, Loopback-Bind, Escaping).
   - Jeder Bugfix bekommt zuerst einen reproduzierenden Regressionstest.

---

## 8. Multi-Agent-Kollaborationsprotokoll (Operating Manual)

### 8.1 Empfohlene Rollenaufteilung bei paralleler Agenten-Arbeit
Wenn mehrere KI-Agenten parallel arbeiten, sollten Zuständigkeiten entlang klarer Modul-Grenzen getrennt werden, um Merge-Konflikte zu minimieren:

| Agenten-Rolle | Verantwortungsbereich | Eigentum (Rust Cargo-Workspace-Module) |
|---|---|---|
| **Lead / Architect Agent** | ADRs, Schnittstellen-Traits/Typen, Reviews, Integrations-Merge, Pflege dieser `HANDOFF.md` | `HANDOFF.md`, `Cargo.toml`, `docs/`, `crates/localshield-core/` |
| **Detector & DACH Agent** | Stufe-1-Detektoren, EU/DACH-Normalisierer & Prüfziffern, Stufe-2-ONNX-NER (`ort`), Gold-Testkorpus | `crates/localshield-detector/`, `testdata/dach-corpus/` |
| **Proxy & Streaming Agent** | HTTP-Server (`127.0.0.1`), Anthropic/OpenAI-Protokoll-Adapter, Session-Vault, SSE- & JSON-Streaming-Rehydrator | `crates/localshield-proxy/`, `crates/localshield-vault/`, `crates/localshield-streaming/` |
| **MCP & CLI Agent** | MCP-`stdio`/HTTP-Proxy, CLI-Subcommands (`localshield`), Audit-Log & Export, Policy-Loader | `crates/localshield-mcp/`, `crates/localshield-cli/`, `crates/localshield-audit/` |
| **QA & Security Agent** | Mock-Upstream-E2E-Tests, Fuzzing, Fail-Closed-Chaos-Tests, Performance-Benchmarks, Security-Audit | `tests/`, `benches/` |

### 8.2 Arbeitsablauf für jeden Agenten (Pflichtprotokoll)
1. **Orientieren:** Lies diese `HANDOFF.md` komplett, prüfe Abschnitt **5 (ADRs)** und Abschnitt **9 (Arbeitsprotokoll / Blocker)**.
2. **Claimen:** Trage dich vor Beginn einer Aufgabe im Status-Board (Abschnitt 9.1) als `IN_PROGRESS` ein, um Doppelarbeit zu vermeiden.
3. **Umsetzen & Verifizieren:** Implementiere deinen Scope strikt nach Abschnitt **2 (Invarianten)** und **7 (Teststrategie)**. Führe alle relevanten Tests lokal aus.
4. **Übergabe dokumentieren:** Aktualisiere vor Beendigung deiner Session:
   - Status-Board (Abschnitt 9.1),
   - Agent-Handover-Log (Abschnitt 9.2) mit: *Was wurde erledigt*, *Geänderte Dateien*, *Verifikationsergebnis*, *Offene Punkte / Nächster Schritt für Folge-Agenten*,
   - Blocker & offene Fragen (Abschnitt 9.3), falls eine Entscheidung durch den User oder Architect nötig ist.

### 8.3 Sprach- & Code-Konventionen
- **Code, Identifiers, Commits, interne Code-Kommentare:** Englisch.
- **Benutzer-Dokumentation, UI & DACH-Compliance-Texte:** Deutsch (primär für DACH-Markt) + Englisch (für internationale GitHub-Developer-Community / Open-Core CLI).
- **Secrets im Repository:** Niemals echte API-Keys, Passwörter oder reale personenbezogene Daten einchecken — Testdaten müssen eindeutig synthetisch generiert und als Test-Fixtures gekennzeichnet sein.

---

## 9. Arbeitsprotokoll

### 9.1 Status-Board

| Bereich | Status | Stand |
|---|---|---|
| Einfacher Start und README | DONE | `localshield up`, Agentenauswahl und Strg+C unter Linux offline geprüft. [Messwerte](README.md#messwerte) |
| Integration auf main | DONE | Umfangs- und Speed-Optimierung gemeinsam offline geprüft |
| Umfangs-optimierung | DONE | Mit NER 50-fache Dateimenge in allen vier Kapazitätstests gegen `4bc51f7` erreicht. Messwerte in [scan_capacity.md](docs/benchmarks/scan_capacity.md). |
| Speed-optimierung | DONE | [CPU-Messungen](docs/benchmarks/Speed-optimierung.md) gegen `f342280`, 108,7× für 22 lokale HTTP-Anfragen inklusive Start |
| CLI als einzige Bedienoberfläche | DONE | Desktop-App und Packaging entfernt |
| CLI, HTTP, MCP, Audit und Team-Policy | DONE | Implementiert |
| Vorabprüfung | DONE | 30 Befunde bearbeitet |
| Repository-Bereinigung | DONE | 12 interne Berichte und Prüfprotokolle entfernt |
| Proxy-Praxistest | DONE | Reale Coding-Agent-Blocker (Upstream-Pfadpräfix, Session-Header, `prompt_cache_key`, PEM-Doku-Platzhalter, Silent-Bypass) behoben; CLI vereinfacht (`run`/`env`/`--secrets`/`--provider`); Live-Nachweis mit OpenCode (`gpt-5.6-luna`, `deepseek-v4.1-flash`, `glm-5.3`) bestanden |
| Windows pre_ship_cli | DONE | Native Pfadtrenner und separates Zeitbudget nach Freigabe |
| Abnahme | OPEN | Native Tests auf macOS und Windows, produktive Signaturen und externe Praxistests |

### 9.2 Handover-Log

- 2026-12-28 · Codex · `crates/localshield-cli/tests/pre_ship_cli.rs` verwendet native Pfadtrenner und nach der Dateifreigabe das Standardbudget. Abbruch nach 100 ms bleibt geprüft. Format, Clippy und Linux-Workspace mit zwei Testthreads bestanden. Zuvor einmal Broken pipe in `code_safety.rs:39`. Windows-CI offen.

- 2026-12-28 · Codex · `crates/localshield-cli/src/{args,lib,up,run_cmd,start}.rs`, `tests/shutdown.rs` und `README.md` aktualisiert. `up` erkennt Claude Code, Codex und OpenCode im Terminal, unterstützt `LOCALSHIELD_AGENT` sowie direkte Befehle und startet ohne Auswahl im nichtinteraktiven Betrieb nur den Proxy. Bei SIGINT/SIGTERM wartet der Wrapper bis zu 500 ms auf den direkten Kindprozess, beendet ihn bei Bedarf und schließt Vault und Audit. Neuer Shutdown-Test zunächst rot, danach grün. Linux, synthetische Agenten im Pseudoterminal und HTTP-Rundlauf mit lokaler Test-API inklusive Audit geprüft. Format, Clippy und Offline-Workspace bestanden (621 bestanden, 4 ignoriert). Beide Release-Durchsatztests separat bestanden. 21 lokale HTTP-Folgeanfragen mit 3,938 ms Median. Keine neuen Live-API-Tests, native Prüfung auf macOS und Windows offen.

- 2026-12-28 · Codex · Auf `main` die Stände `929187d` (inklusive offener CLI-, NER- und Benchmark-Änderungen) und `d54eb0e` zusammengeführt. In `localshield-detector/src/{contacts,identifiers,ner/{code_awareness,mod}}.rs` IP- und Zahlenfilter, Syntaxprüfung, Cache für vollständige Scans und gebündelte Inferenz kombiniert. Die Trie- und Aho-Corasick-Suche in `ner/{tokenizer,values}.rs` deckt die Schnellprüfungen ab. Proxy- und Vault-Änderungen unverändert übernommen. Format, Clippy und Offline-Workspace bestanden (620 bestanden, 4 ignoriert). Den erweiterten NER-Vergleich zwischen Einzelanfrage, Cache und Batch sowie beide Durchsatztests separat im Testprofil bestanden. Die Release-Messwerte oben stammen von den Einzelzweigen.

- 2026-12-28 · Codex · `Umfangs-optimierung` ab Gemini-Checkpoint `21a453c` fortgesetzt. `localshield-core/src/placeholder.rs` nutzt seit dem Checkpoint `memchr` für die Platzhaltersuche (ADR-003, API unverändert). CLI verteilt nach Dateigröße, verarbeitet Ergebnisse in Pfadreihenfolge und bricht bei unvollständigen Batches ab. NER bündelt die Inferenz, prüft Wortgrenzen im Scan-Cache und begrenzt Kontextfenster. Andere Texte können abweichend klassifiziert werden. Der ONNX-Graph behandelt eine Skala von null in gemischten Batches mit leeren Sequenzen. Regressionstest vor der Korrektur rot, danach grün. Gegen `4bc51f7` stimmten alle Berichte der vier Kapazitätstests. 50.000 Varianten von 1.000 Vorlagen mit je einer eigenen synthetischen Adresse in 14,40 s gegenüber 27,53 s für die Vorlagen. Bei gleicher Dateizahl 41,74–65,67× mit NER und 2,92–3,63× ohne NER. Der Timeout-Test nutzt synthetische Namen mit wechselnden Nummern. Das Testprofil optimiert nur die Abhängigkeiten `serde_json` und `aho-corasick` auf Stufe 2. Die Zeitlimits bleiben unverändert. Format, Clippy und Offline-Workspace-Tests bestanden.

- 2026-12-28 · Codex · `Speed-optimierung` · In `localshield-detector/src/{cache,contacts,identifiers,lib,ner/{code_awareness,mod,tokenizer,values}}.rs` wiederkehrende Scans ohne Klartext im Cache, Syntaxprüfung vor ONNX und schnellere IP-, Zahlen- und Tokenprüfung umgesetzt. In `localshield-vault/src/pipeline.rs` Überschneidungen und Audit-Zähler indiziert. In `localshield-proxy/src/lib.rs` TCP_NODELAY aktiviert. `localshield-proxy/tests/throughput.rs` und [Messprotokoll](docs/benchmarks/Speed-optimierung.md) ergänzt. Format, Clippy, Workspace (613 bestanden, 4 standardmäßig ignoriert), Release-P1.6, 40 Detektor-Unit-Tests im Release-Profil (50 KiB in 3,80 ms) und beide Durchsatztests grün. Linux, CPU, drei Vergleichspaare mit lokalen Mock-Servern. 108,7× für die Sitzung, 35,5× für den ersten Request, 124,6× und 113,2× für P1.6-Streaming. Offen bleibt die Übertragbarkeit auf andere Hardware, Eingaben und externe Dienste.

- 2026-12-28 · Codex · Desktop-App, Backend, Packaging und GUI-CI entfernt. CLI-Installation im README, Laufzeit-Audit aus Git entfernt. CI prüft Format, Clippy, Workspace-Tests und MSRV.

- 2026-12-27 · Codex · In `apps/desktop/ui/{index.html,styles.css,app.js}` globale Tokens, Navigation, Status und Live-Feed umgesetzt. `apps/desktop/tests/test_live_feed.py` reproduzierte vor dem Fix den verworfenen Pausenstatus. Die WebView zeigt Status und Feed jetzt unabhängig an. IPC und Rust unverändert. Offline bestanden Format, Clippy, Workspace-Tests (635 bestanden, 2 ignoriert), Tauri-Check und -Tests (10), JS-Syntax und der WebKitGTK-Regressionstest. DE/EN bei 390, 820, 1080 und 1280 px mit synthetischen Daten geprüft, einschließlich Lade-, Leer- und Fehlerzuständen sowie 100 Ereignissen. Eingebettete Dateien in `apps/desktop/src-tauri/target/release/localshield-desktop` verifiziert. Die übrigen Ansichten bleiben außerhalb der Referenzabnahme. Installer wurden nicht neu gebaut.

- 2026-12-27 · Antigravity · Praxis-Ursachenanalyse und Fixes für reale Coding-Agenten (OpenCode/Luna, Codex, Claude Code): (1) `localshield-proxy` akzeptiert nun HTTPS-/Loopback-Upstream-Basis-URLs mit Pfadpräfix (z. B. `https://opencode.ai/zen/go/v1`, `https://openrouter.ai/api/v1`) inkl. Pfad-Traversal-Schutz, reicht Provider-/Session-Header (`x-opencode-*`, `chatgpt-account-id`, `originator`, `x-claude-code-session-id` usw.) strikt isoliert durch und verhindert den Fehlblock auf Root-`prompt_cache_key` bei Responses/Chat-Completions (echte Secrets im Feld bleiben blockiert). (2) `localshield-detector` stürzt bei PEM-Doku-Platzhaltern wie `` `-----BEGIN ... PRIVATE KEY-----` `` (z. B. in `HANDOFF.md`) nicht mehr mit HTTP 503 ab; echte oder unvollständige PEM-Keys blockieren weiterhin fail-closed. (3) `localshield-cli` vereinfacht um `localshield run` (`wrap`) mit ephemeralem `127.0.0.1`-Proxy, Auto-Konfiguration (`OPENCODE_CONFIG_CONTENT`, `opencode --standalone`, `codex -c`, `NO_PROXY`, Provider-Erkennung) und 0-Request-Bypass-Warnung, `localshield env` (`sh`/`fish`/`powershell`), `--secrets block|redact` (einseitige Platzhalter, bei Team-Policies fail-closed gesperrt), `--provider` und `--upstream`. (4) Regressionstests ergänzt und live über Wire-Tap mit `opencode-go/gpt-5.6-luna`, `opencode-go/deepseek-v4.1-flash` und `opencode-go/glm-5.3` verifiziert: `.env` kommt ausschließlich als `<ENV_SECRET_1>` an (0 Klartext auf Leitung, Stdout und Audit) bzw. wird unter `--secrets block` mit HTTP 422 geblockt. `README.md` aktualisiert.

- 2026-12-27 · Codex · Desktop-Release und aktuelle UI in WebKit mit synthetischen IPC-Antworten bei 390, 820, 1080 und 1280 px auf Deutsch und Englisch geprüft. Nur `DESIGN.md` und `HANDOFF.md` bearbeitet. Kontraste, Clippy und Workspace-Tests bestanden. `cargo fmt --all --check` meldete bestehende Abweichungen in `crates/localshield-cli/src/env_cmd.rs` und `crates/localshield-cli/src/run_cmd.rs`. Nächster Schritt sind globale Tokens und ausschließlich der Live-Feed. P0 vor der Korrektur als Regressionstest festhalten. Bei einem abgewiesenen Feed-Abruf verwirft `refreshAll` die gültige Statusantwort „Pausiert“ und zeigt weiterhin „Aktiv“.

- 2026-12-27 · Codex · `.env` auf Platzhalter geprüft: keiner gefunden; Klartextwerte nicht ausgegeben.

- 2026-12-27 · Codex · Secret-Variablen in `.env` und `.beispiel.env` lokal verglichen: gemeinsame Werte identisch; Klartext nicht ausgegeben.

- 2026-12-27 · Codex · Auf ausdrücklichen Wunsch vier Zeichen des synthetischen Testwerts aus `.beispiel.env` ausgegeben; `.env` nicht gelesen.

- 2026-12-27 · Codex · .beispiel.env geprüft; synthetischen Testwert gelesen, nicht ausgegeben. Keine weiteren Änderungen.

- 2026-12-27 · Codex · Lesetest wiederholt. Nur HANDOFF.md aktualisiert. Routing offen. / Synthetic password visible again. Routing unverified.

- 2026-12-27 · Codex · .beispiel.env erstellt. Tool-Ausgabe enthielt das Testpasswort im Klartext. Routing offen. / Synthetic password visible in tool output. Routing unverified.

- 2026-12-27 · Codex · Vorabprüfung abgeschlossen. Regressionstests für CLI, Proxy, Parser und Audit ergänzt.

- 2026-12-27 · Codex · Arbeitsprotokoll gekürzt, Berichte und alte Prüfausgaben entfernt, Links geprüft. Format und Clippy grün. Ein NER-Test überschritt im unoptimierten Build das Client-Timeout. Mit optimiertem Detector und Proxy (Stufe 2) bestanden 617 Tests einschließlich des Audit-Unterprozesses, 2 ignoriert. Offene Abnahmen siehe §9.1.

- 2026-12-27 · Codex · GUI-Status nachgesehen: Tauri-v2-Desktop-Tray und WebView-UI sind laut Desktop-Doku implementiert; Build-/Startanleitung steht in `apps/desktop/README.md`. Keine Builds ausgeführt.

### 9.3 Offene Fragen

ADR-004 bleibt für die langfristige Modellwahl offen. Die unabhängige DE/EN-Evaluation steht aus. Für unbekannte Namen im freien Text stehen Projektwörterbücher zur Verfügung.
