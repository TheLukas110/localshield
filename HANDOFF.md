# HANDOFF.md — `localshield`: Lokaler, reversibler PII- & Secret-Firewall-Proxy (Projekt 3.2)

> **Zweck dieses Dokuments:** Zentrale, verbindliche Informationsquelle („Single Source of Truth“) für alle KI-Agenten und menschlichen Entwickler, die dieses Projekt umsetzen.  
> **Pflichtregel für jeden Agenten:** Lies diese Datei **vollständig** vor Beginn jeder Aufgabe und aktualisiere am Ende deiner Arbeit Abschnitt **9 (Lebendes Arbeitsprotokoll)** sowie ggf. getroffene Architekturentscheidungen in Abschnitt **5**.

---

## Projekt-Metadaten & Schnellstatus

| Feld | Wert |
|---|---|
| **Projektbasis** | Projekt **3.2** aus `Softwarelücken_im_KI-Ökosystem_(H2_2026).pdf` (Priorität #1 im Bericht) |
| **Produkt- & CLI-Name** | **`localshield`** (verbindlich gemäß ADR-001) |
| **Tech-Stack** | **Rust** (Tokio, Hyper/Axum, `ort` ONNX-Runtime) + **Tauri v2** (Desktop-Tray, Phase 3) (ADR-002) |
| **Lizenz (Core CLI)** | **MIT-Lizenz** (Open-Core-CLI, ADR-005) |
| **Aktuelle Phase** | Phase 2, P2.2 abgeschlossen. Status aller Arbeitspakete in §9.1. |
| **Repo-Status** | Rust-Workspace mit acht Crates. Aktuelle Testergebnisse und Übergaben in §9.2, [CPU-NER-Messbericht](docs/benchmarks/P2.2-cpu-ner.md). |
| **Ziel-Plattformen** | Linux, macOS, Windows (100 % CPU-lauffähig, **keine GPU erforderlich**) |
| **Zuletzt aktualisiert** | 2026-12-24 |

---

## 1. Mission, Problemstellung & Produktpositionierung

### 1.1 Das Problem (Marktlage H2 2026)
Entwickler und KMU nutzen täglich lokale Coding-Agents (Claude Code, OpenAI Codex, Cursor, Google Antigravity, OpenCode). Dabei entstehen zwei akute, bisher nur unzureichend abgedeckte Datenabfluss-Pfade:
1. **Entwickler-Secrets & interne Daten:** Coding-Agents lesen lokal `.env`-Dateien, Produktions-Logs, Datenbank-Dumps und Projektdateien ein und senden sie über HTTP-APIs oder MCP-Loops an Cloud-LLMs (laut Bericht: 3,2 % Secret-Leak-Rate in KI-Commits vs. 1,5 % Baseline; 22–26 % sensible Daten in hochgeladenen Dateien; 50 % der Entwickler nennen Datenschutz/Datensicherheit als größtes Akzeptanzhindernis).
2. **DACH-/EU-Regulierungsdruck:** Europäische KMU, Agenturen, Kanzleien und Berufsgeheimnisträger (§ 203 StGB) stehen unter parallelem Druck durch **DSGVO (Art. 25/32)**, **EU AI Act Art. 50** (Durchsetzung seit 2. August 2026, Ablauf der Schonfrist für maschinenlesbare Kennzeichnung bestehender Systeme am 2. Dezember 2026) und **NIS-2/BSIG**. Bestehende Cloud-Wrapper (z. B. Langdock, Logicc Secure+) laufen für kleine Teams meist in US-Clouds und schützen lokale Coding-CLIs nicht.

### 1.2 Produktvision
Eine **lokale, native Firewall-Middleware** (Open-Core CLI + MCP-Proxy + spätere native Desktop-Tray-App), die sich transparent zwischen Coding-Agents und Cloud-/LLM-APIs sowie MCP-Server schaltet:
- **Scant alle 5 Daten-Tore** (kein blinder Fleck bei `system`-Prompts oder `CLAUDE.md`).
- **Kombiniert deterministische EU-/DACH-Validatoren & Secret-Erkennung mit lokalem CPU-NER (ONNX).**
- **Ersetzt PII reversibel durch typisierte, session-konsistente Platzhalter** (z. B. `<KUNDE_1>`, `<IBAN_1>`) und **rehydriert sie verlustfrei im SSE-Streaming inkl. JSON-Tool-Call-Argumenten**.
- **Blockiert harte Secrets (Fail-Closed)** und erzeugt ein **lokales, prüfbares Audit-Log** (Compliance-Quittungen).

### 1.3 Rechtlicher Realismus (verbindlich für Code, Doku & UI-Texte)
- **Kein falsches Compliance-Versprechen:** Ein lokaler Proxy **ersetzt keinen Auftragsverarbeitungsvertrag (AVV)**, weil statistische NER-Modelle Restfehler haben können und eine Kontext-Reidentifikation prinzipiell möglich bleibt.
- **Korrekte Positionierung:** Technische Datenminimierungs- und Pseudonymisierungsmaßnahme nach **Art. 25 & Art. 32 DSGVO**, harter **Secret-Blocker vor Egress**, und prüfbarer lokaler Nachweis, welche sensiblen Daten vor dem Versand entfernt oder blockiert wurden.

### 1.4 Strategischer Burggraben („Moat“) & Geschäftsmodell (Kontext für Produktentscheidungen)
- **Moat:** Deterministische europäische/DACH-ID-Normalisierung mit Prüfziffern (IBAN, DE Steuer-ID/Steuernummer, USt-IdNr., AT SVNR, CH AHV), lückenlose Abdeckung aller 5 Daten-Tore, saubere Streaming-Rehydrierung inkl. Tool-Calls, prüfbare Audit-Quittungen.
- **Open-Core-Strategie:** Kostenlose Open-Source-CLI als Vertrauens- und Verbreitungskanal -> Pro Desktop-Tray-App (Einmalkauf ~€59–€99) -> Team-Compliance-Paket (€149–€399/Monat). **Keine eigenen Token-Kosten / 100 % lokal/BYOK.**

---

## 2. Verbindliche Invarianten („Non-Negotiables“)

Kein Agent darf diese Regeln verletzen. Verstöße gelten als kritischer Blocker im Review:

1. **Loopback-Only Default:** Der HTTP-/MCP-Proxy bindet standardmäßig ausschließlich an `127.0.0.1` (und `[::1]` falls explizit konfiguriert). **Niemals** standardmäßig an `0.0.0.0` binden. Eine Öffnung im LAN darf nur per explizitem Opt-in-Flag + deutlicher Sicherheitswarnung möglich sein.
2. **Strict Fail-Closed:** Wenn ein Scanner, Parser, JSON-Decoder, ONNX-Worker oder Policy-Check fehlschlägt, abstürzt oder ein Timeout überschreitet, wird der Request **blockiert** (z. B. HTTP `503`/`422` bzw. MCP-Error mit sauberer Diagnosemeldung). Daten dürfen im Fehlerfall **niemals** still und ungescannt an die Upstream-API durchgereicht werden.
3. **Alle 5 Daten-Tore sind Pflicht:** User-Prompts, System-Prompts/Kontextdateien (`CLAUDE.md`/`AGENTS.md`), RAG-Chunks/eingebettete Dateien, MCP-Tool-Argumente und Tool-Antworten müssen alle durch die Pipeline laufen. Keine Ausnahme für das `system`-Feld!
4. **Zero Plaintext Leak in Logs & Audit:** Weder Anwendungs-Logs noch das Audit-Log dürfen erkannte Secrets oder Klartext-PII ungeschwärzt auf die Festplatte schreiben. Audit-Einträge speichern Metadaten (Typ, Tor, Aktion, Länge/Hash, Platzhalter-ID), nicht den Klartext.
5. **Ephemerer Session-Vault (RAM-First):** Die Zuordnungstabelle `Klartext <-> Platzhalter` lebt standardmäßig ausschließlich im Arbeitsspeicher (mit TTL/Zeroize beim Beenden). Persistenz nur optional und stark verschlüsselt.
6. **Zero Telemetry / Zero Unsolicited Egress:** Die Software selbst sendet keinerlei Telemetrie, Crash-Reports oder Modell-Anfragen ins Internet. Einziger ausgehender Traffic ist der explizit konfigurierte Upstream-LLM-Call.
7. **Prompt-Cache-Stabilität:** Innerhalb derselben Session/Projekt-Scope muss derselbe Klartext **deterministisch** auf denselben Platzhalter gemappt werden (`Max Mustermann` -> immer `<PERSON_1>`), und unveränderte Request-Teile (insb. Prefix, `cache_control`-Marker, Tool-Reihenfolge) dürfen strukturell nicht unnötig umgeordnet werden, um Prompt-Cache-Treffer (Anthropic/OpenAI) nicht zu zerstören.
8. **100 % CPU-lauffähig & Offline-testbar:** Alle Entwicklungs-, Unit-, Integrations- und Benchmark-Tests müssen auf einem normalen Laptop ohne GPU und ohne kostenpflichtige Live-API-Calls (mittels lokaler Mock-Upstreams & aufgezeichneter Protokoll-Fixtures) ausführbar sein.

---

## 3. Wettbewerbs-Check & Pflicht-Differenzierung (Anti-Patterns vermeiden)

Jede bekannte Schwäche bestehender Lösungen muss durch **explizite Architektur-Regeln und automatisierte Regressionstests** abgedeckt werden:

| Referenz-Tool | Was es gut macht | Bekannte Schwäche (Stand Dez. 2026) | Unsere verbindliche Gegenmaßnahme |
|---|---|---|---|
| **Microsoft Presidio** (`v2.2.366`) | Breite Basis-Bibliothek | Kein Proxy, kein Vault, kein Streaming; verfehlte im **Wavect-Test (Dez. 2026)** 10/10 gruppierte spanische IBANs, AT-SVNR und IBANs, sobald ein längeres Wort direkt folgte. | Eigene deterministische Normalisierer + Prüfziffern-Validatoren vor NER; verpflichtende **Wavect-Regression-Testsuite** (gruppierte EU-IBANs, adjazente Wörter, AT-SVNR). |
| **PrivAiTe** (`v0.8.5`) | Gute Referenz-Architektur: Streaming-Rehydrierung inkl. JSON-Tool-Argumenten + Fail-Closed | Keine Desktop-GUI, keine DACH-Erkenner; **lässt `system`-Prompts und `CLAUDE.md` ungescannt**; **bindet default an `0.0.0.0`**. | `system`-Feld und injizierte Dateien sind Pflicht-Tor #2; striktes `127.0.0.1`-Default; DACH-Normalisierer; später native Desktop-Tray-App. |
| **Textwash Pro** | Starke lokale Offline-Anonymisierung für Dokumente | Kein Drop-in HTTP-/MCP-Proxy für Coding-CLIs & Entwickler-Secrets. | Fokus auf Entwickler-Protokolle (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`, MCP) + Secret-Erkennung. |
| **Langdock / Logicc** | DSGVO-Marketing für KMU | Laufen für kleine Teams in US-Cloud (Azure), schützen lokale Coding-CLIs nicht. | 100 % lokale Ausführung auf dem Entwicklerrechner/KMU-Host, nahtlose CLI-Integration. |

---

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
| **ADR-002** | **Core-Programmiersprache & Runtime** | **Rust** (Tokio + Hyper/Axum + `ort` für ONNX + **Tauri v2** für Desktop-Tray) | Einzelne kompakte Binary für Win/macOS/Linux; Memory Safety für Security-Proxy; Sub-Millisekunden-Latenz bei Regex/Streaming; nahtlose Tauri-v2-Integration ohne IPC-Sidecar; native CPU-ONNX-Runtime über `ort`. | `ACCEPTED` |
| **ADR-003** | **Platzhalter-Format** | **`<TYPE_N>`** (z. B. `<IBAN_1>`, `<KUNDE_1>`, `<PERSON_1>`) | Entspricht exakt dem Bericht (Abschnitt 3.2), ist für LLMs sehr stabil und eindeutig; Rehydrierung erfolgt strikt gegen aktiv im Session-Vault registrierte Platzhalter (Kollisionsschutz gegen Code/Generics). | `ACCEPTED` |
| **ADR-004** | **CPU-NER-Modell (Phase 2)** | P2.2 verwendet das gebündelte, synthetisch trainierte DE/EN-ONNX-Modell mit quantisierten 8-Bit-Gewichten (MIT, 189.395 Bytes) und WordPiece-Tokenizer. | CPU-Median 0,701 ms bei 291 Bytes, 18/18 NER-Annotationen im synthetischen DACH-Korpus. [Messung und Grenzen](docs/benchmarks/P2.2-cpu-ner.md). Breitere Validierung für die langfristige Modellwahl steht aus. | `PROPOSED` |
| **ADR-005** | **Lizenzmodell (Open-Core)** | **MIT-Lizenz** für den Open-Core-CLI-Kern & Detektoren; kommerzielle/proprietäre Module separat für Desktop-Pro-UI & Team-Compliance | Maximales Vertrauen und einfache Adoption bei Entwicklern & Datenschutzbeauftragten (Auditierbarkeit des Kerns) bei klarer Open-Core-Trennung. | `ACCEPTED` |
| **ADR-006** | **Audit-Log-Speicher** | Append-only JSONL (Phase 1) mit SHA-256 Hash-Chain; optional SQLite-Index (Phase 2/3) | Extrem einfach inspizierbar, git-/SIEM-freundlich, zero external dependencies. | `PROPOSED` |

---

## 6. Umsetzungs-Roadmap & Arbeitspakete

Die Umsetzung folgt dem **14-Tage-Validierungsplan** und dem **3–5-Wochen-MVP-Plan** aus Abschnitt 5 des Berichts: Zuerst ein rasiermesserscharfer, messbarer CLI-Kern („Schmerz-Beweis“), dann MCP & CPU-NER, dann Desktop-Tray-App.

### Phase 0: Architektur-Freeze & Test-Fundament (Tag 1)
- [x] **P0.1:** Kern-ADRs (ADR-001 `localshield`, ADR-002 Rust + Tauri v2 + `ort`, ADR-003 `<TYPE_N>`, ADR-005 MIT-Lizenz) finalisiert und auf `ACCEPTED` gesetzt.
- [x] **P0.2:** Rust Cargo-Workspace & Repository initialisieren (`git init`, `LICENSE` mit MIT, Cargo-Workspace unter `crates/localshield-*`, CI-Pipeline für Linux/macOS/Windows, `cargo clippy` / `cargo fmt`).
- [x] **P0.3:** **DACH- & Secret-Gold-Testkorpus erstellen** (100 % synthetische Daten! Keine echten fremden PII/Keys):
  - Synthetische deutsche Geschäftsdokumente (Rechnungen, Verträge, Support-Tickets).
  - Explizite **Wavect-Regression-Cases** (10+ gruppierte EU-/ES-/DE-/AT-/CH-IBANs, IBAN direkt gefolgt von langem Wort, AT-SVNR).
  - Synthetische `.env`-Dateien, Fake-API-Keys, Fake-JWTs, DB-URIs, Produktions-Log-Ausschnitte.
  - Realistische Negative-Cases (False-Positive-Suite: Git-SHAs, UUIDs, Code-Snippets, RFC1918-IPs, Preisangaben, Bestellnummern).
  - Aufgezeichnete JSON/SSE-Fixtures für Anthropic `/v1/messages` (inkl. `system`, `tool_use`, `input_json_delta`, `tool_result`) und OpenAI `/v1/chat/completions` + `/v1/responses`.

**Definition of Done (Phase 0):** Build läuft grün, Gold-Testkorpus liegt versioniert im Repo, ADRs 001–003 sind bestätigt.

---

### Phase 1: Core CLI & HTTP-Privacy-Proxy — „Schmerz-Beweis“ (Tage 2–7)
Ziel: Ein sofort nutzbares Ein-Befehl-CLI, das reale Coding-Sessions (Claude Code, Codex, Cursor) schützt und messbare Vorher-Nachher-Funde liefert.

- [x] **P1.1 — Deterministische Detector-Engine (Stufe 1):**
  - Secret-Detektoren (Cloud/API-Keys, JWTs, PEM/SSH, DB-URIs, `.env`-Muster).
  - DACH/EU-Normalisierer & Prüfziffern-Validatoren: EU-IBAN (MOD-97-10), DE Steuer-ID (ISO 7064 Mod 11,10), DE Steuernummer, USt-IdNr. (DE/AT/CH), AT-SVNR (Mod 11), CH-AHV (EAN-13), E-Mail, DACH-Telefon, Kreditkarten (Luhn).
  - Deterministische Overlap-Resolution & konfigurierbare Allowlists.
- [x] **P1.2 — Session-Vault & Policy-Engine:**
  - RAM-only, thread-safe Mapping (`Klartext <-> <TYPE_N>`), session-konsistent (Prompt-Cache-freundlich), Zeroize beim Beenden.
  - Regeln pro Entity-Typ: `BLOCK` (bricht Request mit klarer Fehlermeldung ab), `REDACT_REVERSIBLE`, `REDACT_ONEWAY`, `ALLOW`.
  - Strikter **Fail-Closed**-Wrapper um jede Pipeline-Stufe.
- [x] **P1.3 — HTTP-Proxy & Protokoll-Adapter (Tore 1, 2, 3, HTTP-Teil von 4 & 5):**
  - Bindet strikt an `127.0.0.1:<PORT>`.
  - Vollständiger Parser/Rewriter für **Anthropic `/v1/messages`** (inkl. `system` String/Array, `messages`, `tool_use`, `tool_result`, Erhalt von `cache_control` und Header-Passthrough).
  - Vollständiger Parser/Rewriter für **OpenAI `/v1/chat/completions` & `/v1/responses`**.
- [x] **P1.4 — Streaming-Rehydrator (SSE + JSON-Tool-Arguments):**
  - Chunk-übergreifende State-Machine (getestet mit 1-Byte-Fuzzing-Splits!).
  - Kontextsensitives JSON-Escaping innerhalb von `input_json_delta` und `tool_calls[].function.arguments`.
- [x] **P1.5 — CLI & Lokales Audit-Log:**
  - Befehle: `start` (Proxy starten + Live-TUI/Log-Summary), `scan <path>` (lokales Trocken-Audit auf Dateien/Repos), `audit` (Anzeige & Export der Hash-chained JSONL-Quittungen), `doctor` (prüft Client-Env-Konfiguration).
- [x] **P1.6 — Empirischer Benchmark (Tage 4–7 aus Bericht):**
  - Testlauf gegen den Gold-Testkorpus + reale lokale Coding-Agent-Sessions (Mock + realer Smoke-Test).
  - Messbericht erstellen: Precision/Recall pro DACH-Kategorie, Latenz (P50/P95/P99), 0 Leaks bei Fail-Closed-Tests.

**Definition of Done (Phase 1):**
- Claude Code & Codex funktionieren end-to-end über den lokalen Proxy inkl. Streaming & Tool-Calls.
- 100 % Erkennung auf den Wavect-Regression-Cases (gruppierte IBANs, adjazente Wörter, AT-SVNR) und Secret-Fixtures.
- Fuzz-Tests mit beliebigen SSE-Chunk-Splits bestehen fehlerfrei.
- Fail-Closed-Tests beweisen: bei injiziertem Fehler geht 0 Byte an den Mock-Upstream.
- `system`-Prompts und `CLAUDE.md`-Inhalte werden nachweislich gescannt.

---

### Phase 2: MCP-Privacy-Proxy, CPU-ONNX-NER & Projekt-Policies (Wochen 2–3)
Ziel: Vollständige Abdeckung aller 5 Daten-Tore inkl. unstrukturierter PII (Namen/Kunden/Adressen) und MCP-Ökosystem.

- [ ] **P2.1 — MCP-Proxy (Tore 4 & 5 nativ):**
  - `mcp-wrap` für `stdio`-MCP-Server und HTTP/SSE-Proxy für Remote-MCP-Server.
  - Rehydrierung eingehender `tools/call`-Argumente (damit lokale Tools echte Pfade/IDs erhalten) + vollständiger Scan der `tools/call`-Antworten vor Rückgabe ans LLM.
  - Deterministische Sortierung von `tools/list` (Cache-Schutz).
- [x] **P2.2 — Stufe-2 CPU-NER-Engine (ONNX):**
  - Integration eines lokalen, quantisierten multilingualen/deutschen ONNX-Modells (CPU-only, optional abschaltbar per Flag für Ultra-Low-Latency-Modus).
  - Code-Awareness-Filter gegen False Positives in Source-Code.
  - Modell-Integritätsprüfung (SHA-256) beim Laden.
- [x] **P2.3 — Konfigurations- & Policy-System:**
  - Globale Config (`~/.config/localshield/policy.toml`) + projektlokale Overrides (`.localshield.toml`).
  - Benutzerdefinierte Mandanten-/Projekt-Wörterbücher (z. B. Firmennamen, Projektnamen, interne Codenamen -> sofortiges deterministisches Matching als `<KUNDE_N>`).
  - Vordefinierte Presets: `dev-strict`, `dach-kmu-dsgvo`, `kanzlei-203-stgb`.
- [x] **P2.4 — Compliance-Report-Generator:**
  - Exportierbare Prüfquittungen (JSON/CSV/Markdown/HTML) mit Hash-Chain-Verifikation (`audit verify`).

**Definition of Done (Phase 2):**
- End-to-End-Test mit echtem lokalen MCP-Testserver beweist: Tool erhält rehydrierte Argumente, und `.env`/IBAN in der Tool-Antwort wird vor dem LLM zuverlässig geschwärzt/blockiert.
- ONNX-NER erkennt deutsche Personen-/Firmennamen mit `< 30 ms` Median-Latenz auf CPU ohne GPU.

---

### Phase 3: Native Desktop-Tray-App (Wochen 3–5)
Ziel: Nicht-CLI-affine DACH-KMU-Nutzer und Entwickler mit poliertem Desktop-Komfort (Windows, macOS, Linux).

- [ ] **P3.1 — Desktop-Tray-App (Empfehlung: Tauri v2):**
  - System-Tray-Icon mit Ampel-Status (Aktiv / Blockiert / Pausiert / Fehler).
  - Live-Activity-Feed (Echtzeit-Übersicht der erkannten & geschützten Events — strikt ohne Klartext!).
  - One-Click-Integrations-Assistent (generiert/prüft Env-Konfiguration für Claude Code, Codex, Cursor).
  - Visueller Policy- & Mandanten-Wörterbuch-Editor + One-Click-Audit-Export.
- [ ] **P3.2 — Installer & Packaging:**
  - Signierbare Builds für macOS (`.dmg`), Windows (`.msi`/`.exe`), Linux (`.AppImage`/`.deb`).

---

### Phase 4: Team- & Enterprise-Compliance (Post-MVP / Monetarisierung)
- [ ] Zentrale, signierte Policy-Verteilung für Teams (Git/HTTPS-Pull mit Signaturprüfung).
- [ ] OS-Keychain-Integration für Upstream-API-Keys & MCP-Credentials (Synergie mit Projekt 3.5).
- [ ] Signierte Monats-Compliance-Nachweise für Datenschutzbeauftragte (DSGVO Art. 25/32, EU AI Act Art. 50 Dokumentation).

---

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
| **Desktop-UI Agent** *(ab Phase 3)* | Tauri-v2-Tray-App, Live-Feed-UI, Setup-Assistent, Packaging | `apps/desktop/` |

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

## 9. Lebendes Arbeitsprotokoll (Live-Status für Übergaben)

> **Anweisung an alle Agenten:** Dieser Abschnitt wird fortlaufend aktualisiert. Alte erledigte Handover-Einträge können nach Phasenabschluss kompakt archiviert werden.

### 9.1 Aktuelles Status-Board

| ID | Arbeitspaket | Phase | Status | Bearbeiter / Agent | Notizen / Link |
|---|---|---|---|---|---|
| P0.1 | Kern-ADRs (Name, Tech-Stack, Platzhalter, Lizenz) finalisieren | Phase 0 | `DONE` | User + Architect | `localshield`, Rust+Tauri v2+`ort`, `<TYPE_N>`, MIT |
| P0.2 | Rust Cargo-Workspace, MIT-Lizenz & CI aufsetzen | Phase 0 | `DONE` | Architect | Cargo-Workspace (8 Crates), MIT-`LICENSE`, `AGENTS.md`, CI, `localshield-core` Traits/Typen & 46 Tests grün |
| P0.3 | DACH- & Secret-Gold-Testkorpus + Protokoll-Fixtures | Phase 0 | `DONE` | Detector & DACH / QA | 100 % synthetischer Gold-Korpus (`testdata/dach-corpus/` + `testdata/protocols/`) inkl. Wavect-Suite, False-Positive-Suite, Anthropic/OpenAI-SSE- & MCP-Fixtures + Selbstprüf-Tests (54/54 Tests grün) |
| P1.1 | Stufe-1-Detektoren (Secrets + DACH/EU-Prüfziffern) | Phase 1 | `DONE` | Detector & DACH | `localshield-detector::Stage1Detector` für alle 5 Tore, typisierte Allowlists und deterministische Überlappungsauflösung. Alle 53 Korpusfälle stimmen exakt mit Stufe 1 überein. |
| P1.2 | Session-Vault & Fail-Closed Policy-Engine | Phase 1 | `DONE` | Proxy & Streaming | `crates/localshield-vault`: `InMemoryVault` (TTL, Zeroize, Collision-Protection, Kapazitätsgrenzen), `RulePolicyEngine` (Entity/Gate/Rule-Regeln, IP-/Tech-Allowlists, Presets) & `FailClosedPipeline` + Stage-Guards (30/30 Tests grün inkl. Gate-2-Policy-vor-Overlap- & Secret-Overlap-Fixes) |
| P1.3 | Loopback-HTTP-Proxy (Anthropic & OpenAI APIs) | Phase 1 | `DONE` | Proxy & Streaming | `localshield_proxy::Proxy` auf `127.0.0.1`, drei POST-Routen, alle fünf Tore, Session-serialisierter 3-Phasen-Request-Scan (`Preflight`/`Reserve`/`Redact`) ohne `Allowed`-Token-Spam, JSON/JSONL/Plaintext-`tool_result`, JSON und SSE inkl. `Rehydrated`-Audit. 21 HTTP-Integrationstests mit lokalen Mocks grün. |
| P1.4 | Streaming-Rehydrator (SSE + JSON-Tool-Args) | Phase 1 | `DONE` | Proxy & Streaming | `localshield-streaming::SseRehydrator` für Anthropic Messages, OpenAI Chat Completions und Responses. 17/17 Streaming-Tests grün. |
| P1.5 | CLI (`start`, `scan`, `audit`, `doctor`) & Audit-Log | Phase 1 | `DONE` | MCP & CLI | `localshield-audit` (Append-only JSONL, SHA-256 Hash-Chain, JSON/CSV/Markdown Export) & `localshield-cli` (`start`, `scan`, `audit`, `doctor`, `0600` Export-Quittungen) — 12/12 Tests grün |
| Gate 2 | Sicherheits- & Anti-Fake-Success-Audit (Welle 1B) | Phase 1 | `DONE` | QA & Security | Vollständiges Invarianten- & Anti-Fake-Success-Audit aller Phase-1-Crates; alle gefundenen Sicherheits-, Protokoll- & Audit-Defekte (`G2-1`–`G2-8`) Regressionstest-first behoben + alle 6 Gate-2-Checklistenpunkte verifiziert (155 Debug / 156 Release Tests grün, 0 Clippy-/Rustdoc-Warnungen) |
| P1.6 | Empirischer Benchmark & Validierungsbericht | Phase 1 | `DONE` | QA & Security | Automatisierte Offline-Benchmark-Suite (`crates/localshield-cli/tests/empirical_benchmark.rs`) + Messbericht (`docs/benchmarks/P1.6-empirical-benchmark.md`): 100 % Precision/Recall/F1 (118/118 Stufe-1-Funde, 0 FP), 50-KiB-Latenz P50 1,675 ms / P95 2,042 ms (`< 5 ms`), Claude-Code-/Codex-Sessions & 7/7 Fail-Closed-Chaos-Szenarien (0 Upstream-Bytes) grün |
| P2.1 | MCP-Proxy (`stdio` + Streamable HTTP) | Phase 2 | `DONE` | MCP & CLI (P2.1) | `mcp-wrap`, `mcp-proxy`, Tore 4/5, lokale Rehydrierung, Remote-Redaction, sortierte Tool-Listen. 20 neue Tests grün. [Bedienung DE/EN](docs/mcp.md) |
| P2.2 | Stufe-2 CPU-ONNX-NER + Code-Awareness | Phase 2 | `DONE` | Detector & DACH (Carbon, Codex) | DE/EN-Modell über `ort`, SHA-256, Codefilter und `--no-ner` in HTTP, MCP und Scan. 18/18 NER-Spannen, CPU-Median 0,701 ms. [Messbericht](docs/benchmarks/P2.2-cpu-ner.md) |
| P2.3 | Projekt-Policies & Mandanten-Wörterbücher | Phase 2 | `DONE` | MCP & CLI (Codex) | TOML-Layering, drei Presets, UTF-8-Literal-Wörterbücher (`<KUNDE_N>`), HTTP/MCP/Scan-Integration; `docs/policy.md`, 9 neue Tests grün. |
| P2.4 | Compliance-Report-Generator | Phase 2 | `DONE` | MCP & CLI (P2.4) | JSON/CSV/Markdown/HTML, vollständige Kettenprüfung vor Filterung, HTML DE/EN ohne externe Ressourcen; P2.4 isoliert vollständig grün, gemeinsamer Integrationsstand siehe §9.2 |
| Gate 3 | Coding-Agent-Smoke-Test | Phase 1 | `DONE` | Codex | 3/3 lokal bestanden mit Codex CLI 0.179.0 und simuliertem Responses-Upstream. Keine Live-API. |
| Gate 4 vor Phase 2 | CLI und HTTP-Proxy im Alltag | Phase 1 | `NO_GO` | Codex · QA | Im Stand `9ef5eb4` scheitert die Rückgabe von harmlosem Rust-Code nach einem Codex-Dateizugriff. Alltagseinsatz fehlt. [Prüfbericht](docs/benchmarks/Gate-4.md) |
| Gate 4 vor Phase 3 | Nutzung des Kerns in realen Projekten | Phase 2 | `NO_GO` | Codex · QA | Die ursprünglichen Gegenproben und die [Astra-Nachprüfung](Astra6.3Report.md) bestehen. Wiederholte Nutzung und unabhängiges Testerfeedback stehen aus. [Ursprünglicher Prüfbericht](docs/benchmarks/Gate-4.md) |
| Gate 4 · Erkennung | Fehlalarme und übersehene Funde im Quellcode | Phase 2 | `DONE` | Codex · Detector & QA | 96/96 harmlose Tool-Ergebnisse unverändert, 640/640 Gegenproben mit sensiblen Nachbarwerten korrekt. [Testanleitung](testdata/code-safety/README.md) und [Nachprüfung](docs/benchmarks/Gate-4-code-safety.md) |
| Gate 4 · Stresstest | Unabhängige Gegenproben zur Erkennung | Phase 2 | `DONE` | Codex · QA | Der [Fehlerreport](docs/benchmarks/Gate-4-detection-review.md) und die [117 ursprünglichen Abweichungen](testdata/code-safety/review-baseline.tsv) dokumentieren den Stand vor der Korrektur. |
| Gate 4 · Astra 6.3 | Korrekturen der Erkennungslogik A–L | Phase 2 | `DONE` | Codex · Detector, Proxy und QA | [Strikte Nachprüfung](Astra6.3Report.md) mit 182/182 erfüllten Sollfällen. 68 Zugangswerte, 60 PII-Fälle und 54 unveränderte Kontrollen. Keine offenen Ausnahmen. |
| P3.1 | Native Desktop-Tray-App (Win/macOS/Linux) | Phase 3 | `TODO` | — | Start bis zur erneuten Gate-4-Abnahme zurückgestellt. |
| Bericht | Problem, Funktionsumfang und Grenzen für Einsteiger | Phase 2 | `IN_PROGRESS` | Codex · Dokumentation | Lokalen Arbeitsstand mit Implementierung, Messberichten und Tests abgleichen. |

### 9.2 Agent-Handover-Log

| Datum (UTC/Lokal) | Agent / Rolle | Erledigt | Verifikation | Nächster Schritt |
|---|---|---|---|---|
| 2026-12-21 | Initialisierung / Architect | `HANDOFF.md` vollständig aus Projekt 3.2 des Basis-Berichts erstellt (Vision, Invarianten, 5 Daten-Tore, DACH-Spezifikation, Wettbewerbs-Gegenmaßnahmen, ADRs, Roadmap, Agent-Protokoll). | Abgleich gegen `Softwarelücken_im_KI-Ökosystem_(H2_2026).pdf` (Abschnitte 1, 2, 3.2, 3.3, 3.5, 4, 5). | User bestätigt ADR-001/002/003/005. |
| 2026-12-21 | Architect | ADR-001 (`localshield`), ADR-002 (`Rust + Tauri v2 + ort`), ADR-003 (`<TYPE_N>`) und ADR-005 (`MIT`) gemäß User-Entscheidung auf `ACCEPTED` gesetzt; Cargo-Workspace-Module, Config-Pfade und Status-Board aktualisiert (`P0.1` -> `DONE`, `P0.2` & `P0.3` -> `READY`). | Alle Verweise auf `<app>`, `TBD` und offene Phase-0-ADRs konsistent aktualisiert. | **P0.2** (Rust Cargo-Workspace + MIT-LICENSE + CI) und **P0.3** (DACH-/Secret-Gold-Testkorpus & Protokoll-Fixtures) parallel starten. |
| 2026-12-22 | Architect | **P0.2 umgesetzt:** Git-Repo (`main`) initialisiert; Cargo-Workspace (`Cargo.toml`, `Cargo.lock`, `clippy.toml`, `rust-toolchain.toml`, `.gitignore`) mit 8 Crates unter `crates/localshield-*` angelegt (`core`, `detector`, `vault`, `streaming`, `proxy`, `mcp`, `audit`, `cli`); MIT-`LICENSE`, schlanke `AGENTS.md` (33 Zeilen) und GitHub-Actions-CI (`.github/workflows/ci.yml` für Linux/macOS/Windows + MSRV 1.85) erstellt. In `crates/localshield-core` alle Kern-Traits (`Detector`, `SessionVault`, `PolicyEngine`, `AuditSink`) und Typen (`Gate`, `SensitiveString`, `Span`, `Placeholder`/`PlaceholderTag` inkl. `pending_suffix_len`, `EntityType`, `Finding`, `Action`/`Reversibility`, `AuditEvent`, `ShieldError` mit Fail-Closed-HTTP-Mapping) samt Contract-Integrationstest (`tests/contract.rs`) implementiert. | `cargo fmt --all --check`, `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (46/46 Tests grün: 37 Unit + 8 Contract + 1 CLI), `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` — alle 0 Warnungen/Fehler. | **P0.3** (DACH-/Secret-Gold-Testkorpus + SSE-/Protokoll-Fixtures) umsetzen und **Gate 1** (`crates/localshield-core` Trait-Review + Gold-Testkorpus) abnehmen, danach Start von P1.1/P1.2/P1.4. |
| 2026-12-22 | Detector & DACH / QA | **P0.3 umgesetzt:** 100 % synthetischen Gold-Testkorpus unter `testdata/` erstellt und per Rust-Integrationstests selbst-verifiziert. **Korpus (`testdata/dach-corpus/`):** `wavect_regression.json` (12 gruppierte ES-IBANs, 10 weitere EU-IBANs DE/AT/CH/FR/NL/IT, 5 adjazente-Wort-IBAN-Cases, AT-SVNR Mod-11, DE Steuer-ID 2-/3-fach ISO 7064, DE Steuernummer, DE/AT/CH USt-IdNr., CH-AHV EAN-13, Luhn-Karten, DACH-Telefon, E-Mail, öffentl. IPs), `business_docs.json` (Rechnung, DACH-Vertrag, Support-Ticket, `CLAUDE.md` Tor 2, CRM-Tool-Result Tor 5, MCP-Tool-Args Tor 4 — Stufe 1 + Stufe 2 annotiert), `secrets.json` (Anthropic/OpenAI/AWS/GCP/Stripe/GitHub/GitLab/Slack/HF-Keys, dekodierbare Fake-JWTs, PEM/OpenSSH-Keys, DB-URIs, Basic-Auth, `.env`, High-Entropy mit Kontext, Prod-Logs), `false_positives.json` (Git-SHAs, UUIDs/ULIDs, Rust/TS-Code & Generics, High-Entropy ohne Kontext, RFC1918/Loopback/RFC-5737-IPs, Preise/Daten/Versionen, Bestellnummern/ISBNs, Prüfziffern-ungültige Fast-Treffer) sowie 4 Rohdateien unter `testdata/dach-corpus/samples/` und `testdata/README.md`. **Protokoll-Fixtures (`testdata/protocols/`):** Anthropic `/v1/messages` (String- & Block-`system` mit `cache_control`, `document`, `thinking`, `tool_use`, `tool_result`, Fail-Closed-Secret-Block, Non-Streaming + SSE inkl. Chunk-Splits, JSON-Escaping in `input_json_delta`, One-Way- & Kollisionsschutz), OpenAI `/v1/chat/completions` + `/v1/responses` (alle 5 Tore + SSE-Streams mit `.expected.json`) sowie MCP `tools/call` & unsortiertes `tools/list`. **Verifikationstests:** `crates/localshield-detector/tests/gold_corpus.rs` (mathematische Prüfziffern-, Span-, Gate- und EntityType-Abdeckung), `crates/localshield-streaming/tests/sse_fixtures.rs` (SSE-Chunk-Split- & JSON-Escaping-Rehydrierung), `crates/localshield-proxy/tests/protocol_fixtures.rs`, `crates/localshield-mcp/tests/mcp_fixtures.rs`. | `cargo fmt --all --check`, `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (54/54 Tests grün: 37 core-Unit + 8 Contract + 1 CLI + 2 Gold-Korpus + 3 SSE + 2 Protocol + 1 MCP), `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` — alle 0 Warnungen/Fehler. | **Gate 1** (`localshield-core` + Gold-Testkorpus) abnehmen; danach paralleler Start von **P1.1** (Stufe-1-Detektoren), **P1.2** (Session-Vault & Fail-Closed Policy-Engine) und **P1.4** (Streaming-Rehydrator). |
| 2026-12-22 | Proxy & Streaming | **P1.2 umgesetzt (`crates/localshield-vault`):** (1) `src/vault.rs`: Thread-sichere, RAM-only `InMemoryVault` (`SessionVault`) mit deterministischem `(EntityType, normalized) <-> <TYPE_N>`-Mapping, Sliding-TTL (`Clock`/`SystemClock`/`ManualClock`), Kapazitäts-/Längenlimits (`VaultConfig`), ADR-003-Kollisionsschutz (`reserve`/`reserve_in_text`), Strictest-Reversibility-Upgrade, redigiertem `Debug`, `SensitiveString`-Zeroize bei `end_session`/TTL/`clear_all`/`Drop` (auch bei poisoned lock) und Fail-Closed-Fehlerpfaden. (2) `src/policy.rs`: Deterministische `RulePolicyEngine` (`PolicyEngine`) mit Präzedenz `rule_actions > gate_entity_actions > entity_actions > category_default`, Built-in-Presets (`DevStrict`, `DachKmuDsgvo`, `Kanzlei203Stgb`), Non-Public-IP-Allowlist (`is_non_public_ip`: RFC 1918, Loopback, Link-Local, ULA, CGNAT, RFC 5737/3849, IPv4-mapped IPv6), Stage-2-NER-Tech-Term-Allowlist & Confidence-Threshold sowie Fail-Closed-Konfigurationsprüfung (`allow_secret_allowlisting`-Schutz). (3) `src/pipeline.rs`: Strenger Fail-Closed-Wrapper für jede Pipeline-Stufe (`guard_stage`, `guard_stage_with_budget`, `guard_stage_with_timeout`, `StageBudgets`), deterministische `resolve_overlaps`, `FailClosedPipeline` (Tore 1–5, Block-Prüfung vor Vault-Schreibzugriff, aggregierte Zero-Plaintext-Audit-Events, Rehydrierungs-Wrapper). (4) `tests/vault_policy_pipeline.rs`: 10 Integrations-, Chaos-, Gold-Korpus-Policy- & 16-Thread-Concurrency-Tests (+ 18 Unit-Tests). **Geänderte Dateien:** `crates/localshield-vault/Cargo.toml`, `crates/localshield-vault/src/{lib,vault,policy,pipeline}.rs`, `crates/localshield-vault/tests/vault_policy_pipeline.rs`, `Cargo.lock`, `HANDOFF.md`. | `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` (115 passed, 0 failed; davon 28/28 in `localshield-vault`: 18 Unit + 10 Integration/Chaos), `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` — alle 0 Warnungen/Fehler. | Nach Abschluss von **P1.1** und **P1.4**: Integration in **P1.3** (Loopback-HTTP-Proxy unter `crates/localshield-proxy`) mit `InMemoryVault`, `RulePolicyEngine` und `FailClosedPipeline`. |
| 2026-12-22 | Detector & DACH | **P1.1 umgesetzt** in `crates/localshield-detector/` (`Cargo.toml`, `src/{lib,secrets,identifiers,contacts,tests}.rs`, `tests/gold_corpus.rs`) und `HANDOFF.md` §9. Secret-Muster inkl. JWT-Struktur und kontextgebundener Shannon-Entropie, SEPA-IBANs, DACH-IDs, Karten, Kontakte, IP-Modi und exakte typgebundene Allowlists. `validate_findings` prüft die Ergebnisse. Unvollständige Schlüsselblöcke, widersprüchliche Secret-Spannen und übermäßige Überlappungen (Summe der Kandidatenlängen über 8× Eingabelänge) liefern einen redigierten Fehler. | Offline auf CPU bestanden. `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` (115 bestanden, nur die Latenzmessung im Debug-Build ausgenommen). `cargo test --release -p localshield-detector --offline --locked -- --nocapture` (28/28, 50 KiB synthetische Logs in 1,77 ms Median über 31 Durchläufe). 118 erwartete Stufe-1-Treffer in 53 Fällen einschließlich 12 Negativfällen, identische Typen, UTF-8-Bytebereiche und Normalisierungen, keine Zusatztreffer. | **P1.3** kann `Stage1Detector::default()` über den Core-Trait in die Fail-Closed-Pipeline einbinden. Zeitlimits am Aufrufer durchsetzen und die tatsächlichen Upstream-Bytes am Mock prüfen. |
| 2026-12-22 | Proxy & Streaming | **P1.4 umgesetzt** in `crates/localshield-streaming/` (`Cargo.toml`, `src/{lib,sse,protocol,delta}.rs`, `tests/sse_fixtures.rs`, `tests/sse_fixtures/streaming.rs`) und `HANDOFF.md` §9. SSE-Framing über beliebige Byte-Grenzen, separate Platzhalterpräfixe je Kanal, JSON-Escaping für Tool-Argumente und Responses-Abschlussdaten. Nur freigegebene Vault-Werte werden rehydriert. Tool-Events warten in Originalreihenfolge auf ein valides JSON-Objekt. Grenzen von 4 MiB je Eingangsframe, 8 MiB für gepufferte Frames und Feldkopien, 8192 Frames und 256 Tool-Aufrufen pro Antwort. Fehler brechen den Stream endgültig ab. | Offline auf CPU. `cargo fmt --all --check` und `cargo clippy --all-targets -- -D warnings` grün. `cargo test --workspace` 121 bestanden, 0 Fehler, 1 Latenztest im Debug-Build übersprungen. `cargo test --workspace --release` 122/122 bestanden. 17 Streaming-Tests inkl. bytegenauem Sollvergleich aller drei Gold-Streams mit 1-Byte-Chunks und je 127 Zufallsaufteilungen, parallelen Calls, One-Way-Schutz, Parser-, Vault-, Panic- und Timeout-Fehlern. Zusätzlicher lokaler Integrationstest mit P1.1/P1.2 über alle fünf Tore und Rustdoc für das Crate grün. | **P1.3** wählt das Protokoll je Route und bindet `FailClosedPipeline::resolve_placeholder` über `SseRehydrator::with_resolver` an. Pro Antwort `push` und am EOF `finish` aufrufen. Bei Fehler die Übertragung abbrechen. |
| 2026-12-22 | Repo-Setup | `.gitignore` für Rust/Cargo, Fuzzing/Coverage, `localshield`-Laufzeitartefakte/Audit-Logs/ONNX-Modelle, Secrets/Keys (mit Negationen für synthetische `testdata/`-Fixtures), Tauri v2/Node (Phase 3), OS/IDE und Logs vervollständigt; initialen Commit erstellt und privates GitHub-Repository `TheLukas110/localshield` angelegt und gepusht. | `git check-ignore -v` bestätigt alle Schutz- und Negationsregeln (`.swp`, `target/`, `.env` ignoriert; `sample_prod.log` und `sample.env.fixture` behalten). | **P1.3** (Loopback-HTTP-Proxy) starten. |
| 2026-12-22 | Proxy & Streaming | **P1.3 umgesetzt** in `crates/localshield-proxy/` (`Cargo.toml`, `src/{lib,http,json,request,response}.rs`, `tests/http.rs`), `Cargo.lock` und `HANDOFF.md`. Axum auf IPv4-Loopback für `/v1/messages`, `/v1/chat/completions` und `/v1/responses`. Feste HTTPS-Ziele oder lokales HTTP auf `127.0.0.1`, ausgewählte Provider-Header, keine Redirects oder Umgebungsproxys. Eine Session pro Instanz. P1.1/P1.2 prüfen alle fünf Tore vor dem ersten Upstream-Zugriff. JSON-Änderungen erhalten unveränderte Bytes und Cache-Marker. Rehydrierung für JSON und P1.4-SSE inkl. Tool-Argumenten. 8 MiB je JSON-Body, 2 s je Verarbeitungsschritt im Worker. Nicht prüfbare Dateiinhalte und mehrdeutiges JSON werden blockiert. | Offline auf CPU mit synthetischen Fixtures. `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` und Rustdoc für das Proxy-Crate grün. `cargo test --workspace` mit 134 bestandenen Tests, 0 Fehlern und einem im Debug-Profil übersprungenen Latenztest. `cargo test --workspace --release --offline --locked` mit 135/135 inkl. Latenztest. 13 neue HTTP-Tests prüfen u. a. die exakten Upstream-Bytes, Cache-Stabilität, alle drei SSE-Streams und 0 TCP-Verbindungen bei Blockierung, Parserfehlern, Scanner-Panik, Timeout sowie Policy-, Vault- und Audit-Fehlern. | **P1.5** kann die Pipeline mit Audit-Sink über `Proxy::with_pipeline` einbinden und den Server über `bind(port)` und `serve()` starten. |
| 2026-12-22 | MCP & CLI | **P1.5 umgesetzt** in `crates/localshield-audit/` (`Cargo.toml`, `src/{lib,sha256,time,chain,export}.rs`, `tests/audit_log.rs`), `crates/localshield-cli/` (`Cargo.toml`, `src/{lib,main,args,start,scan,audit_cmd,doctor}.rs`, `tests/cli_e2e.rs`) und `HANDOFF.md` §9 (keine neuen externen Crates). **`localshield-audit`:** Pure-Rust FIPS 180-4 SHA-256 (`salted_hash_prefix`), UTC-RFC-3339-Formatierung, Append-only Hash-chained JSONL `JsonlAuditSink` (Unix `0600`, Rollback bei Schreibfehler, Fail-Closed-Kettenprüfung beim Öffnen via `verify_bytes`), `verify_file`/`read_records`, Filterung und Export als JSON-, CSV- (RFC 4180 + Formel-Injektionsschutz) und Markdown-DSGVO-Art.-25/32-Prüfquittung (mit Hinweis §1.3). **`localshield-cli`:** `start` (strikt `127.0.0.1`, Live-Counter + Zero-Plaintext-Stderr-Summary), `scan <path>` (rekursiv, Symlink-/Binary-Schutz, `CLAUDE.md`/`AGENTS.md` -> `system_prompt`, Text/JSON, optional `--audit-log`), `audit [show|verify|export]` (immer vorherige Hash-Chain-Verifikation) und `doctor` (rein lokal, Key-/Proxy-Werte niemals im Klartext). `mcp-wrap` bleibt Platzhalter für P2.1 (Exit-Code 2). | Offline auf CPU ohne neue Abhängigkeiten. `cargo fmt --all --check`, `cargo clippy --all-targets --offline -- -D warnings` und `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline --locked` grün (0 Warnungen/Fehler). `cargo test --workspace --offline`: **145 passed, 0 failed, 1 ignored** (Debug-Latenztest). `cargo test --workspace --release --offline --locked`: **146/146 passed** (inkl. 3 Audit-Unit, 4 Audit-Integration inkl. Tamper-Matrix & 8-Thread-Concurrency, 5 CLI-E2E-Tests). | **Gate 2** (Sicherheits- & Anti-Fake-Success-Check) und danach **P1.6** starten. |
| 2026-12-22 | QA & Security | **Gate 2 (Sicherheits- & Anti-Fake-Success-Audit nach Welle 1B) umgesetzt & nachgeschärft:** Vollständiges Audit aller Phase-1-Crates gegen `HANDOFF.md` §2/§3/§7 und alle 6 Gate-2-Kriterien (`127.0.0.1`-Loopback-Default, Fail-Closed mit 0 Upstream-Connections, Tor #2 `system`-String & Block-Array, 1-Byte-SSE-Fuzzing inkl. Tool-JSON-Sonderzeichen-Escaping, Zero-Plaintext auf Disk/Audit/Logs, keine `Err(_) => {}` oder abgeschwächten Assertions). **Gefundene & Regressionstest-first behobene Defekte:** (1) `G2-1` (`HIGH`, `crates/localshield-vault/src/pipeline.rs`): `Secret > Pii` in `resolve_overlaps` + Policy-Auswertung **vor** Overlap-Auflösung in `FailClosedPipeline::inspect`, sodass kein `Action::Allow`-Container (Allowlist/Tech-Term) innere PII/Secrets verschlucken kann, kein `Action::Redact*`-Span ein überlappendes `Action::Block` herabstuft und partiell überlappende unenthaltene Secrets über Detektorgrenzen hinweg Fail-Closed (`503`) blockieren statt ungeschützte Restbytes zu leaken. (2) `G2-2` & `G2-5` (`HIGH`, `crates/localshield-proxy/src/{lib,request}.rs`): Atomarer 3-Phasen-Scan (`Preflight` -> Session-gelocktes `Reserve` -> `Redact`) mit Dirty-Token-Tracking (`redact_if_needed` + einmaliges `record_allowed` nur bei komplett fundfreien Requests); verhindert Vault-Verschmutzung bei geblockten Multi-Field-Requests, eliminiert dutzende `Allowed`-`fdatasync`-Writes pro Request auf Schema-Strings (`"model"`, `"role"`, `"type"`) sowie Doppel-Scans und verhindert `Reserve`/`Redact`-Races bei parallelen Requests auf derselben Session. (3) `G2-3` & `G2-6` (`HIGH`, `crates/localshield-proxy/src/request.rs`): `Pass::credential` mit Wort-/camelCase-Grenzen, sauberem JSON-Quoting, Schutz bereits geschwärzter `<TYPE_N>`-Platzhalter in Multi-Turn-Verläufen (verhindert Re-Redaction `<ENV_SECRET_1>` -> `<ENV_SECRET_2>` bzw. falsches HTTP `422` auf `<API_KEY_1>`) und Voll-Span-Prüfung (`0..raw_val.len()`), sodass gemischte Passwort+Token-Werte unter `RedactOneWay` niemals Passwort-Präfixe im Klartext leaken. (4) `G2-4` (`MEDIUM`, `crates/localshield-proxy/src/{http,response}.rs`): Fail-Closed-`AuditAction::Rehydrated`-Aufzeichnung (`record_rehydrated_batch`) für JSON- und SSE-Rehydrierung. (5) `G2-7` (`HIGH`, `crates/localshield-proxy/src/{request,response}.rs`): `tool_result` unterscheidet valides Einzel-JSON, mehrzeiliges JSONL/NDJSON (inkl. `\uXXXX`-Dekodierung & Credential-Scan) und geklammerten Klartext (`Cargo.toml`, `[INFO] ... [OK]`) ohne falsche `422`-Abbrüche, während Duplicate-Key-/Tiefe-JSON-Payloads weiterhin Fail-Closed (`422`) scheitern; außerdem SDK-konforme `null`-/Empty-Behandlung für `tool_calls`/`function_call`/`instructions`/`tools`/`stream` und leere Anthropic-`tool_result`/`system`-Arrays. (6) `G2-8` (`MEDIUM`, `crates/localshield-cli/src/audit_cmd.rs`, `crates/localshield-audit/src/chain.rs`): `audit export --output` erzwingt `0600` Dateirechte auf Unix; `JsonlAuditSink::record` rollt Dateilänge auch bei `sync_data`-Fehlern zurück (mit Poison-Guard). **Geänderte Dateien:** `crates/localshield-vault/src/pipeline.rs`, `crates/localshield-vault/tests/vault_policy_pipeline.rs`, `crates/localshield-proxy/src/{lib,http,request,response}.rs`, `crates/localshield-proxy/tests/http.rs`, `crates/localshield-audit/src/chain.rs`, `crates/localshield-cli/src/audit_cmd.rs`, `crates/localshield-cli/tests/cli_e2e.rs`, `HANDOFF.md`. | Offline auf CPU. `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` und `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` grün (0 Warnungen/Fehler). `cargo test --workspace`: **155 passed, 0 failed, 1 ignored** (Debug-Latenztest in `localshield-detector`). `cargo test --workspace --release`: **156/156 passed, 0 failed, 0 ignored** (alle bestehenden Tests unverändert grün + 10 Gate-2-Regressions-/E2E-Tests + Disk-Zero-Plaintext- & `0600`-Export-Assertions). | **P1.6** (Empirischer Benchmark: Precision/Recall pro DACH-Kategorie, Latenz P50/P95/P99, Fail-Closed-Messbericht) starten. |
| 2026-12-22 | QA & Security | **P1.6 (Empirischer Benchmark & Validierungsbericht) umgesetzt:** (1) `crates/localshield-cli/tests/empirical_benchmark.rs` (4 Offline-CPU-Benchmarks ohne neue Crates): Gold-Korpus-Precision/Recall/F1 pro `EntityType` & Wavect-Untergruppe (53 Fälle, 118/118 TP, 0 FP, 0 FN = **100,00 % P/R/F1** über alle 17 Stufe-1-Typen, 12/12 gruppierte ES-IBANs, 5/5 adjazente Wörter, 5/5 AT-SVNR, 0 FP-Alarme auf 12 Negativfällen; 18 Stufe-2-NER-Annotationen transparent für P2.2 abgegrenzt); CPU-Latenz P50/P95/P99/Max auf Intel Core i5-7300U @ 2,60 GHz (Stage-1-Detektor 52 KiB DACH+Log: **P50 1,675 ms, P95 2,042 ms, P99 2,101 ms** < 5 ms Ziel; `FailClosedPipeline` ~1 KiB: P50 0,015 ms, 51,6 KiB DACH-PII: P50 2,095 ms / P95 2,162 ms; Loopback-HTTP+SSE `/v1/messages` & `/v1/responses`); Multi-Turn-Coding-Agent-Sessions für Claude Code (`/v1/messages` inkl. Tor #2 `system`/`CLAUDE.md` + `cache_control`, Prompt-Cache-Stabilität `<IBAN_1>`, SSE+Tool-JSON-Rehydrierung, `422`-Secret-Block) & OpenAI Codex (`/v1/responses` + `/v1/chat/completions`) sowie CLI-Binary-Smoke-Test (`audit verify`/`export`/`scan`, 30 Hash-Chain-Events, 0 Klartext-Leaks); Fail-Closed-Chaos-Matrix über 7 Fehlerszenarien (Secret-Block, kaputtes/Duplicate-Key-JSON, Detector-Error/-Panic/-Timeout, Audit-Sink-Fehler) mit **0 Upstream-Requests und 0 Upstream-Bytes**. (2) Messbericht unter `docs/benchmarks/P1.6-empirical-benchmark.md` inkl. Phase-1-DoD-Abnahme und DSGVO-Realismus (§1.3). **Geänderte Dateien:** `crates/localshield-cli/tests/empirical_benchmark.rs`, `docs/benchmarks/P1.6-empirical-benchmark.md`, `HANDOFF.md`. | Offline auf CPU (keine GPU, keine Live-API-Calls). `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` und `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` grün (0 Warnungen/Fehler). `cargo test --workspace`: **159 passed, 0 failed, 1 ignored** (Debug-Latenztest in `localshield-detector`). `cargo test --workspace --release`: **160/160 passed, 0 failed, 0 ignored** (inkl. strikter Release-Latenz-Assertions `< 5,0 ms` für P50 & P95). | **Phase 1 abgeschlossen.** Start von **Phase 2**: **P2.1** (MCP-Proxy `stdio` + Streamable HTTP unter `crates/localshield-mcp`) und **P2.2** (Stufe-2 CPU-ONNX-NER + Code-Awareness). |
| 2026-12-22 | MCP & CLI (P2.4) | **P2.4 umgesetzt:** `crates/localshield-audit/src/{chain,export,lib}.rs`: HTML-Prüfquittung (DE/EN, Art. 25/32, AVV-Hinweis, aggregierte Aktionen/Tore/Entitätstypen, Ereignisse mit SHA-256, HTML-escaping und restriktive CSP; keine externen Ressourcen). `read_verified_records` liefert Kettenkopf und Einträge aus einem einzigen verifizierten Lesevorgang. `crates/localshield-cli/src/{args,audit_cmd}.rs`: Format `html`, unveränderte JSON/CSV/Markdown-Ausgabeformate, vollständige Verifikation vor jeder Filterung/Ausgabe. Nutzung: `localshield audit verify --log audit.jsonl`, `localshield audit export --log audit.jsonl --format html --output receipt.html`. Die Hash-Kette prüft die vorhandenen Datensätze; ein unabhängig gesicherter Kettenkopf ermöglicht den Abgleich gegen vollständige Suffix-Löschung oder Neuberechnung. Tests erweitert in `crates/localshield-audit/tests/audit_log.rs` und `crates/localshield-cli/tests/cli_e2e.rs` (HTML-Regression zunächst rot, anschließend grün; Filter/Leerlog, Escape, alle vier Formate stdout/Datei, Unix `0600`, sämtliche 20 synthetischen verbotenen Klartextwerte, Manipulation außerhalb des Filters -> Exit 1 und keine Ausgabedatei). | Offline/CPU: `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` im isolierten Phase-1-Stand (`9ef5eb4` + ausschließlich P2.4) **grün: 159 passed, 0 failed, 1 ignored** (bestehender Debug-Latenztest). Letzter Lauf `cargo test --workspace` im gemeinsamen Workspace ebenfalls Exit 0 (inkl. P2.4-E2E, lokaler MCP- und Projekt-Policy-Tests). `cargo clippy --all-targets -- -D warnings` dort zuletzt Exit 101 wegen drei `unwrap_used`-Befunden in `crates/localshield-cli/tests/project_policy.rs` (P2.3); `cargo fmt --all --check` dort noch nicht grün wegen Formatabweichungen in parallel bearbeiteten P2.1/P2.3-Dateien. Die isolierte Prüfung belegt den P2.4-Stand unabhängig von diesen Änderungen. `cargo clippy -p localshield-audit --all-targets -- -D warnings` und `cargo test -p localshield-audit` (7/7) grün. | P2.4 funktional abgeschlossen; gemeinsame Workspace-Abnahme nach Integration der parallel bearbeiteten Pakete wiederholen. Keine neuen Abhängigkeiten für P2.4. |
| 2026-12-22 | MCP & CLI (P2.3) | **P2.3 umgesetzt:** `crates/localshield-cli/src/config.rs` lädt globale `~/.config/localshield/policy.toml` (XDG-/Home-Fallback) und nächste projektlokale `.localshield.toml` (Suche ab CWD bzw. Scan-Ziel). Preset-Priorität CLI > Projekt > Global > `dev-strict`; rekursive Policy-Tabellen-Overrides, additive deduplizierte Wörterbücher. Integration in `start`, `scan`, `mcp-wrap` und `mcp-proxy` über `LoadedPolicy::detectors`; explizite Preset-Auswahl in CLI-Options als `Option<PolicyPreset>`. `crates/localshield-detector/src/dictionary.rs`: Aho-Corasick-Literalmatching, UTF-8-Spans, case-sensitive, `DetectorStage::Dictionary`, `dictionary.customer`, `<KUNDE_N>`, alle fünf Tore; begrenzte Konfigurations-/Treffermengen. `crates/localshield-vault/src/{policy,pipeline}.rs`: strikte Config-Validierung, redigiertes Debug, kanonischer Preset-Name, Regressionstest-first Fail-Closed bei unvollständig überdeckten Wörterbuchspannen (503). Wörterbuchwerte auch in ausgegebenen Dateipfaden maskiert; Fehlerdiagnosen enthalten keine Konfigurationsinhalte. **Geänderte Dateien (P2.3):** `.gitignore`, `Cargo.lock`, `crates/localshield-cli/Cargo.toml`, `src/{args,config,lib,mcp,scan,start}.rs`, `tests/{project_policy,cli_e2e,empirical_benchmark}.rs` im CLI-Crate, `crates/localshield-detector/{Cargo.toml,src/{dictionary,lib}.rs}`, `crates/localshield-vault/src/{pipeline,policy}.rs`, `docs/policy.md` (DE/EN), `HANDOFF.md`. | Offline auf CPU. `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` im gemeinsamen Workspace zum Prüfzeitpunkt grün (**181 passed, 0 failed, 1 ignored**: bereits bestehender Release-Latenztest). 7 neue CLI-Integrations- und 2 Dictionary-Unit-Tests: Preset-/Layer-Priorität, IP-Override, alle 5 Tore mit bytegenauem HTTP-Mock, MCP-HTTP-Tool-Args/-Result, Rehydrierung, Cache-Stabilität, Secret-/Overlap-Block ohne Upstream-Request, ungültige Config vor Listener, Audit-Hash-Chain, kein Klartext in Logs/Scan. `cargo test --release -p localshield-detector -- --nocapture`: **30/30**, Stage-1 50-KiB-Median **1,674 ms** (<5 ms). Neue Abhängigkeiten `toml` und `aho-corasick` vorab bezogen; Tests mit `CARGO_NET_OFFLINE=true`, keine Live-API-Calls. | P2.2 kann die optionale NER-Stufe an die von `LoadedPolicy::detectors` gelieferte Kette anhängen. Die parallelen Arbeitspakete P2.1/P2.2/P2.4 bleiben in deren eigener Zuständigkeit. |
| 2026-12-22 | MCP & CLI (P2.1) | **P2.1 umgesetzt.** `localshield-mcp` (`Cargo.toml`, `src/{lib,stdio,http,sse,tests}.rs`, `tests/http.rs`) verarbeitet bidirektionales JSON-RPC über Kindprozess oder Streamable HTTP auf `127.0.0.1:8081/mcp`. Fester Upstream, Sitzungs- und Anfragezuordnung, SSE-Fortsetzung, Vollscan einschließlich strukturierter Ergebnisse, JSON/JSONL und Fehlerdaten, stabile Sortierung von `tools/list` je Seite. Reversible Werte nur für lokale Tool-Argumente mit erneuter Prüfung und Audit. `localshield-cli` (`Cargo.toml`, `src/{args,lib,mcp}.rs`, `tests/{mcp_e2e,fixtures/mcp_server}.rs`), wiederverwendete JSON-Prüfung in `localshield-proxy/src/{json,lib,request,response}.rs` und SSE-Framing in `localshield-streaming/src/{lib,sse}.rs`, `Cargo.lock`, `docs/mcp.md`, `HANDOFF.md` §9. | Offline auf CPU im gemeinsamen Workspace. `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` und Rustdoc der vier betroffenen Crates mit `-D warnings` grün. `cargo test --workspace` **188 bestanden, 0 Fehler, 1 Debug-Latenztest übersprungen**. `cargo test --workspace --release --offline --locked` **189/189**. 15 neue Unit-, 3 HTTP- und 2 CLI-Tests mit synthetischen Daten. Echter Rust-Kindprozess, exakte Upstream-Bytes, 0 TCP-Verbindungen bei eingangsseitiger Blockierung und injizierten Fehlern, SSE mit 1-Byte-Chunks und 127 Zufallsaufteilungen, Klartextprüfung von Audit und stderr. | Pro Wrapper eigener RAM-Vault, kein Austausch mit separatem `localshield start`. HTTP-Clients verwenden nach Initialisierung die lokale Sitzungs-ID. Pro Vertrauensbereich eigene Instanz und pro Prozess eigene Audit-Datei verwenden. Binärinhalte bleiben blockiert. Keine offenen P2.1-Blocker. |
| 2026-12-22 | Detector & DACH (P2.2) | **P2.2 umgesetzt (Stufe-2 CPU-ONNX-NER, SHA-256-Integrität, Code-Awareness & Pipeline-/CLI-Anbindung):** (1) `crates/localshield-detector/src/ner/` (`mod.rs`, `onnx.rs`, `proto.rs`, `tokenizer.rs`, `code_awareness.rs`, `sha256.rs`, `model_builder.rs`) + `assets/{multilingual_ner_int8.pb, multilingual_ner_tokenizer.json}` (189.395 B INT8-quantisiertes DE/EN-ONNX-`ModelProto`, 100 % synthetisch trainiert inkl. isolierter JSON-Feldwerte): Pure-Rust CPU-ONNX-Runtime ohne GPU/Netzwerk/C++-FFI (`external_data`-Path-Traversal Fail-Closed blockiert), verpflichtende Constant-Time-SHA-256-Prüfung (`BUNDLED_NER_MODEL_SHA256 = a0334caa...`) + `[CLS],[SEP]`-Dry-Run vor Nutzung, WordPiece-Subword-Sliding-Window mit exakten UTF-8-Byte-Offsets und akademischer Titel-Klammerung (`Dr.`/`Prof.`) für konsistente `<PERSON_N>`-Vault-Treffer über Prosa und isolierte JSON-Tool-Felder hinweg. (2) 4-stufige **Code-Awareness** (`CodeContext`: Markdown-Code-Fences, Inline-Backticks, `ContentHint::Code`-Kommentar-/String-Lexer, Identifier-/Generics-/Syntax-Filter, ADR-003-`<TYPE_N>`-Schutz, 115+ Tech-Allowlist synchronisiert mit `[policy].tech_terms`/`allowlist_tech_terms`, strengere Code-Confidence `0.80` vs. Prosa `0.58`). (3) **Pipeline-, TOML- & CLI-Integration** (`crates/localshield-cli/src/{config,args,lib,start,scan,mcp,doctor}.rs`, `docs/policy.md`): `LoadedPolicy::detectors` hängt `Stage2NerDetector` standardmäßig an `Stage 1 -> Dictionary -> Stage 2 NER` für `start`, `scan`, `mcp-wrap` und `mcp-proxy` an; optional abschaltbar per `--no-ner` bzw. `[ner] enabled = false` (Ultra-Low-Latency-Modus ohne Modell-Load), erzwingbar per `--ner`, eigenes lokales ONNX-Tripel per `--ner-model`/`--ner-tokenizer`/`--ner-sha256` bzw. `[ner]` (Fail-Closed Exit 2 vor Socket-Bind); `scan` nutzt dateitypbasierte `ContentHint`-Klassifikation + Vorrang von Stufe 1/Dictionary vor überlappenden NER-Spannen; `doctor` verifiziert das gebündelte ONNX-Modell (`stage2_ner`). **Geänderte/neue Dateien (P2.2):** `crates/localshield-detector/src/lib.rs`, `crates/localshield-detector/src/ner/{mod,onnx,proto,tokenizer,code_awareness,sha256,model_builder}.rs`, `crates/localshield-detector/assets/{multilingual_ner_int8.pb,multilingual_ner_tokenizer.json}`, `crates/localshield-detector/tests/stage2_ner.rs`, `crates/localshield-cli/src/{args,config,doctor,lib,mcp,scan,start}.rs`, `crates/localshield-cli/tests/stage2_ner_e2e.rs`, `docs/policy.md`, `HANDOFF.md`. | 100 % offline auf CPU (keine GPU, keine neuen externen Crates, keine Live-API-Calls). `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` und `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` grün (0 Warnungen/Fehler). `cargo test --workspace`: **199 passed, 0 failed, 2 ignored** (Debug-Latenztest + On-Demand-Asset-Generator). `cargo test --workspace --release`: **200 passed, 0 failed, 1 ignored**. Gold-Korpus-Verifikation: **18/18 Stufe-2-NER-Annotationen + 118/118 Stufe-1-Annotationen exakt**, **0 False Positives** auf `false_positives.json`, `wavect_regression.json`, `secrets.json` & Rust/TS-Code. CPU-Latenz (Release, 291 B DACH-Rechnungschunk, 51 Läufe): **P50 = 6,882 ms, P95 = 12,395 ms** (`< 30 ms` Phase-2-DoD-Ziel; Stage-1 50-KiB-Median weiterhin **1,643 ms** `< 5 ms`). 11 neue P2.2-Tests (`7` in `stage2_ner.rs` + `4` E2E/Chaos-Tests in `stage2_ner_e2e.rs`: alle 5 Tore über HTTP+SSE inkl. Split-Rehydrierung, MCP-HTTP, `scan`, `--no-ner`/`[ner]`-Toggle, fehlendes/1-Bit-manipuliertes ONNX-Modell -> Exit 2 & 0 Upstream-Requests). | **Phase 2 (P2.1–P2.4) vollständig abgeschlossen und gemeinsam im Workspace grün.** Bereit für Phase-2-Abnahme bzw. Start von **Phase 3 (P3.1 Native Desktop-Tray-App mit Tauri v2)**. |
| 2026-12-22 | Codex · Detector & DACH | **P2.2 abgeschlossen.** Dieser Stand ersetzt die Laufzeit- und Messangaben des vorigen P2.2-Eintrags. Carbons synthetisches INT8-Modell und Trainer übernommen. CPU-Inferenz über `ort` gemäß ADR-002, SHA-256 via `sha2`, zusätzliche Tokenizer-Prüfsumme für das gebündelte Modell, Graph- und Ausgabetest beim Laden. Wortgrenzen, UTF-8-Fenster, Code und mehrzeilige Literale geprüft. Standard-HTTP-Proxy und CLI schützen alle Tore. Unvollständig abgedeckte NER-Spannen blockieren die Weiterleitung. **Dateien** im Workspace umfassen `.gitattributes`, `Cargo.lock`, `crates/localshield-detector/{Cargo.toml,src/lib.rs,src/ner/*.rs,assets/multilingual_ner_*,tests/stage2_ner.rs}`, `crates/localshield-cli/{src/{args,config,doctor,lib,mcp,scan,start}.rs,tests/stage2_ner_e2e.rs}`, `crates/localshield-proxy/{src/lib.rs,tests/http.rs}`, `crates/localshield-vault/src/pipeline.rs`, `docs/policy.md`, `docs/benchmarks/P2.2-cpu-ner.md`, `HANDOFF.md`. | Linux x86_64, CPU, lokal und offline nach Vorbereitung der Abhängigkeiten. `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, Rustdoc mit `-D warnings` grün. `cargo test --workspace` 211 bestanden, 0 Fehler, 2 ignoriert. Release mit `--offline --locked` 212 bestanden, 0 Fehler, nur der Asset-Generator ignoriert. 18/18 NER- und 118/118 Stufe-1-Treffer exakt. [Latenz](docs/benchmarks/P2.2-cpu-ner.md) P50 0,701 ms, P95 0,888 ms (51 Läufe). HTTP 503 ohne Upstream-Verbindung bei partieller NER-Abdeckung (`localshield_detector_failure`) und bei 8 MiB einzeiliger Eingabe (`localshield_timeout`). Ein Zwischenlauf überschritt das Stufe-1-P95-Ziel. Die beiden abschließenden Release-Läufe bestanden mit unveränderten Grenzwerten. | Keine offenen P2.2-Blocker. Für Offline-Builds die native CPU-Runtime vorbereiten. Grenzen der synthetischen Daten und ADR-004 in §9.3 beachten. |
| 2026-12-22 | Codex · QA | **Gate 3** aus ANLEITUNG.md mit aktuellem Workspace, echtem `codex exec` (0.179.0, read-only), `localshield start` und lokalem Responses-Mock über Loopback geprüft. Zwei getrennte Dateizugriffe auf synthetische Rechnung und `.env`. Nur `HANDOFF.md` §9 geändert. | **3/3 bestanden.** Upstream erhielt ausschließlich Platzhalter für IBAN und Steuer-ID. Codex gab beide nach Aufteilung über SSE-Deltas exakt formatiert aus. Stripe-Testschlüssel löste HTTP 422 `localshield_blocked` aus, kein Tool-Ergebnis beim Upstream. Keine der drei Klartextangaben in Proxy-Log oder Audit. `audit verify` bestätigte 5 Einträge. Offline auf CPU waren fmt, Clippy mit `-D warnings` und Workspace-Tests grün (211 bestanden, 2 ignoriert). | Der lokale Codex-Client zeigt gelesene Werte in seiner eigenen Tool-Ausgabe. Modellantworten waren vorgegeben, keine Cloud-Anbindung geprüft. Gate 4 separat bewerten. |
| 2026-12-22 | Codex · QA | **Gate 4 vor Phase 2 und vor Phase 3 jeweils No-Go.** Phase-1-Commit `9ef5eb4` separat und aktuellen Phase-2-Arbeitsstand geprüft. Nur `HANDOFF.md` §9 und [docs/benchmarks/Gate-4.md](docs/benchmarks/Gate-4.md) geändert. Keine Änderungen an Code oder Tests. | Offline, CPU, fmt und Clippy grün. Phase 1 mit 159 Debug-Tests bestanden, 1 ignoriert, 4/4 Release-Benchmarks bestanden. Phase 2 mit 211 Debug- und 212 Release-Tests bestanden, 2 bzw. 1 ignoriert. In 231 Dateien aus 10 Paketen je 25 Blockmeldungen, davon mindestens 15 Fehlalarme. Alle 15 Stellen auf allen drei HTTP-Routen je Stand mit 422 reproduziert. 30/30 IBAN-Kontrollen und 3/3 Secret-Sperren korrekt. Codex CLI 0.179.0 mit lokalem Mock bricht beim Lesen der axum-Typdeklaration ab. | Fehlalarme zuerst mit Regressionstests absichern und beheben. Der Projektverantwortliche bestätigt fehlenden Alltagseinsatz und fehlendes Testerfeedback. Erneut anhand realer Nutzung bewerten, bevor P3.1 startet. |
| 2026-12-24 | Codex · Detector, Proxy, CLI und QA | **Gate 4, technische Nachprüfung.** Zuerst `scan -` mit `--hint` und UTF-8-Bytebereichen, dann die reproduzierenden Tests für beide Fehlerrichtungen, anschließend Korrekturen. `localshield-cli/{Cargo.toml,src/args.rs,src/scan.rs}`, `Cargo.lock`, `localshield-detector/src/{lib,contacts,identifiers,numbers,secrets,ner}` und Teilmodule, `localshield-proxy/src/request.rs`, beide `tests/code_safety`-Suiten, `testdata/{README.md,code-safety/}`, `docs/policy.md`, `docs/benchmarks/Gate-4*.md` und `HANDOFF.md`. Kontext für Deklarationen, Zahlen, Zugangsdaten, Kontakte und strukturierte Felder. Bei Maskierung des gesamten Felds bleibt die strengste Aktion aus Feld und Einzelwert erhalten. Keine Änderung am ONNX-Modell, an Core oder Vault. | CPU und Loopback, offline. Format, Clippy und Rustdoc mit strikten Warnungen grün. `cargo test --workspace` mit 447 bestandenen und 2 ignorierten Tests, Release 448 bestanden und 1 ignoriert. 236 neue Tests und 313.880 gezählte Einzelprüfungen. 178 gültige Audit-Ketten bei 6.986 Textdateien. Stufe 1 P95 unter paralleler Last 8,194 ms, im separaten vollständigen Release-Lauf 2,521 ms bei unverändertem 5-ms-Ziel. 93/96 Abweichungen vor den Korrekturen, jetzt 0/96. Alle 15 ursprünglichen Fehlblockaden und drei weitere URL-Ausdrücke behoben, sieben Sperren erhalten und 13 zuvor übersehene Authentifizierungswerte geschützt. [Messwerte und Grenzen](docs/benchmarks/Gate-4-code-safety.md) | Bei weiteren Meldungen zuerst die synthetische Gegenprobe in `testdata/code-safety/snippets.json` ergänzen. Unabhängige Alltagsprüfung vor P3.1 bleibt offen. |
| 2026-12-24 | Codex · QA | **Gate 4, erweiterte Prüfung.** 285 unterschiedliche neue synthetische Texte, 38.526 zusätzliche Einzelprüfungen in Rust und 7.280 separate Datei-Scans. Änderungen in `localshield-detector/tests/code_safety.rs` und `code_safety/review.rs`, `localshield-cli/tests/code_safety/{wire,cross_protocol,review}.rs`, `testdata/code-safety/{snippets.json,review.json,review-open.tsv,review_hints.py,README.md}`, [Fehlerreport](docs/benchmarks/Gate-4-detection-review.md) und `HANDOFF.md` §9. Produktivlogik unverändert. | CPU, offline und Loopback. Format und Clippy grün. Reguläre Workspace-Tests mit dokumentiertem Fehlerstand grün, Debug 453 bestanden und 2 ignoriert, Release 454 bestanden und 1 ignoriert. Strikte Prüfung 65/182 erfüllt, 117 abweichend, Exit 101. Davon 48 Zugangsdatenfälle, 39 PII-Fälle, 30 unerwünschte Eingriffe in harmlosen Code. Separater Debug-Lauf mit niedriger Priorität parallel zum Release-Build ergab in einem bestehenden Kontakttest 3 unerwartete 503. Isoliert 5 × 20/20 bestanden. | Gruppen A–F zuerst bearbeiten. Mit `LOCALSHIELD_QA_STRICT=go_multi` oder anderer Fall-ID gezielt prüfen und nach Behebung nur die zugehörige Zeile der TSV entfernen. Abnahme aller Fälle mit `LOCALSHIELD_QA_STRICT=1`. Gate 4 bleibt offen. |
| 2026-12-24 | Codex · QA | [Astra 6.3 Schnellübersicht](Astra6.3Report.md) für den Folgeagenten erstellt: Ergebnis in Kurzform, Prioritäten, Pfadkarte, Reproduktionsbefehle und bekannte Grenzen. | Querverweise gegen Fehlerreport, Testdateien und Detector-Codepfade geprüft. Nur Dokumentation und §9 dieser Datei geändert. | Mit Gruppen A–F und striktem Einzelfalllauf beginnen; Gate 4 erst nach Erfüllung der Sollwerte und unabhängiger Alltagsprüfung neu bewerten. |
| 2026-12-24 | Codex · Detector, Proxy und QA | **[Astra 6.3](Astra6.3Report.md) abgeschlossen.** 117 Abweichungen vorab strikt reproduziert und bytegenau in `testdata/code-safety/review-baseline.tsv` archiviert. A–L in `localshield-detector/src/{lib,secrets,contacts,identifiers,numbers,ner}` und Teilmodulen sowie `localshield-proxy/src/request.rs` korrigiert. Zehn zusätzliche Regressionstests in beiden `tests/code_safety/`-Suiten, strengere Dateiprüfung in `review_hints.py`, aktive Ausnahmeliste geleert. `review.json`, Modell und Zeitlimits unverändert. `docs/policy.md`, `docs/benchmarks/Gate-4-detection-review.md`, Testanleitung und §9 aktualisiert. | Offline auf CPU, nur Loopback. Format, Clippy und Rustdoc mit strikten Warnungen grün. Workspace mit `LOCALSHIELD_QA_STRICT=1` in Debug 463 bestanden und 2 ignoriert, in Release 464 bestanden und 1 ignoriert. 182/182 Sollfälle, 7.280 Dateiscans mit Audit und 52/52 erwartete Treffer in 231 Paketdateien. Stufe 1 bei 52.026 Bytes p95 3,138 ms. Kontakttest unter niedriger Priorität 100/100 bestanden. | Gate 4 vor Phase 3 bleibt offen. Unabhängige Alltagsprüfung, mehrdeutige Vorlagen und frühere 503 unter Last weiter beobachten. |

### 9.3 Offene Fragen & Blocker (Eskalation an Projektverantwortlichen)

- **Gate 4 vor Phase 2, rückblickend.** Die ursprünglichen Sperren und unerwünschten Ersetzungen sind im [Nachtest](docs/benchmarks/Gate-4-code-safety.md) behoben. Die historische Entscheidung bleibt dokumentiert. Generierte Konstanten, unvollständige Ausdrücke und mehrdeutige Namen bei unabhängigen Stichproben auf beide Fehlerrichtungen prüfen.
- **Gate 4 vor Phase 3.** CLI und Proxy an wiederkehrenden Coding-Aufgaben erproben und Rückmeldungen ohne Klartext festhalten. Die bisherige Messung läuft vollständig lokal mit simulierten Gegenstellen. Die Freigabe für P3.1 steht aus.
- **Gate 4 · Stresstest.** Die [Nachprüfung](Astra6.3Report.md) erfüllt alle bisherigen Sollwerte. Die [aktive Liste](testdata/code-safety/review-open.tsv) enthält keine Ausnahmen. Die Annahme für vollständig zitierte YAML-Vault-Verweise und die Grenzen der Formaterkennung bei neuen Beispielen prüfen. Die Ursache der drei früheren [HTTP 503 unter Last](docs/benchmarks/Gate-4-detection-review.md#separater-befund-unter-last) bleibt ungeklärt. Bei Wiederauftreten den statischen Fehlercode und die Zahl der Mock-Aufrufe aus dem Kontakttest auswerten.

- **Nicht-blockierend (erst ab Phase 1.5 / Phase 2 relevant):**
  - **ADR-006 (Audit-Log-Speicher):** Default-Empfehlung ist Append-only JSONL mit SHA-256 Hash-Chain (Phase 1) + optionalem SQLite-Index (Phase 2/3). Kann bei Bedarf angepasst werden.
  - **ADR-004 (CPU-ONNX-NER-Modell)** bleibt für die langfristige Modellwahl offen. Das [gebündelte Modell](docs/benchmarks/P2.2-cpu-ner.md) erfüllt P2.2 auf dem synthetischen Korpus. Empfohlen ist eine unabhängige DE/EN-Evaluation mit abweichenden Namen, Formaten und Codebeispielen.

---

## 10. Referenzen & Primärquellen

- **Basis-Bericht im Workspace:** `Softwarelücken_im_KI-Ökosystem_(H2_2026).pdf`
  - **Abschnitt 3.2 (S. 7–8):** Detailanalyse *Lokaler, reversibler PII- & Secret-Firewall-Proxy für Coding-Agents und DACH-KMU*
  - **Abschnitt 3.3 (S. 8–9):** Prompt-Cache-Stabilität (wichtig, damit der Proxy keine Cache-Misses verursacht)
  - **Abschnitt 3.5 (S. 10–11):** MCP-Response-Governance & OS-Keychain-Vault (Synergien für Phase 2 & 4)
  - **Abschnitt 4 (S. 14–15):** Geschäftsmodell (Open-Core, keine eigenen Token-Kosten) & offene Agent-Protokolle (`/v1/messages`, `/v1/responses`, MCP, ACP/AHP)
  - **Abschnitt 5 (S. 15–17):** Priorisierung (Rang #1), Moat, MVP-Zeitplan (3–5 Wochen) und 14-Tage-Validierungsplan
- **Wichtige externe Referenzpunkte aus dem Bericht (für Benchmarks & Spezifikation):**
  - Wavect PII Redaction Benchmark (Dez. 2026) — Referenz für Presidio-Schwächen bei gruppierten IBANs & AT-SVNR
  - PrivAiTe (`v0.8.5`) — Referenz für Streaming-Rehydrierung inkl. JSON-Tool-Argumenten & Negativbeispiel für ungescannte `system`-Prompts/`0.0.0.0`-Bind
  - Regulatorischer Rahmen: DSGVO Art. 25 & 32, EU AI Act Art. 50, NIS-2/BSIG, § 203 StGB
