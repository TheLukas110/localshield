<div align="center">

# localshield

**Coding-Agenten nutzen, ohne erkannte Secrets und personenbezogene Daten im Klartext ans Modell zu schicken.**

[![CI](https://github.com/TheLukas110/localshield/actions/workflows/ci.yml/badge.svg)](https://github.com/TheLukas110/localshield/actions/workflows/ci.yml)
[![License MIT](https://img.shields.io/badge/license-MIT-2563eb)](LICENSE)

[Installation](#installation) · [Bedienung](#bedienung) · [Messwerte](#messwerte) · [English](#english) · [Docs](#docs)

</div>

localshield sitzt als lokaler HTTP-Proxy zwischen **Claude Code, Codex oder OpenCode** und der Modell-API. Die Prüfung läuft auf deiner CPU. Wenn dein Agent eine Rechnung liest, kann das Modell mit einem Platzhalter arbeiten. Die Zuordnung bleibt während der Sitzung im RAM.

| Im Projekt | Was die Modell-API unter der Standardrichtlinie erhält |
| --- | --- |
| `Prüfe DE89 3704 0044 0532 0130 00` | `Prüfe <IBAN_1>` |
| Dieselbe IBAN im nächsten Tool-Ergebnis | Wieder `<IBAN_1>` |
| Ein erkannter API-Schlüssel im Prompt | Keine Anfrage · lokal HTTP 422 |

## Installation

Du brauchst [Rust stable](https://rustup.rs/), Git und einen bereits eingerichteten Agenten im `PATH`. Der erste Build kann die native ONNX Runtime herunterladen.

```bash
git clone https://github.com/TheLukas110/localshield.git
cd localshield
cargo install --locked --path crates/localshield-cli
```

## Bedienung

Öffne ein Terminal **in deinem Projekt** und starte die Sitzung.

```bash
localshield up
```

1. **Starten.** Bei einem gefundenen Agenten geht es direkt los. Bei mehreren wählst du eine Nummer. Für OpenCode wählst du den Anbieter deines aktiven Modells.
2. **Arbeiten.** localshield belegt einen freien Port auf `127.0.0.1` und richtet das Routing für den gestarteten Prozess ein. Deine Shell und Agentenprofile bleiben unverändert. Achte nach deiner ersten Anfrage auf `action=allowed`, `redacted` oder `blocked`.
3. **Beenden.** Drücke **Strg+C** oder schließe den Agenten. Wenn der Agent Tastendrücke selbst verarbeitet, nutze seinen Beenden-Befehl. localshield schließt den Proxy, leert den Sitzungsspeicher und zeigt die Bilanz.

> [!IMPORTANT]
> Nur Anfragen über den Proxy werden geprüft. Bei **0 LLM requests** nach einem Prompt prüfe zuerst Anbieter und Basis-URL. Bereits laufende Agenten, Hintergrunddienste und eigene Endpunkte können den Proxy umgehen.

**Auswahl überspringen** · Setze beispielsweise `export LOCALSHIELD_AGENT=claude` in deiner Shell oder wähle den Agenten direkt. Optionen für localshield stehen vor dem Agentennamen.

```bash
localshield up claude
localshield up codex
localshield up --provider opencode-go opencode
```

<details>
<summary><strong>Kein Agent gefunden, anderer Anbieter oder eigener Client?</strong></summary>

Ohne gefundenen Agenten oder ohne interaktives Terminal startet `up` ohne explizite Agentenwahl nur den Proxy. Verwende den angezeigten `localshield env --port …`-Befehl im zweiten Terminal, bevor du den Client dort startest. Für einen festen Port geht es so.

```bash
# Terminal 1
localshield start
# Terminal 2 (Bash / Zsh)
eval "$(localshield env)"
```

| Client | Basis-URL bei `start` |
| --- | --- |
| Anthropic Messages | `http://127.0.0.1:8080` |
| OpenAI Responses / Chat Completions | `http://127.0.0.1:8080/v1` |

`--provider` unterstützt `openai`, `anthropic`, `opencode-go`, `opencode-zen`, `openrouter` und `codex-chatgpt`. Gib beim direkten OpenCode-Start den passenden Anbieter oder ein unterstütztes Modell mit `-m` an. Verwende pro Sitzung nur den gewählten Anbieter. Für eigene Endpunkte gibt es `--upstream`. Details unter `localshield up --help` und `localshield env --help`. Bestehende `run`- und `wrap`-Aufrufe funktionieren weiter.

</details>

<details>
<summary><strong>Offline ausprobieren und Audit prüfen</strong></summary>

Der folgende Scan braucht keinen API-Key. Die synthetische Test-IBAN ergibt einen Treffer mit `redact_reversible`.

```bash
printf '%s\n' 'IBAN DE89 3704 0044 0532 0130 00' | localshield scan - --hint prose
```

Nach einer Proxy-Sitzung kannst du die Hash-Kette des lokalen Audit-Logs prüfen und die protokollierten Aktionen ansehen.

```bash
localshield audit verify
localshield audit show
```

Mit `localshield up --secrets redact claude` ersetzt der Proxy erkannte Secrets durch einseitige Platzhalter, sofern die Richtlinie das zulässt. Er setzt sie in Antworten nie wieder ein.

</details>

## Messwerte

**Was kommt beim Modell an?** Im [OpenCode-Praxistest](HANDOFF.md#92-handover-log) mit drei Modellen (`gpt-5.6-luna`, `deepseek-v4.1-flash`, `glm-5.3`) kam der synthetische Secret-Wert im Modus `redact` als `<ENV_SECRET_1>` an. Im Modus `block` stoppte der Proxy die Anfrage mit HTTP 422. Dieser frühere Test nutzte `localshield run`.

| Frage | Ergebnis | Testumfang |
| --- | ---: | --- |
| Wie viele markierte Funde erkannte Stufe 1? | **118 / 118** | [53 synthetische Fälle, 17 Kategorien](docs/benchmarks/P1.6-empirical-benchmark.md) |
| Wie viele Fehlalarme gab es bei den Negativfällen? | **0 / 12 Fälle** | [Stufe 1, gleicher Testbericht](docs/benchmarks/P1.6-empirical-benchmark.md) |
| Was ging bei Fehlern an die Gegenstelle? | **0 Bytes** | [7 Szenarien](docs/benchmarks/P1.6-empirical-benchmark.md), darunter Timeout, ungültiges JSON und Audit-Fehler |
| Wie lange dauerte die erste lokale HTTP-Anfrage? | **9,35 ms** | [112.733 Bytes](crates/localshield-proxy/tests/throughput.rs), sechs synthetische Codeblöcke |
| Wie schnell waren die Folgeanfragen? | **3,94 ms** Median | 21 Anfragen mit wiederverwendetem Kontext, p95 **8,52 ms** |

<details>
<summary>HTTP-Benchmark reproduzieren / Reproduce the HTTP benchmark</summary>

Linux · Intel Core i5-7300U · Release · 2026-12-28 · Proxy-Code / proxy code `789c140`

```bash
cargo test --release --offline --locked -p localshield-proxy --test throughput -- --ignored --nocapture --test-threads=1
```

Ein Durchlauf über Loopback mit lokaler Test-API. Sie prüft bei jeder Anfrage, dass sie `<EMAIL_1>` erhält und die ursprüngliche E-Mail-Adresse fehlt. Gemessen wird vom Absenden bis zum Lesen der Antwort. Proxy-Start, Internet und Modellinferenz sind ausgeschlossen. Hardware, Cache und Eingaben beeinflussen die Zeiten.

One loopback run with a local mock API that checks every request for the placeholder and absence of the original email. Timings cover sending the request through reading the response, excluding startup, internet latency and model inference.

</details>

Weitere Messungen mit eigenen Vergleichsständen · [Dateiscans mit NER](docs/benchmarks/scan_capacity.md) · [HTTP und Streaming](docs/benchmarks/Speed-optimierung.md)

## Schutzumfang und Grenzen

- **Fünf Eingänge** umfassen Nutzerprompts, Systemkontext wie `CLAUDE.md`, eingebettete Dateien, Tool-Argumente und Tool-Ergebnisse. Für direkte MCP-Verbindungen gibt es [separate Wrapper und Proxys](docs/mcp.md).
- **Auf dem Rückweg** setzt localshield reversible Platzhalter auch in JSON und gestreamten SSE-Antworten wieder ein. Lokale Tools können Klartext sehen. Das Audit speichert Aktionsmetadaten.
- **HTTP** unterstützt `POST /v1/messages`, `/v1/responses` und `/v1/chat/completions`. Hilfsrouten wie `/v1/models` und `/v1/messages/count_tokens` liefern 404. Bilder, Base64-PDFs und externe Dateiverweise werden mit 422 abgewiesen. Gib Inhalte als eingebetteten Text weiter.
- **Erkennung** kombiniert Regeln und Prüfziffern mit einem lokalen DE/EN-Modell für Namen, Firmen und Adressen. Die Messwerte gelten für die getesteten Beispiele. Fehler und Reidentifikation aus dem Kontext bleiben möglich. localshield ersetzt keinen Auftragsverarbeitungsvertrag (AVV). Bei Prüfungsfehlern oder Timeouts blockiert der Proxy.

## English

**localshield** inspects coding-agent requests on your CPU. By default, detected secrets in request bodies block the request. Detected personal data such as an IBAN becomes a stable placeholder like `<IBAN_1>`. The session mapping stays in RAM and restores values locally in JSON and SSE responses.

### Quick start

Install [stable Rust](https://rustup.rs/) and follow the three [installation commands](#installation). The first build may download ONNX Runtime. Open a terminal in your own project with an authenticated agent on your PATH.

```bash
localshield up
```

With one installed agent, localshield launches it on a free loopback port. With several, choose a number. For OpenCode, select the active model’s provider. To skip selection, set `LOCALSHIELD_AGENT=claude` or run `localshield up codex` or `localshield up --provider opencode-go opencode`. Check for audit events after your first prompt. **Press Ctrl+C or quit the agent** to end the session. Some interactive clients handle Ctrl+C themselves.

Without an agent or interactive terminal, automatic discovery falls back to proxy-only mode. Run the printed shell command in a second terminal before launching your client. Only routed traffic is inspected. A zero-request warning after a prompt can indicate bypass. Check your provider, custom URLs and background services. Use `localshield audit verify` and `localshield audit show` after a session.

### Evidence and limits

The [test report](docs/benchmarks/P1.6-empirical-benchmark.md) records 118/118 annotated rule-based findings and zero bytes forwarded in seven failure scenarios. Our [local HTTP benchmark](#messwerte) measured a **3.94 ms median** across 21 follow-ups. These synthetic tests cannot predict accuracy or latency on your workload.

The proxy checks user and system prompts, embedded text, tool arguments and results. Direct MCP traffic needs [separate setup](docs/mcp.md). Supported HTTP routes are Anthropic Messages, OpenAI Responses and Chat Completions. Supply inline text. Images, base64 PDFs and external references are blocked. Local tools may see plaintext. Detection can miss data or flag harmless content. Context may still identify people. Any required data processing agreement remains necessary.

## Docs

[Projektregeln / Policies](docs/policy.md) · [MCP](docs/mcp.md) · [Keychain](docs/keychain.md) · [Team policies](crates/localshield-cli/TEAM-POLICY.md) · [CPU-NER](docs/benchmarks/P2.2-cpu-ner.md) · [Testdaten / Fixtures](testdata/README.md)

Bitte nur synthetische Daten in Issues und PRs verwenden. Please use synthetic examples only. [Development](AGENTS.md) · [CI](.github/workflows/ci.yml) · [MIT](LICENSE)

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```
