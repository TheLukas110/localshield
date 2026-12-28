# localshield

**Lokaler HTTP- und MCP-Proxy für Coding-Agenten** · **Local HTTP and MCP proxy for coding agents**

[Deutsch](#deutsch) · [English](#english) · [Befehle / Commands](#commands) · [Dokumentation / Docs](#docs) · [MIT](LICENSE)

## Deutsch

Wenn ein Coding-Agent eine Rechnung liest, kann er deren Inhalt an ein Sprachmodell senden. **localshield** prüft die Anfrage auf deinem Rechner. Mit der Standardrichtlinie sieht das Modell für eine erkannte IBAN nur `<IBAN_1>`. Gibt das Modell den Platzhalter zurück, setzt der Proxy den Originalwert lokal wieder ein. Erkannte API-Schlüssel im Anfrageinhalt können die gesamte Anfrage blockieren.

### Schnellstart

1. Installiere Rust stable mit [rustup](https://rustup.rs/) und baue das CLI (`cargo install --locked --path crates/localshield-cli`). Der erste Build kann die native ONNX Runtime herunterladen.
2. Starte deinen Coding-Agenten direkt über **`localshield run`** — der Proxy bindet automatisch auf einem freien `127.0.0.1`-Port, setzt die Client-Konfiguration (inkl. `NO_PROXY`, OpenCode `--standalone` + `OPENCODE_CONFIG_CONTENT` sowie Codex-Basis-URL) und meldet am Ende, wie viele Anfragen geprüft wurden:
   ```bash
   localshield run --secrets redact -- claude
   localshield run --secrets redact -- codex
   localshield run --secrets redact --provider opencode-go -- opencode run "Lies .beispiel.env"
   ```
   Ohne `--secrets redact` blockiert die Standardrichtlinie erkannte Secrets mit HTTP 422 (`--secrets block`). Mit `--secrets redact` sieht das Modell nur Platzhalter wie `<ENV_SECRET_1>`, die einseitig maskiert bleiben und nie zurück in Antworten eingesetzt werden.
3. Alternativ kannst du den Proxy separat starten (`localshield start`) und in einem zweiten Terminal mit `eval "$(localshield env)"` die passenden Umgebungsvariablen setzen. Prüfe anschließend das [Audit-Log](#audit).

### Schutzumfang und Grenzen

- Der Proxy prüft Nutzer- und Systemprompts, eingebettete Dateien und Suchtreffer, Tool-Argumente und Tool-Antworten. Er unterstützt JSON und SSE für Anthropic Messages sowie OpenAI Responses und Chat Completions.
- Der HTTP-Proxy unterstützt ausschließlich `POST /v1/messages`, `POST /v1/chat/completions` und `POST /v1/responses`. Hilfsrouten wie `POST /v1/messages/count_tokens` und `GET /v1/models` liefern lokal HTTP 404.
- Screenshots, Bilder, Base64-PDFs und externe Dateiverweise werden mit HTTP 422 blockiert. Übergib den zu prüfenden Inhalt als eingebetteten Text.
- Regeln erkennen unter anderem Zugangsdaten, IBANs und DACH-Kennnummern. Ein lokales CPU-Modell ergänzt die Erkennung von Namen, Firmen und Adressen auf Deutsch und Englisch. Projektwörterbücher helfen bei internen Namen.
- Die Zuordnung der Platzhalter bleibt pro Sitzung im RAM. Das lokale Audit-Log enthält Metadaten zu den Aktionen. Bei Prüfungsfehlern oder Zeitüberschreitungen blockiert der Proxy die Anfrage.
- **Nur über den Proxy geleiteter Verkehr wird geprüft.** Lokale Tools können Klartext sehen. Die Erkennung kann Daten übersehen oder harmlose Inhalte markieren. Auch der Kontext kann Personen identifizierbar machen. Ein erforderlicher Auftragsverarbeitungsvertrag bleibt erforderlich.

Die bisherigen Prüfungen nutzen synthetische Daten und simulierte Gegenstellen. Unabhängige Praxistests stehen aus. Bitte verwende in Issues und Pull Requests ausschließlich synthetische Beispiele.

## English

When a coding agent reads an invoice, it may send the contents to a language model. **localshield** checks the request on your machine. Under the default policy, the model sees `<IBAN_1>` in place of a detected IBAN. If the model returns the placeholder, the proxy restores the original value locally. A detected API key in the request body can block the entire request.

### Quick start

1. Install stable Rust with [rustup](https://rustup.rs/) and build the CLI (`cargo install --locked --path crates/localshield-cli`). The first build may download the native ONNX Runtime.
2. Launch your coding agent directly through **`localshield run`** — it binds an ephemeral `127.0.0.1` port, configures the client automatically (including `NO_PROXY`, OpenCode `--standalone` + `OPENCODE_CONFIG_CONTENT`, and Codex base URL), and warns if zero LLM requests passed through the proxy:
   ```bash
   localshield run --secrets redact -- claude
   localshield run --secrets redact -- codex
   localshield run --secrets redact --provider opencode-go -- opencode run "Read .beispiel.env"
   ```
   Without `--secrets redact`, the default policy blocks detected secrets with HTTP 422 (`--secrets block`). With `--secrets redact`, the model only sees one-way placeholders such as `<ENV_SECRET_1>` that are never restored into model output.
3. Alternatively, start the proxy separately (`localshield start`) and configure another shell with `eval "$(localshield env)"`. Then inspect the [audit log](#audit).

### Scope and limitations

- The proxy checks user and system prompts, embedded files and retrieved text, tool arguments and tool results. It supports JSON and SSE for Anthropic Messages, OpenAI Responses and Chat Completions.
- The HTTP proxy supports only `POST /v1/messages`, `POST /v1/chat/completions` and `POST /v1/responses`. Helper routes such as `POST /v1/messages/count_tokens` and `GET /v1/models` return a local HTTP 404.
- Screenshots, images, base64 PDFs and external file references are blocked with HTTP 422. Supply the content as inline text for inspection.
- Rules detect credentials, IBANs and identifiers from Germany, Austria and Switzerland. A local CPU model detects names, companies and addresses in German and English. Project dictionaries help cover internal names.
- Placeholder mappings stay in memory for each session. The local audit log records action metadata. Inspection failures and timeouts block the request.
- **Only traffic routed through the proxy is inspected.** Local tools may see plaintext. Detection can miss sensitive data or flag harmless content. Context may still identify individuals. Any applicable data processing agreement remains necessary.

Testing so far uses synthetic data and simulated upstreams. Independent field testing is pending. Please use only synthetic examples in issues and pull requests.

## Commands

**Agent direkt schützen (empfohlen) / Wrap an agent directly (recommended)** · Bash

```bash
cargo install --locked --path crates/localshield-cli
localshield run --secrets redact -- claude
localshield run --secrets redact -- codex
localshield run --secrets redact --provider opencode-go -- opencode
```

**Lokaler Scan ohne API-Schlüssel / Local scan without an API key**

```bash
printf '%s\n' 'IBAN DE89 3704 0044 0532 0130 00' | localshield scan - --hint prose
```

**Proxy separat starten & Shell konfigurieren / Start proxy separately & configure shell**

```bash
localshield start --secrets redact --audit-log ./localshield-audit.jsonl
# Im zweiten Terminal / In a second terminal:
eval "$(localshield env)"
```

### Clients

`localshield run` konfiguriert Claude Code, Codex und OpenCode automatisch. Für eine manuelle Shell-Sitzung gibt `localshield env --client <all|claude|openai|codex|opencode>` die passenden Exports aus:

| Client | Basis-Konfiguration / Base configuration | API |
| --- | --- | --- |
| Claude Code | `export ANTHROPIC_BASE_URL=http://127.0.0.1:8080` | `/v1/messages` |
| OpenAI / Codex | `export OPENAI_BASE_URL=http://127.0.0.1:8080/v1` (Codex zusätzlich `-c model_providers.openai.base_url=...`) | `/v1/responses`, `/v1/chat/completions` |
| OpenCode | `eval "$(localshield env --client opencode)"` und `opencode --standalone ...` | `/v1/responses`, `/v1/chat/completions`, `/v1/messages` |

Weitere Provider-Presets für `run` und `start`: `--provider default|opencode-go|opencode-zen|openrouter|codex-chatgpt` oder `--upstream <https-url>` (unterstützt Basis-URLs mit Pfadpräfix wie `https://opencode.ai/zen/go/v1`).

### Audit

Hash-Kette prüfen und Aktionen anzeigen / Verify the hash chain and view actions

```bash
localshield audit verify --log ./localshield-audit.jsonl
localshield audit show --log ./localshield-audit.jsonl
```

## Docs

- [Projektregeln und Wörterbücher / Project policies and dictionaries](docs/policy.md)
- [MCP über stdio und Streamable HTTP / MCP over stdio and Streamable HTTP](docs/mcp.md)
- [Systemschlüsselbund / OS keychain](docs/keychain.md) · [Team-Policies](crates/localshield-cli/TEAM-POLICY.md)
- [Modell und Grenzen / Model and limitations](docs/benchmarks/P2.2-cpu-ner.md) · [Testdaten / Test fixtures](testdata/README.md)

## Entwicklung / Development

[Projektkonventionen / Project conventions](AGENTS.md) · [CI](.github/workflows/ci.yml)

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

CLI-Kern und Detektoren / CLI core and detectors · [MIT License](LICENSE)
