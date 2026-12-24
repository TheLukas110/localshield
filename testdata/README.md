# `testdata/` — Gold-Testkorpus & Protokoll-Fixtures (`localshield`)

> **100 % synthetische Testdaten / 100% Synthetic Test Fixtures**  
> Alle Personen, Firmen, Adressen, IBANs, Steuer-IDs, SVNR/AHV-Nummern, USt-IdNr., E-Mail-Adressen (`.example` / `.test` nach RFC 2606), API-Keys, JWTs, Private Keys und Zugangsdaten in diesem Verzeichnis sind **vollständig synthetisch generiert**. Es sind keinerlei echte personenbezogene Daten oder reale Zugangsdaten enthalten.

---

## Übersicht / Overview

Dieser Gold-Testkorpus bildet die verbindliche Offline-Verifikations- und Benchmark-Basis für alle Phasen von `localshield` (P1.1–P2.2, `HANDOFF.md` §6–§7):

| Pfad | Inhalt | Ziel-Crates / Pakete |
|---|---|---|
| [code-safety](code-safety/README.md) | Quellcode, sensible Gegenproben und Protokolltests. Offline CLI, detector and protocol checks with synthetic controls. | `localshield-detector`, `localshield-cli` |
| `testdata/dach-corpus/wavect_regression.json` | **Wavect-Regressionssuite (Dez. 2026)**: 12 gruppierte spanische IBANs, 10 weitere EU-IBANs (DE/AT/CH/FR/NL/IT), adjazente Wörter direkt nach/vor IBANs, AT-SVNR (Mod 11), DE Steuer-ID (ISO 7064), DE Steuernummer, USt-IdNr. (DE/AT/CH), CH-AHV (EAN-13), Kreditkarten (Luhn), DACH-Telefon, E-Mail, öffentliche IPs | `localshield-detector` (P1.1, P1.6) |
| `testdata/dach-corpus/business_docs.json` | Synthetische deutsche & DACH-Geschäftsdokumente: Rechnungen, Verträge, Support-Tickets, `CLAUDE.md`-System-Prompt (Tor 2), Kanzlei-Notiz (§ 203 StGB), SQL-/CRM-Tool-Result (Tor 5) — annotiert für Stufe 1 (`deterministic`) und Stufe 2 (`ner`) | `localshield-detector` (P1.1, P1.6, P2.2) |
| `testdata/dach-corpus/secrets.json` | Synthetische Entwickler-Secrets: Cloud-/API-Keys (Anthropic, OpenAI, AWS, GCP, Stripe, GitHub, GitLab, Slack, HuggingFace), dekodierbare Fake-JWTs, PEM-/SSH-Private-Keys, DB-URIs, Basic-Auth-URLs, `.env`-Blöcke, High-Entropy-Secrets mit Kontext, Produktions-Logs | `localshield-detector`, `localshield-proxy` (P1.1–P1.6) |
| `testdata/dach-corpus/false_positives.json` | **False-Positive-Suite**: Git-SHAs, SHA-256/SRI-Hashes, UUIDs/ULIDs, Code-Snippets (Rust/TS/Python/SQL inkl. Generics & Tech-Allowlist), High-Entropy ohne Secret-Kontext, RFC1918/Loopback/RFC-5737-IPs (Policy-Allowlist), Preise/Daten/Versionen, Bestell-/Rechnungsnummern, Prüfziffern-ungültige Fast-Treffer | `localshield-detector`, `localshield-vault` (P1.1, P1.2, P2.2) |
| `testdata/dach-corpus/samples/` | Rohdateien (`.env`, `CLAUDE.md`, Rechnung, Produktions-Log) für Datei-Scan-Tests (`localshield scan <path>`) | `localshield-cli` (P1.5) |
| `testdata/protocols/anthropic/` | Aufgezeichnete JSON-Requests/-Responses und SSE-Streams für `POST /v1/messages` (alle 5 Tore inkl. `system` als String & Content-Blocks mit `cache_control`, `tool_use`, `input_json_delta`, `tool_result`, JSON-Escaping & Chunk-Split-Boundaries) | `localshield-proxy`, `localshield-streaming` (P1.3, P1.4) |
| `testdata/protocols/openai/` | Aufgezeichnete JSON- & SSE-Fixtures für `POST /v1/chat/completions` (`system`/`developer`, `tool_calls`, `role: tool`) und `POST /v1/responses` (`instructions`, `input`, `function_call`, `function_call_output`) | `localshield-proxy`, `localshield-streaming` (P1.3, P1.4) |
| `testdata/protocols/mcp/` | JSON-RPC-2.0-Fixtures für MCP `tools/call` (Rehydrierung von Argumenten + Scan von Tool-Outputs) und unsortiertes `tools/list` (Cache-Stabilität) | `localshield-mcp` (P2.1) |

---

## Schema-Konventionen

- **`entity_type`**: Exakte kanonische Tags aus `localshield_core::EntityType` (`IBAN`, `STEUER_ID`, `STEUERNUMMER`, `UST_ID`, `SVNR_AT`, `AHV_CH`, `EMAIL`, `TELEFON`, `KREDITKARTE`, `IP`, `PERSON`, `KUNDE`, `ADRESSE`, `API_KEY`, `JWT`, `PRIVATE_KEY`, `DB_URI`, `BASIC_AUTH_URL`, `ENV_SECRET`, `SECRET`).
- **`gate`**: Exakte Namen aus `localshield_core::Gate` (`user_prompt`, `system_prompt`, `rag_chunk`, `mcp_tool_args`, `tool_result`).
- **`stage`**: Exakte Namen aus `localshield_core::DetectorStage` (`deterministic`, `dictionary`, `ner`).
- **`default_action`**: Exakte Namen aus `localshield_core::Action` (`ALLOW`, `REDACT_REVERSIBLE`, `REDACT_ONEWAY`, `BLOCK`).
- **Automatische Selbstprüfung**: `cargo test --workspace` prüft alle JSON-/SSE-Fixtures auf Schema-Konformität, gültige UTF-8-Byte-Spans, mathematische Prüfziffern (MOD-97-10, ISO 7064 Mod 11,10, ATU, CH-UID Mod 11, AT-SVNR Mod 11, CH-AHV EAN-13, Luhn), dekodierbare JWT-Struktur sowie SSE-Chunk-Split- & JSON-Escaping-Rehydrierbarkeit.
