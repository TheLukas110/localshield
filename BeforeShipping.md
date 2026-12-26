READY TO FIX

# BeforeShipping — Kritische Pre-Ship-Inspektion (`localshield`)

**Prüfdatum:** 2026-12-26 · **Geprüfter Commit:** `de22086` (`main`) · **Perspektiven:** Entwickler & Kunde/Endnutzer · **Umfang:** Vollständiger Workspace (9 Rust-Crates), Tauri-v2-Desktop-Shell, WebView-UI, Packaging, CI, Dokumentation & Repository-Hygiene (strikt ohne Scope-Creep).

---

## Executive Summary

**Ship-Readiness-Urteil: NO-GO (vor Behebung der Blocker).**

Der technische Sicherheitskern von `localshield` (Loopback-Default, Fail-Closed-Grundarchitektur, alle 5 Daten-Tore, Stufe-1-DACH-Prüfziffern, SSE-Chunk-Rehydrierung, Ed25519-Kryptografie für P4.1/P4.3, CSP/XSS-Schutz im WebView) ist solide und alle 560 Workspace-, 7 Tauri-Shell- und 10 Packaging-Tests laufen offline grün. Vor einer Auslieferung bestehen jedoch **2 CRITICAL-Blocker** und **17 HIGH-Befunde**, die reale Coding-Agent-Sitzungen (Claude Code, OpenAI Codex), Compliance-Audit-Ketten, macOS-Keychain-Operationen, die Desktop-App, die MSRV-1.85-CI sowie die Public-Repo-Hygiene unmittelbar brechen.

### Befundübersicht nach Schweregrad & Perspektive

| Schweregrad | Anzahl | Entwickler | Kunde | Beide |
|---|---:|---:|---:|---:|
| **CRITICAL** | **2** | 0 | 1 | 1 |
| **HIGH** | **17** | 1 | 8 | 8 |
| **MEDIUM** | **14** | 1 | 4 | 9 |
| **LOW** | **5** | 1 | 1 | 3 |
| **Gesamt** | **38** | **3** | **14** | **21** |

### Automatisierte Basis-Verifikation (offline, CPU, `--locked`)

| Prüfung | Ergebnis | Details |
|---|---|---|
| `cargo fmt --all --check` | PASS | 0 Abweichungen |
| `cargo clippy --all-targets --offline --locked -- -D warnings` | PASS | 0 Warnungen |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline --locked` | PASS | 0 Warnungen |
| `cargo test --workspace --offline --locked` | PASS | **560 passed, 0 failed, 2 ignored** |
| `cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --check` | PASS | 0 Abweichungen |
| `cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets --offline --locked -- -D warnings` | PASS | 0 Warnungen |
| `RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path apps/desktop/src-tauri/Cargo.toml --no-deps --offline --locked` | PASS | 0 Warnungen |
| `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --offline --locked` | PASS | **7 passed, 0 failed** |
| `python3 -B -m unittest discover -s tests -v` (in `apps/desktop/src-tauri`) | PASS | **10 passed, 0 failed** (scheitert vom Repo-Root ohne `-t`: siehe BS-33) |
| `node --check apps/desktop/ui/app.js` | PASS | Exit 0 |

---

## Priorisierte Übersichts-Tabelle

| ID | Schweregrad | Perspektive | Komponente | Kurzbeschreibung |
|---|---|---|---|---|
| [BS-01](#bs-01) | `CRITICAL` | Beide | `localshield-audit`, CLI, Desktop | Parallele Prozesse korrumpieren die SHA-256-Audit-Hash-Kette dauerhaft |
| [BS-02](#bs-02) | `CRITICAL` | Kunde | `localshield-streaming`, `proxy` | Anthropic-SSE-Tool-Calls ohne Parameter (`partial_json: ""`) brechen Stream ab |
| [BS-03](#bs-03) | `HIGH` | Beide | `localshield-proxy` | 2-s-`WORK_BUDGET` bricht normale Sessions mit 503 ab; tote Worker mutieren weiter Vault & Audit |
| [BS-04](#bs-04) | `HIGH` | Kunde | `localshield-proxy`, `core` | Upstream-4xx/5xx verwerfen `Retry-After`/Fehlerdetails (toter Code); lokale 422/503 ohne Diagnose |
| [BS-05](#bs-05) | `HIGH` | Kunde | `localshield-proxy`, `streaming` | Anthropic Multi-Turn `thinking`-Signaturbruch, `redacted_thinking`- & `web_search_tool_result`-422 |
| [BS-06](#bs-06) | `HIGH` | Kunde | `localshield-streaming`, `proxy` | OpenAI `/v1/responses` bricht `response.incomplete` ab und verliert/blockiert Codex `custom_tool_call`/`local_shell_call` |
| [BS-07](#bs-07) | `HIGH` | Beide | `localshield-detector` | Ungedrosselte Einzelwert-ONNX-Aufrufe in `values::recover` lösen 503-Timeouts auf ~50-KB-JSON/Code aus |
| [BS-08](#bs-08) | `HIGH` | Kunde | `localshield-detector` | Stufe-1-CSV-/SQL-Heuristik blockiert normalen Python-/TS-/Rust-Code mit HTTP 503 (`invalid credential row`) |
| [BS-09](#bs-09) | `HIGH` | Kunde | `localshield-vault`, CLI | Wörterbuch-Kurzname als Teilstring einer Stage-2-NER-Entität bricht HTTP/MCP mit 503 ab |
| [BS-10](#bs-10) | `HIGH` | Beide | `localshield-detector` | Erreichbarer Slice-Index-Panic in Stufe-1-YAML `Anchors::lookup` (`scalar.rs:284`) |
| [BS-11](#bs-11) | `HIGH` | Beide | `localshield-vault` (Keychain) | macOS-Keychain: `set` meldet Fehler still als Erfolg (Fail-Closed-Bruch) und `get` korrumpiert Non-ASCII-Secrets |
| [BS-12](#bs-12) | `HIGH` | Kunde | `localshield-cli` | `localshield keychain set` hängt still im TTY und gibt Klartext-Secrets ungeschwärzt auf dem Terminal aus |
| [BS-13](#bs-13) | `HIGH` | Beide | `localshield-cli`, `mcp` | Fehlende `SIGINT`/`SIGTERM`-Behandlung in `start`, `mcp-proxy` & `mcp-wrap` (kein Zeroize, verwaiste Kindprozesse) |
| [BS-14](#bs-14) | `HIGH` | Kunde | `localshield-cli` | `localshield scan <dir>` bricht Scan (Exit 2) bei jeder Binärdatei > 4 MiB ab (inkl. eigenem Repo) |
| [BS-15](#bs-15) | `HIGH` | Kunde | `localshield-desktop`, Tauri | GUI-CWD zerstört Projekt-Policy-Editor, unveränderlicher Port 8080 fesselt in Error, kein Single-Instance |
| [BS-16](#bs-16) | `HIGH` | Beide | `localshield-desktop` | Desktop-Policy-Editor ignoriert P4.1 Team Policy, zeigt Schein-Defaults und schreibt temporär Konfliktdatei |
| [BS-17](#bs-17) | `HIGH` | Kunde | `localshield-desktop`, UI | „One-Click-Audit-Export“ speichert/lädt keine Datei; Erststart-Audit-Tab zeigt `FAIL-CLOSED`-I/O-Fehler |
| [BS-18](#bs-18) | `HIGH` | Entwickler | `localshield-cli` Tests, CI | `msrv` (Rust 1.85) CI-Job schlägt wegen Rust-1.88-`let`-Chains in `empirical_benchmark.rs` garantiert fehl |
| [BS-19](#bs-19) | `HIGH` | Beide | Repo-Hygiene | Interne Agenten-Logs (52 persönliche `/home/...`-Pfade) und 23-seitiges Google-Docs-PDF unter MIT-Lizenz im Root |
| [BS-20](#bs-20) | `MEDIUM` | Kunde | `localshield-proxy` | `/v1/chat/completions` lehnt `"tool_calls": []` ab (`422`); `media_type()` lehnt `Content-Encoding: identity` ab (`422`) |
| [BS-21](#bs-21) | `MEDIUM` | Kunde | `localshield-proxy`, `README.md` | Undokumentierte 422-Ablehnung von Screenshots/PDFs mit generischem Fehlercode; leeres 404 auf `count_tokens`/`models` |
| [BS-22](#bs-22) | `MEDIUM` | Beide | `localshield-detector` | Quadratische O(N²)-Laufzeit in `scan_inline_backticks` bei ungeschlossenen Backtick-Läufen |
| [BS-23](#bs-23) | `MEDIUM` | Beide | `localshield-vault`, `docs/policy.md` | Doku-vs.-Code-Widerspruch bei `Kanzlei203Stgb` (`min_ner_confidence_bp: None`) & undokumentierte Preset-Unterschiede |
| [BS-24](#bs-24) | `MEDIUM` | Beide | `localshield-mcp` | `localshield-mcp` lehnt erlaubte `null`-Felder ab und verliert `id` (`"id": null`) bei Vorab-Fehlern |
| [BS-25](#bs-25) | `MEDIUM` | Beide | `localshield-mcp` | `mcp-proxy` leitet Client-`Authorization` neben Custom-Keychain-Header weiter und sendet kein `Accept-Encoding: identity` |
| [BS-26](#bs-26) | `MEDIUM` | Kunde | `localshield-vault` (Keychain) | `LinuxSecretServiceBackend::delete` verweigert Löschen korrupter/mehrzeiliger Keychain-Einträge |
| [BS-27](#bs-27) | `MEDIUM` | Kunde | `localshield-cli` (`doctor`) | `doctor`: Fehl-OK bei `NO_PROXY=localhost` & `OPENAI_BASE_URL` ohne `/v1`, `WARN` statt `FAIL` bei `@evil`, ignoriert Policy/Team-Policy |
| [BS-28](#bs-28) | `MEDIUM` | Beide | `localshield-cli` (`args`) | CLI lehnt `--flag=value` ab, nennt unbekannte Optionen nicht und verwirft inkompatible Flags still |
| [BS-29](#bs-29) | `MEDIUM` | Beide | `localshield-audit` (P4.3) | Monatsbericht: HTML ohne DSGVO-KPIs, unvollständiges Markdown-Escaping, Log-Gegenprüfung prüft Summary/Unknown-Fields nicht |
| [BS-30](#bs-30) | `MEDIUM` | Kunde | Desktop Shell & UI | Startup-Event-Race (`Pausiert`), fehlendes macOS Dock `RunEvent::Reopen`, Setup-Assistent dauerhaft `WARN` & ohne PowerShell-Cards |
| [BS-31](#bs-31) | `MEDIUM` | Beide | Desktop UI & IPC | Policy-Editor bricht bei validen CLI-Policies mit `ALLOW`/`REDACT_REVERSIBLE` (oder Float `max_seq_len`) mit opakem IPC-Fehler |
| [BS-32](#bs-32) | `MEDIUM` | Entwickler | `localshield-desktop`, CLI | Arbitrary-Path-IPC ohne `O_NOFOLLOW`, nicht-atomarer Policy-Rollback, Pfad-Leaks in `Debug`-Impls |
| [BS-33](#bs-33) | `MEDIUM` | Beide | Packaging, Icons & CI | Fehlende MIT-Lizenz im Bundle, unvollständige `.icns`/`.ico`, Windows-Signing-Bugs, Ubuntu-only Desktop-CI, 36 gedriftete Lockfile-Crates |
| [BS-34](#bs-34) | `LOW` | Beide | `localshield-vault` (Keychain) | Windows Credential Manager 2.560-B-Limit vs. 16-KiB-Limit erzeugt opaken `Internal`-Fehler |
| [BS-35](#bs-35) | `LOW` | Beide | `localshield-cli`, `proxy` | `--bind` lehnt gültige Loopback-Adressen (`::1`, `127.0.0.2`) mit falschem „non-loopback“-Fehler ab |
| [BS-36](#bs-36) | `LOW` | Beide | `localshield-cli`, `audit` | Pfad-Präzedenz-/Whitespace-Inkonsistenz (`config.rs` vs. `lib.rs`) & RAM-Vollallokation in `JsonlAuditSink::open`/`verify_file` |
| [BS-37](#bs-37) | `LOW` | Kunde | `apps/desktop/ui` | Fehlende `catch`-Handler, `(Pausiert)`-Label im `Error`-Zustand, 6 deutsche Rest-Strings im EN-Modus, fehlendes `Enter`/`:disabled`-CSS |
| [BS-38](#bs-38) | `LOW` | Entwickler | Repo & Doku | `.gitignore` ohne `__pycache__/`, fehlendes `librsvg2-dev` in `apps/desktop/README.md`, `Cargo.toml`-Metadaten, defekter `HANDOFF.md`-Anker |

---

## CRITICAL

### <a id="bs-01"></a>BS-01 — Multi-Prozess-Schreibzugriffe auf `JsonlAuditSink` korrumpieren die SHA-256-Audit-Hash-Kette dauerhaft
**Schweregrad:** `CRITICAL` | **Perspektive:** Beide | **Komponente:** `localshield-audit`, `localshield-cli`, `localshield-desktop`
**Fundstellen:**
- [crates/localshield-audit/src/chain.rs](crates/localshield-audit/src/chain.rs#L230-L380)
- [crates/localshield-cli/src/start.rs](crates/localshield-cli/src/start.rs#L210-L217)
- [crates/localshield-cli/src/scan.rs](crates/localshield-cli/src/scan.rs#L208-L213)
- [crates/localshield-desktop/src/controller.rs](crates/localshield-desktop/src/controller.rs#L77)

**Befund & Ursache:**
`JsonlAuditSink` hält `last_seq` und `last_hash` ausschließlich im Prozessspeicher hinter einem `std::sync::Mutex<SinkState>` ([chain.rs](crates/localshield-audit/src/chain.rs#L236-L246)) und setzt **keinen** betriebssystemweiten Dateilock (`flock` / `LockFileEx`). Sowohl `localshield start` als auch `localshield-desktop` öffnen standardmäßig dieselbe Datei über `default_audit_log_path()` (`audit.jsonl`). Sobald zwei Prozesse gleichzeitig in dieselbe Audit-Datei schreiben (z. B. Desktop-App + `localshield start` auf anderem Port, `start` + `scan --audit-log`, oder zwei `scan --audit-log`-Aufrufe), schreiben beide mit konkurrierenden `seq`-Nummern und veraltetem `prev_hash`. Bei einem Schreib-/Sync-Fehler ruft `record()` zudem `state.file.set_len(before_len)` ([chain.rs](crates/localshield-audit/src/chain.rs#L365-L371)) auf und kann dabei bereits geschriebene Einträge eines anderen Prozesses abschneiden.

**Reproduktion / Nachweis:**
Zwei parallele `localshield scan --no-ner --audit-log "$AUDIT"`-Läufe (je 5 Dateien) beenden sich ohne Schreibfehler mit 10 geschriebenen Zeilen; anschließendes `localshield audit verify --log "$AUDIT"` meldet sofort:
```text
localshield: audit verify FAILED: audit hash chain broken: sequence mismatch at line 2: expected 2, got 1
```

**Auswirkung (Entwickler / Kunde):**
Ein versehentlicher Parallelbetrieb zerstört die Compliance-Hash-Kette irreparabel. Da `JsonlAuditSink::open` strikt fail-closed prüft ([chain.rs](crates/localshield-audit/src/chain.rs#L297)), schlagen fortan `localshield start`, die Desktop-App, `audit verify/show/export`, `doctor` und P4.3-Monatsberichte dauerhaft fehl, bis der Nutzer sein Audit-Log manuell löscht oder repariert.

**Empfohlene Behebung (ohne Scope-Creep):**
Einen OS-Inter-Prozess-Lock in `JsonlAuditSink` einführen (Unix `rustix::fs::flock`, Windows `LockFileEx`/exklusiver Lock): entweder exklusiven Non-Blocking-Writer-Lock über die gesamte Lebensdauer des Sinks (zweiter Writer bricht fail-closed mit klarer Fehlermeldung ab) oder Per-Append-Lock mit erneutem Tail-Check, plus Shared-Read-Lock in `read_verified_records`.

---

### <a id="bs-02"></a>BS-02 — Anthropic-SSE-Tool-Aufrufe ohne Argumente (`partial_json: ""`) brechen den Stream mittendrin ab
**Schweregrad:** `CRITICAL` | **Perspektive:** Kunde | **Komponente:** `localshield-streaming`, `localshield-proxy`
**Fundstellen:**
- [crates/localshield-streaming/src/protocol.rs](crates/localshield-streaming/src/protocol.rs#L84-L101)
- [crates/localshield-streaming/src/delta.rs](crates/localshield-streaming/src/delta.rs#L190-L205)
- [crates/localshield-streaming/src/delta.rs](crates/localshield-streaming/src/delta.rs#L297-L304)
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L584-L597)

**Befund & Ursache:**
Bei Tools ohne Parameter (leeres Schema `{}`) streamt die Anthropic Messages API `content_block_start` (`{"type":"tool_use","input":{}}`) → `content_block_delta` (`{"type":"input_json_delta","partial_json":""}`) → `content_block_stop`, ohne jemals `"{}"` zu senden. In [protocol.rs](crates/localshield-streaming/src/protocol.rs#L94-L96) legt `deltas.delta(..., Channel::Tool(i, 0))` über `deltas.arguments(channel, "")` ([delta.rs](crates/localshield-streaming/src/delta.rs#L190-L204)) einen `Arguments`-Eintrag mit `complete: false` an. Da `""` keine Bytes enthält, bleibt `complete == false`. Bei `content_block_stop` prüft `close_matching` ([delta.rs](crates/localshield-streaming/src/delta.rs#L297-L304)) `!args.complete` und bricht mit `malformed("incomplete tool arguments")` ab, was den bereits laufenden SSE-HTTP-Stream hart kappt ([http.rs](crates/localshield-proxy/src/http.rs#L596)).

**Reproduktion / Nachweis:**
Empirischer SSE-Probe gegen `SseRehydrator` mit Anthropic-Zero-Arg-`tool_use`:
```text
status=422 code=localshield_malformed_payload err=malformed payload at stage rehydrate: incomplete tool arguments
```

**Auswirkung (Entwickler / Kunde):**
Jeder parameterlose Tool-Aufruf in Claude Code (z. B. `ExitPlanMode`, `EnterPlanMode`, Zero-Arg-MCP-Tools) stürzt mitten in der Streaming-Antwort ab.

**Empfohlene Behebung (ohne Scope-Creep):**
Für Anthropic-`input_json_delta`-Kanäle (bei `content_block_start` `tool_use` mit `input: {}`) verfolgen, ob überhaupt nicht-leere Fragmente gesendet wurden; `close_matching` bei leerem `raw` für diesen Anthropic-Fall zulassen, während unvollständiges/kaputtes nicht-leeres JSON sowie OpenAI-Tool-Calls ohne Argumente weiterhin fail-closed abgelehnt werden.

---

## HIGH

### <a id="bs-03"></a>BS-03 — Hartcodiertes 2-s-`WORK_BUDGET` bricht realistische Coding-Sessions per HTTP 503 ab — und abgebrochene Worker mutieren danach weiter Vault & Audit-Log
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** `localshield-proxy`
**Fundstellen:**
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L21)
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L116-L163)
- [crates/localshield-proxy/src/request.rs](crates/localshield-proxy/src/request.rs#L300-L351)

**Befund & Ursache:**
1. **Orphan-Worker mutiert Vault & Audit nach HTTP 503:** `worker()` ([http.rs](crates/localshield-proxy/src/http.rs#L116-L163)) startet `request::rewrite` in `spawn_blocking` gegen `timeout(WORK_BUDGET, handle)`, erzeugt aber **kein** Per-Request-Cancel-Signal für den Timeout-Fall (nur der globale Proxy-Shutdown `proxy.cancel` wird weitergereicht). Nach Ablauf der 2 s erhält der Client HTTP `503 {"error":{"code":"localshield_timeout"}}` (0 Upstream-Bytes), aber der abgekoppelte Blocking-Thread läuft weiter durch `Phase::Reserve` und `Phase::Redact`, erwirbt `session.mutation_lock`, belegt Vault-Platzhalter und schreibt einen falschen `AuditAction::Redacted`/`Allowed`-Eintrag ins Compliance-Audit-Log.
2. **2-s-Gesamtbudget zu eng für reale Kontexte (selbst in `--release`):** Obwohl `LIMIT = 8 MiB` beworben wird, muss `WORK_BUDGET = 2 s` JSON-Parse + `Phase::Preflight` (Stage 1 + Stage 2 NER) + Warten auf den einzigen `session.mutation_lock` + `Phase::Reserve` + einen **zweiten** vollständigen Stage-1+2-Lauf in `pipeline.redact_if_needed` (unter gehaltenem `session.mutation_lock`) + Audit-`fdatasync` + JSON-Rebuild abdecken.

**Reproduktion / Nachweis:**
- Orphan-Worker-Probe (20 Messages × 120 ms → Gesamt 2,4 s > `WORK_BUDGET`):
  `status=503 Service Unavailable body={"error":{"code":"localshield_timeout"}} vault_entries_after_503=1 audit_events_after_503=1 actions=["Redacted"]`
- `--release`-Probe gegen `Proxy::new` (mit gebündeltem Stage-2-NER):
  `332 KB` Code+Prosa → `200 OK` (1340 ms); `437 KB` Prosa → `503 localshield_timeout` (2003 ms); `884 KB` Code+Prosa → `503 localshield_timeout` (2002 ms).

**Auswirkung (Entwickler / Kunde):**
Verfälschte Compliance-Audit-Quittungen (`Redacted` für fehlgeschlagene 503-Requests), Vault-Verschmutzung sowie regelmäßige 503-Abbrüche in normalen 100k–200k-Token-Sessions (5–10 % des 8-MiB-Limits) und bei parallelen Subagent-Requests.

**Empfohlene Behebung (ohne Scope-Creep):**
1. In `worker()` ein Per-Request-Cancel-Flag erstellen, bei `WORK_BUDGET`-Timeout (und Future-Drop) sofort setzen und vor `mutation_lock` sowie jeder Vault-/Audit-Mutation prüfen.
2. Preflight-Ergebnisse in `Phase::Redact` wiederverwenden (doppelten Stage-1+2-Scan unter `mutation_lock` eliminieren) und `WORK_BUDGET` für große Payloads angemessen anheben/konfigurierbar machen (während `StageBudgets` pro Stufe als Hängeschutz erhalten bleibt).

---

### <a id="bs-04"></a>BS-04 — Upstream-4xx/5xx-Fehler verwerfen `Retry-After`/`Request-Id` (toter Code) und alle Provider-Fehlerdetails; lokale 422/503 liefern keine Diagnose
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-proxy`, `localshield-core`
**Fundstellen:**
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L367-L382)
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L88-L115)
- [crates/localshield-core/src/error.rs](crates/localshield-core/src/error.rs#L50-L100)

**Befund & Ursache:**
1. [http.rs](crates/localshield-proxy/src/http.rs#L367-L372) kehrt bei jedem `!status.is_success()` sofort mit `error(status, "localshield_upstream_error")` zurück. Der anschließende `passthrough(...)`-Block für `retry-after`, `request-id`, `x-request-id` und `openai-processing-ms` ([http.rs](crates/localshield-proxy/src/http.rs#L375-L382)) wird ausschließlich auf `2xx`-Antworten erreicht — `"retry-after"` ist bei `429`/`503`/`529` toter Code.
2. `Failure::into_response` ([http.rs](crates/localshield-proxy/src/http.rs#L88-L106)) verwirft alle bereits klientensicheren, klartextfreien Felder von `ShieldError` (`gate`, `entity_types`, `stage`, `Display`) und sendet nur `{"error":{"code":"localshield_blocked"}}` (ohne `message`/`type`).

**Reproduktion / Nachweis:**
Mock-Upstream mit HTTP `429`, `retry-after: 30`, `request-id: req_upstream_123` und Anthropic-`rate_limit_error`-JSON liefert über den Proxy:
```text
status=429 Too Many Requests retry-after=None request-id=None body={"error":{"code":"localshield_upstream_error"}}
```

**Auswirkung (Entwickler / Kunde):**
SDK-Rate-Limit-Backoff (`retry-after`) funktioniert nicht; die automatische Kontext-Kompaktierung von Claude Code und Codex bricht (sie erkennt `prompt is too long` / `context_length_exceeded` aus dem 400-Body); `401`-Auth-, `400`-Modell-, `429`-Quota- und `529`-Overload-Fehler sind ununterscheidbar; bei lokalen `422`-Blocks erfährt der Nutzer weder Tor noch Entitätstyp.

**Empfohlene Behebung (ohne Scope-Creep):**
Bei Upstream-4xx/5xx die Header `retry-after`, `request-id`, `x-request-id` und `openai-processing-ms` weiterleiten sowie begrenzte, valide JSON-Fehler-Bodies (oder deren sanitierte `{type, code, message}`-Felder — Upstream sah ohnehin nur redigierte Eingaben) durchreichen. Bei lokalen `ShieldError`-Antworten `error.code` beibehalten und klartextfreie Diagnosefelder (`type`, `message`, bei `Blocked`: `gate`, `entity_types`) ergänzen.

---

### <a id="bs-05"></a>BS-05 — Anthropic Multi-Turn Extended Thinking (`thinking`/`signature`, `redacted_thinking`) & `web_search_tool_result` brechen Claude Code ab Turn 2
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-proxy`, `localshield-streaming`
**Fundstellen:**
- [crates/localshield-proxy/src/request.rs](crates/localshield-proxy/src/request.rs#L101-L155)
- [crates/localshield-streaming/src/protocol.rs](crates/localshield-streaming/src/protocol.rs#L84-L101)
- [crates/localshield-proxy/src/response.rs](crates/localshield-proxy/src/response.rs#L100-L112)

**Befund & Ursache:**
1. **`thinking`-Mutation bricht die kryptografische `signature`:** Auf dem Rückweg überspringen [protocol.rs](crates/localshield-streaming/src/protocol.rs#L97) und [response.rs](crates/localshield-proxy/src/response.rs#L100-L112) `thinking`-Blöcke. Sendet Claude Code im Folge-Turn den Assistant-`thinking`+`signature`-Block zurück, klassifiziert [request.rs](crates/localshield-proxy/src/request.rs#L148-L151) `"thinking"` als `Self::Data(gate)` und redigiert Namen/Firmen im Denktext (`<PERSON_1>`/`<KUNDE_1>`), während `"signature"` unverändert bleibt — Anthropic lehnt den Request daraufhin mit `400 Invalid signature in thinking block` ab.
2. **`redacted_thinking`-Asymmetrie:** `SseRehydrator` ([protocol.rs](crates/localshield-streaming/src/protocol.rs#L84-L89)) akzeptiert `{"type":"redacted_thinking","data":"..."}` in Turn 1, aber [request.rs](crates/localshield-proxy/src/request.rs#L153-L154) lehnt denselben Block in Turn 2 mit `422 localshield_malformed_payload` ab.
3. **`server_tool_use` ohne Ergebnis-Block:** [request.rs](crates/localshield-proxy/src/request.rs#L106) erlaubt `"server_tool_use"`, hat aber keinen Zweig für `"web_search_tool_result"` / `"web_fetch_tool_result"` → Turn 2 liefert `422`.

**Reproduktion / Nachweis:**
Empirische Probes gegen `localshield-proxy`:
- `thinking`-Echo: `thinking mutated (BREAKS SIGNATURE!): true`, `signature unchanged: true`.
- `redacted_thinking` in Turn 2: `status=422 body={"error":{"code":"localshield_malformed_payload"}}`.
- `web_search_tool_result` in Turn 2: `status=422 body={"error":{"code":"localshield_malformed_payload"}}`.

**Auswirkung (Entwickler / Kunde):**
Multi-Turn-Claude-Code-Sitzungen mit Extended Thinking (Standard auf Claude 3.7/4) oder Anthropic Web-Search scheitern zuverlässig ab Turn 2.

**Empfohlene Behebung (ohne Scope-Creep):**
`"web_search_tool_result"` / `"web_fetch_tool_result"` in `Scope::Content` (`request.rs`) aufnehmen und als `Gate::ToolResult`/`Gate::RagChunk` scannen. Für genuine Upstream-Assistant-Blöcke (`thinking`+`signature` und `redacted_thinking`) während der Response-Verarbeitung SHA-256-Hashes im RAM-Session-State merken und nur exakt Hash-geprüfte Upstream-Blöcke im Folge-Turn unverändert durchlassen (gefälschte Client-Blöcke bleiben weiterhin gescannt/blockiert).

---

### <a id="bs-06"></a>BS-06 — OpenAI `/v1/responses` bricht SSE-Streams bei `response.incomplete` ab und verliert/blockiert Codex `custom_tool_call` (`apply_patch`) / `local_shell_call`
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-streaming`, `localshield-proxy`
**Fundstellen:**
- [crates/localshield-streaming/src/protocol.rs](crates/localshield-streaming/src/protocol.rs#L246-L249)
- [crates/localshield-proxy/src/request.rs](crates/localshield-proxy/src/request.rs#L64-L73)
- [crates/localshield-proxy/src/response.rs](crates/localshield-proxy/src/response.rs#L146-L153)

**Befund & Ursache:**
1. [protocol.rs](crates/localshield-streaming/src/protocol.rs#L246-L248) behandelt `"response.incomplete"` als fatalen Stream-Fehler (`Err(malformed("upstream response failed"))`), obwohl die OpenAI Responses API bei Erreichen von `max_output_tokens` regulär mit `event: response.incomplete` abschließt.
2. Moderne Codex-CLI-Aufrufe nutzen `custom_tool_call` (insb. `apply_patch`) und `local_shell_call`. In [protocol.rs](crates/localshield-streaming/src/protocol.rs#L249) (`_ if kind.starts_with("response.") => ()`) und [response.rs](crates/localshield-proxy/src/response.rs#L151) werden `response.custom_tool_call_input.delta`/`.done` **nicht rehydriert** (Platzhalter `<PERSON_1>` landen wörtlich im Patch). In Turn 2 lehnt [request.rs](crates/localshield-proxy/src/request.rs#L64-L73) `custom_tool_call`/`custom_tool_call_output` und `local_shell_call`/`local_shell_call_output` mit `422` ab.

**Reproduktion / Nachweis:**
Empirische Probes:
- `response.incomplete` SSE: `status=422 code=localshield_malformed_payload err=malformed payload at stage rehydrate: upstream response failed`.
- `response.custom_tool_call_input.delta` SSE: `contains_placeholder=true contains_plaintext=false`.
- Turn-2-Request mit `custom_tool_call` / `local_shell_call`: jeweils `status=422`.

**Auswirkung (Entwickler / Kunde):**
Jede bei `max_output_tokens` abgeschnittene `/v1/responses`-Antwort stürzt ab; aktuelle OpenAI-Codex-CLI-Sitzungen schreiben un-rehydrierte `<TYPE_N>`-Platzhalter in lokale Dateien oder brechen in Turn 2 mit `422` ab.

**Empfohlene Behebung (ohne Scope-Creep):**
`"response.incomplete"` in `protocol.rs:246` als reguläres Terminal-Event behandeln (Kanäle schließen, `response.output` rehydrieren, `Ok(true)`). `custom_tool_call`/`custom_tool_call_output` und `local_shell_call`/`local_shell_call_output` in `request.rs`, `response.rs` und `protocol.rs` abdecken (inkl. nicht-JSON-escaped Rehydrierung für `custom_tool_call_input`).

---

### <a id="bs-07"></a>BS-07 — Ungedrosselte Einzelwert-ONNX-Inferenz in Stage-2 `values::recover` löst HTTP-503-Timeouts auf normalen ~50-KB-JSON-/Code-Payloads aus
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** `localshield-detector`
**Fundstellen:**
- [crates/localshield-detector/src/ner/values.rs](crates/localshield-detector/src/ner/values.rs#L509-L586)
- [crates/localshield-detector/src/ner/code_awareness.rs](crates/localshield-detector/src/ner/code_awareness.rs#L73-L93)
- [crates/localshield-vault/src/pipeline.rs](crates/localshield-vault/src/pipeline.rs#L46-L52)

**Befund & Ursache:**
In `values::recover` ([values.rs](crates/localshield-detector/src/ner/values.rs#L557-L565)) führt jeder ungelabelte zweigliedrige Title-Case-String (`Form::Name`, z. B. `"In Progress"`, `"Order Pending"`, `"General Inquiry"`) einen **separaten** `model.predict_words(&pieces)?`-ONNX-Aufruf aus — ohne Wert-Deduplizierung (`seen` verfolgt nur Byte-`Span`s) und ohne Vorfilter gegen `tech_allowlist_lower`/`technical_label`.

**Reproduktion / Nachweis:**
Mit dem kompilierten **Release**-Binary:
- 56-KB-JSON-Array mit 600 Objekten (`"In Progress"`, `"Order Pending"`, `"General Inquiry"`):
  - `./target/release/localshield scan - --hint structured`: **2.761,2 ms** (vs. **16,2 ms** mit `--no-ner`).
  - Live-Proxy `./target/release/localshield start` (`POST /v1/messages`): **`HTTP 503 in 2003 ms: {"error":{"code":"localshield_timeout"}}`**.
- 48-KB-Code-Datei mit 1.500 String-Literalen (`const MSG_i = "Order Pending";`): **2.105,8 ms** (> 2-s-Detect-Limit).

**Auswirkung (Entwickler / Kunde):**
Normale JSON-API-Antworten, i18n-Tabellen, UI-Fixtures oder Code-Dateien mittlerer Größe lösen unter Standardeinstellungen HTTP-503-Timeouts aus.

**Empfohlene Behebung (ohne Scope-Creep):**
Isolierte `Form::Name`-Inferenzergebnisse pro eindeutigem `&str`-Slice innerhalb eines einzelnen `detect()`-Aufrufs memoizen (Referenz auf `input.text`, am Funktionsende verworfen — keine persistente Klartextspeicherung) und offensichtliche Allowlist-/Tech-Labels vor `model.predict_words` ausfiltern.

---

### <a id="bs-08"></a>BS-08 — Stufe-1-CSV-/SQL-Export-Heuristik (`exports.rs`) blockiert normalen mehrzeiligen Python-/TypeScript-/Rust-Quellcode mit HTTP 503 (`invalid credential row`)
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-detector`
**Fundstellen:**
- [crates/localshield-detector/src/secrets/assignment/exports.rs](crates/localshield-detector/src/secrets/assignment/exports.rs#L110-L137)
- [crates/localshield-detector/src/secrets/assignment/exports.rs](crates/localshield-detector/src/secrets/assignment/exports.rs#L188-L233)
- [crates/localshield-detector/src/secrets/assignment/exports.rs](crates/localshield-detector/src/secrets/assignment/exports.rs#L248-L269)

**Befund & Ursache:**
1. In `csv_header` ([exports.rs](crates/localshield-detector/src/secrets/assignment/exports.rs#L214-L218)) wird die Prüfung `!indented` und `next_line.contains(ch)` bei `delim == b','` und `extended == false` übersprungen. Dadurch gilt jede eingerückte Code- oder Prosazeile mit 2+ Bezeichnern, von denen einer `structured::named_key` trifft (z. B. `username, password`, `user, token`, `id, api_key`, `user, secret`), als CSV-Kopfzeile. Die Folgezeile (`):`, `} from './auth';`, `};`) hat eine andere Spaltenzahl und erzwingt in `rows()` ([exports.rs](crates/localshield-detector/src/secrets/assignment/exports.rs#L124-L126)) `Err(invalid())` → HTTP 503.
2. In `exports::scan` ([exports.rs](crates/localshield-detector/src/secrets/assignment/exports.rs#L248-L269)) startet jedes mid-Prosa-`copy <wort>(` ohne schließende `)` einen SQL-Parse-Fehler (`invalid credential row`).

**Reproduktion / Nachweis:**
Empirisch bestätigt mit `./target/debug/localshield scan - --no-ner` (jeweils Exit 2: `detector 'stage1' failed: invalid credential row`):
- `def login(\n    username, password\n):\n    return True\n`
- `import {\n  username, password\n} from './auth';\n`
- `use crate::auth::{\n    user, token\n};\n`
- `let Auth {\n    user, secret\n} = auth;\n`
- `We copy items (see docs\n`

**Auswirkung (Entwickler / Kunde):**
Coding-Agents, die gewöhnliche Python-, TypeScript-, JavaScript- oder Rust-Auth-Dateien einlesen oder diskutieren, werden auf allen 5 Toren mit HTTP 503 blockiert.

**Empfohlene Behebung (ohne Scope-Creep):**
In `csv_header` auch für einfache Komma-Header `!indented` und das Vorhandensein des Trennzeichens in der unmittelbar folgenden Datenzeile verlangen (sowie bei einer abschließenden Nicht-CSV-Summenzeile sauber abbrechen statt die Datei fail-closed abzubrechen). In `exports::scan` für `COPY <table> (...)` Zeilen-/Statement-Anfang und `FROM STDIN`-Kontext prüfen.

---

### <a id="bs-09"></a>BS-09 — Wörterbuch-Kurznamen als Teilstring einer Stage-2-NER-Entität brechen HTTP-/MCP-Requests mit HTTP 503 ab (während `scan` schweigt)
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-vault`, `localshield-cli`
**Fundstellen:**
- [crates/localshield-vault/src/pipeline.rs](crates/localshield-vault/src/pipeline.rs#L265-L277)
- [crates/localshield-vault/src/pipeline.rs](crates/localshield-vault/src/pipeline.rs#L578-L613)

**Befund & Ursache:**
`compare_priority` ([pipeline.rs](crates/localshield-vault/src/pipeline.rs#L265-L277)) ordnet `DetectorStage::Dictionary` vor `DetectorStage::Ner` ein. Hinterlegt ein Kunde einen Firmen-Kurznamen (z. B. `dictionary = ["Musterwerk"]`) oder Nachnamen (`"Bergmann"`), wird zuerst der kürzere Dictionary-Span (`12..22`) in `decided` aufgenommen. Danach trifft Stage 2 NER den längeren umschließenden Namen (`"Musterwerk Software GmbH"`, `12..36`). Da `requires_full_coverage` für `DetectorStage::Ner` gilt und `existing.span.contains(&candidate.span)` `false` ist ([pipeline.rs](crates/localshield-vault/src/pipeline.rs#L588-L603)), bricht die Pipeline fail-closed mit HTTP `503 localshield_detector_failure` (`partially overlapping protected spans across detectors`) ab.

**Reproduktion / Nachweis:**
Mit `.localshield.toml` (`dictionary = ["Musterwerk"]`) und Eingabe `"Aussteller: Musterwerk Software GmbH"`:
- `./target/debug/localshield scan` meldet Exit 1 mit beiden Treffern ohne Warnung.
- Identischer Text an `./target/debug/localshield start` (`POST /v1/messages`) liefert **`HTTP 503 {"error":{"code":"localshield_detector_failure"}}`**.

**Auswirkung (Entwickler / Kunde):**
DACH-KMU- und Kanzlei-Kunden, die wie in `docs/policy.md` empfohlen Mandanten-Kurznamen ins Wörterbuch aufnehmen, legen bei aktiviertem Default-NER jeden HTTP-/MCP-Request lahm, der den vollständigen Firmen- oder Personennamen enthält.

**Empfohlene Behebung (ohne Scope-Creep):**
In `FailClosedPipeline::inspect` bei strikt verschachtelten PII-Spannen (`candidate.span.contains(&existing.span)`, insbesondere `Ner` umschließt `Dictionary`) die umschließende Spanne übernehmen (unter Beibehaltung der strengsten Reversibilität), während echte Teilüberlappungen ohne Containment weiterhin fail-closed bleiben.

---

### <a id="bs-10"></a>BS-10 — Erreichbarer Slice-Index-Panic in Stufe-1-YAML `Anchors::lookup` (`scalar.rs:284`)
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** `localshield-detector`
**Fundstellen:**
- [crates/localshield-detector/src/secrets/assignment/scalar.rs](crates/localshield-detector/src/secrets/assignment/scalar.rs#L282-L303)
- [crates/localshield-detector/src/secrets/assignment/binding.rs](crates/localshield-detector/src/secrets/assignment/binding.rs#L117-L126)
- [crates/localshield-detector/src/secrets/assignment/syntax.rs](crates/localshield-detector/src/secrets/assignment/syntax.rs#L19-L43)

**Befund & Ursache:**
`Anchors::lookup` schneidet `text[self.through..before]` ([scalar.rs](crates/localshield-detector/src/secrets/assignment/scalar.rs#L284)) in der Annahme, `before` steige monoton. `Comments::before_operator` springt jedoch über `/* ... */`-Blockkommentare zurück: Enthält ein Blockkommentar `secret: *x`, rückt `self.through` auf `14` vor; der nachfolgende Operator `*/: *y` löst das Binding rückwärts auf Offset `0` auf → `text[14..0]` panikt.

**Reproduktion / Nachweis:**
```sh
printf '"password"\n/*\nsecret: *x\n*/: *y\n' | ./target/debug/localshield scan - --no-ner
```
Ausgabe (Exit 2):
```text
thread 'main' panicked at crates/localshield-detector/src/secrets/assignment/scalar.rs:284:25:
byte range starts at 14 but ends at 0
```

**Auswirkung (Entwickler / Kunde):**
Absturz in `Stage1Detector::detect` (Panic für direkte Library-Aufrufer; `ShieldError::Panicked` / HTTP 503 im Proxy).

**Empfohlene Behebung (ohne Scope-Creep):**
In `Anchors::lookup` `if before > self.through` vor dem Slicing prüfen und nur gecachte Anker mit gespeichertem Offset `< before` zurückgeben.

---

### <a id="bs-11"></a>BS-11 — macOS-Keychain-Backend (`os.rs`): `set` meldet bei `security -i`-Fehlern still Erfolg (Fail-Closed-Bruch) und `get` korrumpiert Non-ASCII-UTF-8-Secrets
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** `localshield-vault` (Keychain)
**Fundstellen:**
- [crates/localshield-vault/src/keychain/os.rs](crates/localshield-vault/src/keychain/os.rs#L341-L415)
- [crates/localshield-vault/src/keychain/mod.rs](crates/localshield-vault/src/keychain/mod.rs#L45)
- [crates/localshield-vault/src/keychain/mod.rs](crates/localshield-vault/src/keychain/mod.rs#L282-L301)

**Befund & Ursache:**
1. **Fail-Closed-Bruch in `MacOsKeychainBackend::set` ([os.rs](crates/localshield-vault/src/keychain/os.rs#L403-L414)):** `/usr/bin/security -i` beendet sich bei EOF häufig mit Exit `0`, selbst wenn der gepipete Befehl fehlgeschlagen ist. `set()` prüft jedoch nur drei Substrings (`"error"`, `"denied"`, `"not allowed"`). Häufige macOS-Fehlermeldungen wie `"User canceled the operation."`, `"The keychain is locked."`, `"A default keychain could not be found."` oder `"The user name or passphrase you entered is not correct."` enthalten keines dieser Wörter und geben `Ok(())` zurück (obwohl `classify_failure` an [os.rs](crates/localshield-vault/src/keychain/os.rs#L285-L296) diese Muster kennt).
2. **Stille Korruption bei Non-ASCII-Secrets in `MacOsKeychainBackend::get` ([os.rs](crates/localshield-vault/src/keychain/os.rs#L341-L361)):** `set()` speichert beliebige UTF-8-Secrets (z. B. DACH-Passwörter mit `äöüß`/`€` für `mcp-wrap --keychain-env`) als Hex via `-X <hex>`. `/usr/bin/security find-generic-password -w` gibt jedoch bei jedem Byte `>= 0x80` eine **Hex-Zeichenkette** aus, die `get()` unverändert über `decode_utf8_secret` zurückgibt (z. B. `70617373c3bc` statt `passü`). Zudem sprengt die Hex-Darstellung nahe `MAX_CREDENTIAL_BYTES` (16 KiB) den `MAX_HELPER_OUTPUT_BYTES`-Puffer (32.768 B).

**Reproduktion / Nachweis:**
Direkter Code-Pfad in [os.rs](crates/localshield-vault/src/keychain/os.rs#L360) und [os.rs](crates/localshield-vault/src/keychain/os.rs#L403-L414): jeder `stderr`-Fehler ohne `"error"`/`"denied"`/`"not allowed"` liefert `Ok(())`, und `get()` dekodiert niemals die Hex-Ausgabe von `security -w`.

**Auswirkung (Entwickler / Kunde):**
Auf macOS meldet `localshield keychain set` bei gesperrtem Schlüsselbund oder Abbruch `stored ...` ohne zu speichern; Non-ASCII-MCP-Passwörter werden beim Lesen still korrumpiert.

**Empfohlene Behebung (ohne Scope-Creep):**
In `MacOsKeychainBackend::set` jede nicht-leere `stderr`-Ausgabe von `add-generic-password` als Fehler über `classify_failure` behandeln. In `get` mit `security find-generic-password -g` auslesen (`password: 0x<HEX>` vs. `password: "..."` eindeutig unterscheidbar), `0x`-Hex im zeroizing Puffer dekodieren und die macOS-`-i`-Größengrenze sauber prüfen.

---

### <a id="bs-12"></a>BS-12 — `localshield keychain set` hängt still im interaktiven TTY und gibt Klartext-Secrets ungeschwärzt auf dem Terminal aus
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-cli`
**Fundstellen:**
- [crates/localshield-cli/src/keychain_cmd.rs](crates/localshield-cli/src/keychain_cmd.rs#L28-L39)
- [crates/localshield-cli/src/keychain_cmd.rs](crates/localshield-cli/src/keychain_cmd.rs#L135-L164)

**Befund & Ursache:**
`keychain_cmd::execute()` übergibt `io::stdin().lock()` ohne `std::io::IsTerminal`-Prüfung, ohne Prompt und ohne Echo-Unterdrückung an `read_secret_from_reader()`, das in einer Schleife bis EOF (`n == 0`) liest.

**Reproduktion / Nachweis:**
PTY-Probe gegen `./target/debug/localshield keychain set synth-test-key`:
```text
initial_output=b'', alive_waiting=True, echoed=b'sk-ant-SYNTH-TTY-ECHO-TEST\r\n', still_hanging_after_enter=True
```

**Auswirkung (Entwickler / Kunde):**
Nutzer, die `localshield keychain set anthropic-api-key` interaktiv aufrufen, sehen einen scheinbaren Hänger; beim Einfügen wird der API-Key im Klartext im Terminal/Scrollback angezeigt und nach Enter hängt der Prozess weiter bis `Ctrl+D`.

**Empfohlene Behebung (ohne Scope-Creep):**
`io::stdin().is_terminal()` prüfen und entweder sofort mit Exit 2 und klarem Pipe-Hinweis (`printf '%s' "$KEY" | localshield keychain set <account>`) abbrechen oder genau eine Zeile mit deaktiviertem Terminal-Echo lesen.

---

### <a id="bs-13"></a>BS-13 — Fehlende `SIGINT`/`SIGTERM`-Behandlung in `start`, `mcp-proxy` und `mcp-wrap` verhindert Vault-/Keychain-Zeroization und hinterlässt verwaiste MCP-Kindprozesse
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** `localshield-cli`, `localshield-mcp`
**Fundstellen:**
- [crates/localshield-cli/src/start.rs](crates/localshield-cli/src/start.rs#L312-L347)
- [crates/localshield-cli/src/mcp.rs](crates/localshield-cli/src/mcp.rs#L116-L153)
- [crates/localshield-mcp/src/stdio.rs](crates/localshield-mcp/src/stdio.rs#L125-L178)
- [crates/localshield-cli/Cargo.toml](crates/localshield-cli/Cargo.toml#L25)

**Befund & Ursache:**
Weder `localshield-cli` (Tokio-Feature `"signal"` nicht aktiviert) noch `localshield-mcp/src/stdio.rs` registrieren Handler für `SIGINT`/`SIGTERM`, obwohl `localshield-proxy` bereits `Server::serve_with_graceful_shutdown` bereitstellt. Bei `Ctrl+C` oder `SIGTERM` (Standard-Beendigung durch MCP-Hosts wie Claude Code/Cursor oder Dienstmanager) terminiert der Kernel den Prozess sofort, ohne Rust-`Drop`-Handler auszuführen.

**Reproduktion / Nachweis:**
- `SIGTERM` an laufendes `localshield start` → sofortiger Abbruch mit Exit `143` (kein `Drop`/`Zeroize`).
- `SIGTERM` an `localshield mcp-wrap -- /bin/sh -c 'echo $$ > child.pid; sleep 30'`:
  `wrapper_rc=-15, orphan_still_alive=True` (`.kill_on_drop(true)` in [stdio.rs](crates/localshield-mcp/src/stdio.rs#L144) wird nie erreicht).

**Auswirkung (Entwickler / Kunde):**
1. Verstoß gegen `HANDOFF.md` §2 Invariant 5 (`InMemoryVault` und `CachingCredentialStore` werden beim Beenden per `Ctrl+C`/`SIGTERM` nie genullt).
2. Abbruch mitten in `JsonlAuditSink::record` kann eine abgeschnittene JSONL-Zeile hinterlassen und das Audit-Log dauerhaft brechen.
3. Gekapselte `mcp-wrap`-Kindprozesse bleiben als verwaiste Prozesse (inkl. `--keychain-env`-Secrets in deren Prozessumgebung) weiterlaufen.

**Empfohlene Behebung (ohne Scope-Creep):**
Tokio-Feature `"signal"` aktivieren; `ctrl_c()` und Unix `SIGTERM` in `start` (`serve_with_graceful_shutdown` + Drain/Cancel), `mcp-proxy` und `mcp-wrap` (`select!` + `child.kill().await`) einhängen, sodass Vault, Keychain-Cache, Audit-Sink und Kindprozesse geordnet beendet/genullt werden.

---

### <a id="bs-14"></a>BS-14 — `localshield scan <dir>` bricht den gesamten Scan (Exit 2) bei jeder Binärdatei > 4 MiB ab (inkl. des eigenen Repos)
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-cli`
**Fundstellen:**
- [crates/localshield-cli/src/scan.rs](crates/localshield-cli/src/scan.rs#L148-L174)
- [crates/localshield-cli/src/scan.rs](crates/localshield-cli/src/scan.rs#L218-L231)

**Befund & Ursache:**
`read_text()` ([scan.rs](crates/localshield-cli/src/scan.rs#L156-L162)) prüft `if raw.len() > max_bytes` **vor** der Binärdatei-Erkennung (`raw.contains(&0)` / ungültiges UTF-8). Obwohl `scan` Binärdateien eigentlich überspringt und in `skipped_binary` zählt, bricht jede Binärdatei > 4 MiB außerhalb von `.git`/`target`/`node_modules` (z. B. `.db`, `.png`, `.pdf`, `.wasm`, `.onnx`, `.zip`) den gesamten Verzeichnis-Scan mit Exit 2 und ohne Fundbericht ab.

**Reproduktion / Nachweis:**
Direkt im Repository-Root:
```sh
./target/debug/localshield scan . --no-ner
# Exit 2: localshield: input `./.spannercg/spannercg.db` exceeds --max-file-bytes (4194304)
```

**Auswirkung (Entwickler / Kunde):**
`localshield scan .` scheitert auf `localshield` selbst sowie auf typischen Kunden-Repositories mit beliebigen Binär-Assets > 4 MiB und verdeckt echte Funde in Textdateien.

**Empfohlene Behebung (ohne Scope-Creep):**
Bei Dateiscans (nicht `stdin`) Binärdaten (NUL-Byte / ungültiges UTF-8 auf begrenztem Prefix unter Beachtung von UTF-8-Grenzen) **vor** dem Fail-Closed-Größenabbruch prüfen, sodass übergroße Binärdateien unter `skipped_binary` gezählt werden, während übergroße Textdateien weiterhin fail-closed abbrechen.

---

### <a id="bs-15"></a>BS-15 — Desktop-App: GUI-Start-CWD zerstört den Projekt-Policy-Editor (`/` / `$HOME`), unveränderlicher Port 8080 fesselt Kunden in `TrayStatus::Error`, und Single-Instance fehlt
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-desktop`, `apps/desktop/src-tauri`, `apps/desktop/ui`
**Fundstellen:**
- [crates/localshield-desktop/src/controller.rs](crates/localshield-desktop/src/controller.rs#L66-L80)
- [crates/localshield-desktop/src/controller.rs](crates/localshield-desktop/src/controller.rs#L241-L248)
- [apps/desktop/src-tauri/src/config.rs](apps/desktop/src-tauri/src/config.rs#L24-L78)
- [apps/desktop/src-tauri/src/lib.rs](apps/desktop/src-tauri/src/lib.rs#L107-L135)
- [crates/localshield-desktop/src/ipc.rs](crates/localshield-desktop/src/ipc.rs#L17-L82)

**Befund & Ursache:**
1. **Unbrauchbares GUI-CWD für `project_dir`:** `DesktopConfig::default()` setzt `project_dir = current_dir()` und erlaubt keine Änderung über IPC/UI. Gepackte Desktop-Starter setzen CWD typischerweise auf `/` (macOS Finder), `C:\Program Files\...`/`System32` (Windows) oder `$HOME` (Linux `.desktop`/AppImage). Das Speichern von `Projekt (.localshield.toml)` scheitert auf macOS/Windows dauerhaft und legt auf Linux unbemerkt `$HOME/.localshield.toml` an, was durch die Ancestor-Suche (`discover_project_policy_path`) alle Projekte unter `$HOME` überschreibt und P4.1-Team-Policies bricht.
2. **Unveränderlicher Port 8080:** Ist Port 8080 auf einem Entwicklerrechner bereits belegt, landet der Autostart in `TrayStatus::Error` ohne Möglichkeit, den Port in der UI zu wechseln.
3. **Fehlendes Single-Instance:** Schließt der Nutzer das Fenster (wird ins Tray versteckt) und klickt erneut das App-Icon, startet eine zweite Instanz mit rotem `EADDRINUSE`-Error-Fenster + zweitem Tray-Icon (bzw. korrumpiert bei abweichendem Port die gemeinsame `audit.jsonl`, siehe [BS-01](#bs-01)).

**Reproduktion / Nachweis:**
Code-Inspektion von `DesktopConfig::default()` ([controller.rs](crates/localshield-desktop/src/controller.rs#L66-L80)), `parse_shell_config` ([config.rs](apps/desktop/src-tauri/src/config.rs#L24-L78)) und `lib.rs` ([lib.rs](apps/desktop/src-tauri/src/lib.rs#L107-L135)): keine `project_dir`/Port-Settings-IPC, kein Single-Instance-Lock.

**Auswirkung (Entwickler / Kunde):**
Kern-Workflows einer installierten Desktop-App (App erneut öffnen, Projekt-Policy pflegen, Portkonflikt mit lokalem Dev-Server lösen) sind für Endkunden kaputt.

**Empfohlene Behebung (ohne Scope-Creep):**
Single-Instance in `apps/desktop/src-tauri` erzwingen (zweiter Start fokussiert das bestehende Fenster via `show_main_window`), kleine Desktop-Einstellungen (Loopback-Port & explizit gewähltes `project_dir`) im Config-Verzeichnis persistieren/per IPC änderbar machen, und `PolicyScope::Project` deaktivieren, solange kein explizites Projektverzeichnis gewählt wurde.

---

### <a id="bs-16"></a>BS-16 — Desktop-Policy-Editor ignoriert P4.1 Managed Team Policy (`team/` & `LOCALSHIELD_REQUIRE_TEAM`), zeigt Schein-Defaults und schreibt temporär eine Konfliktdatei
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** `localshield-desktop`
**Fundstellen:**
- [crates/localshield-desktop/src/controller.rs](crates/localshield-desktop/src/controller.rs#L537-L609)
- [crates/localshield-desktop/src/policy_editor.rs](crates/localshield-desktop/src/policy_editor.rs#L744-L766)
- [crates/localshield-cli/src/config.rs](crates/localshield-cli/src/config.rs#L321-L342)

**Befund & Ursache:**
`DesktopController::start()` und `reload()` setzen P4.1 korrekt durch, aber `load_policy_draft`, `validate_policy_draft` und `save_policy_draft` prüfen weder `team/` noch `LOCALSHIELD_REQUIRE_TEAM`. Im verwalteten Modus (wo keine unsignierte `policy.toml` existiert) zeigt der Editor einen frei erfundenen `dev-strict`-Standardentwurf statt der aktiven Team-Policy, meldet `valid: true`, und `save_policy_draft` **schreibt zunächst eine unsignierte `policy.toml`/`.localshield.toml` auf die Festplatte** ([controller.rs](crates/localshield-desktop/src/controller.rs#L590)), bevor `load_from_with_ner` ([controller.rs](crates/localshield-desktop/src/controller.rs#L593)) den Konflikt entdeckt und per Rollback wieder löscht.

**Reproduktion / Nachweis:**
Direkter Ablauf in [controller.rs](crates/localshield-desktop/src/controller.rs#L574-L606): `validate_combined_layers_pre_write` prüft keinen Team-Modus → `save_draft_to_path(&path, draft)` legt die Datei an → erst danach schlägt `load_from_with_ner` mit Konflikt fehl.

**Auswirkung (Entwickler / Kunde):**
Irreführende Policy-Anzeige in verwalteten Teams und ein TOCTOU-/Crash-Fenster, in dem parallele CLI-/MCP-Aufrufe (`scan`, `mcp-wrap`, `start`) durch die temporäre Konfliktdatei fail-closed abbrechen (oder bei Absturz dauerhaft blockiert bleiben).

**Empfohlene Behebung (ohne Scope-Creep):**
Einen Helper `is_team_policy_managed(global_path)` aus `localshield_cli::config` vorab in `load_policy_draft`, `validate_policy_draft` und `save_policy_draft` prüfen (ohne Dateisystem-Schreibzugriff) und im Desktop-UI einen Read-only-Hinweis („Verwaltet durch signierte Team-Policy“) anzeigen.

---

### <a id="bs-17"></a>BS-17 — Desktop „One-Click-Audit-Export“ speichert oder lädt keine Datei herunter, und der Audit-Tab zeigt beim Erststart einen `FAIL-CLOSED`-I/O-Fehler
**Schweregrad:** `HIGH` | **Perspektive:** Kunde | **Komponente:** `localshield-desktop`, `apps/desktop/ui`
**Fundstellen:**
- [apps/desktop/ui/app.js](apps/desktop/ui/app.js#L870-L890)
- [apps/desktop/ui/index.html](apps/desktop/ui/index.html#L206-L240)
- [crates/localshield-desktop/src/audit_bridge.rs](crates/localshield-desktop/src/audit_bridge.rs#L77-L100)
- [crates/localshield-audit/src/chain.rs](crates/localshield-audit/src/chain.rs#L219-L223)
- [apps/desktop/README.md](apps/desktop/README.md#L10)

**Befund & Ursache:**
1. **Kein Datei-Export/Download:** Klicks auf `HTML`/`Markdown`/`JSON`/`CSV` senden `export_audit` ohne `output_path` und kippen den Rohtext lediglich in `<pre id="export-preview">` (`max-height: 320px`) — ohne Save-Dialog, ohne Datei auf Disk, ohne Blob-Download und ohne Kopieren-Button. Ein Datenschutzbeauftragter sieht bei Klick auf `HTML` nur rohen HTML-Quelltext in einer 320-px-Scrollbox.
2. **Erststart-`FAIL-CLOSED`-Fehlermeldung:** Wurde der Proxy noch nicht erfolgreich gestartet (z. B. `LOCALSHIELD_START_PAUSED=1` oder Portkonflikt), existiert `audit.jsonl` noch nicht. Der Audit-Tab ruft `verify_file(audit_path)` auf und zeigt `FAIL-CLOSED: audit verify failed: audit I/O failure: failed to read audit log file`.

**Reproduktion / Nachweis:**
Direkt sichtbar in [app.js](apps/desktop/ui/app.js#L872-L889) (`preview.textContent = res.data.content`) und [chain.rs](crates/localshield-audit/src/chain.rs#L219-L223).

**Auswirkung (Entwickler / Kunde):**
Der beworbene „One-Click-Audit-Export“ liefert keine nutzbare Datei, und eine frische/pausierte Installation alarmiert Kunden mit einer Manipulations-artigen `FAIL-CLOSED`-Fehlermeldung.

**Empfohlene Behebung (ohne Scope-Creep):**
Echte Speicherfunktion ergänzen (nativer Save-Dialog / `0600`-Export oder Blob-Download + Kopieren-Button mit Dateinamensbestätigung) und `ErrorKind::NotFound` in `verify_audit_log`/UI klar von echten Lese-/Manipulationsfehlern unterscheiden („Noch kein Audit-Log angelegt“).

---

### <a id="bs-18"></a>BS-18 — CI-Job `msrv` (Rust 1.85) schlägt wegen Rust-1.88-`let`-Chains in `empirical_benchmark.rs` garantiert fehl
**Schweregrad:** `HIGH` | **Perspektive:** Entwickler | **Komponente:** `localshield-cli` Tests, CI
**Fundstellen:**
- [crates/localshield-cli/tests/empirical_benchmark.rs](crates/localshield-cli/tests/empirical_benchmark.rs#L687-L724)
- [Cargo.toml](Cargo.toml#L8)
- [.github/workflows/ci.yml](.github/workflows/ci.yml#L50-L58)

**Befund & Ursache:**
`Cargo.toml:8` deklariert `rust-version = "1.85"` und `.github/workflows/ci.yml:58` prüft `cargo +1.85 check --workspace --all-targets --locked` (inkl. Integrationstests). Drei Funktionen in `empirical_benchmark.rs` (`extract_anthropic_tool_json`, `extract_openai_responses_tool_json`, `extract_openai_chat_tool_json`) verwenden jedoch `if let ... && let ...`-`let`-Chains, die in Edition 2024 erst mit **Rust 1.88.0** stabilisiert wurden.

**Reproduktion / Nachweis:**
Verifiziert in [empirical_benchmark.rs](crates/localshield-cli/tests/empirical_benchmark.rs#L687-L724):
```rust
if let Some(data) = line.strip_prefix("data: ")
    && let Ok(v) = serde_json::from_str::<Value>(data)
```
Lokal nur deshalb unbemerkt, weil auf dem Entwicklungsrechner `rustc 1.100.1` aktiv ist.

**Auswirkung (Entwickler / Kunde):**
Der `msrv`-CI-Job schlägt bei jedem Push/PR mit `E0658` fehl; Entwickler mit beworbenem MSRV 1.85 können `--all-targets` nicht kompilieren.

**Empfohlene Behebung (ohne Scope-Creep):**
Die drei `if let ... && let ...`-Blöcke in [empirical_benchmark.rs](crates/localshield-cli/tests/empirical_benchmark.rs#L687-L724) auf `let ... else { continue; };` oder verschachtelte `if let` umschreiben.

---

### <a id="bs-19"></a>BS-19 — Interne KI-Agenten-Logs (mit 52 persönlichen `/home/...`-Pfaden), 23-seitiges Google-Docs-PDF ohne MIT-Provenienz und interne Notizen im Repo-Root unter MIT-Lizenz
**Schweregrad:** `HIGH` | **Perspektive:** Beide | **Komponente:** Repository-Hygiene & Lizenzierung
**Fundstellen:**
- `P2_2_AgentsThoughtProcess.md` (255.708 B, 3.649 Zeilen; 52 Zeilen mit `/home/<user>/...`-Pfaden)
- `Softwarelücken_im_KI-Ökosystem_(H2_2026).pdf` (436.589 B, 23 Seiten, `Skia/PDF m162 Google Docs Renderer`)
- `ANLEITUNG.md` (34.550 B, internes Agenten-/Token-Budget-Playbook)
- `.spannercg/.gitignore` (maschinenlokale Indexer-Konfiguration)

**Befund & Ursache:**
`git ls-files` bestätigt, dass diese internen Entwicklungsartefakte direkt im Repository-Root unter der MIT-`LICENSE` versioniert sind. `P2_2_AgentsThoughtProcess.md` enthält ein unredigiertes Terminal-/Subagent-Protokoll inkl. 52 lokaler Workstation-Pfade; das 23-seitige PDF hat keine MIT-Urheberrechts-/Relizenzierungs-Freigabe.

**Reproduktion / Nachweis:**
Empirische Prüfung auf `HEAD` (`de22086`): `P2_2_HOME_LINES: 52`, `git ls-files` listet alle vier Dateien als tracked.

**Auswirkung (Entwickler / Kunde):**
Veröffentlichung legt lokale Benutzer-/Workstation-Pfade offen, schafft Lizenz-/Urheberrechtsrisiken für das PDF im MIT-Repository und verschmutzt das Repo-Root mit ~726 KB interner Arbeitsartefakte.

**Empfohlene Behebung (ohne Scope-Creep):**
`P2_2_AgentsThoughtProcess.md` und `Softwarelücken_im_KI-Ökosystem_(H2_2026).pdf` vor einem öffentlichen Release entfernen (inkl. History-Bereinigung bei Public-Push), `ANLEITUNG.md` entfernen/auslagern, `.spannercg/.gitignore` untracken und `.spannercg/` in Root-`.gitignore` aufnehmen, sowie den PDF-Verweis in `HANDOFF.md:11` bereinigen.

---

## MEDIUM

### <a id="bs-20"></a>BS-20 — OpenAI `/v1/chat/completions` lehnt valides `"tool_calls": []` ab (`422`) und `media_type()` lehnt RFC-konformes `Content-Encoding: identity` ab (`422`)
**Schweregrad:** `MEDIUM` | **Perspektive:** Kunde | **Komponente:** `localshield-proxy`
**Fundstellen:**
- [crates/localshield-proxy/src/request.rs](crates/localshield-proxy/src/request.rs#L176-L184)
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L171-L176)
- [crates/localshield-proxy/src/http.rs](crates/localshield-proxy/src/http.rs#L355)

**Befund & Ursache:**
1. [request.rs](crates/localshield-proxy/src/request.rs#L180) ruft `nonempty_objects(value)?` für `"tool_calls"` auf und lehnt OpenAI-SDKs/Wrapper ab, die Assistant-Messages mit `"tool_calls": []` und normalem `"content"` serialisieren (`422`).
2. [http.rs](crates/localshield-proxy/src/http.rs#L171) lehnt jeden Request/Response mit einem `Content-Encoding`-Header ab — selbst `Content-Encoding: identity` (RFC 9110 §8.4), obwohl [http.rs](crates/localshield-proxy/src/http.rs#L355) selbst `Accept-Encoding: identity` anfordert.

**Reproduktion / Nachweis:**
Empirische Probes: sowohl `"tool_calls": []` als auch ein Upstream-Response mit `Content-Encoding: identity` liefern `422 {"error":{"code":"localshield_malformed_payload"}}`.

**Auswirkung (Entwickler / Kunde):**
Unnötige `422`-Abbrüche bei konformen OpenAI-Wrappern und Gateways/Proxys, die explizit `Content-Encoding: identity` setzen.

**Empfohlene Behebung (ohne Scope-Creep):**
`objects_allow_empty(value)?` in `request.rs:180` verwenden (nicht-leeres `tool_calls` nur verlangen, wenn `content` fehlt/`null` ist) und in `http.rs:171` `Content-Encoding: identity` (ASCII case-insensitive) zulassen, während `gzip`/`br`/`deflate`/`zstd` weiterhin fail-closed blockiert bleiben.

---

### <a id="bs-21"></a>BS-21 — Undokumentierte Fail-Closed-Ablehnung (`422`) von Screenshots/PDFs (`image`/`document` base64) und leeres `404` auf `/v1/messages/count_tokens` & `GET /v1/models`
**Schweregrad:** `MEDIUM` | **Perspektive:** Kunde | **Komponente:** `localshield-proxy`, `README.md`
**Fundstellen:**
- [crates/localshield-proxy/src/request.rs](crates/localshield-proxy/src/request.rs#L118-L155)
- [crates/localshield-proxy/src/lib.rs](crates/localshield-proxy/src/lib.rs#L554-L560)
- [README.md](README.md#L19-L24)
- [README.md](README.md#L67-L71)

**Befund & Ursache:**
`request.rs:125,153-154` blockiert `image`, `image_url`, `input_image` und Base64-`document` (PDF) bewusst fail-closed, aber `README.md` erwähnt diese Grenze (anders als `docs/mcp.md:58`) mit keinem Wort, und der zurückgegebene Code `localshield_malformed_payload` erklärt nicht, dass ein Bild/PDF die Ursache war. Zudem bedient `Server::router` nur die drei POST-Routen, sodass Hilfs-Endpunkte konfigurierter Clients (`POST /v1/messages/count_tokens` von Claude Code, `GET /v1/models` von Cursor/OpenCode) ein kommentarloses leeres `404` erhalten.

**Reproduktion / Nachweis:**
Code-Inspektion von [request.rs](crates/localshield-proxy/src/request.rs#L153-L154), [lib.rs](crates/localshield-proxy/src/lib.rs#L554-L560) und [README.md](README.md#L19-L71); empirisch mit `422` bzw. leerem `404` bestätigt.

**Auswirkung (Entwickler / Kunde):**
Nutzer, die einen Screenshot in Claude Code einfügen oder Cursor/OpenCode verbinden, stehen vor unerklärlichen `422`/`404`-Fehlern ohne Doku-Hinweis.

**Empfohlene Behebung (ohne Scope-Creep):**
Die Bild-/PDF-Binärgrenze und die exakt unterstützten Endpunkte klar in `README.md` (DE + EN) dokumentieren und für binäre Content-Blöcke eine sprechende Diagnosemeldung (z. B. `localshield_unsupported_binary_content`) liefern.

---

### <a id="bs-22"></a>BS-22 — Quadratische O(N²)-Laufzeit in `ner/code_awareness.rs::scan_inline_backticks` bei ungeschlossenen Backtick-Läufen
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `localshield-detector`
**Fundstellen:**
- [crates/localshield-detector/src/ner/code_awareness.rs](crates/localshield-detector/src/ner/code_awareness.rs#L519-L580)

**Befund & Ursache:**
Für jeden Backtick-Lauf der Länge `ticks` scannt `scan_inline_backticks` bis Zeilenende (`len`), um einen schließenden Lauf gleicher Länge zu finden. Bleibt der Lauf ungeschlossen, rückt `i` nur um `ticks` vor ([code_awareness.rs](crates/localshield-detector/src/ner/code_awareness.rs#L567)) und durchsucht den gesamten Zeilenrest für jeden weiteren Lauf erneut.

**Reproduktion / Nachweis:**
Mit `./target/release/localshield scan - --hint prose` auf einer 125-KB-Zeile `" ".join("`" * k for k in range(1, 500))`: **2.469,9 ms** im Release-Build (> 2-s-Proxy-Timeout).

**Auswirkung (Entwickler / Kunde):**
Lange Markdown-/Log-Zeilen mit vielen ungeschlossenen Backticks verursachen quadratische CPU-Last und HTTP-503-Timeouts.

**Empfohlene Behebung (ohne Scope-Creep):**
Backtick-Läufe der Zeile einmalig vorerfassen (z. B. letzte Position pro Lauflänge) oder den Lookahead begrenzen, sodass ungeschlossene Läufe in O(1) und die gesamte Funktion in O(N) laufen.

---

### <a id="bs-23"></a>BS-23 — Widerspruch zwischen Doku und Implementierung bei `PolicyPreset::Kanzlei203Stgb` und undokumentierte Preset-Unterschiede in `docs/policy.md`
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `localshield-vault`, `localshield-cli`, `docs/policy.md`
**Fundstellen:**
- [crates/localshield-vault/src/policy.rs](crates/localshield-vault/src/policy.rs#L84-L109)
- [crates/localshield-cli/src/config.rs](crates/localshield-cli/src/config.rs#L433-L440)
- [docs/policy.md](docs/policy.md#L14-L20)

**Befund & Ursache:**
Der Rustdoc-Kommentar von `PolicyPreset::Kanzlei203Stgb` ([policy.rs](crates/localshield-vault/src/policy.rs#L94-L97)) verspricht: *"keeps every NER finding regardless of score"*. Tatsächlich setzt `to_config()` ([policy.rs](crates/localshield-vault/src/policy.rs#L105-L107)) nur `CreditCard -> Action::Block` und belässt `min_ner_confidence_bp: None`, wodurch [config.rs](crates/localshield-cli/src/config.rs#L433-L440) weiterhin die Default-Schwellen (`5800 bp` Prosa / `8000 bp` Code) anwendet. Zudem erzeugen `DevStrict` und `DachKmuDsgvo` identische `PolicyConfig::default()`-Instanzen, ohne dass `docs/policy.md` die Unterschiede der drei Presets erläutert.

**Reproduktion / Nachweis:**
Direkt verifiziert in [policy.rs](crates/localshield-vault/src/policy.rs#L94-L108): `PolicyPreset::DevStrict | PolicyPreset::DachKmuDsgvo => PolicyConfig::default()`, `Kanzlei203Stgb` setzt kein `min_ner_confidence_bp`.

**Auswirkung (Entwickler / Kunde):**
§-203-StGB-/Kanzlei-Nutzer und Entwickler verlassen sich auf eine nicht existierende NER-Schwellensenkung, und Endkunden können in `docs/policy.md` nicht erkennen, was die Presets konkret unterscheiden.

**Empfohlene Behebung (ohne Scope-Creep):**
Rustdoc-Kommentar und Implementierung von `Kanzlei203Stgb` angleichen (entweder Kommentar korrigieren oder explizite Schwelle setzen) und in `docs/policy.md` (DE + EN) eine knappe Preset-Vergleichstabelle ergänzen.

---

### <a id="bs-24"></a>BS-24 — `localshield-mcp` lehnt erlaubte `null`-Felder (`arguments: null`, `structuredContent: null`, `params: null`) ab und verliert `id` (`"id": null`) bei Vorab-Fehlern
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `localshield-mcp`
**Fundstellen:**
- [crates/localshield-mcp/src/lib.rs](crates/localshield-mcp/src/lib.rs#L288-L339)
- [crates/localshield-mcp/src/lib.rs](crates/localshield-mcp/src/lib.rs#L375-L377)
- [crates/localshield-mcp/src/lib.rs](crates/localshield-mcp/src/lib.rs#L420-L426)

**Befund & Ursache:**
1. `params`, `tools/call` `params.arguments` und `result.structuredContent` rufen `object(...)`/`tool_object(...)` auf und lehnen `Node::Literal("null")` ab — obwohl Python/Pydantic-, Java-, C#- und Go-MCP-SDKs optionale leere Objekte standardmäßig als `null` serialisieren.
2. In `Rpc::process` ([lib.rs](crates/localshield-mcp/src/lib.rs#L288-L339)) wird `failure.id = id.clone()` erst ab Zeile `338` (`self.rewrite`) angehängt; alle vorherigen Validierungsfehler nach der erfolgreichen `id`-Prüfung senden `"id": null`.

**Reproduktion / Nachweis:**
Empirische Probe gegen `./target/debug/localshield mcp-wrap`:
- Request mit `"id": 3`, `"arguments": null` → `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"localshield_malformed_payload"}}` (abgelehnt UND `id: 3` verloren).
- Tool-Antwort mit `"structuredContent": null` → `localshield_malformed_payload`.

**Auswirkung (Entwickler / Kunde):**
Bricht MCP-Server/-Clients mit nullable optionalen Feldern und lässt Clients bei `"id": null`-Fehlerantworten bis zum Timeout hängen.

**Empfohlene Behebung (ohne Scope-Creep):**
`Node::Literal("null")` für optionale `params`, `arguments` und `structuredContent` akzeptieren (bei `arguments: null` `restore_arguments` überspringen) und `failure.id = id.clone()` auf alle Fehler nach bestandener `id`-Prüfung anwenden.

---

### <a id="bs-25"></a>BS-25 — `mcp-proxy` leitet Client-`Authorization` neben `--upstream-auth-header` weiter und sendet kein `Accept-Encoding: identity` trotz `Content-Encoding`-Ablehnung
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `localshield-mcp`
**Fundstellen:**
- [crates/localshield-mcp/src/http.rs](crates/localshield-mcp/src/http.rs#L150-L158)
- [crates/localshield-mcp/src/http.rs](crates/localshield-mcp/src/http.rs#L226-L237)
- [crates/localshield-mcp/src/http.rs](crates/localshield-mcp/src/http.rs#L286-L322)

**Befund & Ursache:**
1. [http.rs](crates/localshield-mcp/src/http.rs#L226-L237) entfernt eingehendes `Authorization` nur, wenn `binding.header_name() == "authorization"`. Wird `--upstream-auth-keychain <REF> --upstream-auth-header x-api-key` genutzt, wird ein Dummy- oder Alt-`Authorization`-Header des Clients dennoch an den Upstream weitergeleitet (im Gegensatz zu `localshield-proxy/src/http.rs:237-239`).
2. `localshield-mcp/src/http.rs` lehnt Antworten mit `Content-Encoding` per HTTP `422` ab ([http.rs](crates/localshield-mcp/src/http.rs#L151)), setzt aber — anders als `localshield-proxy/src/http.rs:355` — **kein** `Accept-Encoding: identity` auf ausgehenden Requests.

**Reproduktion / Nachweis:**
Direkt in [http.rs](crates/localshield-mcp/src/http.rs#L226-L237) verifiziert; empirische Probe gegen `localshield mcp-proxy` bestätigte fehlenden `Accept-Encoding`-Header am Mock-Upstream.

**Auswirkung (Entwickler / Kunde):**
Upstream-MCP-Gateways lehnen Requests mit konkurrierendem Dummy-`Authorization` per `401` ab (oder erhalten ungewollt Client-Tokens); CDNs/Reverse-Proxys, die ohne `Accept-Encoding: identity` komprimiert antworten, werden mit `422` abgewiesen.

**Empfohlene Behebung (ohne Scope-Creep):**
In [http.rs](crates/localshield-mcp/src/http.rs#L226-L230) `if proxy.auth.is_none()` prüfen (jedes konfigurierte Keychain-Auth entfernt Client-`Authorization`) und `.header(header::ACCEPT_ENCODING, "identity")` auf ausgehende MCP-HTTP-Requests setzen.

---

### <a id="bs-26"></a>BS-26 — `LinuxSecretServiceBackend::delete` verweigert das Löschen bestehender korrupter/mehrzeiliger Keychain-Einträge
**Schweregrad:** `MEDIUM` | **Perspektive:** Kunde | **Komponente:** `localshield-vault` (Keychain)
**Fundstellen:**
- [crates/localshield-vault/src/keychain/os.rs](crates/localshield-vault/src/keychain/os.rs#L577-L600)
- [crates/localshield-vault/src/keychain/mod.rs](crates/localshield-vault/src/keychain/mod.rs#L332-L341)

**Befund & Ursache:**
`LinuxSecretServiceBackend::delete` ruft zuerst `self.exists(reference)?` auf ([os.rs](crates/localshield-vault/src/keychain/os.rs#L578)), dessen Default-Implementierung ([mod.rs](crates/localshield-vault/src/keychain/mod.rs#L332-L341)) `self.get(reference)` → `decode_utf8_secret` → `validate_secret` ausführt. Enthält ein extern angelegter Eintrag Zeilenumbrüche, Non-UTF-8 oder > 16 KiB, bricht `delete` mit `InvalidSecret` ab, bevor `secret-tool clear` je ausgeführt wird (anders als macOS und Windows).

**Reproduktion / Nachweis:**
Direkter Code-Pfad in [os.rs](crates/localshield-vault/src/keychain/os.rs#L577-L581) → `self.exists()` → `self.get()` → `validate_secret()`.

**Auswirkung (Entwickler / Kunde):**
Linux-Nutzer können einen fehlerhaften/mehrzeiligen Keychain-Eintrag nicht mit `localshield keychain delete` bereinigen.

**Empfohlene Behebung (ohne Scope-Creep):**
In `LinuxSecretServiceBackend::delete` die Existenz rein über den `secret-tool lookup`-Exit-Code (`Some(0)` und nicht-leeres `stdout`) ohne Payload-Validierung prüfen, bevor `secret-tool clear` aufgerufen wird.

---

### <a id="bs-27"></a>BS-27 — `localshield doctor` liefert Fehl-OK bei `NO_PROXY=localhost` und `OPENAI_BASE_URL` ohne `/v1`, stuft `http://127.0.0.1:8080@evil` nur als `WARN` ein und ignoriert Policy-/Team-Policy-Fehler
**Schweregrad:** `MEDIUM` | **Perspektive:** Kunde | **Komponente:** `localshield-cli` (`doctor`)
**Fundstellen:**
- [crates/localshield-cli/src/doctor.rs](crates/localshield-cli/src/doctor.rs#L64-L116)
- [crates/localshield-cli/src/doctor.rs](crates/localshield-cli/src/doctor.rs#L148-L188)
- [crates/localshield-cli/src/doctor.rs](crates/localshield-cli/src/doctor.rs#L230-L245)

**Befund & Ursache:**
1. `bypasses_loopback` ([doctor.rs](crates/localshield-cli/src/doctor.rs#L234-L238)) akzeptiert `NO_PROXY=localhost` als Bypass für `127.0.0.1` (reale HTTP-Clients matchen `localhost` nicht auf das IP-Literal `127.0.0.1`), und ein leeres `NO_PROXY=""` verhindert den Fallback auf `no_proxy`.
2. `check_base_url` ([doctor.rs](crates/localshield-cli/src/doctor.rs#L155-L158)) gibt `[OK]` für `OPENAI_BASE_URL=http://127.0.0.1:8080` ohne `/v1` (führt bei OpenAI-Clients zu HTTP 404).
3. `lower.starts_with("http://127.0.0.1:")` ([doctor.rs](crates/localshield-cli/src/doctor.rs#L171-L178)) stuft `ANTHROPIC_BASE_URL=http://127.0.0.1:8080@attacker.invalid` fälschlich als `[WARN]` (Exit 0) statt `[FAIL]` ein und gibt bei `http://127.0.0.1:8080/v1` eine falsche Port-Warnung aus.
4. `run_doctor` prüft niemals `config::load_with_ner` / `LOCALSHIELD_REQUIRE_TEAM`: ungültige `policy.toml` oder fehlende Pflicht-Team-Policy passieren `doctor` mit Exit `0`, während `start` mit Exit `2` scheitert.

**Reproduktion / Nachweis:**
Empirisch reproduziert:
```text
HTTP_PROXY=http://proxy.invalid:3128 NO_PROXY=localhost \
ANTHROPIC_BASE_URL=http://127.0.0.1:8080@attacker.invalid \
OPENAI_BASE_URL=http://127.0.0.1:8080 \
localshield doctor --no-probe  →  EXIT=0 ([WARN] ANTHROPIC_BASE_URL, [OK] OPENAI_BASE_URL, [OK] proxy_env)
```

**Auswirkung (Entwickler / Kunde):**
`doctor` gibt bei kaputten Setups, Corporate-Proxy-Fehlkonfigurationen, manipulierten URLs und gebrochenen Team-Policies fälschlich grünes Licht.

**Empfohlene Behebung (ohne Scope-Creep):**
Base-URLs mit `reqwest::Url::parse` strikt prüfen (`http`, Host `127.0.0.1`, kein `username`/`password`/Query/Fragment, exakter Port & Pfad `/` bzw. `/v1`); bei `NO_PROXY` konkret `127.0.0.1`/`127.0.0.0/8`/`*` verlangen; einen `policy`/`team_policy`-Check über `config::load_with_ner` in `doctor` ergänzen.

---

### <a id="bs-28"></a>BS-28 — CLI-Parser lehnt `--flag=value` überall ab, nennt unbekannte Optionen nicht im Fehler und verwirft inkompatible Flags still
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `localshield-cli` (`args`)
**Fundstellen:**
- [crates/localshield-cli/src/args.rs](crates/localshield-cli/src/args.rs#L321-L650)
- [crates/localshield-cli/src/args.rs](crates/localshield-cli/src/args.rs#L747-L854)

**Befund & Ursache:**
1. Alle Subcommands lehnen Standard-`--flag=value`-Syntax (`--port=8080`, `--format=json`) mit opaken Meldungen ohne Optionsnamen (`unknown option for 'start'`) ab.
2. `parse_audit` ([args.rs](crates/localshield-cli/src/args.rs#L503-L547)) parst `--gate`, `--action`, `--session`, `--limit`, `--format` und `--output` für alle Subcommands und wirft sie bei `verify` bzw. `--format`/`--output` bei `show` (inkl. Default `localshield audit --format html --output ...`) still weg. Ebenso ignoriert `keychain backend --service foo` `--service` still.

**Reproduktion / Nachweis:**
Empirisch reproduziert:
- `./target/debug/localshield start --port=8080` → Exit `2`: `unknown option for 'start'`.
- `./target/debug/localshield audit verify --log empty.jsonl --format html --output out.html` → Exit `0`, `out.html` wird **nicht** erzeugt.

**Auswirkung (Entwickler / Kunde):**
Hohe Alltagsreibung bei Standard-CLI-Aufrufen und stille Skript-Fehler (Exit 0 ohne erzeugte Exportdatei, wenn `export` vergessen wurde).

**Empfohlene Behebung (ohne Scope-Creep):**
`--flag=value` am ersten `=` trennen (vor `--` bei `mcp-wrap`), inkompatible Flags je Subcommand mit Exit 2 ablehnen und den unbekannten Flag-Namen (nur Namensteil vor `=`, niemals Werte) in der Fehlermeldung nennen.

---

### <a id="bs-29"></a>BS-29 — P4.3 `localshield-audit/src/monthly.rs`: HTML-Export lässt DSGVO-Kern-KPIs weg, Markdown-Escaping erlaubt Roh-HTML/Backticks, und Log-Gegenprüfung prüft Summary & unbekannte JSON-Felder nicht
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `localshield-audit` (P4.3)
**Fundstellen:**
- [crates/localshield-audit/src/monthly.rs](crates/localshield-audit/src/monthly.rs#L584-L672)
- [crates/localshield-audit/src/monthly.rs](crates/localshield-audit/src/monthly.rs#L1235-L1275)
- [crates/localshield-audit/src/monthly.rs](crates/localshield-audit/src/monthly.rs#L1352-L1355)
- [crates/localshield-audit/src/export.rs](crates/localshield-audit/src/export.rs#L429-L435)

**Befund & Ursache:**
1. `render_monthly_html` ([monthly.rs](crates/localshield-audit/src/monthly.rs#L1242-L1267)) lässt alle 7 DSGVO-Kopf-KPIs (`total_events`, `secrets_blocked_events`, `pii_redacted_events`, `unique_session_count`, `latency_us_p50/p95/max`) weg, die `render_monthly_markdown` ausgibt.
2. `md_escape` ([monthly.rs](crates/localshield-audit/src/monthly.rs#L1352-L1355)) maskiert nur `|`, `\r`, `\n`, sodass `<script>...</script>` (in `tests/monthly_compliance.rs:488` sogar als Roh-HTML im Markdown!) und Backticks in Inline-Code-Spans durchrutschen. (`export.rs:430-433` `csv_escape` lässt zudem führendes `\n` / Whitespace vor `=` ungeschützt.)
3. `verify_monthly_report_against_log` ([monthly.rs](crates/localshield-audit/src/monthly.rs#L601-L672)) prüft Anker- und Merkle-Hashes, vergleicht aber nicht die neu berechnete `summarize_period`-Statistik gegen `gdpr_art_25_32` und `eu_ai_act_art_50`; zudem fehlt `#[serde(deny_unknown_fields)]` auf `SignedMonthlyReport`/`MonthlyComplianceReport`, sodass `verify_signed_monthly_report_json` unsignierte Zusatz-JSON-Felder still ignoriert.

**Reproduktion / Nachweis:**
Direkt verifiziert in [monthly.rs](crates/localshield-audit/src/monthly.rs#L584-L672), [monthly.rs](crates/localshield-audit/src/monthly.rs#L1268-L1275) und [monthly.rs](crates/localshield-audit/src/monthly.rs#L1352-L1355).

**Auswirkung (Entwickler / Kunde):**
Unvollständige HTML-Prüfquittungen für Datenschutzbeauftragte, Roh-HTML/Formatting-Breakout in Markdown-Renderern und schwächere Log-Gegenprüfung/JSON-Striktheit.

**Empfohlene Behebung (ohne Scope-Creep):**
KPI-Übersichtstabelle in `render_monthly_html` ergänzen, `<`, `>`, `` ` ``, `\`, `[`, `]` in `md_escape` (und führendes `\n`/Whitespace+Formelzeichen in `csv_escape`) maskieren, `summarize_period` in `verify_monthly_report_against_log` gegenprüfen und `#[serde(deny_unknown_fields)]` auf die Report-Structs setzen.

---

### <a id="bs-30"></a>BS-30 — Desktop-Shell & Setup-UX: Startup-Event-Race lässt Dashboard auf `Pausiert` hängen, macOS Dock `RunEvent::Reopen` fehlt, und Setup-Assistent zeigt dauerhaft `WARN` ohne PowerShell-Cards
**Schweregrad:** `MEDIUM` | **Perspektive:** Kunde | **Komponente:** `apps/desktop/src-tauri`, `apps/desktop/ui`, `localshield-desktop`
**Fundstellen:**
- [apps/desktop/ui/app.js](apps/desktop/ui/app.js#L893-L902)
- [apps/desktop/src-tauri/src/lib.rs](apps/desktop/src-tauri/src/lib.rs#L121-L155)
- [crates/localshield-desktop/src/setup.rs](crates/localshield-desktop/src/setup.rs#L120-L128)
- [apps/desktop/ui/app.js](apps/desktop/ui/app.js#L495-L525)

**Befund & Ursache:**
1. **Startup-Event-Race:** In `DOMContentLoaded` ([app.js](apps/desktop/ui/app.js#L893-L902)) läuft `await scheduleRefresh()` **vor** `event.listen("localshield://activity", ...)`. Emittiert der asynchrone Autostart ([lib.rs](apps/desktop/src-tauri/src/lib.rs#L124-L132)) den Wechsel `Paused -> Active` in diesem Zeitfenster, geht das Event verloren und das Dashboard bleibt auf `Pausiert`, während das Tray-Icon grün ist.
2. **macOS Dock Reopen fehlt:** Schließen versteckt das Fenster ins Tray ([lib.rs](apps/desktop/src-tauri/src/lib.rs#L110-L112)), aber `app.run` behandelt kein `#[cfg(target_os = "macos")] RunEvent::Reopen` — Klick aufs Dock-Icon öffnet das Fenster nicht mehr.
3. **Setup-Assistent dauerhaft `WARN` & ohne Windows-PowerShell-Cards:** `build_integration_report` liest `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` aus der eingefrorenen Prozessumgebung der GUI-App (die Terminal-Exporte nie sieht → Klick auf „Erneut prüfen“ bleibt dauerhaft `WARN`), und `renderIntegration` zeigt stur `client.posix_snippet` statt `client.powershell_snippet` auf Windows.

**Reproduktion / Nachweis:**
Direkt verifiziert in [app.js](apps/desktop/ui/app.js#L893-L902) und [lib.rs](apps/desktop/src-tauri/src/lib.rs#L144-L155).

**Auswirkung (Entwickler / Kunde):**
Irreführende Zustandsanzeigen beim Start und bei der Einrichtung, unresponsives macOS-Dock-Icon und falsche Shell-Snippets für Windows-Nutzer.

**Empfohlene Behebung (ohne Scope-Creep):**
`event.listen(...)` vor `scheduleRefresh()` registrieren; `RunEvent::Reopen` auf macOS an `show_main_window` binden; in den Client-Karten POSIX/PowerShell umschaltbar bzw. OS-passend anzeigen und beim Env-Check klar kennzeichnen, dass nur die Prozessumgebung der Desktop-App geprüft wird.

---

### <a id="bs-31"></a>BS-31 — Desktop-Policy-Editor bricht bei validen CLI-Policies mit `ALLOW`/`REDACT_REVERSIBLE` (und nicht-ganzzahligem `max_seq_len`) mit opakem IPC-Fehler
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `apps/desktop/ui`, `localshield-desktop`
**Fundstellen:**
- [apps/desktop/ui/index.html](apps/desktop/ui/index.html#L148-L163)
- [apps/desktop/ui/app.js](apps/desktop/ui/app.js#L569-L596)
- [crates/localshield-desktop/src/ipc.rs](crates/localshield-desktop/src/ipc.rs#L233-L236)

**Befund & Ursache:**
`PolicyConfig::validate` und `docs/policy.md` erlauben alle 4 `Action`-Werte für `default_secret_action` und `default_pii_action`, doch `#policy-secret-action` bietet nur `BLOCK`/`REDACT_ONEWAY` und `#policy-pii-action` lässt `ALLOW` weg ([index.html](apps/desktop/ui/index.html#L148-L163)). Lädt der Editor eine valide CLI-`policy.toml` mit `ALLOW` oder `REDACT_REVERSIBLE`, wird der `<select>`-Wert `""`, und jedes Validieren/Speichern (selbst beim bloßen Hinzufügen eines Wörterbuch-Begriffs) scheitert an der Serde-Deserialisierung mit `"invalid desktop IPC command payload"`. Dasselbe passiert bei negativen oder Fließkomma-Werten in `#policy-ner-seq`.

**Reproduktion / Nachweis:**
Direkt verifiziert in [index.html](apps/desktop/ui/index.html#L150-L162) und `collectPolicyDraft` ([app.js](apps/desktop/ui/app.js#L585-L591)).

**Auswirkung (Entwickler / Kunde):**
Nutzer mit gültiger CLI-Konfiguration können ihre Policy oder ihr Mandanten-Wörterbuch in der Desktop-App nicht mehr bearbeiten.

**Empfohlene Behebung (ohne Scope-Creep):**
Geladene gültige `Action`-Werte im `<select>` dynamisch erhalten bzw. alle 4 gültigen Optionen klar gekennzeichnet anbieten; `max_seq_len` im Client als Ganzzahl im Bereich `16..=1024` mit verständlicher Validierungsmeldung prüfen.

---

### <a id="bs-32"></a>BS-32 — Desktop-IPC exponiert beliebige Datei-Schreibpfade ohne `O_NOFOLLOW`/Pfad-Gating, Policy-Rollback ist nicht atomar, und `Debug`-Impls leaken lokale Pfade
**Schweregrad:** `MEDIUM` | **Perspektive:** Entwickler | **Komponente:** `localshield-desktop`, `localshield-cli`
**Fundstellen:**
- [crates/localshield-desktop/src/ipc.rs](crates/localshield-desktop/src/ipc.rs#L36-L41)
- [crates/localshield-desktop/src/ipc.rs](crates/localshield-desktop/src/ipc.rs#L76-L79)
- [crates/localshield-desktop/src/controller.rs](crates/localshield-desktop/src/controller.rs#L845-L858)
- [crates/localshield-cli/src/audit_cmd.rs](crates/localshield-cli/src/audit_cmd.rs#L144-L164)
- [crates/localshield-desktop/src/policy_editor.rs](crates/localshield-desktop/src/policy_editor.rs#L49-L68)

**Befund & Ursache:**
1. `localshield_ipc` akzeptiert `WriteEnvScript { path }` und `ExportAudit { output_path }` für beliebige Pfade und schreibt über `write_restricted_file` (`truncate(true)` ohne `O_NOFOLLOW`-Symlink-Schutz oder native Save-Dialog-Freigabe).
2. `rollback_policy_file` ([controller.rs](crates/localshield-desktop/src/controller.rs#L845-L858)) nutzt ebenfalls nicht-atomares `write_restricted_file` statt Temp-Datei + `sync_data()` + `rename`; ein Crash beim Rollback hinterlässt eine abgeschnittene `policy.toml`.
3. `NerEditorSettings` ([policy_editor.rs](crates/localshield-desktop/src/policy_editor.rs#L49)), `AuditExportRequest` und `DesktopConfig` nutzen abgeleitetes `#[derive(Debug)]` und geben lokale Dateipfade (inkl. möglicher Mandanten-/Ordnernamen) unredigiert aus — im Widerspruch zu `NerCliOverrides` und `apps/desktop/README.md:33`.

**Reproduktion / Nachweis:**
Direkt verifiziert in [controller.rs](crates/localshield-desktop/src/controller.rs#L845-L858) und [policy_editor.rs](crates/localshield-desktop/src/policy_editor.rs#L49-L68).

**Auswirkung (Entwickler / Kunde):**
Unnötig breite Datei-Überschreibungsfläche im IPC, nicht-atomarer Policy-Rollback und Pfad-Leaks in Debug-Logs.

**Empfohlene Behebung (ohne Scope-Creep):**
`rollback_policy_file` (und `write_restricted_file`) auf atomares Temp-File (`create_new`, `0600`, `sync_data`) + `rename` / `O_NOFOLLOW` umstellen; freie Schreibpfade im WebView-IPC sperren/an native Save-Dialoge binden; redigierte `fmt::Debug`-Implementierungen für `NerEditorSettings`, `AuditExportRequest` und `DesktopConfig` ergänzen.

---

### <a id="bs-33"></a>BS-33 — Desktop-Packaging, Icons & CI-Lücken: fehlende MIT-Lizenz im Bundle, unvollständige `.icns`/`.ico`, Windows-Signing-Bugs, Ubuntu-only Desktop-CI & 36 gedriftete Lockfile-Crates
**Schweregrad:** `MEDIUM` | **Perspektive:** Beide | **Komponente:** `apps/desktop/src-tauri`, `.github/workflows/ci.yml`
**Fundstellen:**
- [apps/desktop/src-tauri/tauri.conf.json](apps/desktop/src-tauri/tauri.conf.json#L25-L39)
- [apps/desktop/src-tauri/package_desktop.py](apps/desktop/src-tauri/package_desktop.py#L24-L41)
- [apps/desktop/src-tauri/package_desktop.py](apps/desktop/src-tauri/package_desktop.py#L79-L85)
- [.github/workflows/ci.yml](.github/workflows/ci.yml#L50-L84)
- [apps/desktop/src-tauri/tests/test_packaging.py](apps/desktop/src-tauri/tests/test_packaging.py#L12)

**Befund & Ursache:**
1. **Fehlende Lizenz-Metadaten im Desktop-Bundle:** `tauri.conf.json:25-39` lässt `bundle.license`, `bundle.licenseFile` und `bundle.copyright` weg (Verstoß gegen MIT-Notice-Pflicht in `LICENSE:10-11` für MSI/NSIS/DMG/DEB).
2. **Unvollständige macOS/Windows-Icons:** Header-Analyse von `icon.icns` (2.155 B) zeigt nur `icp5` (32×32), `ic07` (128×128), `ic08` (256×256) — es fehlen 16×16, 512×512, 1024×1024 und alle Retina-`@2x`-Größen; `icon.ico` enthält nur 2 PNG-Einträge (`32×32`, `256×256`) ohne `16×16`/`48×48` (und ohne BMP-Eintrag für 32×32). `icon.png` ist unreferenziert.
3. **Windows-Signing-Bugs in `package_desktop.py`:** `sign_and_verify("win32")` ([package_desktop.py](apps/desktop/src-tauri/package_desktop.py#L79-L85)) vergleicht gegen das ungetrimmte `$env:WINDOWS_CERTIFICATE_THUMBPRINT` (während `signing_config` trimmt → Whitespaces/CR im CI-Secret brechen die Verifikation nach erfolgreicher Signierung), und Zeile `39` nutzt unverschlüsseltes `http://timestamp.digicert.com` statt `https://`.
4. **CI-Lücken & Lockfile-Drift:** `desktop-shell` läuft in CI nur auf `ubuntu-latest` (nie auf macOS/Windows), `msrv` prüft `apps/desktop/src-tauri/Cargo.toml` nicht, `test_packaging.py` läuft nie in CI (und scheitert vom Repo-Root wegen `import package_desktop`), und `Cargo.lock` vs. `apps/desktop/src-tauri/Cargo.lock` weichen bei 36 gemeinsamen Crates ab.

**Reproduktion / Nachweis:**
Empirische Header-Prüfung: `ICNS: b'icns' 2155 [('icp5', 209), ('ic07', 610), ('ic08', 1328)]`, `ICO: [(32, 32, 32, 201, 'PNG'), (256, 256, 32, 1320, 'PNG')]`; `python3 -m unittest discover -s apps/desktop/src-tauri/tests` vom Repo-Root → `ModuleNotFoundError: No module named 'package_desktop'`.

**Auswirkung (Entwickler / Kunde):**
Installationspakete ohne MIT-Lizenzhinweis und mit unscharfen Retina-/Taskbar-Icons, fehleranfällige Windows-Release-Signierung sowie ungetestete macOS/Windows-Desktop-Builds in CI.

**Empfohlene Behebung (ohne Scope-Creep):**
`license`/`licenseFile`/`copyright` in `tauri.conf.json` ergänzen; `icon.icns`/`icon.ico` vollständig über `cargo tauri icon` aus einer 1024×1024-Vorlage erzeugen; in `package_desktop.py` getrimmten Thumbprint an PowerShell übergeben und `https://timestamp.digicert.com` setzen; `desktop-shell`-CI auf macOS/Windows + `test_packaging.py` + `src-tauri`-MSRV erweitern und gemeinsame Patch-Versionen in den Lockfiles angleichen.

---

## LOW

### <a id="bs-34"></a>BS-34 — Windows Credential Manager: 2.560-Byte-Limit (`CRED_MAX_CREDENTIAL_BLOB_SIZE`) vs. 16-KiB-Limit liefert opaken `Internal`-Fehler
**Schweregrad:** `LOW` | **Perspektive:** Beide | **Komponente:** `localshield-vault` (Keychain)
**Fundstellen:**
- [crates/localshield-vault/src/keychain/mod.rs](crates/localshield-vault/src/keychain/mod.rs#L45)
- [crates/localshield-vault/src/keychain/os.rs](crates/localshield-vault/src/keychain/os.rs#L812-L835)

**Befund & Ursache:**
`validate_secret` erlaubt bis 16 KiB, während Win32 `CredWriteW` maximal `CRED_MAX_CREDENTIAL_BLOB_SIZE = 2.560` Bytes zulässt und bei größeren Tokens (z. B. lange JWTs) Fehler `1783` (`RPC_X_BAD_STUB_DATA`) zurückgibt, den `os.rs:828` als generisches `KeychainError::Internal` meldet.

**Reproduktion / Nachweis:**
Direkte Code-Analyse von `MAX_CREDENTIAL_BYTES = 16 * 1024` ([mod.rs](crates/localshield-vault/src/keychain/mod.rs#L45)) und `WindowsCredentialManagerBackend::set` ([os.rs](crates/localshield-vault/src/keychain/os.rs#L812-L835)).

**Auswirkung (Entwickler / Kunde):**
Windows-Nutzer erhalten bei > 2.560-Byte-Tokens eine unverständliche interne Fehlermeldung ohne Hinweis auf das OS-Limit.

**Empfohlene Behebung (ohne Scope-Creep):**
In `WindowsCredentialManagerBackend::set` `secret.len() > 2560` (und Win32-Fehler `1783`) explizit auf `KeychainError::InvalidSecret` mit klarer 2.560-Byte-Meldung abbilden.

---

### <a id="bs-35"></a>BS-35 — `--bind` lehnt gültige Loopback-Adressen (`::1`, `127.0.0.2`) mit ungenauem „non-loopback“-Fehler ab
**Schweregrad:** `LOW` | **Perspektive:** Beide | **Komponente:** `localshield-cli`, `localshield-proxy`
**Fundstellen:**
- [crates/localshield-cli/src/start.rs](crates/localshield-cli/src/start.rs#L152-L164)
- [crates/localshield-proxy/src/lib.rs](crates/localshield-proxy/src/lib.rs#L511-L516)
- [HANDOFF.md](HANDOFF.md#L45)

**Befund & Ursache:**
`validate_bind_addr` akzeptiert nur `127.0.0.1` und meldet bei `::1` oder `127.0.0.2` fälschlich `refusing non-loopback bind address`, obwohl beide Loopback-Adressen sind und `HANDOFF.md:45` explizites `[::1]` nennt.

**Reproduktion / Nachweis:**
`./target/debug/localshield start --bind ::1` → Exit `2`: `refusing non-loopback bind address (Invariant 1: localshield binds strictly to 127.0.0.1)`.

**Auswirkung (Entwickler / Kunde):**
Verwirrende Fehlermeldung bei IPv6-Loopback-Versuchen und Widerspruch zu `HANDOFF.md` §2.

**Empfohlene Behebung (ohne Scope-Creep):**
Entweder explizites `[::1]`/`::1`-Binding unterstützen oder für `parsed.is_loopback()` eine präzise Meldung ausgeben („nur 127.0.0.1 unterstützt“) und `HANDOFF.md:45` angleichen.

---

### <a id="bs-36"></a>BS-36 — Plattformübergreifende Pfad-Inkonsistenz (`config.rs` vs. `lib.rs`) & unnötige RAM-Vollallokation in `JsonlAuditSink::open`/`verify_file`
**Schweregrad:** `LOW` | **Perspektive:** Beide | **Komponente:** `localshield-cli`, `localshield-audit`
**Fundstellen:**
- [crates/localshield-cli/src/config.rs](crates/localshield-cli/src/config.rs#L157-L169)
- [crates/localshield-cli/src/lib.rs](crates/localshield-cli/src/lib.rs#L69-L91)
- [crates/localshield-audit/src/chain.rs](crates/localshield-audit/src/chain.rs#L213)
- [crates/localshield-audit/src/chain.rs](crates/localshield-audit/src/chain.rs#L292-L298)

**Befund & Ursache:**
1. `config.rs:160` filtert `XDG_CONFIG_HOME` nur mit `!v.is_empty()` (akzeptiert Whitespace-only `"   "`), prüft `HOME` vor `USERPROFILE`, während `default_audit_log_path` (`lib.rs:69-91`) `LOCALAPPDATA` vor `HOME` prüft und ohne `LOCALAPPDATA`/`HOME` auf `./.localshield-audit.jsonl` im CWD zurückfällt (Windows-`USERPROFILE` fehlt). `args.rs:232,254` und `TEAM-POLICY.md:19,49` erwähnen den Windows-Pfad nicht.
2. `JsonlAuditSink::open` und `verify_file` laden die gesamte JSONL-Datei in RAM und deserialisieren alle `AuditRecord`s in einen `Vec`, nur um ihn sofort wieder zu verwerfen.

**Reproduktion / Nachweis:**
Direkt verifiziert in [config.rs](crates/localshield-cli/src/config.rs#L157-L169), [lib.rs](crates/localshield-cli/src/lib.rs#L69-L91) und [chain.rs](crates/localshield-audit/src/chain.rs#L292-L298).

**Auswirkung (Entwickler / Kunde):**
Inkonsistente Pfade unter Windows-Shells (MSYS2/Git Bash) und unnötig hoher RAM-Bedarf beim Start/Verify großer Audit-Logs.

**Empfohlene Behebung (ohne Scope-Creep):**
Whitespace-Filter in `config.rs` angleichen, `USERPROFILE`-Fallback in `default_audit_log_path` ergänzen, Windows-Pfad in Help/`TEAM-POLICY.md` nennen und eine zeilenweise Streaming-Verifikation in `chain.rs` verwenden.

---

### <a id="bs-37"></a>BS-37 — WebView-UI-Feinschliff: fehlende `catch`-Handler, falsches `(Pausiert)`-Label im `Error`-Zustand, 6 deutsche Rest-Strings im EN-Modus & fehlendes `Enter`/`:disabled`-Styling
**Schweregrad:** `LOW` | **Perspektive:** Kunde | **Komponente:** `apps/desktop/ui`
**Fundstellen:**
- [apps/desktop/ui/app.js](apps/desktop/ui/app.js#L341)
- [apps/desktop/ui/app.js](apps/desktop/ui/app.js#L785-L890)
- [apps/desktop/ui/index.html](apps/desktop/ui/index.html#L135-L226)
- [apps/desktop/ui/styles.css](apps/desktop/ui/styles.css#L140-L175)

**Befund & Ursache:**
1. `app.js:341` zeigt bei `bind_addr == null` stets `(${t("status_paused")})` — auch im Zustand `TrayStatus::Error` (neben dem roten `Fehler`-Badge steht `127.0.0.1:8080 (Pausiert)`).
2. `btn-policy-save`, `navigator.clipboard.writeText` sowie mehrere Button-Handler haben keine `catch`-Blöcke (unbehandelte Promise-Rejections ohne UI-Feedback).
3. Sechs sichtbare `<option>`/`placeholder`-Texte in `index.html` (`135`, `151`, `159`, `191`, `218`, `226`) haben kein `data-i18n` und bleiben im EN-Modus deutsch.
4. `Enter` in `#dict-new-term` fügt keinen Begriff hinzu, und `styles.css` enthält keine `:disabled`-Regeln.

**Reproduktion / Nachweis:**
Direkt verifiziert in [index.html](apps/desktop/ui/index.html#L135-L226) und [app.js](apps/desktop/ui/app.js#L341).

**Auswirkung (Entwickler / Kunde):**
Widersprüchliches Status-Label bei Fehlern, gemischte DE/EN-Oberfläche und kleine Bedienungs-/Fehlerfeedback-Brüche.

**Empfohlene Behebung (ohne Scope-Creep):**
`t(\`status_${status}\`)` in `app.js:341` nutzen, `catch`-Handler ergänzen, die 6 Strings lokalisieren, `Enter`-Key-Handler auf `#dict-new-term` und `:disabled`-CSS hinzufügen.

---

### <a id="bs-38"></a>BS-38 — Kleinere Release-Hygiene- & Doku-Mängel (`.gitignore`, `librsvg2-dev`, `Cargo.toml`-Metadaten, defekter `HANDOFF.md`-Anker)
**Schweregrad:** `LOW` | **Perspektive:** Entwickler | **Komponente:** Repository & Dokumentation
**Fundstellen:**
- [.gitignore](.gitignore#L1-L73)
- [apps/desktop/README.md](apps/desktop/README.md#L16)
- [Cargo.toml](Cargo.toml#L5-L10)
- [HANDOFF.md](HANDOFF.md#L436)

**Befund & Ursache:**
1. `.gitignore` ignoriert `__pycache__/` und `*.py[cod]` nicht, sodass normale Python-Testläufe untracked Dateien erzeugen.
2. `apps/desktop/README.md:16` nennt `librsvg2-dev` nicht bei den Ubuntu/Debian-Systempaketen (obwohl `.github/workflows/ci.yml:68` es installiert).
3. `[workspace.package]` (`Cargo.toml:5-10`) und `apps/desktop/src-tauri/Cargo.toml` enthalten noch keine `repository`/`homepage`/`readme`-Metadaten.
4. `HANDOFF.md:436` verlinkt auf `[P0-Fälle](AstraTest.md#p0--zugangsdaten)` (Anker existiert nicht).

**Reproduktion / Nachweis:**
Link- und Dateiprüfung auf `HEAD` (`de22086`).

**Auswirkung (Entwickler / Kunde):**
Unnötig verschmutzter Arbeitsbaum bei Python-Tests, unvollständiger Linux-Build-Hinweis und ein toter interner Link.

**Empfohlene Behebung (ohne Scope-Creep):**
`__pycache__/` & `*.py[cod]` in `.gitignore` aufnehmen, `librsvg2-dev` in `apps/desktop/README.md:16` ergänzen, `HANDOFF.md:436` korrigieren und Paket-Metadaten vor crates.io-/Public-Release füllen.

---

## Verified Clean & Bewusst ausgeschlossen (Kein Scope-Creep)

### Positiv geprüft (keine Befunde)
- **Sicherheits-Invarianten (§2):** Loopback-Default (`127.0.0.1`), 0 `unsafe`, 0 produktive `unwrap()`/`expect()`/`todo!()`, keine Fail-Open-`Err(_) => {}`-Pfade, Zero-Plaintext in Error-Responses/Audit-Records/Feed.
- **HTTP-Proxy & Streaming:** `?beta=true`-Query-Weiterleitung, OAuth-Bearer-Passthrough für Anthropic, `Accept-Encoding: identity` + Kompression-Ablehnung im HTTP-Proxy, alle 5 Daten-Tore inkl. `system` & `cache_control`-Erhalt, SSE-1-Byte-Fuzzing/Multibyte-UTF-8/JSON-Escaping, OpenAI `reasoning`/`encrypted_content` & `previous_response_id`.
- **Detector & Vault:** Lockfreie `ort::Session`-Parallelität (8 parallele Requests in 319 ms), WordPiece-Sliding-Window mit Multibyte-UTF-8 (`ü`/`ß`/`€`/Emoji), SHA-256-Integritätsprüfung & Graph-Validierung für ONNX-Modelle, `InMemoryVault`-Sliding-TTL (8 h) & Zeroize-on-Drop, Platzhalter-Kollisionsschutz.
- **MCP & Keychain:** Vollscan aller MCP-Methoden inkl. `resources/read`, `prompts/get` und `sampling/createMessage`; deterministische `tools/list`-Sortierung; korrekte Doku der getrennten RAM-Vaults in `docs/mcp.md`; Strip eines einzelnen `\r\n`/`\n` bei gepiptem `echo ... | localshield keychain set`; Linux-`secret-tool`-Stdin-Übergabe & Timeout-Reaping; Windows-`CREDENTIALW`-P/Invoke-Struct-Layout & Buffer-Zeroization.
- **P4.1 Team Policy & P4.3 Kryptografie:** Ed25519-Signaturbindung, Replay-/Rollback-/Expiry-Schutz (`Expiry`-Detektor auf Position 0), Unix-`O_NOFOLLOW`/`flock` & Windows-`share_mode(0)` in `team.rs`, P4.3-Key-Zeroization & domain-separierter Perioden-Digest, Schaltjahr-/9999-12-Arithmetik in `time.rs`.
- **WebView-Security & Onboarding-Doku:** Strikte CSP (`connect-src 'none'`), Minimal-Capabilities, 0 `innerHTML`/`eval`, alle 162 Links in Nutzer-Doku (`README.md`, `docs/*.md`, `apps/desktop/README.md`, `PACKAGING.md`, `TEAM-POLICY.md`) gültig, externe Crates alle MSRV-1.85-kompatibel.

### Bewusst nicht als Bug gelistet (kein Scope-Creep)
- **P4.3 (Signierte Monatsberichte) ohne CLI-/Desktop-Befehl:** `crates/localshield-audit/src/monthly.rs` hat derzeit keine CLI-/UI-Anbindung. Da `README.md`, `docs/*.md` und `apps/desktop/README.md` dies **nicht** falsch versprechen und `HANDOFF.md` §9.2 die Anbindung ausdrücklich als Folgepaket festhält, ist dies kein Bug — lediglich ein Release-Kommunikationshinweis (P4.3 nicht als fertiges CLI-/GUI-Feature bewerben, bevor ein Einstiegspunkt existiert).
- **Dokumentierte Produktgrenzen:** AVV-Hinweis (`HANDOFF.md` §1.3), synthetischer ADR-004-NER-Korpus (`docs/benchmarks/P2.2-cpu-ner.md`), die 44 explizit ausgeschlossenen Fälle in `testdata/astra/excluded.txt`, sowie die bereits in `HANDOFF.md` §9.1 als `OPEN` geführte native macOS-/Windows-Notarisierung und externe Alltagserprobung.

---

## Prüfmethodik

Die Endprüfung erfolgte durch 6 parallel arbeitende, strikt read-only Inspektions-Subagenten über disjunkt geteilte Domänen (1: Proxy & Streaming, 2: Detector & Vault, 3: MCP & Keychain, 4: CLI, Team-Policy & Audit, 5: Desktop-App & Tauri-Shell, 6: Build, CI, Packaging, Docs & Hygiene), gefolgt von direkter Gegenprüfung aller Befunde an den exakten Codezeilen (`path:line`) und empirischen Stichproben gegen die kompilierten Binaries (`debug`/`release`) ohne Veränderung von Produktcode oder Tests.
