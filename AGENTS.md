# AGENTS.md — localshield

**Pflicht:** Lies vor jeder Aufgabe `HANDOFF.md` vollständig (Invarianten §2, ADRs §5, Status §9)
und aktualisiere am Ende Abschnitt 9 (Status-Board + Handover-Log).

## Build / Test / Lint (muss vor jeder Übergabe grün sein)
```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```
Tests laufen 100 % offline auf CPU — keine Live-API-Calls, keine GPU.

## Sicherheits-Invarianten (Kurzfassung, Details: HANDOFF.md §2)
1. **Loopback-only:** Default-Bind `127.0.0.1`, niemals `0.0.0.0` ohne explizites Opt-in.
2. **Fail-Closed:** Jeder Fehler/Timeout in Parser, Detector, Policy, Vault, Audit blockiert
   den Request (`ShieldError::http_status()` → 422/503). Kein `Err(_) => {}`.
3. **Alle 5 Daten-Tore:** inkl. `system`-Prompt / `CLAUDE.md` / Tool-Antworten — keine Ausnahme.
4. **Zero Plaintext:** Keine Secrets/PII in Logs oder Audit. Klartext nur als
   `SensitiveString` (redigiertes `Debug`, kein `Serialize`, Zeroize on Drop).
5. **RAM-only Vault:** Mapping Klartext ↔ `<TYPE_N>` nur im Speicher, deterministisch pro Session.

## Workspace-Layout (ein Crate = ein Eigentümer, siehe HANDOFF.md §8.1)
- `crates/localshield-core` — Traits & Typen (Architect). Änderungen nur mit Handover-Eintrag.
- `crates/localshield-detector` — Stufe 1/2 Detektoren · `localshield-vault` — Session-Vault
- `crates/localshield-streaming` — SSE/JSON-Rehydrator · `localshield-proxy` — HTTP-Proxy
- `crates/localshield-mcp` — MCP-Proxy · `localshield-audit` — Audit-Log · `localshield-cli` — Binary `localshield`

## Konventionen
- Code, Identifier, Commits, Kommentare: Englisch. Nutzer-Doku: Deutsch + Englisch.
- Keine echten Keys/PII im Repo; Testdaten sind synthetisch und als Fixture markiert.
- Kein `todo!()`, `unimplemented!()`, `unwrap()`/`expect()` außerhalb von Tests (Clippy erzwingt das).
- Bugfix = zuerst reproduzierender Regressionstest. Assertions niemals abschwächen.
