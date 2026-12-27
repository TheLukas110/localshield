# localshield Desktop-Tray-App (Phase 3 · P3.1)

## Deutsch

### Architektur-Aufteilung (P3.1a & P3.1b)
Gemäß **ADR-002** (Rust + Tauri v2) und **ADR-005** (klare Trennung zwischen Open-Core-Kern und Desktop-UI) besteht P3.1 aus zwei sauber getrennten Schichten:

1. **P3.1a — Desktop-Backend-Kern & statisches UI-Fundament (`DONE`):**
   - `crates/localshield-desktop`: Vollständiger, headless testbarer Rust-Controller für System-Tray-Ampelstatus (`Active` / `Blocked` / `Paused` / `Error`), Live-Activity-Feed (Ringpuffer + Broadcast-Stream strikt ohne Klartext), One-Click-Integrations-Assistent (Claude Code, OpenAI Codex, Cursor), fail-closed Policy- & Mandanten-Wörterbuch-Editor (atomares `0600`-Speichern), SHA-256-verifizierter Compliance-Export (`json`/`csv`/`markdown`/`html`) sowie das einheitliche JSON-IPC-Interface (`dispatch` / `dispatch_json`).
   - `apps/desktop/ui/`: Abhängigkeitsfreie, zweisprachige (DE/EN) WebView-Oberfläche mit strikter Content-Security-Policy (`connect-src 'none'`, keine externen Skripte/Fonts/CDNs) und XSS-sicheren DOM-Updates.
2. **P3.1b — Native Tauri-v2-Tray-Shell (`DONE`):**
   - `apps/desktop/src-tauri/`: Dünner, eigenständiger Tauri-v2-Host (`localshield-desktop`), der `DesktopController` als Managed State hält, das OS-System-Tray-Icon (32×32-RGBA-Ampel für `Active`/`Blocked`/`Paused`/`Error`) + Tray-Kontextmenü live synchronisiert, den einzigen IPC-Befehl `localshield_ipc` an `localshield_desktop::dispatch_json` delegiert, `subscribe_events()` + `subscribe_status()` als `localshield://activity` ans WebView weiterleitet und beim Schließen des Fensters im Tray bleibt (sauberes `pause()` + RAM-Vault-Zeroization bei `Quit` / `RunEvent::Exit`).

### Bauen, Starten & Testen (Lokal / Offline)
```sh
# Linux-Systembibliotheken (Ubuntu/Debian):
# libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev

# Format, Clippy, headless Tauri-v2-E2E-Tests & Binary-Build (offline nach erstem Cargo-Fetch):
cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --check
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --offline --locked
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --offline --locked

# Starten (bindet strikt an 127.0.0.1:8080; optional LOCALSHIELD_DESKTOP_PORT / LOCALSHIELD_START_PAUSED=1):
./apps/desktop/src-tauri/target/debug/localshield-desktop
```

### Sicherheits-Invarianten
- **Loopback-only (`127.0.0.1`):** Nicht-Loopback-Adressen wie `0.0.0.0` werden fail-closed abgewiesen (`TrayStatus::Error`).
- **Fail-Closed bei Pause/Quit:** „Pausieren“ beendet den Loopback-Listener sauber (`Server::serve_with_graceful_shutdown`), bricht hängende In-flight-Requests/Streams nach dem 3-s-Drain-Timeout hart ab (`503 localshield_proxy_stopped`) und zeroized den RAM-Session-Vault sofort — es gibt **niemals** ein stilles ungescanntes Durchreichen.
- **Zero Plaintext & Minimal-Capabilities:** Live-Feed, Tray-Tooltips, Debug-Ausgaben, Doctor-Reports und Export-Quittungen enthalten niemals Klartext-Secrets, PII oder Wörterbucheinträge. `capabilities/default.json` erlaubt ausschließlich `core:event:allow-listen` und `core:event:allow-unlisten`; externe Origins werden von Tauri v2 abgelehnt.
- **Rechtlicher Realismus (§1.3):** Die Oberfläche weist ausdrücklich darauf hin, dass `localshield` eine technische Maßnahme nach Art. 25 & 32 DSGVO ist und keinen Auftragsverarbeitungsvertrag (AVV) ersetzt.

---

## English

### Architecture Split (P3.1a & P3.1b)
Following **ADR-002** (Rust + Tauri v2) and **ADR-005** (clean separation between Open-Core engine and Desktop UI), P3.1 consists of two cleanly separated layers:

1. **P3.1a — Desktop Backend Core & Static UI Foundation (`DONE`):**
   - `crates/localshield-desktop`: Full headless-testable Rust controller for tray traffic-light state (`Active` / `Blocked` / `Paused` / `Error`), plaintext-free live activity feed (ring buffer + broadcast stream), one-click integration assistant (Claude Code, OpenAI Codex, Cursor), fail-closed policy & tenant dictionary editor (atomic `0600` persistence), SHA-256 chain-verified compliance receipt export (`json`/`csv`/`markdown`/`html`), and unified JSON IPC contract (`dispatch` / `dispatch_json`).
   - `apps/desktop/ui/`: Zero-dependency bilingual (DE/EN) WebView frontend with strict Content-Security-Policy (`connect-src 'none'`, zero external scripts/fonts/CDNs) and XSS-safe DOM updates.
2. **P3.1b — Native Tauri v2 Tray Shell (`DONE`):**
   - `apps/desktop/src-tauri/`: Thin standalone Tauri v2 host (`localshield-desktop`) managing `DesktopController`, synchronizing the native OS system-tray traffic-light icon (32×32 RGBA) and menu, routing the single `localshield_ipc` command to `localshield_desktop::dispatch_json`, bridging `subscribe_events()` and `subscribe_status()` to `localshield://activity`, hiding to tray on window close, and cleanly pausing + zeroizing the RAM vault on exit.

### Build, Run & Test (Local / Offline)
```sh
# Ubuntu/Debian system libraries
# libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev

cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --check
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --offline --locked
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --offline --locked
```
