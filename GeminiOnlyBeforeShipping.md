# GeminiOnlyBeforeShipping — Ausgelagerte Pre-Ship-Aufgaben (`localshield`)

**Ausgelagert aus:** [BeforeShipping.md](BeforeShipping.md) · **Datum:** 2026-12-26 · **Geprüfter Commit:** `de22086` (`main`) · **Umfang:** 10 von 38 Pre-Ship-Befunden (~1/4), gebündelt nach disjunkten Modulen (Desktop-App/Tauri-Shell/WebView-UI, Packaging/Desktop-CI, P4.3-Monatsberichte & Doku-/Repo-Kleinkram) für konfliktfreie Parallelbearbeitung.

---

## Befundübersicht nach Schweregrad & Perspektive

| Schweregrad | Anzahl | Entwickler | Kunde | Beide |
|---|---:|---:|---:|---:|
| **HIGH** | **3** | 0 | 2 | 1 |
| **MEDIUM** | **5** | 1 | 1 | 3 |
| **LOW** | **2** | 1 | 1 | 0 |
| **Gesamt** | **10** | **2** | **4** | **4** |

---

## Priorisierte Übersichts-Tabelle

| ID | Schweregrad | Perspektive | Komponente | Kurzbeschreibung |
|---|---|---|---|---|
| [BS-15](#bs-15) | `HIGH` | Kunde | `localshield-desktop`, Tauri | GUI-CWD zerstört Projekt-Policy-Editor, unveränderlicher Port 8080 fesselt in Error, kein Single-Instance |
| [BS-16](#bs-16) | `HIGH` | Beide | `localshield-desktop` | Desktop-Policy-Editor ignoriert P4.1 Team Policy, zeigt Schein-Defaults und schreibt temporär Konfliktdatei |
| [BS-17](#bs-17) | `HIGH` | Kunde | `localshield-desktop`, UI | „One-Click-Audit-Export“ speichert/lädt keine Datei; Erststart-Audit-Tab zeigt `FAIL-CLOSED`-I/O-Fehler |
| [BS-29](#bs-29) | `MEDIUM` | Beide | `localshield-audit` (P4.3) | Monatsbericht: HTML ohne DSGVO-KPIs, unvollständiges Markdown-Escaping, Log-Gegenprüfung prüft Summary/Unknown-Fields nicht |
| [BS-30](#bs-30) | `MEDIUM` | Kunde | Desktop Shell & UI | Startup-Event-Race (`Pausiert`), fehlendes macOS Dock `RunEvent::Reopen`, Setup-Assistent dauerhaft `WARN` & ohne PowerShell-Cards |
| [BS-31](#bs-31) | `MEDIUM` | Beide | Desktop UI & IPC | Policy-Editor bricht bei validen CLI-Policies mit `ALLOW`/`REDACT_REVERSIBLE` (oder Float `max_seq_len`) mit opakem IPC-Fehler |
| [BS-32](#bs-32) | `MEDIUM` | Entwickler | `localshield-desktop`, CLI | Arbitrary-Path-IPC ohne `O_NOFOLLOW`, nicht-atomarer Policy-Rollback, Pfad-Leaks in `Debug`-Impls |
| [BS-33](#bs-33) | `MEDIUM` | Beide | Packaging, Icons & CI | Fehlende MIT-Lizenz im Bundle, unvollständige `.icns`/`.ico`, Windows-Signing-Bugs, Ubuntu-only Desktop-CI, 36 gedriftete Lockfile-Crates |
| [BS-37](#bs-37) | `LOW` | Kunde | `apps/desktop/ui` | Fehlende `catch`-Handler, `(Pausiert)`-Label im `Error`-Zustand, 6 deutsche Rest-Strings im EN-Modus, fehlendes `Enter`/`:disabled`-CSS |
| [BS-38](#bs-38) | `LOW` | Entwickler | Repo & Doku | `.gitignore` ohne `__pycache__/`, fehlendes `librsvg2-dev` in `apps/desktop/README.md`, `Cargo.toml`-Metadaten, defekter `HANDOFF.md`-Anker |

---

## HIGH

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
3. **Fehlendes Single-Instance:** Schließt der Nutzer das Fenster (wird ins Tray versteckt) und klickt erneut das App-Icon, startet eine zweite Instanz mit rotem `EADDRINUSE`-Error-Fenster + zweitem Tray-Icon (bzw. korrumpiert bei abweichendem Port die gemeinsame `audit.jsonl`, siehe [BS-01](BeforeShipping.md#bs-01)).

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

## MEDIUM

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
