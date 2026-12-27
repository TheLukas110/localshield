"use strict";

// localshield Desktop UI controller (zero external dependencies, XSS-safe DOM updates).
// Bridges to the Rust `localshield-desktop` IPC dispatcher via Tauri v2 when embedded,
// and falls back to a clearly labeled offline preview mode when opened directly in a browser.

const I18N = {
  de: {
    subtitle: "Lokaler PII- & Secret-Firewall-Proxy (127.0.0.1)",
    btn_start: "Starten",
    btn_pause: "Pausieren",
    btn_reload: "Neu laden",
    btn_ack: "Quittieren",
    btn_refresh: "Aktualisieren",
    btn_recheck: "Erneut prüfen",
    btn_copy: "Kopieren",
    btn_copied: "Kopiert",
    btn_copy_failed: "Kopieren fehlgeschlagen",
    btn_download: "Herunterladen",
    btn_add: "Hinzufügen",
    btn_validate: "Validieren",
    btn_save_reload: "Speichern & Proxy neu laden",
    btn_verify: "Kette prüfen",
    btn_open_settings: "Einstellungen öffnen",
    btn_settings_save: "Speichern & anwenden",
    btn_clear_project: "Projektordner leeren",
    tab_feed: "Live-Feed",
    tab_setup: "Integrations-Assistent",
    tab_policy: "Policy & Wörterbuch",
    tab_audit: "Compliance & Audit",
    tab_settings: "Einstellungen",
    kpi_redacted: "Pseudonymisiert",
    kpi_blocked: "Blockiert",
    kpi_rehydrated: "Rehydriert",
    kpi_allowed: "Erlaubt",
    feed_title: "Echtzeit-Aktivitätsprotokoll (Zero-Plaintext)",
    feed_desc: "Zeigt ausschließlich Metadaten (Tor, Aktion, Entitätstyp, Platzhalter-ID). Klartext-PII und Secrets erscheinen hier niemals.",
    col_time: "Zeit (UTC)",
    col_gate: "Daten-Tor",
    col_action: "Aktion",
    col_findings: "Funde / Platzhalter",
    col_latency: "Latenz",
    setup_title: "One-Click-Integrations-Assistent",
    setup_desc: "Prüft lokale Client-Umgebungsvariablen und generiert Loopback-Konfigurationen (127.0.0.1). API-Keys werden niemals angezeigt.",
    setup_env_scope_note: "Hinweis: Die Umgebungsprüfung liest ausschließlich die Prozessumgebung der Desktop-App. Exporte in einem separaten Terminal erscheinen hier weiterhin als WARN — prüfe sie im jeweiligen Terminal mit localshield doctor.",
    setup_combined: "Kombinierte Umgebungskonfiguration (Loopback-only)",
    policy_title: "Policy- & Mandanten-Wörterbuch-Editor",
    policy_desc: "Jeder Entwurf wird vor dem atomaren Speichern (0600) fail-closed validiert. Alle 5 Daten-Tore bleiben stets aktiv.",
    team_policy_readonly: "Verwaltet durch signierte Team-Policy (P4.1) — schreibgeschützt. Lokale Änderungen sind deaktiviert.",
    label_scope: "Ebene:",
    scope_global: "Global (~/.config/localshield/policy.toml)",
    scope_project: "Projekt (.localshield.toml)",
    scope_project_unconfigured: "Projekt (.localshield.toml — erst Ordner in Einstellungen wählen)",
    label_preset: "Preset",
    label_secret_action: "Standard-Aktion Secrets",
    label_pii_action: "Standard-Aktion PII",
    opt_block_rec: "BLOCK (empfohlen)",
    opt_allow_unsafe: "ALLOW (nicht empfohlen)",
    opt_redact_rev_rec: "REDACT_REVERSIBLE (empfohlen)",
    label_ner_seq: "NER Max-Token-Fenster (16–1024)",
    toggle_ner: "Stufe-2 CPU-ONNX-NER aktivieren",
    toggle_code: "Code-Awareness-Filter aktivieren",
    toggle_ips: "Private/Loopback-IPs (RFC 1918) erlauben",
    toggle_tech: "Entwickler-Technikbegriffe (NER-Allowlist) erlauben",
    dict_title: "Mandanten- & Projekt-Wörterbuch (<KUNDE_N>)",
    dict_desc: "Exakte, groß-/kleinschreibungssensitive Begriffe (z. B. Firmennamen, Projektnamen, Codenamen), die auf allen 5 Toren deterministisch geschützt werden.",
    placeholder_dict_term: "z. B. SynthMandant Alpha GmbH",
    audit_title: "Compliance-Quittungen & SHA-256-Kettenprüfung",
    audit_desc: "Vor jedem Export wird die vollständige kryptografische SHA-256-Hash-Kette lokal verifiziert (Fail-Closed bei Manipulation).",
    audit_not_created: "Noch kein Audit-Log angelegt. Starte den Proxy und sende eine Anfrage — die SHA-256-Hash-Kette wird dann automatisch initialisiert.",
    opt_all_gates: "Alle Daten-Tore",
    opt_all_actions: "Alle Aktionen",
    export_saved_prefix: "Gespeichert (0600): ",
    export_ready_prefix: "Export bereit: ",
    export_records_suffix: " Einträge",
    settings_title: "Desktop-Einstellungen",
    settings_desc: "Konfiguriere den lokalen Loopback-Port (127.0.0.1) bei Portkonflikten und optional ein explizites Projektverzeichnis für .localshield.toml.",
    label_settings_port: "Loopback-Port (127.0.0.1, 1–65535)",
    label_settings_project: "Projektverzeichnis (optional, absoluter Pfad)",
    placeholder_project_dir: "/pfad/zu/deinem/projekt",
    settings_saved: "Einstellungen gespeichert",
    settings_saved_restarted: "Einstellungen gespeichert & Proxy neu gestartet",
    err_ner_seq_range: "NER Max-Token-Fenster muss eine ganze Zahl zwischen 16 und 1024 sein.",
    err_port_range: "Loopback-Port muss eine ganze Zahl zwischen 1 und 65535 sein.",
    legal_notice: "Hinweis (DSGVO Art. 25 & 32): localshield ist eine technische Datenminimierungs- und Pseudonymisierungsmaßnahme sowie ein lokaler Secret-Blocker vor Egress. Ein lokaler Proxy ersetzt keinen Auftragsverarbeitungsvertrag (AVV) mit dem Cloud-Anbieter.",
    status_active: "Aktiv",
    status_blocked: "Blockiert",
    status_paused: "Pausiert",
    status_error: "Fehler",
    preview_notice: "Offline-Vorschaumodus (ohne Tauri-Runtime): Es läuft kein lokaler Proxy. Starte die Tauri-v2-App für echten Loopback-Schutz.",
    feed_empty: "Noch keine Ereignisse in dieser Sitzung.",
    blocks_alert: "Blockierte Anfragen (unquittiert): "
  },
  en: {
    subtitle: "Local PII & Secret Firewall Proxy (127.0.0.1)",
    btn_start: "Start",
    btn_pause: "Pause",
    btn_reload: "Reload",
    btn_ack: "Acknowledge",
    btn_refresh: "Refresh",
    btn_recheck: "Re-check",
    btn_copy: "Copy",
    btn_copied: "Copied",
    btn_copy_failed: "Copy failed",
    btn_download: "Download",
    btn_add: "Add",
    btn_validate: "Validate",
    btn_save_reload: "Save & Reload Proxy",
    btn_verify: "Verify Chain",
    btn_open_settings: "Open Settings",
    btn_settings_save: "Save & Apply",
    btn_clear_project: "Clear Project Folder",
    tab_feed: "Live Feed",
    tab_setup: "Setup Assistant",
    tab_policy: "Policy & Dictionary",
    tab_audit: "Compliance & Audit",
    tab_settings: "Settings",
    kpi_redacted: "Redacted",
    kpi_blocked: "Blocked",
    kpi_rehydrated: "Rehydrated",
    kpi_allowed: "Allowed",
    feed_title: "Real-Time Activity Feed (Zero-Plaintext)",
    feed_desc: "Displays metadata only (gate, action, entity type, placeholder ID). Plaintext PII and secrets are never shown or stored.",
    col_time: "Time (UTC)",
    col_gate: "Data Gate",
    col_action: "Action",
    col_findings: "Findings / Placeholders",
    col_latency: "Latency",
    setup_title: "One-Click Integration Assistant",
    setup_desc: "Checks local client environment variables and generates loopback-only snippets (127.0.0.1). API keys are never displayed.",
    setup_env_scope_note: "Note: The environment check inspects the desktop app's own process environment only. Exports set inside a separate terminal will remain WARN here — verify them inside that terminal with localshield doctor.",
    setup_combined: "Combined Environment Configuration (Loopback-only)",
    policy_title: "Policy & Tenant Dictionary Editor",
    policy_desc: "Every draft is fail-closed validated before atomic save (0600). All 5 data gates remain enforced.",
    team_policy_readonly: "Managed by signed Team Policy (P4.1) — read-only. Local edits are disabled.",
    label_scope: "Scope:",
    scope_global: "Global (~/.config/localshield/policy.toml)",
    scope_project: "Project (.localshield.toml)",
    scope_project_unconfigured: "Project (.localshield.toml — select folder in Settings first)",
    label_preset: "Preset",
    label_secret_action: "Default Secret Action",
    label_pii_action: "Default PII Action",
    opt_block_rec: "BLOCK (recommended)",
    opt_allow_unsafe: "ALLOW (not recommended)",
    opt_redact_rev_rec: "REDACT_REVERSIBLE (recommended)",
    label_ner_seq: "NER Max Token Window (16–1024)",
    toggle_ner: "Enable Stage 2 CPU ONNX NER",
    toggle_code: "Enable Code-Awareness Filter",
    toggle_ips: "Allowlist Private/Loopback IPs (RFC 1918)",
    toggle_tech: "Allowlist Developer Tech Terms (NER)",
    dict_title: "Tenant & Project Dictionary (<KUNDE_N>)",
    dict_desc: "Exact, case-sensitive UTF-8 literals (company names, project codenames) deterministically protected across all 5 gates.",
    placeholder_dict_term: "e.g. SynthClient Alpha LLC",
    audit_title: "Compliance Receipts & SHA-256 Chain Verification",
    audit_desc: "The complete cryptographic SHA-256 hash chain is verified locally before every export (fail-closed on tampering).",
    audit_not_created: "No audit log created yet. Start the proxy and send a request to initialize the SHA-256 hash chain automatically.",
    opt_all_gates: "All Data Gates",
    opt_all_actions: "All Actions",
    export_saved_prefix: "Saved (0600): ",
    export_ready_prefix: "Export ready: ",
    export_records_suffix: " records",
    settings_title: "Desktop Settings",
    settings_desc: "Configure the local loopback port (127.0.0.1) if another process uses 8080, and optionally pick an explicit project directory for .localshield.toml.",
    label_settings_port: "Loopback Port (127.0.0.1, 1–65535)",
    label_settings_project: "Project Directory (optional, absolute path)",
    placeholder_project_dir: "/path/to/your/project",
    settings_saved: "Settings saved",
    settings_saved_restarted: "Settings saved & proxy restarted",
    err_ner_seq_range: "NER max token window must be an integer between 16 and 1024.",
    err_port_range: "Loopback port must be an integer between 1 and 65535.",
    legal_notice: "Notice (GDPR Art. 25 & 32): localshield provides technical data minimization, reversible pseudonymization, and pre-egress secret blocking. A local proxy does not replace a Data Processing Agreement (DPA/AVV).",
    status_active: "Active",
    status_blocked: "Blocked",
    status_paused: "Paused",
    status_error: "Error",
    preview_notice: "Offline Preview Mode (no Tauri runtime detected): No loopback proxy is running. Launch via Tauri v2 for live protection.",
    feed_empty: "No events recorded in this session yet.",
    blocks_alert: "Unacknowledged blocked requests: "
  }
};

function detectDefaultShell() {
  const hint = `${(navigator && navigator.platform) || ""} ${(navigator && navigator.userAgent) || ""}`;
  return /win/i.test(hint) ? "powershell" : "posix";
}

const state = {
  lang: "de",
  snippetShell: detectDefaultShell(),
  draft: null,
  draftScope: null,
  lastSnapshot: null,
  lastFeed: null,
  lastIntegrationReport: null,
  lastAuditSummary: null,
  lastExport: null,
  policyLoadSeq: 0,
  policyEditSeq: 0,
  policySaveInFlight: false,
  refreshSeq: 0,
  refreshInFlight: false,
  refreshPending: false,
  isTauri: Boolean(window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === "function")
};

function t(key) {
  return (I18N[state.lang] && I18N[state.lang][key]) || key;
}

function errorText(err) {
  return String(err && err.message ? err.message : err);
}

function applyI18n() {
  document.documentElement.lang = state.lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.getAttribute("data-i18n"));
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.setAttribute("placeholder", t(el.getAttribute("data-i18n-placeholder")));
  });
  const langBtn = document.getElementById("btn-lang");
  if (langBtn) langBtn.textContent = state.lang === "de" ? "EN" : "DE";
  if (!state.isTauri) {
    const banner = document.getElementById("preview-banner");
    if (banner) {
      banner.textContent = t("preview_notice");
      banner.classList.remove("hidden");
    }
  }
  updateProjectScopeAvailability();
  updateTeamPolicyReadOnlyUI();
  if (state.lastSnapshot) renderSnapshot(state.lastSnapshot);
  if (state.lastFeed) renderFeed(state.lastFeed);
  if (state.lastIntegrationReport) renderIntegration(state.lastIntegrationReport);
  if (state.lastAuditSummary) renderAuditSummary(state.lastAuditSummary);
  if (state.lastExport) renderExportStatus(state.lastExport);
}

async function callBackend(cmdObj) {
  if (state.isTauri) {
    const raw = await window.__TAURI__.core.invoke("localshield_ipc", {
      payload: JSON.stringify(cmdObj)
    });
    return typeof raw === "string" ? JSON.parse(raw) : raw;
  }
  return offlinePreviewDispatch(cmdObj);
}

function defaultPreviewDraft() {
  return {
    preset: "dev-strict",
    dictionary: [],
    ner: { enabled: true, code_awareness: true, max_seq_len: 192 },
    default_secret_action: "BLOCK",
    default_pii_action: "REDACT_REVERSIBLE",
    entity_actions: {},
    gate_entity_actions: {},
    rule_actions: {},
    allowlist_private_ips: true,
    allowlist_tech_terms: true,
    tech_terms: [],
    allowlist_values: {},
    allow_secret_allowlisting: false,
    min_ner_confidence_bp: null,
    managed_by_team_policy: false
  };
}

// Offline static preview mock when opened directly in a browser without Tauri runtime.
const previewState = {
  status: "paused",
  port: 8080,
  project_dir: null,
  preset: "dev-strict",
  ner_enabled: true,
  unacknowledged_blocks: 0,
  counters: { allowed: 0, redacted: 0, blocked: 0, rehydrated: 0, findings: 0 },
  drafts: {
    global: defaultPreviewDraft(),
    project: defaultPreviewDraft()
  }
};

function validatePreviewDraft(draft) {
  const seq = Number(draft && draft.ner && draft.ner.max_seq_len);
  if (!Number.isInteger(seq) || seq < 16 || seq > 1024) {
    return { ok: false, error: "NER max_seq_len must be within 16..=1024" };
  }
  const dict = Array.isArray(draft && draft.dictionary) ? draft.dictionary : [];
  for (const term of dict) {
    if (typeof term !== "string" || !term.trim()) {
      return { ok: false, error: "invalid tenant dictionary (blank entry)" };
    }
  }
  const uniqueCount = new Set(dict).size;
  return {
    ok: true,
    data: {
      valid: true,
      effective_preset: (draft && draft.preset) || "dev-strict",
      dictionary_count: uniqueCount,
      ner_enabled: Boolean(draft && draft.ner ? draft.ner.enabled : true),
      warnings: []
    }
  };
}

function offlinePreviewDispatch(cmd) {
  const snap = () => ({
    status: previewState.status,
    bind_addr: previewState.status === "paused" ? null : `http://127.0.0.1:${previewState.port}`,
    port: previewState.port,
    preset: previewState.preset,
    ner_enabled: previewState.ner_enabled,
    counters: previewState.counters,
    unacknowledged_blocks: previewState.unacknowledged_blocks,
    last_error: null,
    audit_log_label: "~/.local/share/localshield/audit.jsonl",
    project_dir_configured: Boolean(previewState.project_dir),
    project_dir_label: previewState.project_dir ? previewState.project_dir.split(/[\\/]/).filter(Boolean).pop() || null : null,
    team_policy_managed: false
  });
  switch (cmd.cmd) {
    case "get_snapshot":
      return { ok: true, data: snap() };
    case "start_proxy":
      previewState.status = "active";
      return { ok: true, data: snap() };
    case "pause_proxy":
      previewState.status = "paused";
      return { ok: true, data: snap() };
    case "reload_proxy":
    case "acknowledge_blocks":
      previewState.unacknowledged_blocks = 0;
      return { ok: true, data: snap() };
    case "get_activity_feed":
      return { ok: true, data: [] };
    case "get_desktop_settings":
      return {
        ok: true,
        data: {
          port: previewState.port,
          project_dir: previewState.project_dir,
          project_dir_configured: Boolean(previewState.project_dir),
          settings_persisted: false
        }
      };
    case "update_desktop_settings": {
      const port = Number(cmd.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { ok: false, error: "loopback port must be within 1..=65535" };
      }
      previewState.port = port;
      previewState.project_dir = cmd.project_dir && String(cmd.project_dir).trim() ? String(cmd.project_dir).trim() : null;
      return {
        ok: true,
        data: {
          settings: {
            port: previewState.port,
            project_dir: previewState.project_dir,
            project_dir_configured: Boolean(previewState.project_dir),
            settings_persisted: false
          },
          restarted: previewState.status === "active" && Boolean(cmd.restart_if_active),
          snapshot: snap()
        }
      };
    }
    case "get_integration_report": {
      const url = `http://127.0.0.1:${previewState.port}`;
      return {
        ok: true,
        data: {
          ok: true,
          port: previewState.port,
          loopback_url: url,
          env_check_scope: "Environment checks inspect only the desktop app's own process environment (interactive terminal exports do not propagate into GUI apps; run `localshield doctor` in your terminal to verify shell variables).",
          clients: [
            {
              client: "claude_code",
              display_name: "Claude Code",
              status: "warn",
              summary: "Preview mode",
              env_var: "ANTHROPIC_BASE_URL",
              expected_url: url,
              posix_snippet: `export ANTHROPIC_BASE_URL="${url}"\nexport NO_PROXY="127.0.0.1,localhost"`,
              powershell_snippet: `$env:ANTHROPIC_BASE_URL = "${url}"\n$env:NO_PROXY = "127.0.0.1,localhost"`,
              notes: "Protects /v1/messages including system prompts and CLAUDE.md."
            },
            {
              client: "open_ai_codex",
              display_name: "OpenAI Codex",
              status: "warn",
              summary: "Preview mode",
              env_var: "OPENAI_BASE_URL",
              expected_url: `${url}/v1`,
              posix_snippet: `export OPENAI_BASE_URL="${url}/v1"\nexport NO_PROXY="127.0.0.1,localhost"`,
              powershell_snippet: `$env:OPENAI_BASE_URL = "${url}/v1"\n$env:NO_PROXY = "127.0.0.1,localhost"`,
              notes: "Protects /v1/responses and /v1/chat/completions."
            },
            {
              client: "cursor",
              display_name: "Cursor",
              status: "warn",
              summary: "Preview mode",
              env_var: "OPENAI_BASE_URL",
              expected_url: `${url}/v1`,
              posix_snippet: `export OPENAI_BASE_URL="${url}/v1"\nexport NO_PROXY="127.0.0.1,localhost"`,
              powershell_snippet: `$env:OPENAI_BASE_URL = "${url}/v1"\n$env:NO_PROXY = "127.0.0.1,localhost"`,
              notes: "Cursor Settings -> Models -> Override OpenAI Base URL."
            }
          ],
          doctor: { ok: true, checks: [], setup_hints: [] },
          combined_posix_script: `export ANTHROPIC_BASE_URL="${url}"\nexport OPENAI_BASE_URL="${url}/v1"\nexport NO_PROXY="127.0.0.1,localhost"\n`,
          combined_powershell_script: `$env:ANTHROPIC_BASE_URL = "${url}"\n$env:OPENAI_BASE_URL = "${url}/v1"\n$env:NO_PROXY = "127.0.0.1,localhost"\n`
        }
      };
    }
    case "load_policy_draft": {
      const scope = cmd.scope === "project" ? "project" : "global";
      if (scope === "project" && !previewState.project_dir) {
        return { ok: false, error: "no project directory configured; select a project directory in Settings first" };
      }
      return { ok: true, data: structuredClone(previewState.drafts[scope]) };
    }
    case "apply_policy_preset": {
      const next = structuredClone(cmd.draft || previewState.drafts.global);
      const prevPreset = next.preset || "dev-strict";
      const nextPreset = cmd.preset || "dev-strict";
      next.preset = nextPreset;
      next.entity_actions = Object.assign({}, next.entity_actions || {});
      if (prevPreset === "kanzlei-203-stgb" && nextPreset !== "kanzlei-203-stgb" && next.entity_actions.KREDITKARTE === "BLOCK") {
        delete next.entity_actions.KREDITKARTE;
      }
      if (nextPreset === "kanzlei-203-stgb" && !next.entity_actions.KREDITKARTE) {
        next.entity_actions.KREDITKARTE = "BLOCK";
      }
      return { ok: true, data: next };
    }
    case "validate_policy_draft":
      return validatePreviewDraft(cmd.draft);
    case "save_policy_draft": {
      const check = validatePreviewDraft(cmd.draft);
      if (!check.ok) return check;
      const scope = cmd.scope === "project" ? "project" : "global";
      previewState.drafts[scope] = structuredClone(cmd.draft);
      previewState.preset = cmd.draft.preset;
      return {
        ok: true,
        data: {
          saved_scope: scope,
          dictionary_count: check.data.dictionary_count,
          reloaded: false,
          snapshot: snap()
        }
      };
    }
    case "verify_audit":
      return { ok: true, data: { exists: false, ok: true, record_count: 0, head_hash: "0".repeat(64), redacted: 0, blocked: 0, rehydrated: 0, allowed: 0 } };
    case "export_audit": {
      const extMap = { html: "html", markdown: "md", json: "json", csv: "csv" };
      const ext = extMap[cmd.request.format] || "txt";
      return {
        ok: true,
        data: {
          format: cmd.request.format,
          record_count: 0,
          total_verified_records: 0,
          head_hash: "0".repeat(64),
          written_to_file: false,
          suggested_filename: `localshield-audit-preview.${ext}`,
          saved_path_label: null,
          content: "# Offline Preview — no live audit records\n"
        }
      };
    }
    default:
      return { ok: false, error: "Unsupported preview command" };
  }
}

function showError(msg, showSettingsBtn = false) {
  const banner = document.getElementById("error-banner");
  const textEl = document.getElementById("error-banner-text");
  const settingsBtn = document.getElementById("btn-error-settings");
  if (!banner) return;
  if (!msg) {
    banner.classList.add("hidden");
    if (textEl) textEl.textContent = "";
    if (settingsBtn) settingsBtn.classList.add("hidden");
    return;
  }
  if (textEl) textEl.textContent = msg;
  else banner.textContent = msg;
  if (settingsBtn) {
    settingsBtn.classList.toggle("hidden", !showSettingsBtn);
  }
  banner.classList.remove("hidden");
}

function isTeamPolicyManaged() {
  return Boolean(
    (state.draft && state.draft.managed_by_team_policy) ||
    (state.lastSnapshot && state.lastSnapshot.team_policy_managed)
  );
}

function updateProjectScopeAvailability() {
  const scopeEl = document.getElementById("policy-scope");
  if (!scopeEl) return;
  const projectOpt = scopeEl.querySelector('option[value="project"]');
  if (!projectOpt) return;
  const configured = Boolean(state.lastSnapshot && state.lastSnapshot.project_dir_configured);
  projectOpt.disabled = !configured;
  projectOpt.textContent = configured ? t("scope_project") : t("scope_project_unconfigured");
  if (!configured && scopeEl.value === "project") {
    scopeEl.value = "global";
  }
}

function updateTeamPolicyReadOnlyUI() {
  const banner = document.getElementById("team-policy-banner");
  const scopeEl = document.getElementById("policy-scope");
  const managed = isTeamPolicyManaged();
  if (banner) {
    banner.textContent = t("team_policy_readonly");
    banner.classList.toggle("hidden", !managed);
  }
  if (managed) {
    if (scopeEl) scopeEl.disabled = true;
    setPolicyControlsDisabled(true);
  } else if (!state.policySaveInFlight && scopeEl) {
    scopeEl.disabled = false;
  }
}

function renderSnapshot(snap) {
  state.lastSnapshot = snap;
  const status = snap.status || "paused";
  document.getElementById("traffic-dot").setAttribute("data-status", status);
  const pill = document.getElementById("status-pill");
  pill.setAttribute("data-status", status);
  pill.textContent = t(`status_${status}`);

  const bindEl = document.getElementById("bind-badge");
  bindEl.textContent = snap.bind_addr || `127.0.0.1:${snap.port} (${t(`status_${status}`)})`;

  const c = snap.counters || {};
  document.getElementById("kpi-redacted").textContent = String(c.redacted || 0);
  document.getElementById("kpi-blocked").textContent = String(c.blocked || 0);
  document.getElementById("kpi-rehydrated").textContent = String(c.rehydrated || 0);
  document.getElementById("kpi-allowed").textContent = String(c.allowed || 0);

  const blockBanner = document.getElementById("block-banner");
  if ((snap.unacknowledged_blocks || 0) > 0) {
    document.getElementById("block-banner-text").textContent =
      `${t("blocks_alert")}${snap.unacknowledged_blocks}`;
    blockBanner.classList.remove("hidden");
  } else {
    blockBanner.classList.add("hidden");
  }

  updateProjectScopeAvailability();
  updateTeamPolicyReadOnlyUI();
  showError(snap.last_error || "", status === "error");
}

function renderFeed(events) {
  state.lastFeed = events;
  const tbody = document.getElementById("feed-tbody");
  tbody.textContent = "";
  if (!events || events.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "muted";
    td.textContent = t("feed_empty");
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const ev of events) {
    const tr = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.textContent = ev.timestamp_utc || String(ev.timestamp_utc_ms);
    tr.appendChild(tdTime);

    const tdGate = document.createElement("td");
    const gateBadge = document.createElement("span");
    gateBadge.className = "badge";
    gateBadge.textContent = ev.gate;
    tdGate.appendChild(gateBadge);
    tr.appendChild(tdGate);

    const tdAction = document.createElement("td");
    const actBadge = document.createElement("span");
    actBadge.className = `badge badge-${ev.action}`;
    actBadge.textContent = ev.action;
    tdAction.appendChild(actBadge);
    tr.appendChild(tdAction);

    const tdFindings = document.createElement("td");
    if (!ev.findings || ev.findings.length === 0) {
      tdFindings.textContent = "—";
    } else {
      tdFindings.textContent = ev.findings
        .map((f) => (f.placeholder_id ? `${f.entity_type} (${f.count}: ${f.placeholder_id})` : `${f.entity_type} (${f.count})`))
        .join(", ");
    }
    tr.appendChild(tdFindings);

    const tdLatency = document.createElement("td");
    tdLatency.textContent = `${(Number(ev.latency_us || 0) / 1000).toFixed(2)} ms`;
    tr.appendChild(tdLatency);

    tbody.appendChild(tr);
  }
}

async function copyTextToClipboard(text, feedbackBtn) {
  const originalLabel = feedbackBtn ? feedbackBtn.textContent : "";
  try {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      throw new Error("clipboard API unavailable");
    }
    await navigator.clipboard.writeText(text || "");
    if (feedbackBtn) {
      feedbackBtn.textContent = t("btn_copied");
      setTimeout(() => {
        if (feedbackBtn.textContent === t("btn_copied")) {
          feedbackBtn.textContent = originalLabel || t("btn_copy");
        }
      }, 1500);
    }
  } catch (err) {
    if (feedbackBtn) {
      feedbackBtn.textContent = t("btn_copy_failed");
      setTimeout(() => {
        if (feedbackBtn.textContent === t("btn_copy_failed")) {
          feedbackBtn.textContent = originalLabel || t("btn_copy");
        }
      }, 2000);
    }
    showError(`${t("btn_copy_failed")}: ${errorText(err)}`);
  }
}

function updateShellSwitchButtons() {
  const posixBtn = document.getElementById("btn-shell-posix");
  const psBtn = document.getElementById("btn-shell-ps");
  if (posixBtn) posixBtn.classList.toggle("active", state.snippetShell === "posix");
  if (psBtn) psBtn.classList.toggle("active", state.snippetShell === "powershell");
}

function renderIntegration(report) {
  state.lastIntegrationReport = report;
  updateShellSwitchButtons();

  const grid = document.getElementById("client-grid");
  grid.textContent = "";
  const usePowerShell = state.snippetShell === "powershell";
  const shellLabel = usePowerShell ? "Windows PowerShell" : "POSIX (bash / zsh)";

  for (const client of report.clients || []) {
    const card = document.createElement("article");
    card.className = "client-card";

    const head = document.createElement("div");
    head.className = "client-head";
    const name = document.createElement("strong");
    name.textContent = client.display_name;
    const status = document.createElement("span");
    status.className = "badge";
    status.textContent = String(client.status).toUpperCase();
    head.append(name, status);

    const summary = document.createElement("p");
    summary.className = "muted";
    summary.textContent = client.summary;

    const snippetText = usePowerShell ? client.powershell_snippet : client.posix_snippet;
    const snippetHead = document.createElement("div");
    snippetHead.className = "client-snippet-head";
    const shellTag = document.createElement("span");
    shellTag.textContent = shellLabel;
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-small";
    copyBtn.textContent = t("btn_copy");
    copyBtn.addEventListener("click", () => {
      void copyTextToClipboard(snippetText, copyBtn);
    });
    snippetHead.append(shellTag, copyBtn);

    const snippet = document.createElement("pre");
    snippet.className = "code-box";
    snippet.textContent = snippetText;

    const notes = document.createElement("p");
    notes.className = "muted";
    notes.textContent = client.notes;

    card.append(head, summary, snippetHead, snippet, notes);
    grid.appendChild(card);
  }

  document.getElementById("combined-posix").textContent = report.combined_posix_script || "";
  document.getElementById("combined-ps").textContent = report.combined_powershell_script || "";

  const doctorEl = document.getElementById("doctor-checks");
  doctorEl.textContent = "";
  for (const chk of (report.doctor && report.doctor.checks) || []) {
    const row = document.createElement("div");
    row.className = "doctor-row";
    const left = document.createElement("strong");
    left.textContent = `${chk.name} [${String(chk.status).toUpperCase()}]`;
    const right = document.createElement("span");
    right.className = "muted";
    right.textContent = chk.message;
    row.append(left, right);
    doctorEl.appendChild(row);
  }
}

function setSelectValueSafe(selectId, value) {
  const select = document.getElementById(selectId);
  if (!select || !value) return;
  const hasOption = Array.from(select.options).some((opt) => opt.value === value);
  if (!hasOption) {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = value;
    select.appendChild(opt);
  }
  select.value = value;
}

function parseNerMaxSeqLen() {
  const input = document.getElementById("policy-ner-seq");
  const raw = input ? input.value.trim() : "";
  if (!/^\d+$/.test(raw)) {
    return { ok: false, error: t("err_ner_seq_range") };
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num < 16 || num > 1024) {
    return { ok: false, error: t("err_ner_seq_range") };
  }
  return { ok: true, value: num };
}

function parseLoopbackPort() {
  const input = document.getElementById("settings-port");
  const raw = input ? input.value.trim() : "";
  if (!/^\d+$/.test(raw)) {
    return { ok: false, error: t("err_port_range") };
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num < 1 || num > 65535) {
    return { ok: false, error: t("err_port_range") };
  }
  return { ok: true, value: num };
}

function renderDictionaryList() {
  const ul = document.getElementById("dict-list");
  ul.textContent = "";
  const terms = (state.draft && state.draft.dictionary) || [];
  const readOnly = isTeamPolicyManaged();
  terms.forEach((term, idx) => {
    const li = document.createElement("li");
    li.className = "chip";
    const span = document.createElement("span");
    span.textContent = term;
    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "dict-remove";
    rm.textContent = "×";
    rm.disabled = readOnly;
    rm.setAttribute("aria-label", "Remove");
    rm.addEventListener("click", () => {
      if (!isPolicyDraftReady() || isTeamPolicyManaged()) return;
      state.policyEditSeq += 1;
      state.draft.dictionary.splice(idx, 1);
      renderDictionaryList();
    });
    li.append(span, rm);
    ul.appendChild(li);
  });
}

function populatePolicyForm(draft) {
  state.draft = draft;
  setSelectValueSafe("policy-preset", draft.preset || "dev-strict");
  setSelectValueSafe("policy-secret-action", draft.default_secret_action || "BLOCK");
  setSelectValueSafe("policy-pii-action", draft.default_pii_action || "REDACT_REVERSIBLE");
  document.getElementById("policy-ner-seq").value = String((draft.ner && draft.ner.max_seq_len) || 192);
  document.getElementById("policy-ner-enabled").checked = Boolean(draft.ner ? draft.ner.enabled : true);
  document.getElementById("policy-code-awareness").checked = Boolean(draft.ner ? draft.ner.code_awareness : true);
  document.getElementById("policy-private-ips").checked = Boolean(draft.allowlist_private_ips);
  document.getElementById("policy-tech-terms").checked = Boolean(draft.allowlist_tech_terms);
  renderDictionaryList();
  updateTeamPolicyReadOnlyUI();
}

function collectPolicyDraft(validatedSeqLen) {
  const base = state.draft ? structuredClone(state.draft) : {};
  base.preset = document.getElementById("policy-preset").value;
  base.default_secret_action = document.getElementById("policy-secret-action").value;
  base.default_pii_action = document.getElementById("policy-pii-action").value;
  base.ner = Object.assign({}, base.ner || {}, {
    enabled: document.getElementById("policy-ner-enabled").checked,
    code_awareness: document.getElementById("policy-code-awareness").checked,
    max_seq_len: validatedSeqLen
  });
  base.allowlist_private_ips = document.getElementById("policy-private-ips").checked;
  base.allowlist_tech_terms = document.getElementById("policy-tech-terms").checked;
  return base;
}

function renderAuditSummary(summary) {
  state.lastAuditSummary = summary;
  const box = document.getElementById("audit-verify-box");
  if (summary.exists === false) {
    box.textContent = t("audit_not_created");
    return;
  }
  box.textContent = `SHA-256 Chain: OK | Records: ${summary.record_count} | Head: ${summary.head_hash} | Redacted: ${summary.redacted}, Blocked: ${summary.blocked}, Rehydrated: ${summary.rehydrated}, Allowed: ${summary.allowed}`;
}

function renderExportStatus(exportInfo) {
  const bar = document.getElementById("export-result-bar");
  const statusEl = document.getElementById("export-status");
  if (!bar || !statusEl) return;
  if (!exportInfo) {
    bar.classList.add("hidden");
    statusEl.textContent = "";
    return;
  }
  if (exportInfo.written_to_file && exportInfo.saved_path_label) {
    statusEl.textContent = `${t("export_saved_prefix")}${exportInfo.saved_path_label} (${exportInfo.record_count}${t("export_records_suffix")})`;
  } else {
    statusEl.textContent = `${t("export_ready_prefix")}${exportInfo.filename} (${exportInfo.record_count}${t("export_records_suffix")})`;
  }
  bar.classList.remove("hidden");
}

function exportMimeType(format) {
  switch (format) {
    case "html":
      return "text/html;charset=utf-8";
    case "markdown":
      return "text/markdown;charset=utf-8";
    case "json":
      return "application/json;charset=utf-8";
    case "csv":
      return "text/csv;charset=utf-8";
    default:
      return "text/plain;charset=utf-8";
  }
}

function triggerExportDownload(exportInfo) {
  if (!exportInfo) return;
  try {
    const blob = new Blob([exportInfo.content || ""], { type: exportMimeType(exportInfo.format) });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = exportInfo.filename || `localshield-audit.${exportInfo.format || "txt"}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    showError(`Download failed: ${errorText(err)}`);
  }
}

async function refreshAll() {
  const seq = ++state.refreshSeq;
  try {
    const [snapRes, feedRes] = await Promise.all([
      callBackend({ cmd: "get_snapshot" }),
      callBackend({ cmd: "get_activity_feed", limit: 100 })
    ]);
    if (seq !== state.refreshSeq) return;
    if (snapRes.ok) renderSnapshot(snapRes.data);
    else showError(snapRes.error);

    if (feedRes.ok) renderFeed(feedRes.data);
  } catch (err) {
    if (seq === state.refreshSeq) {
      showError(errorText(err));
    }
  }
}

// Coalesces bursts of `localshield://activity` events into at most one active refresh plus one
// trailing refresh, avoiding IPC storms and out-of-order UI overwrites.
async function scheduleRefresh() {
  if (state.refreshInFlight) {
    state.refreshPending = true;
    return;
  }
  state.refreshInFlight = true;
  try {
    do {
      state.refreshPending = false;
      await refreshAll();
    } while (state.refreshPending);
  } finally {
    state.refreshInFlight = false;
  }
}

const POLICY_EDIT_CONTROL_IDS = [
  "policy-preset",
  "policy-secret-action",
  "policy-pii-action",
  "policy-ner-seq",
  "policy-ner-enabled",
  "policy-code-awareness",
  "policy-private-ips",
  "policy-tech-terms",
  "dict-new-term",
  "btn-dict-add",
  "btn-policy-validate",
  "btn-policy-save"
];

function isPolicyDraftReady() {
  const scopeEl = document.getElementById("policy-scope");
  return Boolean(state.draft && scopeEl && state.draftScope === scopeEl.value && !state.draft.managed_by_team_policy);
}

function setPolicyControlsDisabled(disabled) {
  for (const id of POLICY_EDIT_CONTROL_IDS) {
    const el = document.getElementById(id);
    if (el) el.disabled = disabled;
  }
  document.querySelectorAll("#dict-list .dict-remove").forEach((btn) => {
    btn.disabled = disabled;
  });
}

async function loadPolicyScope(preserveFeedback = false) {
  updateProjectScopeAvailability();
  const scope = document.getElementById("policy-scope").value;
  const previousDraftScope = state.draftScope;
  const isSameScopeRefresh = preserveFeedback && previousDraftScope === scope && state.draft !== null;
  const seq = ++state.policyLoadSeq;
  const editSeq = ++state.policyEditSeq;
  if (!isSameScopeRefresh) {
    state.draftScope = null;
  }
  setPolicyControlsDisabled(true);
  let res;
  try {
    res = await callBackend({ cmd: "load_policy_draft", scope });
  } catch (err) {
    res = { ok: false, error: errorText(err) };
  }
  if (seq !== state.policyLoadSeq) return;
  if (editSeq !== state.policyEditSeq) {
    // Same-scope edits arrived while a post-save refresh was pending: keep the user's
    // active draft savable and re-enable controls without overwriting their edits.
    if (isSameScopeRefresh && document.getElementById("policy-scope").value === scope && !isTeamPolicyManaged()) {
      state.draftScope = scope;
      setPolicyControlsDisabled(false);
    }
    return;
  }
  const fb = document.getElementById("policy-feedback");
  if (res.ok) {
    state.draftScope = scope;
    populatePolicyForm(res.data);
    setPolicyControlsDisabled(Boolean(res.data && res.data.managed_by_team_policy));
    if (!preserveFeedback) {
      fb.textContent = "";
    }
  } else {
    state.draftScope = null;
    updateTeamPolicyReadOnlyUI();
    fb.textContent = res.error || "Error loading policy";
  }
}

async function handlePresetChange() {
  const scope = document.getElementById("policy-scope").value;
  if (!state.draft || state.draftScope !== scope || isTeamPolicyManaged()) {
    // No ready editable draft for this scope; ignore stale/premature event.
    return;
  }
  const prevPreset = state.draft.preset || "dev-strict";
  const nextPreset = document.getElementById("policy-preset").value;
  const seqCheck = parseNerMaxSeqLen();
  if (!seqCheck.ok) {
    document.getElementById("policy-preset").value = prevPreset;
    const fb = document.getElementById("policy-feedback");
    if (fb) fb.textContent = `FAIL-CLOSED: ${seqCheck.error}`;
    return;
  }
  const seq = ++state.policyLoadSeq;
  const editSeq = ++state.policyEditSeq;
  const currentDraft = collectPolicyDraft(seqCheck.value);
  // Keep previous preset on the draft sent to backend so it reconciles from the prior preset.
  currentDraft.preset = prevPreset;
  setPolicyControlsDisabled(true);
  let res;
  try {
    res = await callBackend({
      cmd: "apply_policy_preset",
      draft: currentDraft,
      preset: nextPreset
    });
  } catch (err) {
    res = { ok: false, error: errorText(err) };
  }
  if (seq !== state.policyLoadSeq) return;
  if (!isTeamPolicyManaged()) {
    setPolicyControlsDisabled(false);
  }
  if (editSeq !== state.policyEditSeq) return;
  if (res.ok) {
    populatePolicyForm(res.data);
    setPolicyControlsDisabled(Boolean(res.data && res.data.managed_by_team_policy));
  } else {
    document.getElementById("policy-preset").value = prevPreset;
    const fb = document.getElementById("policy-feedback");
    if (fb) fb.textContent = `FAIL-CLOSED: ${res.error || "Error switching preset"}`;
  }
}

async function refreshSetup() {
  try {
    const res = await callBackend({ cmd: "get_integration_report" });
    if (res.ok) renderIntegration(res.data);
    else showError(res.error);
  } catch (err) {
    showError(errorText(err));
  }
}

async function refreshAudit() {
  const box = document.getElementById("audit-verify-box");
  try {
    const res = await callBackend({ cmd: "verify_audit" });
    if (res.ok) renderAuditSummary(res.data);
    else {
      state.lastAuditSummary = null;
      box.textContent = `FAIL-CLOSED: ${res.error}`;
    }
  } catch (err) {
    state.lastAuditSummary = null;
    box.textContent = `FAIL-CLOSED: ${errorText(err)}`;
  }
}

async function loadDesktopSettings() {
  const fb = document.getElementById("settings-feedback");
  try {
    const res = await callBackend({ cmd: "get_desktop_settings" });
    if (res.ok && res.data) {
      document.getElementById("settings-port").value = String(res.data.port || 8080);
      document.getElementById("settings-project-dir").value = res.data.project_dir || "";
    } else if (fb) {
      fb.textContent = `FAIL-CLOSED: ${res.error || "Error loading settings"}`;
    }
  } catch (err) {
    if (fb) fb.textContent = `FAIL-CLOSED: ${errorText(err)}`;
  }
}

async function saveDesktopSettings() {
  const fb = document.getElementById("settings-feedback");
  const saveBtn = document.getElementById("btn-settings-save");
  const portCheck = parseLoopbackPort();
  if (!portCheck.ok) {
    if (fb) fb.textContent = `FAIL-CLOSED: ${portCheck.error}`;
    return;
  }
  const rawProject = document.getElementById("settings-project-dir").value.trim();
  const projectDir = rawProject ? rawProject : null;
  if (saveBtn) saveBtn.disabled = true;
  try {
    const res = await callBackend({
      cmd: "update_desktop_settings",
      port: portCheck.value,
      project_dir: projectDir,
      restart_if_active: true
    });
    if (res.ok && res.data) {
      renderSnapshot(res.data.snapshot);
      if (res.data.settings) {
        document.getElementById("settings-port").value = String(res.data.settings.port);
        document.getElementById("settings-project-dir").value = res.data.settings.project_dir || "";
      }
      if (fb) {
        fb.textContent = res.data.restarted ? t("settings_saved_restarted") : t("settings_saved");
      }
    } else if (fb) {
      fb.textContent = `FAIL-CLOSED: ${res.error || "Error saving settings"}`;
    }
  } catch (err) {
    if (fb) fb.textContent = `FAIL-CLOSED: ${errorText(err)}`;
  } finally {
    if (saveBtn) saveBtn.disabled = false;
  }
}

function activateTab(target) {
  document.querySelectorAll(".tab").forEach((tEl) => {
    const active = tEl.getAttribute("data-tab") === target;
    tEl.classList.toggle("active", active);
    tEl.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".panel").forEach((p) => {
    p.classList.toggle("active", p.id === `panel-${target}`);
  });
}

function addDictionaryTerm() {
  const input = document.getElementById("dict-new-term");
  if (!input) return;
  const term = input.value;
  if (!term || !term.trim() || !isPolicyDraftReady() || isTeamPolicyManaged()) return;
  if (!state.draft.dictionary.includes(term)) {
    state.policyEditSeq += 1;
    state.draft.dictionary.push(term);
    renderDictionaryList();
  }
  input.value = "";
}

function bindEvents() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = btn.getAttribute("data-tab");
      activateTab(target);
      try {
        if (target === "setup") await refreshSetup();
        if (target === "policy" && !state.policySaveInFlight) await loadPolicyScope();
        if (target === "audit") await refreshAudit();
        if (target === "settings") await loadDesktopSettings();
      } catch (err) {
        showError(errorText(err));
      }
    });
  });

  const errorSettingsBtn = document.getElementById("btn-error-settings");
  if (errorSettingsBtn) {
    errorSettingsBtn.addEventListener("click", async () => {
      activateTab("settings");
      await loadDesktopSettings();
      const portInput = document.getElementById("settings-port");
      if (portInput) portInput.focus();
    });
  }

  document.getElementById("btn-lang").addEventListener("click", async () => {
    state.lang = state.lang === "de" ? "en" : "de";
    applyI18n();
    await refreshAll();
  });

  document.getElementById("btn-start").addEventListener("click", async () => {
    try {
      const res = await callBackend({ cmd: "start_proxy" });
      if (res.ok) {
        renderSnapshot(res.data);
      } else {
        await scheduleRefresh();
        showError(res.error, true);
      }
    } catch (err) {
      showError(errorText(err), true);
    }
  });

  document.getElementById("btn-pause").addEventListener("click", async () => {
    try {
      const res = await callBackend({ cmd: "pause_proxy" });
      if (res.ok) renderSnapshot(res.data);
      else {
        await scheduleRefresh();
        showError(res.error);
      }
    } catch (err) {
      showError(errorText(err));
    }
  });

  document.getElementById("btn-reload").addEventListener("click", async () => {
    try {
      const res = await callBackend({ cmd: "reload_proxy" });
      if (res.ok) {
        renderSnapshot(res.data);
      } else {
        await scheduleRefresh();
        showError(res.error);
      }
    } catch (err) {
      showError(errorText(err));
    }
  });

  document.getElementById("btn-ack-blocks").addEventListener("click", async () => {
    try {
      const res = await callBackend({ cmd: "acknowledge_blocks" });
      if (res.ok) renderSnapshot(res.data);
      else showError(res.error);
    } catch (err) {
      showError(errorText(err));
    }
  });

  document.getElementById("btn-refresh-feed").addEventListener("click", () => {
    void scheduleRefresh();
  });
  document.getElementById("btn-run-doctor").addEventListener("click", () => {
    void refreshSetup();
  });

  const posixBtn = document.getElementById("btn-shell-posix");
  const psBtn = document.getElementById("btn-shell-ps");
  if (posixBtn) {
    posixBtn.addEventListener("click", () => {
      state.snippetShell = "posix";
      updateShellSwitchButtons();
      if (state.lastIntegrationReport) renderIntegration(state.lastIntegrationReport);
    });
  }
  if (psBtn) {
    psBtn.addEventListener("click", () => {
      state.snippetShell = "powershell";
      updateShellSwitchButtons();
      if (state.lastIntegrationReport) renderIntegration(state.lastIntegrationReport);
    });
  }

  document.getElementById("policy-scope").addEventListener("change", () => {
    if (state.policySaveInFlight || isTeamPolicyManaged()) return;
    void loadPolicyScope(false);
  });
  document.getElementById("policy-preset").addEventListener("change", () => {
    void handlePresetChange();
  });
  for (const fieldId of [
    "policy-secret-action",
    "policy-pii-action",
    "policy-ner-seq",
    "policy-ner-enabled",
    "policy-code-awareness",
    "policy-private-ips",
    "policy-tech-terms"
  ]) {
    const el = document.getElementById(fieldId);
    if (el) {
      el.addEventListener("change", () => {
        if (!isPolicyDraftReady()) return;
        state.policyEditSeq += 1;
      });
      el.addEventListener("input", () => {
        if (!isPolicyDraftReady()) return;
        state.policyEditSeq += 1;
      });
    }
  }

  document.getElementById("btn-copy-posix").addEventListener("click", (ev) => {
    const text = document.getElementById("combined-posix").textContent;
    void copyTextToClipboard(text, ev.currentTarget);
  });
  document.getElementById("btn-copy-ps").addEventListener("click", (ev) => {
    const text = document.getElementById("combined-ps").textContent;
    void copyTextToClipboard(text, ev.currentTarget);
  });

  document.getElementById("btn-dict-add").addEventListener("click", addDictionaryTerm);
  const dictInput = document.getElementById("dict-new-term");
  if (dictInput) {
    dictInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        addDictionaryTerm();
      }
    });
  }

  document.getElementById("btn-policy-validate").addEventListener("click", async () => {
    const fb = document.getElementById("policy-feedback");
    const scope = document.getElementById("policy-scope").value;
    if (isTeamPolicyManaged()) {
      fb.textContent = t("team_policy_readonly");
      return;
    }
    if (state.draftScope !== scope) {
      fb.textContent = "FAIL-CLOSED: policy scope still loading";
      return;
    }
    const seqCheck = parseNerMaxSeqLen();
    if (!seqCheck.ok) {
      fb.textContent = `FAIL-CLOSED: ${seqCheck.error}`;
      return;
    }
    const reqLoadSeq = state.policyLoadSeq;
    const reqEditSeq = state.policyEditSeq;
    try {
      const res = await callBackend({
        cmd: "validate_policy_draft",
        draft: collectPolicyDraft(seqCheck.value)
      });
      if (reqLoadSeq !== state.policyLoadSeq || reqEditSeq !== state.policyEditSeq) return;
      if (res.ok) {
        const warn = res.data.warnings && res.data.warnings.length ? ` (${res.data.warnings.join("; ")})` : "";
        fb.textContent = `OK — preset=${res.data.effective_preset}, dictionary=${res.data.dictionary_count}${warn}`;
      } else {
        fb.textContent = `FAIL-CLOSED: ${res.error}`;
      }
    } catch (err) {
      if (reqLoadSeq === state.policyLoadSeq && reqEditSeq === state.policyEditSeq) {
        fb.textContent = `FAIL-CLOSED: ${errorText(err)}`;
      }
    }
  });

  document.getElementById("btn-policy-save").addEventListener("click", async () => {
    const fb = document.getElementById("policy-feedback");
    const scope = document.getElementById("policy-scope").value;
    if (state.policySaveInFlight) {
      return;
    }
    if (isTeamPolicyManaged()) {
      fb.textContent = t("team_policy_readonly");
      return;
    }
    if (state.draftScope !== scope) {
      fb.textContent = "FAIL-CLOSED: policy scope still loading";
      return;
    }
    const seqCheck = parseNerMaxSeqLen();
    if (!seqCheck.ok) {
      fb.textContent = `FAIL-CLOSED: ${seqCheck.error}`;
      return;
    }
    state.policySaveInFlight = true;
    const scopeEl = document.getElementById("policy-scope");
    if (scopeEl) scopeEl.disabled = true;
    const saveEditSeq = state.policyEditSeq;
    const saveLoadSeq = state.policyLoadSeq;
    let triggeredReload = false;
    setPolicyControlsDisabled(true);
    try {
      const res = await callBackend({
        cmd: "save_policy_draft",
        scope,
        draft: collectPolicyDraft(seqCheck.value),
        reload_if_active: true
      });
      if (res.ok) {
        renderSnapshot(res.data.snapshot);
        if (
          state.policyEditSeq === saveEditSeq &&
          state.policyLoadSeq === saveLoadSeq &&
          document.getElementById("policy-scope").value === scope
        ) {
          fb.textContent = `Saved (${res.data.saved_scope}, dictionary=${res.data.dictionary_count}, reloaded=${res.data.reloaded})`;
          triggeredReload = true;
          await loadPolicyScope(true);
        }
      } else if (
        state.policyEditSeq === saveEditSeq &&
        state.policyLoadSeq === saveLoadSeq
      ) {
        fb.textContent = `FAIL-CLOSED: ${res.error}`;
      }
    } catch (err) {
      if (
        state.policyEditSeq === saveEditSeq &&
        state.policyLoadSeq === saveLoadSeq
      ) {
        fb.textContent = `FAIL-CLOSED: ${errorText(err)}`;
      }
    } finally {
      state.policySaveInFlight = false;
      if (scopeEl && !isTeamPolicyManaged()) scopeEl.disabled = false;
      if (
        !triggeredReload &&
        !isTeamPolicyManaged() &&
        state.policyLoadSeq === saveLoadSeq &&
        state.draftScope === document.getElementById("policy-scope").value
      ) {
        setPolicyControlsDisabled(false);
      }
    }
  });

  document.getElementById("btn-verify-audit").addEventListener("click", () => {
    void refreshAudit();
  });

  document.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const format = btn.getAttribute("data-export");
      const gate = document.getElementById("export-gate").value || null;
      const action = document.getElementById("export-action").value || null;
      const preview = document.getElementById("export-preview");
      preview.classList.remove("hidden");
      try {
        const res = await callBackend({
          cmd: "export_audit",
          request: {
            format,
            gate,
            action,
            save_to_exports_dir: true
          }
        });
        if (res.ok) {
          const content = res.data.content || `Exported ${res.data.record_count} record(s).`;
          preview.textContent = content;
          state.lastExport = {
            format,
            content,
            filename: res.data.suggested_filename || `localshield-audit.${format}`,
            written_to_file: Boolean(res.data.written_to_file),
            saved_path_label: res.data.saved_path_label || null,
            record_count: res.data.record_count || 0
          };
          renderExportStatus(state.lastExport);
        } else {
          state.lastExport = null;
          renderExportStatus(null);
          preview.textContent = `FAIL-CLOSED: ${res.error}`;
        }
      } catch (err) {
        state.lastExport = null;
        renderExportStatus(null);
        preview.textContent = `FAIL-CLOSED: ${errorText(err)}`;
      }
    });
  });

  const downloadBtn = document.getElementById("btn-export-download");
  if (downloadBtn) {
    downloadBtn.addEventListener("click", () => {
      triggerExportDownload(state.lastExport);
    });
  }
  const exportCopyBtn = document.getElementById("btn-export-copy");
  if (exportCopyBtn) {
    exportCopyBtn.addEventListener("click", () => {
      if (!state.lastExport) return;
      void copyTextToClipboard(state.lastExport.content, exportCopyBtn);
    });
  }

  const settingsSaveBtn = document.getElementById("btn-settings-save");
  if (settingsSaveBtn) {
    settingsSaveBtn.addEventListener("click", () => {
      void saveDesktopSettings();
    });
  }
  const clearProjectBtn = document.getElementById("btn-settings-clear-project");
  if (clearProjectBtn) {
    clearProjectBtn.addEventListener("click", () => {
      const input = document.getElementById("settings-project-dir");
      if (input) input.value = "";
    });
  }
}

window.addEventListener("DOMContentLoaded", async () => {
  applyI18n();
  bindEvents();
  // Register Tauri activity listener BEFORE the initial snapshot refresh so an asynchronous
  // autostart Paused -> Active transition cannot be missed during startup (BS-30), while
  // isolating listener errors so the initial state refresh always runs.
  let listenErr = null;
  if (state.isTauri && window.__TAURI__.event && typeof window.__TAURI__.event.listen === "function") {
    try {
      await window.__TAURI__.event.listen("localshield://activity", () => {
        void scheduleRefresh();
      });
    } catch (err) {
      listenErr = errorText(err);
    }
  }
  try {
    await scheduleRefresh();
  } catch (err) {
    showError(errorText(err));
  }
  if (listenErr && (!state.lastSnapshot || !state.lastSnapshot.last_error)) {
    showError(listenErr);
  }
});
