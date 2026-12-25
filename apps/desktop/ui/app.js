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
    btn_add: "Hinzufügen",
    btn_validate: "Validieren",
    btn_save_reload: "Speichern & Proxy neu laden",
    btn_verify: "Kette prüfen",
    tab_feed: "Live-Feed",
    tab_setup: "Integrations-Assistent",
    tab_policy: "Policy & Wörterbuch",
    tab_audit: "Compliance & Audit",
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
    setup_combined: "Kombinierte Umgebungskonfiguration (Loopback-only)",
    policy_title: "Policy- & Mandanten-Wörterbuch-Editor",
    policy_desc: "Jeder Entwurf wird vor dem atomaren Speichern (0600) fail-closed validiert. Alle 5 Daten-Tore bleiben stets aktiv.",
    label_scope: "Ebene:",
    label_preset: "Preset",
    label_secret_action: "Standard-Aktion Secrets",
    label_pii_action: "Standard-Aktion PII",
    label_ner_seq: "NER Max-Token-Fenster (16–1024)",
    toggle_ner: "Stufe-2 CPU-ONNX-NER aktivieren",
    toggle_code: "Code-Awareness-Filter aktivieren",
    toggle_ips: "Private/Loopback-IPs (RFC 1918) erlauben",
    toggle_tech: "Entwickler-Technikbegriffe (NER-Allowlist) erlauben",
    dict_title: "Mandanten- & Projekt-Wörterbuch (<KUNDE_N>)",
    dict_desc: "Exakte, groß-/kleinschreibungssensitive Begriffe (z. B. Firmennamen, Projektnamen, Codenamen), die auf allen 5 Toren deterministisch geschützt werden.",
    audit_title: "Compliance-Quittungen & SHA-256-Kettenprüfung",
    audit_desc: "Vor jedem Export wird die vollständige kryptografische SHA-256-Hash-Kette lokal verifiziert (Fail-Closed bei Manipulation).",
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
    btn_add: "Add",
    btn_validate: "Validate",
    btn_save_reload: "Save & Reload Proxy",
    btn_verify: "Verify Chain",
    tab_feed: "Live Feed",
    tab_setup: "Setup Assistant",
    tab_policy: "Policy & Dictionary",
    tab_audit: "Compliance & Audit",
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
    setup_combined: "Combined Environment Configuration (Loopback-only)",
    policy_title: "Policy & Tenant Dictionary Editor",
    policy_desc: "Every draft is fail-closed validated before atomic save (0600). All 5 data gates remain enforced.",
    label_scope: "Scope:",
    label_preset: "Preset",
    label_secret_action: "Default Secret Action",
    label_pii_action: "Default PII Action",
    label_ner_seq: "NER Max Token Window (16–1024)",
    toggle_ner: "Enable Stage 2 CPU ONNX NER",
    toggle_code: "Enable Code-Awareness Filter",
    toggle_ips: "Allowlist Private/Loopback IPs (RFC 1918)",
    toggle_tech: "Allowlist Developer Tech Terms (NER)",
    dict_title: "Tenant & Project Dictionary (<KUNDE_N>)",
    dict_desc: "Exact, case-sensitive UTF-8 literals (company names, project codenames) deterministically protected across all 5 gates.",
    audit_title: "Compliance Receipts & SHA-256 Chain Verification",
    audit_desc: "The complete cryptographic SHA-256 hash chain is verified locally before every export (fail-closed on tampering).",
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

const state = {
  lang: "de",
  draft: null,
  draftScope: null,
  policyLoadSeq: 0,
  refreshSeq: 0,
  refreshInFlight: false,
  refreshPending: false,
  isTauri: Boolean(window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === "function")
};

function t(key) {
  return (I18N[state.lang] && I18N[state.lang][key]) || key;
}

function applyI18n() {
  document.documentElement.lang = state.lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.getAttribute("data-i18n"));
  });
  document.getElementById("btn-lang").textContent = state.lang === "de" ? "EN" : "DE";
  if (!state.isTauri) {
    const banner = document.getElementById("preview-banner");
    banner.textContent = t("preview_notice");
    banner.classList.remove("hidden");
  }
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

// Offline static preview mock when opened directly in a browser without Tauri runtime.
const previewState = {
  status: "paused",
  port: 8080,
  preset: "dev-strict",
  ner_enabled: true,
  unacknowledged_blocks: 0,
  counters: { allowed: 0, redacted: 0, blocked: 0, rehydrated: 0, findings: 0 },
  draft: {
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
    min_ner_confidence_bp: null
  }
};

function offlinePreviewDispatch(cmd) {
  const snap = () => ({
    status: previewState.status,
    bind_addr: previewState.status === "paused" ? null : "http://127.0.0.1:8080",
    port: previewState.port,
    preset: previewState.preset,
    ner_enabled: previewState.ner_enabled,
    counters: previewState.counters,
    unacknowledged_blocks: previewState.unacknowledged_blocks,
    last_error: null,
    audit_log_label: "~/.local/share/localshield/audit.jsonl"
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
    case "get_integration_report":
      return {
        ok: true,
        data: {
          ok: true,
          port: 8080,
          loopback_url: "http://127.0.0.1:8080",
          clients: [
            {
              client: "claude_code",
              display_name: "Claude Code",
              status: "warn",
              summary: "Preview mode",
              env_var: "ANTHROPIC_BASE_URL",
              expected_url: "http://127.0.0.1:8080",
              posix_snippet: 'export ANTHROPIC_BASE_URL="http://127.0.0.1:8080"\nexport NO_PROXY="127.0.0.1,localhost"',
              powershell_snippet: '$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8080"\n$env:NO_PROXY = "127.0.0.1,localhost"',
              notes: "Protects /v1/messages including system prompts and CLAUDE.md."
            },
            {
              client: "open_ai_codex",
              display_name: "OpenAI Codex",
              status: "warn",
              summary: "Preview mode",
              env_var: "OPENAI_BASE_URL",
              expected_url: "http://127.0.0.1:8080/v1",
              posix_snippet: 'export OPENAI_BASE_URL="http://127.0.0.1:8080/v1"\nexport NO_PROXY="127.0.0.1,localhost"',
              powershell_snippet: '$env:OPENAI_BASE_URL = "http://127.0.0.1:8080/v1"\n$env:NO_PROXY = "127.0.0.1,localhost"',
              notes: "Protects /v1/responses and /v1/chat/completions."
            },
            {
              client: "cursor",
              display_name: "Cursor",
              status: "warn",
              summary: "Preview mode",
              env_var: "OPENAI_BASE_URL",
              expected_url: "http://127.0.0.1:8080/v1",
              posix_snippet: 'export OPENAI_BASE_URL="http://127.0.0.1:8080/v1"\nexport NO_PROXY="127.0.0.1,localhost"',
              powershell_snippet: '$env:OPENAI_BASE_URL = "http://127.0.0.1:8080/v1"\n$env:NO_PROXY = "127.0.0.1,localhost"',
              notes: "Cursor Settings -> Models -> Override OpenAI Base URL."
            }
          ],
          doctor: { ok: true, checks: [], setup_hints: [] },
          combined_posix_script: 'export ANTHROPIC_BASE_URL="http://127.0.0.1:8080"\nexport OPENAI_BASE_URL="http://127.0.0.1:8080/v1"\nexport NO_PROXY="127.0.0.1,localhost"\n',
          combined_powershell_script: '$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8080"\n$env:OPENAI_BASE_URL = "http://127.0.0.1:8080/v1"\n$env:NO_PROXY = "127.0.0.1,localhost"\n'
        }
      };
    case "load_policy_draft":
      return { ok: true, data: structuredClone(previewState.draft) };
    case "validate_policy_draft":
      return { ok: true, data: { valid: true, effective_preset: cmd.draft.preset, dictionary_count: cmd.draft.dictionary.length, ner_enabled: cmd.draft.ner.enabled, warnings: [] } };
    case "save_policy_draft":
      previewState.draft = structuredClone(cmd.draft);
      previewState.preset = cmd.draft.preset;
      return { ok: true, data: { saved_scope: cmd.scope, dictionary_count: cmd.draft.dictionary.length, reloaded: false, snapshot: snap() } };
    case "verify_audit":
      return { ok: true, data: { ok: true, record_count: 0, head_hash: "0".repeat(64), redacted: 0, blocked: 0, rehydrated: 0, allowed: 0 } };
    case "export_audit":
      return { ok: true, data: { format: cmd.request.format, record_count: 0, total_verified_records: 0, head_hash: "0".repeat(64), written_to_file: false, content: "# Offline Preview — no live audit records\n" } };
    default:
      return { ok: false, error: "Unsupported preview command" };
  }
}

function showError(msg) {
  const el = document.getElementById("error-banner");
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.textContent = msg;
  el.classList.remove("hidden");
}

function renderSnapshot(snap) {
  const status = snap.status || "paused";
  document.getElementById("traffic-dot").setAttribute("data-status", status);
  const pill = document.getElementById("status-pill");
  pill.setAttribute("data-status", status);
  pill.textContent = t(`status_${status}`);

  const bindEl = document.getElementById("bind-badge");
  bindEl.textContent = snap.bind_addr || `127.0.0.1:${snap.port} (${t("status_paused")})`;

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

  showError(snap.last_error || "");
}

function renderFeed(events) {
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

function renderIntegration(report) {
  const grid = document.getElementById("client-grid");
  grid.textContent = "";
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

    const snippet = document.createElement("pre");
    snippet.className = "code-box";
    snippet.textContent = client.posix_snippet;

    const notes = document.createElement("p");
    notes.className = "muted";
    notes.textContent = client.notes;

    card.append(head, summary, snippet, notes);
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

function renderDictionaryList() {
  const ul = document.getElementById("dict-list");
  ul.textContent = "";
  const terms = (state.draft && state.draft.dictionary) || [];
  terms.forEach((term, idx) => {
    const li = document.createElement("li");
    li.className = "chip";
    const span = document.createElement("span");
    span.textContent = term;
    const rm = document.createElement("button");
    rm.type = "button";
    rm.textContent = "×";
    rm.setAttribute("aria-label", "Remove");
    rm.addEventListener("click", () => {
      state.draft.dictionary.splice(idx, 1);
      renderDictionaryList();
    });
    li.append(span, rm);
    ul.appendChild(li);
  });
}

function populatePolicyForm(draft) {
  state.draft = draft;
  document.getElementById("policy-preset").value = draft.preset || "dev-strict";
  document.getElementById("policy-secret-action").value = draft.default_secret_action || "BLOCK";
  document.getElementById("policy-pii-action").value = draft.default_pii_action || "REDACT_REVERSIBLE";
  document.getElementById("policy-ner-seq").value = String((draft.ner && draft.ner.max_seq_len) || 192);
  document.getElementById("policy-ner-enabled").checked = Boolean(draft.ner ? draft.ner.enabled : true);
  document.getElementById("policy-code-awareness").checked = Boolean(draft.ner ? draft.ner.code_awareness : true);
  document.getElementById("policy-private-ips").checked = Boolean(draft.allowlist_private_ips);
  document.getElementById("policy-tech-terms").checked = Boolean(draft.allowlist_tech_terms);
  renderDictionaryList();
}

function collectPolicyDraft() {
  const base = state.draft ? structuredClone(state.draft) : {};
  base.preset = document.getElementById("policy-preset").value;
  base.default_secret_action = document.getElementById("policy-secret-action").value;
  base.default_pii_action = document.getElementById("policy-pii-action").value;
  base.ner = Object.assign({}, base.ner || {}, {
    enabled: document.getElementById("policy-ner-enabled").checked,
    code_awareness: document.getElementById("policy-code-awareness").checked,
    max_seq_len: Number(document.getElementById("policy-ner-seq").value) || 192
  });
  base.allowlist_private_ips = document.getElementById("policy-private-ips").checked;
  base.allowlist_tech_terms = document.getElementById("policy-tech-terms").checked;
  return base;
}

function renderAuditSummary(summary) {
  const box = document.getElementById("audit-verify-box");
  box.textContent = `SHA-256 Chain: OK | Records: ${summary.record_count} | Head: ${summary.head_hash} | Redacted: ${summary.redacted}, Blocked: ${summary.blocked}, Rehydrated: ${summary.rehydrated}, Allowed: ${summary.allowed}`;
}

async function refreshAll() {
  const seq = ++state.refreshSeq;
  const [snapRes, feedRes] = await Promise.all([
    callBackend({ cmd: "get_snapshot" }),
    callBackend({ cmd: "get_activity_feed", limit: 100 })
  ]);
  if (seq !== state.refreshSeq) return;
  if (snapRes.ok) renderSnapshot(snapRes.data);
  else showError(snapRes.error);

  if (feedRes.ok) renderFeed(feedRes.data);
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

async function loadPolicyScope() {
  const scope = document.getElementById("policy-scope").value;
  const seq = ++state.policyLoadSeq;
  state.draftScope = null;
  const res = await callBackend({ cmd: "load_policy_draft", scope });
  if (seq !== state.policyLoadSeq) return;
  const fb = document.getElementById("policy-feedback");
  if (res.ok) {
    state.draftScope = scope;
    populatePolicyForm(res.data);
    fb.textContent = "";
  } else {
    fb.textContent = res.error || "Error loading policy";
  }
}

async function refreshSetup() {
  const res = await callBackend({ cmd: "get_integration_report" });
  if (res.ok) renderIntegration(res.data);
  else showError(res.error);
}

async function refreshAudit() {
  const res = await callBackend({ cmd: "verify_audit" });
  const box = document.getElementById("audit-verify-box");
  if (res.ok) renderAuditSummary(res.data);
  else box.textContent = `FAIL-CLOSED: ${res.error}`;
}

function bindEvents() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab").forEach((tEl) => {
        const active = tEl === btn;
        tEl.classList.toggle("active", active);
        tEl.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".panel").forEach((p) => {
        p.classList.toggle("active", p.id === `panel-${target}`);
      });
      if (target === "setup") await refreshSetup();
      if (target === "policy") await loadPolicyScope();
      if (target === "audit") await refreshAudit();
    });
  });

  document.getElementById("btn-lang").addEventListener("click", async () => {
    state.lang = state.lang === "de" ? "en" : "de";
    applyI18n();
    await refreshAll();
  });

  document.getElementById("btn-start").addEventListener("click", async () => {
    const res = await callBackend({ cmd: "start_proxy" });
    if (res.ok) {
      renderSnapshot(res.data);
    } else {
      await scheduleRefresh();
      showError(res.error);
    }
  });

  document.getElementById("btn-pause").addEventListener("click", async () => {
    const res = await callBackend({ cmd: "pause_proxy" });
    if (res.ok) renderSnapshot(res.data);
    else {
      await scheduleRefresh();
      showError(res.error);
    }
  });

  document.getElementById("btn-reload").addEventListener("click", async () => {
    const res = await callBackend({ cmd: "reload_proxy" });
    if (res.ok) {
      renderSnapshot(res.data);
    } else {
      await scheduleRefresh();
      showError(res.error);
    }
  });

  document.getElementById("btn-ack-blocks").addEventListener("click", async () => {
    const res = await callBackend({ cmd: "acknowledge_blocks" });
    if (res.ok) renderSnapshot(res.data);
  });

  document.getElementById("btn-refresh-feed").addEventListener("click", scheduleRefresh);
  document.getElementById("btn-run-doctor").addEventListener("click", refreshSetup);
  document.getElementById("policy-scope").addEventListener("change", loadPolicyScope);

  document.getElementById("btn-copy-posix").addEventListener("click", () => {
    const text = document.getElementById("combined-posix").textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(text);
  });
  document.getElementById("btn-copy-ps").addEventListener("click", () => {
    const text = document.getElementById("combined-ps").textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(text);
  });

  document.getElementById("btn-dict-add").addEventListener("click", () => {
    const input = document.getElementById("dict-new-term");
    const term = input.value;
    if (!term || !term.trim() || !state.draft) return;
    if (!state.draft.dictionary.includes(term)) {
      state.draft.dictionary.push(term);
      renderDictionaryList();
    }
    input.value = "";
  });

  document.getElementById("btn-policy-validate").addEventListener("click", async () => {
    const fb = document.getElementById("policy-feedback");
    const res = await callBackend({ cmd: "validate_policy_draft", draft: collectPolicyDraft() });
    if (res.ok) {
      const warn = res.data.warnings && res.data.warnings.length ? ` (${res.data.warnings.join("; ")})` : "";
      fb.textContent = `OK — preset=${res.data.effective_preset}, dictionary=${res.data.dictionary_count}${warn}`;
    } else {
      fb.textContent = `FAIL-CLOSED: ${res.error}`;
    }
  });

  document.getElementById("btn-policy-save").addEventListener("click", async () => {
    const fb = document.getElementById("policy-feedback");
    const scope = document.getElementById("policy-scope").value;
    if (state.draftScope !== scope) {
      fb.textContent = "FAIL-CLOSED: policy scope still loading";
      return;
    }
    const res = await callBackend({
      cmd: "save_policy_draft",
      scope,
      draft: collectPolicyDraft(),
      reload_if_active: true
    });
    if (res.ok) {
      renderSnapshot(res.data.snapshot);
      fb.textContent = `Saved (${res.data.saved_scope}, dictionary=${res.data.dictionary_count}, reloaded=${res.data.reloaded})`;
    } else {
      fb.textContent = `FAIL-CLOSED: ${res.error}`;
    }
  });

  document.getElementById("btn-verify-audit").addEventListener("click", refreshAudit);

  document.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const format = btn.getAttribute("data-export");
      const gate = document.getElementById("export-gate").value || null;
      const action = document.getElementById("export-action").value || null;
      const res = await callBackend({
        cmd: "export_audit",
        request: { format, gate, action }
      });
      const preview = document.getElementById("export-preview");
      preview.classList.remove("hidden");
      if (res.ok) {
        preview.textContent = res.data.content || `Exported ${res.data.record_count} record(s).`;
      } else {
        preview.textContent = `FAIL-CLOSED: ${res.error}`;
      }
    });
  });
}

window.addEventListener("DOMContentLoaded", async () => {
  applyI18n();
  bindEvents();
  await scheduleRefresh();
  if (state.isTauri && window.__TAURI__.event && typeof window.__TAURI__.event.listen === "function") {
    await window.__TAURI__.event.listen("localshield://activity", () => {
      void scheduleRefresh();
    });
  }
});
