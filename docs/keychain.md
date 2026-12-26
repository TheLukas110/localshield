# OS-Keychain-Integration mit localshield / OS Keychain Integration with localshield

## Deutsch

Mit der OS-Keychain-Integration (**P4.2**) injiziert `localshield` Upstream-LLM-API-Keys
und MCP-Credentials zur Laufzeit direkt aus dem Betriebssystem-Schlüsselbund — **ohne
Klartext-Secrets in `.env`-Dateien, Shell-Profilen oder MCP-JSON-Konfigurationen**.

### Unterstützte Betriebssystem-Backends
- **macOS:** macOS Keychain (`/usr/bin/security`, Übergabe von Secrets ausschließlich per `stdin` mit `-X <hex>`, niemals in `argv`)
- **Linux:** freedesktop.org Secret Service (`secret-tool` / GNOME Keyring, KDE Wallet, KeePassXC; Übergabe per `stdin`)
- **Windows:** Windows Credential Manager (`Advapi32.dll` `CRED_TYPE_GENERIC` via PowerShell-`stdin`, niemals in `argv` oder Umgebungsvariablen)

### Credentials im OS-Keychain verwalten
Secrets werden **niemals** als CLI-Argument akzeptiert, sondern ausschließlich über `stdin` eingelesen und niemals im Klartext ausgegeben:

```sh
# Backend-Status prüfen (nicht-interaktiv)
localshield keychain backend

# Anthropic- und OpenAI-API-Keys speichern (per stdin)
printf '%s' "$SYNTH_ANTHROPIC_KEY" | localshield keychain set anthropic-api-key
printf '%s' "$SYNTH_OPENAI_KEY"    | localshield keychain set openai-api-key

# MCP-Credential speichern
printf '%s' "$SYNTH_MCP_TOKEN"     | localshield keychain set mcp-github-token

# Vorhandensein ohne Klartextausgabe prüfen
localshield keychain status anthropic-api-key

# Eintrag entfernen
localshield keychain delete mcp-github-token
```

Optional lässt sich der Service-Namespace über `--service <SVC>` (Standard: `localshield`) oder per URI `keychain://<service>/<account>` angeben.

### HTTP-Proxy mit Keychain-Injektion starten
Coding-Agents erhalten lediglich einen Platzhalterwert (z. B. `ANTHROPIC_API_KEY=localshield-keychain`); der Proxy entfernt den Client-Header und injiziert den echten Key just-in-time aus dem OS-Keychain:

```sh
localshield start \
  --anthropic-keychain anthropic-api-key \
  --openai-keychain openai-api-key
```

### MCP-Proxy mit Keychain-Injektion starten

**Lokaler `stdio`-MCP-Server (`mcp-wrap`):**
Injiziert ausgewählte Secrets gezielt in die Umgebung des Kindprozesses (geschützte Loader-/Systemvariablen wie `PATH`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `HTTP_PROXY` werden fail-closed abgewiesen):

```sh
localshield mcp-wrap \
  --keychain-env GITHUB_TOKEN=mcp-github-token \
  -- my-mcp-server
```

**Remote Streamable-HTTP-MCP-Server (`mcp-proxy`):**
Injiziert `Authorization: Bearer <secret>` (Standard), rohes `Authorization: <secret>` (`--upstream-auth-raw`) oder einen benutzerdefinierten Header (`--upstream-auth-header x-api-key`):

```sh
localshield mcp-proxy \
  --upstream https://mcp.example/mcp \
  --upstream-auth-keychain mcp-remote-token
```

### Sicherheits- & Fail-Closed-Garantien
- **Strikt Fail-Closed:** Fehlt ein konfigurierter Eintrag, ist der Schlüsselbund gesperrt, fehlt der OS-Daemon oder läuft ein Timeout ab, startet der Proxy nicht bzw. antwortet mit HTTP `503` (0 Requests an den Upstream, kein Kindprozess gestartet).
- **Zero Plaintext:** Secrets werden in `SensitiveString` / zeroizing Puffern gehalten, nach kurzem TTL (60 s) bzw. beim Beenden genullt und erscheinen weder in Logs noch im Audit-Log oder `doctor`-Report.
- **Rechtlicher Hinweis (§1.3):** Die OS-Keychain-Integration ist eine technische Schutzmaßnahme nach Art. 25/32 DSGVO gegen Klartext-Secrets auf der Festplatte; sie ersetzt keinen Auftragsverarbeitungsvertrag (AVV) mit dem Cloud-Anbieter.

---

## English

With OS keychain integration (**P4.2**), `localshield` injects upstream LLM API keys and
MCP credentials directly from the operating system credential store at runtime — **without
plaintext secrets in `.env` files, shell profiles, or MCP JSON configs**.

### Supported OS Backends
- **macOS:** macOS Keychain (`/usr/bin/security`, secrets passed exclusively via `stdin` using `-X <hex>`, never in `argv`)
- **Linux:** freedesktop.org Secret Service (`secret-tool` / GNOME Keyring, KDE Wallet, KeePassXC; secrets passed via `stdin`)
- **Windows:** Windows Credential Manager (`Advapi32.dll` `CRED_TYPE_GENERIC` via PowerShell `stdin`, never in `argv` or environment variables)

### Managing Credentials
Secrets are **never** accepted on CLI `argv`; they are read exclusively from `stdin` and never printed in plaintext:

```sh
localshield keychain backend
printf '%s' "$SYNTH_ANTHROPIC_KEY" | localshield keychain set anthropic-api-key
localshield keychain status anthropic-api-key
localshield keychain delete anthropic-api-key
```

### HTTP Proxy & MCP Integration
- **HTTP Proxy (`localshield start`):** `--anthropic-keychain <REF>` (injects `x-api-key`) and `--openai-keychain <REF>` (injects `Authorization: Bearer <key>`), stripping any client dummy key.
- **Local `stdio` MCP (`localshield mcp-wrap`):** repeatable `--keychain-env <VAR>=<REF>` injects credentials strictly into the child process environment (protected loader/proxy variables such as `PATH`, `LD_*`, `DYLD_*`, `HTTP_PROXY` are rejected fail-closed).
- **Remote HTTP MCP (`localshield mcp-proxy`):** `--upstream-auth-keychain <REF>` with optional `--upstream-auth-header <NAME>` or `--upstream-auth-raw`.

### Security & Fail-Closed Guarantees
- **Strict Fail-Closed:** Missing entries, locked keychains, missing daemons, invalid header characters, or timeouts block startup (exit 2) or fail requests with HTTP `503` — **0 bytes forwarded upstream, 0 child processes spawned**.
- **Zero Plaintext:** Secrets live in zeroizing `SensitiveString` buffers, use a bounded 60 s zeroizing TTL cache (never serving stale secrets on refresh errors), and never appear in logs, audit receipts, or `doctor` output.
