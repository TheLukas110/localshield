# localshield

## Aufbau

Der Rust-Workspace enthält acht Crates unter `crates/`. `localshield-cli` verbindet die Komponenten im Programm `localshield`. Der Befehl `up` startet den HTTP-Proxy auf IPv4-Loopback und kann einen Agenten als Kindprozess starten. Die CLI richtet dessen Provider-Konfiguration für den lokalen Endpunkt ein.

`localshield-core` definiert die gemeinsamen Typen für Eingaben, Fundstellen, Richtlinienaktionen, Sitzungen und Fehler. `SensitiveString` schützt Klartext durch redigierte Debug-Ausgabe und löscht seinen Inhalt beim Freigeben.

## HTTP

`localshield-proxy` verarbeitet Anthropic Messages, OpenAI Chat Completions und Responses. Die Protokolladapter ordnen Textfelder fünf Eingängen zu.

| Eingang | Beispiele |
| --- | --- |
| Nutzerprompts | Nachrichten mit Rolle `user` |
| Systemkontext | `system`, Entwicklernachrichten, eingebettete Anweisungen |
| Dokumente | Dateitext, Suchergebnisse, Logs |
| Tool-Argumente | `tool_use.input`, `function.arguments` |
| Tool-Ergebnisse | `tool_result`, `function_call_output` |

Der Proxy übergibt die Felder an die gemeinsame Pipeline und sendet den bearbeiteten Request an den konfigurierten Upstream. Fehler und Zeitüberschreitungen in der Prüfung blockieren die Weiterleitung.

## Erkennung und Richtlinien

`localshield-detector` erkennt Secrets und strukturierte personenbezogene Daten mit Mustern, Normalisierung und Prüfziffern. Für Namen, Organisationen und Adressen nutzt die lokale CPU-Inferenz einen WordPiece-Tokenizer und ein quantisiertes ONNX-Modell aus `assets/`. Die Kontextprüfung berücksichtigt Quellcode.

`localshield-vault` koordiniert die Pipeline. Bei überlappenden Funden haben deterministische Treffer Vorrang vor Wörterbuchtreffern und diese vor dem Sprachmodell. Die Richtlinie entscheidet über Freigabe, Blockierung oder reversible und einseitige Ersetzung.

Der Vault verwaltet reversible Zuordnungen pro Sitzung im Arbeitsspeicher. Gleiche Werte erhalten innerhalb der Sitzung denselben Platzhalter im Format `<TYPE_N>`.

## Rückweg

`localshield-streaming` löst registrierte reversible Platzhalter in JSON und Server-Sent Events auf. Bei geteilten Platzhaltern puffert der Rehydrator mögliche Präfixe bis zum nächsten Fragment. Für Tool-Argumente innerhalb von JSON-Strings maskiert er Sonderzeichen auf der passenden Verschachtelungsebene.

## MCP

`localshield-mcp` verarbeitet JSON-RPC über stdio oder HTTP. Der stdio-Wrapper `localshield mcp-wrap` startet einen lokalen Server als Kindprozess. Nur dessen `tools/call.params.arguments` dürfen reversible Werte aus der zugehörigen Sitzung erhalten. Die Pipeline prüft Tool-Ergebnisse vor der Rückgabe. Jeder Kindprozess und jede HTTP-Sitzung besitzt einen eigenen Vault-Bereich.

## Audit und Tests

`localshield-audit` schreibt lokale JSONL-Ereignisse mit Aktions- und Fundmetadaten. Eine SHA-256-Kette verbindet die Einträge. Die CLI prüft die Kette mit `audit verify`.

Die Integrationstests unter `crates/*/tests/` verwenden synthetische Korpora und Protokollbeispiele aus `testdata/`. Lokale Mock-Server prüfen die tatsächlich übertragenen Daten.

## English

The CLI starts the loopback proxy and configures the agent. HTTP adapters and the separate MCP transport share a pipeline for prompts, system context, documents, tool arguments and results. Deterministic detectors, dictionaries and local CPU inference supply findings to the policy engine. Processing failures block forwarding.

The in-memory vault scopes reversible placeholders to a session. The response handler restores registered values in JSON and SSE, buffering partial placeholders and escaping nested tool arguments. Only local MCP child processes may receive restored tool arguments. The audit crate stores metadata in a hash-linked JSONL log.
