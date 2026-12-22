# MCP mit localshield / MCP with localshield

## Deutsch

Für einen **vertrauenswürdigen lokalen Server** startet der Agent den Wrapper
als MCP-Server. Ersetze `my-mcp-server` durch das ausführbare Programm und hänge
dessen Argumente nach `--` an.

```sh
localshield mcp-wrap --audit-log ./mcp-local.jsonl -- my-mcp-server
```

Der Wrapper reserviert stdout für JSON-RPC und verwirft stderr des Kindes.
Er prüft die Argumente vor dem Aufruf. Nur in `tools/call.params.arguments`
darf das lokale Programm reversible Werte aus dieser Sitzung erhalten.
Die Antworten werden vor der Rückgabe geprüft. Ein separates
`localshield start` hat einen eigenen RAM-Vault. Platzhalter tragen keine
Herkunftskennung. Mische deshalb keine Platzhalter aus verschiedenen Sitzungen.

Für einen **Remote-Server** starte einen eigenen Proxy pro Vertrauensbereich
und verbinde den Agenten per Streamable HTTP mit `http://127.0.0.1:8081/mcp`.
Die Beispieladresse muss durch den tatsächlichen HTTPS-Endpunkt ersetzt werden.

```sh
localshield mcp-proxy --port 8081 --upstream https://mcp.example/mcp --audit-log ./mcp-remote.jsonl
```

Der Proxy reicht den Authorization-Header an das feste Ziel weiter.
Er schwärzt ausgehende Argumente und löst keine Platzhalter für Remote-Tools auf.
Nach der Initialisierung verwendet der Client die vom Proxy gelieferte
Sitzungs-ID. Anfragen ohne Initialisierung teilen sich den zustandslosen
Kontext der Instanz. Der Proxy akzeptiert HTTP als Ziel nur auf `127.0.0.1`.

Beide Modi sortieren `tools/list` je Seite nach Namen. Nicht prüfbare binäre
Inhalte werden blockiert. Die Grenzen liegen bei 8 MiB je JSON-Nachricht und
4 MiB je SSE-Eingangsframe. Ein Fehler im laufenden Stream bricht die Übertragung
ab. Ohne `--audit-log` entsteht eine eigene Datei pro Prozess im Audit-Verzeichnis.
Verwende für parallele Prozesse verschiedene Dateien.

## English

For a **trusted local server**, configure the agent to launch the first command
above. Replace `my-mcp-server` with the executable and put its arguments after
`--`. The wrapper reserves stdout for JSON-RPC and discards child stderr. It
scans arguments and restores reversible values only inside local
`tools/call.params.arguments`. Results are inspected before delivery.
A separate `localshield start` has its own in-memory vault. Placeholders carry
no source identifier, so keep sessions separate.

For a **remote server**, run the second command with the actual HTTPS endpoint.
Use one proxy per trust boundary. Connect the agent to
`http://127.0.0.1:8081/mcp` over Streamable HTTP. The proxy forwards the
Authorization header to the fixed destination, redacts outbound arguments and
never restores placeholders for remote tools. Use the session ID returned by
the proxy after initialization. Requests without initialization share the
instance's stateless context. Plain HTTP upstreams are restricted to `127.0.0.1`.

Both modes sort each `tools/list` page by name and block unsupported binary
content. Limits are 8 MiB per JSON message and 4 MiB per incoming SSE frame.
A stream failure terminates the transfer. Each process defaults to a separate
file in the audit directory. Use distinct `--audit-log` paths for concurrent processes.
