# CPU-Messungen / CPU benchmarks

## Deutsch

Gemessen wurde die lokale Bearbeitung mit Linux, Intel Core i5-7300U, Rust 1.100.1 und Release-Profil. Der HTTP-Test sendet einen echten Request über Loopback an `Proxy::new` und liest die vollständige Antwort des lokalen Mock-Servers. Die Messung der gesamten Sitzung umfasst den Start des Testprozesses, das Laden des Modells und alle 22 Anfragen. Die einzelnen HTTP-Zeiten beginnen erst beim Senden. Alle Antworten kommen vom Mock-Server. Die CPU war auch für andere Prozesse verfügbar. Der Faktor hängt vom Inhalt und der Systemlast ab.

Der erste Request (112.733 Byte) enthält sechs synthetische Rust-Dateien und eine zu redigierende E-Mail. Jede der 21 Folgeanfragen erweitert den Verlauf um eine Antwort und eine neue Frage. Die generierten Dateien enthalten je 256 Funktionen ohne Kommentare oder String-Literale. Für die Messung der Stufen 1 und 2 wird der Dateitext entweder je Durchlauf verändert oder wiederverwendet. Der Test mit 8.000 E-Mail-Adressen variiert die Eingabe und kontrolliert die Anzahl der Audit-Einträge sowie die Schwärzung. Der bestehende P1.6-Test verwendet wiederkehrende DACH-Daten und prüft beim Streaming die wiederhergestellten Werte.

P1.6 und die Folgeanfragen messen überwiegend wiederkehrende Eingaben. Die Tabelle zeigt den Median aus drei Durchläufen je Version. Bei mehreren Stichproben pro Durchlauf wurde zuerst deren Median bzw. für die P95-Zeile das 95. Perzentil gebildet. Die Gesamtsitzung wurde separat gemessen. Die Reihenfolge war Basis/Branch, Branch/Basis und Basis/Branch. Die Messungen liefen nacheinander. Faktoren über 50 gelten nur für die jeweiligen Zeilen.

| Messung / Workload | f342280 (ms) | Speed-optimierung (ms) | Faktor / Speedup |
|---|---:|---:|---:|
| 22 HTTP turns incl. test process and model startup | 16608.868 | 152.848 | 108.7× |
| HTTP initial, 112733 B | 593.587 | 16.725 | 35.5× |
| HTTP follow-up, n=21 | 626.578 | 3.398 | 184.4× |
| HTTP follow-up, P95 | 698.645 | 4.631 | 150.9× |
| Stage 1, new Rust file | 0.840 | 0.770 | 1.1× |
| Stage 1, repeated Rust file | 0.821 | 0.087 | 9.4× |
| NER, new Rust file | 92.229 | 0.281 | 328.2× |
| NER, repeated Rust file | 90.321 | 0.085 | 1062.6× |
| Overlap resolution, 8000 sorted disjoint spans | 42.949 | 0.012 | 3579.1× |
| Stage 1 + policy + vault, 8000 emails | 324.391 | 22.479 | 14.4× |
| P1.6 Stage 1, 52026 B DACH + log | 3.275 | 0.337 | 9.7× |
| P1.6 Stage 1 + policy + vault, 51612 B | 4.124 | 0.791 | 5.2× |
| P1.6 Stage 1 + policy + vault, invoice | 0.038 | 0.007 | 5.4× |
| P1.6 HTTP + SSE, `/v1/messages` | 101.644 | 0.816 | 124.6× |
| P1.6 HTTP + SSE, `/v1/responses` | 80.725 | 0.713 | 113.2× |

Einzelmessungen der Sitzung in ms / Individual session timings in ms

| Lauf / Run | f342280 | Speed-optimierung |
|---|---:|---:|
| 1 | 15050.730 | 152.848 |
| 2 | 22122.224 | 149.339 |
| 3 | 16608.868 | 183.884 |

## English

The measurements cover local CPU processing on Linux with an Intel Core i5-7300U, Rust 1.100.1 and the release profile. The HTTP test measures a full loopback round trip through `Proxy::new` to a mock upstream, including reading the response. The full session includes test process startup, model loading and all 22 requests. Individual HTTP timings start at send time. All replies come from the mock server. Results depend on input and system load. Other processes shared this machine.

The first request (112,733 bytes) contains six synthetic Rust files and an email that must be redacted. Each of the 21 follow-ups adds a reply and a new question. Each generated file contains 256 functions without comments or string literals. The detector tests use either a different file on every iteration or the same file. The 8,000-email fixture changes on every iteration and checks redaction and audit counts. The existing P1.6 benchmark repeats DACH fixtures and checks rehydration in streaming responses.

P1.6 and follow-up requests measure mostly repeated inputs. The table reports the median of three runs per version, using the median within each run for repeated samples (95th percentile for the P95 row). Full sessions were timed separately. Versions were run sequentially in the order baseline/branch, branch/baseline and baseline/branch. Speedups above 50× apply only to the corresponding rows.

## Änderungen / Changes

Für sortierte, überschneidungsfreie Treffer genügt ein linearer Durchlauf. Bei Überschneidungen findet ein geordneter Index den relevanten Nachbarn. Die Prioritäten und die Behandlung nur teilweise abgedeckter geschützter Werte bleiben erhalten. Für große Audit-Listen gibt es einen separaten Index, der die Reihenfolge der Einträge bewahrt. Der Proxy setzt `TCP_NODELAY` für eingehende Loopback-Verbindungen, damit kleine Streaming-Antworten direkt gesendet werden können.

Sorted, disjoint findings take one linear pass. An ordered index locates the relevant neighbor for overlapping spans. Priorities and the handling of partial coverage for protected values are preserved. A separate index for large audit lists maintains insertion order. The proxy requests `TCP_NODELAY` on incoming loopback connections to send small streaming responses promptly.

## Grenzen / Limits

- Je Detektor bleiben höchstens 2.048 Felder und 4.096 Treffer im RAM. Gespeichert werden SHA-256, Tor, Inhaltshinweis und Treffer-Metadaten. Klartextwerte werden aus der aktuellen Eingabe rekonstruiert. Nicht exakt rekonstruierbare Werte, mehr als 1.024 Treffer im Feld und kontextabhängige Skalare führen zum erneuten Scan. Policy, Vault und Audit werden weiter pro Anfrage ausgeführt.
- Each detector retains at most 2,048 fields and 4,096 findings in memory. Entries consist of a SHA-256 digest, gate, content hint and finding metadata. Values are reconstructed from the current input. Fields with unsupported normalization, more than 1,024 findings or scalar context are rescanned. Policy, vault and audit work still runs per request.
- Der NER-Cache und die Syntaxprüfung gelten für das verifizierte mitgelieferte Modell mit aktivierter Code-Erkennung. Nur lückenlos als Syntax klassifizierte Bereiche können die Modellberechnung auslassen. Kommentare, Strings und strukturierte Kontaktdaten behalten ihre regulären Prüfungen.
- NER caching and syntax pruning apply to the verified bundled model with code awareness enabled. Only intervals fully classified as syntax can use the new inference shortcut. Comments, strings and structured contact data retain their normal checks.

## Reproduktion / Reproduction

Auf beiden Ständen dieselbe Testdatei verwenden. Für die Basis nur `crates/localshield-proxy/tests/throughput.rs` aus dem Branch in einen separaten Checkout von `f342280` kopieren. Alle Abhängigkeiten müssen bereits lokal vorliegen.

Use the same test file for both revisions. For the baseline, copy only the test file from the branch into a separate checkout of `f342280`. Dependencies must be available offline.

```sh
cargo test --release --locked --offline -p localshield-proxy --test throughput -- --ignored --nocapture --test-threads=1
cargo test --release --locked --offline -p localshield-cli --test empirical_benchmark -- benchmark_latency_p50_p95_p99 --nocapture --test-threads=1
```

Für die gesamte Sitzung die Laufzeit des bereits kompilierten Testprogramms messen. Die Variable `TEST_BINARY` enthält den von Cargo ausgegebenen Dateipfad.

For the full session, time the compiled test executable. `TEST_BINARY` holds the executable path reported by Cargo.

```sh
TEST_BINARY=$(cargo test --release --locked --offline -p localshield-proxy --test throughput --no-run --message-format=json |
  python3 -c 'import json, sys; print(next(m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and m["target"]["name"] == "throughput"))')
time "$TEST_BINARY" --test-threads=1 --ignored --exact agent_turns --nocapture
```
