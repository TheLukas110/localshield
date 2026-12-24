# Gate 4 · Alltagstauglichkeit und Nutzung / Daily use and adoption

2026-12-22 · [ANLEITUNG.md, §5](../../ANLEITUNG.md) · Linux x86_64 · CPU · offline

> **Nachprüfung vom 24.12.2026** · Die gemeldeten 15 Fehlblockaden sind behoben. Die folgenden Tabellen dokumentieren den ursprünglichen Stand. [Ergebnisse und Grenzen / Follow-up results and limits](Gate-4-code-safety.md) · [Testanleitung / How to reproduce](../../testdata/code-safety/README.md)

| Entscheidung | Ergebnis | Begründung |
|---|---|---|
| Vor Phase 2, rückblickend auf `9ef5eb4` | **No-Go** | Die CLI und der HTTP-Proxy blockieren normale Rust-Syntax. Der Projektverantwortliche hat beide bisher nicht im Alltag eingesetzt. |
| Vor Phase 3, Stand vom 22.12.2026 mit P2.1–P2.4 | **No-Go** | Dieselben Sperren bestehen weiter. Die Namenserkennung verändert zusätzlich harmlose Texte und Code. Wiederholte Nutzung an echten Aufgaben und Testerfeedback fehlen. |

Die Phase-2-Arbeiten bleiben erhalten. Vor dem Start der Desktop-App sollte der
Kern die folgenden Fälle bestehen und sich anschließend im Alltag bewähren.

## Technische Prüfungen

Phase 1 lief aus einem separaten `git archive 9ef5eb4`. Für Phase 2 galt der
lokale Arbeitsstand vom 22.12.2026 mit aktivierter CPU-NER. Beide Stände
bestanden Formatprüfung und Clippy mit `-D warnings`.

| Prüfung | Phase 1 | Phase 2 |
|---|---|---|
| Workspace, Debug | 159 bestanden, 1 ignoriert | 211 bestanden, 2 ignoriert |
| Release | 4/4 Tests der Suite `empirical_benchmark` | Workspace mit 212 bestanden, 1 ignoriert |
| Zusätzliche Messung | 118/118 Stufe-1-Treffer, 7 Fehlerfälle mit 0 Upstream-Bytes, P95 2,048 ms bei 52.026 Bytes | NER bei 291 Bytes über 51 Läufe mit P50 0,703 ms und P95 0,904 ms |

Der Latenztest für Stufe 1 benötigt einen optimierten Build. Der zweite
ignorierte Test in Phase 2 erzeugt die Modell-Assets nur auf Anforderung.
Der MCP-Test mit lokalem Kindprozess bestand. Die Messungen am synthetischen
Korpus und der folgende Versuch mit realem Quellcode prüfen unterschiedliche Eingaben.

## Ein konkreter Abbruch mit Codex

Ein echter Codex-CLI-Client (0.179.0, `exec`, read-only) las aus einer lokalen Kopie von
`axum` 0.8.9 die Datei `src/extract/path/de.rs`. Ein lokaler Responses-Mock auf
`127.0.0.1` gab den Leseauftrag und die Antwort per SSE vor. Codex verwendete
für den Testanbieter lokale Ersatz-Metadaten. Pro Stand lief derselbe Proxy
für drei aufeinanderfolgende Codex-Aufrufe.

| Gelesene Zeilen | Ergebnis in beiden Ständen |
|---|---|
| 232–233 | Das Tool-Ergebnis erreicht den Mock. Codex erhält die synthetische IBAN aus dem Prompt nach geteilten SSE-Deltas exakt zurück. |
| 232–236 | Der lokale Lesebefehl gelingt. Der Proxy blockiert das Tool-Ergebnis mit HTTP 422 `localshield_blocked`. Codex endet mit Exit 1. Nur die erste Anfrage erreicht den Mock. |
| 232–233 erneut | Der Kontrolllauf gelingt ohne Proxy-Neustart. |

Zeile 234 enthält die Felddeklaration `key: Option<KeyOrIdx<'de>>,`.
Die damalige Zuweisungsprüfung wertete den Typ hinter dem Doppelpunkt als möglichen Schlüsselwert.
Die [aktuelle Prüfung](../../crates/localshield-detector/src/secrets/assignment.rs) unterscheidet Deklarationen und Werte.
`secret.entropy` löst die Sperre aus. Bei `TOKEN =>` in einem Rust-`match`
behandelt `secret.env` das Gleichheitszeichen des Pfeils als Zuweisung.

## Stichprobe aus zehn Open-Source-Paketen

Pro Release-Binary lief `localshield scan <Paket>/src --format json --audit-log <Datei>`
mit separaten Audit-Dateien, Standardeinstellungen und ohne lokale Overrides.
Die Quellen stammen aus dem lokalen Cargo-Cache. Erfasst sind die ausgelieferten
`src`-Verzeichnisse einschließlich Kommentaren, Dokumentation und eingebetteten
Tests. Alle 20 Audit-Dateien bestanden `audit verify`.

| Paket | Dateien | Funde Phase 1 | Funde Phase 2 | Blockmeldungen je Stand | Bestätigte Fehlblockaden je Stand |
|---|---:|---:|---:|---:|---:|
| axum 0.8.9 | 79 | 10 | 17 | 4 | 3 |
| bytes 1.12.2 | 19 | 2 | 9 | 0 | 0 |
| http 1.6.0 | 21 | 18 | 32 | 5 | 0 |
| pin-project-lite 0.2.19 | 1 | 0 | 0 | 0 | 0 |
| reqwest 0.12.28 | 40 | 7 | 8 | 7 | 3 |
| serde_json 1.0.157 | 37 | 148 | 151 | 9 | 9 |
| thiserror 2.0.21 | 6 | 0 | 0 | 0 | 0 |
| toml 0.8.23 | 14 | 0 | 0 | 0 | 0 |
| tracing 0.1.45 | 8 | 3 | 10 | 0 | 0 |
| zeroize 1.9.2 | 6 | 1 | 1 | 0 | 0 |
| **Summe** | **231** | **189** | **228** | **25** | **15** |

Die 25 Blockmeldungen verteilen sich auf 11 Dateien. Für **mindestens 15 Stellen**
ist anhand des Quellkontexts eindeutig, dass sie nur Typen, Ausdrücke oder
`match`-Arme enthalten. Die übrigen zehn Meldungen, darunter Beispiele für
Zugangsdaten, bleiben unbewertet. Aus dieser Auswahl lässt sich keine allgemeine
Fehlalarmrate ableiten.

| Fundstellen unter `src/` | Regel |
|---|---|
| axum · `extract/path/de.rs` 234, 341, 442 | `secret.entropy` |
| reqwest · `async_impl/request.rs` 589, `proxy.rs` 750, `tls.rs` 99 | `secret.entropy` |
| serde_json · `value/ser.rs` 407 | `secret.entropy` |
| serde_json · `ser.rs` 375 und 377, `value/de.rs` 1363, 1365, 1377 und 1379, `value/ser.rs` 274 und 276 | `secret.env` |

## Kontrolle am HTTP-Proxy

Jede dieser 15 Zeilen (11 verschiedene nach Entfernen der Einrückung) ging
einzeln als Tool-Ergebnis über `/v1/messages`, `/v1/chat/completions` und
`/v1/responses`. Die Tabelle gilt **je Stand**. Die Requests liefen ausschließlich
über Loopback gegen einen lokalen Mock.

| Eingabe | Ergebnis | Anfragen beim Mock |
|---|---|---:|
| 15 harmlose Originalzeilen × 3 Routen | 45 unerwünschte HTTP 422 | 0 |
| Dieselben Zeilen mit neutralen Bezeichnern × 3 Routen | 45 HTTP 200 | 45 |
| Synthetischer Stripe-Schlüssel auf allen drei Routen | 3 erwartete HTTP 422 | 0 |
| Synthetische IBAN, 10 Wiederholungen pro Route | 30 HTTP 200, stets `<IBAN_1>` beim Mock, exakte Wiederherstellung | 30 |

Auch bei HTTP 200 kann der Code verändert beim Mock ankommen. Beide Stände
ersetzten `de::` in einem Import durch `<IP_1>` und Teile eines Hex-Literals
in `bytes` durch `<TELEFON_1>`. Nur im Phase-2-Stand wurde etwa `This is`
in `axum/src/docs/error_handling.md` Zeile 8 zu `<PERSON_1>`. In
`tracing/src/macros.rs` Zeile 1860 ersetzte die NER-Stufe Teile der
Funktionssignatur durch drei Adressplatzhalter.

Separat endete `scan crates` im aktuellen Projekt bei beiden Binaries mit
Exit 2. Der [Negativtest](../../crates/localshield-detector/src/tests.rs#L271)
enthält absichtlich einen unvollständigen synthetischen Schlüsselblock. Die
Erkennung bricht wie vorgesehen ab. Der Scan liefert damit keinen vollständigen
Bericht über dieses Verzeichnis.

## Lokale Reproduktion / Local reproduction

Mit vorbereitetem Cargo- und ONNX-Cache im jeweiligen Stand ausführen.
Die zwei synthetischen Rust-Fragmente führten am 22.12. zu Exit 1 und zwei
`block`-Funden. In der Nachprüfung passieren beide ohne Fund mit Exit 0.

```sh
cargo build --release --locked --offline -p localshield-cli
(
  workdir=$(mktemp -d) || exit 1
  trap 'rm -f "$workdir/fixture.rs" && rmdir "$workdir"' EXIT
  cat > "$workdir/fixture.rs" <<'RUST'
    key: Option<KeyOrIdx<'de>>,
    crate::number::TOKEN => Ok(KeyClass::Number),
RUST
  target/release/localshield scan "$workdir/fixture.rs" --format json
)
```

## Erneute Entscheidung

1. Die bestätigten Fälle zuerst als Regressionstests für Scanner und Tool-Ergebnisse festhalten. Rust-Syntax und NER-Fehlalarme korrigieren. Die bestehenden Secret-, Klartext- und Fehlerprüfungen müssen weiter bestehen.
2. CLI und Proxy bei normalen Coding-Aufgaben verwenden. Pro Sitzung reichen Angaben zu Aufgabe, erfolgreichem Abschluss, Fehlalarmen, nötigen Eingriffen und Audit-Prüfung. Keine Prompts, Schlüssel oder personenbezogenen Werte erfassen.
3. Vor P3.1 prüfen, ob der Kern wiederholt genutzt wird und welche konkreten Probleme die Desktop-App lösen soll. Rückmeldungen aus Projekten oder von Testern einbeziehen.

## English

**No-Go for both decisions on 22 December.** The Phase 1 commit and the Phase 2 workspace at that time
blocked 15 harmless Rust source lines on all three HTTP routes. A real Codex CLI
file read reproduced the failure against a scripted local upstream. All 30 IBAN
round trips and three synthetic secret blocks per build behaved as expected.
The ten-package sample covers 231 files. Only confirmed code-only blocks count
as false positives. The remaining ten block findings are unclassified.

The project owner reported no day-to-day use or tester feedback yet. The local
checks cover neither live providers nor sustained use. Keep the existing Phase 2
work and collect evidence of repeated use before starting the desktop app.
The reproduction above originally exited with status 1 and reported two blocks
on harmless Rust fragments. The [24 December follow-up](Gate-4-code-safety.md)
passes both fragments with exit 0.
