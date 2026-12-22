# ANLEITUNG.md — Effektives Human-in-the-Loop-Playbook für `localshield`

> **Ziel:** Maximale Software- und Sicherheitsqualität bei minimalem Token-Verbrauch.  
> **Zielgruppe:** Du als Projektverantwortlicher (*Human-in-the-Loop*), der KI-Agenten rund um die zentrale [HANDOFF.md](HANDOFF.md) steuert.

---

## 1. Das Grundprinzip: Deine Rolle vs. Rolle der Agenten

Du verschwendest am meisten Zeit und Token, wenn du entweder **zu wenig steuerst** (Agenten raten Architektur und drehen Korrekturschleifen) oder **zu kleinteilig kontrollierst** (jede Codezeile manuell diskutieren).

| Du als Human-in-the-Loop (High-Leverage) | KI-Agenten (Ausführung & Verifikation) |
|---|---|
| Architektur-Grenzen & ADRs absegnen | Boilerplate, Parser, Validatoren, Proxy-Code schreiben |
| Core-Traits & Datenstrukturen einmal sauber prüfen | Umfangreiche Unit-, Fuzz- & Integrations-Tests schreiben |
| Sicherheits-Invarianten an 4 klaren Gates stichprobenartig verifizieren | `cargo test`, `cargo clippy`, `cargo fmt`, Benchmarks laufen lassen |
| Echten 5-Minuten-Smoke-Test im eigenen Workflow machen | `HANDOFF.md` (Status-Board & Handover-Log) aktuell halten |
| Go/No-Go-Entscheidung vor der nächsten Phase treffen | Bugs per Regressionstest-first reproduzieren & fixen |

---

## 2. Die 5 goldenen Regeln für niedrigen Token-Verbrauch

### Regel 1: Verträge & Test-Fixtures *vor* der Implementierung
Starte **nicht** direkt mit dem HTTP-Proxy. Lasse zuerst **P0.2** (Rust Cargo-Workspace + feste Traits in `crates/localshield-core`) und **P0.3** (synthetischer DACH-/Secret-Testkorpus + Anthropic/OpenAI-SSE-Fixtures) bauen.
- **Effekt:** Jeder Folge-Agent implementiert gegen fertige Rust-Traits und harte, lokale Tests. Das verhindert Rate-Spiele, Fehlinterpretationen und teure Refactorings.

### Regel 2: 1 Arbeitspaket = 1 frische Session
Ziehe niemals mehrere Arbeitspakete in einer endlosen Konversation durch. In langen Chats wird bei jedem einzelnen Schritt der gesamte Verlauf neu übertragen — das verbrennt exponentiell Token und senkt die Aufmerksamkeit des Modells.
- **Standard:** Jedes Paket aus Abschnitt 9.1 der `HANDOFF.md` (z. B. `P1.1`, `P1.2`, `P1.4`) bekommt eine **neue Session**.
- **Wird eine Session doch lang:** Nutze `/compact`, sobald eine Teilaufgabe geklärt ist und die Umsetzung beginnt.
- **Übergabe:** Am Ende jeder Session aktualisiert der Agent Abschnitt 9 der `HANDOFF.md`. Das ist dein günstiger, komprimierter Zustandsspeicher zwischen Sessions.

### Regel 3: Schlanke `AGENTS.md` ins Repo-Root legen
Lege bei P0.2 eine knappe `AGENTS.md` (maximal ~40 Zeilen) im Projekt-Root an mit:
- exakten Build-/Test-/Lint-Kommandos (`cargo test --workspace`, `cargo clippy --all-targets -- -D warnings`),
- den 5 Sicherheits-Invarianten als Kurzliste,
- dem Pflichtverweis auf `HANDOFF.md`.
- **Effekt:** Agenten sparen sich Such-Turns und wissen sofort, wie sie Code lokal verifizieren.

### Regel 4: Keine Token in Phase 2/3 vor empirischer Phase-1-Validierung
Folge strikt dem 14-Tage-Validierungsplan aus dem Bericht:
- Erst wenn **Phase 1 (CLI + HTTP-Proxy)** lokal funktioniert, echte Coding-Sessions schützt und messbare Ergebnisse auf dem DACH-Testkorpus liefert, investierst du Token in **Phase 2** (MCP + ONNX-NER) und danach in **Phase 3** (Tauri-Desktop-App).

### Regel 5: Unabhängige Verifikation statt Eigenlob
Lasse sicherheitskritische Module (`localshield-proxy`, `localshield-streaming`, `localshield-detector`) nicht nur vom selben Agenten abnehmen, der sie geschrieben hat. Eine kurze, fokussierte **Review-Session** (frischer Kontext, nur Diff + Invarianten) findet Silent-Fake-Success-Bugs und Edge-Cases extrem zuverlässig und günstig.

---

## 3. Der optimale Ablaufplan (Wellen-Modell: Seriell vs. Parallel)

Nicht alles sollte parallel laufen. Parallelisierung spart nur dann Token und Nerven, wenn die Datei-Grenzen sauber getrennt sind.

```mermaid
flowchart TD
    W0["Welle 0 (Seriell)\nP0.2: Cargo-Workspace + Core-Traits + AGENTS.md\nP0.3: DACH-/Secret-Testkorpus + SSE-Fixtures"]
    G1{{"GATE 1 (Du, 5-10 Min.)\nCore-Traits & Fixtures absegnen"}}
    
    subgraph W1A["Welle 1A (Parallel möglich via /teamwork)"]
        P11["P1.1: localshield-detector\n(Secrets + DACH Prüfziffern)"]
        P12["P1.2: localshield-vault\n(RAM-Vault + Fail-Closed Policy)"]
        P14["P1.4: localshield-streaming\n(SSE + JSON-Tool-Rehydrator)"]
    end

    W1B["Welle 1B (Integration, Seriell)\nP1.3: localshield-proxy (HTTP Anthropic/OpenAI)\nP1.5: localshield-cli + localshield-audit"]
    G2{{"GATE 2 (Review-Agent + Du, 10 Min.)\nSicherheits- & Anti-Fake-Success-Check"}}
    P16["P1.6: Empirischer Benchmark\n(Precision/Recall, Latenz, Fail-Closed)"]
    G3{{"GATE 3 (Du, 5 Min.)\nEchter Live-Smoke-Test mit Coding-Agent"}}
    P2["Phase 2: MCP-Proxy + CPU-ONNX-NER (ort)"]
    G4{{"GATE 4 (Go/No-Go)\nEchte Nutzer/Feedback vor Desktop-UI?"}}
    P3["Phase 3: Tauri v2 Desktop-Tray-App"]

    W0 --> G1
    G1 --> P11 & P12 & P14
    P11 & P12 & P14 --> W1B
    W1B --> G2 --> P16 --> G3 --> P2 --> G4 --> P3
```

### Faustregel für Multi-Agent vs. Einzel-Session
- **Einzel-Session (Linear) nutzen für:** Welle 0 (`P0.2`), Integrationsschritte (`P1.3` -> `P1.5`), Bugfixes, Security-Reviews (Gate 2).
- **Parallelisierung nutzen für:** Welle 1A (`P1.1` + `P1.2` + `P1.4`) und Phase 2 (`P2.1` + `P2.2` + `P2.3`/`P2.4`), weil jeder Agent in seinem eigenen Crate arbeitet (`crates/localshield-*`) und null Merge-Konflikte entstehen.
  - **In der Google Antigravity CLI (`agy`):** `/swarm` (mit eingebautem Verifier & isolierten Workspaces) oder `/teamwork`.
  - **In der OpenAI Codex CLI (`codex`):** Parallele Sessions mit nativen Git-Worktrees (`codex --worktree <branch>`) oder Multi-Agent V2 (`.codex/agents/*.toml`).
  - **Abo-Hybrid-Trick:** Schweres Kernpaket parallel in der Codex CLI laufen lassen, während die übrigen Crates im Antigravity-`/swarm` laufen — das schont beide 5-Stunden-Kontingente gleichzeitig.

---

## 4. Modell-, Reasoning- & CLI-Feature-Matrix pro Welle/Phase (Google AI Pro & OpenAI Plus)

Dieser Abschnitt übersetzt die Phasen und Wellen aus der [HANDOFF.md](HANDOFF.md) in konkrete Ausführungspläne für deine beiden Abos (**Google AI Pro** mit **Antigravity CLI `agy`** und **OpenAI ChatGPT Plus** mit **Codex CLI `codex`**).

> **Wichtig zur Feature-Trennung:** Google-CLI-Funktionen (`/swarm`, `/teamwork`, `/boost`, `/grill-me`, `/goal`, `Orchestrator`) funktionieren **ausschließlich** in der **Antigravity CLI (`agy`)** mit den dort verfügbaren Modellen. OpenAI-CLI-Funktionen (`/review`, `--worktree`, `codex exec`, `.codex/agents/*.toml`) funktionieren **ausschließlich** in der **Codex CLI (`codex`)** mit OpenAI-Modellen. Wo zwei Modelle gut passen, steht die **besser geeignete 1. Wahl immer zuerst**, gefolgt von der **2. Wahl** inkl. passendem CLI-Feature.

### 4.1 Benchmark-Grundlage (Stand: Dezember 2026) & CLI-Feature-Grenzen

Die Empfehlungen basieren auf den aktuellen Coding- und Agenten-Benchmarks (Dezember 2026, u. a. *Terminal-Bench 4.1* / `tbench.ai`, *SWE-bench Pro & Multilingual*, *FrontierSWE v2*, *FrontierCode-AA 2.0*, *Vals Code Migration v1.1* und *Artificial Analysis*):

| Modell | Abo & CLI | Verifizierte Benchmarks (Dez. 2026) | Stärke im `localshield`-Kontext | Quota-Verhalten |
|---|---|---|---|---|
| **GPT-6.3 Astra** | OpenAI Plus (`codex`) | **67,3–68,2 %** Terminal-Bench 4.1 · **89,6 %** Vals Code Migration v1.1 · **48,4 %** FrontierCode-AA 2.0 | Stärkstes Terminal-/TDD- & Rust-Debugging-Modell in deinem Stack; Persistent Mode für zähe Loops | `high`/`xhigh`/`max` zehrt das rollierende 5h-Plus-Limit spürbar auf -> gezielt einsetzen |
| **GPT-6.2 Sol** | OpenAI Plus (`codex`) | **61,5 %** Terminal-Bench 4.1 (`max`) | Schnelles, kosteneffizientes Workhorse für Standard-Crates, CLI-Code, Fixtures & Tests | Sehr sparsam im 5h-Plus-Kontingent |
| **Claude Opus 5.5 (Thinking)** | Google AI Pro* (`agy`) | **89,9 %** SWE-bench Pro · **93,9 %** SWE-bench Multilingual · **65,8–66,4 %** Terminal-Bench 4.1 | Spitzenreiter für Multi-File-Architektur, Rust-Trait-Design, Integration & Security-Policies | *Nur auf bezahltem Personal-Pro-Abo (kein Trial); engeres separates Third-Party-Limit |
| **Claude Sonnet 5.5 (Thinking)** | Google AI Pro* (`agy`) | **81,3 %** SWE-bench Pro · **90,3 %** SWE-bench Multilingual · **63,9 %** Terminal-Bench 4.1 (70,6 % auf v4.0) | Exzellentes Verhältnis aus Coding-Treue & UI-/Protokoll-Stärke (MCP, Tauri v2) | *Separates Third-Party-Kontingent, schonender als Opus 5.5 |
| **Gemini 4 Carbon** | Google AI Pro (`agy`) | **64,5 %** Terminal-Bench 4.1 (`high`) · **61,2 %** FrontierSWE v2 · **55–60** AA Intelligence Index | Tiefes Langzeit-Reasoning + **1M-Token-Kontext** (ganzes Repo am Stück auditierbar, ML/ONNX-Design) | Höheres Quota-Gewicht (~3× gegenüber Neon/Helium) im geteilten Gemini-Pool |
| **Gemini 4 Neon** | Google AI Pro (`agy`) | **61,2 %** Terminal-Bench 4.1 (`xhigh`) · **46,2–62,4 %** FrontierSWE v2 · **59–61** AA Intelligence Index | Schnellster Allrounder auf Frontier-Niveau; ideal für DACH-Fixtures, Vaults, Reports & Orchestrator-Planung | Standard-Gewicht (1×) im Gemini-Pool — dein Arbeitspferd in Antigravity |
| **Gemini Helium** | Google AI Pro (`agy`) | **60,0–61,6 %** Terminal-Bench 4.1 (~60,6 % in `agy`, `xhigh`) · ~34 % schneller als Hydrogen | Hohe Agenten-Disziplin (wenig unnötige Rewrites), extrem schnell als Executor & für parallele Worker | Sehr sparsam; perfekt als Executor im `Orchestrator`-Modus |

| Dimension | Google Antigravity CLI (`agy` — Google AI Pro) | OpenAI Codex CLI (`codex` — ChatGPT Plus) |
|---|---|---|
| **Modelle** | `Gemini 4 Carbon` (`Low`/`Medium`/`High`), `Gemini 4 Neon` (`Low`–`XHigh`), `Gemini Helium`/`Hydrogen` (`Low`–`XHigh`), `Orchestrator (Carbon/Neon)`, `Claude Opus/Sonnet 5.5` *(bezahltes Personal-Pro)* | `GPT-6.3 Astra` (`low`/`medium`/`high`/`xhigh`/`max`), `GPT-6.2 Sol` (`low`/`medium`/`high`/`max`) |
| **Planung** | `/plan`, `/grill-me` (interaktives Anforderungs-Interview vor dem Plan) | `/plan` (strukturierter Implementierungsplan) |
| **Parallelität & Multi-Agent** | `/swarm` (Shared Board + Worker + unabhängiger Verifier, `Alt+S`), `/teamwork` (große Streams), `/agents` (Background-Subagents) | `--worktree <branch>` / `/worktree` (native Git-Worktrees für parallele Sessions), Multi-Agent V2 (`.codex/agents/*.toml`, `/subagents`) |
| **Deep Reasoning & Autonomie** | `/boost` (Multi-Agent-Deep-Reasoning-Pipeline z. B. `DeepCoder`/`DeepInvestigator`), `/goal` (autonom bis Verifikation), `Orchestrator` (Planner + Executor) | `model_reasoning_effort` (`high`/`xhigh`/`max`), Persistent Mode (`GPT-6.3 Astra`), `codex exec` (non-interaktiv für Skripte/CI) |
| **Review & Pflege** | `/compact`, `/learn`, `/browser` (visuelles UI-Testing), `/usage` | `/review` (dediziertes Diff-/Commit-Review), `/compact`, `/status`, `/permissions` |

> **Goldene Abo-Regel:** Nutze **Cross-Model-Verification** — Code, den ein Antigravity-Modell (Claude/Gemini) geschrieben hat, lässt du mit **Codex `/review` (`GPT-6.3 Astra`)** prüfen und umgekehrt. Das eliminiert systematische blinde Flecken und nutzt beide 5h-Limits optimal aus.

---

### 4.2 Phase 0 / Welle 0 — Architektur-Freeze & Test-Fundament

**Empfohlener Wellen-Ansatz:** **Linear (Seriell) starten (`P0.2` zuerst, dann `P0.3` in frischer Session)** — optional `P0.3` parallel als zweite Session, sobald die Ordnerstruktur aus `P0.2` steht. Danach verpflichtend **Gate 1 (Du, 5–10 Min.)**.

| Paket | Aufgabe & Schwierigkeit | Vorgehen | 1. Wahl (Modell · CLI · Reasoning · Feature) | 2. Wahl (Modell · CLI · Reasoning · Feature) | Benchmark- & Fachbegründung |
|---|---|---|---|---|---|
| **P0.1** | Kern-ADRs finalisieren *(Status: `DONE`)* | Abgeschlossen | — | — | Bereits bestätigt (`localshield`, Rust+Tauri v2+`ort`, `<TYPE_N>`, MIT). |
| **P0.2** | Cargo-Workspace, Core-Traits (`localshield-core`), MIT-Lizenz, `AGENTS.md`, CI **— Schwierigkeit: Mittel–Hoch** *(Architektur-Hebel)* | **Linear (Einzel-Session)** | **Claude Opus 5.5 (Thinking)** · `agy` · `High` · `/plan` *(bei offenen Trait-Fragen `/grill-me`)* -> Umsetzung | **GPT-6.3 Astra** · `codex` · `high` · `/plan` -> Umsetzung *(Antigravity-Quota-Alternative: `Gemini 4 Carbon`, `High`)* | Core-Traits tragen alle Folgemodule: Opus 5.5 führt bei Multi-File-Architektur (**89,9 % SWE-bench Pro / 93,9 % Multilingual**); Astra glänzt bei sauberem Rust-/CI-Tooling (**68,2 % Terminal-Bench 4.1**). |
| **P0.3** | Synthetischer DACH-/Secret-Gold-Testkorpus (Wavect-Cases, False Positives) & Anthropic/OpenAI SSE-Fixtures **— Schwierigkeit: Mittel** | **Frische Einzel-Session** *(nach P0.2 oder parallel in 2. Session)* | **Gemini 4 Neon** · `agy` · `High` · Einzel-Session + `/goal` *(mit kleinem Prüfziffern-Verifikationsskript)* | **GPT-6.2 Sol** · `codex` · `high` · Einzel-Session *(oder `--worktree feat/p0-3-corpus`)* | Neon (`High`, 1× Quota) erzeugt große, realistische deutsche Geschäfts-Fixtures & synthetische Korpora schnell und präzise; Sol (**61,5 % TB 4.1**) ist extrem quota-schonend für exakte JSON/SSE-Fixtures. |

---

### 4.3 Phase 1 / Welle 1A — Paralleler Kern-Aufbau (3 unabhängige Crates)

**Empfohlener Wellen-Ansatz:** **Parallel!** Alle drei Pakete liegen in streng getrennten Crates (`localshield-detector`, `localshield-vault`, `localshield-streaming`) und implementieren gegen die in Gate 1 abgenommenen Traits.
- **Reines Google-Setup:** 1 Antigravity-Session mit **`/swarm`** (3 Worker-Crates + eingebauter Verifier).
- **Reines OpenAI-Setup:** **3 parallele Terminal-Sessions mit `codex --worktree`** (`feat/p1-1-detector`, `feat/p1-2-vault`, `feat/p1-4-streaming`).
- **Empfohlener Abo-Hybrid (Best Practice):** `P1.4` (und optional `P1.1`) in **Codex CLI (`--worktree`)**, parallel dazu `P1.2` (und `P1.1`) in **Antigravity CLI (`/swarm` oder Einzel-Sessions)** -> halbe Laufzeit, doppeltes 5h-Budget!

| Paket | Aufgabe & Schwierigkeit | Vorgehen | 1. Wahl (Modell · CLI · Reasoning · Feature) | 2. Wahl (Modell · CLI · Reasoning · Feature) | Benchmark- & Fachbegründung |
|---|---|---|---|---|---|
| **P1.1** | Stufe-1-Detektoren (Secrets + EU/DACH-Normalisierer & Prüfziffern MOD-97-10, ISO 7064, AT-SVNR, CH-AHV, Overlap-Resolution) **— Schwierigkeit: Hoch** | **Parallel** *(eigener Worktree oder `/swarm`-Worker)* | **GPT-6.3 Astra** · `codex` · `high` · `--worktree feat/p1-1-detector` *(TDD-Loop gegen `testdata/dach-corpus/`)* | **Gemini 4 Neon** · `agy` · `XHigh` · `/swarm`-Worker *(oder Einzel-Session mit `/goal`)* | Viele knifflige Regex-/Wortgrenzen-Edge-Cases (Wavect-Regression): Astra führt bei iterativem Terminal-TDD (**68,2 % TB 4.1**); Neon `XHigh` (**61,2 % TB 4.1 / 59–61 AA**) liefert starke DACH-Logik bei 1× Quota. |
| **P1.2** | RAM-only Session-Vault (`zeroize`, thread-safe, Prompt-Cache-konsistent) & Fail-Closed Policy-Engine **— Schwierigkeit: Mittel–Hoch** | **Parallel** *(eigener Worktree oder `/swarm`-Worker)* | **Gemini 4 Neon** · `agy` · `High` · `/swarm`-Worker *(oder `Orchestrator (Neon)` + `Helium` für Unit-Tests)* | **GPT-6.2 Sol** · `codex` · `high` · `--worktree feat/p1-2-vault` | Klar umrissenes Rust-Crate mit harten Invarianten: Neon `High` liefert hohe Präzision ohne schweres Quota-Gewicht; Sol schont das Plus-Limit für `P1.4`. |
| **P1.4** | Streaming-Rehydrator (SSE Chunk-Boundary State-Machine, JSON-Escaping in `input_json_delta` & `tool_calls`, 1-Byte-Fuzzing) **— Schwierigkeit: Sehr Hoch** *(härtestes Paket in Phase 1)* | **Fokussierte Einzel-Session** *(parallel zu P1.1/P1.2 im eigenen Branch/Worktree)* | **GPT-6.3 Astra** · `codex` · `xhigh` *(bei Fuzz-Fehlern `max`)* · `/plan` + `--worktree feat/p1-4-streaming` -> danach `/review` | **Gemini 4 Carbon** · `agy` · `High` · Einzel-Session mit `/boost` *(DeepCoder-Pipeline)* | Fehler im Streaming zerstören Tool-JSON oder leaken Platzhalter: Astra (**68,2 % TB 4.1**) und Carbon + `/boost` (**64,5 % TB 4.1 / 61,2 % FrontierSWE v2**) sind die stärksten Modelle für Byte-State-Machines + `proptest`-Fuzzing. |

---

### 4.4 Phase 1 / Welle 1B + Gate 2 + P1.6 — Integration, Security-Audit & Benchmark

**Empfohlener Wellen-Ansatz:** **Strikt Linear (Seriell)** nach dem Merge von Welle 1A (`P1.3` -> `P1.5` -> **Gate 2 als Cross-Model-Review** -> `P1.6` -> Gate 3 Live-Smoke-Test). Keine Parallelisierung, weil `P1.3` und `P1.5` gemeinsam am Integrationspfad arbeiten.

| Paket | Aufgabe & Schwierigkeit | Vorgehen | 1. Wahl (Modell · CLI · Reasoning · Feature) | 2. Wahl (Modell · CLI · Reasoning · Feature) | Benchmark- & Fachbegründung |
|---|---|---|---|---|---|
| **P1.3** | Loopback-HTTP-Proxy (`127.0.0.1`) & Protokoll-Adapter für Anthropic `/v1/messages` (inkl. Tor #2 `system` & `cache_control`) + OpenAI APIs **— Schwierigkeit: Hoch** | **Linear (Einzel-Session)** | **Claude Opus 5.5 (Thinking)** · `agy` · `High` · `/plan` -> `/goal` *(bei engem Claude-Pool: `Claude Sonnet 5.5`, `High`)* | **GPT-6.3 Astra** · `codex` · `high` · `/plan` -> Umsetzung | Multi-Crate-Verdrahtung mit Tokio/Hyper/Axum & striktem Fail-Closed: Opus 5.5 (**89,9 % SWE-bench Pro**) glänzt bei sauberer Multi-File-Integration; Astra (**68,2 % TB 4.1**) bei Protokoll- & Mock-Upstream-E2E-Tests. |
| **P1.5** | CLI (`start`, `scan`, `audit`, `doctor`) & Hash-Chained JSONL Audit-Log **— Schwierigkeit: Niedrig–Mittel** | **Linear (frische Einzel-Session)** | **Orchestrator (Neon)** · `agy` · Planner `Neon High` / Executor `Gemini Helium Medium` · `Orchestrator`-Modus | **GPT-6.2 Sol** · `codex` · `medium` · Frische Einzel-Session | Klassisches CLI-/JSONL-Wiring: `Orchestrator` mit `Helium` (~60,6 % TB 4.1, ~34 % schneller als Hydrogen) und `Sol (medium)` liefern schnellen, sauberen Code bei minimalem Quota-Verbrauch. |
| **Gate 2** | Unabhängiges Security- & Anti-Fake-Success-Audit (Prompt D: `127.0.0.1`, Fail-Closed, Tor #2, Escaping, Zero-Plaintext) **— Schwierigkeit: Hoch** | **Frische, schreibfreie Cross-Model-Session** | **GPT-6.3 Astra** · `codex` · `xhigh` · `/review` *(wenn P1.3 in `agy` gebaut wurde)* | **Gemini 4 Carbon** · `agy` · `High` · Schreibfreie Einzel-Session *(optional `/boost` `DeepInvestigator`, wenn P1.3 in `codex` gebaut wurde)* | Zwingend andere Modellfamilie als der Autor! Codex `/review` findet gezielt Diff-/Test-Lücken; Carbon liest dank **1M-Kontext** den gesamten Workspace auf einmal gegen alle Invarianten. |
| **P1.6** | Empirischer Benchmark (Precision/Recall, Latenz P50/P95/P99, Fail-Closed-Chaos-Tests) & Validierungsbericht **— Schwierigkeit: Mittel** | **Linear (frische Einzel-Session)** | **Gemini 4 Neon** · `agy` · `Medium` · Einzel-Session + `/goal` | **GPT-6.2 Sol** · `codex` · `medium` · `codex exec` *(für reproduzierbare Benchmark-Läufe)* oder Einzel-Session | Standard-Auswertung & Reporting: Neon `Medium` erstellt präzise Markdown-Messberichte schnell und sparsam; `codex exec` eignet sich ideal für automatisierte Benchmark-Läufe. |

---

### 4.5 Phase 2 — MCP-Privacy-Proxy, CPU-ONNX-NER & Projekt-Policies

**Empfohlener Wellen-Ansatz:** **Parallel (3 unabhängige Workstreams: `P2.1`, `P2.2`, `P2.3`+`P2.4`)**, danach **serieller E2E-Abnahmelauf** (MCP-Testserver + ONNX-Latenz `< 30 ms`).
- **Best Practice:** Das anspruchsvollste Paket `P2.2` (ONNX-NER + ADR-004-Benchmark) in einer eigenen dedizierten Session (Antigravity `/boost` oder Codex `xhigh`), während `P2.1` und `P2.3`/`P2.4` parallel als `/swarm`-Worker oder in separaten `--worktree`-Sessions laufen.

| Paket | Aufgabe & Schwierigkeit | Vorgehen | 1. Wahl (Modell · CLI · Reasoning · Feature) | 2. Wahl (Modell · CLI · Reasoning · Feature) | Benchmark- & Fachbegründung |
|---|---|---|---|---|---|
| **P2.1** | MCP-Proxy (`stdio` `mcp-wrap` + Streamable HTTP/SSE, Rehydrierung `tools/call`-Args, Scan `tools/call`-Result, `tools/list`-Sortierung) **— Schwierigkeit: Hoch** | **Parallel** *(eigener Worktree oder `/swarm`-Worker)* | **GPT-6.3 Astra** · `codex` · `high` · `/plan` + `--worktree feat/p2-1-mcp` | **Claude Sonnet 5.5 (Thinking)** · `agy` · `High` · `/swarm`-Worker *(oder Einzel-Session mit `/plan`)* | Bidirektionales JSON-RPC-Framing & Subprozess-`stdio`-Pipes profitieren stark von Astras Terminal-Agent-Spitzenwert (**68,2 % TB 4.1**); Sonnet 5.5 (**90,3 % SWE-bench Multilingual**) ist hervorragend bei MCP-Protokoll-Details. |
| **P2.2** | Stufe-2 CPU-ONNX-NER (`ort`, INT8, `< 30 ms` CPU-Latenz, Code-Awareness-Filter, SHA-256-Check, ADR-004-Benchmark) **— Schwierigkeit: Sehr Hoch** *(härtestes Paket in Phase 2)* | **Dedizierte Einzel-Session** *(parallel zu P2.1/P2.3 im eigenen Branch)* | **Gemini 4 Carbon** · `agy` · `High` · `/plan` + `/boost` *(für Modellvergleich, Tokenizer & Performance-Tuning)* | **GPT-6.3 Astra** · `codex` · `xhigh` · `/plan` + `--worktree feat/p2-2-onnx` | Tiefe Rust-FFI (`ort`), Tokenizer-Alignment, CPU-Latenz-Optimierung & DACH-NER-Heuristik: Carbon (**61,2 % FrontierSWE v2 / 64,5 % TB 4.1**) + `/boost` und Astra (`xhigh`) spielen hier ihre Langzeit-Reasoning-Stärke voll aus. |
| **P2.3** | Konfigurations- & Policy-System (`policy.toml`, `.localshield.toml`, Mandanten-Wörterbücher, Presets `dev-strict`/`dach-kmu-dsgvo`/`kanzlei-203-stgb`) **— Schwierigkeit: Niedrig–Mittel** | **Parallel** *(`/swarm`-Worker oder separater Worktree)* | **Gemini Helium** · `agy` · `High` · `/swarm`-Worker *(oder `Orchestrator (Neon)` -> `Helium`)* | **GPT-6.2 Sol** · `codex` · `medium` · `--worktree feat/p2-3-policy` | Klar definierte `serde`/`toml`-Merge-Logik & Presets: Helium (**~60,6 % TB 4.1**, sehr schnell) und Sol (`medium`) erledigen das ohne Quota-Verschwendung. |
| **P2.4** | Compliance-Report-Generator (`audit export` JSON/CSV/Markdown/HTML + `audit verify` Hash-Chain) **— Schwierigkeit: Niedrig–Mittel** | **Parallel** *(zusammen mit P2.3 oder eigene kleine Session)* | **Gemini 4 Neon** · `agy` · `Medium` · Einzel-Session *(oder `/swarm`-Worker)* | **GPT-6.2 Sol** · `codex` · `medium` · Frische Einzel-Session | Strukturierte DSGVO-Art.-25/32-Prüfquittungen (DE/EN) + deterministische Hash-Prüfung: Neon `Medium` liefert saubere Report-Templates bei geringem Verbrauch. |

---

### 4.6 Phase 3 — Native Desktop-Tray-App (Tauri v2 & Packaging)

**Empfohlener Wellen-Ansatz:** **Erst nach bestandenem Gate 4 (Go/No-Go)!** Dann **Linear (`P3.1` -> `P3.2`)**. Innerhalb von `P3.1` empfiehlt sich in Antigravity der **`Orchestrator`-Modus** (Frontend + Tauri-Commands sauber getrennt) plus **`/browser`** zur visuellen Kontrolle der UI.

| Paket | Aufgabe & Schwierigkeit | Vorgehen | 1. Wahl (Modell · CLI · Reasoning · Feature) | 2. Wahl (Modell · CLI · Reasoning · Feature) | Benchmark- & Fachbegründung |
|---|---|---|---|---|---|
| **P3.1** | Tauri v2 Desktop-Tray-App (Ampel-Tray-Icon, Live-Activity-Feed ohne Klartext, Setup-Assistent, Policy- & Wörterbuch-Editor, Audit-Export) **— Schwierigkeit: Mittel–Hoch** | **Linear (Einzel-Session, ggf. Subagents für Rust-IPC vs. Frontend)** | **Claude Sonnet 5.5 (Thinking)** · `agy` · `High` · `/plan` -> Umsetzung + `/browser` *(UI-Check)* | **Gemini 4 Neon** · `agy` · `High` · `Orchestrator (Neon)` *(Executor `Helium`)* + `/browser` *(Für reine Rust-IPC-Logik alternativ: `GPT-6.3 Astra`, `codex`, `medium`/`high`)* | Fullstack Rust + Web-UI + visuelle Verifikation: Sonnet 5.5 (**81,3 % SWE-bench Pro / 90,3 % Multilingual**) liefert erstklassige UI- & IPC-Qualität; Antigravity bietet mit `/browser` echtes visuelles UI-Testing (in Codex CLI nicht nativ vorhanden). |
| **P3.2** | Cross-Platform-Installer & Packaging (`.dmg`, `.msi`/`.exe`, `.AppImage`/`.deb`, Release-Workflow & Signierung) **— Schwierigkeit: Mittel** | **Linear (frische Einzel-Session)** | **GPT-6.3 Astra** · `codex` · `medium` *(bei Signing-/CI-Fehlern `high`)* · `/plan` + `codex exec` | **Gemini 4 Neon** · `agy` · `High` · Einzel-Session + `/goal` | Plattform-Packaging, GitHub-Actions-Release-Matrix & Shell-/Bundler-Debugging liegen exakt im Sweet-Spot von Astra (**68,2 % TB 4.1**). |

---

### 4.7 Phase 4 — Team- & Enterprise-Compliance (Post-MVP)

**Empfohlener Wellen-Ansatz:** **Multiple isolierte Feature-Sessions** (je 1 Feature pro Branch/Worktree, bei Bedarf parallel), jeweils abgeschlossen durch ein **verpflichtendes Cross-Model-Security-Review** (Kryptografie & Keychain sind sicherheitskritisch!).

| Paket | Aufgabe & Schwierigkeit | Vorgehen | 1. Wahl (Modell · CLI · Reasoning · Feature) | 2. Wahl (Modell · CLI · Reasoning · Feature) | Benchmark- & Fachbegründung |
|---|---|---|---|---|---|
| **P4.1** | Zentrale, signierte Team-Policy-Verteilung (Git/HTTPS-Pull + kryptografische Signaturprüfung, Fail-Closed-Rollback) **— Schwierigkeit: Hoch** *(Kryptografie & Trust-Chain)* | **Isolierte Einzel-Session + Cross-Model-Review** | **Claude Opus 5.5 (Thinking)** · `agy` · `High` · `/plan` + `/grill-me` *(Threat-Model klären)* -> danach Codex `/review` (`Astra xhigh`) | **GPT-6.3 Astra** · `codex` · `xhigh` · `/plan` + `--worktree feat/p4-1-signed-policies` -> danach `/review` | Sicherheitskritische Signatur- & Rollback-Logik verzeiht keine Flüchtigkeitsfehler: Opus 5.5 (**89,9 % SWE-bench Pro**) + `/grill-me` und Astra `xhigh` sichern alle Angriffsvektoren ab. |
| **P4.2** | OS-Keychain-Integration (macOS Keychain, Windows Credential Manager, Linux Secret Service) für Upstream- & MCP-Credentials **— Schwierigkeit: Mittel–Hoch** | **Isolierte Einzel-Session** *(parallel zu P4.1 möglich)* | **GPT-6.3 Astra** · `codex` · `high` · `--worktree feat/p4-2-keychain` | **Gemini 4 Neon** · `agy` · `High` · Einzel-Session + `/goal` | Plattformspezifische Rust-Crates (`keyring`), `#[cfg(target_os = ...)]` und Headless-CI-Mocks: Astra (**89,6 % Vals Code Migration / 68,2 % TB 4.1**) löst OS-Abstraktionen sehr verlässlich. |
| **P4.3** | Signierte Monats-Compliance-Nachweise für DSB (DSGVO Art. 25/32, EU AI Act Art. 50 — strikt ohne falsches AVV-Versprechen) **— Schwierigkeit: Mittel** | **Isolierte Einzel-Session** *(parallel zu P4.2 möglich)* | **Gemini 4 Neon** · `agy` · `Medium` · Einzel-Session *(oder `Orchestrator (Neon)`)* | **GPT-6.2 Sol** · `codex` · `medium` · Frische Einzel-Session | Strukturierte DACH-Compliance-Berichte, Signatur-Export & korrekte juristische Formulierung aus `HANDOFF.md` 1.3: Neon `Medium` ist schnell, sprachlich sehr sauber und quota-freundlich. |

---

## 5. Deine 4 Qualitäts-Gates (konkrete Checklisten)

Statt jede Codezeile zu lesen, prüfst du als Human-in-the-Loop gezielt diese vier Gates:

### Gate 1: Schnittstellen- & Fixture-Check (nach Welle 0, ~5–10 Min.)
- [ ] Passen die Traits in `crates/localshield-core` (`Detector`, `SessionVault`, `PolicyEngine`, `AuditSink`) sauber zusammen, ohne zirkuläre Abhängigkeiten?
- [ ] Enthält `testdata/dach-corpus/` explizit die **Wavect-Regression-Cases** (gruppierte EU-/ES-/DE-IBANs, IBAN direkt gefolgt von einem Wort, AT-SVNR) sowie realistische False-Positive-Beispiele (Git-SHAs, UUIDs, RFC1918-IPs)?
- [ ] Enthält `testdata/` ausschließlich **100 % synthetische** Daten (keine echten Keys oder echte Kundendaten)?
- [ ] Läuft `cargo test --workspace` grün durch?

### Gate 2: Sicherheits- & Anti-Fake-Success-Check (nach P1.3/P1.5, ~10 Min.)
Prüfe gezielt (oder lasse einen frischen Security-Review-Agent prüfen):
- [ ] **Loopback-Default:** Suche im Code nach `0.0.0.0` — darf nirgends Default sein; Bind-Adresse muss standardmäßig `127.0.0.1` sein.
- [ ] **Fail-Closed:** Gibt es einen Test, der einen Scanner-Fehler/Timeout injiziert und per Assertion prüft, dass der Mock-Upstream **0 Requests** erhalten hat?
- [ ] **Tor #2 (`system`-Prompt):** Gibt es einen E2E-Test, bei dem eine IBAN oder ein API-Key *ausschließlich* im Anthropic-`system`-Feld (String *und* Block-Array) steht und trotzdem geschwärzt/blockiert wird?
- [ ] **Streaming-Fuzzing:** Zerlegt ein Test SSE-Streams in 1-Byte-Chunks inkl. `input_json_delta` mit Sonderzeichen (`"`, `\`, `\n`) und prüft, dass das rehydrierte Ergebnis valides JSON bleibt?
- [ ] **Zero-Plaintext im Audit-Log:** Prüfe per Test-Assertion, dass die geschriebene Audit-JSONL-Datei keinen einzigen Original-Klartext aus dem Test-Input enthält.
- [ ] **Kein „Fake Success“:** Keine leeren `Err(_) => {}`-Blöcke im Proxy-Pfad, keine `#[ignore]`-Tests ohne Grund, keine abgeschwächten Assertions.

### Gate 3: Der 5-Minuten-Realitäts-Smoke-Test (nach P1.5/P1.6)
Starte `localshield` lokal auf deinem Rechner:
1. Lege ein temporäres Test-Verzeichnis mit einer Fake-`.env` (z. B. `STRIPE_KEY=sk_live_TEST1234567890...`) und einer Fake-Rechnung (mit gruppierter Test-IBAN und Test-Steuer-ID) an.
2. Leite deinen Coding-Agent über `ANTHROPIC_BASE_URL=http://127.0.0.1:<PORT>` (oder `OPENAI_BASE_URL`) gegen den Proxy.
3. Lasse den Agent die Dateien lesen und zusammenfassen.
4. Prüfe:
   - Wurde der Secret-Request geblockt bzw. sauber geschwärzt?
   - Kam die Antwort mit sauber rehydrierter IBAN im Streaming ohne JSON-/Format-Bruch an?
   - Sieht das Audit-Log sauber und frei von Klartext aus?

### Gate 4: Go/No-Go vor Phase 2 & Phase 3
- **Vor Phase 2:** Funktionieren Phase-1-CLI und HTTP-Proxy stabil im eigenen Alltag? Falls nicht -> erst schärfen, nicht stapeln.
- **Vor Phase 3 (Tauri-UI):** Hast du die CLI an realen Projekten / ersten Testern / GitHub-Feedback validiert? Eine Desktop-GUI erst bauen, wenn der Kern wirklich genutzt wird.

---

## 6. Copy-Paste-Prompt-Bibliothek (token-sparsam & präzise)

Verwende diese kurzen Prompts in jeweils **frischen Sessions**:

### Prompt A — Welle 0 starten (P0.2 + P0.3)
> Lies `HANDOFF.md` vollständig. Setze **P0.2** (Rust Cargo-Workspace unter `crates/localshield-*`, MIT-`LICENSE`, schlanke `AGENTS.md`, GitHub-Actions-CI, Core-Traits & Typen in `crates/localshield-core`) und **P0.3** (100 % synthetischer DACH-/Secret-Gold-Testkorpus inkl. Wavect-Cases, False-Positive-Suite sowie Anthropic/OpenAI-SSE-Fixtures) um.  
> Verifiziere alles mit `cargo test --workspace` und `cargo clippy --all-targets -- -D warnings`. Aktualisiere abschließend Abschnitt 9 in `HANDOFF.md`.

### Prompt B — Einzelnes Arbeitspaket umsetzen (z. B. P1.1, P1.2, P1.3, P1.4, P1.5)
> Lies `AGENTS.md` und `HANDOFF.md`. Setze ausschließlich Arbeitspaket **<ID, z. B. P1.1>** in seinem zugeordneten Crate um.  
> Halte alle Invarianten aus Abschnitt 2 und die Teststrategie aus Abschnitt 7 strikt ein (keine abgeschwächten Tests, kein Klartext-Logging, Fail-Closed).  
> Führe `cargo test --workspace` und `cargo clippy --all-targets -- -D warnings` aus und dokumentiere dein Ergebnis in Abschnitt 9 der `HANDOFF.md`.

### Prompt C — Welle 1A parallel mit `/swarm` oder `/teamwork` *(nur Google Antigravity CLI `agy`)*
*(Hinweis für **OpenAI Codex CLI `codex`**: Nutze stattdessen 3 parallele Sessions mit `codex --worktree feat/p1-1-detector`, `feat/p1-2-vault`, `feat/p1-4-streaming` und Prompt B pro Session.)*
> Nutze `HANDOFF.md` als zentrale Spezifikation. Setze Welle 1A parallel mit getrennten Agenten um:
> - Agent 1: **P1.1** (`crates/localshield-detector`) gegen `testdata/dach-corpus/`
> - Agent 2: **P1.2** (`crates/localshield-vault`, Session-Vault & Fail-Closed Policy-Engine)
> - Agent 3: **P1.4** (`crates/localshield-streaming`, SSE- & JSON-Tool-Argument-Rehydrator inkl. 1-Byte-Split-Fuzzing)
>
> Jeder Agent arbeitet strikt nur in seinem Crate, implementiert gegen die Traits aus `crates/localshield-core` und führt `cargo test` + `cargo clippy` aus. Am Ende Abschnitt 9 in `HANDOFF.md` aktualisieren.

### Prompt D — Unabhängiges Security- & Qualitäts-Review (Gate 2)
> Lies `HANDOFF.md` (Abschnitte 2, 3 und 7). Führe ein kritisches, schreibfreies Security- & Anti-Fake-Success-Audit des aktuellen Codes durch.  
> Prüfe gezielt: (1) striktes `127.0.0.1`-Default, (2) Fail-Closed bei allen Fehlerpfaden, (3) lückenloser Scan von `system`-Prompts & `tool_result`, (4) JSON-Escaping im Streaming-Rehydrator, (5) Zero-Plaintext in Logs/Audit, (6) ob Tests echte, nicht abgeschwächte Assertions enthalten.  
> Liefere eine knappe Liste konkreter Findings mit Dateipfad, Zeilennummer und Schweregrad (`CRITICAL` / `HIGH` / `MEDIUM`).

### Prompt E — Gezielter Bugfix (Regressionstest-first)
> In `<Crate/Datei>` tritt folgendes Problem auf: `<kurze Beschreibung / Fehlermeldung>`.  
> 1. Schreibe zuerst einen fehlschlagenden Regressionstest, der das Problem reproduziert.  
> 2. Behebe die Ursache unter Wahrung aller Invarianten aus `HANDOFF.md`.  
> 3. Verifiziere mit `cargo test --workspace` und aktualisiere Abschnitt 9 der `HANDOFF.md`, falls architekturrelevant.

---

## 7. Typische Fallen vermeiden (Anti-Patterns)

| Falle | Warum es Token/Qualität kostet | Bessere Alternative |
|---|---|---|
| **„Bau mal das ganze MVP“ in einem Prompt** | Agent baut riesige, halbgetestete Blöcke; Debugging wird teuer. | Strikt Paket für Paket (`P0.2` -> `P1.1` -> …). |
| **Lange Debatten im selben Chat** | Kontext bläht sich auf >100k Token auf, Qualität sinkt. | Entscheidung in `HANDOFF.md` festhalten, frische Session starten (oder `/compact`). |
| **Agenten ohne lokale Tests arbeiten lassen** | Unbemerkte Regressions-Bugs und Compiler-Schleifen. | Immer `cargo test` + `cargo clippy` als verbindliches Exit-Kriterium fordern. |
| **Dieselbe Korrektur mehrfach erklären** | Wiederholte Fehler über Sessions hinweg. | Einmal korrigieren -> direkt als Regel in `AGENTS.md` / `HANDOFF.md` (oder per `/learn`) sichern. |
| **Zu früh an Phase 2/3 arbeiten** | Risiko, für einen unvalidierten Kern ONNX/GUI umzubauen. | Erst Gate 3 (echter Live-Smoke-Test mit Phase 1) bestehen. |

---

## 8. Dein Start in 3 Schritten (ab jetzt)

1. **Welle 0 ausführen:** Prompt A starten (P0.2 Cargo-Workspace + Core-Traits + `AGENTS.md` sowie P0.3 Gold-Testkorpus).
2. **Gate 1 prüfen (5–10 Min.):** Einmal `crates/localshield-core` und `testdata/` überfliegen und absegnen.
3. **Welle 1A parallel starten:** Gemäß Abschnitt 4.3 entweder im Abo-Hybrid (`P1.4` & `P1.1` in `codex --worktree` mit `GPT-6.3 Astra`, parallel `P1.2` in `agy` mit `Gemini 4 Neon`) oder komplett über Prompt C (`/swarm`/`/teamwork` in `agy`) — danach Welle 1B (`proxy` + `cli`) linear integrieren und Gate 2 (Cross-Model-Review) + Gate 3 durchführen.
