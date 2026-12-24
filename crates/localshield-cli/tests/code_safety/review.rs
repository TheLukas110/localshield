//! Reproduce open QA findings with synthetic inputs and real loopback adapters.
//! LOCALSHIELD_QA_STRICT=1 enforces all goals, including the open report.
//! In regular CI every case still runs. Only recorded deviations are tolerated.
use std::collections::{BTreeMap, BTreeSet};

use localshield_core::placeholder::find_placeholders;
use serde::Deserialize;
use serde_json::Value;

use super::{Project, Wire, mcp_call, transports};

const CASES: &str = include_str!("../../../../testdata/code-safety/review.json");
const OPEN: &str = include_str!("../../../../testdata/code-safety/review-open.tsv");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    fixture: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    text: String,
    goal: Goal,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Goal {
    Keep,
    Block(String),
    Redact(Vec<(String, String)>),
}

// Read exactly the data slot used by transports(), then reconstruct the
// envelope so even an unexpected redaction cannot hide unrelated edits.
fn extract(index: usize, body: &str) -> String {
    let path = [
        "/messages/0/content",
        "/system/0/text",
        "/messages/0/content/0/source/data",
        "/messages/0/content/0/input/source",
        "/messages/0/content/0/content",
        "/messages/0/content",
        "/input/0/output",
        "/params/arguments/source",
    ][index];
    let json: Value = serde_json::from_str(body).unwrap();
    let raw = json.pointer(path).unwrap().as_str().unwrap();
    let text = if index == 1 {
        raw.strip_prefix("CLAUDE.md\n").unwrap()
    } else {
        raw
    };
    assert!(
        body == transports(text)[index].1,
        "unexpected edits outside slot {index}"
    );
    text.to_owned()
}

impl Case {
    // All review fixtures have no pre-existing placeholder. Describe the
    // replaced interval by its unchanged prefix and suffix, never by its text.
    fn change(&self, actual: &str, one_way: bool) -> String {
        if actual == self.text {
            return "raw".into();
        }
        let tokens = find_placeholders(actual);
        let start = tokens.first().unwrap().0.start();
        let suffix = &actual[tokens.last().unwrap().0.end()..];
        assert!(
            self.text.starts_with(&actual[..start]) && self.text.ends_with(suffix),
            "{}",
            self.id
        );
        let end = self.text.len() - suffix.len();
        if one_way {
            let Goal::Block(value) = &self.goal else {
                unreachable!()
            };
            if actual.contains(value) {
                return "visible".into();
            }
            let pos = self.text.find(value).unwrap();
            if tokens.len() == 1
                && start <= pos
                && end >= pos + value.len()
                && matches!(
                    tokens[0].1.tag().as_str(),
                    "ENV_SECRET" | "SECRET" | "API_KEY"
                )
            {
                return "ok".into();
            }
        }
        let tags = tokens
            .iter()
            .map(|(_, p)| p.to_string())
            .collect::<String>();
        format!("{tags}@{start}..{end}")
    }

    fn forbidden(&self) -> Vec<&str> {
        match &self.goal {
            Goal::Keep => vec![],
            Goal::Block(value) => vec![value],
            Goal::Redact(values) => values.iter().map(|(_, s)| s.as_str()).collect(),
        }
    }

    fn assert_private(&self, bytes: &[u8]) {
        let data = String::from_utf8_lossy(bytes);
        for value in self.forbidden() {
            let quoted = serde_json::to_string(value).unwrap();
            assert!(
                !data.contains(value) && !data.contains(&quoted[1..quoted.len() - 1]),
                "{}: plaintext in diagnostics",
                self.id
            );
        }
    }

    fn check_log(&self, wire: &Wire) {
        wire.check_audit();
        self.assert_private(&std::fs::read(wire.project.path("audit.jsonl")).unwrap());
    }

    // Only the fixture sets the desired bytes and number of placeholders.
    fn target(&self) -> Option<String> {
        assert!(find_placeholders(&self.text).is_empty());
        let mut output = self.text.clone();
        let mut seen = BTreeSet::new();
        for value in self.forbidden() {
            assert!(!value.is_empty() && self.text.matches(value).count() == 1);
            assert!(seen.insert(value));
        }
        match &self.goal {
            Goal::Keep => {}
            Goal::Block(_) => return None,
            Goal::Redact(values) => {
                assert!(!values.is_empty());
                let mut indices = BTreeMap::<_, usize>::new();
                for (tag, value) in values {
                    let n = indices.entry(tag).or_default();
                    *n += 1;
                    output = output.replacen(value, &format!("<{tag}_{n}>"), 1);
                }
            }
        }
        Some(output)
    }

    fn scan(&self) -> String {
        let dir = Project::new();
        let out = dir.stdin(
            self.text.as_bytes(),
            &["--gate", "tool_result", "--hint", "code"],
        );
        self.assert_private(&out.stdout);
        self.assert_private(&out.stderr);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(out.status.code(), Some(i32::from(!findings.is_empty())));
        let correct = match &self.goal {
            Goal::Keep => findings.is_empty(),
            Goal::Block(value) => {
                let start = self.text.find(value).unwrap();
                findings.iter().any(|f| {
                    f["action"] == "block"
                        && f["start_byte"].as_u64().unwrap() <= start as u64
                        && f["end_byte"].as_u64().unwrap() >= (start + value.len()) as u64
                })
            }
            Goal::Redact(labels) => {
                findings.len() == labels.len()
                    && findings.iter().zip(labels).all(|(f, (kind, value))| {
                        let start = self.text.find(value).unwrap();
                        f["action"] == "redact_reversible"
                            && f["entity_type"] == *kind
                            && f["start_byte"] == start
                            && f["end_byte"] == start + value.len()
                    })
            }
        };
        if correct {
            return "ok".into();
        }
        if findings.is_empty() {
            return "none".into();
        }
        findings
            .iter()
            .map(|f| {
                format!(
                    "{}@{}..{}",
                    f["rule_id"].as_str().unwrap(),
                    f["start_byte"],
                    f["end_byte"]
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    // Use all five Messages gates, two further HTTP results and MCP arguments.
    async fn requests(&self, target: Option<&str>, one_way: bool) -> String {
        let (http, mcp) = if one_way {
            (
                Wire::one_way(None).await,
                Wire::one_way(Some("ok".into())).await,
            )
        } else {
            (
                Wire::start(None).await,
                Wire::start(Some("ok".into())).await,
            )
        };
        let expected = target.map(transports);
        let mut outcomes = Vec::new();
        for (i, (route, body)) in transports(&self.text).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, reply) = wire.post(route, &body).await;
            let sent = std::mem::take(&mut *wire.sent.lock().unwrap());
            let state = match status {
                422 => {
                    assert!(
                        sent.is_empty() && reply.contains("localshield_blocked"),
                        "{} {i}",
                        self.id
                    );
                    self.assert_private(reply.as_bytes());
                    if target.is_none() && !one_way {
                        "ok".to_owned()
                    } else {
                        "blocked".to_owned()
                    }
                }
                200 => {
                    assert_eq!(sent.len(), 1);
                    assert_eq!(sent[0].0, route);
                    let actual = std::str::from_utf8(&sent[0].1).unwrap();
                    if one_way {
                        self.assert_private(reply.as_bytes());
                    }
                    if expected.as_ref().is_some_and(|e| actual == e[i].1) {
                        "ok".to_owned()
                    } else {
                        self.change(&extract(i, actual), one_way)
                    }
                }
                _ => panic!("{} transport {i} status {status}", self.id),
            };
            outcomes.push(state);
        }
        self.check_log(&http);
        self.check_log(&mcp);
        if outcomes.iter().all(|s| s == &outcomes[0]) {
            outcomes.remove(0)
        } else {
            outcomes.join(",")
        }
    }

    // For inbound results, the safe request must reach the tool even when
    // the response itself needs to be blocked.
    async fn result(&self, target: Option<&str>) -> String {
        let wire = Wire::start(Some(self.text.clone())).await;
        let request = mcp_call("ok");
        let (status, reply) = wire.post("/mcp", &request).await;
        assert!(wire.exact_request("/mcp", &request));
        self.check_log(&wire);
        match status {
            422 => {
                self.assert_private(reply.as_bytes());
                assert!(reply.contains("localshield_blocked"));
                if target.is_none() {
                    "ok".into()
                } else {
                    "blocked".into()
                }
            }
            200 => {
                let value: Value = serde_json::from_str(&reply).unwrap();
                let text = value["result"]["content"][0]["text"].as_str().unwrap();
                if Some(text) == target {
                    "ok".into()
                } else {
                    self.change(text, false)
                }
            }
            _ => panic!("{} result status {status}", self.id),
        }
    }

    async fn measure(&self) -> String {
        let target = self.target();
        let scan = self.scan();
        let requests = self.requests(target.as_deref(), false).await;
        let result = self.result(target.as_deref()).await;
        let mask = if target.is_none() {
            self.requests(None, true).await
        } else {
            "-".into()
        };
        format!("{}\t{scan}\t{requests}\t{result}\t{mask}", self.id)
    }
}

#[test]
fn annotated_scan_and_transport_goals() {
    let corpus: Corpus = serde_json::from_str(CASES).unwrap();
    assert!(corpus.fixture.contains("Synthetic"));
    assert!(corpus.cases.len() >= 182);
    let known: BTreeSet<_> = OPEN.lines().skip(1).collect();
    let strict = std::env::var("LOCALSHIELD_QA_STRICT").ok();
    let selected = strict.as_deref().filter(|v| *v != "1");
    let mut ids = BTreeSet::new();
    let mut errors = Vec::new();
    let mut issues = 0;
    for case in &corpus.cases {
        if selected.is_some_and(|id| id != case.id) {
            continue;
        }
        assert!(ids.insert(&case.id));
        // Drop the listeners and session between independent experiments.
        let row = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(case.measure());
        if row.split('\t').skip(1).all(|s| matches!(s, "ok" | "-")) {
            continue;
        }
        issues += 1;
        if strict.is_some() || !known.contains(row.as_str()) {
            errors.push(row);
        }
    }
    assert!(!ids.is_empty(), "unknown QA case");
    eprintln!(
        "QA: {} cases, {issues} deviations, {} unaccepted",
        ids.len(),
        errors.len()
    );
    assert!(
        errors.is_empty(),
        "id\tscan\trequests\tresult\tone_way\n{}",
        errors.join("\n")
    );
}
