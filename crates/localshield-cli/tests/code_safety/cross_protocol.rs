//! Synthetic mixed-turn fixtures for all three HTTP protocols and MCP.
use super::*;

fn messages(route: &str, text: &str) -> [String; 5] {
    let args = json!({"source": text}).to_string();
    match route {
        "/v1/messages" => gates(text),
        "/v1/chat/completions" => [
            json!({"messages":[{"role":"user","content":text}]}).to_string(),
            json!({"messages":[{"role":"developer","content":text},{"role":"user","content":"ok"}]}).to_string(),
            json!({"messages":[{"role":"user","content":[{"type":"file","file":{"text":text}}]}]}).to_string(),
            json!({"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":args}}]}]}).to_string(),
            tool_result(route,text),
        ],
        "/v1/responses" => [
            json!({"input":[{"role":"user","content":[{"type":"input_text","text":text}]}]}).to_string(),
            json!({"instructions":text,"input":"ok"}).to_string(),
            json!({"input":[{"role":"user","content":[{"type":"input_file","text":text}]}]}).to_string(),
            json!({"input":[{"type":"function_call","call_id":"call_1","name":"read","arguments":args}]}).to_string(),
            tool_result(route,text),
        ],
        _ => panic!("unexpected local route"),
    }
}

#[tokio::test]
async fn errors_blocks_and_successive_clean_turns_keep_all_protocol_gates_separate() {
    let mcp = Wire::start(Some("ok".into())).await;
    let mut count = 0;
    for route in ROUTES {
        let wire = Wire::start(None).await;
        for (i, (value, status, code)) in [
            ("let password = String::new();", 200, ""),
            ("APP_PASSWORD=\"FixtureQA!42\"", 422, "localshield_blocked"),
            (EMAIL, 200, ""),
            (
                "APP_PASSWORD=\"FixtureQA!42",
                503,
                "localshield_detector_failure",
            ),
            (KEY, 422, "localshield_blocked"),
            (
                "-----BEGIN PRIVATE KEY-----\nFixtureQA!42",
                503,
                "localshield_detector_failure",
            ),
            (IBAN, 200, ""),
            ("let password = String::new();", 200, ""),
        ]
        .into_iter()
        .enumerate()
        {
            let text = format!("// 🧪\r\n{value}");
            let mut cases: Vec<_> = messages(route, &text)
                .into_iter()
                .map(|body| (&wire, route, body))
                .collect();
            if route == ROUTES[0] {
                cases.push((&mcp, "/mcp", mcp_call(&text)));
            }
            for (p, (server, path, body)) in cases.into_iter().enumerate() {
                let (actual, reply) = server.post(path, &body).await;
                assert_eq!(actual, status, "{path}/{i}/{p}");
                if status == 200 {
                    let goal = body.replace(EMAIL, "<EMAIL_1>").replace(IBAN, "<IBAN_1>");
                    assert!(server.exact_request(path, &goal), "{path}/{i}/{p}");
                } else {
                    assert!(server.sent.lock().unwrap().is_empty());
                    assert!(reply.contains(code), "{path}/{i}/{p}");
                    for raw in [IBAN, EMAIL, KEY, "FixtureQA"] {
                        assert!(!reply.contains(raw));
                    }
                }
                count += 1;
            }
        }
        wire.check_audit();
        let log = wire.project.path("audit.jsonl");
        let records = read_records(&log).unwrap();
        assert!(!std::fs::read_to_string(log).unwrap().contains("FixtureQA"));
        for gate in Gate::ALL {
            for action in [
                localshield_core::AuditAction::Blocked,
                localshield_core::AuditAction::Redacted,
            ] {
                assert_eq!(
                    records
                        .iter()
                        .filter(|r| r.event.gate == gate && r.event.action == action)
                        .count(),
                    2,
                    "{route}/{gate}/{action:?}"
                );
            }
        }
    }
    mcp.check_audit();
    assert!(
        !std::fs::read_to_string(mcp.project.path("audit.jsonl"))
            .unwrap()
            .contains("FixtureQA")
    );
    assert_eq!(count, 128);
}

#[tokio::test]
async fn duplicate_keys_in_tool_json_and_json_lines_fail_before_forwarding() {
    let wire = Wire::start(None).await;
    let mut count = 0;
    for route in ROUTES {
        let clean = r#"{"source":"ok"}"#;
        for duplicate in [
            r#"{"source":"ok","source":"FixtureQA!42"}"#,
            r#"{"source":"FixtureQA!42","sour\u0063e":"ok"}"#,
            r#"[{"nested":{"name":"ok","name":"FixtureQA!42"}}]"#,
        ] {
            for text in [
                duplicate.to_owned(),
                format!("{clean}\n{duplicate}\n"),
                format!("{duplicate}\r\n{clean}\r\n"),
                format!("{clean}\n{duplicate}\n{clean}"),
            ] {
                let (status, reply) = wire.post(route, &tool_result(route, &text)).await;
                assert_eq!(status, 422, "{route}/{count}");
                assert!(reply.contains("localshield_malformed_payload"));
                assert!(!reply.contains("FixtureQA"));
                assert!(wire.sent.lock().unwrap().is_empty());
                count += 1;
            }
        }
        let body = tool_result(route, &format!("{clean}\n{clean}\n"));
        assert_eq!(wire.post(route, &body).await.0, 200);
        assert!(wire.exact_request(route, &body));
    }
    wire.check_audit();
    assert!(
        !std::fs::read_to_string(wire.project.path("audit.jsonl"))
            .unwrap()
            .contains("FixtureQA")
    );
    assert_eq!(count, 36);
}

#[tokio::test]
async fn malformed_credential_records_never_reach_the_mock() {
    for one_way in [false, true] {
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
        for (i, text) in [
            "INSERT INTO users (login,password) VALUES ('qa','FixturePwd",
            "id,password,role\n1,ok,dev\n2,FixturePwd\n",
            "COPY users (id,password) FROM stdin;\n1\tFixturePwd\tadmin\n\\.",
            "<password><![CDATA[FixturePwd",
            "password: !!str 'FixturePwd",
            "user, password = 'qa', 'FixturePwd",
        ]
        .iter()
        .enumerate()
        {
            for (p, (route, body)) in transports(text).into_iter().enumerate() {
                let wire = if route == "/mcp" { &mcp } else { &http };
                let (status, reply) = wire.post(route, &body).await;
                assert_eq!(status, 503, "{one_way}/{i}/{p}");
                assert!(reply.contains("localshield_detector_failure"));
                assert!(!reply.contains("FixturePwd"));
                assert!(wire.sent.lock().unwrap().is_empty());
            }
        }
        // Check recovery and the entire audit chain, even if failures
        // themselves did not create an audit event.
        for (route, body) in transports("ok") {
            let wire = if route == "/mcp" { &mcp } else { &http };
            assert_eq!(wire.post(route, &body).await.0, 200);
            assert!(wire.exact_request(route, &body));
        }
        http.check_audit();
        mcp.check_audit();
    }
}
