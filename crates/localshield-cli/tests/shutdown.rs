//! Synthetic subprocess fixtures. No live upstream or OS credentials.
#![cfg(test)]
#![cfg(unix)]

use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_localshield");
const LIMIT: Duration = Duration::from_secs(8);

struct Fixture {
    dir: std::path::PathBuf,
    child: Child,
    wrapped: Option<Pid>,
}

impl Fixture {
    fn launch(mode: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "localshield-signals-{}-{mode}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut cmd = Command::new(BIN);
        cmd.current_dir(&dir)
            .env("XDG_CONFIG_HOME", &dir)
            .env("HOME", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .args([mode, "--no-ner", "--audit-log", "audit.jsonl"]);
        if mode == "up" {
            use std::os::unix::fs::PermissionsExt;
            let agent = dir.join("claude");
            fs::write(
                &agent,
                r#"#!/bin/sh
[ "$ANTHROPIC_BASE_URL" = "$LOCALSHIELD_PROXY_URL" ] || exit 1
case "$ANTHROPIC_BASE_URL" in http://127.0.0.1:[1-9]*) ;; *) exit 1 ;; esac
echo $$ > child.pid
exec /bin/sleep 45
"#,
            )
            .unwrap();
            fs::set_permissions(agent, fs::Permissions::from_mode(0o700)).unwrap();
            cmd.env("PATH", &dir).env("LOCALSHIELD_AGENT", "claude");
        } else if mode == "mcp-wrap" {
            cmd.args(["--", "/bin/sh", "-c", "echo $$ > child.pid; exec sleep 45"]);
        } else {
            cmd.args(["--port", "0"]);
            if mode == "mcp-proxy" {
                cmd.args(["--upstream", "http://127.0.0.1:1/mcp"]);
            }
        }
        let child = cmd.spawn().unwrap();
        Self {
            dir,
            child,
            wrapped: None,
        }
    }

    fn partially_send(&mut self, path: &str) -> TcpStream {
        let mut stderr = BufReader::new(self.child.stderr.take().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            stderr.read_line(&mut line).unwrap();
            let _ = tx.send(line);
            for _ in stderr.lines().map_while(Result::ok) {}
        });
        let first = rx.recv_timeout(LIMIT).unwrap();
        let addr = first
            .trim()
            .split_once("http://")
            .unwrap()
            .1
            .split('/')
            .next()
            .unwrap();
        let mut conn = TcpStream::connect(addr).unwrap();
        write!(conn, "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{{").unwrap();
        std::thread::sleep(Duration::from_millis(75));
        conn
    }

    fn stop(&mut self, sig: Signal) {
        kill_process(Pid::from_child(&self.child), sig).unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < LIMIT, "CLI did not exit on {sig:?}");
            std::thread::sleep(Duration::from_millis(10));
        };
        if let Some(pid) = self.wrapped {
            assert_eq!(
                test_kill_process(pid),
                Err(rustix::io::Errno::SRCH),
                "orphan or zombie child"
            );
            self.wrapped = None;
        }
        assert!(status.success(), "unclean CLI shutdown: {status}");
        localshield_audit::verify_file(&self.dir.join("audit.jsonl")).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(pid) = self.wrapped {
            let _ = kill_process(pid, Signal::KILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn start_drains_on_term_and_interrupt_including_partial_bodies() {
    for sig in [Signal::TERM, Signal::INT] {
        let mut fixture = Fixture::launch("start");
        let _partial = fixture.partially_send("/v1/messages");
        fixture.stop(sig);
    }
}

#[test]
fn mcp_proxy_stops_on_term_and_interrupt_including_partial_bodies() {
    for sig in [Signal::TERM, Signal::INT] {
        let mut fixture = Fixture::launch("mcp-proxy");
        let _partial = fixture.partially_send("/mcp");
        fixture.stop(sig);
    }
}

#[test]
fn mcp_wrap_kills_and_reaps_the_child_even_with_idle_stdin() {
    check_child_shutdown("mcp-wrap");
}

#[test]
fn up_routes_and_reaps_agent_on_interrupt_or_term() {
    check_child_shutdown("up");
}

fn check_child_shutdown(mode: &str) {
    for sig in [Signal::TERM, Signal::INT] {
        let mut fixture = Fixture::launch(mode);
        let start = Instant::now();
        loop {
            if let Some(pid) = fs::read_to_string(fixture.dir.join("child.pid"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .and_then(Pid::from_raw)
            {
                fixture.wrapped = Some(pid);
                break;
            }
            assert!(
                fixture.child.try_wait().unwrap().is_none(),
                "premature exit"
            );
            assert!(start.elapsed() < LIMIT);
            std::thread::sleep(Duration::from_millis(10));
        }
        fixture.stop(sig);
    }
}
