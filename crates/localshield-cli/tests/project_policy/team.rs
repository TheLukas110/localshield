//! Synthetic Ed25519 fixtures only. No live service or user Git configuration.
use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};

const VALID: &str = "preset = 'dev-strict'\ndictionary = ['SynthCodenameOmega']\n[policy.entity_actions]\nKUNDE = 'BLOCK'\n";
const FUTURE: u64 = 4102444800;

struct Team {
    fixture: Fixture,
    dir: PathBuf,
    key: Ed25519KeyPair,
}

impl Team {
    fn new(label: &str) -> Self {
        let fixture = Fixture::new(label);
        let dir = fixture.global().with_file_name("team");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("current"), "0\n").unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).unwrap();
        let public: String = key
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let git_dir = fixture.0.join(".git");
        fs::write(dir.join("trust.toml"), format!(
            "team = 'fixture'\npublic_key = '{public}'\nminimum_version = 2\n[source]\ngit_dir = '{}'\n",
            git_dir.display()
        )).unwrap();
        let team = Self { fixture, dir, key };
        team.git(&["init", "-q"]);
        team
    }

    fn git(&self, args: &[&str]) {
        let mut command = Command::new("git");
        command
            .current_dir(&self.fixture.0)
            // A caller's Git hooks may already have exported GIT_DIR or GIT_INDEX_FILE.
            .env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        #[cfg(windows)]
        for var in ["SystemRoot", "WINDIR"] {
            if let Some(value) = std::env::var_os(var) {
                command.env(var, value);
            }
        }
        let output = command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.fixture.0.join("empty.gitconfig"))
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
    }

    fn signed(&self, version: u64, expiry: u64, policy: &str) -> Vec<u8> {
        let msg = format!("localshield-team-v1\nfixture\n{version}\n{expiry}\n{policy}");
        [self.key.sign(msg.as_bytes()).as_ref(), msg.as_bytes()].concat()
    }

    fn publish(&self, bytes: &[u8]) {
        fs::write(self.fixture.0.join("team.bundle"), bytes).unwrap();
        self.git(&["add", "--", "team.bundle"]);
        self.git(&["commit", "-qm", "synthetic policy", "--allow-empty"]);
    }

    fn pull(&self, expected: i32) {
        let output = self
            .fixture
            .command()
            .env("GIT_DIR", self.fixture.0.join("unrelated.git"))
            .env("GIT_INDEX_FILE", self.fixture.0.join("unrelated.index"))
            .args(["policy", "pull"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected));
        assert!(!self.fixture.0.join("unrelated.git").exists());
        assert!(!self.fixture.0.join("unrelated.index").exists());
        if expected != 0 {
            assert!(output.stdout.is_empty());
        }
        for stream in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(!text.contains(PROJECT_TERM));
            assert!(!text.contains(&*self.fixture.0.to_string_lossy()));
        }
    }

    fn load(&self) -> Result<localshield_cli::config::LoadedPolicy, String> {
        load_from(Some(&self.fixture.global()), &self.fixture.project(), None)
    }
}

#[test]
fn signed_git_blob_enforced_offline_on_all_gates_without_overrides() {
    let team = Team::new("team-gates");
    assert!(team.load().is_err());
    team.pull(2); // no commit
    team.publish(&team.signed(2, FUTURE, VALID));
    fs::write(team.fixture.0.join("team.bundle"), "unsigned working copy").unwrap();
    team.pull(0);
    fs::remove_dir_all(team.fixture.0.join(".git")).unwrap();
    let loaded = team.load().unwrap();
    assert!(!format!("{loaded:?}").contains(PROJECT_TERM));
    for gate in Gate::ALL {
        let hits = loaded
            .dictionary
            .detect(&ScanInput::new(PROJECT_TERM, gate))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(loaded.policy.decide(&hits[0], gate).unwrap(), Action::Block);
    }
    let input = team.fixture.project().join("CLAUDE.md");
    fs::write(&input, PROJECT_TERM).unwrap();
    let scan = team
        .fixture
        .command()
        .args(["scan", "--format", "json"])
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&scan.stdout).unwrap()["blocked_count"],
        1
    );
    assert!(!String::from_utf8_lossy(&scan.stdout).contains(PROJECT_TERM));
    for args in [
        vec!["--no-ner"],
        vec!["--ner"],
        vec!["--preset", "dev-strict"],
    ] {
        let output = team
            .fixture
            .command()
            .arg("scan")
            .args(args)
            .arg(&input)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    fs::write(team.fixture.global(), "preset = 'dev-strict'").unwrap();
    assert!(team.load().is_err());
    fs::remove_file(team.fixture.global()).unwrap();
    fs::write(
        team.fixture.project().join(".localshield.toml"),
        "[policy.entity_actions]\nKUNDE='ALLOW'",
    )
    .unwrap();
    assert!(team.load().is_err());
    assert_eq!(invalid_start(&team.fixture).status.code(), Some(2));
}

#[test]
fn untrusted_stale_and_invalid_updates_preserve_the_verified_version() {
    let mut team = Team::new("team-reject");
    team.publish(&team.signed(1, FUTURE, VALID));
    team.pull(2);
    team.publish(&team.signed(4, FUTURE, VALID));
    team.pull(0);
    let cursor = fs::read(team.dir.join("current")).unwrap();
    let bytes = fs::read(team.dir.join("a")).unwrap();
    let mut tampered = team.signed(5, FUTURE, VALID);
    tampered[64 + 28] ^= 1;
    let mut changed_rules = team.signed(5, FUTURE, VALID);
    changed_rules.extend_from_slice(b"EMAIL='ALLOW'\n");
    let other = "localshield-team-v1\nother\n5\n4102444800\npreset='dev-strict'";
    let other = [team.key.sign(other.as_bytes()).as_ref(), other.as_bytes()].concat();
    let key = std::mem::replace(
        &mut team.key,
        Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap(),
    );
    let wrong = team.signed(5, FUTURE, VALID);
    team.key = key;
    for invalid in [
        bytes.clone(),
        team.signed(3, FUTURE, VALID),
        team.signed(4, FUTURE, "preset='dach-kmu-dsgvo'"),
        tampered,
        changed_rules,
        other,
        wrong,
        vec![1; 63],
        team.signed(5, 1, VALID),
        team.signed(
            5,
            FUTURE,
            "preset='dev-strict'\ndictionary=['SynthCodenameOmega'",
        ),
        team.signed(5, FUTURE, "preset='dev-strict'\n[policy]\nskip_system=true"),
        team.signed(5, FUTURE, "preset='dev-strict'\n[ner]\nmax_seq_len=0"),
        team.signed(5, FUTURE, "preset='dev-strict'\ndictionary=[' ']"),
        team.signed(5, FUTURE, ""),
        vec![0; 2 * 1024 * 1024 + 257],
    ] {
        team.publish(&invalid);
        team.pull(2);
        assert_eq!(fs::read(team.dir.join("current")).unwrap(), cursor);
        assert!(fs::read(team.dir.join("a")).unwrap() == bytes);
        assert!(team.load().is_ok());
    }
    team.publish(&team.signed(5, FUTURE, "preset='kanzlei-203-stgb'"));
    for obstruction in ["pending", "incoming", "b"] {
        fs::create_dir(team.dir.join(obstruction)).unwrap();
        team.pull(2);
        assert_eq!(fs::read(team.dir.join("current")).unwrap(), cursor);
        fs::remove_dir(team.dir.join(obstruction)).unwrap();
    }
    team.pull(0);
    assert_eq!(team.load().unwrap().preset, PolicyPreset::Kanzlei203Stgb);
    fs::write(team.dir.join("b"), bytes).unwrap();
    assert!(team.load().is_err());
    assert_eq!(invalid_start(&team.fixture).status.code(), Some(2));
    assert!(!team.fixture.0.join("audit.jsonl").exists());
    team.pull(2);
    fs::remove_file(team.dir.join("current")).unwrap();
    team.pull(2);
    assert!(team.load().is_err());
}

#[tokio::test]
async fn signed_block_sends_zero_bytes_to_http_and_mcp() {
    let team = Team::new("team-wire");
    team.publish(&team.signed(2, FUTURE, VALID));
    team.pull(0);
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", upstream.local_addr().unwrap());
    let mcp = format!("{origin}/mcp");
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for (args, path, body) in [
        (
            ["start", "--anthropic-upstream", &origin],
            "v1/messages",
            serde_json::json!({
                "model":"synthetic","max_tokens":10,"system":PROJECT_TERM,
                "messages":[{"role":"user","content":"ok"}]
            }),
        ),
        (
            ["mcp-proxy", "--upstream", &mcp],
            "mcp",
            serde_json::json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"value":PROJECT_TERM}}
            }),
        ),
    ] {
        let audit = team.fixture.0.join(format!("{}.jsonl", args[0]));
        let (proxy, addr) = spawn_proxy(&team.fixture, &args, &audit).await;
        let response = client
            .post(format!("http://{addr}/{path}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 422);
        assert!(!response.text().await.unwrap().contains(PROJECT_TERM));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream.accept())
                .await
                .is_err()
        );
        drop(proxy);
        assert!(!fs::read_to_string(&audit).unwrap().contains(PROJECT_TERM));
        assert!(localshield_audit::verify_file(&audit).is_ok());
        assert!(
            !fs::read_to_string(team.fixture.0.join("proxy.stderr"))
                .unwrap()
                .contains(PROJECT_TERM)
        );
    }
}

#[test]
fn damaged_high_water_mark_cannot_authorize_a_downgrade() {
    let team = Team::new("team-watermark");
    team.publish(&team.signed(9, FUTURE, VALID));
    team.pull(0);
    team.publish(&team.signed(7, FUTURE, VALID));
    let path = team.dir.join("current");
    let original = fs::read_to_string(&path).unwrap();
    assert!(original.starts_with("9 "));
    for broken in [
        original.replacen("9 ", "2 ", 1),
        "0\n".into(),
        "corrupt".into(),
    ] {
        fs::write(&path, &broken).unwrap();
        assert!(team.load().is_err());
        team.pull(2);
        assert_eq!(fs::read_to_string(&path).unwrap(), broken);
    }
    fs::write(path, original).unwrap();
    assert!(team.load().is_ok());
}

#[test]
fn stalled_https_pull_preserves_current_and_local_loads_never_connect() {
    let team = Team::new("team-timeout");
    team.publish(&team.signed(2, FUTURE, VALID));
    team.pull(0);
    let current = fs::read(team.dir.join("current")).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let path = team.dir.join("trust.toml");
    let trust = fs::read_to_string(&path).unwrap();
    let (header, _) = trust.split_once("[source]").unwrap();
    fs::write(
        &path,
        format!("{header}[source]\nhttps = 'https://{addr}/team.bundle'\n"),
    )
    .unwrap();

    // Let the kernel accept TCP but never complete the TLS handshake.
    team.pull(2);
    let (socket, _) = listener.accept().unwrap();
    drop(socket);
    assert_eq!(fs::read(team.dir.join("current")).unwrap(), current);
    assert!(team.load().is_ok());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn trust_anchor_is_local_rechecked_and_strict() {
    let team = Team::new("team-pins");
    team.publish(&team.signed(2, FUTURE, VALID));
    team.pull(0);
    let path = team.dir.join("trust.toml");
    let trust = fs::read_to_string(&path).unwrap();
    let top = trust.split("[source]").next().unwrap();
    let original = fs::read(team.dir.join("current")).unwrap();
    team.publish(&team.signed(3, FUTURE, VALID));
    for config in [
        trust.replace("team = 'fixture'", "team = 'unrelated'"),
        trust.replace("public_key = '", "public_key = 'xx"),
        trust.replace("minimum_version = 2", "minimum_version = 0"),
        format!("unknown = true\n{trust}"),
        format!("{top}[source]\ngit_dir = './relative'"),
        format!("{top}[source]\nhttps = 'http://127.0.0.1/'"),
        format!("{top}[source]\nhttps = 'https://{PROJECT_TERM}@example.invalid/'"),
        format!("{top}[source]\nhttps = 'https://example.invalid/'\ngit_dir = '/tmp'"),
        "x".repeat(8193),
    ] {
        fs::write(&path, config).unwrap();
        assert!(team.load().is_err());
        team.pull(2);
        assert!(fs::read(team.dir.join("current")).unwrap() == original);
    }
    fs::remove_file(&path).unwrap();
    assert!(team.load().is_err());
    team.pull(2);
    fs::write(
        &path,
        trust.replace("minimum_version = 2", "minimum_version = 3"),
    )
    .unwrap();
    assert!(team.load().is_err());
    team.pull(0);
    assert!(team.load().is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["a", "b", "current"] {
            assert_eq!(
                fs::metadata(team.dir.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::rename(team.dir.join("b"), team.dir.join("saved")).unwrap();
        std::os::unix::fs::symlink("saved", team.dir.join("b")).unwrap();
        assert!(team.load().is_err());
    }
}

#[test]
fn concurrent_pulls_commit_once_and_keep_a_complete_snapshot() {
    let team = Team::new("team-concurrent");
    team.publish(&team.signed(3, FUTURE, VALID));
    let children: Vec<_> = (0..5)
        .map(|_| {
            team.fixture
                .command()
                .args(["policy", "pull"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut codes: Vec<_> = children
        .into_iter()
        .map(|child| child.wait_with_output().unwrap().status.code().unwrap())
        .collect();
    codes.sort();
    assert_eq!(codes, [0, 2, 2, 2, 2]);
    assert!(team.load().is_ok());
    assert!(!team.dir.join("incoming").exists());
    assert!(!team.dir.join("pending").exists());
}

#[test]
fn required_team_cannot_silently_disappear() {
    let team = Team::new("team-required");
    team.publish(&team.signed(3, FUTURE, VALID));
    team.pull(0);
    let input = team.fixture.project().join("CLAUDE.md");
    fs::write(&input, PROJECT_TERM).unwrap();
    let scan = || {
        team.fixture
            .command()
            .env("LOCALSHIELD_REQUIRE_TEAM", "1")
            .arg("scan")
            .arg(&input)
            .output()
            .unwrap()
    };
    assert_eq!(scan().status.code(), Some(1));
    fs::rename(&team.dir, team.dir.with_file_name("offline")).unwrap();
    let output = scan();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains(PROJECT_TERM));
}

#[test]
fn abandoned_staging_files_do_not_block_the_next_verified_update() {
    let team = Team::new("team-recovery");
    team.publish(&team.signed(2, FUTURE, VALID));
    team.pull(0);
    for name in ["pending", "incoming"] {
        fs::write(team.dir.join(name), "synthetic partial write").unwrap();
    }
    assert!(team.load().is_ok());
    team.publish(&team.signed(3, FUTURE, "preset='dach-kmu-dsgvo'"));
    team.pull(0);
    assert_eq!(team.load().unwrap().preset, PolicyPreset::DachKmuDsgvo);
}

#[test]
fn policy_pull_help_flag_prints_usage() {
    for args in [
        &["policy", "--help"][..],
        &["policy", "-h"][..],
        &["policy", "pull", "--help"][..],
        &["policy", "pull", "-h"][..],
    ] {
        let output = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "failed for {args:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("localshield policy pull"),
            "missing usage for {args:?}"
        );
    }
}

#[test]
fn crlf_bootstrap_cursor_and_clean_staging_on_failure() {
    let team = Team::new("team-crlf-staging");
    // Windows enrollment (`echo 0 > team\current` / PowerShell `Set-Content`) writes CRLF.
    fs::write(team.dir.join("current"), "0\r\n").unwrap();
    team.publish(&team.signed(2, FUTURE, VALID));
    team.pull(0);
    assert_eq!(team.load().unwrap().preset, PolicyPreset::DevStrict);

    // An obstructed target slot must fail cleanly without leaving an orphaned `incoming` file.
    team.publish(&team.signed(3, FUTURE, "preset='dach-kmu-dsgvo'"));
    fs::create_dir(team.dir.join("b")).unwrap();
    team.pull(2);
    assert!(!team.dir.join("incoming").exists());
    assert!(!team.dir.join("pending").exists());
    fs::remove_dir(team.dir.join("b")).unwrap();
    team.pull(0);
    assert_eq!(team.load().unwrap().preset, PolicyPreset::DachKmuDsgvo);
}

#[test]
fn broken_cursor_fails_locally_before_any_https_connection() {
    let team = Team::new("team-preflight");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let path = team.dir.join("trust.toml");
    let trust = fs::read_to_string(&path).unwrap();
    let (header, _) = trust.split_once("[source]").unwrap();
    fs::write(
        &path,
        format!("{header}[source]\nhttps = 'https://{addr}/team.bundle'\n"),
    )
    .unwrap();

    // Remove or corrupt `current`: pull must fail locally with zero TCP connections.
    for broken in [
        None,
        Some("corrupt\n"),
        Some("9 a 0000000000000000000000000000000000000000000000000000000000000000\n"),
    ] {
        match broken {
            None => fs::remove_file(team.dir.join("current")).unwrap(),
            Some(text) => fs::write(team.dir.join("current"), text).unwrap(),
        }
        team.pull(2);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[cfg(unix)]
#[test]
fn git_source_honors_path_allows_admin_owned_mirror_and_strips_git_env() {
    use std::os::unix::fs::PermissionsExt;

    let team = Team::new("team-git-env");
    team.publish(&team.signed(2, FUTURE, VALID));

    let real_git = std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("git"))
                .find(|candidate| candidate.is_file())
        })
        .unwrap_or_else(|| PathBuf::from("/usr/bin/git"));

    let bin_dir = team.fixture.0.join("custom-bin");
    fs::create_dir(&bin_dir).unwrap();
    let argv_log = team.fixture.0.join("git-argv.log");
    let env_log = team.fixture.0.join("git-env.log");
    let wrapper = bin_dir.join("git");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n/usr/bin/env > '{}'\nexec '{}' \"$@\"\n",
            argv_log.display(),
            env_log.display(),
            real_git.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let output = team
        .fixture
        .command()
        .env("PATH", &bin_dir)
        .env("GIT_DIR", team.fixture.0.join("unrelated.git"))
        .env("GIT_CONFIG_PARAMETERS", "'core.pager=false'")
        .args(["policy", "pull"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(argv_log.exists(), "git wrapper on custom PATH was not used");

    let recorded_args = fs::read_to_string(&argv_log).unwrap();
    assert!(
        recorded_args.lines().any(|line| line == "safe.directory=*"),
        "expected safe.directory=* for admin-owned mirrors, got:\n{recorded_args}"
    );
    assert!(
        recorded_args
            .lines()
            .any(|line| line == "--no-replace-objects")
    );
    assert!(
        recorded_args
            .lines()
            .any(|line| line == "core.fsmonitor=false")
    );

    let recorded_env = fs::read_to_string(&env_log).unwrap();
    assert!(!recorded_env.contains("GIT_DIR="));
    assert!(!recorded_env.contains("GIT_CONFIG_PARAMETERS="));
    assert!(recorded_env.contains("GIT_CONFIG_NOSYSTEM=1"));
    assert!(recorded_env.contains("GIT_NO_LAZY_FETCH=1"));
    assert!(recorded_env.contains("GIT_ALLOW_PROTOCOL="));
}
