//! Explicit team policy updates. Trust is provisioned locally, never by a project or a pull.
//! See ../TEAM-POLICY.md for the signed byte format and deployment assumptions.
mod transport;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use localshield_core::{Detector, DetectorError, DetectorStage, Finding, ScanInput};
use localshield_detector::ner::sha256::{parse_sha256_hex, sha256_hex};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::{self, LoadedPolicy};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_BUNDLE: u64 = config::MAX_CONFIG_BYTES + 256;
const IO_ERROR: &str = "team policy storage unavailable";
const INVALID: &str = "invalid signed team policy";
const TRUST: &str = "invalid team trust configuration";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    team: String,
    public_key: String,
    minimum_version: u64,
    source: transport::Source,
}

impl Trust {
    fn read(dir: &Path) -> Result<Self> {
        let bytes = read(&dir.join("trust.toml"), 8192)?;
        let trust: Self =
            toml::from_str(std::str::from_utf8(&bytes).map_err(|_| TRUST)?).map_err(|_| TRUST)?;
        if !(1..=64).contains(&trust.team.len())
            || !trust
                .team
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            || trust.minimum_version == 0
            || trust.public_key.len() != 64
        {
            return Err(TRUST);
        }
        parse_sha256_hex(&trust.public_key).map_err(|_| TRUST)?;
        trust.source.validate()?;
        Ok(trust)
    }

    fn authenticate<'a>(&self, bytes: &'a [u8]) -> Result<(u64, Expiry, &'a str)> {
        let (signature, message) = bytes.split_at_checked(64).ok_or(INVALID)?;
        let key = parse_sha256_hex(&self.public_key).map_err(|_| TRUST)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(message, signature)
            .map_err(|_| "team policy signature rejected")?;
        let mut fields = std::str::from_utf8(message)
            .map_err(|_| INVALID)?
            .splitn(5, '\n');
        if fields.next() != Some("localshield-team-v1") || fields.next() != Some(&self.team) {
            return Err(INVALID);
        }
        let version = number(fields.next())?;
        let expiry = Expiry(number(fields.next())?);
        let raw = fields.next().ok_or(INVALID)?;
        Ok((version, expiry, raw))
    }

    fn verify(&self, bytes: &[u8]) -> Result<(u64, LoadedPolicy)> {
        let (version, expiry, raw) = self.authenticate(bytes)?;
        if version < self.minimum_version || raw.len() as u64 > config::MAX_CONFIG_BYTES {
            return Err(INVALID);
        }
        expiry.check()?;
        let mut loaded = config::compile_team(raw)?;
        loaded.team_expiry = Some(expiry);
        Ok((version, loaded))
    }
}

fn number(field: Option<&str>) -> Result<u64> {
    let value = field.ok_or(INVALID)?;
    let parsed = value.parse::<u64>().map_err(|_| INVALID)?;
    if parsed == 0 || parsed.to_string() != value {
        return Err(INVALID);
    }
    Ok(parsed)
}

// Enforce the signed deadline even in a long-lived HTTP/MCP process.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expiry(u64);

impl Expiry {
    fn check(self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| INVALID)?;
        if now.as_secs() >= self.0 {
            return Err("expired team policy");
        }
        Ok(())
    }
}

impl Detector for Expiry {
    fn id(&self) -> &str {
        "team.expiry"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, _: &ScanInput<'_>) -> std::result::Result<Vec<Finding>, DetectorError> {
        self.check().map_err(|reason| DetectorError::Unavailable {
            detector: self.id().into(),
            reason: reason.into(),
        })?;
        Ok(Vec::new())
    }
}

fn open_regular(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| IO_ERROR)?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|_| IO_ERROR)
    }
}

#[cfg(unix)]
fn open_dir(dir: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| IO_ERROR)?;
    Ok(File::from(fd))
}

fn read(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).map_err(|_| IO_ERROR)?;
    if !meta.is_file() || meta.len() > limit {
        return Err(IO_ERROR);
    }
    let file = open_regular(path)?;
    let open_meta = file.metadata().map_err(|_| IO_ERROR)?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(IO_ERROR);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(open_meta.len() as usize));
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| IO_ERROR)?;
    if bytes.len() as u64 != open_meta.len() {
        return Err(IO_ERROR);
    }
    Ok(bytes)
}

// The trusted cursor doubles as the high-water mark. Missing is never treated as bootstrap.
// Two bounded slots let the old cursor remain usable until the single atomic commit.
struct Cursor {
    version: u64,
    slot: &'static str,
    digest: String,
}

impl Cursor {
    fn active(&self, dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = read(&dir.join(self.slot), MAX_BUNDLE)?;
        if sha256_hex(&bytes) != self.digest {
            return Err(INVALID);
        }
        Ok(bytes)
    }

    fn read(dir: &Path) -> Result<Self> {
        let bytes = read(&dir.join("current"), 128)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| IO_ERROR)?;
        let line = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        if line == "0" {
            for slot in ["a", "b"] {
                if !matches!(fs::symlink_metadata(dir.join(slot)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                {
                    return Err(IO_ERROR);
                }
            }
            return Ok(Self {
                version: 0,
                slot: "b",
                digest: String::new(),
            });
        }
        let mut fields = line.split(' ');
        let version = number(fields.next())?;
        let slot = match fields.next() {
            Some("a") => "a",
            Some("b") => "b",
            _ => return Err(IO_ERROR),
        };
        let digest = fields.next().ok_or(IO_ERROR)?;
        if digest.len() != 64 || parse_sha256_hex(digest).is_err() || fields.next().is_some() {
            return Err(IO_ERROR);
        }
        Ok(Self {
            version,
            slot,
            digest: digest.into(),
        })
    }
    fn verify_high_water(&self, dir: &Path, trust: &Trust) -> Result<()> {
        // An expired or superseded policy still authenticates its high-water mark.
        if self.version != 0 && trust.authenticate(&self.active(dir)?)?.0 != self.version {
            return Err(INVALID);
        }
        Ok(())
    }
}

fn directory(global: &Path) -> Result<Option<PathBuf>> {
    let path = global.with_file_name("team");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() && path.is_absolute() => Ok(Some(path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(IO_ERROR),
    }
}

pub(crate) fn is_present(global: &Path) -> Result<bool> {
    Ok(directory(global)?.is_some())
}

pub(crate) fn load(global: &Path) -> Result<Option<LoadedPolicy>> {
    let Some(dir) = directory(global)? else {
        return Ok(None);
    };
    let trust = Trust::read(&dir)?;
    let current = Cursor::read(&dir)?;
    if current.version == 0 {
        return Err("team policy not installed");
    }
    let bytes = current.active(&dir)?;
    let (version, loaded) = trust.verify(&bytes)?;
    if version != current.version {
        return Err(INVALID);
    }
    Ok(Some(loaded))
}

fn create(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|_| IO_ERROR)
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    open_dir(dir)?.sync_all().map_err(|_| IO_ERROR)?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

// Keep the handle alive until after the commit. The OS releases it even on a crash.
#[cfg(unix)]
fn lock(dir: &Path) -> Result<File> {
    let file = open_dir(dir)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "team policy update lock unavailable")?;
    Ok(file)
}

#[cfg(windows)]
fn lock(dir: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join("update.lock"))
        .map_err(|_| "team policy update lock unavailable")
}

#[cfg(not(any(unix, windows)))]
fn lock(_: &Path) -> Result<File> {
    Err("team policy locking unsupported")
}

fn clear_staging(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => fs::remove_file(path).map_err(|_| IO_ERROR),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(IO_ERROR),
    }
}

fn replace(staging: &Path, target: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = create(staging)?;
    let write_res = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(staging, target)
        });
    if write_res.is_err() {
        let _ = fs::remove_file(staging);
        return Err(IO_ERROR);
    }
    Ok(())
}

fn install(dir: &Path, bytes: &[u8]) -> Result<u64> {
    let _guard = lock(dir)?;
    // Re-read trust and version data under the lock after a potentially slow fetch.
    let trust = Trust::read(dir)?;
    let current = Cursor::read(dir)?;
    current.verify_high_water(dir, &trust)?;
    let (version, _) = trust.verify(bytes)?;
    if version <= current.version {
        return Err("team policy replay or rollback rejected");
    }

    let slot = if current.slot == "a" { "b" } else { "a" };
    let incoming = dir.join("incoming");
    let pending = dir.join("pending");
    clear_staging(&pending)?;
    clear_staging(&incoming)?;
    let slot_path = dir.join(slot);
    replace(&incoming, &slot_path, bytes)?;
    sync_dir(dir)?;
    let cursor = format!("{version} {slot} {}\n", sha256_hex(bytes));
    if let Err(err) = replace(&pending, &dir.join("current"), cursor.as_bytes()) {
        if current.version == 0 {
            let _ = fs::remove_file(&slot_path);
            let _ = sync_dir(dir);
        }
        return Err(err);
    }
    sync_dir(dir).map_err(|_| "team policy activated but durability unconfirmed")?;
    Ok(version)
}

async fn pull() -> Result<u64> {
    let path = config::default_global_policy_path().ok_or(TRUST)?;
    let dir = directory(&path)?.ok_or(TRUST)?;
    let trust = Trust::read(&dir)?;
    // Fail closed locally before any network or Git access when state is missing or damaged.
    let current = Cursor::read(&dir)?;
    current.verify_high_water(&dir, &trust)?;
    let bytes = tokio::time::timeout(Duration::from_secs(15), trust.source.fetch())
        .await
        .map_err(|_| "team policy pull timed out")??;
    install(&dir, &bytes)
}

pub(crate) fn execute() -> ExitCode {
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "team policy runtime unavailable")
        .and_then(|runtime| {
            let result = runtime.block_on(pull());
            runtime.shutdown_timeout(Duration::from_secs(1));
            result
        });
    match result {
        Ok(version) => {
            println!("team policy installed (version {version})");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("localshield: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::{Gate, SessionId};
    use localshield_vault::{FailClosedPipeline, InMemoryVault, PipelineRequest};
    use std::sync::Arc;

    #[tokio::test]
    async fn expired_snapshot_blocks_already_loaded_pipeline_for_every_gate() {
        let mut policy = config::compile_team("preset = 'dev-strict'").unwrap();
        policy.team_expiry = Some(Expiry(1));
        let (detectors, engine) = policy.detectors();
        let pipeline =
            FailClosedPipeline::new(detectors, Arc::new(engine), Arc::new(InMemoryVault::new()))
                .unwrap();
        let session = SessionId::new("synthetic").unwrap();
        for gate in Gate::ALL {
            let input = ScanInput::new("fixture", gate);
            let request = PipelineRequest::new(&session, input);
            let error = pipeline.inspect(&request).unwrap_err();
            assert_eq!(error.http_status(), 503);
        }
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", upstream.local_addr().unwrap());
        let proxy = localshield_proxy::Proxy::with_pipeline(&origin, &origin, session, pipeline)
            .unwrap()
            .bind(0)
            .await
            .unwrap();
        let url = format!("http://{}/v1/messages", proxy.local_addr().unwrap());
        let server = tokio::spawn(proxy.serve());
        let response = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5))
            .build().unwrap().post(url).header("content-type", "application/json")
            .body(r#"{"model":"fixture","max_tokens":1,"messages":[{"role":"user","content":"fixture"}]}"#)
            .send().await.unwrap();
        assert_eq!(response.status(), 503);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream.accept())
                .await
                .is_err()
        );
        server.abort();
    }

    #[test]
    fn replace_removes_staging_on_failure_and_open_regular_rejects_symlinks() {
        let dir =
            std::env::temp_dir().join(format!("localshield-team-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let staging = dir.join("incoming");
        let obstructed_target = dir.join("b");
        fs::create_dir(&obstructed_target).unwrap();
        assert!(replace(&staging, &obstructed_target, b"synthetic").is_err());
        assert!(!staging.exists());

        #[cfg(unix)]
        {
            let real = dir.join("real");
            let link = dir.join("link");
            fs::write(&real, b"0\n").unwrap();
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(open_regular(&link).is_err());
            assert!(read(&link, 128).is_err());

            let dir_link = dir.join("dir_link");
            std::os::unix::fs::symlink(&obstructed_target, &dir_link).unwrap();
            assert!(open_dir(&dir_link).is_err());
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
