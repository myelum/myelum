//! GM11: non-UTF-8 data paths are used byte for byte, for the override and the SQLite sidecars.
//! Unix only. Every run isolates `HOME` and `XDG_DATA_HOME`, so no fallback reaches a real ledger.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

struct Sandbox {
    _tmp: TempDir,
    base: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir(base.join("repo")).unwrap();
        Self { _tmp: tmp, base }
    }

    /// A directory name that is not valid UTF-8, and the twin its lossy form would name.
    fn raw_and_twin(&self) -> (PathBuf, PathBuf) {
        let raw = self.base.join(OsStr::from_bytes(b"raw-\xff"));
        (raw, self.base.join("raw-\u{FFFD}"))
    }

    /// Runs the CLI with the platform data directory under `xdg` and an optional override.
    fn run(&self, xdg: &Path, data_override: Option<&OsStr>, args: &[&str]) -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_engram"));
        command
            .env("HOME", self.base.join("home"))
            .env("XDG_DATA_HOME", xdg)
            .env_remove("ENGRAM_DATA_DIR")
            .env_remove("ENGRAM_CMDLOG")
            .arg("--root")
            .arg(self.base.join("repo"))
            .args(args);
        if let Some(value) = data_override {
            command.env("ENGRAM_DATA_DIR", value);
        }
        serde_json::from_slice(&command.output().unwrap().stdout).unwrap()
    }

    /// Runs a command that must succeed against the platform data directory under `xdg`.
    fn ok(&self, xdg: &Path, args: &[&str]) -> Value {
        let envelope = self.run(xdg, None, args);
        assert_eq!(envelope["ok"], true, "{args:?}: {envelope}");
        envelope
    }
}

fn only_entry(dir: &Path) -> PathBuf {
    fs::read_dir(dir).unwrap().next().unwrap().unwrap().path()
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn v16_non_utf8_data_dir_override_is_used_exactly() {
    let sb = Sandbox::new();
    let (raw, _) = sb.raw_and_twin();
    let xdg = sb.base.join("xdg");

    for command in ["init", "boot"] {
        let envelope = sb.run(&xdg, Some(raw.as_os_str()), &[command]);
        assert_eq!(envelope["ok"], true, "{command}: {envelope}");
    }

    assert!(raw.join("roots.json").is_file());
    assert!(!xdg.exists(), "fell back to the platform data directory");
}

#[test]
fn v16_blank_data_dir_override_still_means_unset() {
    for blank in ["", "  \t"] {
        let sb = Sandbox::new();
        let xdg = sb.base.join("xdg");

        let envelope = sb.run(&xdg, Some(OsStr::new(blank)), &["init"]);

        assert_eq!(envelope["ok"], true, "{envelope}");
        assert!(xdg.join("engram/roots.json").is_file(), "{blank:?}");
    }
}

#[test]
fn v16_non_utf8_ledger_sidecars_are_verified() {
    let sb = Sandbox::new();
    let (xdg, _) = sb.raw_and_twin();
    sb.ok(&xdg, &["init"]);
    let project = only_entry(&xdg.join("engram/projects"));

    for name in ["engram.db-wal", "engram.db-shm"] {
        let sidecar = project.join(name);
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&sidecar)
            .unwrap();
        set_mode(&sidecar, 0o644);

        let envelope = sb.run(&xdg, None, &["boot"]);

        assert_eq!(envelope["error"]["code"], "permission_denied", "{envelope}");
        let message = envelope["error"]["message"].as_str().unwrap();
        assert!(message.ends_with(name), "{message}");
        set_mode(&sidecar, 0o600);
    }
}

#[test]
fn v16_non_utf8_cache_rebuild_replaces_its_own_files_only() {
    let sb = Sandbox::new();
    let (xdg, twin) = sb.raw_and_twin();
    sb.ok(&xdg, &["init"]);
    sb.ok(&xdg, &["index", "--all"]);
    let cache_dir = only_entry(&only_entry(&xdg.join("engram/projects")).join("worktrees"));
    let twin_dir = twin.join(cache_dir.strip_prefix(&xdg).unwrap());
    fs::create_dir_all(&twin_dir).unwrap();
    let bystander = twin_dir.join("cache.db");
    fs::write(&bystander, "not ours").unwrap();
    let cache = cache_dir.join("cache.db");
    fs::write(&cache, "garbage, not a database".repeat(64)).unwrap();
    for name in ["cache.db-wal", "cache.db-shm"] {
        let _ = fs::remove_file(cache_dir.join(name));
    }

    let envelope = sb.run(&xdg, None, &["index", "--all"]);

    assert_eq!(
        fs::read_to_string(&bystander).ok().as_deref(),
        Some("not ours"),
        "rebuild removed a file outside its data directory: {envelope}"
    );
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert!(fs::read(&cache).unwrap().starts_with(b"SQLite format 3\0"));
}

#[test]
fn v16_non_utf8_status_counts_the_wal_sidecars() {
    let sb = Sandbox::new();
    let (xdg, _) = sb.raw_and_twin();
    sb.ok(&xdg, &["init"]);
    sb.ok(&xdg, &["index", "--all"]);
    let project = only_entry(&xdg.join("engram/projects"));
    let cache_dir = only_entry(&project.join("worktrees"));
    // A WAL without the SQLite magic holds no frames, so the databases still open.
    fs::write(project.join("engram.db-wal"), [0_u8; 100]).unwrap();
    fs::write(cache_dir.join("cache.db-wal"), [0_u8; 200]).unwrap();

    let envelope = sb.ok(&xdg, &["status"]);

    assert_eq!(envelope["data"]["ledgerWalBytes"], 100, "{envelope}");
    assert_eq!(envelope["data"]["cacheWalBytes"], 200, "{envelope}");
}
