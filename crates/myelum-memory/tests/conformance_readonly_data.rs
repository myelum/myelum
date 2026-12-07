//! Read-only data directory conformance (v1.5): read commands work when the whole engram data
//! directory is unwritable (sandboxed agents), take the shared maintenance lock, and create nothing.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn run_cli(root: &Path, data: &Path, args: &[&str]) -> (Value, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .output()
        .unwrap();
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "non-JSON stdout for {args:?}: {e}: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (parsed, out.status.code().unwrap_or(-1))
}

/// Sorted relative paths of every entry under `dir`, to prove nothing was created.
fn tree(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            out.push(path.strip_prefix(dir).unwrap().display().to_string());
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Makes the data tree unwritable (dirs 0500, files 0400) and restores 0700/0600 on drop.
struct Frozen(PathBuf);

impl Frozen {
    fn new(data: &Path) -> Self {
        set_modes(data, 0o500, 0o400);
        Self(data.to_path_buf())
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        set_modes(&self.0, 0o700, 0o600);
    }
}

fn set_modes(dir: &Path, dir_mode: u32, file_mode: u32) {
    if dir_mode & 0o200 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode)).unwrap();
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            set_modes(&path, dir_mode, file_mode);
        } else {
            fs::set_permissions(&path, fs::Permissions::from_mode(file_mode)).unwrap();
        }
    }
    if dir_mode & 0o200 == 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode)).unwrap();
    }
}

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
    memory_id: String,
}

fn fixture() -> Fixture {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn lantern_probe() -> u8 { 7 }\n",
    )
    .unwrap();
    let (v, rc) = run_cli(&root, &data, &["init"]);
    assert_eq!(rc, 0, "{v}");
    let (v, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Lantern probe",
            "--text",
            "The lantern probe survives read-only data directories.",
        ],
    );
    assert_eq!(rc, 0, "{v}");
    let memory_id = first_memory_id(&root, &data);
    let (v, rc) = run_cli(&root, &data, &["index"]);
    assert_eq!(rc, 0, "{v}");
    Fixture {
        _tmp: tmp,
        root,
        data,
        memory_id,
    }
}

fn first_memory_id(root: &Path, data: &Path) -> String {
    let (v, rc) = run_cli(root, data, &["--read-only", "memory-search", "lantern"]);
    assert_eq!(rc, 0, "{v}");
    v["data"]["items"][0]["id"].as_str().unwrap().to_owned()
}

fn read_commands(memory_id: &str) -> Vec<Vec<String>> {
    let cmds: [&[&str]; 9] = [
        &["status"],
        &["boot"],
        &["memory-search", "lantern"],
        &["ready"],
        &["claims"],
        &["handoff"],
        &["inspect", "--kind", "memory", "--id", memory_id],
        &["recall", "lantern_probe"],
        &["outline", "src/lib.rs"],
    ];
    cmds.iter()
        .map(|c| c.iter().map(|s| (*s).to_owned()).collect())
        .collect()
}

/// Result `data` without wall-clock observation stamps, which differ between runs.
fn ledger_data(v: &Value) -> Value {
    let mut data = v["data"].clone();
    if let Some(obj) = data.as_object_mut() {
        obj.remove("observedAt");
        obj.remove("asOf");
    }
    data
}

fn run_all(fx: &Fixture, read_only: bool) -> Vec<(Value, i32)> {
    read_commands(&fx.memory_id)
        .iter()
        .map(|cmd| {
            let mut args: Vec<&str> = Vec::new();
            if read_only {
                args.push("--read-only");
            }
            args.extend(cmd.iter().map(String::as_str));
            run_cli(&fx.root, &fx.data, &args)
        })
        .collect()
}

/// Opens the ledger once read-only on the writable dir, which leaves the WAL sidecars in place
/// exactly like a long-lived read-only MCP server does for the real ledger.
fn leave_sidecars(fx: &Fixture) {
    let (v, rc) = run_cli(&fx.root, &fx.data, &["--read-only", "status"]);
    assert_eq!(rc, 0, "{v}");
    let project = project_dir(&fx.data);
    assert!(project.join("engram.db-wal").exists());
    assert!(project.join("engram.db-shm").exists());
}

fn project_dir(data: &Path) -> PathBuf {
    let projects = data.join("projects");
    fs::read_dir(projects)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

#[test]
fn read_only_data_dir_serves_the_same_read_results() {
    let fx = fixture();
    leave_sidecars(&fx);
    let baseline = run_all(&fx, true);
    for (v, rc) in &baseline {
        assert_eq!(*rc, 0, "baseline read failed: {v}");
    }
    let before = tree(&fx.data);
    let frozen = Frozen::new(&fx.data);

    let after = run_all(&fx, true);
    for ((want, _), (got, rc)) in baseline.iter().zip(&after) {
        assert_eq!(*rc, 0, "read-only data dir read failed: {got}");
        assert_eq!(
            ledger_data(want),
            ledger_data(got),
            "read-only data dir changed result"
        );
    }

    // Without --read-only, read commands fall back to read-only behaviour.
    let fallback = run_all(&fx, false);
    for ((want, _), (got, rc)) in baseline.iter().zip(&fallback) {
        assert_eq!(*rc, 0, "fallback read failed: {got}");
        assert_eq!(
            ledger_data(want),
            ledger_data(got),
            "fallback changed result"
        );
    }

    // Writes keep failing with a message that names the read-only data directory.
    let (w, rc) = run_cli(
        &fx.root,
        &fx.data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "T",
            "--text",
            "Body text.",
        ],
    );
    assert_ne!(rc, 0, "{w}");
    assert_eq!(w["error"]["code"], "permission_denied", "{w}");
    assert!(
        w["error"]["message"]
            .as_str()
            .unwrap()
            .contains("read-only"),
        "{w}"
    );
    drop(frozen);
    assert_eq!(before, tree(&fx.data), "read-only runs created files");
}

#[test]
fn read_only_data_dir_still_honours_exclusive_maintenance_lock() {
    let fx = fixture();
    leave_sidecars(&fx);
    let lock_path = project_dir(&fx.data).join("maintenance.lock");
    let _frozen = Frozen::new(&fx.data);
    let holder = File::open(&lock_path).unwrap();
    holder.try_lock().unwrap();
    let (v, rc) = run_cli(&fx.root, &fx.data, &["--read-only", "boot"]);
    assert_ne!(rc, 0, "{v}");
    assert_eq!(v["error"]["code"], "busy", "{v}");
    holder.unlock().unwrap();
    let (v, rc) = run_cli(&fx.root, &fx.data, &["--read-only", "boot"]);
    assert_eq!(rc, 0, "{v}");
}

/// Freezes the data dir and runs `--read-only boot`, the first thing a sandboxed agent does.
fn assert_sandboxed_boot(root: &Path, data: &Path, after: &str) {
    let _frozen = Frozen::new(data);
    let (v, rc) = run_cli(root, data, &["--read-only", "boot"]);
    assert_eq!(rc, 0, "read-only boot failed after `{after}`: {v}");
}

#[test]
fn read_only_boot_works_right_after_each_writable_command() {
    let fx = fixture();
    let out = fx.data.parent().unwrap();
    let backup = out.join("backup.db").display().to_string();
    let backups = out.join("pre-migrate").display().to_string();
    // No read-only open on the writable directory happens between a write and the sandboxed boot.
    let writes: [&[&str]; 8] = [
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "After write",
            "--text",
            "Body text.",
        ],
        &["init"],
        &["status"],
        &["boot"],
        &["index"],
        &["check"],
        &["backup", "--out", &backup],
        &["migrate", "--backup-dir", &backups],
    ];
    for args in writes {
        let (v, rc) = run_cli(&fx.root, &fx.data, args);
        assert_eq!(rc, 0, "{args:?}: {v}");
        assert_sandboxed_boot(&fx.root, &fx.data, args[0]);
    }

    // A brand-new ledger: genesis publish plus root registration is the only command so far.
    let fresh = out.join("fresh-data");
    let (v, rc) = run_cli(&fx.root, &fresh, &["init"]);
    assert_eq!(rc, 0, "{v}");
    assert_sandboxed_boot(&fx.root, &fresh, "first init");
}

fn worktree_cache_db(data: &Path) -> PathBuf {
    let worktrees = project_dir(data).join("worktrees");
    fs::read_dir(worktrees)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("cache.db")
}

fn remove_cache_sidecars(data: &Path) {
    let db = worktree_cache_db(data);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db.clone().into_os_string();
        sidecar.push(suffix);
        if Path::new(&sidecar).exists() {
            fs::remove_file(sidecar).unwrap();
        }
    }
}

/// Freezes the data dir and runs `--read-only recall`, as a sandboxed agent does after a write.
fn assert_sandboxed_recall(fx: &Fixture, after: &str) {
    let _frozen = Frozen::new(&fx.data);
    let (v, rc) = run_cli(
        &fx.root,
        &fx.data,
        &["--read-only", "recall", "lantern_probe"],
    );
    assert_eq!(rc, 0, "read-only recall failed after `{after}`: {v}");
    assert_eq!(
        v["data"]["items"][0]["name"], "lantern_probe",
        "read-only recall found nothing after `{after}`: {v}"
    );
}

#[test]
fn read_only_recall_works_right_after_each_writable_cache_command() {
    let fx = fixture();
    // The fixture ends with a writable `index`. No read-only open on the writable directory
    // happens between a writable command and the sandboxed recall.
    assert_sandboxed_recall(&fx, "index");
    let writes: [&[&str]; 5] = [
        &["index", "--all"],
        &["index", "--path", "src/lib.rs"],
        &["recall", "lantern_probe"],
        &["recall", "lantern_probe", "--path", "src/lib.rs"],
        &["outline", "src/lib.rs"],
    ];
    for args in writes {
        let (v, rc) = run_cli(&fx.root, &fx.data, args);
        assert_eq!(rc, 0, "{args:?}: {v}");
        assert_sandboxed_recall(&fx, &args.join(" "));
    }

    // A writable command that has to create the cache from nothing.
    for first in [&["recall", "lantern_probe"][..], &["index"][..]] {
        fs::remove_dir_all(worktree_cache_db(&fx.data).parent().unwrap()).unwrap();
        let (v, rc) = run_cli(&fx.root, &fx.data, first);
        assert_eq!(rc, 0, "{first:?}: {v}");
        assert_sandboxed_recall(&fx, &format!("cache created by {first:?}"));
    }

    // A writable command that has to replace a damaged cache.
    fs::write(worktree_cache_db(&fx.data), b"not a database").unwrap();
    let (v, rc) = run_cli(&fx.root, &fx.data, &["index"]);
    assert_eq!(rc, 0, "{v}");
    // Check before `Frozen`, which resets modes when it drops.
    for name in ["cache.db-wal", "cache.db-shm"] {
        let path = worktree_cache_db(&fx.data).with_file_name(name);
        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    assert_sandboxed_recall(&fx, "rebuild of a damaged cache");
}

#[test]
fn read_only_recall_reports_an_unreadable_cache_instead_of_an_empty_success() {
    let fx = fixture();
    // As a writer killed between closing the cache and restoring the sidecars would leave it.
    remove_cache_sidecars(&fx.data);
    let before = tree(&fx.data);
    {
        let _frozen = Frozen::new(&fx.data);
        // Without --read-only the CLI falls back to read-only and must say the same.
        for args in [
            &["--read-only", "recall", "lantern_probe"][..],
            &["recall", "lantern_probe"][..],
        ] {
            let (v, rc) = run_cli(&fx.root, &fx.data, args);
            assert_ne!(rc, 0, "unreadable cache returned success: {v}");
            assert_eq!(v["error"]["code"], "io_error", "{v}");
            let msg = v["error"]["message"].as_str().unwrap();
            assert!(
                msg.contains("cache.db") && msg.contains("engram index"),
                "{v}"
            );
        }
        // Path-scoped reads need no cache: they still answer from the live file.
        for args in [
            &["--read-only", "outline", "src/lib.rs"][..],
            &[
                "--read-only",
                "recall",
                "lantern_probe",
                "--path",
                "src/lib.rs",
            ][..],
        ] {
            let (v, rc) = run_cli(&fx.root, &fx.data, args);
            assert_eq!(rc, 0, "{args:?}: {v}");
            assert_eq!(v["data"]["items"][0]["name"], "lantern_probe", "{v}");
        }
    }
    assert_eq!(before, tree(&fx.data), "read-only runs created files");

    // The advised command repairs it.
    let (v, rc) = run_cli(&fx.root, &fx.data, &["index"]);
    assert_eq!(rc, 0, "{v}");
    assert_sandboxed_recall(&fx, "index after missing sidecars");

    // Read-only mode never bypasses a missing lifecycle lock, and says so.
    fs::remove_file(worktree_cache_db(&fx.data).with_file_name("cache.lock")).unwrap();
    let _frozen = Frozen::new(&fx.data);
    let (v, rc) = run_cli(
        &fx.root,
        &fx.data,
        &["--read-only", "recall", "lantern_probe"],
    );
    assert_ne!(rc, 0, "unreadable cache returned success: {v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains("cache.lock"), "{v}");
}

#[test]
fn restore_leaves_private_wal_sidecars_beside_the_restored_ledger() {
    let fx = fixture();
    let out = fx.data.parent().unwrap();
    let backup = out.join("backup.db").display().to_string();
    let dest = out.join("restored");
    let (v, rc) = run_cli(&fx.root, &fx.data, &["backup", "--out", &backup]);
    assert_eq!(rc, 0, "{v}");
    let dest_arg = dest.display().to_string();
    let (v, rc) = run_cli(
        &fx.root,
        &fx.data,
        &["restore", "--from", &backup, "--dest-dir", &dest_arg],
    );
    assert_eq!(rc, 0, "{v}");
    for name in ["engram.db-wal", "engram.db-shm"] {
        let meta = fs::metadata(dest.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{name}");
    }
}

#[test]
fn read_only_mode_reports_missing_lock_and_sidecars_without_creating_them() {
    let fx = fixture();
    leave_sidecars(&fx);
    let project = project_dir(&fx.data);
    fs::remove_file(project.join("maintenance.lock")).unwrap();
    let before = tree(&fx.data);
    {
        let _frozen = Frozen::new(&fx.data);
        let (v, rc) = run_cli(&fx.root, &fx.data, &["--read-only", "boot"]);
        assert_ne!(rc, 0, "{v}");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains("maintenance.lock") && msg.contains("missing"),
            "{v}"
        );
    }
    assert_eq!(before, tree(&fx.data), "missing lock was created");

    // Restore the lock; drop the WAL sidecars, as a writer killed before restoring them would.
    File::create(project.join("maintenance.lock")).unwrap();
    fs::remove_file(project.join("engram.db-wal")).unwrap();
    fs::remove_file(project.join("engram.db-shm")).unwrap();
    let before = tree(&fx.data);
    {
        let _frozen = Frozen::new(&fx.data);
        let (v, rc) = run_cli(&fx.root, &fx.data, &["--read-only", "boot"]);
        assert_ne!(rc, 0, "{v}");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains("sidecar") && msg.contains("read-only"), "{v}");
    }
    assert_eq!(before, tree(&fx.data), "missing sidecars were created");
}
