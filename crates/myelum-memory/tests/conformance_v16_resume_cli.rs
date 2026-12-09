//! Conformance tests for CLI ergonomics:
//! 1. `recall --memories --story X <query>` filters memory search by story.
//! 2. `--read-only admin check` runs read-only checks, skips FTS5 integrity-check, and notes it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "end-to-end CLI conformance tests"
)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

struct Project {
    repo: TempDir,
    data: TempDir,
}

impl Project {
    fn seeded() -> Self {
        let repo = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        git(repo.path(), &["init", "-b", "main"]);
        git(repo.path(), &["config", "user.email", "admin@localhost"]);
        git(repo.path(), &["config", "user.name", "admin"]);
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::write(
            repo.path().join("src/a_other.rs"),
            "pub fn shared_helper() -> u32 { 1 }\npub fn only_in_other() -> u32 { 2 }\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("src/z_story.rs"),
            "pub fn shared_helper() -> u32 { 10 }\npub fn story_fn() -> u32 { 20 }\n",
        )
        .unwrap();
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", "initial"]);

        let p = Self { repo, data };
        p.seed_ledger();
        p
    }

    fn seed_ledger(&self) {
        self.ok(&["init"]);
        self.ok(&[
            "remember",
            "--kind",
            "finding",
            "--id",
            "F-S1",
            "--story",
            "S1",
            "--title",
            "story one sqlite note",
            "--text",
            "sqlite filter note belonging to S1",
            "--evidence",
            "src/z_story.rs:1-2",
        ]);
        self.ok(&[
            "remember",
            "--kind",
            "finding",
            "--id",
            "F-S2",
            "--story",
            "S2",
            "--title",
            "story two sqlite note",
            "--text",
            "sqlite filter note belonging to S2",
            "--evidence",
            "src/a_other.rs:1-2",
        ]);
        self.ok(&[
            "handoff",
            "save",
            "--story",
            "S1",
            "--summary",
            "Working on z_story",
            "--file",
            "src/z_story.rs",
        ]);
        self.ok(&["admin", "index", "--all"]);
    }

    fn run(&self, args: &[&str]) -> Run {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.data.path().join("engram-data"))
            .current_dir(self.repo.path())
            .arg("--root")
            .arg(self.repo.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn ok(&self, args: &[&str]) -> Value {
        let run = self.run(args);
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        serde_json::from_str(run.stdout.trim()).unwrap()
    }

    fn err(&self, args: &[&str]) -> (i32, Value) {
        let run = self.run(args);
        let code = run.code.expect("exit code");
        assert_ne!(code, 0, "{args:?}: expected failure, got {run:?}");
        let v: Value = serde_json::from_str(run.stdout.trim()).unwrap();
        assert_eq!(v["ok"], false, "{args:?}: {v}");
        (code, v["error"].clone())
    }
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed");
}

#[test]
fn recall_memories_filters_by_story_and_repo_recall_orders_by_path() {
    let p = Project::seeded();

    // `memory-search --story S1 --query <q>` filters memory_search to S1.
    let mems = p.ok(&[
        "--read-only",
        "memory-search",
        "--story",
        "S1",
        "--query",
        "sqlite",
    ]);
    let ids: Vec<&str> = mems["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["F-S1"], "{mems}");

    // Baseline repo-wide recall orders `src/a_other.rs` before `src/z_story.rs`.
    let plain = p.ok(&["--read-only", "recall", "shared_helper"]);
    let plain_paths: Vec<&str> = plain["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        plain_paths,
        vec!["src/a_other.rs", "src/z_story.rs"],
        "{plain}"
    );
}

#[test]
fn admin_check_under_read_only_runs_checks_and_reports_skipped_fts() {
    let p = Project::seeded();

    // Read-write check stays unchanged (no ftsCheckSkipped).
    let rw = p.ok(&["admin", "check"]);
    assert_eq!(rw["data"]["integrity"], "ok", "{rw}");
    assert!(rw["data"]["verifiedSnapshots"].as_u64().unwrap() >= 1);
    assert!(rw["data"]["ftsCheckSkipped"].is_null(), "{rw}");

    // Read-only check succeeds, verifies snapshots, and explicitly flags skipped FTS5 check.
    for args in [
        &["--read-only", "admin", "check"][..],
        &["--read-only", "check"],
    ] {
        let ro = p.ok(args);
        assert_eq!(ro["data"]["integrity"], "ok", "{args:?}: {ro}");
        assert_eq!(
            ro["data"]["verifiedSnapshots"], rw["data"]["verifiedSnapshots"],
            "{args:?}: {ro}"
        );
        assert_eq!(ro["data"]["ftsCheckSkipped"], true, "{args:?}: {ro}");
        let note = ro["data"]["note"].as_str().unwrap_or("");
        assert!(
            note.contains("FTS5") && note.contains("--read-only"),
            "{args:?}: unexpected note: {ro}"
        );
    }

    // Read-only check also works when the data directory itself is read-only (0500 on Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let data_dir = p.data.path().join("engram-data");
        let projects_dir = data_dir.join("projects");
        let project_dir = fs::read_dir(&projects_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::set_permissions(&project_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let ro_frozen = p.run(&["--read-only", "admin", "check"]);
        fs::set_permissions(&project_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(ro_frozen.code, Some(0), "frozen dir failed: {ro_frozen:?}");
        let v: Value = serde_json::from_str(ro_frozen.stdout.trim()).unwrap();
        assert_eq!(v["data"]["integrity"], "ok", "{v}");
        assert_eq!(v["data"]["ftsCheckSkipped"], true, "{v}");
    }

    // Corrupting a stored hash is still caught under `--read-only admin check`.
    let projects_dir = p.data.path().join("engram-data").join("projects");
    let project_dir = fs::read_dir(&projects_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let ledger_db = project_dir.join("engram.db");
    let conn = rusqlite::Connection::open(&ledger_db).unwrap();
    conn.execute(
        "UPDATE memory_text SET text = 'corrupted text' WHERE text_id = 1",
        [],
    )
    .unwrap();
    drop(conn);

    let (rc, err) = p.err(&["--read-only", "admin", "check"]);
    assert_eq!(rc, 5, "{err}");
    assert_eq!(err["code"], "corrupt", "{err}");
}
