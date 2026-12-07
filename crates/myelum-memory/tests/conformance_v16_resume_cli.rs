//! Conformance tests for resume CLI ergonomics:
//! 1. Bare `outline` returns the dirty-tree brief (clean hint when clean).
//! 2. `recall --story X` and `outline --story X` behave like `brief --story X` when bare;
//!    `recall --story X <query>` searches story files first then repo-wide, and
//!    `recall --memories --story X <query>` filters memory search by story.
//! 3. `ticket --story X` aliases `ticket show X` and `ticket list` aliases `ticket ready`.
//! 4. `--read-only admin check` runs read-only checks, skips FTS5 integrity-check, and notes it.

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

mod alias_out;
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
        self.ok(&["ticket", "new", "E1", "--kind", "epic", "--title", "Epic"]);
        self.ok(&[
            "ticket",
            "new",
            "S1",
            "--title",
            "Story one",
            "--epic",
            "E1",
            "--status",
            "doing",
            "--priority",
            "2",
            "--owner",
            "admin",
        ]);
        self.ok(&[
            "ticket",
            "new",
            "S2",
            "--title",
            "Story two",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "1",
        ]);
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

    /// Asserts two CLI forms yield the same result. Raw bytes are the fast path; `observedAt`
    /// and `asOf` are removed before the JSON compare.
    fn assert_same(&self, a: &[&str], b: &[&str]) {
        let pair = (self.run(a), self.run(b));
        alias_out::assert_equivalent(
            alias_out::CliOutput {
                code: pair.0.code,
                stdout: &pair.0.stdout,
                stderr: &pair.0.stderr,
            },
            alias_out::CliOutput {
                code: pair.1.code,
                stdout: &pair.1.stdout,
                stderr: &pair.1.stderr,
            },
            &format!("{a:?} differs from {b:?}"),
        );
        assert_eq!(pair.0.code, Some(0), "{a:?}: {:?}", pair.0);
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
fn bare_outline_returns_dirty_tree_brief_and_clean_hint() {
    let p = Project::seeded();

    // Clean tree: matches zero-arg `brief` with clean: true and hint.
    let clean = p.ok(&["--read-only", "outline"]);
    assert_eq!(clean["data"]["clean"], true, "{clean}");
    assert!(clean["data"]["hint"].is_string(), "{clean}");
    p.assert_same(&["--read-only", "outline"], &["--read-only", "brief"]);

    // Dirty tree: lists the modified file and its live symbols.
    fs::write(
        p.repo.path().join("src/z_story.rs"),
        "pub fn shared_helper() -> u32 { 10 }\npub fn freshly_added() -> u32 { 99 }\n",
    )
    .unwrap();
    let dirty = p.ok(&["--read-only", "outline"]);
    assert_eq!(dirty["data"]["clean"], false, "{dirty}");
    assert_eq!(
        dirty["data"]["modified"],
        serde_json::json!(["src/z_story.rs"]),
        "{dirty}"
    );
    let symbols = dirty["data"]["files"][0]["symbols"].as_array().unwrap();
    assert!(
        symbols.iter().any(|s| s == "freshly_added"),
        "expected freshly_added in dirty outline: {dirty}"
    );

    // Explicit file path still returns the file outline, and `--cursor` without a path is rejected.
    let explicit = p.ok(&["--read-only", "outline", "src/z_story.rs"]);
    assert_eq!(explicit["data"]["items"][1]["name"], "freshly_added");
    let (rc, err) = p.err(&["--read-only", "outline", "--cursor", "bogus"]);
    assert_eq!(rc, 2);
    assert_eq!(err["code"], "invalid_input");
}

#[test]
fn recall_and_outline_with_story_behave_like_brief_when_bare() {
    let p = Project::seeded();

    p.assert_same(
        &["--read-only", "recall", "--story", "S1"],
        &["--read-only", "brief", "--story", "S1"],
    );
    p.assert_same(
        &["--read-only", "outline", "--story", "S1"],
        &["--read-only", "brief", "--story", "S1"],
    );

    // Explicit file on `outline --story S1 <file>` still outlines that file.
    p.assert_same(
        &["--read-only", "outline", "--story", "S1", "src/a_other.rs"],
        &["--read-only", "outline", "src/a_other.rs"],
    );

    // `--memories --story S1 <query>` filters memory_search to S1.
    let mems = p.ok(&[
        "--read-only",
        "recall",
        "--memories",
        "--story",
        "S1",
        "sqlite",
    ]);
    let ids: Vec<&str> = mems["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["F-S1"], "{mems}");

    // Missing story fails cleanly with not_found.
    let (rc, err) = p.err(&["--read-only", "recall", "--story", "NOPE"]);
    assert_eq!(rc, 2);
    assert_eq!(err["code"], "not_found");
}

#[test]
fn recall_with_story_and_query_searches_story_files_first_then_repo() {
    let p = Project::seeded();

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

    // Story-scoped recall puts S1's file first, then repo-wide, with no duplicates.
    let scoped = p.ok(&["--read-only", "recall", "--story", "S1", "shared_helper"]);
    let scoped_paths: Vec<&str> = scoped["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        scoped_paths,
        vec!["src/z_story.rs", "src/a_other.rs"],
        "{scoped}"
    );

    // Unindexed live edit in S1's file is found immediately even under `--read-only`.
    fs::write(
        p.repo.path().join("src/z_story.rs"),
        "pub fn shared_helper() -> u32 { 10 }\npub fn live_unindexed_sym() -> u32 { 77 }\n",
    )
    .unwrap();
    let live = p.ok(&[
        "--read-only",
        "recall",
        "--story",
        "S1",
        "live_unindexed_sym",
    ]);
    assert_eq!(live["data"]["items"][0]["path"], "src/z_story.rs", "{live}");
    assert_eq!(
        live["data"]["items"][0]["name"], "live_unindexed_sym",
        "{live}"
    );

    // Fallback to repo-wide when story files have no match.
    let fallback = p.ok(&["--read-only", "recall", "--story", "S1", "only_in_other"]);
    assert_eq!(
        fallback["data"]["items"][0]["path"], "src/a_other.rs",
        "{fallback}"
    );

    // Missing story fails cleanly with not_found; cursor with --story fails with invalid_input.
    let (rc, err) = p.err(&["--read-only", "recall", "--story", "NOPE", "shared_helper"]);
    assert_eq!(rc, 2);
    assert_eq!(err["code"], "not_found");

    let (rc, err) = p.err(&[
        "--read-only",
        "recall",
        "--story",
        "S1",
        "shared_helper",
        "--cursor",
        "bogus",
    ]);
    assert_eq!(rc, 2);
    assert_eq!(err["code"], "invalid_input");
}

#[test]
fn ticket_story_and_list_aliases_match_show_and_ready() {
    let p = Project::seeded();

    p.assert_same(
        &["--read-only", "ticket", "--story", "S1"],
        &["--read-only", "ticket", "show", "S1"],
    );
    p.assert_same(
        &["--read-only", "ticket", "list"],
        &["--read-only", "ticket", "ready"],
    );
    p.assert_same(
        &["--read-only", "ticket", "list", "--limit", "1"],
        &["--read-only", "ticket", "ready", "--limit", "1"],
    );

    // Conflicting `--story` with subcommand and bare `ticket` fail with invalid_input.
    let (rc, err) = p.err(&["ticket", "--story", "S1", "show", "S1"]);
    assert_eq!(rc, 2);
    assert_eq!(err["code"], "invalid_input");

    let (rc, err) = p.err(&["ticket"]);
    assert_eq!(rc, 2);
    assert_eq!(err["code"], "invalid_input");

    // Hidden `--story` stays out of `ticket --help`.
    let help = p.run(&["ticket", "--help"]);
    assert_eq!(help.code, Some(0), "{help:?}");
    assert!(!help.stdout.contains("--story"), "{help:?}");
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
