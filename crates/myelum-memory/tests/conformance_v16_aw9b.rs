//! Conformance tests for AW9b: `handoff save --auto` writes a tier-auto checkpoint of the dirty
//! tree (modified / deleted / untracked vs the Git index) and skips with `{skipped:"clean"}` when
//! the worktree is clean. Untracked paths are capped at 20 and the session falls back to
//! `ENGRAM_SESSION`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end conformance traces run multi-step workflows and may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(
    root: &Path,
    data: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    envs: &[(&str, &str)],
) -> (Value, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI did not emit valid JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

fn git(repo: &Path, home: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", home)
        .args(args)
        .current_dir(repo)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "git {args:?} failed in {}", repo.display());
}

/// A registered Git worktree on branch `auto-branch` with two committed files and story S1.
fn setup() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    git(
        &root,
        tmp.path(),
        &["-c", "init.defaultBranch=auto-branch", "init", "-q"],
    );
    fs::write(root.join("src/a.rs"), "pub fn a() {}\n").unwrap();
    fs::write(root.join("src/b.rs"), "pub fn b() {}\n").unwrap();
    git(&root, tmp.path(), &["add", "src/a.rs", "src/b.rs"]);
    git(
        &root,
        tmp.path(),
        &[
            "-c",
            "user.name=admin",
            "-c",
            "user.email=admin@localhost",
            "commit",
            "-q",
            "-m",
            "seed",
        ],
    );
    let (init_val, init_code) = run_cli(&root, &data, &["init"], None, &[]);
    assert_eq!(init_code, 0, "init failed: {init_val}");
    seed_story(&root, &data);
    (tmp, root, data)
}

fn seed_story(root: &Path, data: &Path) {
    let (status, code) = run_cli(root, data, &["status"], None, &[]);
    assert_eq!(code, 0, "status failed: {status}");
    let head = status["data"]["head"].as_str().unwrap().to_owned();
    let changes = json!([
        {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Epic"},
        {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1",
         "title": "Story", "status": "todo", "priority": 1}
    ])
    .to_string();
    let (resp, code) = run_cli(
        root,
        data,
        &["commit", "--expect-head", &head, "--message", "seed"],
        Some(changes.as_bytes()),
        &[],
    );
    assert_eq!(code, 0, "seed commit failed: {resp}");
}

fn handoff_item(root: &Path, data: &Path, id: &str) -> Value {
    let (resp, code) = run_cli(root, data, &["handoff", "--id", id], None, &[]);
    assert_eq!(code, 0, "handoff read failed: {resp}");
    resp["data"]["items"][0].clone()
}

#[test]
fn v16_handoff_save_auto_clean_and_dirty() {
    let (_tmp, root, data) = setup();

    // Clean worktree: ok envelope with skipped="clean" and no handoff written.
    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "clean auto save failed: {resp}");
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["data"]["skipped"], "clean");
    let (list, code) = run_cli(&root, &data, &["handoff"], None, &[]);
    assert_eq!(code, 0, "handoff list failed: {list}");
    assert!(
        list["data"]["items"].as_array().unwrap().is_empty(),
        "clean skip must not write a handoff: {list}"
    );

    // Dirty worktree: one modified, one deleted, one untracked file.
    fs::write(root.join("src/a.rs"), "pub fn a() { /* changed */ }\n").unwrap();
    fs::remove_file(root.join("src/b.rs")).unwrap();
    fs::write(root.join("notes.txt"), "untracked\n").unwrap();

    let (resp, code) = run_cli(
        &root,
        &data,
        &[
            "handoff",
            "save",
            "--auto",
            "--story",
            "S1",
            "--session",
            "sess-cli",
        ],
        None,
        &[],
    );
    assert_eq!(code, 0, "dirty auto save failed: {resp}");
    assert_eq!(resp["ok"], true);
    assert!(
        resp["data"].get("skipped").is_none(),
        "dirty save must not skip: {resp}"
    );
    let id = resp["data"]["handoffId"].as_str().unwrap().to_owned();

    let item = handoff_item(&root, &data, &id);
    assert_eq!(item["tier"], "auto");
    assert_eq!(item["story"], "S1");
    assert_eq!(item["session"], "sess-cli");
    assert_eq!(item["branch"], "auto-branch");
    assert_eq!(
        item["summary"],
        "Auto checkpoint on auto-branch: 1 modified, 1 deleted, 1 untracked"
    );
    let touched = item["touchedFiles"].as_array().unwrap();
    let paths: Vec<&str> = touched.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(paths.contains(&"src/a.rs"), "touched: {paths:?}");
    assert!(paths.contains(&"src/b.rs"), "touched: {paths:?}");
    assert!(paths.contains(&"notes.txt"), "touched: {paths:?}");
    assert!(
        item["gitHead"].as_str().is_some(),
        "auto checkpoint records git head: {item}"
    );
}

#[test]
fn v16_handoff_save_auto_untracked_cap_and_env_session() {
    let (_tmp, root, data) = setup();

    // 25 untracked files: the checkpoint keeps at most 20 and reports the capped count.
    for i in 0..25 {
        fs::write(root.join(format!("u{i:02}.txt")), "x\n").unwrap();
    }
    let (resp, code) = run_cli(
        &root,
        &data,
        &["handoff", "save", "--auto"],
        None,
        &[("ENGRAM_SESSION", "sess-env-123")],
    );
    assert_eq!(code, 0, "auto save failed: {resp}");
    let id = resp["data"]["handoffId"].as_str().unwrap().to_owned();
    let item = handoff_item(&root, &data, &id);
    assert_eq!(item["session"], "sess-env-123");
    assert_eq!(item["touchedFiles"].as_array().unwrap().len(), 20);
    assert_eq!(
        item["summary"], "Auto checkpoint on auto-branch: 0+ modified, 0+ deleted, 20+ untracked",
        "a truncated summary must not state any exact count: {item}"
    );
}

#[test]
fn v16_handoff_save_auto_sees_staged_only_work() {
    let (tmp, root, data) = setup();

    // Purely staged: the worktree matches the index, so this must NOT read clean.
    fs::write(root.join("src/a.rs"), "pub fn a() { staged() }\n").unwrap();
    git(&root, tmp.path(), &["add", "src/a.rs"]);
    // Staged new file and staged deletion; the worktree otherwise matches the index.
    fs::write(root.join("staged_new.txt"), "new\n").unwrap();
    git(&root, tmp.path(), &["add", "staged_new.txt"]);
    git(&root, tmp.path(), &["rm", "-q", "src/b.rs"]);

    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "staged-only auto save failed: {resp}");
    assert!(
        resp["data"].get("skipped").is_none(),
        "staged-only work must not read clean: {resp}"
    );
    let id = resp["data"]["handoffId"].as_str().unwrap().to_owned();
    let item = handoff_item(&root, &data, &id);
    assert_eq!(
        item["summary"],
        "Auto checkpoint on auto-branch: 1 modified, 1 deleted, 1 untracked"
    );
    let touched = item["touchedFiles"].as_array().unwrap();
    let paths: Vec<&str> = touched.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(paths.contains(&"src/a.rs"), "touched: {paths:?}");
    assert!(paths.contains(&"src/b.rs"), "touched: {paths:?}");
    assert!(paths.contains(&"staged_new.txt"), "touched: {paths:?}");
    // A path both staged and unstaged still counts once.
    fs::write(
        root.join("src/a.rs"),
        "pub fn a() { staged_then_edited() }\n",
    )
    .unwrap();
    let (resp2, code2) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code2, 0, "staged+unstaged auto save failed: {resp2}");
    let id2 = resp2["data"]["handoffId"].as_str().unwrap().to_owned();
    let item2 = handoff_item(&root, &data, &id2);
    assert_eq!(
        item2["summary"],
        "Auto checkpoint on auto-branch: 1 modified, 1 deleted, 1 untracked"
    );
    let paths2: Vec<&str> = item2["touchedFiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        paths2.iter().filter(|p| **p == "src/a.rs").count(),
        1,
        "a staged+unstaged path counts once: {paths2:?}"
    );
}

#[test]
fn v16_handoff_save_auto_detached_head() {
    let (tmp, root, data) = setup();
    git(&root, tmp.path(), &["checkout", "-q", "--detach"]);
    fs::write(root.join("src/a.rs"), "pub fn a() { detached() }\n").unwrap();

    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "detached-head auto save failed: {resp}");
    let id = resp["data"]["handoffId"].as_str().unwrap().to_owned();
    let item = handoff_item(&root, &data, &id);
    assert_eq!(item["tier"], "auto");
    assert!(
        item["branch"].is_null(),
        "detached head has no branch: {item}"
    );
    assert!(
        item["summary"]
            .as_str()
            .unwrap()
            .starts_with("Auto checkpoint on unknown branch: 1 modified"),
        "detached summary: {item}"
    );
    assert!(item["gitHead"].as_str().is_some());
}

#[test]
fn v16_handoff_save_auto_corrupt_index_is_io_error() {
    let (_tmp, root, data) = setup();
    // A corrupt (present but unreadable) index must be an io_error, never a clean skip.
    fs::write(
        root.join(".git").join("index"),
        b"this is not a valid git index",
    )
    .unwrap();
    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 5, "corrupt index must exit io_error(5): {resp}");
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["error"]["code"], "io_error");
}

#[test]
fn v16_handoff_save_auto_skip_worktree_not_deleted() {
    let (tmp, root, data) = setup();
    // A skip-worktree entry missing from the worktree is not a deletion (sparse checkout).
    git(
        &root,
        tmp.path(),
        &["update-index", "--skip-worktree", "src/b.rs"],
    );
    fs::remove_file(root.join("src/b.rs")).unwrap();
    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "skip-worktree auto save failed: {resp}");
    assert_eq!(
        resp["data"]["skipped"], "clean",
        "skip-worktree path must not count as deleted: {resp}"
    );
}

#[test]
fn v16_handoff_save_auto_sparse_index_not_deleted() {
    let (tmp, root, data) = setup();
    fs::create_dir_all(root.join("other/deep")).unwrap();
    fs::write(root.join("other/deep/c.rs"), "pub fn c() {}\n").unwrap();
    git(&root, tmp.path(), &["add", "other"]);
    git(
        &root,
        tmp.path(),
        &[
            "-c",
            "user.name=admin",
            "-c",
            "user.email=admin@localhost",
            "commit",
            "-q",
            "-m",
            "other",
        ],
    );
    git(
        &root,
        tmp.path(),
        &["sparse-checkout", "set", "--sparse-index", "src"],
    );
    let listed = Command::new("git")
        .args(["ls-files", "--sparse"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&listed.stdout)
            .lines()
            .any(|line| line == "other/"),
        "fixture needs a sparse-directory index entry"
    );

    // HEAD files under the sparse directory are absent from index and disk, yet not deleted.
    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "sparse-index auto save failed: {resp}");
    assert_eq!(
        resp["data"]["skipped"], "clean",
        "sparse-directory contents must not count as deleted: {resp}"
    );

    // A real staged deletion inside the cone still counts.
    git(&root, tmp.path(), &["rm", "-q", "src/b.rs"]);
    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "sparse-index deletion save failed: {resp}");
    let id = resp["data"]["handoffId"].as_str().unwrap().to_owned();
    assert_eq!(
        handoff_item(&root, &data, &id)["summary"],
        "Auto checkpoint on auto-branch: 0 modified, 1 deleted, 0 untracked"
    );
}

#[test]
fn v16_handoff_save_auto_oversize_stat_mismatch_is_modified() {
    let (tmp, root, data) = setup();
    // An oversize tracked file whose content is unchanged but stat differs must count as modified
    // without loading the whole file.
    let big = "x".repeat(300 * 1024);
    fs::write(root.join("big.rs"), &big).unwrap();
    git(&root, tmp.path(), &["add", "big.rs"]);
    git(
        &root,
        tmp.path(),
        &[
            "-c",
            "user.name=admin",
            "-c",
            "user.email=admin@localhost",
            "commit",
            "-q",
            "-m",
            "big",
        ],
    );
    fs::write(root.join("big.rs"), &big).unwrap(); // same bytes, new mtime
    let (resp, code) = run_cli(&root, &data, &["handoff", "save", "--auto"], None, &[]);
    assert_eq!(code, 0, "oversize auto save failed: {resp}");
    assert!(
        resp["data"].get("skipped").is_none(),
        "oversize stat mismatch must count as modified, not clean: {resp}"
    );
    let id = resp["data"]["handoffId"].as_str().unwrap().to_owned();
    let item = handoff_item(&root, &data, &id);
    assert_eq!(
        item["summary"],
        "Auto checkpoint on auto-branch: 1 modified, 0 deleted, 0 untracked"
    );
    assert!(
        item["touchedFiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "big.rs")
    );
}
