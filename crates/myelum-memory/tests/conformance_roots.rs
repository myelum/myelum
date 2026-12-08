//! Root boundary conformance: a linked worktree or nested repository inside a registered root
//! never binds to the parent root, and the parent never indexes, recalls or outlines files that
//! live behind a nested `.git` boundary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

const PARENT_FN: &str = "pub fn shared_entry() -> u32 { 1 }\n";
const NESTED_FN: &str = "pub fn nested_only_marker() -> u32 { 2 }\n";

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_cli(root: &Path, data_dir: &Path, args: &[&str]) -> (Value, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data_dir)
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .expect("engram spawn");
    let rc = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let val: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}): {stdout:?}; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (val, rc)
}

/// Runs an interactive `outline`/`recall` CLI query with a bounded retry on cold-cache
/// `L2_SERVICE_DEADLINE` deferrals (`skipped.busy` / `skipped.discoveryLimit`), matching
/// `conformance_source_l2.rs`: a wrong result or error still fails immediately.
fn run_cli_interactive(root: &Path, data_dir: &Path, args: &[&str]) -> (Value, i32) {
    let mut attempts = 0_u32;
    loop {
        let (val, rc) = run_cli(root, data_dir, args);
        if rc != 0 {
            return (val, rc);
        }
        let items_empty = val["data"]["items"]
            .as_array()
            .is_some_and(std::vec::Vec::is_empty);
        let deferred = items_empty
            && (val["data"]["skipped"]["busy"].as_u64().unwrap_or(0) > 0
                || val["data"]["skipped"]["discoveryLimit"]
                    .as_u64()
                    .unwrap_or(0)
                    > 0);
        attempts += 1;
        if !deferred || attempts >= 8 {
            return (val, rc);
        }
    }
}

fn init_ok(root: &Path, data_dir: &Path) {
    let (val, rc) = run_cli(root, data_dir, &["init"]);
    assert_eq!(rc, 0, "init must succeed: {val}");
}

/// Fresh engram data dir inside a temp dir (engram creates it with owner-only mode).
fn data_dir_in(tmp: &TempDir) -> PathBuf {
    tmp.path().join("engram-data")
}

/// Committed Git repo with `src/lib.rs` registered with engram: `(repo, data_tmp, root, data)`.
fn setup_parent_repo() -> (TempDir, TempDir, PathBuf, PathBuf) {
    let repo = TempDir::new().unwrap();
    let data_tmp = TempDir::new().unwrap();
    let data = data_dir_in(&data_tmp);
    let root = fs::canonicalize(repo.path()).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.email", "admin@localhost"]);
    git(&root, &["config", "user.name", "admin"]);
    git(&root, &["config", "commit.gpgsign", "false"]);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), PARENT_FN).unwrap();
    git(&root, &["add", "src/lib.rs"]);
    git(&root, &["commit", "-q", "-m", "seed"]);
    init_ok(&root, &data);
    (repo, data_tmp, root, data)
}

/// Adds a linked worktree at `.claude/worktrees/x` and appends a nested-only function to it.
fn add_nested_worktree(root: &Path) -> PathBuf {
    git(
        root,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "nested",
            ".claude/worktrees/x",
        ],
    );
    let nested = root.join(".claude/worktrees/x");
    let lib = nested.join("src/lib.rs");
    fs::write(&lib, format!("{PARENT_FN}{NESTED_FN}")).unwrap();
    nested
}

fn item_names(val: &Value) -> Vec<String> {
    val["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items array expected: {val}"))
        .iter()
        .map(|i| i["name"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn item_paths(val: &Value) -> Vec<String> {
    val["data"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items array expected: {val}"))
        .iter()
        .map(|i| i["path"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[test]
fn nested_worktree_does_not_bind_to_parent_root() {
    let (_repo, _data_tmp, root, data) = setup_parent_repo();
    let nested = add_nested_worktree(&root);

    let (val, rc) = run_cli(&nested, &data, &["outline", "--path", "src/lib.rs"]);
    assert_ne!(rc, 0, "nested worktree must not bind to parent root: {val}");
    assert_eq!(val["error"]["code"], "unregistered_root", "{val}");
    let message = val["error"]["message"].as_str().unwrap_or_default();
    let expected = format!("engram init --root {}", nested.display());
    assert!(
        message.contains(&expected),
        "message must name the boundary to register: {message}"
    );

    // An explicit init joins the shared ledger and binds the worktree's own files.
    init_ok(&nested, &data);
    let (val, rc) = run_cli_interactive(&nested, &data, &["outline", "--path", "src/lib.rs"]);
    assert_eq!(rc, 0, "{val}");
    assert!(
        item_names(&val).contains(&"nested_only_marker".to_owned()),
        "outline must read the worktree's own file: {val}"
    );
}

#[test]
fn index_skips_nested_worktree() {
    let (_repo, _data_tmp, root, data) = setup_parent_repo();
    add_nested_worktree(&root);

    let (val, rc) = run_cli(&root, &data, &["index", "--all"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(val["data"]["checked"], 1, "only the parent file: {val}");

    let (val, rc) = run_cli(&root, &data, &["recall", "shared_entry"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(item_paths(&val), vec!["src/lib.rs".to_owned()], "{val}");

    let (val, rc) = run_cli(&root, &data, &["recall", "nested_only_marker"]);
    assert_eq!(rc, 0, "{val}");
    assert!(item_names(&val).is_empty(), "{val}");
}

#[test]
fn nested_boundary_path_is_not_served() {
    let (_repo, _data_tmp, root, data) = setup_parent_repo();
    add_nested_worktree(&root);
    let nested_rel = ".claude/worktrees/x/src/lib.rs";

    let (val, rc) = run_cli(&root, &data, &["outline", "--path", nested_rel]);
    assert_eq!(rc, 0, "{val}");
    assert!(item_names(&val).is_empty(), "{val}");
    assert_eq!(val["data"]["skipped"]["denied"], 1, "{val}");

    let (val, rc) = run_cli(&root, &data, &["index", "--path", nested_rel]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(val["data"]["indexed"], 0, "{val}");
    assert_eq!(val["data"]["skipped"]["denied"], 1, "{val}");

    let (val, rc) = run_cli(
        &root,
        &data,
        &["recall", "nested_only_marker", "--path", nested_rel],
    );
    assert_eq!(rc, 0, "{val}");
    assert!(item_names(&val).is_empty(), "{val}");
}

#[test]
fn rows_cached_before_a_boundary_appears_are_not_returned() {
    let (_repo, _data_tmp, root, data) = setup_parent_repo();
    let vendored = root.join("vendored/src");
    fs::create_dir_all(&vendored).unwrap();
    fs::write(vendored.join("lib.rs"), NESTED_FN).unwrap();
    // Tracked in the parent index too, so the git-index discovery path must also prune it.
    git(&root, &["add", "vendored/src/lib.rs"]);

    let (val, rc) = run_cli(&root, &data, &["index", "--all"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(val["data"]["checked"], 2, "plain folder is indexed: {val}");

    // The folder becomes a nested repository: its cached rows must stop being served.
    fs::write(root.join("vendored/.git"), "gitdir: /nonexistent\n").unwrap();
    let (val, rc) = run_cli(&root, &data, &["recall", "nested_only_marker"]);
    assert_eq!(rc, 0, "{val}");
    assert!(
        item_names(&val).is_empty(),
        "stale nested row served: {val}"
    );
    assert!(
        val["data"]["skipped"]["denied"].as_u64().unwrap_or(0) >= 1,
        "cached row is denied, not silently dropped: {val}"
    );

    let (val, rc) = run_cli(&root, &data, &["index", "--all"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(val["data"]["checked"], 1, "{val}");
    let (val, rc) = run_cli(&root, &data, &["recall", "nested_only_marker"]);
    assert_eq!(rc, 0, "{val}");
    assert!(item_names(&val).is_empty(), "{val}");
    assert!(
        val["data"]["skipped"]["denied"].is_null(),
        "row pruned: {val}"
    );
}

#[test]
fn registered_subdirectory_still_resolves() {
    let (_repo, _data_tmp, root, data) = setup_parent_repo();
    let sub = root.join("crates/core");
    fs::create_dir_all(sub.join("deeper")).unwrap();
    fs::write(sub.join("lib.rs"), NESTED_FN).unwrap();
    init_ok(&sub, &data);

    // The file exists only relative to the registered root. Index it without outline's
    // interactive deadline so the test measures root binding, not parser scheduling.
    let (val, rc) = run_cli(&sub.join("deeper"), &data, &["index", "--path", "lib.rs"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(val["data"]["indexed"], 1, "{val}");
}

#[test]
fn non_git_root_with_nested_folder_still_resolves() {
    let dir = TempDir::new().unwrap();
    let data_tmp = TempDir::new().unwrap();
    let data = data_dir_in(&data_tmp);
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::create_dir_all(root.join("a/b")).unwrap();
    fs::write(root.join("top.rs"), PARENT_FN).unwrap();
    fs::write(root.join("a/b/inner.rs"), NESTED_FN).unwrap();
    init_ok(&root, &data);

    let (val, rc) = run_cli_interactive(&root.join("a/b"), &data, &["outline", "a/b/inner.rs"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(item_names(&val), vec!["nested_only_marker".to_owned()]);

    let (val, rc) = run_cli(&root, &data, &["index", "--all"]);
    assert_eq!(rc, 0, "{val}");
    assert_eq!(val["data"]["checked"], 2, "{val}");
}
