//! End-to-end conformance tests for `engram resume --story ID`, handoff baselines,
//! live worktree drift detection, dependency diffs, legacy handoffs, and read-only MCP `engram_resume`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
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

fn commit_changes(root: &Path, data_dir: &Path, message: &str, changes: &Value) {
    let (st, rc) = run_cli(root, data_dir, &["status"]);
    assert_eq!(rc, 0, "{st}");
    let head = st["data"]["head"].as_str().unwrap().to_owned();
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data_dir)
        .args([
            "--root",
            root.to_str().unwrap(),
            "commit",
            "--expect-head",
            &head,
            "--message",
            message,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(changes.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

fn setup_git_repo() -> (TempDir, TempDir) {
    let repo = TempDir::new().unwrap();
    let data = TempDir::new().unwrap();
    git(repo.path(), &["init", "-b", "main"]);
    git(repo.path(), &["config", "user.email", "admin@localhost"]);
    git(repo.path(), &["config", "user.name", "admin"]);
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join("README.md"), "# Demo\n").unwrap();
    fs::write(
        repo.path().join("src/replace.rs"),
        "pub fn replace_file() -> bool { true }\n",
    )
    .unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-m", "initial"]);
    (repo, data)
}

fn seed_ntfs_story(root: &Path, data_dir: &Path) {
    let (init_v, rc) = run_cli(root, data_dir, &["init"]);
    assert_eq!(rc, 0, "{init_v}");
    commit_changes(
        root,
        data_dir,
        "seed S1 and S2",
        &json!([
            {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "NTFS safety"},
            {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "Expose ReplaceFileW wrapper", "status": "doing", "priority": 2, "owner": "worker"},
            {"type": "ticket.put", "id": "S2", "kind": "story", "epic": "E1", "title": "Preserve ADS and DACL on hex save", "status": "todo", "priority": 3, "acceptance": "ADS and explicit DACL preserved on NTFS"},
            {"type": "edge.add", "story": "S2", "requires": "S1"}
        ]),
    );
    let (rem, rc) = run_cli(
        root,
        data_dir,
        &[
            "remember",
            "--kind",
            "finding",
            "--story",
            "S2",
            "--title",
            "FileRenameInfoEx drops ADS",
            "--text",
            "VM NTFS probe lost 8-byte ADS and reset DACL protection.",
            "--evidence",
            "src/replace.rs:1-1",
        ],
    );
    assert_eq!(rc, 0, "{rem}");
    let (hs, rc) = run_cli(
        root,
        data_dir,
        &[
            "handoff-save",
            "--story",
            "S2",
            "--summary",
            "Reproduced ADS loss on NTFS replace routine.",
            "--next-step",
            "Switch to ReplaceFileW and re-test in VM.",
            "--file",
            "src/replace.rs",
            "--check",
            "ntfs-replace-probe|fail|windows-vm|src/replace.rs|Direct routine only; F3 GUI untested",
            "--check",
            "f3-gui-save|untested|windows-vm|src/replace.rs|Full F3 UI flow not yet exercised",
        ],
    );
    assert_eq!(rc, 0, "{hs}");
}

#[test]
fn resume_detects_unrelated_commit_local_edit_missing_file_and_dep_change() {
    let (repo, data) = setup_git_repo();
    let root = repo.path();
    let data_dir = data.path().join("engram-data");
    let data_dir = data_dir.as_path();
    seed_ntfs_story(root, data_dir);

    // 1. Unrelated commit in README.md -> gitHeadChanged=true, but file-scoped checks stay matching.
    fs::write(root.join("README.md"), "# Demo updated\n").unwrap();
    git(root, &["add", "README.md"]);
    git(root, &["commit", "-m", "docs: update README"]);
    let (r1, rc) = run_cli(root, data_dir, &["--read-only", "resume", "--story", "S2"]);
    assert_eq!(rc, 0, "{r1}");
    assert_eq!(r1["data"]["baseline"]["gitHeadChanged"], true);
    assert_eq!(r1["data"]["trackedFiles"][0]["freshness"], "matching");
    assert_eq!(r1["data"]["checks"][0]["status"], "matching");
    assert_eq!(r1["data"]["checks"][1]["outcome"], "untested");
    assert_eq!(r1["data"]["memories"][0]["freshness"], "matching");

    // 2. Local uncommitted edit on src/replace.rs -> needs_recheck immediately.
    fs::write(
        root.join("src/replace.rs"),
        "pub fn replace_file() -> bool { false }\n",
    )
    .unwrap();
    let (r2, rc) = run_cli(root, data_dir, &["--read-only", "resume", "--story", "S2"]);
    assert_eq!(rc, 0, "{r2}");
    assert_eq!(r2["data"]["trackedFiles"][0]["freshness"], "changed");
    assert_eq!(r2["data"]["checks"][0]["status"], "needs_recheck");
    assert!(
        r2["data"]["checks"][0]["reasons"][0]
            .as_str()
            .unwrap()
            .contains("file changed: src/replace.rs")
    );
    assert_eq!(r2["data"]["memories"][0]["freshness"], "changed");

    // 3. Tracked file deleted -> missing + needs_recheck.
    fs::remove_file(root.join("src/replace.rs")).unwrap();
    let (r3, rc) = run_cli(root, data_dir, &["--read-only", "resume", "--story", "S2"]);
    assert_eq!(rc, 0, "{r3}");
    assert_eq!(r3["data"]["trackedFiles"][0]["freshness"], "missing");
    assert_eq!(r3["data"]["checks"][0]["status"], "needs_recheck");

    // 4. Upstream dependency S1 transitions doing -> done -> reported in dependencyChanges.
    commit_changes(
        root,
        data_dir,
        "complete S1",
        &json!([{"type": "ticket.patch", "id": "S1", "status": "done", "acceptance": "Wrapper landed"}]),
    );
    let (r4, rc) = run_cli(root, data_dir, &["--read-only", "resume", "--story", "S2"]);
    assert_eq!(rc, 0, "{r4}");
    assert_eq!(r4["data"]["dependencyChanges"][0]["id"], "S1");
    assert_eq!(r4["data"]["dependencyChanges"][0]["before"], "doing");
    assert_eq!(r4["data"]["dependencyChanges"][0]["after"], "done");
}

#[test]
fn resume_handles_legacy_handoff_without_baseline_over_readonly_mcp() {
    let non_git_dir = TempDir::new().unwrap();
    let non_git_tmp = TempDir::new().unwrap();
    let non_git_data_buf = non_git_tmp.path().join("engram-data");
    let non_git_data = non_git_data_buf.as_path();
    let (init_ng, rc) = run_cli(non_git_dir.path(), non_git_data, &["init"]);
    assert_eq!(rc, 0, "{init_ng}");
    commit_changes(
        non_git_dir.path(),
        non_git_data,
        "seed legacy story",
        &json!([
            {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Legacy"},
            {"type": "ticket.put", "id": "S9", "kind": "story", "epic": "E1", "title": "Old handoff", "status": "todo", "priority": 1}
        ]),
    );
    let (hs_ng, rc) = run_cli(
        non_git_dir.path(),
        non_git_data,
        &[
            "handoff-save",
            "--story",
            "S9",
            "--summary",
            "Legacy handoff without baseline",
            "--check",
            "old-test|pass",
        ],
    );
    assert_eq!(rc, 0, "{hs_ng}");

    let mcp_in = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"engram_resume","arguments":{"args":{"story":"S9"}}}})
    );
    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", non_git_data)
        .args([
            "--root",
            non_git_dir.path().to_str().unwrap(),
            "--read-only",
            "mcp",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    mcp_child
        .stdin
        .take()
        .unwrap()
        .write_all(mcp_in.as_bytes())
        .unwrap();
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success(), "{mcp_out:?}");
    let lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let payload: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["ok"], true, "{payload}");
    assert!(payload["data"]["baseline"]["gitHead"].is_null());
    assert_eq!(payload["data"]["checks"][0]["status"], "unknown");
}
