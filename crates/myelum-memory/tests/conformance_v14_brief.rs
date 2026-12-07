//! End-to-end conformance tests for path-scoped invariants (`scopePaths`) and
//! delegated subagent work briefs (`engram brief --story ID`, CLI + read-only MCP).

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
    assert!(out.status.success(), "git {args:?} failed");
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

fn setup_scoped_repo() -> (TempDir, TempDir) {
    let repo = TempDir::new().unwrap();
    let data_tmp = TempDir::new().unwrap();
    git(repo.path(), &["init", "-b", "main"]);
    git(repo.path(), &["config", "user.email", "admin@localhost"]);
    git(repo.path(), &["config", "user.name", "admin"]);
    fs::create_dir_all(repo.path().join("crates/navo-fs/src")).unwrap();
    fs::create_dir_all(repo.path().join("crates/navo-ui/src")).unwrap();
    fs::write(
        repo.path().join("crates/navo-fs/src/replace.rs"),
        "pub fn replace() -> bool { true }\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("crates/navo-ui/src/menu.rs"),
        "pub fn menu_label() -> &'static str { \"ok\" }\n",
    )
    .unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-m", "initial"]);
    (repo, data_tmp)
}

fn seed_scoped_rules_and_stories(root: &Path, data_dir: &Path) {
    let (init_v, rc) = run_cli(root, data_dir, &["init"]);
    assert_eq!(rc, 0, "{init_v}");
    commit_changes(
        root,
        data_dir,
        "seed stories",
        &json!([
            {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Scoped work"},
            {"type": "ticket.put", "id": "FS-1", "kind": "story", "epic": "E1", "title": "Fix NTFS atomic replace", "status": "todo", "priority": 3, "acceptance": "ADS and DACL preserved"},
            {"type": "ticket.put", "id": "UI-1", "kind": "story", "epic": "E1", "title": "Fix menu copy", "status": "todo", "priority": 2, "acceptance": "All copy localized"}
        ]),
    );

    // 1 global invariant + 2 domain-scoped invariants (FS and UI).
    for args in [
        vec![
            "remember",
            "--kind",
            "invariant",
            "--id",
            "INV-GLOBAL",
            "--pin",
            "--title",
            "No unwrap in prod",
            "--text",
            "Never use unwrap outside tests.",
        ],
        vec![
            "remember",
            "--kind",
            "invariant",
            "--id",
            "INV-FS",
            "--pin",
            "--scope",
            "crates/navo-fs/",
            "--title",
            "NTFS atomic replace",
            "--text",
            "Use ReplaceFileW to preserve ADS and explicit DACLs on NTFS.",
        ],
        vec![
            "remember",
            "--kind",
            "invariant",
            "--id",
            "INV-UI",
            "--pin",
            "--scope",
            "crates/navo-ui/",
            "--title",
            "Theme tokens and Fluent l10n",
            "--text",
            "All UI colors must come from tokens and all copy from Fluent .ftl files.",
        ],
    ] {
        let (v, rc) = run_cli(root, data_dir, &args);
        assert_eq!(rc, 0, "{v}");
    }

    let (hs, rc) = run_cli(
        root,
        data_dir,
        &[
            "handoff-save",
            "--story",
            "FS-1",
            "--summary",
            "ReplaceFileW needed for ADS preservation.",
            "--next-step",
            "Implement ReplaceFileW and test in VM.",
            "--file",
            "crates/navo-fs/src/replace.rs",
            "--check",
            "ntfs-probe|fail|windows-vm|crates/navo-fs/src/replace.rs|Direct routine only",
            "--check",
            "f3-ui|untested|windows-vm|crates/navo-fs/src/replace.rs|GUI flow untested",
        ],
    );
    assert_eq!(rc, 0, "{hs}");
}

#[test]
fn scoped_invariants_stay_out_of_global_boot_and_filter_accurately_in_brief_and_mcp() {
    let (repo, data_tmp) = setup_scoped_repo();
    let root = repo.path();
    let data_dir_buf = data_tmp.path().join("engram-data");
    let data_dir = data_dir_buf.as_path();
    seed_scoped_rules_and_stories(root, data_dir);

    // 1. Global boot under tight budget succeeds because scoped invariants are NOT global pins!
    let (boot_v, rc) = run_cli(root, data_dir, &["--budget", "350", "boot"]);
    assert_eq!(rc, 0, "{boot_v}");
    let hot_ids: Vec<&str> = boot_v["data"]["hot"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_str().unwrap())
        .collect();
    assert!(hot_ids.contains(&"INV-GLOBAL"));

    // 2. Local edit on replace.rs flips ntfs-probe to needs_recheck; `engram brief` filters rules!
    fs::write(
        root.join("crates/navo-fs/src/replace.rs"),
        "pub fn replace() -> bool { false }\n",
    )
    .unwrap();
    let (brief_v, rc) = run_cli(
        root,
        data_dir,
        &["--read-only", "brief", "--story", "FS-1", "--markdown"],
    );
    assert_eq!(rc, 0, "{brief_v}");
    let rule_ids: Vec<&str> = brief_v["data"]["applicableRules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(rule_ids, vec!["INV-FS", "INV-GLOBAL"]);
    assert_eq!(brief_v["data"]["excludedScopedRules"], 1);
    assert_eq!(brief_v["data"]["priorChecks"][0]["status"], "needs_recheck");
    assert_eq!(brief_v["data"]["expectedEvidence"][0]["kind"], "reverify");
    let md = brief_v["data"]["markdown"].as_str().unwrap();
    assert!(md.contains("INV-FS") && !md.contains("INV-UI"));
    assert!(md.contains("Expected Evidence on Return"));

    // 3. Read-only MCP `engram_brief` works and matches!
    let mcp_in = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"engram_brief","arguments":{"args":{"story":"FS-1","markdown":true}}}})
    );
    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data_dir)
        .args(["--root", root.to_str().unwrap(), "--read-only", "mcp"])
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
    assert!(mcp_out.status.success());
    let lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let payload: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["ok"], true, "{payload}");
    assert_eq!(payload["data"]["excludedScopedRules"], 1);
}
