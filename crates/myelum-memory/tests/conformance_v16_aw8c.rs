//! Conformance tests for AW8c: CLI `handoff resolve ID` (and hidden `handoff-resolve --id`)
//! reach the `handoff_resolve` op; `handoff save --supersede-latest [--continues-session S]`
//! maps the v1.6 fields and conflicts with `--supersedes-id` at parse time.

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

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (Value, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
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

fn setup() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    let (init_val, init_code) = run_cli(&root, &data, &["init"], None);
    assert_eq!(init_code, 0, "init failed: {init_val}");
    seed_story(&root, &data);
    (tmp, root, data)
}

/// Creates epic E1 and story S1 so scoped handoff saves validate.
fn seed_story(root: &Path, data: &Path) {
    let (status, code) = run_cli(root, data, &["status"], None);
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
    );
    assert_eq!(code, 0, "seed commit failed: {resp}");
}

/// Saves one handoff with the given extra flags and returns its decimal id.
fn save_handoff(root: &Path, data: &Path, summary: &str, extra: &[&str]) -> String {
    let mut args = vec!["handoff", "save", "--summary", summary];
    args.extend_from_slice(extra);
    let (resp, code) = run_cli(root, data, &args, None);
    assert_eq!(code, 0, "handoff save failed: {resp}");
    resp["data"]["handoffId"].as_str().unwrap().to_owned()
}

fn handoff_item(root: &Path, data: &Path, id: &str) -> Value {
    let req = json!({ "v": 1, "op": "handoff", "args": { "id": id } }).to_string();
    let (resp, code) = run_cli(root, data, &["request"], Some(req.as_bytes()));
    assert_eq!(code, 0, "handoff read failed: {resp}");
    resp["data"]["items"][0].clone()
}

#[test]
fn v16_cli_handoff_resolve_and_supersede() {
    let (_tmp, root, data) = setup();
    let scope = ["--story", "S1", "--branch", "feat/x"];

    // 1.5-style saves keep working and never report a superseded id.
    let id1 = save_handoff(&root, &data, "first", &scope);
    let id2 = save_handoff(&root, &data, "second", &scope);

    // `handoff resolve ID` (positional) closes exactly that handoff.
    let (resp, code) = run_cli(&root, &data, &["handoff", "resolve", &id1], None);
    assert_eq!(code, 0, "handoff resolve failed: {resp}");
    assert_eq!(resp["v"], 1);
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["data"]["id"], id1);
    assert_eq!(resp["data"]["alreadyResolved"], false);
    assert!(
        handoff_item(&root, &data, &id1)["resolvedAt"]
            .as_str()
            .is_some()
    );
    assert!(handoff_item(&root, &data, &id2)["resolvedAt"].is_null());

    // Hidden one-word spelling and the admin prefix reach the same op, idempotently.
    let (again, again_code) = run_cli(&root, &data, &["handoff-resolve", "--id", &id1], None);
    assert_eq!(again_code, 0, "{again}");
    assert_eq!(again["data"]["alreadyResolved"], true);
    let (via_admin, admin_code) =
        run_cli(&root, &data, &["admin", "handoff", "resolve", &id1], None);
    assert_eq!(admin_code, 0, "{via_admin}");
    assert_eq!(via_admin["data"]["alreadyResolved"], true);

    // --supersede-latest resolves the newest open row with the same story/branch/session.
    let id3 = save_handoff(&root, &data, "third", &scope);
    let mut superseding = vec![
        "handoff",
        "save",
        "--summary",
        "fourth",
        "--supersede-latest",
    ];
    superseding.extend_from_slice(&scope);
    let (sup, sup_code) = run_cli(&root, &data, &superseding, None);
    assert_eq!(sup_code, 0, "supersede-latest save failed: {sup}");
    assert_eq!(sup["data"]["supersededId"], id3);
    assert!(
        handoff_item(&root, &data, &id3)["resolvedAt"]
            .as_str()
            .is_some()
    );
    assert!(handoff_item(&root, &data, &id2)["resolvedAt"].is_null());

    // --continues-session widens the session match to the prior session only.
    let id4 = sup["data"]["handoffId"].as_str().unwrap().to_owned();
    let (sess_resp, sess_code) = run_cli(
        &root,
        &data,
        &[
            "handoff",
            "save",
            "--summary",
            "old session",
            "--session",
            "sess-old",
            "--story",
            "S1",
            "--branch",
            "feat/x",
        ],
        None,
    );
    assert_eq!(sess_code, 0, "{sess_resp}");
    let id_old = sess_resp["data"]["handoffId"].as_str().unwrap().to_owned();
    let mut continuing = vec![
        "handoff",
        "save",
        "--summary",
        "fifth",
        "--supersede-latest",
        "--session",
        "sess-new",
        "--continues-session",
        "sess-old",
    ];
    continuing.extend_from_slice(&scope);
    let (cont, cont_code) = run_cli(&root, &data, &continuing, None);
    assert_eq!(cont_code, 0, "continues-session save failed: {cont}");
    assert_eq!(cont["data"]["supersededId"], id_old);
    assert!(
        handoff_item(&root, &data, &id4)["resolvedAt"].is_null(),
        "continues-session must not resolve the unrelated sess-less row"
    );

    // --supersede-latest conflicts with --supersedes-id at parse time.
    let (conflict, conflict_code) = run_cli(
        &root,
        &data,
        &[
            "handoff",
            "save",
            "--summary",
            "bad",
            "--supersede-latest",
            "--supersedes-id",
            "1",
        ],
        None,
    );
    assert_eq!(conflict_code, 2, "{conflict}");
    assert_eq!(conflict["ok"], false);
    assert_eq!(conflict["error"]["code"], "invalid_input");

    // Missing or malformed ids fail as invalid_input; unknown ids as not_found.
    let (missing, missing_code) = run_cli(&root, &data, &["handoff", "resolve"], None);
    assert_eq!(missing_code, 2, "{missing}");
    assert_eq!(missing["error"]["code"], "invalid_input");
    let (bad, bad_code) = run_cli(&root, &data, &["handoff", "resolve", "abc"], None);
    assert_eq!(bad_code, 2, "{bad}");
    assert_eq!(bad["error"]["code"], "invalid_input");
    let (unknown, unknown_code) = run_cli(&root, &data, &["handoff", "resolve", "999"], None);
    assert_eq!(unknown_code, 2, "{unknown}");
    assert_eq!(unknown["error"]["code"], "not_found");

    // Read-only runs never resolve.
    let (ro, ro_code) = run_cli(
        &root,
        &data,
        &["--read-only", "handoff", "resolve", &id2],
        None,
    );
    assert_ne!(ro_code, 0, "{ro}");
    assert_eq!(ro["error"]["code"], "permission_denied");
    assert!(handoff_item(&root, &data, &id2)["resolvedAt"].is_null());
}
