//! Conformance tests for AW8a: `handoff_resolve` closes one handoff by id, idempotently,
//! without receipt replay, and stays write-gated.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::store::{build_project_paths, compute_project_key, compute_root_id};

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

fn request(root: &Path, data: &Path, op: &str, args: Value) -> (Value, i32) {
    let req = json!({ "v": 1, "op": op, "args": args }).to_string();
    run_cli(root, data, &["request"], Some(req.as_bytes()))
}

fn setup() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    let (init_val, init_code) = run_cli(&root, &data, &["init"], None);
    assert_eq!(init_code, 0, "init failed: {init_val}");
    (tmp, root, data)
}

fn save_handoff(root: &Path, data: &Path, request_id: &str, summary: &str) -> String {
    let (resp, code) = run_cli(
        root,
        data,
        &[
            "handoff-save",
            "--request-id",
            request_id,
            "--summary",
            summary,
        ],
        None,
    );
    assert_eq!(code, 0, "handoff-save failed: {resp}");
    resp["data"]["handoffId"].as_str().unwrap().to_owned()
}

fn resolve(root: &Path, data: &Path, request_id: &str, id: &str) -> (Value, i32) {
    request(
        root,
        data,
        "handoff_resolve",
        json!({ "requestId": request_id, "id": id }),
    )
}

fn handoff_item(root: &Path, data: &Path, id: &str) -> Value {
    let (resp, code) = request(root, data, "handoff", json!({ "id": id }));
    assert_eq!(code, 0, "handoff read failed: {resp}");
    resp["data"]["items"][0].clone()
}

/// Lowers the ledger storage ceiling so any write with WAL headroom exceeds it.
fn lower_storage_cap(root: &Path, data: &Path) {
    let canon = fs::canonicalize(root).unwrap();
    let paths = build_project_paths(
        data.to_path_buf(),
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let conn = Connection::open(&paths.ledger_db).unwrap();
    conn.execute("UPDATE project SET storage_cap_bytes = 1", [])
        .unwrap();
}

#[test]
fn v16_handoff_resolve_closes_one() {
    let (_tmp, root, data) = setup();
    let id1 = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000a1",
        "first checkpoint",
    );
    let id2 = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000a2",
        "second checkpoint",
    );

    let (resp, code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000a3", &id1);
    assert_eq!(code, 0, "resolve failed: {resp}");
    assert_eq!(resp["v"], 1);
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["data"]["id"], id1);
    assert_eq!(resp["data"]["alreadyResolved"], false);

    // The targeted handoff is resolved; the other one stays open.
    let item1 = handoff_item(&root, &data, &id1);
    assert!(
        item1["resolvedAt"].as_str().is_some(),
        "resolved handoff must carry resolvedAt: {item1}"
    );
    let item2 = handoff_item(&root, &data, &id2);
    assert!(
        item2["resolvedAt"].is_null(),
        "resolve must close only the targeted handoff: {item2}"
    );

    // Default listing hides resolved handoffs; includeResolved shows them.
    let (open, open_code) = request(&root, &data, "handoff", json!({}));
    assert_eq!(open_code, 0, "{open}");
    let open_ids: Vec<&str> = open["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["handoffId"].as_str().unwrap())
        .collect();
    assert_eq!(open_ids, vec![id2.as_str()]);
    let (all, all_code) = request(&root, &data, "handoff", json!({ "includeResolved": true }));
    assert_eq!(all_code, 0, "{all}");
    assert_eq!(all["data"]["items"].as_array().unwrap().len(), 2);
}

#[test]
fn v16_handoff_resolve_idempotent_by_value_without_receipt_replay() {
    let (_tmp, root, data) = setup();
    let id = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000b1",
        "checkpoint",
    );
    let req_id = "16000000-0000-4000-8000-0000000000b2";

    let (first, first_code) = resolve(&root, &data, req_id, &id);
    assert_eq!(first_code, 0, "{first}");
    assert_eq!(first["data"]["alreadyResolved"], false);
    let resolved_at = handoff_item(&root, &data, &id)["resolvedAt"]
        .as_str()
        .unwrap()
        .to_owned();

    // Same requestId again: no receipt replay, the value answer flips to true.
    let (second, second_code) = resolve(&root, &data, req_id, &id);
    assert_eq!(second_code, 0, "{second}");
    assert_eq!(second["data"]["id"], id);
    assert_eq!(second["data"]["alreadyResolved"], true);

    // A fresh requestId agrees, and the original timestamp is never rewritten.
    let (third, third_code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000b3", &id);
    assert_eq!(third_code, 0, "{third}");
    assert_eq!(third["data"]["alreadyResolved"], true);
    assert_eq!(
        handoff_item(&root, &data, &id)["resolvedAt"]
            .as_str()
            .unwrap(),
        resolved_at
    );
}

#[test]
fn v16_handoff_resolve_unknown_id_is_not_found() {
    let (_tmp, root, data) = setup();
    let (resp, code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000c1", "999");
    assert_eq!(code, 2, "{resp}");
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["error"]["code"], "not_found");

    // 20 digits pass wire validation but exceed i64, so no such row can exist.
    let (big, big_code) = resolve(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000c2",
        "99999999999999999999",
    );
    assert_eq!(big_code, 2, "{big}");
    assert_eq!(big["error"]["code"], "not_found");
}

#[test]
fn v16_handoff_resolve_write_gated_and_wire_validated() {
    let (_tmp, root, data) = setup();
    let id = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000d1",
        "checkpoint",
    );

    let req = json!({
        "v": 1,
        "op": "handoff_resolve",
        "args": { "requestId": "16000000-0000-4000-8000-0000000000d2", "id": id }
    })
    .to_string();
    let (ro, ro_code) = run_cli(
        &root,
        &data,
        &["--read-only", "request"],
        Some(req.as_bytes()),
    );
    assert_ne!(ro_code, 0, "{ro}");
    assert_eq!(ro["error"]["code"], "permission_denied");

    for bad_id in ["abc", "", "12x", "-1"] {
        let (bad, bad_code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000d3", bad_id);
        assert_eq!(bad_code, 2, "id={bad_id:?} resp={bad}");
        assert_eq!(bad["error"]["code"], "invalid_input", "id={bad_id:?}");
    }

    // The gated write never happened: the handoff is still open.
    assert!(handoff_item(&root, &data, &id)["resolvedAt"].is_null());
}

#[test]
fn v16_handoff_resolve_disk_full_at_ceiling() {
    let (_tmp, root, data) = setup();
    let id1 = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000e1",
        "will be resolved",
    );
    let id2 = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000e2",
        "stays open at the ceiling",
    );
    let (ok, ok_code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000e3", &id1);
    assert_eq!(ok_code, 0, "{ok}");

    lower_storage_cap(&root, &data);

    // Already resolved: successful no-op, no cap check.
    let (noop, noop_code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000e4", &id1);
    assert_eq!(noop_code, 0, "{noop}");
    assert_eq!(noop["data"]["alreadyResolved"], true);

    // Open handoff: the write is refused at the ceiling and nothing changes.
    let (full, full_code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000e5", &id2);
    assert_eq!(full_code, 5, "{full}");
    assert_eq!(full["error"]["code"], "disk_full");
    assert!(handoff_item(&root, &data, &id2)["resolvedAt"].is_null());
}

#[test]
fn v16_handoff_resolve_older_epoch_and_check_passes() {
    let (_tmp, root, data) = setup();
    let id = save_handoff(
        &root,
        &data,
        "16000000-0000-4000-8000-0000000000f1",
        "epoch-one checkpoint",
    );
    let head = handoff_item(&root, &data, &id)["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();

    // Rollback advances the epoch (1 -> 2); the handoff stays in epoch 1.
    let (rb, rb_code) = run_cli(
        &root,
        &data,
        &[
            "rollback",
            "--expect-head",
            &head,
            "--request-id",
            "16000000-0000-4000-8000-0000000000f2",
            "--target",
            &head,
        ],
        None,
    );
    assert_eq!(rb_code, 0, "rollback failed: {rb}");

    let (resp, code) = resolve(&root, &data, "16000000-0000-4000-8000-0000000000f3", &id);
    assert_eq!(code, 0, "older-epoch resolve failed: {resp}");
    assert_eq!(resp["data"]["alreadyResolved"], false);
    let item = handoff_item(&root, &data, &id);
    assert_eq!(item["epoch"], "1");
    assert!(item["resolvedAt"].as_str().is_some());

    let (check, check_code) = run_cli(&root, &data, &["check"], None);
    assert_eq!(check_code, 0, "check after resolve failed: {check}");
}
