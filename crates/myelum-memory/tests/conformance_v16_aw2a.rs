//! Conformance tests for AW2a: settings ops, the operator capability gate (D4), and policy events.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod support;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{ErrorCode, format_utc_timestamp};
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use engram::transport::mcp_schemas::resolve_enabled_tool_op;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;
const R1: &str = "aaaa0000-0000-4000-8000-000000000001";
const R2: &str = "aaaa0000-0000-4000-8000-000000000002";
const R3: &str = "aaaa0000-0000-4000-8000-000000000003";

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn setup() -> (TempDir, ProjectPaths, Arc<TestClock>) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let canonical = fs::canonicalize(&root).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(data, pkey, rid, canonical);
    LedgerStore::init_or_register_root(&paths, T0).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(T0)));
    (tmp, paths, clock)
}

fn open_app(paths: &ProjectPaths, caps: Capabilities, clock: &Arc<TestClock>) -> AppDispatcher {
    AppDispatcher::open(paths.clone(), caps, clock.clone()).unwrap()
}

fn settings_set_req(request_id: &str, key: &str, value: &str) -> Value {
    json!({
        "v": 1, "op": "settings_set",
        "args": { "requestId": request_id, "key": key, "value": value }
    })
}

fn settings_req() -> Value {
    json!({ "v": 1, "op": "settings", "args": {} })
}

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

#[test]
fn v16_settings_set_requires_operator() {
    let (_tmp, paths, clock) = setup();
    let denied_exit = ErrorCode::PermissionDenied.exit_code();

    // Full CLI caps (`engram request`) are NOT the operator channel (D4).
    let mut app = open_app(&paths, Capabilities::full(), &clock);
    let (resp, code) = run_json(&mut app, settings_set_req(R1, "agentWrites", "provisional"));
    assert_eq!(
        code, denied_exit,
        "full caps must deny settings_set: {resp}"
    );
    assert_eq!(resp["error"]["code"], "permission_denied", "{resp}");
    assert_eq!(
        resp["error"]["message"],
        "settings_set requires the operator channel; run engram admin policy set agentWrites provisional in a terminal",
        "{resp}"
    );
    let (settings, code) = run_json(&mut app, settings_req());
    assert_eq!(code, 0, "{settings}");
    assert_eq!(
        settings["data"]["settings"]["agentWrites"], "legacy",
        "denied set must not write: {settings}"
    );
    drop(app);

    // Read-only caps deny the write at the existing 1.5 gate.
    let mut ro = open_app(&paths, Capabilities::read_only(), &clock);
    let (ro_resp, ro_code) = run_json(&mut ro, settings_set_req(R1, "agentWrites", "provisional"));
    assert_eq!(ro_code, denied_exit, "{ro_resp}");
    assert_eq!(ro_resp["error"]["code"], "permission_denied", "{ro_resp}");
    drop(ro);

    // The operator channel (engram admin after TTY confirmation, AW2b) may write.
    let mut op = open_app(&paths, Capabilities::operator(), &clock);
    let (ok_resp, ok_code) = run_json(&mut op, settings_set_req(R1, "agentWrites", "provisional"));
    assert_eq!(ok_code, 0, "{ok_resp}");
    assert_eq!(ok_resp["data"]["key"], "agentWrites");
    assert_eq!(ok_resp["data"]["value"], "provisional");
    assert_eq!(ok_resp["data"]["changed"], true);
    let (settings, code) = run_json(&mut op, settings_req());
    assert_eq!(code, 0, "{settings}");
    assert_eq!(settings["data"]["settings"]["agentWrites"], "provisional");
}

#[test]
fn v16_settings_defaults_idempotent_and_policy_event() {
    let (_tmp, paths, clock) = setup();
    let mut op = open_app(&paths, Capabilities::operator(), &clock);

    // D5 defaults equal v1.5 behaviour on a fresh ledger.
    let (defaults, code) = run_json(&mut op, settings_req());
    assert_eq!(code, 0, "{defaults}");
    let s = &defaults["data"]["settings"];
    assert_eq!(s["agentWrites"], "legacy", "{defaults}");
    assert_eq!(s["pinPolicy"], "open", "{defaults}");
    assert_eq!(s["sessionWriteCap"], 0, "{defaults}");
    assert_eq!(s["bootAgentRows"], 0, "{defaults}");
    assert_eq!(s["draftTtlDays"], 14, "{defaults}");
    assert_eq!(s["machineQuirks"], "off", "{defaults}");

    // A change logs one policy event at the current head with the request's timestamp.
    let head = op.head_hash().unwrap();
    clock.0.store(T0 + 5, Ordering::SeqCst);
    let (set1, code) = run_json(&mut op, settings_set_req(R1, "pinPolicy", "owner"));
    assert_eq!(code, 0, "{set1}");
    assert_eq!(set1["data"]["changed"], true);
    let (activity, code) = run_json(&mut op, json!({ "v": 1, "op": "activity", "args": {} }));
    assert_eq!(code, 0, "{activity}");
    let policy: Vec<&Value> = activity["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "policy")
        .collect();
    assert_eq!(policy.len(), 1, "{activity}");
    assert_eq!(policy[0]["snapshot"], head.as_str());
    assert_eq!(policy[0]["at"], format_utc_timestamp(T0 + 5).as_str());

    // Idempotent by value: a new requestId with the same value changes nothing, logs nothing.
    clock.0.store(T0 + 9, Ordering::SeqCst);
    let (set2, code) = run_json(&mut op, settings_set_req(R2, "pinPolicy", "owner"));
    assert_eq!(code, 0, "{set2}");
    assert_eq!(set2["data"]["changed"], false);
    let (activity, _) = run_json(&mut op, json!({ "v": 1, "op": "activity", "args": {} }));
    let count = activity["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "policy")
        .count();
    assert_eq!(count, 1, "unchanged set must not log: {activity}");

    // Reads stay side-effect free; a real change logs again.
    let (_, code) = run_json(&mut op, settings_req());
    assert_eq!(code, 0);
    let (set3, code) = run_json(&mut op, settings_set_req(R3, "pinPolicy", "open"));
    assert_eq!(code, 0, "{set3}");
    assert_eq!(set3["data"]["changed"], true);
    let (activity, _) = run_json(&mut op, json!({ "v": 1, "op": "activity", "args": {} }));
    let count = activity["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "policy")
        .count();
    assert_eq!(count, 2, "{activity}");

    // D4/D8: settings ops are never MCP tools, even under operator capabilities.
    assert_eq!(
        resolve_enabled_tool_op("engram_settings", Capabilities::operator()),
        None
    );
    assert_eq!(
        resolve_enabled_tool_op("engram_settings_set", Capabilities::operator()),
        None
    );
}

#[test]
fn v16_settings_ops_over_cli_request() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    let (init_val, init_code) = run_cli(&root, &data, &["init"], None);
    assert_eq!(init_code, 0, "init failed: {init_val}");

    // `engram request` settings returns the effective v1.5 defaults.
    let req = settings_req().to_string();
    let (resp, code) = run_cli(&root, &data, &["request"], Some(req.as_bytes()));
    assert_eq!(code, 0, "{resp}");
    assert_eq!(resp["ok"], true, "{resp}");
    assert_eq!(resp["data"]["settings"]["agentWrites"], "legacy", "{resp}");
    assert_eq!(resp["data"]["settings"]["pinPolicy"], "open", "{resp}");

    // `engram request` is not the operator channel: settings_set is permission_denied, exit 2.
    let set_req = settings_set_req(R1, "pinPolicy", "owner").to_string();
    let (resp, code) = run_cli(&root, &data, &["request"], Some(set_req.as_bytes()));
    assert_eq!(
        code,
        ErrorCode::PermissionDenied.exit_code() as i32,
        "{resp}"
    );
    assert_eq!(resp["ok"], false, "{resp}");
    assert_eq!(resp["error"]["code"], "permission_denied", "{resp}");
}

#[test]
fn v16_policy_request_id_blocks_other_writers() {
    let (_tmp, paths, clock) = setup();
    let mut op = open_app(&paths, Capabilities::operator(), &clock);

    // A successful policy change records R1 only in activity_events (no requests receipt).
    let (set, code) = run_json(&mut op, settings_set_req(R1, "pinPolicy", "owner"));
    assert_eq!(code, 0, "{set}");
    assert_eq!(set["data"]["changed"], true);
    let head_before = op.head_hash().unwrap();

    // A commit reusing R1 must be rejected: HEAD unchanged, no receipt saved.
    let commit_req = json!({
        "v": 1, "op": "commit",
        "args": {
            "expectHead": head_before,
            "requestId": R1,
            "message": "reuse policy id",
            "changes": [
                { "type": "memory.put", "id": "F1", "kind": "finding", "text": "reuse policy id" }
            ]
        }
    });
    let (resp, code) = run_json(&mut op, commit_req);
    assert_ne!(
        code, 0,
        "commit reusing a policy requestId must be rejected: {resp}"
    );
    assert_eq!(resp["error"]["code"], "idempotency_mismatch", "{resp}");
    assert_eq!(
        op.head_hash().unwrap(),
        head_before,
        "HEAD must not advance"
    );
    let ro =
        Connection::open_with_flags(&paths.ledger_db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let receipts: i64 = ro
        .query_row(
            "SELECT COUNT(*) FROM requests WHERE request_id = ?1",
            [R1],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(receipts, 0, "rejected commit must not save a receipt");
    drop(ro);

    // A handoff save reusing R1 must also be rejected.
    let handoff_req = json!({
        "v": 1, "op": "handoff_save",
        "args": { "requestId": R1, "summary": "reuse policy id" }
    });
    let (resp, code) = run_json(&mut op, handoff_req);
    assert_ne!(
        code, 0,
        "handoff_save reusing a policy requestId must be rejected: {resp}"
    );
    assert_eq!(resp["error"]["code"], "idempotency_mismatch", "{resp}");

    // Settings keeps value-based idempotency: replaying the same settings_set is a successful no-op.
    let (replay, code) = run_json(&mut op, settings_set_req(R1, "pinPolicy", "owner"));
    assert_eq!(code, 0, "{replay}");
    assert_eq!(replay["data"]["changed"], false);
}
