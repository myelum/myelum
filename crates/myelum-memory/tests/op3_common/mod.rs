//! Shared fixtures and helpers for the OP3 lease_lost explanation conformance tests.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Injectable UTC clock for lease TTL and heartbeat traces.
pub struct TestClock(pub AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Opens a fresh ledger seeded with epic E1 and stories S42, S43, S44, S45 (all todo).
pub fn setup(t0: i64) -> (TempDir, AppDispatcher, Arc<TestClock>, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let canonical = fs::canonicalize(&root).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(data, pkey, rid, canonical);
    let (_, genesis, _) = LedgerStore::init_or_register_root(&paths, t0).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(t0)));
    let mut app = AppDispatcher::open(paths, Capabilities::full(), clock.clone()).unwrap();

    let raw = serde_json::to_vec(&json!({
        "v": 1, "op": "commit",
        "args": {
            "expectHead": genesis,
            "requestId": "aaaa0000-0000-4000-8000-000000000001",
            "message": "seed stories",
            "changes": [
                { "type": "ticket.put", "id": "E1", "kind": "epic", "title": "Work" },
                { "type": "ticket.put", "id": "S42", "kind": "story", "epic": "E1", "title": "Target", "status": "todo", "priority": 2 },
                { "type": "ticket.put", "id": "S43", "kind": "story", "epic": "E1", "title": "Done soon", "status": "todo", "priority": 1 },
                { "type": "ticket.put", "id": "S44", "kind": "story", "epic": "E1", "title": "Blocked soon", "status": "todo", "priority": 1 },
                { "type": "ticket.put", "id": "S45", "kind": "story", "epic": "E1", "title": "Prereq", "status": "todo", "priority": 1 }
            ]
        }
    }))
    .unwrap();
    let res = app.dispatch(decode_and_validate_request(&raw).unwrap());
    assert_eq!(res.exit_code, 0, "{}", res.json_with_lf);
    let v: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    let head = v["data"]["snapshot"].as_str().unwrap().to_owned();
    (tmp, app, clock, head)
}

/// Dispatches one raw request value; returns the parsed envelope and exit code.
pub fn run_json(app: &mut AppDispatcher, req_val: Value) -> (Value, u8) {
    let raw = serde_json::to_vec(&req_val).unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    let res = app.dispatch(req);
    let parsed: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    (parsed, res.exit_code)
}

/// Claims `story` in timer mode (90 s TTL) as harness `pi`; returns the envelope.
pub fn claim(
    app: &mut AppDispatcher,
    story: &str,
    run: &str,
    session: &str,
    req: &str,
) -> (Value, u8) {
    run_json(
        app,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": story, "requestId": req, "run": run, "turn": "t1",
                "session": session, "harness": "pi", "model": "qwen4-max", "leaseMode": "timer"
            }
        }),
    )
}

/// Sends one heartbeat beat for `fence`; returns the envelope and exit code.
pub fn beat(app: &mut AppDispatcher, story: &str, fence: &str, run: &str, seq: u64) -> (Value, u8) {
    run_json(
        app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": story, "claimId": fence, "run": run, "beatSeq": seq, "model": "qwen4-max" }
        }),
    )
}

/// Commits `changes` at `head`; returns the envelope and exit code.
pub fn commit(app: &mut AppDispatcher, head: &str, req: &str, changes: Value) -> (Value, u8) {
    run_json(
        app,
        json!({
            "v": 1, "op": "commit",
            "args": { "expectHead": head, "requestId": req, "message": "op3", "changes": changes }
        }),
    )
}

/// Releases `fence` explicitly; returns the envelope and exit code.
pub fn release(
    app: &mut AppDispatcher,
    story: &str,
    fence: &str,
    run: &str,
    req: &str,
) -> (Value, u8) {
    run_json(
        app,
        json!({
            "v": 1, "op": "release",
            "args": { "story": story, "claimId": fence, "run": run, "requestId": req }
        }),
    )
}

/// The standard re-claim hint with the story id embedded.
pub fn reclaim_hint(story: &str) -> String {
    format!("take a new claim: engram claim --story {story} (new run, beatSeq restarts at 1)")
}

/// Asserts the 1.5 code/message/exit stay intact on a `lease_lost` error.
pub fn assert_lease_lost(body: &Value, rc: u8, message: &str) {
    assert_eq!(rc, 3, "{body}");
    assert_eq!(body["error"]["code"], "lease_lost", "{body}");
    assert_eq!(body["error"]["message"], message, "{body}");
    assert_eq!(body["error"]["retryable"], false, "{body}");
}
