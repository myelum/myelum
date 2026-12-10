//! v1.6 OP2 conformance: `invalid_transition` errors on archived memory puts name the
//! blocking state and allowed transitions, while code, message and exit code stay intact.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn setup(t0: i64) -> (TempDir, AppDispatcher, String) {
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
    let app = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
    (tmp, app, genesis)
}

fn commit(app: &mut AppDispatcher, head: &str, req: &str, changes: Value) -> (Value, u8) {
    let raw = serde_json::to_vec(&json!({
        "v": 1, "op": "commit",
        "args": { "expectHead": head, "requestId": req, "message": "op2", "changes": changes }
    }))
    .unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    let res = app.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

/// Asserts the 1.5 code/message/exit stay intact and the v1.6 details match exactly.
fn assert_transition(
    body: &Value,
    rc: u8,
    message: &str,
    current: &str,
    allowed: Value,
    hint: Option<&str>,
) {
    assert_eq!(rc, 3, "{body}");
    assert_eq!(body["error"]["code"], "invalid_transition", "{body}");
    assert_eq!(body["error"]["message"], message, "{body}");
    assert_eq!(body["error"]["retryable"], false, "{body}");
    let details = &body["error"]["details"];
    assert_eq!(details["currentState"], current, "{body}");
    assert_eq!(details["allowed"], allowed, "{body}");
    match hint {
        Some(h) => assert_eq!(details["hint"], h, "{body}"),
        None => assert!(details.get("hint").is_none(), "{body}"),
    }
}

#[test]
fn v16_invalid_transition_details_for_archived_memory_put() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, head) = setup(t0);
    let put = json!({"type": "memory.put", "id": "DEC-OP2", "kind": "decision",
                     "text": "OP2 archived put probe."});
    let (c1, rc1) = commit(
        &mut app,
        &head,
        "aaaa0000-0000-4000-8000-0000000000c1",
        json!([put]),
    );
    assert_eq!(rc1, 0, "{c1}");
    let head1 = c1["data"]["snapshot"].as_str().unwrap().to_owned();
    let (c2, rc2) = commit(
        &mut app,
        &head1,
        "aaaa0000-0000-4000-8000-0000000000c2",
        json!([{"type": "memory.archive", "id": "DEC-OP2"}]),
    );
    assert_eq!(rc2, 0, "{c2}");
    let head2 = c2["data"]["snapshot"].as_str().unwrap().to_owned();

    // Put onto an archived id: archived fact, restore is the only allowed change.
    let (body, rc) = commit(
        &mut app,
        &head2,
        "aaaa0000-0000-4000-8000-0000000000c3",
        json!([put]),
    );
    assert_transition(
        &body,
        rc,
        "memory is archived; use memory.restore explicitly",
        "archived",
        json!(["memory.restore"]),
        None,
    );

    // The allowed target is real: restore then put succeeds.
    let (c3, rc3) = commit(
        &mut app,
        &head2,
        "aaaa0000-0000-4000-8000-0000000000c4",
        json!([{"type": "memory.restore", "id": "DEC-OP2"}]),
    );
    assert_eq!(rc3, 0, "{c3}");
    let head3 = c3["data"]["snapshot"].as_str().unwrap().to_owned();
    let (c4, rc4) = commit(
        &mut app,
        &head3,
        "aaaa0000-0000-4000-8000-0000000000c5",
        json!([put]),
    );
    assert_eq!(rc4, 0, "{c4}");
}
