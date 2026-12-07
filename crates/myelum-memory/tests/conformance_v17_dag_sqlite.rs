//! One real-dispatcher SQLite replay of the smallest blocked DAG counterexample.
//!
//! This is a single counterexample trace, not the generated DAG exploration in
//! `conformance_v17_properties.rs` and not a general store proof.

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
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canonical),
        compute_root_id(&canonical),
        canonical,
    );
    let (_, genesis, _) = LedgerStore::init_or_register_root(&paths, t0).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(t0)));
    let app = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
    (tmp, app, genesis)
}

fn run_json(app: &mut AppDispatcher, value: Value) -> (Value, u8) {
    let raw = serde_json::to_vec(&value).unwrap();
    let request = decode_and_validate_request(&raw).unwrap();
    let response = app.dispatch(request);
    let parsed: Value = serde_json::from_str(&response.json_with_lf).unwrap();
    (parsed, response.exit_code)
}

#[test]
fn v17_sqlite_replays_the_minimal_blocked_chain_counterexample() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, genesis) = setup(t0);
    let (created, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "17000000-0000-4000-8000-000000000001",
                "message": "chain",
                "changes": [
                    {"type":"ticket.put","id":"E","kind":"epic","title":"E"},
                    {"type":"ticket.put","id":"N0","kind":"story","epic":"E","title":"N0","status":"done","priority":1,"owner":"o","acceptance":"ok"},
                    {"type":"ticket.put","id":"N1","kind":"story","epic":"E","title":"N1","status":"done","priority":1,"owner":"o","acceptance":"ok"},
                    {"type":"ticket.put","id":"N2","kind":"story","epic":"E","title":"N2","status":"todo","priority":1},
                    {"type":"edge.add","story":"N1","requires":"N0"},
                    {"type":"edge.add","story":"N2","requires":"N1"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{created}");
    let head = created["data"]["snapshot"].as_str().unwrap().to_owned();
    let (reopened, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "17000000-0000-4000-8000-000000000002",
                "message": "reopen root",
                "changes": [
                    {"type":"ticket.put","id":"N0","kind":"story","epic":"E","title":"N0","status":"todo","priority":1}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{reopened}");
    let head2 = reopened["data"]["snapshot"].as_str().unwrap().to_owned();
    let (ready, rc) = run_json(&mut app, json!({"v":1,"op":"ready","args":{}}));
    assert_eq!(rc, 0, "{ready}");
    let ids: Vec<&str> = ready["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["N0"], "only the reopened root is ready");

    let (cycle, rc) = run_json(
        &mut app,
        json!({
            "v":1,"op":"commit",
            "args": {
                "expectHead": head2,
                "requestId": "17000000-0000-4000-8000-000000000003",
                "message": "close cycle",
                "changes": [{"type":"edge.add","story":"N0","requires":"N2"}]
            }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(cycle["error"]["code"], "cycle_detected");
}
