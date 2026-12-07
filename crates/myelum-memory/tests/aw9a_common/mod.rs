//! Shared fixtures and helpers for the AW9a handoff-tier conformance tests.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

pub struct ManualClock(pub AtomicI64);

impl Clock for ManualClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub fn open_fixture() -> (TempDir, AppDispatcher, String, Arc<ManualClock>) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let (_, genesis, created) = LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
    assert!(created);
    let clock = Arc::new(ManualClock(AtomicI64::new(1_795_700_000)));
    let disp = AppDispatcher::open(paths, Capabilities::full(), clock.clone()).unwrap();
    (tmp, disp, genesis, clock)
}

pub fn send(disp: &mut AppDispatcher, body: Value) -> (Value, u8) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let req = engram::contract::decode_and_validate_request(&bytes).unwrap();
    let res = disp.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

/// Builds `handoff_save` args with only the non-NULL scope fields set.
pub fn save_args(
    request_id: &str,
    story: Option<&str>,
    branch: Option<&str>,
    session: Option<&str>,
) -> Value {
    let mut a = json!({ "requestId": request_id, "summary": "checkpoint" });
    if let Some(s) = story {
        a["story"] = json!(s);
    }
    if let Some(b) = branch {
        a["branch"] = json!(b);
    }
    if let Some(s) = session {
        a["session"] = json!(s);
    }
    a
}

pub fn auto_args(
    request_id: &str,
    story: Option<&str>,
    branch: Option<&str>,
    session: Option<&str>,
) -> Value {
    let mut a = save_args(request_id, story, branch, session);
    a["tier"] = json!("auto");
    a
}

pub fn save(disp: &mut AppDispatcher, args: Value) -> (Value, u8) {
    send(disp, json!({ "v": 1, "op": "handoff_save", "args": args }))
}

pub fn seed_story(disp: &mut AppDispatcher, genesis: &str) {
    let (seed, rc) = send(
        disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "169a0000-0000-4000-8000-000000000001",
                "message": "seed stories",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Tier epic"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "One", "status": "doing", "priority": 1, "owner": "admin"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
}

pub fn boot_hint(disp: &mut AppDispatcher, args: Value) -> Value {
    let (resp, rc) = send(disp, json!({ "v": 1, "op": "boot", "args": args }));
    assert_eq!(rc, 0, "boot failed: {resp}");
    resp["data"]["latestHandoff"].clone()
}

pub fn handoff_item(disp: &mut AppDispatcher, id: &str) -> Value {
    let (resp, rc) = send(
        disp,
        json!({ "v": 1, "op": "handoff", "args": { "id": id } }),
    );
    assert_eq!(rc, 0, "handoff read failed: {resp}");
    resp["data"]["items"][0].clone()
}

pub fn assert_open(disp: &mut AppDispatcher, id: &str) {
    let item = handoff_item(disp, id);
    assert!(
        item["resolvedAt"].is_null(),
        "handoff {id} must stay open: {item}"
    );
}

pub fn assert_resolved(disp: &mut AppDispatcher, id: &str) {
    let item = handoff_item(disp, id);
    assert!(
        item["resolvedAt"].as_str().is_some(),
        "handoff {id} must be resolved: {item}"
    );
}
