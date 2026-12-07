//! Conformance tests for AW8b: `handoff_save.supersedeLatest` resolves only the newest open
//! handoff whose story, branch and session match (NULL = NULL), honouring `continuesSession`;
//! 1.5 request digests stay pinned by the inline golden in `core::ledger`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end conformance traces run multi-step workflows and may panic on failure"
)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{ErrorCode, decode_and_validate_request};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

struct ManualClock(AtomicI64);

impl Clock for ManualClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn open_fixture() -> (TempDir, AppDispatcher, String) {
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
    let disp = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
    (tmp, disp, genesis)
}

fn send(disp: &mut AppDispatcher, body: Value) -> (Value, u8) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let req = decode_and_validate_request(&bytes).unwrap();
    let res = disp.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

/// Builds `handoff_save` args with only the non-NULL scope fields set.
fn save_args(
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

fn save(disp: &mut AppDispatcher, args: Value) -> (Value, u8) {
    send(disp, json!({ "v": 1, "op": "handoff_save", "args": args }))
}

fn handoff_item(disp: &mut AppDispatcher, id: &str) -> Value {
    let (resp, rc) = send(
        disp,
        json!({ "v": 1, "op": "handoff", "args": { "id": id } }),
    );
    assert_eq!(rc, 0, "handoff read failed: {resp}");
    resp["data"]["items"][0].clone()
}

fn assert_open(disp: &mut AppDispatcher, id: &str) {
    let item = handoff_item(disp, id);
    assert!(
        item["resolvedAt"].is_null(),
        "handoff {id} must stay open: {item}"
    );
}

fn assert_resolved(disp: &mut AppDispatcher, id: &str) {
    let item = handoff_item(disp, id);
    assert!(
        item["resolvedAt"].as_str().is_some(),
        "handoff {id} must be resolved: {item}"
    );
}

#[test]
fn v16_supersede_latest_is_scoped() {
    let (_tmp, mut disp, genesis) = open_fixture();
    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "16b00000-0000-4000-8000-000000000001",
                "message": "seed stories",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Supersede epic"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "One", "status": "doing", "priority": 1, "owner": "admin"},
                    {"type": "ticket.put", "id": "S2", "kind": "story", "epic": "E1", "title": "Two", "status": "doing", "priority": 1, "owner": "admin"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");

    // Four open handoffs differing in exactly one scope dimension each.
    let (h1, rc) = save(
        &mut disp,
        save_args(
            "16b00000-0000-4000-8000-000000000011",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{h1}");
    let (h2, rc) = save(
        &mut disp,
        save_args(
            "16b00000-0000-4000-8000-000000000012",
            Some("S1"),
            Some("feat/b"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{h2}");
    let (h3, rc) = save(
        &mut disp,
        save_args(
            "16b00000-0000-4000-8000-000000000013",
            Some("S1"),
            Some("feat/a"),
            Some("sess-2"),
        ),
    );
    assert_eq!(rc, 0, "{h3}");
    let (h4, rc) = save(
        &mut disp,
        save_args(
            "16b00000-0000-4000-8000-000000000014",
            Some("S2"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{h4}");
    assert_eq!(h1["data"]["handoffId"], "1");
    assert_eq!(h4["data"]["handoffId"], "4");

    // supersedeLatest picks only the newest open row matching story AND branch AND session.
    let mut args = save_args(
        "16b00000-0000-4000-8000-000000000015",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    args["supersedeLatest"] = json!(true);
    let (h5, rc) = save(&mut disp, args.clone());
    assert_eq!(rc, 0, "{h5}");
    assert_eq!(h5["data"]["supersededId"], "1");
    assert_resolved(&mut disp, "1");
    assert_open(&mut disp, "2"); // other branch never superseded
    assert_open(&mut disp, "3"); // other session never superseded
    assert_open(&mut disp, "4"); // other story never superseded

    // Idempotent replay of the same supersedeLatest request returns the identical receipt.
    let (replay, rc) = save(&mut disp, args);
    assert_eq!(rc, 0, "{replay}");
    assert_eq!(replay, h5);

    // continuesSession widens the session match to the previous session only.
    let mut args = save_args(
        "16b00000-0000-4000-8000-000000000016",
        Some("S1"),
        Some("feat/a"),
        Some("sess-3"),
    );
    args["supersedeLatest"] = json!(true);
    args["continuesSession"] = json!("sess-1");
    let (h6, rc) = save(&mut disp, args);
    assert_eq!(rc, 0, "{h6}");
    assert_eq!(
        h6["data"]["supersededId"], "5",
        "continuesSession must reach the newest open sess-1 row, not sess-2: {h6}"
    );
    assert_resolved(&mut disp, "5");
    assert_open(&mut disp, "3");

    // No matching open handoff: the save succeeds without superseding anything.
    let mut args = save_args(
        "16b00000-0000-4000-8000-000000000017",
        Some("S1"),
        Some("feat/none"),
        Some("sess-9"),
    );
    args["supersedeLatest"] = json!(true);
    let (h7, rc) = save(&mut disp, args);
    assert_eq!(rc, 0, "{h7}");
    assert!(
        h7["data"].get("supersededId").is_none(),
        "unmatched supersedeLatest must omit supersededId: {h7}"
    );

    // NULL = NULL: an unscoped supersedeLatest only matches fully unscoped open rows.
    let (h8, rc) = save(
        &mut disp,
        save_args("16b00000-0000-4000-8000-000000000018", None, None, None),
    );
    assert_eq!(rc, 0, "{h8}");
    let mut args = save_args("16b00000-0000-4000-8000-000000000019", None, None, None);
    args["supersedeLatest"] = json!(true);
    let (h9, rc) = save(&mut disp, args);
    assert_eq!(rc, 0, "{h9}");
    assert_eq!(h9["data"]["supersededId"], "8");
    assert_resolved(&mut disp, "8");
    assert_open(&mut disp, "7");

    // continuesSession alone (without supersedeLatest) never resolves anything.
    let mut args = save_args(
        "16b00000-0000-4000-8000-00000000001a",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    args["continuesSession"] = json!("sess-9");
    let (h10, rc) = save(&mut disp, args);
    assert_eq!(rc, 0, "{h10}");
    assert!(h10["data"].get("supersededId").is_none());
    assert_open(&mut disp, "6");
    assert_open(&mut disp, "9");
}

#[test]
fn v16_supersede_latest_conflicts_with_explicit_id() {
    let bytes = serde_json::to_vec(&json!({
        "v": 1, "op": "handoff_save",
        "args": {
            "requestId": "16b00000-0000-4000-8000-00000000002a",
            "summary": "checkpoint",
            "supersedeLatest": true,
            "supersedesId": "1"
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&bytes).unwrap_err().code,
        ErrorCode::InvalidInput,
        "supersedeLatest combined with supersedesId must be rejected"
    );
}
