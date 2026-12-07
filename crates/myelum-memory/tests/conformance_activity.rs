//! Live activity and fenced lease conformance tests: Trace 2 (duplicate heartbeat, expiry
//! precedence, takeover, late release & commit.releaseClaim refusal, done+releaseClaim replay),
//! backward clock skew freeze, rollback epoch fencing, and operator revoke.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod support;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn setup(t0: i64) -> (TempDir, AppDispatcher, Arc<TestClock>, String) {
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

    // Seed epic E1 + stories S42, S43.
    let raw = serde_json::to_vec(&json!({
        "v": 1, "op": "commit",
        "args": {
            "expectHead": genesis,
            "requestId": "aaaa0000-0000-4000-8000-000000000001",
            "message": "seed stories",
            "changes": [
                { "type": "ticket.put", "id": "E1", "kind": "epic", "title": "Work" },
                { "type": "ticket.put", "id": "S42", "kind": "story", "epic": "E1", "title": "Target", "status": "todo", "priority": 2 },
                { "type": "ticket.put", "id": "S43", "kind": "story", "epic": "E1", "title": "Sibling", "status": "todo", "priority": 1 }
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

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end Trace 2 fenced lease lifecycle, clock skew, takeover, and atomic releaseClaim"
)]
fn trace2_duplicate_heartbeat_expiry_takeover_and_late_release_claim_refused() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let run2 = "bbbb0000-0000-4000-8000-000000000002";

    // Pi claims S42 in timer mode (90s TTL -> expires at t0 + 90).
    let (c1, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S42",
                "requestId": "cccc0000-0000-4000-8000-000000000001",
                "run": run1,
                "turn": "turn-1",
                "session": "pi-sess-1",
                "harness": "pi",
                "model": "qwen4-max",
                "leaseMode": "timer"
            }
        }),
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();

    // Heartbeat seq 1 at t0 + 20 -> expires at t0 + 110.
    clock.0.store(t0 + 20, Ordering::SeqCst);
    let (hb1, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": "S42", "claimId": fence1, "run": run1, "beatSeq": 1, "model": "qwen4-max" }
        }),
    );
    assert_eq!(rc, 0, "{hb1}");
    let exp1 = hb1["data"]["expiresAt"].as_str().unwrap().to_owned();

    // Duplicate heartbeat seq 1 at t0 + 50 -> replays WITHOUT extending expiresAt!
    clock.0.store(t0 + 50, Ordering::SeqCst);
    let (hb1_dup, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": "S42", "claimId": fence1, "run": run1, "beatSeq": 1, "model": "qwen4-max" }
        }),
    );
    assert_eq!(rc, 0);
    assert_eq!(hb1_dup["data"]["expiresAt"], exp1);

    // Backward clock jump behind lastHeartbeatAt (t0 + 19) -> ClockSkew freezes renewal AND takeover!
    clock.0.store(t0 + 19, Ordering::SeqCst);
    let (skew_hb, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": "S42", "claimId": fence1, "run": run1, "beatSeq": 2, "model": "qwen4-max" }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(skew_hb["error"]["code"], "clock_skew");

    // Advance past expiry (t0 + 110): duplicate beat AFTER expiry returns lease_lost (NOT ok:true!).
    clock.0.store(t0 + 110, Ordering::SeqCst);
    let (expired_dup, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": "S42", "claimId": fence1, "run": run1, "beatSeq": 1, "model": "qwen4-max" }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(expired_dup["error"]["code"], "lease_lost");

    // `claims` reports stale at t0 + 110.
    let (cl_stale, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "claims", "args": { "story": "S42" } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(cl_stale["data"]["items"][0]["state"], "stale");

    // Codex takes over S42 at t0 + 111 -> emits expired(fence1) + claimed(fence2).
    clock.0.store(t0 + 111, Ordering::SeqCst);
    let (c2, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S42",
                "requestId": "cccc0000-0000-4000-8000-000000000002",
                "run": run2,
                "turn": "turn-1",
                "session": "codex-sess-2",
                "harness": "codex",
                "model": "gpt-6.2-sol",
                "leaseMode": "event"
            }
        }),
    );
    assert_eq!(rc, 0, "{c2}");
    let fence2 = c2["data"]["claimId"].as_str().unwrap().to_owned();
    assert_ne!(fence1, fence2);

    // Delayed Pi commit.releaseClaim(fence1) MUST fail lease_lost and leave HEAD + fence2 untouched!
    let (late_commit, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "cccc0000-0000-4000-8000-000000000003",
                "message": "late pi commit",
                "changes": [{ "type": "memory.put", "id": "D_LATE", "kind": "finding", "text": "must not commit" }],
                "releaseClaim": { "story": "S42", "claimId": fence1, "run": run1 }
            }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(late_commit["error"]["code"], "lease_lost");

    // Confirm HEAD unchanged and Codex still owns fence2 actively!
    let (cl_after, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "claims", "args": { "story": "S42" } }),
    );
    assert_eq!(cl_after["data"]["items"][0]["claimId"], fence2);
    assert_eq!(cl_after["data"]["items"][0]["state"], "active");

    // Codex moves S42 todo -> doing -> done with atomic `commit.releaseClaim(fence2)` -> emits `released`, NOT `revoked`!
    let done_req = json!({
        "v": 1, "op": "commit",
        "args": {
            "expectHead": head,
            "requestId": "cccc0000-0000-4000-8000-000000000004",
            "message": "finish S42",
            "changes": [
                {
                    "type": "ticket.put", "id": "S42", "kind": "story", "epic": "E1",
                    "title": "Target", "status": "doing", "priority": 2,
                    "owner": "codex"
                },
                {
                    "type": "ticket.put", "id": "S42", "kind": "story", "epic": "E1",
                    "title": "Target", "status": "done", "priority": 2,
                    "owner": "codex", "acceptance": "all tests green"
                }
            ],
            "releaseClaim": { "story": "S42", "claimId": fence2, "run": run2 }
        }
    });
    let (done_resp, rc) = run_json(&mut app, done_req.clone());
    assert_eq!(rc, 0, "{done_resp}");
    let rel_ev_id = done_resp["data"]["releasedEventId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Retry same commit requestId -> replays exact receipt including releasedEventId!
    let (done_replay, rc) = run_json(&mut app, done_req);
    assert_eq!(rc, 0);
    assert_eq!(done_replay["data"]["releasedEventId"], rel_ev_id);

    // Check activity stream contains expired -> claimed -> snapshot -> released (and ZERO revoked!).
    let (act, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "activity", "args": { "afterEventId": "0" } }),
    );
    assert_eq!(rc, 0);
    let kinds: Vec<&str> = act["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"expired"));
    assert!(kinds.contains(&"claimed"));
    assert!(kinds.contains(&"released"));
    assert!(
        !kinds.contains(&"revoked"),
        "done+releaseClaim must not emit spurious revoked: {kinds:?}"
    );
}

#[test]
fn rollback_fences_unrelated_claims_and_operator_revoke_checks_fence() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, _, head) = setup(t0);
    let run1 = "dddd0000-0000-4000-8000-000000000001";

    // Claim S43.
    let (c1, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S43", "requestId": "eeee0000-0000-4000-8000-000000000001",
                "run": run1, "turn": "t1", "session": "s1", "harness": "claude", "model": "opus-5.5"
            }
        }),
    );
    assert_eq!(rc, 0);
    let fence: i64 = c1["data"]["claimId"].as_str().unwrap().parse().unwrap();

    // Operator revoke refuses wrong fence, succeeds with exact fence.
    assert!(
        app.ledger_mut()
            .unwrap()
            .operator_revoke("S43", fence + 99, &|| t0 + 5)
            .is_err()
    );
    let rev_ev = app
        .ledger_mut()
        .unwrap()
        .operator_revoke("S43", fence, &|| t0 + 5)
        .unwrap();
    assert!(rev_ev > fence);

    // Reclaim S43, commit a memory change, then rollback -> rollback epoch invalidates S43 claim!
    let (c2, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S43", "requestId": "eeee0000-0000-4000-8000-000000000002",
                "run": run1, "turn": "t2", "session": "s1", "harness": "claude", "model": "opus-5.5"
            }
        }),
    );
    assert_eq!(rc, 0);
    let fence2 = c2["data"]["claimId"].as_str().unwrap().to_owned();

    let (cm, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head, "requestId": "eeee0000-0000-4000-8000-000000000003",
                "message": "unrelated memory",
                "changes": [{ "type": "memory.put", "id": "D1", "kind": "finding", "text": "x" }]
            }
        }),
    );
    assert_eq!(rc, 0);
    let h2 = cm["data"]["snapshot"].as_str().unwrap().to_owned();

    let (_, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "rollback",
            "args": { "expectHead": h2, "requestId": "eeee0000-0000-4000-8000-000000000004", "target": head }
        }),
    );
    assert_eq!(rc, 0);

    // Old fence2 is now lost across the new rollback epoch.
    let (hb, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": "S43", "claimId": fence2, "run": run1, "beatSeq": 1, "model": "opus-5.5" }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(hb["error"]["code"], "lease_lost");
}

#[test]
fn heartbeat_samples_clock_inside_writer_lock_after_expiry() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, _head) = setup(t0);
    let run1 = "ffff0000-0000-4000-8000-000000000001";
    let (c1, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S42", "requestId": "ffff0000-0000-4000-8000-000000000002",
                "run": run1, "turn": "t1", "session": "s1", "harness": "pi", "model": "astra",
                "leaseMode": "timer"
            }
        }),
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();
    let ledger_db = app.ledger().unwrap().paths().ledger_db.clone();

    // Hold a second SQLite writer lock while the heartbeat starts at T+89s, then advance the
    // injected clock to T+95s BEFORE releasing the lock -> heartbeat must observe expired time!
    clock.0.store(t0 + 89, Ordering::SeqCst);
    let blocker = rusqlite::Connection::open(&ledger_db).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let clock_bg = clock.clone();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(60));
        clock_bg.0.store(t0 + 95, Ordering::SeqCst);
        blocker.execute_batch("ROLLBACK;").unwrap();
    });

    let (hb, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": { "story": "S42", "claimId": fence1, "run": run1, "beatSeq": 1, "model": "astra" }
        }),
    );
    handle.join().unwrap();
    assert_eq!(
        rc, 3,
        "queued heartbeat must fail after lock-time expiry: {hb}"
    );
    assert_eq!(hb["error"]["code"], "lease_lost");
}
