//! v1.6 OP3 conformance: `lease_lost` errors explain how the lease ended (expired,
//! released, revoked + reason, superseded, unknown) and how to re-claim, while code,
//! message, exit code, TTL and heartbeat behaviour stay exactly as in 1.5.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod op3_common;

use std::sync::atomic::Ordering;

use engram::contract::fields::format_utc_timestamp;
use serde_json::json;

use op3_common::*;

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end expired, story-done revoke, operator revoke and takeover scenarios"
)]
fn v16_lease_lost_explains_expired_revoked_superseded() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let run2 = "bbbb0000-0000-4000-8000-000000000002";
    let run3 = "bbbb0000-0000-4000-8000-000000000003";

    // Expired beat: timer TTL 90 s, beat at t0 + 95 with the head row still present.
    let (c1, rc) = claim(
        &mut app,
        "S42",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 95, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 1);
    assert_lease_lost(&hb, rc, "claim lease has expired");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "expired", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 90), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
    assert!(d.get("holder").is_none(), "{hb}");
    assert!(d.get("revokeReason").is_none(), "{hb}");

    // Story set done then beat: the done commit auto-revokes the live claim.
    let (ca, rc) = claim(
        &mut app,
        "S43",
        run3,
        "sess-3",
        "cccc0000-0000-4000-8000-000000000002",
    );
    assert_eq!(rc, 0, "{ca}");
    let fence_a = ca["data"]["claimId"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 97, Ordering::SeqCst);
    let (h1, rc) = commit(
        &mut app,
        &head,
        "cccc0000-0000-4000-8000-000000000003",
        json!([{ "type": "ticket.patch", "id": "S43", "status": "doing", "owner": "admin" }]),
    );
    assert_eq!(rc, 0, "{h1}");
    let h1 = h1["data"]["snapshot"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 98, Ordering::SeqCst);
    let (h2, rc) = commit(
        &mut app,
        &h1,
        "cccc0000-0000-4000-8000-000000000004",
        json!([{ "type": "ticket.patch", "id": "S43", "status": "done", "acceptance": "shipped" }]),
    );
    assert_eq!(rc, 0, "{h2}");
    assert_eq!(h2["data"]["applied"]["claimsRevoked"], 1, "{h2}");
    clock.0.store(t0 + 99, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S43", &fence_a, run3, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "revoked", "{hb}");
    assert_eq!(d["revokeReason"], "story_done", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 98), "{hb}");
    assert_eq!(
        d["hint"], "story is done; reopen it before claiming",
        "{hb}"
    );

    // Operator revoke then beat: fence1's expired head row is still the exact fence.
    let ev = app
        .ledger_mut()
        .unwrap()
        .operator_revoke("S42", fence1.parse().unwrap(), &|| t0 + 100)
        .unwrap();
    assert!(ev > 0);
    clock.0.store(t0 + 101, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "revoked", "{hb}");
    assert_eq!(d["revokeReason"], "operator", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 100), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");

    // Second claim then old beat: the live head row belongs to a different fence.
    clock.0.store(t0 + 102, Ordering::SeqCst);
    let (c2, rc) = claim(
        &mut app,
        "S42",
        run2,
        "sess-2",
        "cccc0000-0000-4000-8000-000000000005",
    );
    assert_eq!(rc, 0, "{c2}");
    let fence2 = c2["data"]["claimId"].as_str().unwrap().to_owned();
    assert_ne!(fence1, fence2);
    clock.0.store(t0 + 103, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 1);
    assert_lease_lost(&hb, rc, "claim fence or run does not match current holder");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "superseded", "{hb}");
    assert_eq!(d["holder"], "pi:sess-2", "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
    assert!(d.get("endedAt").is_none(), "{hb}");
    assert!(d.get("revokeReason").is_none(), "{hb}");
}

#[test]
fn v16_lease_lost_explains_released_and_unknown() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, _head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let (c1, rc) = claim(
        &mut app,
        "S42",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();

    clock.0.store(t0 + 10, Ordering::SeqCst);
    let (rel, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "release",
            "args": { "story": "S42", "claimId": fence1, "run": run1,
                      "requestId": "cccc0000-0000-4000-8000-000000000002" }
        }),
    );
    assert_eq!(rc, 0, "{rel}");
    assert_eq!(rel["data"]["state"], "released");

    clock.0.store(t0 + 11, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "released", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 10), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
    assert!(d.get("revokeReason").is_none(), "{hb}");

    // A fence that never existed has no head row and no terminal event.
    let (hb, rc) = beat(&mut app, "S42", "999999", run1, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "unknown", "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
    assert!(d.get("endedAt").is_none(), "{hb}");
}

#[test]
fn v16_lease_lost_explains_story_blocked_revoke() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let (c1, rc) = claim(
        &mut app,
        "S44",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();

    // Adding an unsatisfied prerequisite blocks S44 and auto-revokes its live claim.
    clock.0.store(t0 + 5, Ordering::SeqCst);
    let (cm, rc) = commit(
        &mut app,
        &head,
        "cccc0000-0000-4000-8000-000000000002",
        json!([{ "type": "edge.add", "story": "S44", "requires": "S45" }]),
    );
    assert_eq!(rc, 0, "{cm}");
    assert_eq!(cm["data"]["applied"]["claimsRevoked"], 1, "{cm}");

    clock.0.store(t0 + 6, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S44", &fence1, run1, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "revoked", "{hb}");
    assert_eq!(d["revokeReason"], "story_blocked", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 5), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S44"), "{hb}");
}

#[test]
fn v16_lease_lost_run_mismatch_and_non_lease_codes_unchanged() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, _head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let run2 = "bbbb0000-0000-4000-8000-000000000002";
    let (c1, rc) = claim(
        &mut app,
        "S42",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();

    // Same fence, wrong run, lease still live: the fence/run rule reports superseded.
    clock.0.store(t0 + 5, Ordering::SeqCst);
    let wrong_run = "bbbb0000-0000-4000-8000-000000000099";
    let (hb, rc) = beat(&mut app, "S42", &fence1, wrong_run, 1);
    assert_lease_lost(&hb, rc, "claim fence or run does not match current holder");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "superseded", "{hb}");
    assert_eq!(d["holder"], "pi:sess-1", "{hb}");
    assert!(d.get("endedAt").is_none(), "{hb}");

    // already_claimed keeps its 1.5 holder/expiresAt details and gains nothing.
    clock.0.store(t0 + 6, Ordering::SeqCst);
    let (c2, rc) = claim(
        &mut app,
        "S42",
        run2,
        "sess-2",
        "cccc0000-0000-4000-8000-000000000002",
    );
    assert_eq!(rc, 3, "{c2}");
    assert_eq!(c2["error"]["code"], "already_claimed");
    let d = &c2["error"]["details"];
    assert_eq!(d["holder"], "pi:sess-1", "{c2}");
    assert_eq!(d["expiresAt"], format_utc_timestamp(t0 + 90), "{c2}");
    assert!(d.get("endedBy").is_none(), "{c2}");

    // clock_skew and invalid_transition pass through without lease details.
    clock.0.store(t0 - 1, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 1);
    assert_eq!(rc, 3, "{hb}");
    assert_eq!(hb["error"]["code"], "clock_skew");
    assert!(hb["error"].get("details").is_none(), "{hb}");
    clock.0.store(t0 + 7, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 5);
    assert_eq!(rc, 3, "{hb}");
    assert_eq!(hb["error"]["code"], "invalid_transition");
    assert!(hb["error"]["details"].get("endedBy").is_none(), "{hb}");
}

#[test]
fn v16_commit_release_claim_lease_lost_explained() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let (c1, rc) = claim(
        &mut app,
        "S42",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();
    app.ledger_mut()
        .unwrap()
        .operator_revoke("S42", fence1.parse().unwrap(), &|| t0 + 5)
        .unwrap();

    clock.0.store(t0 + 6, Ordering::SeqCst);
    let (cm, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head, "requestId": "cccc0000-0000-4000-8000-000000000002",
                "message": "late release",
                "changes": [{ "type": "memory.put", "id": "D_LATE", "kind": "finding", "text": "must not commit" }],
                "releaseClaim": { "story": "S42", "claimId": fence1, "run": run1 }
            }
        }),
    );
    assert_lease_lost(&cm, rc, "claim does not exist in current epoch");
    let d = &cm["error"]["details"];
    assert_eq!(d["endedBy"], "revoked", "{cm}");
    assert_eq!(d["revokeReason"], "operator", "{cm}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 5), "{cm}");

    // HEAD must be untouched by the refused commit: a dry-run CAS on the old head still fits.
    let (probe, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": { "expectHead": head, "requestId": "cccc0000-0000-4000-8000-000000000004",
                      "message": "head probe", "dryRun": true, "changes": [] }
        }),
    );
    assert_eq!(rc, 0, "{probe}");
    assert_eq!(probe["data"]["parent"], head, "{probe}");
}

#[test]
fn v16_revoke_reason_reads_event_snapshot_after_reopen() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, head) = setup(t0);
    let run = "bbbb0000-0000-4000-8000-000000000001";
    let (c, rc) = claim(
        &mut app,
        "S43",
        run,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c}");
    let fence = c["data"]["claimId"].as_str().unwrap().to_owned();

    // Walk S43 to done: the done commit auto-revokes the claim at that snapshot.
    clock.0.store(t0 + 1, Ordering::SeqCst);
    let (h1, rc) = commit(
        &mut app,
        &head,
        "cccc0000-0000-4000-8000-000000000002",
        json!([{ "type": "ticket.patch", "id": "S43", "status": "doing", "owner": "admin" }]),
    );
    assert_eq!(rc, 0, "{h1}");
    let h1 = h1["data"]["snapshot"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 2, Ordering::SeqCst);
    let (h2, rc) = commit(
        &mut app,
        &h1,
        "cccc0000-0000-4000-8000-000000000003",
        json!([{ "type": "ticket.patch", "id": "S43", "status": "done", "acceptance": "shipped" }]),
    );
    assert_eq!(rc, 0, "{h2}");
    let h2 = h2["data"]["snapshot"].as_str().unwrap().to_owned();
    // Reopen S43 at HEAD; the reason must still come from the done snapshot.
    clock.0.store(t0 + 3, Ordering::SeqCst);
    let (h3, rc) = commit(
        &mut app,
        &h2,
        "cccc0000-0000-4000-8000-000000000004",
        json!([{ "type": "ticket.patch", "id": "S43", "status": "todo" }]),
    );
    assert_eq!(rc, 0, "{h3}");

    clock.0.store(t0 + 4, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S43", &fence, run, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "revoked", "{hb}");
    assert_eq!(d["revokeReason"], "story_done", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 2), "{hb}");
    assert_eq!(
        d["hint"], "story is done; reopen it before claiming",
        "{hb}"
    );
}

#[test]
fn v16_revoke_reason_reads_event_snapshot_operator_then_done() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, head) = setup(t0);
    let run = "bbbb0000-0000-4000-8000-000000000001";
    let (c, rc) = claim(
        &mut app,
        "S42",
        run,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c}");
    let fence = c["data"]["claimId"].as_str().unwrap().to_owned();
    // Operator revoke at the seed head (S42 still todo).
    app.ledger_mut()
        .unwrap()
        .operator_revoke("S42", fence.parse().unwrap(), &|| t0 + 1)
        .unwrap();
    // Then walk S42 to done at HEAD; the reason must stay operator.
    clock.0.store(t0 + 2, Ordering::SeqCst);
    let (h1, rc) = commit(
        &mut app,
        &head,
        "cccc0000-0000-4000-8000-000000000002",
        json!([{ "type": "ticket.patch", "id": "S42", "status": "doing", "owner": "admin" }]),
    );
    assert_eq!(rc, 0, "{h1}");
    let h1 = h1["data"]["snapshot"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 3, Ordering::SeqCst);
    let (h2, rc) = commit(
        &mut app,
        &h1,
        "cccc0000-0000-4000-8000-000000000003",
        json!([{ "type": "ticket.patch", "id": "S42", "status": "done", "acceptance": "shipped" }]),
    );
    assert_eq!(rc, 0, "{h2}");

    clock.0.store(t0 + 4, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence, run, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "revoked", "{hb}");
    assert_eq!(d["revokeReason"], "operator", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 1), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
}

#[test]
fn v16_expired_event_reports_lease_expiry_not_takeover() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, _head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let run2 = "bbbb0000-0000-4000-8000-000000000002";
    let (c1, rc) = claim(
        &mut app,
        "S42",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();
    // Takeover after expiry logs expired(fence1) at t0+111 with expires_at = t0+90.
    clock.0.store(t0 + 111, Ordering::SeqCst);
    let (c2, rc) = claim(
        &mut app,
        "S42",
        run2,
        "sess-2",
        "cccc0000-0000-4000-8000-000000000002",
    );
    assert_eq!(rc, 0, "{c2}");
    let fence2 = c2["data"]["claimId"].as_str().unwrap().to_owned();
    // Release the successor so fence1's newest terminal event is the expired one.
    clock.0.store(t0 + 112, Ordering::SeqCst);
    let (rel, rc) = release(
        &mut app,
        "S42",
        &fence2,
        run2,
        "cccc0000-0000-4000-8000-000000000003",
    );
    assert_eq!(rc, 0, "{rel}");

    clock.0.store(t0 + 113, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence1, run1, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "expired", "{hb}");
    assert_eq!(d["endedAt"], format_utc_timestamp(t0 + 90), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
}

#[test]
fn v16_cross_story_claim_id_reports_unknown() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, clock, _head) = setup(t0);
    let run1 = "bbbb0000-0000-4000-8000-000000000001";
    let run3 = "bbbb0000-0000-4000-8000-000000000003";
    // S42 claim released -> no head row for S42.
    let (c1, rc) = claim(
        &mut app,
        "S42",
        run1,
        "sess-1",
        "cccc0000-0000-4000-8000-000000000001",
    );
    assert_eq!(rc, 0, "{c1}");
    let fence1 = c1["data"]["claimId"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 1, Ordering::SeqCst);
    let (rel, rc) = release(
        &mut app,
        "S42",
        &fence1,
        run1,
        "cccc0000-0000-4000-8000-000000000002",
    );
    assert_eq!(rc, 0, "{rel}");
    // S43 claim released -> a released event whose story is S43.
    let (ca, rc) = claim(
        &mut app,
        "S43",
        run3,
        "sess-3",
        "cccc0000-0000-4000-8000-000000000003",
    );
    assert_eq!(rc, 0, "{ca}");
    let fence_a = ca["data"]["claimId"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 2, Ordering::SeqCst);
    let (rel, rc) = release(
        &mut app,
        "S43",
        &fence_a,
        run3,
        "cccc0000-0000-4000-8000-000000000004",
    );
    assert_eq!(rc, 0, "{rel}");

    // Beat S42 with S43's fence: must not borrow S43's released ending.
    clock.0.store(t0 + 3, Ordering::SeqCst);
    let (hb, rc) = beat(&mut app, "S42", &fence_a, run1, 1);
    assert_lease_lost(&hb, rc, "claim does not exist in current epoch");
    let d = &hb["error"]["details"];
    assert_eq!(d["endedBy"], "unknown", "{hb}");
    assert!(d.get("endedAt").is_none(), "{hb}");
    assert_eq!(d["hint"], reclaim_hint("S42"), "{hb}");
}
