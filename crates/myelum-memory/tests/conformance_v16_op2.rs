//! v1.6 OP2 conformance: `invalid_transition` errors on claims, heartbeat sequences and
//! archived memory puts name the blocking state and allowed transitions, while code,
//! message and exit code stay exactly as in 1.5.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

// OP3's shared fixture also carries lease helpers this slice does not exercise.
#[expect(
    dead_code,
    reason = "shared OP3 fixture: release/reclaim_hint/assert_lease_lost are unused here"
)]
mod op3_common;

use op3_common::*;
use serde_json::{Value, json};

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
fn v16_invalid_transition_details_for_claims() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, _clock, head) = setup(t0);
    let run = "bbbb0000-0000-4000-8000-000000000001";

    // Epic target: kind fact, nothing allowed.
    let (body, rc) = claim(
        &mut app,
        "E1",
        run,
        "s1",
        "aaaa0000-0000-4000-8000-0000000000a1",
    );
    assert_transition(
        &body,
        rc,
        "target ticket is an epic, not a claimable story",
        "kind=epic",
        json!([]),
        None,
    );

    // Done story: status fact plus the reopen hint.
    let (c1, rc1) = commit(
        &mut app,
        &head,
        "aaaa0000-0000-4000-8000-0000000000a2",
        json!([{"type": "ticket.patch", "id": "S43", "status": "doing", "owner": "admin"}]),
    );
    assert_eq!(rc1, 0, "{c1}");
    let head1 = c1["data"]["snapshot"].as_str().unwrap().to_owned();
    let (c2, rc2) = commit(
        &mut app,
        &head1,
        "aaaa0000-0000-4000-8000-0000000000a3",
        json!([{"type": "ticket.patch", "id": "S43", "status": "done", "acceptance": "shipped"}]),
    );
    assert_eq!(rc2, 0, "{c2}");
    let (body, rc) = claim(
        &mut app,
        "S43",
        run,
        "s1",
        "aaaa0000-0000-4000-8000-0000000000a4",
    );
    assert_transition(
        &body,
        rc,
        "done story cannot be claimed",
        "status=done",
        json!([]),
        Some("reopen the story to todo first"),
    );

    // Blocked story: prerequisites fact plus the ticket-show hint naming the story.
    let head2 = c2["data"]["snapshot"].as_str().unwrap().to_owned();
    let (c3, rc3) = commit(
        &mut app,
        &head2,
        "aaaa0000-0000-4000-8000-0000000000a5",
        json!([{"type": "edge.add", "story": "S44", "requires": "S45"}]),
    );
    assert_eq!(rc3, 0, "{c3}");
    let (body, rc) = claim(
        &mut app,
        "S44",
        run,
        "s1",
        "aaaa0000-0000-4000-8000-0000000000a6",
    );
    assert_transition(
        &body,
        rc,
        "story is blocked by unsatisfied prerequisites",
        "blocked by prerequisites",
        json!([]),
        Some("engram ticket show S44"),
    );
}

#[test]
fn v16_invalid_transition_details_for_beat_sequences() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, _clock, _head) = setup(t0);
    let run = "bbbb0000-0000-4000-8000-000000000001";
    let (c, rc) = claim(
        &mut app,
        "S42",
        run,
        "s1",
        "aaaa0000-0000-4000-8000-0000000000b1",
    );
    assert_eq!(rc, 0, "{c}");
    let fence = c["data"]["claimId"].as_str().unwrap().to_owned();

    // Advance to beatSeq=1, then skip to 3: names the current sequence and both targets.
    let (b1, rc1) = beat(&mut app, "S42", &fence, run, 1);
    assert_eq!(rc1, 0, "{b1}");
    let (body, rc) = beat(&mut app, "S42", &fence, run, 3);
    assert_transition(
        &body,
        rc,
        "heartbeat beatSeq must advance monotonically by 1",
        "beatSeq=1",
        json!(["1 (replay)", "2"]),
        None,
    );

    // Backward sequence hits the same rule with the newer current state.
    let (b2, rc2) = beat(&mut app, "S42", &fence, run, 2);
    assert_eq!(rc2, 0, "{b2}");
    let (body, rc) = beat(&mut app, "S42", &fence, run, 1);
    assert_transition(
        &body,
        rc,
        "heartbeat beatSeq must advance monotonically by 1",
        "beatSeq=2",
        json!(["2 (replay)", "3"]),
        None,
    );
}

#[test]
fn v16_invalid_transition_details_for_archived_memory_put() {
    let t0 = 1_795_700_000_i64;
    let (_tmp, mut app, _clock, head) = setup(t0);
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
