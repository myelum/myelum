//! Conformance tests for AW9a: handoff tier storage and selection (W7). A plain `tier=auto`
//! save supersedes the previous open auto of the same (story, branch, session) and skips the
//! write when git head and touched-file set are unchanged; an auto checkpoint never outranks
//! an open rich handoff of the same story and branch in latest-open selection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end conformance traces run multi-step workflows and may panic on failure"
)]

mod aw9a_common;

use std::sync::atomic::Ordering;

use serde_json::json;

use aw9a_common::*;

#[test]
fn v16_auto_never_shadows_rich_same_branch() {
    let (_tmp, mut disp, genesis, _clock) = open_fixture();
    seed_story(&mut disp, &genesis);

    // Order rich -> auto: the newer auto must not shadow the open rich of the same branch.
    let (r1, rc) = save(
        &mut disp,
        save_args(
            "169a0000-0000-4000-8000-000000000011",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{r1}");
    let (a1, rc) = save(
        &mut disp,
        auto_args(
            "169a0000-0000-4000-8000-000000000012",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{a1}");
    assert_eq!(r1["data"]["handoffId"], "1");
    assert_eq!(a1["data"]["handoffId"], "2");
    assert!(
        a1["data"].get("supersededId").is_none(),
        "an auto save must never supersede a rich handoff via tier rules: {a1}"
    );
    assert_open(&mut disp, "1");
    let hint = boot_hint(&mut disp, json!({}));
    assert_eq!(
        hint["id"], "1",
        "global boot must keep the open rich: {hint}"
    );
    assert!(
        hint.get("tier").is_none(),
        "rich tier stays off the wire: {hint}"
    );
    let hint = boot_hint(&mut disp, json!({ "story": "S1" }));
    assert_eq!(
        hint["id"], "1",
        "story boot must keep the open rich: {hint}"
    );

    // Tier is serialised only when auto.
    let rich_item = handoff_item(&mut disp, "1");
    assert!(
        rich_item.get("tier").is_none(),
        "rich item must omit tier: {rich_item}"
    );
    let auto_item = handoff_item(&mut disp, "2");
    assert_eq!(auto_item["tier"], "auto");

    // Order auto -> rich: the rich wins, even against a still newer auto on the same branch.
    let (a2, rc) = save(
        &mut disp,
        auto_args(
            "169a0000-0000-4000-8000-000000000013",
            Some("S1"),
            Some("feat/b"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{a2}");
    let (r2, rc) = save(
        &mut disp,
        save_args(
            "169a0000-0000-4000-8000-000000000014",
            Some("S1"),
            Some("feat/b"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{r2}");
    assert_eq!(r2["data"]["handoffId"], "4");
    assert_eq!(boot_hint(&mut disp, json!({}))["id"], "4");
    let mut a3_args = auto_args(
        "169a0000-0000-4000-8000-000000000015",
        Some("S1"),
        Some("feat/b"),
        Some("sess-1"),
    );
    a3_args["gitHead"] = json!("3".repeat(40));
    let (a3, rc) = save(&mut disp, a3_args);
    assert_eq!(rc, 0, "{a3}");
    assert_eq!(a3["data"]["handoffId"], "5");
    assert_eq!(
        a3["data"]["supersededId"], "3",
        "auto supersedes the previous open auto"
    );
    let hint = boot_hint(&mut disp, json!({}));
    assert_eq!(
        hint["id"], "4",
        "an older open rich outranks a newer auto: {hint}"
    );

    // Once that rich is resolved the auto wins; the open rich on feat/a is a different branch
    // and must not be preferred.
    let (res, rc) = send(
        &mut disp,
        json!({ "v": 1, "op": "handoff_resolve",
                "args": { "requestId": "169a0000-0000-4000-8000-000000000016", "id": "4" } }),
    );
    assert_eq!(rc, 0, "{res}");
    assert_resolved(&mut disp, "4");
    let hint = boot_hint(&mut disp, json!({}));
    assert_eq!(
        hint["id"], "5",
        "resolved rich must not win; other-branch rich must not win: {hint}"
    );
    assert_eq!(
        hint["tier"], "auto",
        "auto tier is serialised on the boot hint: {hint}"
    );
    assert_open(&mut disp, "1");
}

#[test]
fn v16_auto_supersedes_auto_and_skips_unchanged() {
    let (_tmp, mut disp, genesis, clock) = open_fixture();
    seed_story(&mut disp, &genesis);

    let mut a1 = auto_args(
        "169a0000-0000-4000-8000-000000000021",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a1["gitHead"] = json!("1".repeat(40));
    a1["touchedFiles"] = json!(["src/a.rs", "src/b.rs"]);
    a1["summary"] = json!("first");
    let (r1, rc) = save(&mut disp, a1);
    assert_eq!(rc, 0, "{r1}");
    assert_eq!(r1["data"]["handoffId"], "1");
    assert!(r1["data"].get("supersededId").is_none());
    assert!(
        r1["data"].get("skipped").is_none(),
        "a fresh save must omit skipped: {r1}"
    );

    // Same git head and same touched-file set (order and duplicates ignored): no write.
    clock.0.fetch_add(60, Ordering::SeqCst);
    let mut a2 = auto_args(
        "169a0000-0000-4000-8000-000000000022",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a2["gitHead"] = json!("1".repeat(40));
    a2["touchedFiles"] = json!(["src/b.rs", "src/a.rs", "src/b.rs"]);
    a2["summary"] = json!("second");
    let (r2, rc) = save(&mut disp, a2.clone());
    assert_eq!(rc, 0, "{r2}");
    assert_eq!(r2["data"]["skipped"], "unchanged");
    assert_eq!(
        r2["data"]["handoffId"], "1",
        "skip must reuse the open checkpoint id: {r2}"
    );
    assert_eq!(
        r2["data"]["createdAt"], r1["data"]["createdAt"],
        "skip must report the existing checkpoint's createdAt: {r2}"
    );
    assert!(r2["data"].get("supersededId").is_none());
    let (list, rc) = send(&mut disp, json!({ "v": 1, "op": "handoff", "args": {} }));
    assert_eq!(rc, 0, "{list}");
    assert_eq!(
        list["data"]["items"].as_array().unwrap().len(),
        1,
        "unchanged skip must not insert a row: {list}"
    );
    assert_open(&mut disp, "1");
    let (replay, rc) = save(&mut disp, a2);
    assert_eq!(rc, 0, "{replay}");
    assert_eq!(replay, r2, "skipped request must replay identically");

    // Changed git head: write and supersede the previous open auto.
    let mut a3 = auto_args(
        "169a0000-0000-4000-8000-000000000023",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a3["gitHead"] = json!("2".repeat(40));
    a3["touchedFiles"] = json!(["src/a.rs", "src/b.rs"]);
    let (r3, rc) = save(&mut disp, a3);
    assert_eq!(rc, 0, "{r3}");
    assert_eq!(r3["data"]["handoffId"], "2");
    assert_eq!(r3["data"]["supersededId"], "1");
    assert_resolved(&mut disp, "1");

    // Changed touched-file set under the same git head: write and supersede.
    let mut a4 = auto_args(
        "169a0000-0000-4000-8000-000000000024",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a4["gitHead"] = json!("2".repeat(40));
    a4["touchedFiles"] = json!(["src/c.rs"]);
    let (r4, rc) = save(&mut disp, a4);
    assert_eq!(rc, 0, "{r4}");
    assert_eq!(r4["data"]["handoffId"], "3");
    assert_eq!(r4["data"]["supersededId"], "2");

    // A rich save never supersedes via tier rules, even with an open auto in scope.
    let (r5, rc) = save(
        &mut disp,
        save_args(
            "169a0000-0000-4000-8000-000000000025",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{r5}");
    assert_eq!(r5["data"]["handoffId"], "4");
    assert!(
        r5["data"].get("supersededId").is_none(),
        "rich must not tier-supersede: {r5}"
    );
    assert_open(&mut disp, "3");

    // The next auto supersedes the previous open auto, never the open rich.
    let mut a5 = auto_args(
        "169a0000-0000-4000-8000-000000000026",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a5["gitHead"] = json!("3".repeat(40));
    let (r6, rc) = save(&mut disp, a5);
    assert_eq!(rc, 0, "{r6}");
    assert_eq!(r6["data"]["handoffId"], "5");
    assert_eq!(r6["data"]["supersededId"], "3");
    assert_open(&mut disp, "4");

    // A different session is out of scope: no supersede.
    let (r7, rc) = save(
        &mut disp,
        auto_args(
            "169a0000-0000-4000-8000-000000000027",
            Some("S1"),
            Some("feat/a"),
            Some("sess-2"),
        ),
    );
    assert_eq!(rc, 0, "{r7}");
    assert_eq!(r7["data"]["handoffId"], "6");
    assert!(r7["data"].get("supersededId").is_none());
    assert_open(&mut disp, "5");

    // NULL = NULL: unscoped autos match each other, and NULL head + empty set skips.
    let (u1, rc) = save(
        &mut disp,
        auto_args("169a0000-0000-4000-8000-000000000028", None, None, None),
    );
    assert_eq!(rc, 0, "{u1}");
    assert_eq!(u1["data"]["handoffId"], "7");
    let mut u1b = auto_args("169a0000-0000-4000-8000-000000000029", None, None, None);
    u1b["summary"] = json!("other");
    let (u2, rc) = save(&mut disp, u1b);
    assert_eq!(rc, 0, "{u2}");
    assert_eq!(
        u2["data"]["skipped"], "unchanged",
        "NULL head and empty set must compare equal: {u2}"
    );
    let mut u3 = auto_args("169a0000-0000-4000-8000-00000000002a", None, None, None);
    u3["gitHead"] = json!("a".repeat(40));
    let (u4, rc) = save(&mut disp, u3);
    assert_eq!(rc, 0, "{u4}");
    assert_eq!(u4["data"]["handoffId"], "8");
    assert_eq!(u4["data"]["supersededId"], "7");

    // Explicit supersedeLatest bypasses the unchanged skip and stays tier-blind (AW8b).
    let mut a6 = auto_args(
        "169a0000-0000-4000-8000-00000000002b",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a6["gitHead"] = json!("3".repeat(40));
    a6["supersedeLatest"] = json!(true);
    let (r8, rc) = save(&mut disp, a6);
    assert_eq!(rc, 0, "{r8}");
    assert_eq!(
        r8["data"]["handoffId"], "9",
        "explicit supersedeLatest must write: {r8}"
    );
    assert!(r8["data"].get("skipped").is_none());
    assert_eq!(r8["data"]["supersededId"], "5");
}

#[test]
fn v16_auto_supersede_cannot_resolve_rich() {
    let (_tmp, mut disp, genesis, _clock) = open_fixture();
    seed_story(&mut disp, &genesis);
    let (r1, rc) = save(
        &mut disp,
        save_args(
            "169a0000-0000-4000-8000-000000000051",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{r1}");
    assert_eq!(r1["data"]["handoffId"], "1");

    // supersedeLatest on an auto save targets only auto rows, never the open rich.
    let mut a1 = auto_args(
        "169a0000-0000-4000-8000-000000000052",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a1["supersedeLatest"] = json!(true);
    let (r2, rc) = save(&mut disp, a1);
    assert_eq!(rc, 0, "{r2}");
    assert!(
        r2["data"].get("supersededId").is_none(),
        "auto supersedeLatest must not resolve the open rich: {r2}"
    );
    assert_open(&mut disp, "1");

    // Explicit supersedesId targeting the rich is rejected and writes nothing.
    let mut a2 = auto_args(
        "169a0000-0000-4000-8000-000000000053",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a2["supersedesId"] = json!("1");
    let (r3, rc) = save(&mut disp, a2);
    assert_ne!(
        rc, 0,
        "auto save superseding a rich handoff must be rejected: {r3}"
    );
    assert_eq!(r3["error"]["code"], "invalid_input");
    assert_eq!(
        r3["error"]["message"],
        "an auto checkpoint cannot supersede a rich handoff"
    );
    assert_open(&mut disp, "1");
}

#[test]
fn v16_resume_prefers_open_rich_over_auto() {
    let (_tmp, mut disp, genesis, _clock) = open_fixture();
    seed_story(&mut disp, &genesis);
    let (r1, rc) = save(
        &mut disp,
        save_args(
            "169a0000-0000-4000-8000-000000000041",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{r1}");
    let mut a1 = auto_args(
        "169a0000-0000-4000-8000-000000000042",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a1["gitHead"] = json!("1".repeat(40));
    let (r2, rc) = save(&mut disp, a1);
    assert_eq!(rc, 0, "{r2}");
    assert_eq!(r1["data"]["handoffId"], "1");
    assert_eq!(r2["data"]["handoffId"], "2");

    let (resume, rc) = send(
        &mut disp,
        json!({ "v": 1, "op": "resume", "args": { "story": "S1" } }),
    );
    assert_eq!(rc, 0, "{resume}");
    assert_eq!(
        resume["data"]["baseline"]["handoffId"], "1",
        "resume must prefer the open rich over the newer auto: {resume}"
    );
}

#[test]
fn v16_unchanged_skip_returns_stored_snapshot() {
    let (_tmp, mut disp, genesis, _clock) = open_fixture();
    seed_story(&mut disp, &genesis);
    let mut a1 = auto_args(
        "169a0000-0000-4000-8000-000000000031",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a1["gitHead"] = json!("1".repeat(40));
    a1["touchedFiles"] = json!(["src/a.rs"]);
    let (r1, rc) = save(&mut disp, a1);
    assert_eq!(rc, 0, "{r1}");
    let stored_snapshot = r1["data"]["snapshot"].as_str().unwrap().to_owned();

    // Advance the ledger HEAD so current head differs from the stored checkpoint snapshot.
    let (adv, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": stored_snapshot,
                "requestId": "169a0000-0000-4000-8000-000000000032",
                "message": "advance head",
                "changes": [
                    {"type": "ticket.put", "id": "S2", "kind": "story", "epic": "E1", "title": "Two", "status": "doing", "priority": 1, "owner": "admin"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{adv}");
    let new_head = adv["data"]["snapshot"].as_str().unwrap().to_owned();
    assert_ne!(new_head, stored_snapshot);

    // Unchanged auto save reuses the stored snapshot, not the current HEAD.
    let mut a2 = auto_args(
        "169a0000-0000-4000-8000-000000000033",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a2["gitHead"] = json!("1".repeat(40));
    a2["touchedFiles"] = json!(["src/a.rs"]);
    a2["summary"] = json!("different summary");
    let (r2, rc) = save(&mut disp, a2);
    assert_eq!(rc, 0, "{r2}");
    assert_eq!(r2["data"]["skipped"], "unchanged");
    assert_eq!(
        r2["data"]["snapshot"], stored_snapshot,
        "skip must return the reused row's stored snapshot, not current HEAD: {r2}"
    );
    let item = handoff_item(&mut disp, "1");
    assert_eq!(
        r2["data"]["snapshot"], item["snapshot"],
        "skip snapshot must match handoff --id"
    );
}

#[test]
fn v16_rich_supersede_latest_prefers_open_rich() {
    let (_tmp, mut disp, genesis, _clock) = open_fixture();
    seed_story(&mut disp, &genesis);
    // R1 (rich) -> A1 (auto, same scope) -> R2 (rich, supersedeLatest).
    let (r1, rc) = save(
        &mut disp,
        save_args(
            "169a0000-0000-4000-8000-000000000061",
            Some("S1"),
            Some("feat/a"),
            Some("sess-1"),
        ),
    );
    assert_eq!(rc, 0, "{r1}");
    let mut a1 = auto_args(
        "169a0000-0000-4000-8000-000000000062",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    a1["gitHead"] = json!("1".repeat(40));
    let (a1r, rc) = save(&mut disp, a1);
    assert_eq!(rc, 0, "{a1r}");
    assert_eq!(a1r["data"]["handoffId"], "2");
    let mut r2 = save_args(
        "169a0000-0000-4000-8000-000000000063",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    r2["supersedeLatest"] = json!(true);
    let (r2r, rc) = save(&mut disp, r2);
    assert_eq!(rc, 0, "{r2r}");
    assert_eq!(r2r["data"]["handoffId"], "3");
    assert_eq!(
        r2r["data"]["supersededId"], "1",
        "rich supersedeLatest must prefer the open rich over the newer auto: {r2r}"
    );
    assert_resolved(&mut disp, "1");
    assert_open(&mut disp, "2");

    // Fallback: with no open rich left, a rich supersedeLatest resolves the newest open auto.
    let (res, rc) = send(
        &mut disp,
        json!({ "v": 1, "op": "handoff_resolve",
                "args": { "requestId": "169a0000-0000-4000-8000-000000000064", "id": "3" } }),
    );
    assert_eq!(rc, 0, "{res}");
    let mut r3 = save_args(
        "169a0000-0000-4000-8000-000000000065",
        Some("S1"),
        Some("feat/a"),
        Some("sess-1"),
    );
    r3["supersedeLatest"] = json!(true);
    let (r3r, rc) = save(&mut disp, r3);
    assert_eq!(rc, 0, "{r3r}");
    assert_eq!(
        r3r["data"]["supersededId"], "2",
        "with no open rich, fall back to the newest open auto: {r3r}"
    );
    assert_resolved(&mut disp, "2");
}
