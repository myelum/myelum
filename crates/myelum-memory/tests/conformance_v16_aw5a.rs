//! Conformance tests for AW5a dedup (W4/D6): under the provisional rule a put that repeats an
//! active memory lands as a touch of it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

mod aw5a_common;

use serde_json::{Value, json};

use aw5a_common::*;

const BLOB: &str = "sha1:e2a8528226822a27bef2c609ed98b3c3d787db84";

/// The full dedup key shape: kind, story, scopePaths, primary evidence path and exact text.
fn shaped(id: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "decision",
        "text": "Cache keys include the tenant.", "story": "S1",
        "scopePaths": ["src/store/"],
        "evidence": {"path": "src/store/cache.rs", "blob": BLOB}})
}

/// A put of `id` with one shared text: equal on all five dedup key fields.
fn same(id: &str) -> Value {
    put(id, "Retry budget is three.")
}

fn outcome(id: &str, value: &str) -> Value {
    with(on("outcome", id), "outcome", json!(value))
}

fn pin(id: &str, pinned: bool) -> Value {
    with(on("pin", id), "pinned", json!(pinned))
}

#[test]
fn v16_exact_dedup_touches_existing() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let mut owner = proj.owner();
    let mut agent = proj.agent();
    proj.commit_ok(&mut owner, &[shaped("M-ORIG")]);
    let before = proj.current("M-ORIG").unwrap();
    proj.tick(60);

    // Same kind, story, scopePaths, evidence path and text; symbol and blob may differ.
    let twin = with(
        with(
            shaped("M-NEW"),
            "evidence",
            json!({"path": "src/store/cache.rs", "blob": BLOB, "symbol": "cache_key"}),
        ),
        "origin",
        json!("agent"),
    );
    let resp = proj.commit_ok(&mut agent, &[twin]);
    let applied = &resp["data"]["applied"];
    assert_eq!(
        applied["deduplicated"],
        json!([{"requested": "M-NEW", "existing": "M-ORIG"}]),
        "{resp}"
    );
    assert_eq!(applied["memoriesTouched"], json!(1), "{resp}");
    assert!(applied.get("memoriesPut").is_none(), "{resp}");
    assert!(applied.get("drafted").is_none(), "{resp}");
    assert!(
        proj.current("M-NEW").is_none(),
        "dedup must not store the new id"
    );
    let after = proj.current("M-ORIG").unwrap();
    assert_eq!(after.last_touch, proj.now(), "touch reheats lastTouch");
    assert_eq!(after.text, before.text);
    assert!(!after.draft, "touch keeps the confirmed original");

    // Any difference in the five key fields stores a draft instead of deduplicating.
    let variants = [
        with(
            shaped("M-TEXT"),
            "text",
            json!("Cache keys include the tenant!"),
        ),
        with(shaped("M-KIND"), "kind", json!("finding")),
        with(shaped("M-STORY"), "story", json!("S2")),
        with(shaped("M-SCOPE"), "scopePaths", json!(["src/"])),
        with(
            shaped("M-EV"),
            "evidence",
            json!({"path": "src/store/other.rs", "blob": BLOB}),
        ),
        with(shaped("M-NOEV"), "evidence", json!(null)),
    ];
    let resp = proj.commit_ok(&mut agent, &variants);
    let applied = &resp["data"]["applied"];
    assert!(applied.get("deduplicated").is_none(), "{resp}");
    assert_eq!(applied["memoriesPut"], json!(6), "{resp}");
    for id in ["M-TEXT", "M-KIND", "M-STORY", "M-SCOPE", "M-EV", "M-NOEV"] {
        assert!(proj.current(id).unwrap().draft, "{id} stays a draft");
    }

    // A put of an existing confirmed id keeps the AW4a refusal; a pinned put keeps its error.
    assert_error(
        proj.commit(&mut agent, &[shaped("M-ORIG")]),
        "permission_denied",
    );
    assert_error(
        proj.commit(&mut agent, &[with(shaped("M-PIN"), "pinned", json!(true))]),
        "invalid_input",
    );

    // Dry run reports the dedup but writes nothing.
    let head = proj.agent().head_hash().unwrap();
    let (resp, code) = proj.dry_run(&mut agent, &[shaped("M-DRY")]);
    assert_eq!(code, 0, "{resp}");
    assert_eq!(
        resp["data"]["applied"]["deduplicated"],
        json!([{"requested": "M-DRY", "existing": "M-ORIG"}]),
        "{resp}"
    );
    assert_eq!(proj.agent().head_hash().unwrap(), head);
    assert!(proj.current("M-DRY").is_none());
}

#[test]
fn v16_dedup_only_under_provisional() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[shaped("M-ORIG")]);
    let resp = proj.commit_ok(&mut agent, &[shaped("M-NEW")]);
    let applied = &resp["data"]["applied"];
    assert!(applied.get("deduplicated").is_none(), "{resp}");
    assert_eq!(applied["memoriesPut"], json!(1), "{resp}");
    assert!(proj.current("M-NEW").is_some(), "legacy stores the new id");
}

#[test]
fn v16_dedup_follows_the_in_commit_state() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let mut agent = proj.agent();

    // An earlier put of the same commit is a target.
    let resp = proj.commit_ok(&mut agent, &[same("A"), same("B")]);
    let applied = &resp["data"]["applied"];
    assert_eq!(
        applied["deduplicated"],
        json!([{"requested": "B", "existing": "A"}]),
        "{resp}"
    );
    assert_eq!(applied["drafted"], json!(["A"]), "{resp}");
    assert_eq!(applied["memoriesPut"], json!(1), "{resp}");
    assert_eq!(applied["memoriesTouched"], json!(1), "{resp}");

    // The same new id again with other text is stored: a draft, no longer a duplicate. Later
    // changes of the commit name the stored memory.
    let resp = proj.commit_ok(
        &mut agent,
        &[
            same("X"),
            same("Y"),
            put("X", "Something else entirely."),
            outcome("X", "used"),
        ],
    );
    let applied = &resp["data"]["applied"];
    assert_eq!(
        applied["deduplicated"],
        json!([{"requested": "Y", "existing": "A"}]),
        "{resp}"
    );
    assert_eq!(applied["drafted"], json!(["X"]), "{resp}");
    assert!(proj.current("X").unwrap().draft);
    assert_eq!(proj.current("X").unwrap().outcomes.used, 1);

    // A target archived earlier in the commit is gone; so is an archived memory later on.
    let resp = proj.commit_ok(&mut agent, &[on("archive", "A"), same("C")]);
    assert!(
        resp["data"]["applied"].get("deduplicated").is_none(),
        "{resp}"
    );
    assert!(proj.current("C").is_some());
    proj.commit_ok(&mut agent, &[on("archive", "C")]);
    let resp = proj.commit_ok(&mut agent, &[same("D")]);
    assert!(
        resp["data"]["applied"].get("deduplicated").is_none(),
        "{resp}"
    );
    assert!(proj.current("D").is_some());
}

#[test]
fn v16_dedup_skips_expired_drafts() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    proj.set("draftTtlDays", "1");
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[same("OLD")]);
    proj.tick(86_400);
    let resp = proj.commit_ok(&mut agent, &[same("NEW")]);
    assert!(
        resp["data"]["applied"].get("deduplicated").is_none(),
        "{resp}"
    );
    assert!(
        proj.current("NEW").is_some(),
        "an expired draft must not swallow a new write"
    );
}

#[test]
fn v16_dedup_fails_closed_and_replays() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    proj.commit_ok(&mut proj.owner(), &[same("ORIG")]);
    let mut agent = proj.agent();
    let head = agent.head_hash().unwrap();
    let before = proj.current("ORIG").unwrap().rev;
    proj.tick(60);

    // A bad link or a later failing change rejects the whole commit, the touch included.
    let linked = with(same("L"), "supersedes", json!(["M-MISSING"]));
    assert_error(proj.commit(&mut agent, &[linked]), "not_found");
    assert_error(
        proj.commit(&mut agent, &[same("T"), on("touch", "M-MISSING")]),
        "not_found",
    );
    assert_eq!(agent.head_hash().unwrap(), head);
    assert_eq!(proj.current("ORIG").unwrap().rev, before);

    // A lost response is retried: the receipt replays and nothing is touched twice.
    let request = proj.commit_request(&agent, &[same("R")]);
    let (first, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{first}");
    let touched = proj.current("ORIG").unwrap().rev;
    proj.tick(60);
    let (replayed, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, first);
    assert_eq!(proj.current("ORIG").unwrap().rev, touched);

    // The operator writes the id it asked for.
    let resp = proj.commit_ok(&mut proj.owner(), &[same("OWN")]);
    assert!(
        resp["data"]["applied"].get("deduplicated").is_none(),
        "{resp}"
    );
    assert!(proj.current("OWN").is_some());
    // Reopening runs the ledger integrity check.
    proj.agent();
}

#[test]
fn v16_dedup_keeps_a_put_that_carries_links() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let other = put("OTHER", "Retry budget was five.");
    proj.commit_ok(&mut proj.owner(), &[same("ORIG"), other]);
    let mut agent = proj.agent();
    let orig = proj.current("ORIG").unwrap().rev;
    let target = vec![hex::encode(proj.current("OTHER").unwrap().rev)];
    proj.tick(60);

    for (id, field) in [("SUP", "supersedes"), ("CON", "contradicts")] {
        let linked = with(same(id), field, json!(["OTHER"]));
        let resp = proj.commit_ok(&mut agent, &[linked]);
        let applied = &resp["data"]["applied"];
        assert!(applied.get("deduplicated").is_none(), "{resp}");
        assert_eq!(applied["drafted"], json!([id]), "{resp}");
        let stored = proj.current(id).unwrap();
        let links = [stored.supersedes, stored.contradicts].concat();
        assert_eq!(links, target, "{field}");
    }
    assert_eq!(proj.current("ORIG").unwrap().rev, orig, "no touch");
}

#[test]
fn v16_later_changes_follow_a_deduplicated_id() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let second = |id: &str| put(id, "Timeout is ten seconds.");
    proj.commit_ok(&mut proj.owner(), &[same("ORIG"), second("ORIG2")]);
    let mut agent = proj.agent();
    let used = |id: &str| proj.current(id).unwrap().outcomes.used;

    let changes = [same("NEW"), outcome("NEW", "used"), on("touch", "NEW")];
    let resp = proj.commit_ok(&mut agent, &changes);
    let applied = &resp["data"]["applied"];
    assert_eq!(
        applied["deduplicated"],
        json!([{"requested": "NEW", "existing": "ORIG"}]),
        "{resp}"
    );
    // The dedup touch, the outcome and the explicit touch.
    assert_eq!(applied["memoriesTouched"], json!(3), "{resp}");
    assert_eq!(used("ORIG"), 1);
    assert!(proj.current("NEW").is_none());

    // The latest put of a requested id decides where its later changes go.
    let changes = [same("X"), second("X"), outcome("X", "used")];
    proj.commit_ok(&mut agent, &changes);
    assert_eq!((used("ORIG"), used("ORIG2")), (1, 1));
    let changes = [same("Y"), second("Y"), same("Y"), outcome("Y", "used")];
    proj.commit_ok(&mut agent, &changes);
    assert_eq!((used("ORIG"), used("ORIG2")), (2, 1));

    // Only this commit's dedup is followed, only by touch, pin and outcome, and only while the
    // target is still active. Each failure rejects the whole commit.
    proj.commit_ok(&mut agent, &[put("D1", "Draft fact.")]);
    let head = agent.head_hash().unwrap();
    for changes in [
        vec![on("touch", "NEW")],
        vec![same("Z"), on("archive", "Z")],
        vec![
            put("D2", "Draft fact."),
            on("archive", "D1"),
            outcome("D2", "used"),
        ],
    ] {
        assert_error(proj.commit(&mut agent, &changes), "not_found");
    }
    assert_eq!(agent.head_hash().unwrap(), head);
}

#[test]
fn v16_dedup_alias_never_pins_or_unpins() {
    for pin_policy in ["open", "owner"] {
        let proj = Project::init();
        proj.set("agentWrites", "provisional");
        proj.set("pinPolicy", pin_policy);
        let pinned = with(same("PINNED"), "pinned", json!(true));
        let plain = |id: &str| put(id, "Plain confirmed fact.");
        proj.commit_ok(&mut proj.owner(), &[pinned, plain("PLAIN")]);
        let mut agent = proj.agent();
        let head = agent.head_hash().unwrap();

        let unpin = [same("A"), pin("A", false)];
        assert_error(proj.commit(&mut agent, &unpin), "permission_denied");
        let pin_it = [plain("B"), pin("B", true)];
        assert_error(proj.commit(&mut agent, &pin_it), "permission_denied");
        assert_eq!(agent.head_hash().unwrap(), head);
        assert!(proj.current("PINNED").unwrap().pinned);
        assert!(!proj.current("PLAIN").unwrap().pinned);

        // An outcome keeps the pin, as when the agent names the memory itself.
        proj.commit_ok(&mut agent, &[same("C"), outcome("C", "used")]);
        assert!(proj.current("PINNED").unwrap().pinned);

        // A draft target stays unpinnable.
        let draft = |id: &str| put(id, "Draft fact.");
        proj.commit_ok(&mut agent, &[draft("D1")]);
        let error = if pin_policy == "owner" {
            "permission_denied"
        } else {
            "invalid_input"
        };
        let changes = [draft("D2"), pin("D2", true)];
        assert_error(proj.commit(&mut agent, &changes), error);
        assert!(!proj.current("D1").unwrap().pinned);
    }
}
