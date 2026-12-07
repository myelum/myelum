//! Conformance tests for AW5a links and similar ids (B1): links may name memory ids resolved
//! in the in-commit state, and commits report similar ids.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

mod aw5a_common;

use serde_json::{Value, json};

use engram::contract::decode_and_validate_request;

use aw5a_common::*;

#[test]
fn v16_links_by_id_resolve_in_commit() {
    let proj = Project::init();
    let mut agent = proj.agent();

    // Ids resolve against earlier changes of the same commit.
    let resp = proj.commit_ok(
        &mut agent,
        &[
            put("M-A", "Alpha observation."),
            with(
                put("M-B", "Beta observation."),
                "supersedes",
                json!(["M-A"]),
            ),
            with(
                put("M-C", "Gamma observation."),
                "contradicts",
                json!(["M-B", "M-A"]),
            ),
        ],
    );
    assert!(
        resp["data"]["applied"]
            .get("similar")
            .is_none_or(Value::is_null),
        "{resp}"
    );
    let a = proj.current("M-A").unwrap();
    let b = proj.current("M-B").unwrap();
    let c = proj.current("M-C").unwrap();
    assert_eq!(
        b.supersedes,
        vec![hex::encode(a.rev)],
        "stored preimage keeps the revision hash"
    );
    // Stored links are sorted by hash, as in 1.5.
    let mut both = vec![hex::encode(a.rev), hex::encode(b.rev)];
    both.sort();
    assert_eq!(c.contradicts, both);

    // A touch earlier in the commit moves the resolved revision.
    let old_rev = hex::encode(a.rev);
    proj.tick(60);
    proj.commit_ok(
        &mut agent,
        &[
            on("touch", "M-A"),
            with(
                put("M-D", "Delta observation."),
                "supersedes",
                json!(["M-A"]),
            ),
        ],
    );
    let touched = proj.current("M-A").unwrap();
    assert_ne!(hex::encode(touched.rev), old_rev);
    assert_eq!(
        proj.current("M-D").unwrap().supersedes,
        vec![hex::encode(touched.rev)]
    );

    // A 64-hex revision hash still works byte-for-byte (1.5 path).
    proj.commit_ok(
        &mut agent,
        &[with(
            put("M-E", "Epsilon observation."),
            "supersedes",
            json!([old_rev]),
        )],
    );
    assert_eq!(proj.current("M-E").unwrap().supersedes, vec![old_rev]);

    // Archived ids resolve to their current archived revision.
    proj.commit_ok(&mut agent, &[on("archive", "M-E")]);
    let archived_rev = hex::encode(proj.archived("M-E").unwrap().rev);
    proj.commit_ok(
        &mut agent,
        &[with(
            put("M-F", "Zeta observation."),
            "contradicts",
            json!(["M-E"]),
        )],
    );
    assert_eq!(proj.current("M-F").unwrap().contradicts, vec![archived_rev]);

    // A 64-hex value with no such revision is a memory id.
    let hex_id = "ab".repeat(32);
    proj.commit_ok(&mut agent, &[put(&hex_id, "Hex id observation.")]);
    proj.commit_ok(
        &mut agent,
        &[with(
            put("M-G", "Eta observation."),
            "supersedes",
            json!([hex_id.clone()]),
        )],
    );
    assert_eq!(
        proj.current("M-G").unwrap().supersedes,
        vec![hex::encode(proj.current(&hex_id).unwrap().rev)]
    );

    // Unknown ids and unknown 64-hex values are not_found; the whole commit rolls back.
    let head = agent.head_hash().unwrap();
    let (resp, code) = proj.commit(
        &mut agent,
        &[
            put("M-H", "Theta observation."),
            with(
                put("M-I", "Iota observation."),
                "supersedes",
                json!(["M-MISSING"]),
            ),
        ],
    );
    assert_error((resp, code), "not_found");
    assert_eq!(agent.head_hash().unwrap(), head);
    assert!(proj.current("M-H").is_none());
    assert_error(
        proj.commit(
            &mut agent,
            &[with(
                put("M-J", "Kappa observation."),
                "contradicts",
                json!(["cd".repeat(32)]),
            )],
        ),
        "not_found",
    );

    // Wire validation still rejects values that are neither hex nor logical ids.
    let bad = json!({"v": 1, "op": "commit", "args": {
        "expectHead": head, "requestId": proj.request_id(), "message": "bad link",
        "changes": [with(put("M-K", "Lambda observation."), "supersedes", json!(["bad id"]))]
    }});
    let req = decode_and_validate_request(&serde_json::to_vec(&bad).unwrap());
    assert!(req.is_err(), "space in a link must stay invalid_input");
}

#[test]
fn v16_similar_reports_close_puts() {
    let proj = Project::init();
    let mut agent = proj.agent();

    // Every word of the second put but stop words is in the first; the put excludes itself.
    let resp = proj.commit_ok(
        &mut agent,
        &[
            put("M-1", "Tab loader fails on startup."),
            put("M-2", "Tab loader fails."),
        ],
    );
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "M-2", "similarIds": ["M-1"]}]),
        "{resp}"
    );

    // At most three similar ids, in id order.
    proj.commit_ok(
        &mut agent,
        &[
            put("A-1", "Alpha beta gamma one."),
            put("A-2", "Alpha beta gamma two."),
            put("A-3", "Alpha beta gamma three."),
            put("A-4", "Alpha beta gamma four."),
        ],
    );
    let resp = proj.commit_ok(&mut agent, &[put("Q-1", "Alpha beta gamma.")]);
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "Q-1", "similarIds": ["A-1", "A-2", "A-3"]}]),
        "{resp}"
    );

    // Only the first eight puts of a commit are checked.
    let mut nine: Vec<Value> = vec![put("P-1", "Tab loader fails on startup.")];
    for (i, word) in [
        "Zebra quartz.",
        "Violet monk.",
        "Cobalt fern.",
        "Amber dusk.",
        "Crimson vault.",
        "Jade harbor.",
        "Onyx prism.",
    ]
    .iter()
    .enumerate()
    {
        nine.push(put(&format!("P-{}", i + 2), word));
    }
    nine.push(put("P-9", "Tab loader fails."));
    let resp = proj.commit_ok(&mut agent, &nine);
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "P-1", "similarIds": ["M-1"]}]),
        "the ninth put is not checked: {resp}"
    );
    // The same text as the first put of the next commit does report the match.
    let resp = proj.commit_ok(&mut agent, &[put("P-10", "Tab loader fails.")]);
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "P-10", "similarIds": ["M-1", "M-2", "P-1"]}]),
        "{resp}"
    );
}

#[test]
fn v16_similar_always_added_under_provisional() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let mut agent = proj.agent();
    let resp = proj.commit_ok(
        &mut agent,
        &[
            put("D-1", "Tab loader fails on startup."),
            put("D-2", "Tab loader fails."),
        ],
    );
    let applied = &resp["data"]["applied"];
    assert_eq!(applied["drafted"], json!(["D-1", "D-2"]), "{resp}");
    assert_eq!(
        applied["similar"],
        json!([{"id": "D-2", "similarIds": ["D-1"]}]),
        "{resp}"
    );
}

#[test]
fn v16_similar_handles_plain_punctuated_and_long_text() {
    let proj = Project::init();
    let mut agent = proj.agent();

    // The words themselves are the terms.
    proj.commit_ok(&mut agent, &[put("N-1", "Quartz lantern hums")]);
    let resp = proj.commit_ok(&mut agent, &[put("N-2", "Quartz lantern")]);
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "N-2", "similarIds": ["N-1"]}]),
        "{resp}"
    );

    // Quotes, operators and bare punctuation are data, not FTS syntax.
    let noisy = "AND OR NOT NEAR( \"quoted\" - => * ^ : {col} + .";
    proj.commit_ok(&mut agent, &[put("Q-1", noisy)]);
    let resp = proj.commit_ok(&mut agent, &[put("Q-2", noisy)]);
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "Q-2", "similarIds": ["Q-1"]}]),
        "{resp}"
    );

    // Only stop words or only punctuation: nothing to compare.
    for (id, text) in [("S-1", "the and of"), ("S-2", "- => *")] {
        let resp = proj.commit_ok(&mut agent, &[put(id, text)]);
        assert!(resp["data"]["applied"].get("similar").is_none(), "{resp}");
    }

    // A text near the size limit has hundreds of terms and must still commit.
    let letters = || 'a'..='z';
    let long: String = letters()
        .flat_map(|a| letters().map(move |b| format!("{a}{b}q ")))
        .take(600)
        .collect();
    assert!(long.len() <= 4_096);
    proj.commit_ok(&mut agent, &[put("L-1", &long)]);
    let resp = proj.commit_ok(&mut agent, &[put("L-2", &long)]);
    assert_eq!(
        resp["data"]["applied"]["similar"],
        json!([{"id": "L-2", "similarIds": ["L-1"]}]),
        "{resp}"
    );
}

#[test]
fn v16_similar_matches_identical_identifier_text() {
    let proj = Project::init();
    let mut agent = proj.agent();

    // The index keeps these words whole, so their split identifier parts are not in it.
    let text = "Digest uses sha256 S42 v1.6 fooBar";
    proj.commit_ok(&mut agent, &[put("I-1", text)]);
    for (id, other) in [("I-2", "I-1"), ("I-1", "I-2")] {
        let resp = proj.commit_ok(&mut agent, &[put(id, text)]);
        assert_eq!(
            resp["data"]["applied"]["similar"],
            json!([{"id": id, "similarIds": [other]}]),
            "{resp}"
        );
    }
}
