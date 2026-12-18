//! v1.6 FR2b conformance: memory_search runs one labeled relaxed retry (`relaxed_terms` ORed over
//! memory FTS) only when the literal first page has zero hits and no cursor. Relaxed pages are
//! single-shot (no cursor) but stay `truncated` when more matches exist.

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
use engram::contract::{CursorPayload, decode_and_validate_request, decode_cursor, encode_cursor};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Seeds one commit of `(id, kind, text)` memories into a fresh ledger.
fn seeded(memories: &[(&str, &str, &str)]) -> (TempDir, AppDispatcher) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let canonical = fs::canonicalize(&root).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(tmp.path().join("data"), pkey, rid, canonical);
    let (_, genesis, _) = LedgerStore::init_or_register_root(&paths, T0).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(T0)));
    let mut app = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
    let changes: Vec<Value> = memories
        .iter()
        .map(|(id, kind, text)| json!({"type": "memory.put", "id": id, "kind": kind, "text": text}))
        .collect();
    let (resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "11111111-1111-4111-8111-111111111111",
                "message": "seed",
                "changes": changes,
            }
        }),
    );
    assert_eq!(rc, 0, "{resp}");
    (tmp, app)
}

fn search_raw(app: &mut AppDispatcher, args: Value) -> String {
    let raw = serde_json::to_vec(&json!({"v": 1, "op": "memory_search", "args": args})).unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    app.dispatch(req).json_with_lf
}

fn search(app: &mut AppDispatcher, args: Value) -> Value {
    let raw = search_raw(app, args);
    let resp: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(resp["ok"], json!(true), "{resp}");
    resp["data"].clone()
}

fn ids(data: &Value) -> Vec<String> {
    data["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn v16_memory_search_relaxed_retry() {
    let (_tmp, mut app) = seeded(&[
        ("D1", "decision", "alpha layer stays pure"),
        ("D2", "finding", "checksum verification note"),
    ]);
    // Literal AND over [the, alpha, checksum] matches nothing; the retry ORs [alpha, checksum].
    let data = search(&mut app, json!({"query": "the alpha checksum"}));
    assert_eq!(
        data["relaxed"],
        json!(true),
        "zero-hit page must retry: {data}"
    );
    assert_eq!(data["relaxedQuery"], json!("alpha checksum"));
    assert_eq!(
        ids(&data),
        ["D2", "D1"],
        "shorter higher-BM25 match ranks first: {data}"
    );
    assert!(
        data["nextCursor"].is_null(),
        "relaxed page has no cursor: {data}"
    );
}

#[test]
fn v16_memory_search_relaxed_retry_ors_plain_words() {
    let (_tmp, mut app) = seeded(&[
        ("D1", "decision", "alpha layer stays pure"),
        ("D2", "finding", "checksum verification note"),
    ]);
    // No stop word and nothing to split: ORing two words is still a different query.
    let data = search(&mut app, json!({"query": "alpha checksum"}));
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert_eq!(data["relaxedQuery"], json!("alpha checksum"));
    assert_eq!(ids(&data), ["D2", "D1"], "{data}");
}

#[test]
fn v16_memory_search_relaxed_retry_keeps_kind_filter() {
    let (_tmp, mut app) = seeded(&[
        ("D1", "decision", "alpha layer stays pure"),
        ("D2", "finding", "checksum verification note"),
    ]);
    let data = search(
        &mut app,
        json!({"query": "the alpha checksum", "kind": "decision"}),
    );
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert_eq!(
        ids(&data),
        ["D1"],
        "kind filter must survive the retry: {data}"
    );
}

#[test]
fn v16_memory_search_relaxed_retry_truncated_when_more_matches() {
    let (_tmp, mut app) = seeded(&[
        ("W0", "finding", "widget note zero"),
        ("W1", "finding", "widget note one"),
        ("W2", "finding", "widget note two"),
        ("W3", "finding", "widget note three"),
        ("W4", "finding", "widget note four"),
    ]);
    let data = search(&mut app, json!({"query": "the widget", "limit": 2}));
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert_eq!(data["relaxedQuery"], json!("widget"));
    assert_eq!(ids(&data).len(), 2, "{data}");
    assert!(
        data["nextCursor"].is_null(),
        "relaxed page has no cursor: {data}"
    );
    let resp: Value = serde_json::from_str(&search_raw(
        &mut app,
        json!({"query": "the widget", "limit": 2}),
    ))
    .unwrap();
    assert_eq!(
        resp["truncated"],
        json!(true),
        "5 matches, 2 delivered: page must stay truncated: {resp}"
    );
}

#[test]
fn v16_memory_search_relaxed_retry_labels_empty_retry() {
    let (_tmp, mut app) = seeded(&[("D1", "decision", "alpha layer stays pure")]);
    let data = search(&mut app, json!({"query": "the zzzzqqq"}));
    assert_eq!(
        data["relaxed"],
        json!(true),
        "retry ran, so label it: {data}"
    );
    assert_eq!(data["relaxedQuery"], json!("zzzzqqq"));
    assert!(ids(&data).is_empty(), "{data}");
    assert!(data["nextCursor"].is_null(), "{data}");
}

#[test]
fn v16_memory_search_relaxed_retry_skipped_with_cursor() {
    let (_tmp, mut app) = seeded(&[
        ("D1", "decision", "the widget alpha"),
        ("D2", "decision", "the widget beta"),
        ("D3", "finding", "widget gamma"),
        ("D4", "finding", "widget delta"),
    ]);
    // A literal first page with a cursor; rewrite its key past every literal match so the
    // cursor page has zero literal hits. The retry must not run while a cursor is present.
    let page = search(&mut app, json!({"query": "the widget", "limit": 1}));
    let token = page["nextCursor"].as_str().unwrap();
    let mut payload: CursorPayload = decode_cursor(token).unwrap();
    payload.key = "9".to_owned();
    let beyond = encode_cursor(&payload).unwrap();
    let data = search(&mut app, json!({"query": "the widget", "cursor": beyond}));
    assert!(ids(&data).is_empty(), "{data}");
    assert!(
        data.get("relaxed").is_none(),
        "no retry with a cursor: {data}"
    );
    assert!(data.get("relaxedQuery").is_none(), "{data}");
}

/// Captured from pre-FR2b HEAD (1.5 behaviour): literal-hit and unretryable zero-hit pages
/// must stay byte-identical. The snapshot hash embeds a per-init random project UUID, so it is
/// substituted from the actual page; every other byte (field order, rev hash, envelope) is pinned.
const V15_HIT_TEMPLATE: &str = "{\"v\":1,\"ok\":true,\"data\":{\"snapshot\":\"{snap}\",\"items\":[{\"id\":\"D1\",\"rev\":\"7644e5bcd237e821ec2144aca6de1b795510130f81e2f064da9db50606dfe0d8\",\"kind\":\"decision\",\"text\":\"alpha wal checksum rule\",\"verificationStatus\":\"unverified\"}],\"nextCursor\":null},\"truncated\":false}\n";
const V15_ZERO_HIT_TEMPLATE: &str = "{\"v\":1,\"ok\":true,\"data\":{\"snapshot\":\"{snap}\",\"items\":[],\"nextCursor\":null},\"truncated\":false}\n";

/// Replaces `{snap}` in a 1.5 golden template with the snapshot hash of the actual page.
fn golden(template: &str, raw: &str) -> String {
    let parsed: Value = serde_json::from_str(raw).unwrap();
    let snap = parsed["data"]["snapshot"].as_str().unwrap();
    template.replace("{snap}", snap)
}

#[test]
fn v16_memory_search_literal_pages_byte_equal_to_v15() {
    let (_tmp, mut app) = seeded(&[("D1", "decision", "alpha wal checksum rule")]);
    let single = search_raw(&mut app, json!({"query": "alpha"}));
    assert_eq!(
        single,
        golden(V15_HIT_TEMPLATE, &single),
        "single-term hit page bytes changed"
    );
    let multi = search_raw(&mut app, json!({"query": "alpha checksum"}));
    assert_eq!(
        multi,
        golden(V15_HIT_TEMPLATE, &multi),
        "multi-word literal hit page bytes changed"
    );
    let zero = search_raw(&mut app, json!({"query": "lantern"}));
    assert_eq!(
        zero,
        golden(V15_ZERO_HIT_TEMPLATE, &zero),
        "unretryable zero-hit page bytes changed"
    );
}
