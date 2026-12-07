//! v1.6 FR2a conformance: symbol recall runs one labeled relaxed retry (stop words dropped,
//! identifier and path parts ORed) only when the literal first page has zero hits and no cursor.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod support;

use std::fs;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::source::git::{BlobHashAlg, hash_working_blob};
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

const FIXTURE: &[(&str, &str)] = &[
    (
        "src/workspace.rs",
        "pub fn move_tab_to_workspace() {}\npub fn close_tab() {}\npub fn unrelated_symbol() {}\n",
    ),
    (
        "src/sheet/loader.rs",
        "pub fn read_rows() {}\npub fn parse_cells() {}\n",
    ),
    ("src/lib.rs", "pub fn init_index() {}\n"),
];

fn open_app(tmp: &Path, caps: Capabilities) -> AppDispatcher {
    let canonical = fs::canonicalize(tmp.join("src-repo")).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(tmp.join("data"), pkey, rid, canonical);
    LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(1_795_700_000)));
    AppDispatcher::open(paths, caps, clock).unwrap()
}

fn setup_indexed(files: &[(&str, &str)]) -> (TempDir, AppDispatcher) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("src-repo");
    for (rel, text) in files {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let mut app = open_app(tmp.path(), Capabilities::full());
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    (tmp, app)
}

fn recall_raw(app: &mut AppDispatcher, query: &str) -> String {
    let req_val = json!({ "v": 1, "op": "recall", "args": { "query": query, "limit": 20 } });
    let raw = serde_json::to_vec(&req_val).unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    app.dispatch(req).json_with_lf
}

fn recall(app: &mut AppDispatcher, query: &str) -> Value {
    let (resp, rc) = run_json(
        app,
        json!({ "v": 1, "op": "recall", "args": { "query": query, "limit": 20 } }),
    );
    assert_eq!(rc, 0, "{resp}");
    resp["data"].clone()
}

fn names(data: &Value) -> Vec<String> {
    data["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["name"].as_str().unwrap().to_owned())
        .collect()
}

fn cli_recall(tmp: &Path, query: &str) -> Value {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", tmp.join("data"))
        .arg("--root")
        .arg(tmp.join("src-repo"))
        .args(["--read-only", "recall", query])
        .output()
        .expect("engram spawn");
    assert!(
        out.status.success(),
        "cli recall {query:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid recall JSON")
}

#[test]
fn v16_recall_relaxed_retry_splits_the_original_spelling_via_cli() {
    let (tmp, app) = setup_indexed(&[("src/cache.rs", "pub fn read_cache() {}\n")]);
    drop(app);

    // The exact spelling stays a literal page.
    let exact = cli_recall(tmp.path(), "read_cache");
    assert_eq!(names(&exact["data"]), ["read_cache"], "{exact}");
    assert!(
        exact["data"].get("relaxed").is_none(),
        "literal hit must not relax: {exact}"
    );

    // Case variants split the original spelling, normalized afterwards; `loadCache` shares cache.
    for (query, relaxed_query) in [
        ("readCache", "readcache read cache"),
        ("ReadCache", "readcache read cache"),
        ("readCACHE", "readcache read cache"),
        ("loadCache", "loadcache load cache"),
    ] {
        let resp = cli_recall(tmp.path(), query);
        let data = &resp["data"];
        assert_eq!(data["relaxed"], json!(true), "{query}: {resp}");
        assert_eq!(
            data["relaxedQuery"],
            json!(relaxed_query),
            "{query}: {resp}"
        );
        assert_eq!(names(data), ["read_cache"], "{query}: {resp}");
        assert!(data["nextCursor"].is_null(), "{query}: {resp}");
    }
}

#[test]
fn v16_recall_relaxed_retry_finds_move_tab_to_workspace() {
    let (_tmp, mut app) = setup_indexed(FIXTURE);
    let data = recall(&mut app, "move tab into new workspace");
    assert_eq!(
        data["relaxed"],
        json!(true),
        "zero-hit page must retry: {data}"
    );
    assert_eq!(data["relaxedQuery"], json!("move tab new workspace"));
    assert_eq!(
        names(&data).first().map(String::as_str),
        Some("move_tab_to_workspace"),
        "matched-term count must rank the 3-term hit first: {data}"
    );
    assert!(
        data["nextCursor"].is_null(),
        "relaxed page has no cursor: {data}"
    );
}

#[test]
fn v16_recall_relaxed_retry_matches_file_path_parts() {
    let (_tmp, mut app) = setup_indexed(FIXTURE);
    let data = recall(&mut app, "find the sheet loader");
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert_eq!(data["relaxedQuery"], json!("sheet loader"));
    let items = data["items"].as_array().unwrap();
    assert!(
        !items.is_empty(),
        "path-part union must surface loader.rs: {data}"
    );
    for it in items {
        assert_eq!(it["path"], json!("src/sheet/loader.rs"), "{data}");
    }
    let ns = names(&data);
    assert!(ns.contains(&"read_rows".to_owned()), "{ns:?}");
    assert!(ns.contains(&"parse_cells".to_owned()), "{ns:?}");
}

/// Plain one-word names: nothing is a stop word and nothing splits.
const CART: &[(&str, &str)] = &[(
    "src/cart.rs",
    "pub fn subtotal() {}\npub fn discounted() {}\npub fn total() {}\n",
)];

#[test]
fn v16_recall_relaxed_retry_ors_plain_words() {
    let (_tmp, mut app) = setup_indexed(CART);
    // Punctuation-only words reach FTS5 as empty phrases and must not break the retry.
    for query in ["discounted subtotal", "discounted -> subtotal"] {
        let data = recall(&mut app, query);
        assert_eq!(data["relaxed"], json!(true), "{query}: {data}");
        let mut found = names(&data);
        found.sort();
        assert_eq!(found, ["discounted", "subtotal"], "{query}: {data}");
    }
}

#[test]
fn v16_recall_relaxed_retry_single_word_matches_path_parts() {
    let (_tmp, mut app) = setup_indexed(CART);
    let data = recall(&mut app, "cart");
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert_eq!(data["relaxedQuery"], json!("cart"));
    assert!(data["nextCursor"].is_null(), "{data}");
    let mut found = names(&data);
    found.sort();
    assert_eq!(found, ["discounted", "subtotal", "total"], "{data}");
    // An exact name stays a literal page.
    let data = recall(&mut app, "total");
    assert_eq!(names(&data), ["total"], "{data}");
    assert!(data.get("relaxed").is_none(), "{data}");
    // The task brief calls path-only hits loose.
    let req = json!({"v": 1, "op": "brief", "args": { "task": "cart" }});
    let (brief, rc) = run_json(&mut app, req);
    assert_eq!(rc, 0, "{brief}");
    assert_eq!(brief["data"]["relaxed"], json!(true), "{brief}");
    assert!(brief["data"]["symbols"][0]["name"].is_string(), "{brief}");
}

#[test]
fn v16_recall_single_word_without_a_hit_stays_literal() {
    let (tmp, mut app) = setup_indexed(CART);
    for query in ["zzzzqqq", "->", "the"] {
        let data = recall(&mut app, query);
        assert_eq!(data["items"], json!([]), "{query}: {data}");
        assert!(data.get("relaxed").is_none(), "{query}: {data}");
    }
    // A stale literal hit is counted once: an unused retry leaves no trace.
    drop(app);
    fs::write(
        tmp.path().join("src-repo/src/cart.rs"),
        "pub fn gone() {}\n",
    )
    .unwrap();
    let data = recall(
        &mut open_app(tmp.path(), Capabilities::read_only()),
        "total",
    );
    assert_eq!(data["items"], json!([]), "{data}");
    assert_eq!(data["skipped"], json!({"needsIndex": 1}), "{data}");
    assert!(data.get("relaxed").is_none(), "{data}");
}

#[test]
fn v16_recall_single_word_keeps_the_literal_cursor() {
    // More stale literal files than one page checks, plus one fresh path-part match.
    let stale: Vec<String> = (0..20).map(|i| format!("src/f{i:02}.rs")).collect();
    let mut files = vec![("src/widget.rs", "pub fn other() {}\n")];
    files.extend(stale.iter().map(|p| (p.as_str(), "pub fn widget() {}\n")));
    let (tmp, app) = setup_indexed(&files);
    drop(app);
    for rel in &stale {
        fs::write(tmp.path().join("src-repo").join(rel), "pub fn gone() {}\n").unwrap();
    }
    let data = recall(
        &mut open_app(tmp.path(), Capabilities::read_only()),
        "widget",
    );
    assert_eq!(data["items"], json!([]), "{data}");
    assert!(data["nextCursor"].is_string(), "{data}");
    assert!(data.get("relaxed").is_none(), "{data}");
}

#[test]
fn v16_task_brief_multi_word_finds_symbol_and_memory() {
    let (_tmp, mut app) = setup_indexed(CART);
    let head = app.head_hash().unwrap();
    let (resp, rc) = run_json(
        &mut app,
        json!({"v": 1, "op": "commit", "args": {
            "expectHead": head,
            "requestId": "16000000-0000-4000-8000-0000000000f2",
            "message": "seed",
            "changes": [{"type": "memory.put", "id": "D-ROUND", "kind": "decision",
                         "text": "rounding goes down"}]
        }}),
    );
    assert_eq!(rc, 0, "{resp}");

    let (resp, rc) = run_json(
        &mut app,
        json!({"v": 1, "op": "brief", "args": { "task": "fix discounted rounding" }}),
    );
    assert_eq!(rc, 0, "{resp}");
    let data = &resp["data"];
    assert_eq!(data["symbols"][0]["name"], json!("discounted"), "{resp}");
    assert_eq!(data["memories"][0]["id"], json!("D-ROUND"), "{resp}");
}

#[test]
fn v16_recall_relaxed_retry_keeps_literal_identifier_with_stop_substring() {
    let (_tmp, mut app) = setup_indexed(FIXTURE);
    for query in ["init_index", "init index"] {
        let data = recall(&mut app, query);
        assert_eq!(names(&data)[0], "init_index", "{query}: {data}");
        assert!(
            data.get("relaxed").is_none(),
            "literal hit must not relax: {data}"
        );
        assert!(data.get("relaxedQuery").is_none(), "{data}");
    }
}

#[test]
fn v16_recall_relaxed_retry_stale_literal_consistent_across_calls() {
    let initial = "pub fn alpha_calc(x: i32) -> i32 { x }\n";
    let (tmp, mut app) = setup_indexed(&[("src/engine.rs", initial)]);
    let rs_path = tmp.path().join("src-repo/src/engine.rs");
    let orig_mtime = fs::metadata(&rs_path).unwrap().modified().unwrap();
    let orig_blob = hash_working_blob(BlobHashAlg::Sha256, initial.as_bytes());

    // Same-size, same-mtime rename: the cached `alpha_calc` span goes stale without discovery noticing.
    let mutated = initial.replace("alpha_calc", "omega_calc");
    assert_eq!(mutated.len(), initial.len());
    fs::write(&rs_path, &mutated).unwrap();
    File::options()
        .write(true)
        .open(&rs_path)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    let first = recall_raw(&mut app, "alpha_calc");
    let second = recall_raw(&mut app, "alpha_calc");
    assert_eq!(
        first, second,
        "identical calls must behave the same: {first} vs {second}"
    );
    let data: Value = serde_json::from_str(&first).unwrap();
    let data = &data["data"];
    assert_eq!(
        data["relaxed"],
        json!(true),
        "stale literal must still retry: {data}"
    );
    let items = data["items"].as_array().unwrap();
    assert!(
        items.iter().any(|it| it["name"] == json!("omega_calc")),
        "fresh relaxed match expected: {data}"
    );
    for it in items {
        assert_ne!(
            it["name"],
            json!("alpha_calc"),
            "stale name returned: {data}"
        );
        assert_ne!(it["blob"], json!(orig_blob), "stale blob returned: {data}");
    }
}

#[test]
fn v16_recall_relaxed_retry_truncated_when_more_matches() {
    let mut files: Vec<(String, String)> = Vec::new();
    for f in 0..4 {
        let mut body = String::new();
        for i in 0..20 {
            body.push_str(&format!("pub fn widget_{i}() {{}}\n"));
        }
        files.push((format!("src/w{f}.rs"), body));
    }
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_str()))
        .collect();
    let (_tmp, mut app) = setup_indexed(&refs);
    let (resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "recall",
            "args": { "query": "the widget", "limit": 100 },
            "budget": { "tokens": 32768, "bytes": 262144 }
        }),
    );
    assert_eq!(rc, 0, "{resp}");
    assert_eq!(resp["data"]["relaxed"], json!(true), "{resp}");
    assert_eq!(
        resp["data"]["items"].as_array().unwrap().len(),
        64,
        "{resp}"
    );
    assert!(
        resp["data"]["nextCursor"].is_null(),
        "relaxed page has no cursor: {resp}"
    );
    assert_eq!(
        resp["truncated"],
        json!(true),
        "80 matches, 64 examined: page must stay truncated: {resp}"
    );
}

/// Captured from pre-FR2a HEAD (1.5 behaviour): a literal hit page must stay byte-identical.
const V15_LITERAL_PAGE: &str = "{\"v\":1,\"ok\":true,\"data\":{\"items\":[{\"path\":\"src/lib.rs\",\"blob\":\"sha256:ef855cb3ac7f02c0787eac8aec6ac5b009912d2467ffc913b5a45f04e814071f\",\"kind\":\"fn\",\"name\":\"init_index\",\"signature\":\"pub fn init_index()\",\"firstLine\":1,\"lastLine\":1}],\"coverage\":\"indexed\",\"skipped\":{},\"nextCursor\":null},\"truncated\":false}\n";

#[test]
fn v16_recall_relaxed_retry_literal_page_byte_equal_to_v15() {
    let (_tmp, mut app) = setup_indexed(FIXTURE);
    // FR4b: a completed full index clears `indexHint`, so steady-state bytes stay 1.5-equal.
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    let raw = recall_raw(&mut app, "init_index");
    assert_eq!(raw, V15_LITERAL_PAGE, "literal hit page bytes changed");
}
