//! v1.5 recall sub-word conformance: identifier parts (snake, camel, Pascal, acronym, digits)
//! are searchable through the L2 FTS index while exact-name hits keep the top rank.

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
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::json;
use support::run_json;
use tempfile::TempDir;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn setup_indexed(files: &[(&str, &str)]) -> (TempDir, AppDispatcher) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("src-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    for (rel, text) in files {
        fs::write(root.join(rel), text).unwrap();
    }
    let canonical = fs::canonicalize(&root).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(tmp.path().join("data"), pkey, rid, canonical);
    LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(1_795_700_000)));
    let mut app = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    (tmp, app)
}

fn recall_names(app: &mut AppDispatcher, query: &str) -> Vec<String> {
    let (resp, rc) = run_json(
        app,
        json!({ "v": 1, "op": "recall", "args": { "query": query, "limit": 20 } }),
    );
    assert_eq!(rc, 0, "{resp}");
    resp["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["name"].as_str().unwrap().to_owned())
        .collect()
}

const SOURCE: &str = "pub fn handle_initialize() {}\n\
pub fn resolveRootPath() {}\n\
pub struct SessionState {}\n\
pub fn parseHTTPRequest() {}\n\
pub fn decode_utf8Bytes() {}\n\
pub fn initialize() {}\n\
pub fn unrelated_symbol() {}\n";

#[test]
fn recall_subword_finds_handle_initialize() {
    let (_tmp, mut app) = setup_indexed(&[("src/lib.rs", SOURCE)]);
    let names = recall_names(&mut app, "initialize");
    assert!(
        names.iter().any(|n| n == "handle_initialize"),
        "sub-word recall must find handle_initialize: {names:?}"
    );
    assert_eq!(names[0], "initialize", "exact-name hit must rank first");

    let handle = recall_names(&mut app, "handle");
    assert_eq!(handle, vec!["handle_initialize".to_owned()]);
}

#[test]
fn recall_multi_word_query_matches_camel_and_pascal_parts() {
    let (_tmp, mut app) = setup_indexed(&[("src/lib.rs", SOURCE)]);
    assert_eq!(
        recall_names(&mut app, "resolve root"),
        vec!["resolveRootPath".to_owned()]
    );
    assert_eq!(
        recall_names(&mut app, "session state"),
        vec!["SessionState".to_owned()]
    );
    assert_eq!(
        recall_names(&mut app, "http request"),
        vec!["parseHTTPRequest".to_owned()]
    );
    assert_eq!(
        recall_names(&mut app, "utf 8 bytes"),
        vec!["decode_utf8Bytes".to_owned()]
    );
}
