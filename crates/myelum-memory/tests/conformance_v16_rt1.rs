//! v1.6 RT1 conformance: opt-in recall `graph` (bounded callers/siblings/tests) and verified
//! `body` (80-line / 4 KiB caps, secret redaction); default recall output stays byte-compatible.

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
use engram::contract::{EffectiveBudget, RecallArgs};
use engram::source::SourceEngine;
use engram::store::ledger::LedgerStore;
use engram::store::{
    ProjectPaths, build_project_paths, compute_project_key, compute_root_id, path_fs_identity,
};
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

const NOW: i64 = 1_795_700_000;

const WIDGET: &str = "pub fn render_widget() -> u32 {\n    compute_size()\n}\n\npub fn compute_size() -> u32 {\n    42\n}\n\npub fn unrelated_neighbor() {}\n";
const WIDGET_TEST: &str = "use widget::compute_size;\n\n#[test]\nfn test_compute_size() {\n    let v = compute_size();\n    assert_eq!(v, 42);\n}\n";

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Builds a repo from `files`, registers the ledger and runs one paged index with full caps.
fn setup(files: &[(&str, &str)]) -> (TempDir, ProjectPaths, AppDispatcher) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("src-repo");
    for (rel, text) in files {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let canonical = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        tmp.path().join("data"),
        compute_project_key(None, &canonical),
        compute_root_id(&canonical),
        canonical,
    );
    LedgerStore::init_or_register_root(&paths, NOW).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let mut app = AppDispatcher::open(paths.clone(), Capabilities::full(), clock).unwrap();
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    (tmp, paths, app)
}

fn reopen_read_only(paths: &ProjectPaths) -> AppDispatcher {
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    AppDispatcher::open(paths.clone(), Capabilities::read_only(), clock).unwrap()
}

/// Runs `recall` with a bounded retry only on interactive `L2_SERVICE_DEADLINE` cutoffs
/// (`skipped.discoveryLimit > 0`) so 16-file debug-build validation does not flake on loaded CI
/// runners; `busy` lock tests and real assertion failures are never retried.
fn recall(app: &mut AppDispatcher, args: Value) -> Value {
    let mut attempts = 0_u32;
    loop {
        let (resp, rc) = run_json(app, json!({ "v": 1, "op": "recall", "args": args.clone() }));
        assert_eq!(rc, 0, "{resp}");
        let data = resp["data"].clone();
        let deadline_cut = data["skipped"]["discoveryLimit"].as_u64().unwrap_or(0) > 0;
        attempts += 1;
        if !deadline_cut || attempts >= 8 {
            return data;
        }
    }
}

fn sole_item(data: &Value) -> &Value {
    let items = data["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "expected one hit: {data}");
    &items[0]
}

#[test]
fn v16_recall_graph_and_body() {
    let (_tmp, _paths, mut app) = setup(&[
        ("src/widget.rs", WIDGET),
        ("tests/widget_test.rs", WIDGET_TEST),
    ]);

    let data = recall(
        &mut app,
        json!({ "query": "compute_size", "graph": true, "body": true, "limit": 20 }),
    );
    let item = sole_item(&data);
    assert_eq!(item["firstLine"], json!(5));
    assert_eq!(item["lastLine"], json!(7));
    assert_eq!(
        item["body"],
        json!("pub fn compute_size() -> u32 {\n    42\n}")
    );
    assert!(item.get("bodyTruncated").is_none(), "{item}");
    assert!(item.get("bodyRedacted").is_none(), "{item}");
    // Callers are all verified call rows (test callers included); tests highlight the subset.
    assert_eq!(
        item["graph"]["callers"],
        json!([
            { "name": "render_widget", "path": "src/widget.rs", "line": 2 },
            { "name": "test_compute_size", "path": "tests/widget_test.rs", "line": 5 }
        ]),
        "{item}"
    );
    assert_eq!(
        item["graph"]["siblings"],
        json!([
            { "name": "render_widget", "path": "src/widget.rs", "line": 1, "kind": "fn" },
            { "name": "unrelated_neighbor", "path": "src/widget.rs", "line": 9, "kind": "fn" }
        ]),
        "{item}"
    );
    assert_eq!(
        item["graph"]["tests"],
        json!([{ "name": "test_compute_size", "path": "tests/widget_test.rs", "line": 5 }]),
        "{item}"
    );
    assert!(data["skipped"].get("graphCapped").is_none(), "{data}");

    // Path-scoped recall enriches from the same verified index.
    let data = recall(
        &mut app,
        json!({ "query": "compute_size", "path": "src/widget.rs", "graph": true, "body": true }),
    );
    let item = sole_item(&data);
    assert_eq!(
        item["body"],
        json!("pub fn compute_size() -> u32 {\n    42\n}")
    );
    assert_eq!(item["graph"]["callers"][0]["name"], json!("render_widget"));
    assert_eq!(
        item["graph"]["tests"][0]["name"],
        json!("test_compute_size")
    );

    // Each field is independently opt-in.
    let data = recall(&mut app, json!({ "query": "compute_size", "graph": true }));
    let item = sole_item(&data);
    assert!(item.get("body").is_none(), "{item}");
    assert!(item["graph"].is_object(), "{item}");
    let data = recall(&mut app, json!({ "query": "compute_size", "body": true }));
    let item = sole_item(&data);
    assert!(item.get("graph").is_none(), "{item}");
    assert!(item["body"].is_string(), "{item}");

    // Default recall keeps the 1.5 item shape: no new keys at all.
    let data = recall(&mut app, json!({ "query": "compute_size" }));
    let item = sole_item(&data);
    for key in ["graph", "body", "bodyTruncated", "bodyRedacted"] {
        assert!(
            item.get(key).is_none(),
            "default recall leaked {key}: {item}"
        );
    }
    assert!(data["skipped"].get("graphCapped").is_none(), "{data}");
}

#[test]
fn v16_recall_relaxed_page_enriches() {
    let (_tmp, _paths, mut app) = setup(&[
        ("src/widget.rs", WIDGET),
        ("tests/widget_test.rs", WIDGET_TEST),
    ]);
    // Stop-word query misses the literal tier; the labeled relaxed retry still enriches.
    let data = recall(
        &mut app,
        json!({ "query": "compute the size", "graph": true, "body": true }),
    );
    assert_eq!(data["relaxed"], json!(true), "{data}");
    let item = data["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == json!("compute_size"))
        .unwrap();
    assert!(item["body"].is_string(), "{item}");
    assert_eq!(
        item["graph"]["tests"][0]["name"],
        json!("test_compute_size")
    );
}

#[test]
fn v16_recall_page_structured_matches_wire() {
    let (_tmp, paths, mut app) = setup(&[("src/widget.rs", WIDGET)]);
    let wire = recall(
        &mut app,
        json!({ "query": "compute_size", "graph": true, "body": true }),
    );
    let fs_id = path_fs_identity(&paths.root_path).unwrap();
    let engine = SourceEngine::new(
        paths.root_path.clone(),
        paths.cache_db.clone(),
        paths.project_key.clone(),
        paths.root_id.clone(),
        fs_id,
    )
    .unwrap();
    let args = RecallArgs {
        query: "compute_size".to_owned(),
        path: None,
        include_calls: false,
        limit: None,
        cursor: None,
        graph: true,
        body: true,
        story: None,
    };
    let budget = EffectiveBudget {
        tokens: 4096,
        bytes: 32_768,
    };
    let page = engine.recall_page(&args, true, NOW, budget).unwrap();
    let page_json = serde_json::to_value(&page).unwrap();
    assert_eq!(page_json["items"], wire["items"], "{page_json}");
    assert_eq!(page_json["coverage"], wire["coverage"]);
    assert_eq!(page_json["skipped"], wire["skipped"]);
}

#[test]
fn v16_recall_enrichment_bounded_by_limit() {
    // 30 same-file matches, limit=1: only limit+1 pairs may be enriched. After drift each
    // enriched hit drops 5 stale sibling rows, so graphCapped must stay at 2*5, not 30*5.
    let mut src = String::new();
    for i in 0..30 {
        src.push_str(&format!("pub fn stage_{i:02}() {{}}\n"));
    }
    let (_tmp, paths, app) = setup(&[("src/stages.rs", &src)]);
    fs::write(
        paths.root_path.join("src/stages.rs"),
        format!("{src}// drift\n"),
    )
    .unwrap();
    drop(app);
    let mut ro = reopen_read_only(&paths);
    let data = recall(
        &mut ro,
        json!({ "query": "stage", "path": "src/stages.rs", "graph": true, "limit": 1 }),
    );
    assert_eq!(data["items"].as_array().unwrap().len(), 1, "{data}");
    assert_eq!(data["skipped"]["graphCapped"], json!(10), "{data}");
}

#[test]
fn v16_recall_graph_shares_recall_validation_budget() {
    // 16 hit files exhaust recall's MAX_FILE_VALIDATIONS_PER_PAGE; the caller lives in a 17th
    // file, so the shared budget must drop it into graphCapped instead of hashing a 17th file.
    let mut files: Vec<(String, String)> = (0..16)
        .map(|i| {
            (
                format!("src/f{i:02}.rs"),
                "pub fn shared_name() {}\n".to_owned(),
            )
        })
        .collect();
    files.push((
        "src/caller.rs".to_owned(),
        "pub fn call_it() {\n    shared_name();\n}\n".to_owned(),
    ));
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let (_tmp, _paths, mut app) = setup(&refs);
    let data = recall(
        &mut app,
        json!({ "query": "shared_name", "graph": true, "limit": 20 }),
    );
    assert_eq!(data["items"].as_array().unwrap().len(), 16, "{data}");
    for item in data["items"].as_array().unwrap() {
        assert_eq!(item["graph"]["callers"], json!([]), "{item}");
    }
    assert!(
        data["skipped"]["graphCapped"].as_u64().unwrap() >= 1,
        "{data}"
    );
    assert_eq!(data["coverage"], json!("partial"), "{data}");
}

#[test]
fn v16_recall_graph_omitted_while_cache_busy() {
    let (_tmp, paths, mut app) = setup(&[("src/widget.rs", WIDGET)]);
    // An index writer holds the exclusive cache lock: path recall still parses live, but the
    // graph must be omitted (not silently empty) and the busy cache counted.
    let lock_path = paths.cache_db.parent().unwrap().join("cache.lock");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    holder.try_lock().unwrap();
    let data = recall(
        &mut app,
        json!({ "query": "compute_size", "path": "src/widget.rs", "graph": true }),
    );
    let item = sole_item(&data);
    assert!(
        item.get("graph").is_none(),
        "busy cache must omit graph: {item}"
    );
    assert_eq!(data["skipped"]["busy"], json!(2), "{data}");
    assert_eq!(data["coverage"], json!("partial"), "{data}");
    drop(holder);
}

#[test]
fn v16_recall_test_callers_found_beyond_caller_cap() {
    // 20 src/ callers sort before tests/ and fill the 16-row caller fetch; the test caller
    // must still be collected through its own query.
    let mut files: Vec<(String, String)> = (0..20)
        .map(|i| {
            (
                format!("src/c{i:02}.rs"),
                format!("pub fn call_{i:02}() {{\n    target_fn();\n}}\n"),
            )
        })
        .collect();
    files.push((
        "src/target.rs".to_owned(),
        "pub fn target_fn() {}\n".to_owned(),
    ));
    files.push((
        "tests/target_test.rs".to_owned(),
        "#[test]\nfn test_target_fn() {\n    target_fn();\n}\n".to_owned(),
    ));
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let (_tmp, _paths, mut app) = setup(&refs);
    let data = recall(&mut app, json!({ "query": "target_fn", "graph": true }));
    let item = sole_item(&data);
    assert_eq!(
        item["graph"]["callers"].as_array().unwrap().len(),
        3,
        "{item}"
    );
    assert_eq!(
        item["graph"]["tests"],
        json!([{ "name": "test_target_fn", "path": "tests/target_test.rs", "line": 3 }]),
        "{item}"
    );
    assert!(data["skipped"].get("graphCapped").is_none(), "{data}");
}

#[test]
fn v16_recall_test_path_filename_patterns_via_sql() {
    // The SQL test-path prefilter must escape LIKE underscores: `*_test.*` and `test_*.py`
    // file names (not just `tests/` directories) reach the tests list.
    let (_tmp, _paths, mut app) = setup(&[
        ("src/target.rs", "pub fn target_fn() {}\n"),
        (
            "src/extra_test.rs",
            "#[test]\nfn test_extra() {\n    target_fn();\n}\n",
        ),
        ("test_widget.py", "def test_widget():\n    target_fn()\n"),
    ]);
    let data = recall(&mut app, json!({ "query": "target_fn", "graph": true }));
    let item = sole_item(&data);
    assert_eq!(
        item["graph"]["tests"],
        json!([
            { "name": "test_extra", "path": "src/extra_test.rs", "line": 3 },
            { "name": "test_widget", "path": "test_widget.py", "line": 2 }
        ]),
        "{item}"
    );
}

#[test]
fn v16_recall_body_truncation_and_redaction() {
    let long = format!(
        "pub fn long_body() {{\n{}}}\n",
        "    let x = 1;\n".repeat(88)
    );
    let wide = format!(
        "pub fn wide_body() {{\n{}}}\n",
        format!("    // {}\n", "x".repeat(600)).repeat(8)
    );
    let secret =
        "pub fn holds_credential() -> &'static str {\n    \"AKIAIOSFODNN7EXAMPLE1234\"\n}\n";
    let (_tmp, _paths, mut app) = setup(&[
        ("src/long.rs", &long),
        ("src/wide.rs", &wide),
        ("src/secret.rs", secret),
    ]);

    let data = recall(&mut app, json!({ "query": "long_body", "body": true }));
    let item = sole_item(&data);
    assert_eq!(item["bodyTruncated"], json!(true), "{item}");
    assert_eq!(item["body"].as_str().unwrap().lines().count(), 80);
    assert!(
        item["body"]
            .as_str()
            .unwrap()
            .starts_with("pub fn long_body() {")
    );

    let data = recall(&mut app, json!({ "query": "wide_body", "body": true }));
    let item = sole_item(&data);
    assert_eq!(item["bodyTruncated"], json!(true), "{item}");
    assert!(item["body"].as_str().unwrap().len() <= 4096, "{item}");

    let data = recall(
        &mut app,
        json!({ "query": "holds_credential", "body": true }),
    );
    let item = sole_item(&data);
    assert!(item.get("body").is_none(), "secret body leaked: {item}");
    assert_eq!(item["bodyRedacted"], json!(true), "{item}");
    assert!(item.get("bodyTruncated").is_none(), "{item}");
}

#[test]
fn v16_recall_graph_drops_unvalidated_callers() {
    let target = "pub fn shared_target() {}\n";
    let caller = "pub fn call_it() {\n    shared_target();\n}\n";
    let (_tmp, paths, mut app) = setup(&[("src/target.rs", target), ("src/caller.rs", caller)]);

    // Fresh index: the caller verifies and shows up.
    let data = recall(&mut app, json!({ "query": "shared_target", "graph": true }));
    let item = sole_item(&data);
    assert_eq!(
        item["graph"]["callers"],
        json!([{ "name": "call_it", "path": "src/caller.rs", "line": 2 }]),
        "{item}"
    );

    // Change the caller file without reindexing; read-only caps forbid refresh, so the stale
    // caller row fails live verification and is dropped into skipped.graphCapped.
    fs::write(
        paths.root_path.join("src/caller.rs"),
        format!("{caller}// drifted\n"),
    )
    .unwrap();
    drop(app);
    let mut ro = reopen_read_only(&paths);
    let data = recall(&mut ro, json!({ "query": "shared_target", "graph": true }));
    let item = sole_item(&data);
    assert_eq!(item["graph"]["callers"], json!([]), "{item}");
    assert_eq!(data["skipped"]["graphCapped"], json!(1), "{data}");
    assert_eq!(data["coverage"], json!("partial"), "{data}");

    // Without `graph` the stale caller is never examined: no graphCapped counter.
    let data = recall(&mut ro, json!({ "query": "shared_target" }));
    assert!(data["skipped"].get("graphCapped").is_none(), "{data}");
}
