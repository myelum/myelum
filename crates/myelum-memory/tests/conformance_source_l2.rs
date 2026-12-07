//! L2 source verification conformance tests: same-size/same-mtime edits, delete/rename,
//! call sites vs declarations, page-2 edit stability, secret screening, corrupt cache.db rebuild,
//! live evidence verification, and 1,000-edit warm refresh latency gate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod support;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::store::cache::{CacheOpenResult, RowRestamp, WorktreeCache};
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

fn setup_l2(caps: Capabilities) -> (TempDir, PathBuf, PathBuf, AppDispatcher, String) {
    let (tmp, root, data, app, head, _clock) = setup_l2_with_clock(caps);
    (tmp, root, data, app, head)
}

/// Like [`setup_l2`] but also returns the injected clock so a test can align `now` with a file's
/// mtime second (the racy-stat scenario) or advance past it.
fn setup_l2_with_clock(
    caps: Capabilities,
) -> (
    TempDir,
    PathBuf,
    PathBuf,
    AppDispatcher,
    String,
    Arc<TestClock>,
) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("src-repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    let canonical = fs::canonicalize(&root).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(data.clone(), pkey, rid, canonical.clone());
    let (_, head, _) = LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(1_795_700_000)));
    let app = AppDispatcher::open(paths, caps, clock.clone()).unwrap();
    (tmp, canonical, data, app, head, clock)
}

/// Reads one cached file's `indexed_at` straight from `cache.db` to observe re-stamping.
fn read_indexed_at(cache_db: &Path, path_key: &str) -> i64 {
    let conn = rusqlite::Connection::open_with_flags(
        cache_db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    conn.query_row(
        "SELECT indexed_at FROM files WHERE path_key = ?1",
        rusqlite::params![path_key],
        |r| r.get(0),
    )
    .unwrap()
}

/// Absolute path of a `cache.db` WAL sidecar (`-wal` / `-shm`).
#[cfg(unix)]
fn sidecar_path(db: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{}", db.to_string_lossy(), suffix))
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end L2 same-size/same-mtime edit, call sites, secrets, and evidence verification"
)]
fn same_size_same_mtime_edit_never_returns_stale_spans_and_handles_calls_and_secrets() {
    let (_tmp, root, _data, mut app, head) = setup_l2(Capabilities::full());

    let rs_path = root.join("src/engine.rs");
    let initial = "pub fn alpha_calc(x: i32) -> i32 {\n    helper_call(x)\n}\npub fn helper_call(v: i32) -> i32 { v + 1 }\n";
    fs::write(&rs_path, initial).unwrap();
    let orig_mtime = fs::metadata(&rs_path).unwrap().modified().unwrap();

    // Also add a secret-bearing source file and a .env file; both must be skipped cleanly.
    fs::write(
        root.join("src/leaked.rs"),
        "pub fn ghp_0123456789abcdef0123456789abcdef0123() {}\n",
    )
    .unwrap();
    fs::write(root.join(".env"), "SECRET_KEY=superSecretValue123456\n").unwrap();

    let (idx_resp, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx_resp}");
    assert_eq!(idx_resp["data"]["indexed"], 1);
    assert_eq!(idx_resp["data"]["skipped"]["secret"], 1);

    // Default recall returns declarations only; includeCalls returns call site with enclosingSymbol!
    let (decl_only, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "helper_call" } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(decl_only["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(decl_only["data"]["items"][0]["kind"], "fn");

    let (with_calls, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "helper_call", "includeCalls": true } }),
    );
    assert_eq!(rc, 0);
    let items = with_calls["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0]["kind"], "fn",
        "declaration must rank ahead of call site"
    );
    assert_eq!(items[1]["kind"], "call");
    assert_eq!(items[1]["enclosingSymbol"], "alpha_calc");

    // Record historical evidence on a memory, verify Matching -> Changed -> Missing!
    let orig_blob = hash_working_blob(BlobHashAlg::Sha256, initial.as_bytes());
    let (cm, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "55550000-0000-4000-8000-000000000001",
                "message": "evidence",
                "changes": [{
                    "type": "memory.put", "id": "F1", "kind": "file",
                    "text": "engine entry point",
                    "evidence": { "path": "src/engine.rs", "symbol": "alpha_calc", "blob": orig_blob }
                }]
            }
        }),
    );
    assert_eq!(rc, 0, "{cm}");
    let (ev_match, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "inspect", "args": { "kind": "memory", "id": "F1", "verifyEvidence": true } }),
    );
    assert_eq!(ev_match["data"]["item"]["evidenceStatus"], "matching");

    // Same-size, same-mtime edit: rename `alpha_calc` -> `omega_calc` (exact same byte length!).
    let mutated = initial.replace("alpha_calc", "omega_calc");
    assert_eq!(mutated.len(), initial.len());
    fs::write(&rs_path, &mutated).unwrap();
    File::options()
        .write(true)
        .open(&rs_path)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    // Recall for old name `alpha_calc` must never return the stale span. The relaxed retry may
    // surface the fresh renamed symbol, but only on a labeled relaxed page (FR2a).
    let (old_hits, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "alpha_calc" } }),
    );
    assert_eq!(rc, 0);
    let old_items = old_hits["data"]["items"].as_array().unwrap();
    for it in old_items {
        assert_ne!(
            it["name"],
            json!("alpha_calc"),
            "stale old name returned: {old_hits}"
        );
        assert_ne!(
            it["blob"],
            json!(orig_blob),
            "stale old blob returned: {old_hits}"
        );
    }
    if !old_items.is_empty() {
        assert_eq!(
            old_hits["data"]["relaxed"],
            json!(true),
            "non-empty page must be a labeled relaxed retry: {old_hits}"
        );
    }

    // Path-directed recall / outline for new name `omega_calc` finds it with new blob!
    let (new_hits, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "omega_calc", "path": "src/engine.rs" } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(new_hits["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(new_hits["data"]["items"][0]["name"], "omega_calc");

    // inspect(verifyEvidence:true) now reports `changed`, and after delete reports `missing`.
    let (ev_changed, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "inspect", "args": { "kind": "memory", "id": "F1", "verifyEvidence": true } }),
    );
    assert_eq!(ev_changed["data"]["item"]["evidenceStatus"], "changed");

    fs::remove_file(&rs_path).unwrap();
    let (ev_missing, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "inspect", "args": { "kind": "memory", "id": "F1", "verifyEvidence": true } }),
    );
    assert_eq!(ev_missing["data"]["item"]["evidenceStatus"], "missing");

    // Recall after delete returns zero stale spans!
    let (after_del, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "omega_calc" } }),
    );
    assert_eq!(rc, 0);
    assert!(after_del["data"]["items"].as_array().unwrap().is_empty());
}

#[test]
fn corrupt_cache_db_rebuilds_cleanly_without_touching_ledger() {
    let (_tmp, root, _data, mut app, head) = setup_l2(Capabilities::full());
    fs::write(
        root.join("src/mod.ts"),
        "export function greet(name: string) { return name; }\n",
    )
    .unwrap();

    let (_, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0);

    // Corrupt cache.db with random garbage.
    let cache_path = app.ledger().unwrap().paths().cache_db.clone();
    fs::write(
        &cache_path,
        b"NOT A VALID SQLITE DATABASE AT ALL 1234567890",
    )
    .unwrap();

    // Ledger HEAD and deep_check are 100% unaffected!
    assert_eq!(app.ledger().unwrap().deep_check().unwrap(), 1);
    let (boot, rc) = run_json(&mut app, json!({ "v": 1, "op": "boot", "args": {} }));
    assert_eq!(rc, 0);
    assert_eq!(boot["data"]["snapshot"], head);

    // Read-only recall sees needsIndex without crashing; writable index rebuilds fresh cache!
    let ro_paths = app.ledger().unwrap().paths().clone();
    let mut ro_app = AppDispatcher::open(
        ro_paths,
        Capabilities::read_only(),
        Arc::new(TestClock(AtomicI64::new(1_795_700_000))),
    )
    .unwrap();
    let (ro_rec, rc) = run_json(
        &mut ro_app,
        json!({ "v": 1, "op": "recall", "args": { "query": "greet" } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(ro_rec["data"]["skipped"]["needsIndex"], 1);
    // Read-only outline still works in memory without writing cache.db!
    let (ro_out, rc) = run_json(
        &mut ro_app,
        json!({ "v": 1, "op": "outline", "args": { "path": "src/mod.ts" } }),
    );
    assert_eq!(rc, 0, "{ro_out}");
    assert_eq!(ro_out["data"]["items"][0]["name"], "greet");

    let (rebuild, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{rebuild}");
    assert_eq!(rebuild["data"]["indexed"], 1);
}

#[test]
fn dirty_unseen_symbol_discovery_and_page2_edit_stability() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    fs::write(
        root.join("src/a.rs"),
        "pub fn handler_a(shared_token: u32) {}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/b.rs"),
        "pub fn handler_b(shared_token: u32) {}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/c.rs"),
        "pub fn handler_c(shared_token: u32) {}\n",
    )
    .unwrap();

    let (_, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0);

    // Add a brand-new unseen dirty symbol in a newly created file; global recall discovers it!
    fs::write(
        root.join("src/brand_new.rs"),
        "pub fn freshly_minted_symbol() {}\n",
    )
    .unwrap();
    let (found_new, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "freshly_minted_symbol" } }),
    );
    assert_eq!(rc, 0, "{found_new}");
    assert_eq!(
        found_new["data"]["items"][0]["name"],
        "freshly_minted_symbol"
    );

    // Paginate global recall (limit=1), edit file b.rs between Page 1 and Page 2!
    let (p1, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "shared_token", "limit": 1 } }),
    );
    assert_eq!(rc, 0, "{p1}");
    let cursor = p1["data"]["nextCursor"].as_str().unwrap().to_owned();

    // Edit b.rs BEFORE calling Page 2 -> Page 2 MUST omit stale b.rs with needsIndex, NOT publish!
    fs::write(root.join("src/b.rs"), "pub fn totally_renamed_b() {}\n").unwrap();
    let (p2, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "shared_token", "limit": 1, "cursor": cursor } }),
    );
    assert_eq!(rc, 0, "{p2}");
    assert_eq!(p2["data"]["skipped"]["needsIndex"], 1);
    for item in p2["data"]["items"].as_array().unwrap() {
        assert_ne!(
            item["name"], "handler_b",
            "page 2 emitted stale edited symbol"
        );
    }
}

/// Seeds the ~20 KiB hot module (<= 64 KiB ordinary file profile) shared by the warm-refresh
/// correctness test and the ignored latency gate; returns its path and the filler body.
fn seed_hot_module(app: &mut AppDispatcher, root: &Path) -> (PathBuf, String) {
    let file_path = root.join("src/hot.rs");
    let mut filler = String::new();
    for i in 0..250 {
        filler.push_str(&format!(
            "pub fn filler_fn_{i}(v: u64) -> u64 {{ v.wrapping_add({i}) }}\n"
        ));
    }
    fs::write(&file_path, format!("pub fn target_v0() {{}}\n{filler}")).unwrap();
    let (_, rc) = run_json(app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0);
    (file_path, filler)
}

#[test]
fn warm_single_file_refresh_zero_stale_hits() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    let (file_path, filler) = seed_hot_module(&mut app, &root);
    let iterations = if cfg!(debug_assertions) {
        100_u32
    } else {
        1_000_u32
    };
    for iter in 1..=iterations {
        let name = format!("target_v{iter}");
        fs::write(&file_path, format!("pub fn {name}() {{}}\n{filler}")).unwrap();
        // A busy/deadline deferral publishes before it checks, so a bounded retry of the same
        // query converges; a wrong or stale name still fails immediately (`ARCHITECTURE.md:165`).
        let mut attempts = 0_u32;
        loop {
            let (resp, rc) = run_json(
                &mut app,
                json!({ "v": 1, "op": "recall", "args": { "query": name, "path": "src/hot.rs" } }),
            );
            assert_eq!(rc, 0, "{resp}");
            let items = resp["data"]["items"].as_array().unwrap();
            if items.len() == 1 && items[0]["name"] == name {
                break;
            }
            let deferred = items.is_empty()
                && (resp["data"]["skipped"]["busy"].as_u64().unwrap_or(0) > 0
                    || resp["data"]["skipped"]["discoveryLimit"]
                        .as_u64()
                        .unwrap_or(0)
                        > 0);
            attempts += 1;
            assert!(
                deferred && attempts < 8,
                "missing fresh hit at iter {iter}: {resp}"
            );
        }
    }
}

#[test]
#[ignore = "timing gate; run with --run-ignored"]
fn warm_single_file_refresh_latency_gate() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    let (file_path, filler) = seed_hot_module(&mut app, &root);
    let iterations = if cfg!(debug_assertions) {
        100_u32
    } else {
        1_000_u32
    };
    let mut latencies_us = Vec::with_capacity(iterations as usize);
    for iter in 1..=iterations {
        let name = format!("target_v{iter}");
        fs::write(&file_path, format!("pub fn {name}() {{}}\n{filler}")).unwrap();
        let t0 = Instant::now();
        let (resp, rc) = run_json(
            &mut app,
            json!({ "v": 1, "op": "recall", "args": { "query": name, "path": "src/hot.rs" } }),
        );
        latencies_us.push(t0.elapsed().as_micros());
        assert_eq!(rc, 0, "{resp}");
        let items = resp["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "missing fresh hit at iter {iter}: {resp}");
        assert_eq!(items[0]["name"], name);
    }
    latencies_us.sort_unstable();
    let p95_idx = ((iterations as usize) * 95 / 100).saturating_sub(1);
    let p95_ms = latencies_us[p95_idx] as f64 / 1000.0;
    if !cfg!(debug_assertions) {
        assert!(
            p95_ms < 50.0,
            "warm single-file refresh p95 {p95_ms:.2} ms exceeded 50 ms gate over {iterations} edits"
        );
    }
}

#[test]
fn gitignore_policy_enforced_uniformly_on_index_outline_recall_and_cached_revalidation() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    fs::write(root.join(".gitignore"), "src/ignored_mod.rs\n").unwrap();
    fs::write(
        root.join("src/ignored_mod.rs"),
        "pub fn hidden_ignored_fn() {}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/was_tracked.rs"),
        "pub fn later_ignored_fn() {}\n",
    )
    .unwrap();

    // Direct outline, path-recall, and path-index must all refuse the ignored file!
    let (out_ign, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "outline", "args": { "path": "src/ignored_mod.rs" } }),
    );
    assert_eq!(rc, 0, "{out_ign}");
    assert_eq!(out_ign["data"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(out_ign["data"]["skipped"]["denied"], 1);

    let (rec_ign, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "hidden_ignored_fn", "path": "src/ignored_mod.rs" } }),
    );
    assert_eq!(rc, 0, "{rec_ign}");
    assert_eq!(rec_ign["data"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(rec_ign["data"]["skipped"]["denied"], 1);

    let (idx_ign, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "path": "src/ignored_mod.rs" } }),
    );
    assert_eq!(rc, 0, "{idx_ign}");
    assert_eq!(idx_ign["data"]["indexed"], 0);
    assert_eq!(idx_ign["data"]["skipped"]["denied"], 1);

    // Index `src/was_tracked.rs`, then add it to `.gitignore` -> cached global recall MUST reject it!
    let (_, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "path": "src/was_tracked.rs" } }),
    );
    assert_eq!(rc, 0);
    fs::write(
        root.join(".gitignore"),
        "src/ignored_mod.rs\nsrc/was_tracked.rs\n",
    )
    .unwrap();
    let (rec_after, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "later_ignored_fn" } }),
    );
    assert_eq!(rc, 0, "{rec_after}");
    assert_eq!(
        rec_after["data"]["items"].as_array().unwrap().len(),
        0,
        "previously cached file becoming ignored must never emit hits: {rec_after}"
    );

    // Git excluded-parent semantics: a nested `.gitignore` cannot un-ignore an ignored parent dir!
    fs::create_dir_all(root.join("secret_dir")).unwrap();
    fs::write(root.join(".gitignore"), "secret_dir/\n").unwrap();
    fs::write(root.join("secret_dir/.gitignore"), "!leak.rs\n").unwrap();
    fs::write(
        root.join("secret_dir/leak.rs"),
        "pub fn must_stay_ignored() {}\n",
    )
    .unwrap();
    let (nested_out, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "outline", "args": { "path": "secret_dir/leak.rs" } }),
    );
    assert_eq!(rc, 0, "{nested_out}");
    assert_eq!(nested_out["data"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(nested_out["data"]["skipped"]["denied"], 1);
}

#[test]
fn global_recall_paginates_past_16_files_long_paths_and_strips_numeric_defaults() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    // Create 18 matching files including one with a very long nested path (>450 bytes)!
    for i in 0..17_u32 {
        fs::write(
            root.join(format!("src/m_{i:02}.rs")),
            format!("pub fn shared_target_fn(a: i32) {{ let _ = {i}; }}\n"),
        )
        .unwrap();
    }
    let long_rel = format!(
        "src/{}/deep_target.rs",
        "segment_long_path_component_0123456789/"
            .repeat(12)
            .trim_end_matches('/')
    );
    assert!(long_rel.len() > 450);
    fs::create_dir_all(root.join(&long_rel).parent().unwrap()).unwrap();
    fs::write(root.join(&long_rel), "pub fn shared_target_fn() {}\n").unwrap();
    // Also verify numeric literal defaults are stripped from Python/TS signatures!
    fs::write(
        root.join("src/defaults.py"),
        "def connect_db(port: int = 5432, retries: int = 999999):\n    return port\n",
    )
    .unwrap();

    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");

    // Page 1 stops at 16 distinct files AND MUST emit a bounded nextCursor (not lose files 17-18!).
    let (p1, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "shared_target_fn", "limit": 50 }, "budget": { "tokens": 4000, "bytes": 16384 } }),
    );
    assert_eq!(rc, 0, "{p1}");
    let items1 = p1["data"]["items"].as_array().unwrap();
    assert_eq!(items1.len(), 16, "page 1 caps at 16 files: {p1}");
    let cur1 = p1["data"]["nextCursor"]
        .as_str()
        .expect("18 matching files MUST emit nextCursor after 16-file cap");
    assert!(cur1.len() <= 512);

    // Page 2 delivers the remaining 2 files (including the >450-byte long path!).
    let (p2, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "shared_target_fn", "limit": 50, "cursor": cur1 }, "budget": { "tokens": 4000, "bytes": 16384 } }),
    );
    assert_eq!(rc, 0, "{p2}");
    let items2 = p2["data"]["items"].as_array().unwrap();
    assert_eq!(
        items2.len(),
        2,
        "page 2 must deliver remaining 2 files: {p2}"
    );
    assert!(
        items1
            .iter()
            .chain(items2.iter())
            .any(|it| it["path"] == long_rel),
        "long path must appear across paginated global recall"
    );

    // Numeric defaults (5432, 999999) must NOT appear in sanitized outline signature!
    let (py_out, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "outline", "args": { "path": "src/defaults.py" } }),
    );
    assert_eq!(rc, 0, "{py_out}");
    let sig = py_out["data"]["items"][0]["signature"].as_str().unwrap();
    assert!(
        !sig.contains("5432") && !sig.contains("999999"),
        "literal defaults leaked: {sig}"
    );
}

#[test]
fn non_git_gitignore_pruned_cleanly_and_symlink_dir_never_traverses_outside() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    // Non-Git root: `.gitignore` must prune `ignored_dir/` cleanly without exhausting discovery or counting denied!
    fs::write(root.join(".gitignore"), "ignored_dir/\n").unwrap();
    fs::create_dir_all(root.join("ignored_dir")).unwrap();
    for i in 0..80_u32 {
        fs::write(
            root.join(format!("ignored_dir/gen_{i:02}.rs")),
            format!("pub fn generated_fn_{i}() {{}}\n"),
        )
        .unwrap();
    }
    fs::write(
        root.join("src/live.rs"),
        "pub fn live_visible_fn() -> Result<u32, String> { Ok(1) }\n",
    )
    .unwrap();

    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(
        idx["data"]["skipped"]["denied"].as_u64().unwrap_or(0),
        0,
        "non-Git .gitignore should prune ignored_dir before counting denied: {idx}"
    );
    assert_eq!(idx["data"]["checked"], 1, "{idx}");

    let (rec, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "live_visible_fn" } }),
    );
    assert_eq!(rc, 0, "{rec}");
    assert_eq!(rec["data"]["coverage"], "indexed", "{rec}");
    assert_eq!(
        rec["data"]["skipped"]["denied"].as_u64().unwrap_or(0),
        0,
        "{rec}"
    );
    assert_eq!(
        rec["data"]["items"][0]["signature"],
        "pub fn live_visible_fn() -> Result<u32, String>"
    );

    // Symlinked directory inside root must be rejected by root confinement before any `.gitignore` access.
    #[cfg(unix)]
    {
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join(".gitignore"), "!escape.rs\n").unwrap();
        fs::write(outside.path().join("escape.rs"), "pub fn escaped() {}\n").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("ext_link")).unwrap();

        let (out, rc) = run_json(
            &mut app,
            json!({ "v": 1, "op": "outline", "args": { "path": "ext_link/escape.rs" } }),
        );
        assert_eq!(rc, 0, "{out}");
        assert_eq!(out["data"]["items"].as_array().unwrap().len(), 0);
        assert_eq!(out["data"]["skipped"]["denied"], 1);
    }
}

#[test]
fn v16_same_size_same_second_edit_is_seen() {
    let (_tmp, root, _data, mut app, _head, clock) = setup_l2_with_clock(Capabilities::full());
    let path = root.join("src/engine.rs");
    let initial = "pub fn alpha_calc(x: i32) -> i32 { x + 1 }\n";
    fs::write(&path, initial).unwrap();
    let orig_mtime = fs::metadata(&path).unwrap().modified().unwrap();
    let mtime_secs = i64::try_from(
        orig_mtime
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    // Index in the SAME second as the edit so the cached row is racy (mtime_secs >= indexed_at).
    clock.0.store(mtime_secs, Ordering::SeqCst);
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");

    // Same-size rename within the same mtime second, then restore the exact original mtime.
    let mutated = initial.replace("alpha_calc", "omega_calc");
    assert_eq!(mutated.len(), initial.len());
    fs::write(&path, &mutated).unwrap();
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(orig_mtime))
        .unwrap();

    // Global recall of the NEW name must find it via the racy-stat re-hash, not indexed-empty.
    let (new_hits, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "omega_calc" } }),
    );
    assert_eq!(rc, 0, "{new_hits}");
    assert_eq!(
        new_hits["data"]["items"].as_array().unwrap().len(),
        1,
        "new name not seen after same-size/same-second edit: {new_hits}"
    );
    assert_eq!(new_hits["data"]["items"][0]["name"], "omega_calc");

    // The OLD name must not survive as a stale hit. The relaxed retry may surface the fresh
    // renamed symbol, but only on a labeled relaxed page (FR2a).
    let (old_hits, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "alpha_calc" } }),
    );
    assert_eq!(rc, 0, "{old_hits}");
    // The relaxed retry may surface the fresh renamed symbol, but only on a labeled relaxed
    // page (FR2a); the stale old name/blob must never survive.
    let orig_blob = hash_working_blob(BlobHashAlg::Sha256, initial.as_bytes());
    let old_items = old_hits["data"]["items"].as_array().unwrap();
    for it in old_items {
        assert_ne!(
            it["name"],
            json!("alpha_calc"),
            "stale old name returned: {old_hits}"
        );
        assert_ne!(
            it["blob"],
            json!(orig_blob),
            "stale old blob returned: {old_hits}"
        );
    }
    if !old_items.is_empty() {
        assert_eq!(
            old_hits["data"]["relaxed"],
            json!(true),
            "non-empty page must be a labeled relaxed retry: {old_hits}"
        );
    }
}

#[test]
fn v16_racy_unchanged_row_is_restamped_and_stops_rehashing() {
    let (_tmp, root, _data, mut app, _head, clock) = setup_l2_with_clock(Capabilities::full());
    let path = root.join("src/racy.rs");
    fs::write(&path, "pub fn racy_target() {}\n").unwrap();
    let mtime_secs = i64::try_from(
        fs::metadata(&path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    clock.0.store(mtime_secs, Ordering::SeqCst);
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let cache_db = app.ledger().unwrap().paths().cache_db.clone();

    // Move past the racy second: recall re-hashes the unchanged row and re-stamps indexed_at.
    clock.0.store(mtime_secs + 5, Ordering::SeqCst);
    let (r1, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "racy_target" } }),
    );
    assert_eq!(rc, 0, "{r1}");
    assert_eq!(r1["data"]["items"][0]["name"], "racy_target", "{r1}");
    assert_eq!(
        read_indexed_at(&cache_db, "src/racy.rs"),
        mtime_secs + 5,
        "unchanged racy row was not re-stamped"
    );

    // A later recall must stat-skip the now-clean row: indexed_at does not advance again.
    clock.0.store(mtime_secs + 50, Ordering::SeqCst);
    let (r2, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "racy_target" } }),
    );
    assert_eq!(rc, 0, "{r2}");
    assert_eq!(r2["data"]["items"][0]["name"], "racy_target", "{r2}");
    assert_eq!(
        read_indexed_at(&cache_db, "src/racy.rs"),
        mtime_secs + 5,
        "clean row was re-hashed again instead of stat-skipped"
    );
}

#[test]
fn v16_restamp_that_cannot_clear_raciness_writes_nothing() {
    let (_tmp, root, _data, mut app, _head, clock) = setup_l2_with_clock(Capabilities::full());
    let path = root.join("src/racy.rs");
    fs::write(&path, "pub fn racy_target() {}\n").unwrap();
    let mtime_secs = i64::try_from(
        fs::metadata(&path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    // Indexed before the mtime second (a future-dated file or a skewed clock): the row is racy.
    clock.0.store(mtime_secs - 10, Ordering::SeqCst);
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let cache_db = app.ledger().unwrap().paths().cache_db.clone();

    // The clock has not passed the mtime second, so a stamp would leave the row racy.
    clock.0.store(mtime_secs, Ordering::SeqCst);
    let (r1, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "racy_target" } }),
    );
    assert_eq!(rc, 0, "{r1}");
    assert_eq!(r1["data"]["items"][0]["name"], "racy_target", "{r1}");
    assert_eq!(
        read_indexed_at(&cache_db, "src/racy.rs"),
        mtime_secs - 10,
        "wrote a stamp that cannot clear raciness"
    );
}

/// Committed transactions in the cache WAL: each ends in a frame that carries the database size
/// (frame header bytes 4..8) and repeats the WAL header's salts.
fn wal_commits(cache_db: &Path) -> usize {
    let wal = fs::read(format!("{}-wal", cache_db.display())).unwrap();
    if wal.len() < 32 {
        return 0;
    }
    let page = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
    wal[32..]
        .chunks_exact(24 + page)
        .filter(|frame| frame[4..8] != [0; 4] && frame[8..16] == wal[16..24])
        .count()
}

#[test]
fn v16_discovery_pass_commits_its_restamps_with_the_watermark() {
    let (_tmp, root, _data, mut app, _head, clock) = setup_l2_with_clock(Capabilities::full());
    let paths = ["src/a.rs", "src/b.rs", "src/c.rs"];
    let mtimes = paths.map(|path| {
        fs::write(root.join(path), "pub fn racy_target() {}\n").unwrap();
        let modified = fs::metadata(root.join(path)).unwrap().modified().unwrap();
        let since_epoch = modified.duration_since(std::time::UNIX_EPOCH).unwrap();
        i64::try_from(since_epoch.as_secs()).unwrap()
    });
    // Indexed in or before each mtime second, so every row is racy.
    clock.0.store(mtimes[0], Ordering::SeqCst);
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let cache_db = app.ledger().unwrap().paths().cache_db.clone();
    // An open connection keeps the WAL from being checkpointed away between requests.
    let reader = rusqlite::Connection::open(&cache_db).unwrap();
    reader
        .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
        .unwrap();
    let before = wal_commits(&cache_db);

    let now = mtimes[2] + 5;
    clock.0.store(now, Ordering::SeqCst);
    let mut passes = 0;
    // A loaded machine can cut a pass at its 10 ms reserve; the next one resumes.
    while paths.iter().any(|p| read_indexed_at(&cache_db, p) != now) {
        assert!(passes < 20, "discovery never re-stamped every racy row");
        let (res, rc) = run_json(
            &mut app,
            json!({ "v": 1, "op": "recall", "args": { "query": "racy_target" } }),
        );
        assert_eq!(rc, 0, "{res}");
        passes += 1;
    }
    let commits = wal_commits(&cache_db) - before;
    assert!(
        (1..=passes).contains(&commits),
        "{commits} commits in {passes} discovery passes: a re-stamp paid its own"
    );
}

#[test]
fn v16_watermark_restamps_are_fenced_and_land_only_with_the_watermark() {
    let (_tmp, root, _data, mut app, _head, _clock) = setup_l2_with_clock(Capabilities::full());
    fs::write(root.join("src/a.rs"), "pub fn racy_target() {}\n").unwrap();
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let ledger = app.ledger().unwrap();
    let (cache_db, root_id) = (&ledger.paths().cache_db, &ledger.paths().root_id);
    let opened = WorktreeCache::open_existing(cache_db, ledger.project_id(), root_id, false);
    let Ok(CacheOpenResult::Ready(mut cache)) = opened else {
        panic!("cache did not open");
    };
    let row = cache.get_file("src/a.rs").unwrap().unwrap();
    let mut restamp = RowRestamp {
        path_key: row.path_key.clone(),
        // The row was republished after it was verified.
        file_gen: row.file_gen + 1,
        now_secs: row.indexed_at + 100,
    };
    let mut write = |restamp: &RowRestamp, cursor: &str| {
        cache.update_discovery_watermark("tracked", cursor, "base", std::slice::from_ref(restamp))
    };

    assert!(write(&restamp, "x").unwrap());
    assert_eq!(read_indexed_at(cache_db, "src/a.rs"), row.indexed_at);

    // A watermark write that fails takes its re-stamps with it.
    restamp.file_gen = row.file_gen;
    let side = rusqlite::Connection::open(cache_db).unwrap();
    side.execute_batch(
        "CREATE TRIGGER no_mark BEFORE UPDATE ON cache_meta BEGIN SELECT RAISE(ABORT, 'x'); END;",
    )
    .unwrap();
    assert!(write(&restamp, "y").is_err());
    assert_eq!(read_indexed_at(cache_db, "src/a.rs"), row.indexed_at);

    side.execute_batch("DROP TRIGGER no_mark;").unwrap();
    assert!(write(&restamp, "z").unwrap());
    assert_eq!(read_indexed_at(cache_db, "src/a.rs"), restamp.now_secs);
}

#[test]
fn v16_failing_restamp_is_dropped_and_the_watermark_still_advances() {
    let (_tmp, root, _data, mut app, _head, clock) = setup_l2_with_clock(Capabilities::full());
    let path = root.join("src/a.rs");
    fs::write(&path, "pub fn racy_target() {}\n").unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let since_epoch = modified.duration_since(std::time::UNIX_EPOCH).unwrap();
    let mtime_secs = i64::try_from(since_epoch.as_secs()).unwrap();
    clock.0.store(mtime_secs, Ordering::SeqCst);
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let cache_db = app.ledger().unwrap().paths().cache_db.clone();
    // Stands in for a corrupt `idx_files_lru` page: only the restamp's write fails.
    let side = rusqlite::Connection::open(&cache_db).unwrap();
    side.execute_batch(
        "CREATE TRIGGER no_stamp BEFORE UPDATE OF indexed_at ON files BEGIN SELECT RAISE(ABORT, 'x'); END;",
    )
    .unwrap();
    let phase = || -> String {
        let sql = "SELECT discovery_phase FROM cache_meta";
        side.query_row(sql, [], |r| r.get(0)).unwrap()
    };

    clock.0.store(mtime_secs + 5, Ordering::SeqCst);
    let mut last = phase();
    let (mut flips, mut passes) = (0, 0);
    // The phase flips only after a whole scan, so two flips mean some pass tried the stamp.
    while flips < 2 {
        assert!(passes < 20, "the discovery watermark stopped advancing");
        let (res, rc) = run_json(
            &mut app,
            json!({ "v": 1, "op": "recall", "args": { "query": "racy_target" } }),
        );
        assert_eq!(rc, 0, "{res}");
        let now = phase();
        flips += i32::from(now != last);
        last = now;
        passes += 1;
    }
    assert_eq!(read_indexed_at(&cache_db, "src/a.rs"), mtime_secs);
}

/// F10 characterisation: a continuation onto an unreadable `cache.db` errors, never empties.
#[test]
#[cfg(unix)]
fn v16_continuation_on_unreadable_cache_reports_io_error() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    for i in 0..2 {
        fs::write(
            root.join(format!("src/f{i}.rs")),
            format!("pub fn shared_fn() {{ let _ = {i}; }}\n"),
        )
        .unwrap();
    }
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let (p1, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "shared_fn", "limit": 1 } }),
    );
    assert_eq!(rc, 0, "{p1}");
    let cursor = p1["data"]["nextCursor"]
        .as_str()
        .expect("page 1 must paginate")
        .to_owned();
    let cache_db = app.ledger().unwrap().paths().cache_db.clone();
    fs::set_permissions(&cache_db, fs::Permissions::from_mode(0o000)).unwrap();
    let (p2, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "recall", "args": { "query": "shared_fn", "limit": 1, "cursor": cursor } }),
    );
    fs::set_permissions(&cache_db, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(rc, 5, "{p2}");
    assert_eq!(p2["error"]["code"], "io_error", "{p2}");
}

#[cfg(unix)]
fn set_cache_dir_modes(dir: &Path, dir_mode: u32, file_mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if dir_mode & 0o200 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode)).unwrap();
    }
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            fs::set_permissions(&p, fs::Permissions::from_mode(file_mode)).unwrap();
        }
    }
    if dir_mode & 0o200 == 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode)).unwrap();
    }
}

/// Makes the worktree cache directory unwritable (dir 0500, files 0400); restores on drop.
#[cfg(unix)]
struct CacheDirFreeze(PathBuf);

#[cfg(unix)]
impl CacheDirFreeze {
    fn new(dir: &Path) -> Self {
        set_cache_dir_modes(dir, 0o500, 0o400);
        Self(dir.to_path_buf())
    }
}

#[cfg(unix)]
impl Drop for CacheDirFreeze {
    fn drop(&mut self) {
        set_cache_dir_modes(&self.0, 0o700, 0o600);
    }
}

#[test]
#[cfg(unix)]
fn v16_readonly_open_retries_once_after_10ms_then_reports_unreadable() {
    let (_tmp, root, _data, mut app, _) = setup_l2(Capabilities::full());
    fs::write(root.join("src/lib.rs"), "pub fn retry_probe() {}\n").unwrap();
    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    let paths = app.ledger().unwrap().paths().clone();
    let cache_db = paths.cache_db.clone();
    let cache_dir = cache_db.parent().unwrap().to_path_buf();
    drop(app);
    for suffix in ["-wal", "-shm"] {
        let p = sidecar_path(&cache_db, suffix);
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let _freeze = CacheDirFreeze::new(&cache_dir);
    let mut ro = AppDispatcher::open(
        paths,
        Capabilities::read_only(),
        Arc::new(TestClock(AtomicI64::new(1_795_700_000))),
    )
    .unwrap();
    let t0 = Instant::now();
    let (resp, rc) = run_json(
        &mut ro,
        json!({ "v": 1, "op": "recall", "args": { "query": "retry_probe" } }),
    );
    let elapsed = t0.elapsed();
    assert_eq!(rc, 5, "{resp}");
    assert_eq!(resp["error"]["code"], "io_error", "{resp}");
    assert!(
        elapsed >= Duration::from_millis(10),
        "read-only open did not wait for the sidecar retry: {elapsed:?}"
    );
}
