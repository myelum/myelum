//! v1.6 FR4b conformance: recall and outline pages suggest `engram admin index --all` via
//! `indexHint` while `cache_meta.full_index_at` is NULL; `index --all` records the clock second
//! and clears the hint; a rebuilt cache starts NULL again.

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
use engram::store::cache::MAX_CACHE_DISK_BYTES;
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use rusqlite::Connection;
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

const NOW: i64 = 1_795_700_000;
const HINT: &str = "engram admin index --all";

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Builds a two-file repo with a paged (not full) index, so `full_index_at` stays NULL.
fn setup_paged() -> (TempDir, ProjectPaths, AppDispatcher) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("src-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/workspace.rs"),
        "pub fn move_tab_to_workspace() {}\npub fn close_tab() {}\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn init_index() {}\n").unwrap();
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

fn data_of(app: &mut AppDispatcher, req_val: Value) -> Value {
    let (resp, rc) = run_json(app, req_val);
    assert_eq!(rc, 0, "{resp}");
    resp["data"].clone()
}

fn global_recall(app: &mut AppDispatcher, query: &str) -> Value {
    data_of(
        app,
        json!({ "v": 1, "op": "recall", "args": { "query": query, "limit": 20 } }),
    )
}

fn path_recall(app: &mut AppDispatcher) -> Value {
    data_of(
        app,
        json!({ "v": 1, "op": "recall", "args": { "query": "close_tab", "path": "src/workspace.rs", "limit": 20 } }),
    )
}

fn outline(app: &mut AppDispatcher) -> Value {
    data_of(
        app,
        json!({ "v": 1, "op": "outline", "args": { "path": "src/workspace.rs" } }),
    )
}

fn full_index_at(paths: &ProjectPaths) -> Option<i64> {
    let conn = Connection::open(&paths.cache_db).unwrap();
    let at = conn
        .query_row(
            "SELECT full_index_at FROM cache_meta WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(conn);
    at
}

#[test]
fn v16_recall_index_hint_until_full_index() {
    let (tmp, paths, mut app) = setup_paged();

    // Paged index never marks a full index: every recall/outline page carries the hint.
    assert_eq!(full_index_at(&paths), None);
    let data = global_recall(&mut app, "close_tab");
    assert_eq!(data["indexHint"], json!(HINT), "global recall: {data}");
    let data = path_recall(&mut app);
    assert_eq!(data["indexHint"], json!(HINT), "path recall: {data}");
    let data = outline(&mut app);
    assert_eq!(data["indexHint"], json!(HINT), "outline: {data}");

    // `index --all` records the clock second and clears the hint on every page shape.
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), Some(NOW));
    let data = global_recall(&mut app, "close_tab");
    assert!(
        data["indexHint"].is_null(),
        "global recall after --all: {data}"
    );
    let data = path_recall(&mut app);
    assert!(
        data["indexHint"].is_null(),
        "path recall after --all: {data}"
    );
    let data = outline(&mut app);
    assert!(data["indexHint"].is_null(), "outline after --all: {data}");

    // A rebuilt cache starts NULL again, so the hint returns.
    drop(app);
    for suffix in ["", "-wal", "-shm"] {
        let p = paths.cache_db.with_file_name(format!(
            "{}{suffix}",
            paths.cache_db.file_name().unwrap().to_str().unwrap()
        ));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let mut app = AppDispatcher::open(paths.clone(), Capabilities::full(), clock).unwrap();
    let data = global_recall(&mut app, "close_tab");
    assert_eq!(
        data["indexHint"],
        json!(HINT),
        "recall after rebuild: {data}"
    );
    assert_eq!(full_index_at(&paths), None);
    drop(tmp);
}

/// Sparsely resizes `cache.db-wal` so the publish disk-pressure guard trips without real I/O.
fn set_wal_len(paths: &ProjectPaths, len: u64) {
    let wal = paths.cache_db.with_file_name(format!(
        "{}-wal",
        paths.cache_db.file_name().unwrap().to_str().unwrap()
    ));
    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&wal)
        .unwrap();
    f.set_len(len).unwrap();
}

#[test]
fn v16_full_index_not_marked_when_sweep_skips_busy() {
    let (_tmp, paths, mut app) = setup_paged();
    // Force a real publish, then trip the disk-pressure guard so the batch skips as busy.
    fs::write(
        paths.root_path.join("src/lib.rs"),
        "pub fn init_index_v2() {}\n",
    )
    .unwrap();
    set_wal_len(&paths, MAX_CACHE_DISK_BYTES);
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert!(
        idx["data"]["skipped"]["busy"].as_u64().unwrap() >= 1,
        "sweep must report a busy skip: {idx}"
    );
    // A skipped (incomplete) sweep must NOT mark the full index complete.
    assert_eq!(full_index_at(&paths), None, "busy sweep marked full index");
    let data = global_recall(&mut app, "close_tab");
    assert_eq!(
        data["indexHint"],
        json!(HINT),
        "hint after busy sweep: {data}"
    );

    // Once the pressure clears, a clean sweep marks completion and drops the hint.
    set_wal_len(&paths, 0);
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), Some(NOW));
    let data = global_recall(&mut app, "close_tab");
    assert!(
        data["indexHint"].is_null(),
        "hint after clean sweep: {data}"
    );
}

#[test]
fn v16_relaxed_recall_page_carries_index_hint() {
    let (_tmp, paths, mut app) = setup_paged();
    let data = global_recall(&mut app, "move tab into new workspace");
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert_eq!(data["indexHint"], json!(HINT), "relaxed page: {data}");

    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), Some(NOW));
    let data = global_recall(&mut app, "move tab into new workspace");
    assert_eq!(data["relaxed"], json!(true), "{data}");
    assert!(
        data["indexHint"].is_null(),
        "relaxed page after --all: {data}"
    );
}

#[cfg(unix)]
fn cached_path_count(paths: &ProjectPaths, path_key: &str) -> i64 {
    let conn = Connection::open(&paths.cache_db).unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM files WHERE path_key = ?1",
        [path_key],
        |r| r.get(0),
    )
    .unwrap()
}

#[cfg(unix)]
fn assert_incomplete_walk(app: &mut AppDispatcher, paths: &ProjectPaths) {
    let (idx, rc) = run_json(
        app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert!(
        idx["data"]["skipped"]["denied"].as_u64().unwrap() >= 1,
        "{idx}"
    );
    assert_eq!(
        full_index_at(paths),
        None,
        "incomplete walk stamped full_index_at"
    );
    assert_eq!(
        cached_path_count(paths, "private/b.rs"),
        1,
        "incomplete walk pruned cache"
    );
}

#[cfg(unix)]
#[test]
fn v172_unreadable_subdir_does_not_prune_or_mark_full_index() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct RestoreDirMode(PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("non-git-root");
    let private_dir = root.join("private");
    fs::create_dir_all(&private_dir).unwrap();
    fs::write(root.join("a.rs"), "pub fn alpha_only() {}\n").unwrap();
    fs::write(private_dir.join("b.rs"), "pub fn private_beta_only() {}\n").unwrap();

    let canonical = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        tmp.path().join("data"),
        compute_project_key(None, &canonical),
        compute_root_id(&canonical),
        canonical.clone(),
    );
    LedgerStore::init_or_register_root(&paths, NOW).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let mut app = AppDispatcher::open(paths.clone(), Capabilities::full(), clock).unwrap();

    let (idx, rc) = run_json(&mut app, json!({ "v": 1, "op": "index", "args": {} }));
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), None);

    let private_canonical = canonical.join("private");
    let guard = RestoreDirMode(private_canonical.clone());
    fs::set_permissions(&private_canonical, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&private_canonical).is_ok() {
        drop(guard);
        return;
    }

    // Mode 0o000 exercises filter-stage PermissionDenied on the `.git` boundary probe.
    assert_incomplete_walk(&mut app, &paths);

    // Mode 0o111 (searchable, unreadable) exercises the `readdir` PermissionDenied walk error path.
    fs::set_permissions(&private_canonical, fs::Permissions::from_mode(0o111)).unwrap();
    assert_incomplete_walk(&mut app, &paths);

    // Inaccessible file stays suppressed from recall results while indexHint survives.
    fs::set_permissions(&private_canonical, fs::Permissions::from_mode(0o000)).unwrap();
    let hidden = global_recall(&mut app, "private_beta_only");
    assert!(
        !hidden["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["path"] == "private/b.rs"),
        "{hidden}"
    );
    assert_eq!(hidden["indexHint"], json!(HINT), "{hidden}");

    drop(guard);
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), Some(NOW));
    let visible = global_recall(&mut app, "private_beta_only");
    assert_eq!(visible["items"].as_array().unwrap().len(), 1, "{visible}");
    assert_eq!(visible["items"][0]["path"], "private/b.rs", "{visible}");
    assert!(visible["indexHint"].is_null(), "{visible}");
}

#[cfg(unix)]
fn assert_stale_marker_cleared_and_kept(
    app: &mut AppDispatcher,
    paths: &ProjectPaths,
    label: &str,
) {
    let (idx, rc) = run_json(
        app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{label}: {idx}");
    let denied = idx["data"]["skipped"]["denied"].as_u64().unwrap_or(0);
    let busy = idx["data"]["skipped"]["busy"].as_u64().unwrap_or(0);
    assert!(denied + busy >= 1, "{label} must report skip: {idx}");
    assert_eq!(
        full_index_at(paths),
        None,
        "{label} must clear prior full_index_at"
    );
    assert_eq!(
        cached_path_count(paths, "private/b.rs"),
        1,
        "{label} must not prune cached private/b.rs"
    );
    let store = LedgerStore::open(paths.clone()).unwrap();
    let status = store.status(NOW).unwrap();
    assert!(
        status.cache_stale,
        "{label}: status must report cache_stale=true: {status:?}"
    );
}

#[cfg(unix)]
#[test]
fn v172_broken_gitignore_variants_clear_stale_full_index_and_do_not_prune() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    struct RestoreFileMode(PathBuf);
    impl Drop for RestoreFileMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("non-git-root");
    let private_dir = root.join("private");
    let outside_rules = tmp.path().join("outside-ignore");
    fs::create_dir_all(&private_dir).unwrap();
    fs::write(&outside_rules, "*\n").unwrap();
    fs::write(root.join("a.rs"), "pub fn alpha_only() {}\n").unwrap();
    fs::write(private_dir.join("b.rs"), "pub fn private_beta_only() {}\n").unwrap();

    let canonical = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        tmp.path().join("data"),
        compute_project_key(None, &canonical),
        compute_root_id(&canonical),
        canonical.clone(),
    );
    LedgerStore::init_or_register_root(&paths, NOW).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(NOW)));
    let mut app = AppDispatcher::open(paths.clone(), Capabilities::full(), clock).unwrap();

    // Start with a completed full index (`full_index_at == Some(NOW)`).
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), Some(NOW));

    let gi = canonical.join("private/.gitignore");

    // 1. Malformed `.gitignore` (invalid reversed character range glob + non-UTF-8 bytes).
    fs::write(&gi, "[z-a]\n").unwrap();
    assert_stale_marker_cleared_and_kept(&mut app, &paths, "malformed glob .gitignore");
    fs::write(&gi, b"\xff\xfe\n").unwrap();
    assert_stale_marker_cleared_and_kept(&mut app, &paths, "non-utf8 .gitignore");
    fs::remove_file(&gi).unwrap();
    let (_, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(full_index_at(&paths), Some(NOW));

    // 2. Symlinked `.gitignore` pointing to an outside file that ignores everything (`*`).
    symlink(&outside_rules, &gi).unwrap();
    assert_stale_marker_cleared_and_kept(&mut app, &paths, "symlinked .gitignore");
    fs::remove_file(&gi).unwrap();
    let (_, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(full_index_at(&paths), Some(NOW));

    // 3. Unreadable `.gitignore` (`chmod 0o000`).
    fs::write(&gi, "*.tmp\n").unwrap();
    let guard = RestoreFileMode(gi.clone());
    fs::set_permissions(&gi, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&gi).is_err() {
        assert_stale_marker_cleared_and_kept(&mut app, &paths, "unreadable .gitignore");
    }
    drop(guard);
}

#[test]
fn v172_discovery_baseline_drift_clears_full_index_marker() {
    let (_tmp, paths, mut app) = setup_paged();
    let (idx, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "index", "args": { "all": true } }),
    );
    assert_eq!(rc, 0, "{idx}");
    assert_eq!(full_index_at(&paths), Some(NOW));
    drop(app);

    let project_id: String = Connection::open(&paths.cache_db)
        .unwrap()
        .query_row(
            "SELECT project_id FROM cache_meta WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut cache = match engram::store::cache::WorktreeCache::open_existing(
        &paths.cache_db,
        &project_id,
        &paths.root_id,
        false,
    )
    .unwrap()
    {
        engram::store::cache::CacheOpenResult::Ready(c) => c,
        _ => panic!("expected ready cache"),
    };
    let meta = cache.read_meta().unwrap();
    // Same baseline preserves `full_index_at`.
    cache
        .update_discovery_watermark("untracked", "", &meta.baseline_id, &[])
        .unwrap();
    assert_eq!(cache.read_full_index_at().unwrap(), Some(NOW));
    // Advancing `baseline_id` on drift clears `full_index_at`.
    cache
        .update_discovery_watermark("tracked", "", "drifted-baseline", &[])
        .unwrap();
    assert_eq!(cache.read_full_index_at().unwrap(), None);
}
