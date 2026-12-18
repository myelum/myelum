//! Conformance tests for v3.1 Slice 4 (Engram snapshot-pinned pagination, Unicode61 NFD &
//! diacritic folding, hybrid subword `memory_search`, and automatic 4 MiB WAL `TRUNCATE` hygiene).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests assert loudly on wire envelopes and filesystem invariants"
)]

use std::fs;
use std::path::Path;

use engram::contract::{
    CommitArgs, EffectiveBudget, MemoryKind, MemorySearchArgs, MemorySetStatus, OperationV1,
    RequestBudget,
};
use engram::store::cache::{CacheOpenResult, WorktreeCache};
use engram::store::ledger::LedgerStore;
use engram::store::{
    ProjectPaths, build_project_paths, compute_project_key, compute_root_id, file_size_or_zero,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const BLOB: &str = "sha1:0123456789abcdef0123456789abcdef01234567";
const FULL_BUDGET: EffectiveBudget = EffectiveBudget {
    tokens: 32_768,
    bytes: 131_072,
};

fn setup_store(now: i64) -> (TempDir, ProjectPaths, LedgerStore, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let (_pid, head, _created) = LedgerStore::init_or_register_root(&paths, now).unwrap();
    let store = LedgerStore::open(paths.clone()).unwrap();
    (tmp, paths, store, head)
}

fn commit_changes(
    store: &mut LedgerStore,
    head: &str,
    req_id: &str,
    changes: Value,
    now: i64,
) -> Value {
    let raw = json!({
        "expectHead": head,
        "requestId": req_id,
        "message": "v31 test commit",
        "changes": changes,
    });
    let args: CommitArgs = serde_json::from_value(raw).unwrap();
    let env = store.commit(&args, &|| now, FULL_BUDGET).unwrap();
    let parsed: Value = serde_json::from_str(&env).unwrap();
    assert_eq!(parsed["ok"], true, "{parsed}");
    parsed["data"].clone()
}

fn search(
    store: &mut LedgerStore,
    query: &str,
    limit: usize,
    cursor: Option<String>,
    now: i64,
) -> Value {
    let args = MemorySearchArgs {
        query: query.to_owned(),
        kind: None,
        story: None,
        path: None,
        status: MemorySetStatus::Active,
        snapshot: None,
        limit: Some(limit),
        cursor,
    };
    let env = store.memory_search(&args, now, FULL_BUDGET).unwrap();
    let parsed: Value = serde_json::from_str(&env).unwrap();
    assert_eq!(parsed["ok"], true, "{parsed}");
    parsed["data"].clone()
}

fn ids_of(data: &Value) -> Vec<String> {
    data["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_owned())
        .collect()
}

fn sidecar(db: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = db.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

#[test]
fn memory_search_pins_as_of_across_mid_pagination_ttl_expiry() {
    let (_tmp, _paths, mut store, head0) = setup_store(100);
    // Use an epoch timestamp far enough forward that RFC 3339 format matches cleanly.
    let t1 = 1_800_000_100i64;
    let t_exp = 1_800_000_200i64;
    let t2 = 1_800_000_250i64;
    let c1 = commit_changes(
        &mut store,
        &head0,
        "31000000-0000-4000-8000-000000000001",
        json!([
            {
                "type": "memory.put", "id": "M-EXP", "kind": "finding",
                "text": "quorum quorum quorum quorum expires soon",
                "expiresAt": "2027-01-15T08:03:20Z"
            },
            {
                "type": "memory.put", "id": "M-A", "kind": "finding",
                "text": "quorum quorum consensus node"
            },
            {
                "type": "memory.put", "id": "M-B", "kind": "finding",
                "text": "quorum consensus replica leader election"
            },
            {
                "type": "memory.put", "id": "M-C", "kind": "finding",
                "text": "quorum single mention with lots of unrelated filler words to adjust doc length"
            }
        ]),
        t1,
    );
    assert!(c1["snapshot"].as_str().is_some());
    // Sanity-check exact epoch of expiresAt string ("2027-01-15T08:03:20Z" == 1_800_000_200).
    let baseline = search(&mut store, "quorum", 10, None, t1);
    let baseline_ids = ids_of(&baseline);
    assert_eq!(baseline_ids.len(), 4);
    assert!(baseline_ids.contains(&"M-EXP".to_owned()));

    let after_expiry = search(&mut store, "quorum", 10, None, t2);
    assert_eq!(
        ids_of(&after_expiry).len(),
        3,
        "fresh query at t2={t2} (past {t_exp}) must drop expired M-EXP"
    );

    // Page 1 at t1 (limit 2), then Page 2 at t2 using Page 1's cursor.
    let page1 = search(&mut store, "quorum", 2, None, t1);
    let cur = page1["nextCursor"].as_str().unwrap().to_owned();
    let page2 = search(&mut store, "quorum", 2, Some(cur), t2);
    assert!(page2["nextCursor"].is_null());

    let mut combined = ids_of(&page1);
    combined.extend(ids_of(&page2));
    assert_eq!(
        combined, baseline_ids,
        "paginated union across TTL expiry must match exact t1 snapshot ranking with 0 dupes/skips"
    );
    assert!(
        page1["items"]
            .as_array()
            .unwrap()
            .iter()
            .chain(page2["items"].as_array().unwrap().iter())
            .all(|it| it.get("expired").is_none_or(|v| v == false)),
        "all items from the t1-pinned pagination must evaluate expired=false"
    );
    // Unused args check stays honest.
    let _ = (
        MemoryKind::Finding,
        OperationV1::MemorySearch,
        RequestBudget::default(),
    );
}

#[test]
fn unicode61_nfd_and_diacritics_match_similar_and_memory_search() {
    let (_tmp, _paths, mut store, head0) = setup_store(1_800_000_100);
    let t = 1_800_000_100i64;
    let c1 = commit_changes(
        &mut store,
        &head0,
        "31000000-0000-4000-8000-000000000002",
        json!([
            {
                "type": "memory.put", "id": "M-NFC", "kind": "finding",
                "text": "caféine note"
            },
            {
                "type": "memory.put", "id": "M-ASCII", "kind": "finding",
                "text": "cafeine note"
            }
        ]),
        t,
    );
    let h1 = c1["snapshot"].as_str().unwrap().to_owned();

    // Put NFD decomposed "cafe\u{0301}ine note": applied.similar must match both M-NFC and M-ASCII.
    let nfd = "cafe\u{0301}ine note";
    let c2 = commit_changes(
        &mut store,
        &h1,
        "31000000-0000-4000-8000-000000000003",
        json!([
            {
                "type": "memory.put", "id": "M-NFD", "kind": "finding",
                "text": nfd
            },
            {
                "type": "memory.put", "id": "M-NOISE", "kind": "finding",
                "text": "unrelated entry about sockets"
            }
        ]),
        t + 1,
    );
    let similar = c2["applied"]["similar"]
        .as_array()
        .unwrap_or_else(|| panic!("expected applied.similar in {c2}"));
    let row = similar
        .iter()
        .find(|r| r["id"] == "M-NFD")
        .unwrap_or_else(|| panic!("M-NFD missing from applied.similar: {c2}"));
    let sim_ids: Vec<&str> = row["similarIds"]
        .as_array()
        .unwrap_or_else(|| panic!("expected similarIds in {row}"))
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(sim_ids.contains(&"M-NFC"), "similar={sim_ids:?}");
    assert!(sim_ids.contains(&"M-ASCII"), "similar={sim_ids:?}");

    // Searching NFD must find all three forms (NFD, NFC, ASCII) with relaxed=false.
    let res = search(&mut store, "cafe\u{0301}ine", 10, None, t + 2);
    assert!(
        res.get("relaxed").is_none_or(|v| v == false),
        "unexpected relaxed: {res}"
    );
    let got = ids_of(&res);
    assert!(got.contains(&"M-NFC".to_owned()), "{got:?}");
    assert!(got.contains(&"M-ASCII".to_owned()), "{got:?}");
    assert!(got.contains(&"M-NFD".to_owned()), "{got:?}");

    // Romanian diacritics + common Latin accents must stay searchable against bundled SQLite FTS5.
    let h2 = c2["snapshot"].as_str().unwrap().to_owned();
    let _c3 = commit_changes(
        &mut store,
        &h2,
        "31000000-0000-4000-8000-000000000004",
        json!([
            {
                "type": "memory.put", "id": "M-RO", "kind": "finding",
                "text": "configurație în ședință cu țintă"
            },
            {
                "type": "memory.put", "id": "M-DE", "kind": "finding",
                "text": "straße übergröße naïve résumé"
            }
        ]),
        t + 3,
    );
    let ro = search(&mut store, "configurație", 10, None, t + 4);
    assert!(
        ids_of(&ro).contains(&"M-RO".to_owned()),
        "Romanian folded query must match M-RO: {ro}"
    );
    let de_naive = search(&mut store, "naïve", 10, None, t + 4);
    assert!(
        ids_of(&de_naive).contains(&"M-DE".to_owned()),
        "naive/naïve query must match M-DE: {de_naive}"
    );
    let de_strasse = search(&mut store, "straße", 10, None, t + 4);
    assert!(
        ids_of(&de_strasse).contains(&"M-DE".to_owned()),
        "straße query must match M-DE: {de_strasse}"
    );
    let de_uber = search(&mut store, "ubergröße", 10, None, t + 4);
    assert!(
        ids_of(&de_uber).contains(&"M-DE".to_owned()),
        "ubergröße query must match M-DE: {de_uber}"
    );
}

#[test]
fn sqlite_unicode61_distinct_chars_stay_searchable() {
    let (_tmp, _paths, mut store, head0) = setup_store(1_800_000_100);
    let t = 1_800_000_100i64;
    let _c1 = commit_changes(
        &mut store,
        &head0,
        "31000000-0000-4000-8000-000000000006",
        json!([
            {
                "type": "memory.put", "id": "M-SPEC", "kind": "finding",
                "text": "søren æther œuf łódź ðan þorn"
            }
        ]),
        t,
    );
    for q in ["søren", "æther", "œuf", "łódź", "ðan", "þorn"] {
        let res = search(&mut store, q, 10, None, t + 1);
        assert!(
            ids_of(&res).contains(&"M-SPEC".to_owned()),
            "distinct unicode61 term {q} must match M-SPEC: {res}"
        );
    }
}

#[test]
fn hybrid_subword_search_matches_on_page1_and_ranks_title_and_evidence_above_body() {
    let (_tmp, _paths, mut store, head0) = setup_store(1_800_000_100);
    let t = 1_800_000_100i64;
    let _c1 = commit_changes(
        &mut store,
        &head0,
        "31000000-0000-4000-8000-000000000005",
        json!([
            {
                "type": "memory.put", "id": "M-SPLIT", "kind": "finding",
                "title": "plain note",
                "text": "sidecar connection handling details"
            },
            {
                "type": "memory.put", "id": "M-TITLE", "kind": "finding",
                "title": "SidecarConnection",
                "text": "sidecar connection handling details"
            },
            {
                "type": "memory.put", "id": "M-PATH", "kind": "finding",
                "title": "plain note",
                "text": "sidecar connection handling details",
                "evidence": { "path": "src/sidecar_connection.rs", "blob": BLOB }
            },
            {
                "type": "memory.put", "id": "M-EXACT", "kind": "finding",
                "text": "SidecarConnection exact symbol text"
            }
        ]),
        t,
    );

    let p1 = search(&mut store, "SidecarConnection", 2, None, t + 1);
    assert!(
        p1.get("relaxed").is_none_or(|v| v == false),
        "unexpected relaxed: {p1}"
    );
    let cur = p1["nextCursor"]
        .as_str()
        .expect("must paginate on page 1")
        .to_owned();
    let p2 = search(&mut store, "SidecarConnection", 2, Some(cur), t + 1);
    assert!(p2["nextCursor"].is_null());

    let mut all = ids_of(&p1);
    all.extend(ids_of(&p2));
    assert_eq!(all.len(), 4, "{all:?}");
    assert_eq!(
        all[0], "M-EXACT",
        "exact phrase match must rank first: {all:?}"
    );
    let title_pos = all.iter().position(|id| id == "M-TITLE").unwrap();
    let path_pos = all.iter().position(|id| id == "M-PATH").unwrap();
    let split_pos = all.iter().position(|id| id == "M-SPLIT").unwrap();
    assert!(
        title_pos < path_pos && path_pos < split_pos,
        "expected M-TITLE < M-PATH < M-SPLIT (shared text_id keyed by rev), got {all:?}"
    );
}

#[test]
fn wal_truncate_reclaims_4mib_bloat_and_preserves_strict_readonly_on_0500_dir() {
    let (_tmp, paths, _store, _head0) = setup_store(1_800_000_100);
    let cache_db = paths.cache_db.clone();
    let init = WorktreeCache::open_or_rebuild_quiesced(&cache_db, "proj", &paths.root_id).unwrap();
    assert!(matches!(init, CacheOpenResult::Ready(_)));
    drop(init);

    // Inflate cache.db-wal past 4 MiB using a raw writer with autocheckpoint disabled.
    {
        let raw = rusqlite::Connection::open(&cache_db).unwrap();
        raw.execute_batch(
            "PRAGMA wal_autocheckpoint = 0;\
             CREATE TABLE IF NOT EXISTS bloat (id INTEGER PRIMARY KEY, pad BLOB);",
        )
        .unwrap();
        let chunk = vec![0x5Au8; 64 * 1024];
        for i in 0..80i64 {
            raw.execute(
                "INSERT INTO bloat (id, pad) VALUES (?1, ?2)",
                rusqlite::params![i, chunk],
            )
            .unwrap();
        }
        // Check WAL size BEFORE closing raw connection (or via persistent writer).
        let wal_before = file_size_or_zero(&sidecar(&cache_db, "-wal"));
        assert!(
            wal_before >= 4 * 1024 * 1024,
            "expected bloated WAL >= 4 MiB, got {wal_before}"
        );
        // Open a close-fenced writable WorktreeCache BEFORE dropping `raw` so `raw` does not
        // unlink/checkpoint WAL on close; then dropping `cache` runs our >=4 MiB TRUNCATE close.
        let CacheOpenResult::Ready(cache) =
            WorktreeCache::open_existing(&cache_db, "proj", &paths.root_id, false).unwrap()
        else {
            panic!("expected writable cache ready");
        };
        drop(raw);
        assert!(
            file_size_or_zero(&sidecar(&cache_db, "-wal")) >= 4 * 1024 * 1024,
            "WAL must still be >= 4 MiB before close_writable_connection_with"
        );
        drop(cache);
    }

    let wal_after = file_size_or_zero(&sidecar(&cache_db, "-wal"));
    assert!(
        wal_after < 64 * 1024,
        "expected WAL truncated < 64 KiB after close, got {wal_after}"
    );
    assert!(sidecar(&cache_db, "-wal").exists());
    assert!(sidecar(&cache_db, "-shm").exists());

    // Strict read-only open on a 0500 cache directory must still succeed (INV-3e66e624).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = fs::metadata(&paths.worktree_cache_dir)
            .unwrap()
            .permissions()
            .mode();
        fs::set_permissions(&paths.worktree_cache_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let ro_res = WorktreeCache::open_strict_read_only(&cache_db, "proj", &paths.root_id);
        fs::set_permissions(
            &paths.worktree_cache_dir,
            fs::Permissions::from_mode(orig_mode),
        )
        .unwrap();
        assert!(matches!(ro_res.unwrap(), CacheOpenResult::Ready(_)));
    }
}
