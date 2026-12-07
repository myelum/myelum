//! Engram v1.6 FD10 conformance tests: cache format 5 (`files.path_parts`, `file_path_fts`
//! with insert/update/delete triggers, `symbols.span_hash`, and `cache_meta.full_index_at`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "conformance test fixture setup and assertions may panic on failure"
)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::cache::{CACHE_FORMAT_VERSION, CacheOpenResult, WorktreeCache};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(secs: i64) -> Self {
        Self(AtomicI64::new(secs))
    }
}

impl Clock for ManualClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn send(disp: &mut AppDispatcher, body: Value) -> (Value, u8) {
    let raw = serde_json::to_vec(&body).unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    let res = disp.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

fn expected_span_hash(lines: &[&str]) -> String {
    let mut h = Sha256::new();
    h.update(b"engram.v1.span\0");
    h.update(lines.join("\n").as_bytes());
    hex::encode(h.finalize())
}

#[test]
fn v16_cache_v5_path_parts_and_span_hash() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src/sheet")).unwrap();
    fs::create_dir_all(root.join("src/auth")).unwrap();
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon.clone(),
    );
    let (_, _, created) = LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
    assert!(created);

    let loader_src = "pub fn load_sheet(id: u32) -> u32 {\n    id + 1\n}\n\npub fn helper_call() -> u32 {\n    load_sheet(1)\n}\n";
    let auth_src = "pub fn verify_token() -> bool {\r\n    true\r\n}\r\n";
    fs::write(canon.join("src/sheet/tokenCache-loader_v2.rs"), loader_src).unwrap();
    fs::write(canon.join("src/auth/auth_service.rs"), auth_src).unwrap();

    let clock = Arc::new(ManualClock::new(1_795_700_010));
    let mut disp = AppDispatcher::open(paths.clone(), Capabilities::full(), clock.clone()).unwrap();
    let (idx_v, rc) = send(&mut disp, json!({"v": 1, "op": "index", "args": {}}));
    assert_eq!(rc, 0, "{idx_v}");
    assert_eq!(idx_v["data"]["indexed"], 2);

    // 1. Format version 5 and full_index_at nullable column in cache_meta.
    let conn = Connection::open(&paths.cache_db).unwrap();
    let user_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(CACHE_FORMAT_VERSION, 5);
    assert_eq!(user_ver, 5, "cache.db must be format version 5");

    let (project_id, fmt_ver, full_index_at): (String, i32, Option<i64>) = conn
        .query_row(
            "SELECT project_id, format_version, full_index_at FROM cache_meta WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(fmt_ver, 5);
    assert_eq!(full_index_at, None);

    // 2. files.path_parts populated (lowercased, deduplicated, space-joined) and indexed in file_path_fts.
    let loader_parts: String = conn
        .query_row(
            "SELECT path_parts FROM files WHERE path_key = ?1",
            params!["src/sheet/tokenCache-loader_v2.rs"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(loader_parts, "src sheet token cache loader v 2 rs");

    let auth_parts: String = conn
        .query_row(
            "SELECT path_parts FROM files WHERE path_key = ?1",
            params!["src/auth/auth_service.rs"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(auth_parts, "src auth service rs");

    let matched_loader: String = conn
        .query_row(
            "SELECT f.path_key FROM file_path_fts JOIN files f ON f.file_id = file_path_fts.rowid WHERE file_path_fts MATCH ?1",
            params!["\"sheet\" \"loader\""],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(matched_loader, "src/sheet/tokenCache-loader_v2.rs");

    // 3. symbols.span_hash populated for LF and CRLF files with exact SHA-256 domain preimage.
    let load_sheet_hash: Option<String> = conn
        .query_row(
            "SELECT s.span_hash FROM symbols s JOIN files f ON f.file_id = s.file_id WHERE f.path_key = ?1 AND s.name = 'load_sheet'",
            params!["src/sheet/tokenCache-loader_v2.rs"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        load_sheet_hash.as_deref(),
        Some(
            expected_span_hash(&["pub fn load_sheet(id: u32) -> u32 {", "    id + 1", "}"])
                .as_str()
        )
    );

    let verify_hash: Option<String> = conn
        .query_row(
            "SELECT s.span_hash FROM symbols s JOIN files f ON f.file_id = s.file_id WHERE f.path_key = ?1 AND s.name = 'verify_token'",
            params!["src/auth/auth_service.rs"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        verify_hash.as_deref(),
        Some(expected_span_hash(&["pub fn verify_token() -> bool {", "    true", "}"]).as_str()),
        "CRLF source lines must hash identically to LF"
    );

    // 4. file_path_fts triggers stay in sync across update & delete and pass FTS5 integrity-check.
    conn.execute(
        "INSERT INTO file_path_fts(file_path_fts, rank) VALUES('integrity-check', 1)",
        [],
    )
    .unwrap();
    drop(conn);

    // Re-publish existing file with updated content and verify triggers keep FTS healthy.
    fs::write(
        canon.join("src/auth/auth_service.rs"),
        "pub fn verify_token() -> bool {\n    false\n}\n",
    )
    .unwrap();
    let (reidx, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "recall", "args": {"query": "verify_token", "path": "src/auth/auth_service.rs"}}),
    );
    assert_eq!(rc, 0, "{reidx}");

    let conn = Connection::open(&paths.cache_db).unwrap();
    let updated_hash: Option<String> = conn
        .query_row(
            "SELECT s.span_hash FROM symbols s JOIN files f ON f.file_id = s.file_id WHERE f.path_key = ?1 AND s.name = 'verify_token'",
            params!["src/auth/auth_service.rs"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        updated_hash.as_deref(),
        Some(expected_span_hash(&["pub fn verify_token() -> bool {", "    false", "}"]).as_str())
    );

    // Update and delete triggers on files keep file_path_fts consistent.
    conn.execute(
        "UPDATE files SET path_parts = 'custom renamed token' WHERE path_key = ?1",
        params!["src/auth/auth_service.rs"],
    )
    .unwrap();
    let renamed_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM file_path_fts WHERE file_path_fts MATCH '\"renamed\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(renamed_hits, 1);
    conn.execute(
        "DELETE FROM files WHERE path_key = ?1",
        params!["src/auth/auth_service.rs"],
    )
    .unwrap();
    let after_del_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM file_path_fts WHERE file_path_fts MATCH '\"renamed\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after_del_hits, 0);
    conn.execute(
        "INSERT INTO file_path_fts(file_path_fts, rank) VALUES('integrity-check', 1)",
        [],
    )
    .unwrap();

    // 5. Legacy v4 cache.db cleanly rebuilds to v5 without disturbing ledger.
    conn.execute(
        "UPDATE cache_meta SET format_version = 4 WHERE singleton = 1",
        [],
    )
    .unwrap();
    conn.pragma_update(None, "user_version", 4).unwrap();
    drop(conn);
    drop(disp);

    let mut disp2 = AppDispatcher::open(paths.clone(), Capabilities::full(), clock).unwrap();
    let (rebuild_idx, rc) = send(&mut disp2, json!({"v": 1, "op": "index", "args": {}}));
    assert_eq!(rc, 0, "{rebuild_idx}");
    assert_eq!(rebuild_idx["data"]["indexed"], 2);

    let mut cache =
        match WorktreeCache::open_existing(&paths.cache_db, &project_id, &paths.root_id, true)
            .unwrap()
        {
            CacheOpenResult::Ready(c) => c,
            _ => panic!("expected ready v5 cache after rebuild"),
        };
    let meta = cache.read_meta().unwrap();
    assert_eq!(meta.project_id, project_id);
    assert_eq!(meta.full_index_at, None);

    // 6. list_verified_file_symbols returns span_hash on declarations and None on call sites.
    let file_row = cache
        .get_file("src/sheet/tokenCache-loader_v2.rs")
        .unwrap()
        .unwrap();
    let rows = cache
        .list_verified_file_symbols(
            &file_row.path_key,
            &file_row.blob_id,
            file_row.parser_version,
            true,
        )
        .unwrap()
        .unwrap();
    let decl = rows
        .iter()
        .find(|r| !r.is_call && r.name == "load_sheet")
        .unwrap();
    assert_eq!(
        decl.span_hash.as_deref(),
        engram::source::span::span_hash(loader_src.as_bytes(), decl.first_line, decl.last_line)
            .as_deref()
    );
    let call = rows
        .iter()
        .find(|r| r.is_call && r.name == "load_sheet")
        .unwrap();
    assert_eq!(call.span_hash, None);
}
