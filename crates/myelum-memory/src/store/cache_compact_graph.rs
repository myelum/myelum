//! Compact hashed file/symbol/call graph loader over read-only `cache.db` for Q16 directed
//! heat-kernel blast ranking and reverse fault localization.

use rusqlite::{Connection, params};

use crate::contract::{DomainError, ErrorCode};
use crate::core::impact_heat::{
    CompactFileGraph, fnv1a64, for_each_ident_token, for_each_path_stem_hash,
    for_each_symbol_subtoken_hash,
};
use crate::store::cache::WorktreeCache;

/// Cached file metadata passed to the caller's live-freshness validator during graph loading.
#[derive(Debug, Clone, Copy)]
pub struct CachedGraphFileMeta<'a> {
    pub path_key: &'a str,
    pub blob_id: &'a str,
    pub parser_version: i64,
    pub size: i64,
    pub mtime_ns: i64,
    pub handle_identity: &'a str,
    pub state: &'a str,
}

/// Result of loading the bounded compact file/symbol/call graph from read-only `cache.db`.
#[derive(Debug, Clone)]
pub struct CompactGraphLoad {
    pub graph: CompactFileGraph,
    pub truncated: bool,
}

impl WorktreeCache {
    /// Loads a compact hashed file/symbol/call graph from read-only `cache.db` for Q16 directed
    /// heat-kernel ranking and reverse fault localization. Uses indexed `path_key ASC` order with
    /// `LIMIT cap + 1` cap-truncation detection, filters out stale rows via `is_fresh`, and retains
    /// explicitly requested 2-byte error symbol hashes alongside `len >= 3` symbols.
    pub fn load_compact_file_graph<F>(
        &self,
        extra_query_hashes: &[u64],
        max_files: usize,
        max_decls: usize,
        max_calls: usize,
        mut is_fresh: F,
    ) -> Result<CompactGraphLoad, DomainError>
    where
        F: FnMut(&CachedGraphFileMeta<'_>) -> bool,
    {
        let FreshGraphFiles {
            paths,
            id_to_idx,
            mut truncated,
        } = load_fresh_graph_files(&self.conn, max_files, &mut is_fresh)?;

        let mut stem_toks: Vec<u64> = Vec::with_capacity(paths.len() * 2);
        for p in &paths {
            for_each_path_stem_hash(p, |h| stem_toks.push(h));
        }
        stem_toks.sort_unstable();
        stem_toks.dedup();
        let mut stem_bloom = [0_u64; 256];
        for &h in &stem_toks {
            bloom_insert(&mut stem_bloom, h);
        }

        let mut extra_sorted = extra_query_hashes.to_vec();
        extra_sorted.sort_unstable();
        extra_sorted.dedup();
        let mut decl_bloom = [0_u64; 1_024];
        for &h in &extra_sorted {
            bloom_insert(&mut decl_bloom, h);
        }

        let mut scan = DeclScanState {
            id_to_idx: &id_to_idx,
            extra_sorted: &extra_sorted,
            stem_toks: &stem_toks,
            stem_bloom: &stem_bloom,
            decl_bloom: &mut decl_bloom,
            decls: Vec::with_capacity(4_096),
            raw_sig_refs: Vec::with_capacity(8_192),
            stem_sym_hits: Vec::new(),
        };
        truncated |= scan.run(&self.conn, max_decls)?;
        let (mut decls, mut raw_sig_refs, mut stem_sym_hits) =
            (scan.decls, scan.raw_sig_refs, scan.stem_sym_hits);
        decls.sort_unstable();
        decls.dedup();
        stem_sym_hits.sort_unstable();
        stem_sym_hits.dedup();

        let mut known_hashes: Vec<u64> = Vec::with_capacity(decls.len() + extra_sorted.len());
        known_hashes.extend(decls.iter().map(|&(_, h)| h));
        known_hashes.extend_from_slice(&extra_sorted);
        known_hashes.sort_unstable();
        known_hashes.dedup();

        raw_sig_refs.retain(|&(_, h)| {
            bloom_may_contain(&decl_bloom, h) && known_hashes.binary_search(&h).is_ok()
        });
        raw_sig_refs.sort_unstable();
        raw_sig_refs.dedup();

        let (calls, calls_truncated) = scan_graph_calls(
            &self.conn,
            max_calls,
            &id_to_idx,
            &extra_sorted,
            &decl_bloom,
            &known_hashes,
        )?;
        Ok(CompactGraphLoad {
            graph: CompactFileGraph {
                paths,
                decls,
                calls,
                sig_refs: raw_sig_refs,
                stem_sym_hits,
            },
            truncated: truncated || calls_truncated,
        })
    }
}

struct FreshGraphFiles {
    paths: Vec<String>,
    id_to_idx: Vec<(i64, u32)>,
    truncated: bool,
}

fn load_fresh_graph_files<F>(
    conn: &Connection,
    max_files: usize,
    is_fresh: &mut F,
) -> Result<FreshGraphFiles, DomainError>
where
    F: FnMut(&CachedGraphFileMeta<'_>) -> bool,
{
    let mut fstmt = conn
        .prepare_cached(
            "SELECT file_id, path_key, blob_id, parser_version, size, mtime_ns, handle_identity, state
             FROM files ORDER BY path_key ASC LIMIT ?1",
        )
        .map_err(|_| corrupt("graph files prepare failed"))?;
    let mut frows = fstmt
        .query(params![cap_plus_one(max_files)])
        .map_err(|_| corrupt("graph files query failed"))?;

    let mut paths = Vec::new();
    let mut id_to_idx = Vec::new();
    let mut seen_files = 0_usize;
    let mut truncated = false;
    while let Some(r) = frows
        .next()
        .map_err(|_| corrupt("graph files step failed"))?
    {
        if seen_files >= max_files {
            truncated = true;
            break;
        }
        seen_files += 1;
        let fid: i64 = r.get(0).map_err(|_| corrupt("graph fid failed"))?;
        let meta = CachedGraphFileMeta {
            path_key: row_str(r, 1)?,
            blob_id: row_str(r, 2)?,
            parser_version: r.get(3).map_err(|_| corrupt("graph pver failed"))?,
            size: r.get(4).map_err(|_| corrupt("graph size failed"))?,
            mtime_ns: r.get(5).map_err(|_| corrupt("graph mtime failed"))?,
            handle_identity: row_str(r, 6)?,
            state: row_str(r, 7)?,
        };
        if !is_fresh(&meta) {
            truncated = true;
            continue;
        }
        let idx = u32::try_from(paths.len()).unwrap_or(u32::MAX);
        paths.push(meta.path_key.to_owned());
        id_to_idx.push((fid, idx));
    }
    id_to_idx.sort_unstable_by_key(|&(fid, _)| fid);
    Ok(FreshGraphFiles {
        paths,
        id_to_idx,
        truncated,
    })
}

struct DeclScanState<'a> {
    id_to_idx: &'a [(i64, u32)],
    extra_sorted: &'a [u64],
    stem_toks: &'a [u64],
    stem_bloom: &'a [u64; 256],
    decl_bloom: &'a mut [u64; 1_024],
    decls: Vec<(u32, u64)>,
    raw_sig_refs: Vec<(u32, u64)>,
    stem_sym_hits: Vec<(u32, u64)>,
}

impl DeclScanState<'_> {
    fn run(&mut self, conn: &Connection, max_decls: usize) -> Result<bool, DomainError> {
        let mut dstmt = conn
            .prepare_cached(
                "SELECT s.file_id, s.name, s.signature
                 FROM files f CROSS JOIN symbols s ON s.file_id = f.file_id
                 ORDER BY f.path_key ASC, s.first_line ASC, s.ordinal ASC, s.rowid ASC LIMIT ?1",
            )
            .map_err(|_| corrupt("graph decls prepare failed"))?;
        let mut rows = dstmt
            .query(params![cap_plus_one(max_decls)])
            .map_err(|_| corrupt("graph decls query failed"))?;
        let mut seen = 0_usize;
        while let Some(r) = rows
            .next()
            .map_err(|_| corrupt("graph decls step failed"))?
        {
            if seen >= max_decls {
                return Ok(true);
            }
            seen += 1;
            let fid: i64 = r.get(0).map_err(|_| corrupt("graph decl fid failed"))?;
            if let Some(idx) = lookup_file_idx(self.id_to_idx, fid) {
                self.ingest_row(idx, row_str(r, 1)?.as_bytes(), row_str(r, 2)?.as_bytes());
            }
        }
        Ok(false)
    }

    fn ingest_row(&mut self, idx: u32, name_bytes: &[u8], sig_bytes: &[u8]) {
        if name_bytes.len() >= 3
            || (name_bytes.len() == 2
                && self
                    .extra_sorted
                    .binary_search(&fnv1a64(name_bytes))
                    .is_ok())
        {
            let h = fnv1a64(name_bytes);
            self.decls.push((idx, h));
            bloom_insert(self.decl_bloom, h);
        }
        self.record_stem_hits(idx, name_bytes);
        for_each_ident_token(sig_bytes, |tok| {
            if tok != name_bytes {
                self.raw_sig_refs.push((idx, fnv1a64(tok)));
            }
        });
    }

    fn record_stem_hits(&mut self, idx: u32, name_bytes: &[u8]) {
        if self.stem_toks.is_empty() {
            return;
        }
        for_each_symbol_subtoken_hash(name_bytes, |th| {
            if bloom_may_contain(self.stem_bloom, th) && self.stem_toks.binary_search(&th).is_ok() {
                self.stem_sym_hits.push((idx, th));
            }
        });
    }
}

fn scan_graph_calls(
    conn: &Connection,
    max_calls: usize,
    id_to_idx: &[(i64, u32)],
    extra_sorted: &[u64],
    decl_bloom: &[u64; 1_024],
    known_hashes: &[u64],
) -> Result<(Vec<(u32, u64)>, bool), DomainError> {
    let mut calls: Vec<(u32, u64)> = Vec::with_capacity(4_096);
    let mut cstmt = conn
        .prepare_cached(
            "SELECT cs.file_id, cs.name
             FROM files f CROSS JOIN call_sites cs ON cs.file_id = f.file_id
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?1",
        )
        .map_err(|_| corrupt("graph calls prepare failed"))?;
    let mut rows = cstmt
        .query(params![cap_plus_one(max_calls)])
        .map_err(|_| corrupt("graph calls query failed"))?;
    let mut seen = 0_usize;
    let mut truncated = false;
    while let Some(r) = rows
        .next()
        .map_err(|_| corrupt("graph calls step failed"))?
    {
        if seen >= max_calls {
            truncated = true;
            break;
        }
        seen += 1;
        let name_bytes = row_str(r, 1)?.as_bytes();
        if name_bytes.len() < 2 {
            continue;
        }
        let h = fnv1a64(name_bytes);
        if (name_bytes.len() == 2 && extra_sorted.binary_search(&h).is_err())
            || !bloom_may_contain(decl_bloom, h)
            || known_hashes.binary_search(&h).is_err()
        {
            continue;
        }
        let fid: i64 = r.get(0).map_err(|_| corrupt("graph call fid failed"))?;
        if let Some(idx) = lookup_file_idx(id_to_idx, fid) {
            calls.push((idx, h));
        }
    }
    calls.sort_unstable();
    calls.dedup();
    Ok((calls, truncated))
}

#[inline]
fn corrupt(msg: &'static str) -> DomainError {
    DomainError::new(ErrorCode::Corrupt, msg)
}

#[inline]
fn cap_plus_one(cap: usize) -> i64 {
    i64::try_from(cap.saturating_add(1)).unwrap_or(i64::MAX)
}

#[inline]
fn lookup_file_idx(id_to_idx: &[(i64, u32)], fid: i64) -> Option<u32> {
    id_to_idx
        .binary_search_by_key(&fid, |&(id, _)| id)
        .ok()
        .map(|pos| id_to_idx[pos].1)
}

#[inline]
fn row_str<'a>(row: &'a rusqlite::Row<'_>, col: usize) -> Result<&'a str, DomainError> {
    row.get_ref(col)
        .map_err(|_| corrupt("graph text column read failed"))?
        .as_str()
        .map_err(|_| corrupt("graph text column decode failed"))
}

#[inline]
fn bloom_insert<const N: usize>(bits: &mut [u64; N], h: u64) {
    let mask = (N * 64) - 1;
    let b1 = (h as usize) & mask;
    let b2 = ((h >> 17) as usize) & mask;
    let b3 = ((h >> 37) as usize) & mask;
    bits[b1 >> 6] |= 1_u64 << (b1 & 63);
    bits[b2 >> 6] |= 1_u64 << (b2 & 63);
    bits[b3 >> 6] |= 1_u64 << (b3 & 63);
}

#[inline]
fn bloom_may_contain<const N: usize>(bits: &[u64; N], h: u64) -> bool {
    let mask = (N * 64) - 1;
    let b1 = (h as usize) & mask;
    let b2 = ((h >> 17) as usize) & mask;
    let b3 = ((h >> 37) as usize) & mask;
    ((bits[b1 >> 6] >> (b1 & 63)) & 1) != 0
        && ((bits[b2 >> 6] >> (b2 & 63)) & 1) != 0
        && ((bits[b3 >> 6] >> (b3 & 63)) & 1) != 0
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for compact graph ordering, cap+1 truncation, stale filtering, and 2-char symbols"
)]
mod tests {
    use super::*;
    use crate::store::cache::{CacheOpenResult, CachedFileRow, CachedSymbolRow};

    fn make_row(
        path: &str,
        blob_id: &str,
        is_call: bool,
        name: &str,
        enclosing: Option<String>,
        (line, ordinal): (u32, u32),
    ) -> CachedSymbolRow {
        CachedSymbolRow {
            rowid: 0,
            path_key: path.to_owned(),
            blob_id: blob_id.to_owned(),
            parser_version: 4,
            kind: if is_call { "call" } else { "function" }.to_owned(),
            is_call,
            name: name.to_owned(),
            enclosing_symbol: enclosing,
            signature: if is_call {
                String::new()
            } else {
                format!("pub fn {name}()")
            },
            first_line: line,
            last_line: line + 1,
            ordinal,
            span_hash: None,
        }
    }

    fn seed_cache_in_order(order: &[&str]) -> (tempfile::TempDir, WorktreeCache) {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("data");
        crate::store::ensure_private_dir(&dir).unwrap();
        let db = dir.join("cache.db");
        let mut cache = match WorktreeCache::open_or_rebuild_quiesced(&db, "proj", "root").unwrap()
        {
            CacheOpenResult::Ready(c) => c,
            _ => panic!("expected ready cache"),
        };
        for (i, &path) in order.iter().enumerate() {
            let stem = path.trim_start_matches("src/").trim_end_matches(".rs");
            let sym_name = format!("fn_{stem}");
            let blob_id = format!("blob_{stem}");
            let file = CachedFileRow {
                path_key: path.to_owned(),
                display_path: path.to_owned(),
                handle_identity: format!("unix:1:{}", i + 10),
                size: 64,
                mtime_ns: 1_700_000_000_000_000_000,
                index_oid: None,
                blob_id: blob_id.clone(),
                parser_version: 4,
                state: "ok".to_owned(),
                file_gen: 0,
                indexed_at: 1_700_000_001,
                payload_bytes: 64,
            };
            let short_decl = if path == "src/a.rs" { "id" } else { "ok" };
            let call_name = if path == "src/b.rs" { "id" } else { "fn_a" };
            let rows = vec![
                make_row(path, &blob_id, false, &sym_name, None, (1, 0)),
                make_row(path, &blob_id, false, short_decl, None, (5, 1)),
                make_row(path, &blob_id, true, call_name, Some(sym_name), (2, 0)),
            ];
            cache.publish_file_symbols(None, &file, &rows).unwrap();
        }
        (tmp, cache)
    }

    #[test]
    fn compact_graph_caps_mark_truncated_and_stay_identical_across_insertion_orders() {
        let fwd = ["src/a.rs", "src/b.rs", "src/c.rs", "src/d.rs", "src/e.rs"];
        let rev = ["src/e.rs", "src/d.rs", "src/c.rs", "src/b.rs", "src/a.rs"];
        let (_t1, c1) = seed_cache_in_order(&fwd);
        let (_t2, c2) = seed_cache_in_order(&rev);

        let f1 = c1
            .load_compact_file_graph(&[], 3, 50, 50, |_| true)
            .unwrap();
        let f2 = c2
            .load_compact_file_graph(&[], 3, 50, 50, |_| true)
            .unwrap();
        assert!(f1.truncated && f2.truncated);
        assert_eq!(f1.graph.paths, vec!["src/a.rs", "src/b.rs", "src/c.rs"]);
        assert_eq!(f1.graph, f2.graph);

        let d1 = c1
            .load_compact_file_graph(&[], 10, 3, 50, |_| true)
            .unwrap();
        let d2 = c2
            .load_compact_file_graph(&[], 10, 3, 50, |_| true)
            .unwrap();
        assert!(d1.truncated && d2.truncated);
        assert_eq!(d1.graph, d2.graph);

        let k1 = c1
            .load_compact_file_graph(&[], 10, 50, 2, |_| true)
            .unwrap();
        let k2 = c2
            .load_compact_file_graph(&[], 10, 50, 2, |_| true)
            .unwrap();
        assert!(k1.truncated && k2.truncated);
        assert_eq!(k1.graph, k2.graph);

        let full = c1.load_compact_file_graph(&[], 5, 10, 5, |_| true).unwrap();
        assert!(!full.truncated);
    }

    #[test]
    fn compact_graph_retains_requested_two_char_symbols_and_excludes_stale_files() {
        let (_tmp, cache) = seed_cache_in_order(&["src/a.rs", "src/b.rs"]);
        let id_h = fnv1a64(b"id");
        let ok_h = fnv1a64(b"ok");

        let res = cache
            .load_compact_file_graph(&[id_h], 10, 50, 50, |_| true)
            .unwrap();
        assert!(!res.truncated);
        assert!(
            res.graph.decls.contains(&(0, id_h)),
            "decls={:?}",
            res.graph.decls
        );
        assert!(
            res.graph.calls.contains(&(1, id_h)),
            "calls={:?}",
            res.graph.calls
        );
        assert!(!res.graph.decls.iter().any(|&(_, h)| h == ok_h));

        let stale = cache
            .load_compact_file_graph(&[id_h], 10, 50, 50, |m| m.path_key != "src/a.rs")
            .unwrap();
        assert!(stale.truncated);
        assert_eq!(stale.graph.paths, vec!["src/b.rs"]);
        assert!(!stale.graph.decls.iter().any(|&(_, h)| h == id_h));
    }
}
