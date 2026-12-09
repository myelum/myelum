//! Bounded one-hop graph queries (callers, test callers, test declarations, and siblings)
//! over the worktree `cache.db` (v1.6 RT1).

use rusqlite::{Connection, OptionalExtension, params};

use crate::contract::{DomainError, ErrorCode, SymbolHit};
use crate::core::impact_heat::{
    CompactFileGraph, fnv1a64, for_each_ident_token, for_each_path_stem_hash,
    for_each_symbol_subtoken_hash,
};
use crate::store::cache::{CachedSymbolRow, WorktreeCache};
use crate::store::cache_rows::{
    decode_decl_for_file, decode_joined_call_row, decode_joined_decl_row,
};

/// SQL superset of the RT1 test-path rule (`source::graph::is_test_path` re-filters precisely):
/// a `tests`/`test`/`__tests__` directory component, or a `*_test.*`, `*.test.*`, `*.spec.*` or
/// `test_*.py` file name. Underscores are LIKE wildcards and must be escaped.
const TEST_PATH_FILTER: &str = "(f.path_key LIKE 'tests/%' OR f.path_key LIKE '%/tests/%' \
     OR f.path_key LIKE 'test/%' OR f.path_key LIKE '%/test/%' \
     OR f.path_key LIKE '\\_\\_tests\\_\\_/%' ESCAPE '\\' \
     OR f.path_key LIKE '%/\\_\\_tests\\_\\_/%' ESCAPE '\\' \
     OR f.path_key LIKE '%\\_test.%' ESCAPE '\\' \
     OR f.path_key LIKE '%.test.%' OR f.path_key LIKE '%.spec.%' \
     OR (f.path_key LIKE '%test\\_%' ESCAPE '\\' AND f.path_key LIKE '%.py'))";

impl WorktreeCache {
    /// Call-site rows whose called name equals `name`, ordered by (path, line, rowid) and
    /// bounded (RT1 graph callers/tests). Rows carry blob and parser version so the source
    /// layer can live-validate them; no snapshot transaction is needed for these reads.
    pub fn graph_call_sites(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?2";
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(&self.conn, sql, params![name, cap], decode_joined_call_row)
    }

    /// Cross-file call-site rows whose called name equals `name` and whose file is NOT
    /// `exclude_path`, ordered by `(path, line, rowid)` and bounded by `limit`.
    /// Excluding self-calls in SQL ensures self-calls never consume the cross-file fetch quota.
    pub fn graph_call_sites_excluding(
        &self,
        name: &str,
        exclude_path: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1 AND f.path_key != ?2
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?3";
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(
            &self.conn,
            sql,
            params![name, exclude_path, cap],
            decode_joined_call_row,
        )
    }

    /// Declaration rows named `name` under test paths, ordered by (path, line, rowid) and
    /// bounded (RT1 test-path symbols). The SQL filter is a superset; the source layer
    /// re-filters with its precise test-path rule.
    pub fn graph_test_symbols(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = format!(
            "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal
             FROM symbols s JOIN files f ON f.file_id = s.file_id
             WHERE s.name = ?1 AND {TEST_PATH_FILTER}
             ORDER BY f.path_key ASC, s.first_line ASC, s.rowid ASC LIMIT ?2"
        );
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(&self.conn, &sql, params![name, cap], decode_joined_decl_row)
    }

    /// Call-site rows named `name` under test paths, with their own bounded fetch so a wall
    /// of non-test callers cannot hide the test caller (RT1, review fix 4).
    pub fn graph_test_call_sites(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = format!(
            "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1 AND {TEST_PATH_FILTER}
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?2"
        );
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(&self.conn, &sql, params![name, cap], decode_joined_call_row)
    }

    /// Nearest declaration siblings of `hit` in its own file by span gap (0 for overlapping
    /// spans), excluding the hit's own name+span; ties break by first line then rowid (RT1).
    pub fn graph_siblings(
        &self,
        hit: &SymbolHit,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal
             FROM symbols s JOIN files f ON f.file_id = s.file_id
             WHERE f.path_key = ?1 AND NOT (s.name = ?2 AND s.first_line = ?3 AND s.last_line = ?4)
             ORDER BY MAX(0, MAX(s.first_line - ?4, ?3 - s.last_line)) ASC, s.first_line ASC, s.rowid ASC LIMIT ?5";
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(
            &self.conn,
            sql,
            params![hit.path, hit.name, hit.first_line, hit.last_line, cap],
            decode_joined_decl_row,
        )
    }

    /// Bounded declared symbols for one verified `(path_key, blob_id, parser_version)` file row
    /// using `idx_symbols_file` (`&self`, strictly read-only). Returns `Ok(None)` when absent or stale.
    pub fn list_file_symbols(
        &self,
        path_key: &str,
        blob_id: &str,
        parser_version: i64,
        limit: usize,
    ) -> Result<Option<Vec<CachedSymbolRow>>, DomainError> {
        let file_id: Option<i64> = self
            .conn
            .query_row(
                "SELECT file_id FROM files WHERE path_key = ?1 AND blob_id = ?2 AND parser_version = ?3",
                params![path_key, blob_id, parser_version],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph file lookup failed"))?;
        let Some(fid) = file_id else {
            return Ok(None);
        };
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT rowid, kind, name, enclosing_symbol, signature, first_line, last_line, ordinal, span_hash
                 FROM symbols WHERE file_id = ?1
                 ORDER BY first_line ASC, ordinal ASC, rowid ASC LIMIT ?2",
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph symbols prepare failed"))?;
        let rows = stmt
            .query_map(params![fid, cap], |r| {
                decode_decl_for_file(r, path_key, blob_id, parser_version)
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph symbols query failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph symbols decode failed"))?;
        Ok(Some(rows))
    }

    /// Loads a compact zero-copy hashed file/symbol/call graph from read-only `cache.db` for Q16
    /// directed heat-kernel ranking and reverse fault localization.
    ///
    /// Streams `symbols` and `call_sites` without SQL `ORDER BY` or `DISTINCT` and hashes ASCII
    /// names directly from borrowed SQLite slices through an L1 Bloom filter to avoid per-row
    /// heap allocations.
    pub fn load_compact_file_graph(
        &self,
        extra_query_hashes: &[u64],
        max_files: usize,
        max_decls: usize,
        max_calls: usize,
    ) -> Result<CompactFileGraph, DomainError> {
        let mut fstmt = self
            .conn
            .prepare_cached("SELECT file_id, path_key FROM files LIMIT ?1")
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph files prepare failed"))?;
        let mut raw_files: Vec<(i64, String)> = fstmt
            .query_map(params![i64::try_from(max_files).unwrap_or(i64::MAX)], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph files query failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph files decode failed"))?;

        raw_files.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let mut paths: Vec<String> = Vec::with_capacity(raw_files.len());
        let mut id_to_idx: Vec<(i64, u32)> = Vec::with_capacity(raw_files.len());
        for (fid, path) in raw_files {
            if paths.last().is_some_and(|p| p == &path) {
                let idx = u32::try_from(paths.len() - 1).unwrap_or(u32::MAX);
                id_to_idx.push((fid, idx));
            } else {
                let idx = u32::try_from(paths.len()).unwrap_or(u32::MAX);
                paths.push(path);
                id_to_idx.push((fid, idx));
            }
        }
        id_to_idx.sort_unstable_by_key(|&(fid, _)| fid);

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

        let mut decl_bloom = [0_u64; 1_024];
        for &h in extra_query_hashes {
            bloom_insert(&mut decl_bloom, h);
        }

        let mut scan = DeclScanState {
            id_to_idx: &id_to_idx,
            stem_toks: &stem_toks,
            stem_bloom: &stem_bloom,
            decl_bloom: &mut decl_bloom,
            decls: Vec::with_capacity(4_096),
            raw_sig_refs: Vec::with_capacity(8_192),
            stem_sym_hits: Vec::new(),
        };
        scan.run(&self.conn, max_decls)?;
        let (mut decls, mut raw_sig_refs, mut stem_sym_hits) =
            (scan.decls, scan.raw_sig_refs, scan.stem_sym_hits);

        decls.sort_unstable();
        decls.dedup();
        stem_sym_hits.sort_unstable();
        stem_sym_hits.dedup();

        let mut known_hashes: Vec<u64> = Vec::with_capacity(decls.len() + extra_query_hashes.len());
        known_hashes.extend(decls.iter().map(|&(_, h)| h));
        known_hashes.extend_from_slice(extra_query_hashes);
        known_hashes.sort_unstable();
        known_hashes.dedup();

        raw_sig_refs.retain(|&(_, h)| {
            bloom_may_contain(&decl_bloom, h) && known_hashes.binary_search(&h).is_ok()
        });
        raw_sig_refs.sort_unstable();
        raw_sig_refs.dedup();

        let calls = scan_graph_calls(
            &self.conn,
            max_calls,
            &id_to_idx,
            &decl_bloom,
            &known_hashes,
        )?;

        Ok(CompactFileGraph {
            paths,
            decls,
            calls,
            sig_refs: raw_sig_refs,
            stem_sym_hits,
        })
    }
}

struct DeclScanState<'a> {
    id_to_idx: &'a [(i64, u32)],
    stem_toks: &'a [u64],
    stem_bloom: &'a [u64; 256],
    decl_bloom: &'a mut [u64; 1_024],
    decls: Vec<(u32, u64)>,
    raw_sig_refs: Vec<(u32, u64)>,
    stem_sym_hits: Vec<(u32, u64)>,
}

impl DeclScanState<'_> {
    fn run(&mut self, conn: &Connection, max_decls: usize) -> Result<(), DomainError> {
        let mut dstmt = conn
            .prepare_cached("SELECT file_id, name, signature FROM symbols LIMIT ?1")
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decls prepare failed"))?;
        let mut rows = dstmt
            .query(params![i64::try_from(max_decls).unwrap_or(i64::MAX)])
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decls query failed"))?;
        while let Some(r) = rows
            .next()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decls step failed"))?
        {
            let fid: i64 = r
                .get(0)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decl fid failed"))?;
            let Some(idx) = lookup_file_idx(self.id_to_idx, fid) else {
                continue;
            };
            self.ingest_row(idx, row_str_bytes(r, 1)?, row_str_bytes(r, 2)?);
        }
        Ok(())
    }

    fn ingest_row(&mut self, idx: u32, name_bytes: &[u8], sig_bytes: &[u8]) {
        if name_bytes.len() >= 3 {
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
    decl_bloom: &[u64; 1_024],
    known_hashes: &[u64],
) -> Result<Vec<(u32, u64)>, DomainError> {
    let mut calls: Vec<(u32, u64)> = Vec::with_capacity(4_096);
    let mut cstmt = conn
        .prepare_cached("SELECT file_id, name FROM call_sites LIMIT ?1")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph calls prepare failed"))?;
    let mut rows = cstmt
        .query(params![i64::try_from(max_calls).unwrap_or(i64::MAX)])
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph calls query failed"))?;
    while let Some(r) = rows
        .next()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph calls step failed"))?
    {
        let name_bytes = row_str_bytes(r, 1)?;
        if name_bytes.len() < 3 {
            continue;
        }
        let h = fnv1a64(name_bytes);
        if !bloom_may_contain(decl_bloom, h) || known_hashes.binary_search(&h).is_err() {
            continue;
        }
        let fid: i64 = r
            .get(0)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph call fid failed"))?;
        if let Some(idx) = lookup_file_idx(id_to_idx, fid) {
            calls.push((idx, h));
        }
    }
    calls.sort_unstable();
    calls.dedup();
    Ok(calls)
}

#[inline]
fn lookup_file_idx(id_to_idx: &[(i64, u32)], fid: i64) -> Option<u32> {
    id_to_idx
        .binary_search_by_key(&fid, |&(id, _)| id)
        .ok()
        .map(|pos| id_to_idx[pos].1)
}

#[inline]
fn row_str_bytes<'a>(row: &'a rusqlite::Row<'_>, col: usize) -> Result<&'a [u8], DomainError> {
    let val = row
        .get_ref(col)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph text column read failed"))?;
    val.as_str()
        .map(str::as_bytes)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph text column decode failed"))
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

/// Streams one bounded graph query through a shared row decoder.
fn graph_rows<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    decode: fn(&rusqlite::Row<'_>) -> rusqlite::Result<CachedSymbolRow>,
) -> Result<Vec<CachedSymbolRow>, DomainError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph query prepare failed"))?;
    let mut rows = stmt
        .query(params)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph query failed"))?;
    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph row decode failed"))?
    {
        out.push(
            decode(row)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph row decode failed"))?,
        );
    }
    Ok(out)
}
