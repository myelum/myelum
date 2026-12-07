//! Single-transaction snapshot symbol search with keyset pagination over `cache.db`.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::contract::{DomainError, ErrorCode};
use crate::store::cache::{
    CacheMeta, CachedSymbolRow, SearchCandidate, WorktreeCache, read_meta_conn,
};
use crate::store::cache_rows::{
    CompactRecallCursorKey, RecallRankKey, decode_joined_call_row, decode_joined_decl_row,
};

/// Builds a safe escaped literal FTS5 query matching all terms (`"term1" "term2"`).
#[must_use]
pub fn build_escaped_fts_query(raw: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            terms.push(format!("\"{}\"", cur.replace('"', "\"\"")));
            cur.clear();
        }
    }
    if !cur.is_empty() {
        terms.push(format!("\"{}\"", cur.replace('"', "\"\"")));
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

/// Single-transaction search snapshot pairing `(CacheMeta, candidates, has_more_in_index)`.
pub struct RecallSearchSnapshot {
    pub meta: CacheMeta,
    pub candidates: Vec<SearchCandidate>,
    pub more_candidates_exist: bool,
}

impl WorktreeCache {
    /// Atomically reads `cache_meta`, validates expected `(incarnation, generation)` inside the
    /// SAME deferred read transaction, resolves any compact cursor key's `path_key` in that
    /// snapshot, and streams keyset-filtered candidates past any offset (`ARCHITECTURE.md:150, 161`).
    pub fn search_candidates_snapshot(
        &mut self,
        query: &str,
        include_calls: bool,
        max_candidates: usize,
        expected_cursor_gen: Option<(&str, u64)>,
        after_compact: Option<CompactRecallCursorKey>,
    ) -> Result<RecallSearchSnapshot, DomainError> {
        self.search_candidates_snapshot_with_prefix(
            query,
            None,
            include_calls,
            max_candidates,
            expected_cursor_gen,
            after_compact,
        )
    }

    /// Prefix-filtered variant of `search_candidates_snapshot` (`path_prefix` ends with `/`, v1.6.2).
    #[expect(
        clippy::too_many_arguments,
        reason = "single-tx candidate search shares prefix, call flag, limit, and cursor state"
    )]
    pub fn search_candidates_snapshot_with_prefix(
        &mut self,
        query: &str,
        path_prefix: Option<&str>,
        include_calls: bool,
        max_candidates: usize,
        expected_cursor_gen: Option<(&str, u64)>,
        after_compact: Option<CompactRecallCursorKey>,
    ) -> Result<RecallSearchSnapshot, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed starting search read tx"))?;
        let meta = read_meta_conn(&tx)?;
        if let Some((exp_inc, exp_gen)) = expected_cursor_gen
            && (meta.incarnation != exp_inc || meta.generation != exp_gen)
        {
            return Err(DomainError::new(
                ErrorCode::StaleCursor,
                "recall cursor stale; cache generation changed",
            ));
        }

        let after_rank = match after_compact {
            Some(c) => Some(resolve_cursor_rank_key(&tx, c)?),
            None => None,
        };

        let mut results: Vec<SearchCandidate> = Vec::new();
        let mut seen_keys: BTreeSet<(bool, i64)> = BTreeSet::new();
        let need = max_candidates.saturating_add(1);

        for sym in query_exact_symbols(
            &tx,
            query,
            path_prefix,
            include_calls,
            after_rank.as_ref(),
            need,
        )? {
            seen_keys.insert((sym.is_call, sym.rowid));
            results.push(SearchCandidate {
                exact_match: true,
                bm25_score: f64::NEG_INFINITY,
                symbol: sym,
            });
        }
        if let Some(fts_query) = build_escaped_fts_query(query) {
            let fts_hits = query_fts_decls(
                &tx,
                &fts_query,
                query,
                path_prefix,
                after_rank.as_ref(),
                need,
            )?;
            append_nonexact_hits(&mut results, &mut seen_keys, fts_hits);
        }
        if include_calls {
            let call_hits =
                query_nonexact_calls(&tx, query, path_prefix, after_rank.as_ref(), need)?;
            append_nonexact_hits(&mut results, &mut seen_keys, call_hits);
        }

        results.sort_by(|a, b| {
            RecallRankKey::from_candidate(a).cmp(&RecallRankKey::from_candidate(b))
        });
        let more_candidates_exist = results.len() > max_candidates;
        results.truncate(max_candidates);

        Ok(RecallSearchSnapshot {
            meta,
            candidates: results,
            more_candidates_exist,
        })
    }

    /// Single-transaction relaxed search (FR2a): `terms` ORed over `symbol_fts`, unioned with
    /// symbols of files whose `file_path_fts` matches; ranked by matched-term count desc, then
    /// bm25 asc, then path. Each side is bounded so common path parts stay cheap.
    pub fn search_relaxed_snapshot(
        &mut self,
        terms: &[String],
        max_candidates: usize,
    ) -> Result<RecallSearchSnapshot, DomainError> {
        self.search_relaxed_snapshot_with_prefix(terms, None, max_candidates)
    }

    /// Prefix-filtered variant of `search_relaxed_snapshot` (`path_prefix` ends with `/`, v1.6.2).
    pub fn search_relaxed_snapshot_with_prefix(
        &mut self,
        terms: &[String],
        path_prefix: Option<&str>,
        max_candidates: usize,
    ) -> Result<RecallSearchSnapshot, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed starting relaxed read tx"))?;
        let meta = read_meta_conn(&tx)?;
        if terms.is_empty() {
            return Ok(RecallSearchSnapshot {
                meta,
                candidates: Vec::new(),
                more_candidates_exist: false,
            });
        }
        let fts_query = relaxed_fts_query(terms);
        let cap = max_candidates.saturating_mul(16);
        let mut rows = collect_relaxed_rows(&tx, &fts_query, terms, path_prefix, cap)?;
        rows.sort_by(|a, b| {
            b.matched
                .cmp(&a.matched)
                .then_with(|| a.bm25.total_cmp(&b.bm25))
                .then_with(|| a.sym.path_key.cmp(&b.sym.path_key))
                .then_with(|| a.sym.first_line.cmp(&b.sym.first_line))
                .then_with(|| a.sym.rowid.cmp(&b.sym.rowid))
        });
        let more_candidates_exist = rows.len() > max_candidates;
        rows.truncate(max_candidates);
        let candidates = rows
            .into_iter()
            .map(|r| SearchCandidate {
                exact_match: false,
                bm25_score: r.bm25,
                symbol: r.sym,
            })
            .collect();
        Ok(RecallSearchSnapshot {
            meta,
            candidates,
            more_candidates_exist,
        })
    }
}

fn resolve_cursor_rank_key(
    conn: &Connection,
    c: CompactRecallCursorKey,
) -> Result<RecallRankKey, DomainError> {
    let sql = match c.is_call {
        0 => {
            "SELECT f.path_key FROM symbols s JOIN files f ON f.file_id = s.file_id WHERE s.rowid = ?1"
        }
        1 => {
            "SELECT f.path_key FROM call_sites cs JOIN files f ON f.file_id = cs.file_id WHERE cs.rowid = ?1"
        }
        _ => {
            return Err(DomainError::new(
                ErrorCode::StaleCursor,
                "invalid recall cursor flag",
            ));
        }
    };
    let path_key: Option<String> = conn
        .query_row(sql, params![c.rowid], |r| r.get(0))
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed resolving cursor rowid"))?;
    let Some(path_key) = path_key else {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "recall cursor anchor row no longer exists",
        ));
    };
    Ok(RecallRankKey {
        is_call: c.is_call,
        not_exact: c.not_exact,
        bm25_ord: c.bm25_ord,
        path_key,
        first_line: c.first_line,
        rowid: c.rowid,
    })
}

fn append_nonexact_hits(
    results: &mut Vec<SearchCandidate>,
    seen_keys: &mut BTreeSet<(bool, i64)>,
    hits: Vec<(CachedSymbolRow, f64)>,
) {
    for (sym, score) in hits {
        if seen_keys.insert((sym.is_call, sym.rowid)) {
            results.push(SearchCandidate {
                exact_match: false,
                bm25_score: score,
                symbol: sym,
            });
        }
    }
}

fn query_exact_symbols(
    conn: &Connection,
    query: &str,
    path_prefix: Option<&str>,
    include_calls: bool,
    after_rank: Option<&RecallRankKey>,
    need_per_tier: usize,
) -> Result<Vec<CachedSymbolRow>, DomainError> {
    let mut out = Vec::new();
    let decl_sql = "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal
         FROM symbols s JOIN files f ON f.file_id = s.file_id
         WHERE s.name = ?1
         ORDER BY f.path_key ASC, s.first_line ASC, s.rowid ASC";
    collect_exact_rows(
        conn,
        decl_sql,
        query,
        path_prefix,
        after_rank,
        need_per_tier,
        decode_joined_decl_row,
        &mut out,
    )?;
    if include_calls {
        let call_sql = "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC";
        collect_exact_rows(
            conn,
            call_sql,
            query,
            path_prefix,
            after_rank,
            need_per_tier,
            decode_joined_call_row,
            &mut out,
        )?;
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared exact-tier cursor collector for declarations and call_sites"
)]
fn collect_exact_rows(
    conn: &Connection,
    sql: &str,
    query: &str,
    path_prefix: Option<&str>,
    after_rank: Option<&RecallRankKey>,
    need: usize,
    decode: fn(&rusqlite::Row<'_>) -> rusqlite::Result<CachedSymbolRow>,
    out: &mut Vec<CachedSymbolRow>,
) -> Result<(), DomainError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "exact search prepare failed"))?;
    let mut rows = stmt
        .query(params![query])
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "exact search query failed"))?;
    let mut taken = 0usize;
    while let Some(row) = rows
        .next()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "exact row decode failed"))?
    {
        let sym = decode(row)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "exact row decode failed"))?;
        if path_prefix.is_some_and(|p| !sym.path_key.starts_with(p)) {
            continue;
        }
        let cand = SearchCandidate {
            exact_match: true,
            bm25_score: f64::NEG_INFINITY,
            symbol: sym,
        };
        if after_rank.is_some_and(|a| RecallRankKey::from_candidate(&cand) <= *a) {
            continue;
        }
        out.push(cand.symbol);
        taken += 1;
        if taken >= need {
            break;
        }
    }
    Ok(())
}

fn query_fts_decls(
    conn: &Connection,
    fts_query: &str,
    exact_name: &str,
    path_prefix: Option<&str>,
    after_rank: Option<&RecallRankKey>,
    need: usize,
) -> Result<Vec<(CachedSymbolRow, f64)>, DomainError> {
    let fts_sql = "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal,
                bm25(symbol_fts, 4.0, 2.0, 1.0) AS score
         FROM symbol_fts
         JOIN symbols s ON s.rowid = symbol_fts.rowid
         JOIN files f ON f.file_id = s.file_id
         WHERE symbol_fts MATCH ?1 AND s.name != ?2
         ORDER BY score ASC, f.path_key ASC, s.first_line ASC, s.rowid ASC";
    let mut stmt = conn
        .prepare(fts_sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "symbol FTS prepare failed"))?;
    let mut rows = stmt
        .query(params![fts_query, exact_name])
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "symbol FTS query failed"))?;
    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "FTS row decode failed"))?
    {
        let sym = decode_joined_decl_row(row)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "FTS row decode failed"))?;
        if path_prefix.is_some_and(|p| !sym.path_key.starts_with(p)) {
            continue;
        }
        let score: f64 = row
            .get(11)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "FTS score decode failed"))?;
        let cand = SearchCandidate {
            exact_match: false,
            bm25_score: score,
            symbol: sym,
        };
        if after_rank.is_some_and(|a| RecallRankKey::from_candidate(&cand) <= *a) {
            continue;
        }
        out.push((cand.symbol, score));
        if out.len() >= need {
            break;
        }
    }
    Ok(out)
}

/// Streams non-exact call-site matches driven from `files(path_key)` -> `idx_call_sites_file`
/// so SQLite avoids a full temp B-tree sort and terminates early once `need` matches are found.
/// Uses ASCII case folding to match SQLite's built-in `LOWER()` semantics consistently.
fn query_nonexact_calls(
    conn: &Connection,
    query: &str,
    path_prefix: Option<&str>,
    after_rank: Option<&RecallRankKey>,
    need: usize,
) -> Result<Vec<(CachedSymbolRow, f64)>, DomainError> {
    let terms: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let Some(first_term) = terms.first() else {
        return Ok(Vec::new());
    };
    let sql = "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
         FROM files f CROSS JOIN call_sites cs ON cs.file_id = f.file_id
         WHERE cs.name != ?1 AND INSTR(LOWER(cs.name), ?2) > 0
         ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC";
    let mut stmt = conn
        .prepare(sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "call search prepare failed"))?;
    let mut rows = stmt
        .query(params![query, first_term])
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "call search query failed"))?;
    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "call row decode failed"))?
    {
        let sym = decode_joined_call_row(row)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "call row decode failed"))?;
        if path_prefix.is_some_and(|p| !sym.path_key.starts_with(p)) {
            continue;
        }
        let lc = sym.name.to_ascii_lowercase();
        if !terms[1..].iter().all(|t| lc.contains(t.as_str())) {
            continue;
        }
        let cand = SearchCandidate {
            exact_match: false,
            bm25_score: 0.0,
            symbol: sym,
        };
        if after_rank.is_some_and(|a| RecallRankKey::from_candidate(&cand) <= *a) {
            continue;
        }
        out.push((cand.symbol, 0.0));
        if out.len() >= need {
            break;
        }
    }
    Ok(out)
}

/// One relaxed candidate with its bm25 score and count of matched query terms.
struct RelaxedRow {
    sym: CachedSymbolRow,
    bm25: f64,
    matched: usize,
}

/// Quotes each term and ORs them into one FTS5 query (terms are pre-deduped and non-empty).
fn relaxed_fts_query(terms: &[String]) -> String {
    terms
        .iter()
        .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// Collects symbol-FTS hits then file-path-union hits, deduped by rowid, each scored by the
/// number of query terms appearing (case-insensitively) in name, parts, signature or path parts.
fn collect_relaxed_rows(
    conn: &Connection,
    fts_query: &str,
    terms: &[String],
    path_prefix: Option<&str>,
    cap: usize,
) -> Result<Vec<RelaxedRow>, DomainError> {
    let cap_i64 = i64::try_from(cap).unwrap_or(i64::MAX);
    let prefix_end = path_prefix.and_then(|p| p.strip_suffix('/').map(|s| format!("{s}0")));
    let sqls = [
        "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal, s.parts, f.path_parts, bm25(symbol_fts, 4.0, 2.0, 1.0) AS score
         FROM symbol_fts
         JOIN symbols s ON s.rowid = symbol_fts.rowid
         JOIN files f ON f.file_id = s.file_id
         WHERE symbol_fts MATCH ?1 AND (?2 IS NULL OR (f.path_key >= ?2 AND f.path_key < ?3))
         ORDER BY score ASC, f.path_key ASC, s.first_line ASC, s.rowid ASC LIMIT ?4",
        "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal, s.parts, f.path_parts, bm25(file_path_fts) AS score
         FROM file_path_fts
         JOIN files f ON f.file_id = file_path_fts.rowid
         JOIN symbols s ON s.file_id = f.file_id
         WHERE file_path_fts MATCH ?1 AND (?2 IS NULL OR (f.path_key >= ?2 AND f.path_key < ?3))
         ORDER BY score ASC, f.path_key ASC, s.first_line ASC, s.rowid ASC LIMIT ?4",
    ];
    let mut seen: BTreeSet<i64> = BTreeSet::new();
    let mut out = Vec::new();
    for sql in sqls {
        let mut stmt = conn
            .prepare(sql)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed search prepare failed"))?;
        let mut rows = stmt
            .query(params![
                fts_query,
                path_prefix,
                prefix_end.as_deref(),
                cap_i64
            ])
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed search query failed"))?;
        while let Some(row) = rows
            .next()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed row decode failed"))?
        {
            let sym = decode_joined_decl_row(row)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed row decode failed"))?;
            if !seen.insert(sym.rowid) {
                continue;
            }
            let parts: String = row
                .get(11)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed parts decode failed"))?;
            let path_parts: String = row
                .get(12)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed path decode failed"))?;
            let bm25: f64 = row
                .get(13)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "relaxed score decode failed"))?;
            let matched = matched_term_count(terms, &sym, &parts, &path_parts);
            out.push(RelaxedRow { sym, bm25, matched });
        }
    }
    Ok(out)
}

/// Counts query terms contained (ASCII case-insensitive) in name, parts, signature or path parts.
fn matched_term_count(
    terms: &[String],
    sym: &CachedSymbolRow,
    parts: &str,
    path_parts: &str,
) -> usize {
    let hay = format!(
        "{} {} {} {}",
        sym.name.to_ascii_lowercase(),
        parts.to_ascii_lowercase(),
        sym.signature.to_ascii_lowercase(),
        path_parts.to_ascii_lowercase()
    );
    terms.iter().filter(|t| hay.contains(t.as_str())).count()
}
