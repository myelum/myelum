//! SQLite FTS5 `memory_fts` matching (rowid-only, never global BM25), unicode61 tokenization,
//! and snapshot-pure BM25 scoring strictly over the requested snapshot's documents.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};

use crate::contract::DomainError;
use crate::store::ledger_sets::StoredMemoryRev;

/// Maximum quoted terms joined by `OR` per SQLite FTS5 `MATCH` query.
const FTS_OR_CHUNK_SIZE: usize = 64;
/// Fixed BM25 saturation and length-normalization parameters for snapshot-pure ranking.
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;

/// Order-preserving IEEE-754 `f64 -> u64` key: lower (more negative) scores map to smaller
/// `u64` values so stronger matches sort first.
#[must_use]
pub(crate) fn bm25_sort_key(score: f64) -> u64 {
    let norm = if !score.is_finite() {
        f64::MAX
    } else if score == 0.0 {
        0.0
    } else {
        score
    };
    let bits = norm.to_bits();
    if bits & (1u64 << 63) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    }
}

/// Extracts lowercased Unicode alphanumeric tokens matching SQLite FTS5 `unicode61`.
#[must_use]
pub(crate) fn unicode61_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Computes snapshot-pure BM25 sort keys (`text_id -> key`, smaller = stronger match) strictly
/// from `candidates` and `terms` so scores for a fixed snapshot never drift after later commits.
#[must_use]
pub(crate) fn snapshot_bm25_scores(
    candidates: &[StoredMemoryRev],
    terms: &[String],
) -> BTreeMap<i64, u64> {
    let unique_terms: BTreeSet<&str> = terms
        .iter()
        .map(String::as_str)
        .filter(|t| !t.is_empty())
        .collect();
    if candidates.is_empty() || unique_terms.is_empty() {
        return BTreeMap::new();
    }
    let term_idx: BTreeMap<&str, usize> = unique_terms
        .into_iter()
        .enumerate()
        .map(|(i, t)| (t, i))
        .collect();
    let num_terms = term_idx.len();
    let mut df = vec![0usize; num_terms];
    let mut total_len = 0usize;
    let mut per_text: BTreeMap<i64, (usize, Vec<u32>)> = BTreeMap::new();
    let mut buf = String::new();

    for m in candidates {
        let mut tf = vec![0u32; num_terms];
        let dl = count_doc_tokens_and_tf(&m.text, &term_idx, &mut tf, &mut buf);
        total_len = total_len.saturating_add(dl);
        for (i, &count) in tf.iter().enumerate() {
            if count > 0 {
                df[i] += 1;
            }
        }
        per_text.entry(m.text_id).or_insert((dl, tf));
    }

    if total_len == 0 {
        return BTreeMap::new();
    }
    let n_f = candidates.len() as f64;
    let avgdl = total_len as f64 / n_f;
    let idf: Vec<f64> = df
        .into_iter()
        .map(|d| {
            let d_f = d as f64;
            ((n_f - d_f + 0.5) / (d_f + 0.5) + 1.0).ln()
        })
        .collect();

    per_text
        .into_iter()
        .map(|(text_id, (dl, tf))| {
            let dl_norm = BM25_K1 * (1.0 - BM25_B + BM25_B * (dl as f64 / avgdl));
            let mut score = 0.0_f64;
            for (i, count) in tf.into_iter().enumerate() {
                if count > 0 {
                    let tf_f = f64::from(count);
                    score += idf[i] * (tf_f * (BM25_K1 + 1.0)) / (tf_f + dl_norm);
                }
            }
            (text_id, bm25_sort_key(-score))
        })
        .collect()
}

fn count_doc_tokens_and_tf(
    text: &str,
    term_idx: &BTreeMap<&str, usize>,
    tf_out: &mut [u32],
    buf: &mut String,
) -> usize {
    buf.clear();
    let mut dl = 0usize;
    let flush = |cur: &mut String, dl: &mut usize, tf: &mut [u32]| {
        if !cur.is_empty() {
            *dl += 1;
            if let Some(&idx) = term_idx.get(cur.as_str()) {
                tf[idx] = tf[idx].saturating_add(1);
            }
            cur.clear();
        }
    };
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                buf.push(lc);
            }
        } else {
            flush(buf, &mut dl, tf_out);
        }
    }
    flush(buf, &mut dl, tf_out);
    dl
}

pub(crate) fn query_memory_fts_phrase_ids(
    conn: &Connection,
    tokens: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    if tokens.is_empty() {
        return Ok(BTreeSet::new());
    }
    let phrase_expr = format!("\"{}\"", tokens.join(" ").replace('"', "\"\""));
    memory_fts_ids(conn, &phrase_expr)
}

pub(crate) fn query_memory_fts_ids(
    conn: &Connection,
    tokens: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    if tokens.is_empty() {
        return Ok(BTreeSet::new());
    }
    let fts_expr: String = tokens
        .iter()
        .map(|t| fts_quote(t))
        .collect::<Vec<_>>()
        .join(" ");
    memory_fts_ids(conn, &fts_expr)
}

/// ORs quoted terms in bounded chunks into `memory_fts`, returning all matching `text_id` rowids.
pub(crate) fn query_memory_fts_relaxed_ids(
    conn: &Connection,
    terms: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    if terms.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut ids = BTreeSet::new();
    for chunk in terms.chunks(FTS_OR_CHUNK_SIZE) {
        let fts_expr: String = chunk
            .iter()
            .map(|t| fts_quote(t))
            .collect::<Vec<_>>()
            .join(" OR ");
        ids.extend(memory_fts_ids(conn, &fts_expr)?);
    }
    Ok(ids)
}

fn fts_quote(term: &str) -> String {
    format!("\"{}\"", term.replace('"', "\"\""))
}

fn memory_fts_ids(conn: &Connection, fts_expr: &str) -> Result<BTreeSet<i64>, DomainError> {
    let mut stmt = conn
        .prepare_cached("SELECT rowid FROM memory_fts WHERE memory_fts MATCH ?1")
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "memory_fts prepare failed"))?;
    let rows = stmt
        .query_map(params![fts_expr], |r| r.get::<_, i64>(0))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "memory_fts query failed"))?;
    let mut ids = BTreeSet::new();
    for row in rows {
        ids.insert(row.map_err(|e| crate::store::map_sqlite_read_err(&e, "fts rowid decode"))?);
    }
    Ok(ids)
}
