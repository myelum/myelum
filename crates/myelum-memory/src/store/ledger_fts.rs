//! SQLite FTS5 `memory_fts` matching (rowid-only, never global BM25), unicode61 tokenization
//! with NFD combining-mark absorption and Latin diacritic folding, and snapshot-pure BM25 scoring
//! strictly over the requested snapshot's documents.

mod fold;
mod tokenizer;

pub(crate) use fold::build_hybrid_query_terms;
use std::collections::{BTreeMap, BTreeSet};
pub(crate) use tokenizer::{
    ensure_fts_tokenizer_on_open, memory_fts_uses_remove_diacritics_2,
    upgrade_memory_fts_tokenizer_in_tx,
};

use rusqlite::{Connection, params};

use crate::contract::DomainError;
use crate::core::ident::split_identifier;
use crate::store::ledger_sets::StoredMemoryRev;

/// Maximum quoted terms joined by `OR` per SQLite FTS5 `MATCH` query.
const FTS_OR_CHUNK_SIZE: usize = 64;
/// Fixed BM25 saturation and length-normalization parameters for snapshot-pure ranking.
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
/// Field and structural weights for snapshot-pure hybrid ranking.
const TITLE_TOKEN_WEIGHT: f64 = 2.0;
const TEXT_SUBWORD_WEIGHT: f64 = 0.5;
const QUERY_SUBWORD_FACTOR: f64 = 0.5;
const BONUS_EXACT_ID: f64 = 2.0;
const BONUS_EVIDENCE_SYMBOL: f64 = 1.5;
const BONUS_PATH_MATCH: f64 = 1.0;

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

/// Extracts lowercased, diacritic-folded Unicode alphanumeric tokens matching SQLite FTS5
/// `unicode61`, keeping NFD combining marks attached inside the active token.
#[must_use]
pub(crate) fn unicode61_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    fold::stream_unicode61_folded_tokens(input, |tok| tokens.push(tok.to_owned()));
    tokens
}

fn build_term_index<'a>(
    primary_terms: &'a [String],
    subword_terms: &'a [String],
) -> BTreeMap<&'a str, (usize, f64)> {
    let mut term_idx: BTreeMap<&'a str, (usize, f64)> = BTreeMap::new();
    for t in primary_terms
        .iter()
        .map(String::as_str)
        .filter(|t| !t.is_empty())
    {
        let next = term_idx.len();
        term_idx.entry(t).or_insert((next, 1.0));
    }
    for t in subword_terms
        .iter()
        .map(String::as_str)
        .filter(|t| !t.is_empty())
    {
        let next = term_idx.len();
        term_idx.entry(t).or_insert((next, QUERY_SUBWORD_FACTOR));
    }
    term_idx
}

/// Computes snapshot-pure hybrid BM25 sort keys (`rev -> key`, smaller = stronger match) strictly
/// from `candidates`, scoring `title` (weight 2), `text` (word weight 1 + camelCase subword
/// weight 0.5), plus deterministic exact-ID, `evidence.symbol`, and path/scope bonuses.
#[must_use]
pub(crate) fn snapshot_bm25_scores(
    candidates: &[StoredMemoryRev],
    primary_terms: &[String],
    subword_terms: &[String],
    raw_terms: &[String],
) -> BTreeMap<[u8; 32], u64> {
    let term_idx = build_term_index(primary_terms, subword_terms);
    if candidates.is_empty() || term_idx.is_empty() {
        return BTreeMap::new();
    }
    let primary_set: BTreeSet<&str> = primary_terms
        .iter()
        .map(String::as_str)
        .filter(|t| !t.is_empty())
        .collect();
    let match_terms: BTreeSet<&str> = primary_set
        .iter()
        .copied()
        .chain(
            subword_terms
                .iter()
                .chain(raw_terms.iter())
                .map(String::as_str)
                .filter(|t| !t.is_empty()),
        )
        .collect();
    let (per_rev, df, total_len) =
        collect_candidate_tfs(candidates, &term_idx, &primary_set, &match_terms, raw_terms);
    finalize_bm25_keys(per_rev, df, total_len, candidates.len())
}

type CandidateTf = ([u8; 32], usize, Vec<f64>, f64);

fn collect_candidate_tfs(
    candidates: &[StoredMemoryRev],
    term_idx: &BTreeMap<&str, (usize, f64)>,
    primary_set: &BTreeSet<&str>,
    match_terms: &BTreeSet<&str>,
    raw_terms: &[String],
) -> (Vec<CandidateTf>, Vec<usize>, usize) {
    let num_terms = term_idx.len();
    let mut df = vec![0usize; num_terms];
    let mut total_len = 0usize;
    let mut per_rev = Vec::with_capacity(candidates.len());
    let mut buf = String::new();
    for m in candidates {
        let mut tf = vec![0.0_f64; num_terms];
        let mut dl = 0usize;
        if let Some(title) = m.title.as_deref() {
            let t_dl = count_field_tokens_and_tf(
                title,
                TITLE_TOKEN_WEIGHT,
                TITLE_TOKEN_WEIGHT * TEXT_SUBWORD_WEIGHT,
                term_idx,
                &mut tf,
                &mut buf,
            );
            dl = dl.saturating_add(t_dl.saturating_mul(2));
        }
        dl = dl.saturating_add(count_field_tokens_and_tf(
            &m.text,
            1.0,
            TEXT_SUBWORD_WEIGHT,
            term_idx,
            &mut tf,
            &mut buf,
        ));
        total_len = total_len.saturating_add(dl);
        for (i, &count) in tf.iter().enumerate() {
            if count > 0.0 {
                df[i] += 1;
            }
        }
        let bonus = structural_bonus(m, primary_set, match_terms, raw_terms);
        per_rev.push((m.rev, dl, tf, bonus));
    }
    (per_rev, df, total_len)
}

fn finalize_bm25_keys(
    per_rev: Vec<CandidateTf>,
    df: Vec<usize>,
    total_len: usize,
    n_docs: usize,
) -> BTreeMap<[u8; 32], u64> {
    let n_f = n_docs as f64;
    let avgdl = if total_len == 0 {
        1.0
    } else {
        total_len as f64 / n_f
    };
    let idf: Vec<f64> = df
        .into_iter()
        .map(|d| {
            let d_f = d as f64;
            ((n_f - d_f + 0.5) / (d_f + 0.5) + 1.0).ln()
        })
        .collect();
    let mut out = BTreeMap::new();
    for (rev, dl, tf, bonus) in per_rev {
        let dl_norm = BM25_K1 * (1.0 - BM25_B + BM25_B * (dl as f64 / avgdl));
        let mut score = bonus;
        for (i, count) in tf.into_iter().enumerate() {
            if count > 0.0 {
                score += idf[i] * (count * (BM25_K1 + 1.0)) / (count + dl_norm);
            }
        }
        out.entry(rev).or_insert_with(|| bm25_sort_key(-score));
    }
    out
}

fn count_field_tokens_and_tf(
    text: &str,
    word_weight: f64,
    subword_weight: f64,
    term_idx: &BTreeMap<&str, (usize, f64)>,
    tf_out: &mut [f64],
    buf: &mut String,
) -> usize {
    let mut dl = 0usize;
    fold::stream_unicode61_folded_tokens_with_buf(text, buf, |tok| {
        dl += 1;
        if let Some(&(idx, q_w)) = term_idx.get(tok) {
            tf_out[idx] += word_weight * q_w;
        }
    });
    if subword_weight > 0.0 {
        fold::stream_unicode61_raw_tokens(text, |raw| {
            add_subword_tfs(raw, subword_weight, term_idx, tf_out);
        });
    }
    dl
}

fn add_subword_tfs(
    raw: &str,
    subword_weight: f64,
    term_idx: &BTreeMap<&str, (usize, f64)>,
    tf_out: &mut [f64],
) {
    let parts = split_identifier(raw);
    if parts.len() <= 1 {
        return;
    }
    for part in parts {
        let folded = fold::fold_fragment(&part);
        if let Some(&(idx, q_w)) = term_idx.get(folded.as_str()) {
            tf_out[idx] += subword_weight * q_w;
        }
    }
}

fn structural_bonus(
    m: &StoredMemoryRev,
    primary_set: &BTreeSet<&str>,
    match_terms: &BTreeSet<&str>,
    raw_terms: &[String],
) -> f64 {
    let mut bonus = 0.0_f64;
    let id_lower = m.id.to_lowercase();
    if raw_terms.iter().any(|r| r == &id_lower) || primary_set.contains(id_lower.as_str()) {
        bonus += BONUS_EXACT_ID;
    }
    let sym_hit = m
        .evidence
        .iter()
        .chain(m.extra_evidence.iter())
        .filter_map(|e| e.symbol.as_deref())
        .any(|sym| {
            let lower = sym.to_lowercase();
            let folded = fold::fold_fragment(sym);
            raw_terms.iter().any(|r| r == &lower)
                || primary_set.contains(folded.as_str())
                || split_identifier(sym)
                    .iter()
                    .any(|p| primary_set.contains(fold::fold_fragment(p).as_str()))
        });
    if sym_hit {
        bonus += BONUS_EVIDENCE_SYMBOL;
    }
    let path_hit = m
        .evidence
        .iter()
        .chain(m.extra_evidence.iter())
        .map(|e| e.path.as_str())
        .chain(m.scope_paths.iter().map(String::as_str))
        .any(|p| path_matches_terms(p, primary_set, match_terms, raw_terms));
    if path_hit {
        bonus += BONUS_PATH_MATCH;
    }
    bonus
}

fn path_matches_terms(
    path: &str,
    primary_set: &BTreeSet<&str>,
    match_terms: &BTreeSet<&str>,
    raw_terms: &[String],
) -> bool {
    let lower = path.to_lowercase();
    if raw_terms.iter().any(|r| r == &lower) {
        return true;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if raw_terms.iter().any(|r| r == base) {
        return true;
    }
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    if primary_set.contains(stem) || raw_terms.iter().any(|r| r == stem) {
        return true;
    }
    split_identifier(base).iter().any(|part| {
        let folded = fold::fold_fragment(part);
        folded.len() >= 3 && match_terms.contains(folded.as_str())
    })
}

pub(crate) fn query_memory_fts_phrase_ids(
    conn: &Connection,
    tokens: &[String],
    raw_lower_tokens: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    if tokens.is_empty() {
        return Ok(BTreeSet::new());
    }
    let phrase_expr = format!("\"{}\"", tokens.join(" ").replace('"', "\"\""));
    let mut ids = memory_fts_ids(conn, &phrase_expr)?;
    if !raw_lower_tokens.is_empty()
        && raw_lower_tokens != tokens
        && !memory_fts_uses_remove_diacritics_2(conn)?
    {
        let raw_expr = format!("\"{}\"", raw_lower_tokens.join(" ").replace('"', "\"\""));
        ids.extend(memory_fts_ids(conn, &raw_expr)?);
    }
    Ok(ids)
}

/// Matches literal folded query tokens ANDed together, upgrading any compound camelCase/PascalCase
/// token into `("joined" OR ("part1" "part2"))` so code identifiers match split memories on page 1.
pub(crate) fn query_memory_fts_hybrid_ids(
    conn: &Connection,
    tokens: &[String],
    raw_lower_tokens: &[String],
    groups: &[(String, Vec<String>)],
) -> Result<BTreeSet<i64>, DomainError> {
    if tokens.is_empty() {
        return Ok(BTreeSet::new());
    }
    let legacy_rd1 = !memory_fts_uses_remove_diacritics_2(conn)?;
    let fts_expr: String = tokens
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let raw_alt = legacy_rd1
                .then(|| raw_lower_tokens.get(idx))
                .flatten()
                .filter(|r| r.as_str() != t.as_str());
            let base = match raw_alt {
                Some(raw) => format!("({} OR {})", fts_quote(t), fts_quote(raw)),
                None => fts_quote(t),
            };
            match groups
                .iter()
                .find(|(joined, parts)| joined == t && parts.len() > 1)
            {
                Some((_, parts)) => {
                    let inner = parts
                        .iter()
                        .map(|p| fts_quote(p))
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("({base} OR ({inner}))")
                }
                None => base,
            }
        })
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
