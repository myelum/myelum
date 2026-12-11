//! Pure-integer zero-ML offline boot-packet ranker (`BM25 + subword + structural`).
//!
//! Deterministic, zero floats, zero external dependencies, `#![forbid(unsafe_code)]`.
//! Implements the validated B2 scoring core (`bm25_full + bm25_sub / 2 + struct_total`)
//! in Q10 fixed-point (`1024 == 1.0`) with packet-local IDF and exact integer tie-breaking.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::envelope::has_project_scoped_tags;
use crate::offline_extract::{
    MAX_SCAN_BYTES, StructInfo, clip_utf8_prefix, contains_exact_id, extract_struct_info,
    extract_tags, parse_heat_milli, tokenize_subwords, tokenize_words,
};

/// Model label emitted in `RerankStats::model` for the deterministic offline ranker.
pub const OFFLINE_RANKER_MODEL: &str = "offline-bm25-struct";

/// Fixed-point Q10 scale (`1024 == 1.0`).
pub const Q10: i32 = 1024;

const Q10_I64: i64 = 1024;
const MAX_BM25_Q10: i64 = 16 * Q10_I64;
const BM25_K1_Q10: u128 = 1229; // round(1.2 * 1024)
const BM25_K1_PLUS_1_Q10: i64 = 2253; // round(2.2 * 1024)
const LN2_Q20: u64 = 726_817; // round(ln(2) * 2^20)

/// `round(ln(1 + i / 32) * 65536)` for `i in 0..=32` (max Q10 error <= 1 LSB).
const LN_TABLE_Q16: [u32; 33] = [
    0, 2017, 3973, 5873, 7719, 9515, 11262, 12965, 14624, 16242, 17821, 19364, 20870, 22343, 23783,
    25193, 26573, 27924, 29248, 30546, 31818, 33067, 34292, 35494, 36675, 37835, 38975, 40095,
    41196, 42280, 43345, 44394, 45426,
];

/// Pure-integer relevance score and tie-break metadata for one candidate memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineCandidateScore {
    /// Original index inside the non-protected `candidates` slice.
    pub index: usize,
    /// Composite B2 score in Q10 fixed-point (`bm25_full_q10 + bm25_sub_q10 / 2 + struct_q10`).
    pub score_q10: i32,
    /// Packet-local word-level BM25 score in Q10.
    pub bm25_full_q10: i32,
    /// Packet-local subword-level BM25 score in Q10.
    pub bm25_sub_q10: i32,
    /// Structural overlap bonus (ID, path, basename, dir, symbol, tag) in Q10.
    pub struct_q10: i32,
    /// Candidate heat scaled by 1000 as an exact signed integer for deterministic tie-breaking.
    pub heat_milli: i64,
}

struct QueryFeatures {
    words: HashSet<String>,
    subs: HashSet<String>,
    info: StructInfo,
}

struct ParsedCandidate {
    id: String,
    word_tf: HashMap<String, u32>,
    word_len: usize,
    sub_tf: HashMap<String, u32>,
    sub_len: usize,
    info: StructInfo,
    tags: HashSet<String>,
    heat_milli: i64,
}

struct PacketCorpus {
    n_docs: usize,
    total_len: usize,
    idf_q10: HashMap<String, i64>,
}

struct CorpusStats {
    words: PacketCorpus,
    subs: PacketCorpus,
}

/// Deterministically score and rank non-protected candidate memories in pure integer Q10.
///
/// Order is strictly `(score_q10 desc, heat_milli desc, index asc)`.
#[must_use]
pub fn rank_candidates(task: &str, candidates: &[Value]) -> Vec<OfflineCandidateScore> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let bounded_task = clip_utf8_prefix(task, MAX_SCAN_BYTES);
    let query = parse_query(bounded_task);
    let parsed: Vec<ParsedCandidate> = candidates.iter().map(parse_candidate).collect();
    let corpus = CorpusStats {
        words: build_corpus(
            parsed.iter().map(|c| (&c.word_tf, c.word_len)),
            parsed.len(),
        ),
        subs: build_corpus(parsed.iter().map(|c| (&c.sub_tf, c.sub_len)), parsed.len()),
    };

    let mut ranked: Vec<OfflineCandidateScore> = parsed
        .iter()
        .enumerate()
        .map(|(index, doc)| score_candidate(bounded_task, &query, (index, doc), &corpus))
        .collect();

    ranked.sort_by(|a, b| {
        b.score_q10
            .cmp(&a.score_q10)
            .then_with(|| b.heat_milli.cmp(&a.heat_milli))
            .then_with(|| a.index.cmp(&b.index))
    });
    ranked
}

/// `(index, score)` pair for offline reranking output.
pub(crate) type ScoredIndex = (usize, f64);

/// Splits ranked offline candidates into `(kept, dropped)` `(index, score)` pairs,
/// filtering out zero-score project-scoped items when at least one candidate matched.
#[must_use]
pub(crate) fn partition_offline_ranked(
    ranked: &[OfflineCandidateScore],
    candidates: &[Value],
    top_k: usize,
) -> (Vec<ScoredIndex>, Vec<ScoredIndex>) {
    let has_match = ranked.iter().any(|r| r.score_q10 > 0);
    let (mut kept, mut dropped) = (Vec::new(), Vec::new());
    for r in ranked {
        let pair = (r.index, f64::from(r.score_q10) / f64::from(Q10));
        let mismatch =
            has_match && r.score_q10 == 0 && has_project_scoped_tags(&candidates[r.index]);
        if !mismatch && kept.len() < top_k {
            kept.push(pair);
        } else {
            dropped.push(pair);
        }
    }
    (kept, dropped)
}

fn parse_query(task: &str) -> QueryFeatures {
    let words: HashSet<String> = tokenize_words(task).into_iter().collect();
    let subs: HashSet<String> = tokenize_subwords(task).into_iter().collect();
    let info = extract_struct_info(task, None);
    QueryFeatures { words, subs, info }
}

fn parse_candidate(item: &Value) -> ParsedCandidate {
    let id = item
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let title = clip_utf8_prefix(
        item.get("title").and_then(Value::as_str).unwrap_or(""),
        MAX_SCAN_BYTES,
    );
    let text = clip_utf8_prefix(
        item.get("text").and_then(Value::as_str).unwrap_or(""),
        MAX_SCAN_BYTES,
    );
    let mut full = String::with_capacity(title.len() + text.len() + 1);
    full.push_str(title);
    full.push('\n');
    full.push_str(text);

    let words = tokenize_words(&full);
    let word_len = words.len();
    let word_tf = count_terms(words);
    let subs = tokenize_subwords(&full);
    let sub_len = subs.len();
    let sub_tf = count_terms(subs);
    let info = extract_struct_info(&full, Some(item));
    let tags = extract_tags(item, text);
    let heat_milli = parse_heat_milli(item);

    ParsedCandidate {
        id,
        word_tf,
        word_len,
        sub_tf,
        sub_len,
        info,
        tags,
        heat_milli,
    }
}

fn count_terms(terms: Vec<String>) -> HashMap<String, u32> {
    let mut tf = HashMap::with_capacity(terms.len());
    for tok in terms {
        *tf.entry(tok).or_insert(0) += 1;
    }
    tf
}

fn build_corpus<'a>(
    docs: impl Iterator<Item = (&'a HashMap<String, u32>, usize)>,
    n_docs: usize,
) -> PacketCorpus {
    let mut df: HashMap<&'a str, usize> = HashMap::new();
    let mut total_len = 0usize;
    for (tf, len) in docs {
        total_len = total_len.saturating_add(len);
        for term in tf.keys() {
            *df.entry(term.as_str()).or_insert(0) += 1;
        }
    }
    let idf_q10 = df
        .into_iter()
        .map(|(term, count)| (term.to_owned(), idf_q10(n_docs, count)))
        .collect();
    PacketCorpus {
        n_docs,
        total_len,
        idf_q10,
    }
}

fn score_candidate(
    task: &str,
    query: &QueryFeatures,
    (index, doc): (usize, &ParsedCandidate),
    corpus: &CorpusStats,
) -> OfflineCandidateScore {
    let bm25_full_q10 = bm25_q10(&query.words, &doc.word_tf, doc.word_len, &corpus.words);
    let bm25_sub_q10 = bm25_q10(&query.subs, &doc.sub_tf, doc.sub_len, &corpus.subs);

    let exact_id = if contains_exact_id(task, &doc.id) {
        Q10
    } else {
        0
    };
    let path_hits = intersection_count(&query.info.paths, &doc.info.paths);
    let base_hits = intersection_count(&query.info.basenames, &doc.info.basenames);
    let dir_hits = intersection_count(&query.info.dirs, &doc.info.dirs);
    let sym_hits = intersection_count(&query.info.syms, &doc.info.syms);
    let tag_hits = doc
        .tags
        .iter()
        .filter(|t| query.words.contains(*t) || query.subs.contains(*t))
        .count();

    let struct_q10 = exact_id
        .saturating_mul(2)
        .saturating_add(slog1p_q10(path_hits).saturating_mul(2))
        .saturating_add(slog1p_q10(base_hits))
        .saturating_add(slog1p_q10(dir_hits))
        .saturating_add(slog1p_q10(sym_hits))
        .saturating_add(slog1p_q10(tag_hits));

    let score_q10 = bm25_full_q10
        .saturating_add(bm25_sub_q10 / 2)
        .saturating_add(struct_q10);

    OfflineCandidateScore {
        index,
        score_q10,
        bm25_full_q10,
        bm25_sub_q10,
        struct_q10,
        heat_milli: doc.heat_milli,
    }
}

fn bm25_q10(
    q_tokens: &HashSet<String>,
    tf: &HashMap<String, u32>,
    doc_len: usize,
    corpus: &PacketCorpus,
) -> i32 {
    if q_tokens.is_empty() || doc_len == 0 || corpus.n_docs == 0 {
        return 0;
    }
    let n_docs = corpus.n_docs as u128;
    let denom = (corpus.total_len.max(corpus.n_docs)) as u128;
    let dl = doc_len as u128;
    let norm_u128 = ((denom + 3 * dl * n_docs) * BM25_K1_Q10 + 2 * denom) / (4 * denom);
    let norm_q10 = i64::try_from(norm_u128).unwrap_or(i64::MAX / 2);

    let mut total: i64 = 0;
    for qt in q_tokens {
        let Some(&freq) = tf.get(qt) else {
            continue;
        };
        if freq == 0 {
            continue;
        }
        let idf = corpus.idf_q10.get(qt).copied().unwrap_or(Q10_I64);
        let f = i64::from(freq);
        let num = f.saturating_mul(BM25_K1_PLUS_1_Q10);
        let den = f.saturating_mul(Q10_I64).saturating_add(norm_q10).max(1);
        total = total.saturating_add(idf.saturating_mul(num) / den);
    }
    total.min(MAX_BM25_Q10) as i32
}

fn intersection_count(a: &HashSet<String>, b: &HashSet<String>) -> usize {
    if a.len() <= b.len() {
        a.iter().filter(|x| b.contains(*x)).count()
    } else {
        b.iter().filter(|x| a.contains(*x)).count()
    }
}

fn ln_q16(v: u64) -> u64 {
    if v <= 1 {
        return 0;
    }
    let k = 63 - v.leading_zeros();
    let frac = if k >= 16 {
        (v >> (k - 16)) & 0xFFFF
    } else {
        (v << (16 - k)) & 0xFFFF
    };
    let idx = (frac >> 11) as usize;
    let rem = frac & 0x7FF;
    let base = u64::from(LN_TABLE_Q16[idx]);
    let span = u64::from(LN_TABLE_Q16[idx + 1] - LN_TABLE_Q16[idx]);
    let interp = base + ((span * rem + 1024) >> 11);
    ((u64::from(k) * LN2_Q20 + 8) >> 4) + interp
}

fn slog1p_q10(n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    let val = (ln_q16((n as u64).saturating_add(1)) + 32) >> 6;
    i32::try_from(val).unwrap_or(i32::MAX)
}

fn idf_q10(n_docs: usize, df: usize) -> i64 {
    let num = (n_docs as u64).saturating_mul(2).saturating_add(2);
    let den = (df as u64).saturating_mul(2).saturating_add(1);
    let diff = ln_q16(num).saturating_sub(ln_q16(den));
    let rounded = (diff + 32) >> 6;
    i64::try_from(rounded.max(1)).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::offline_extract::STOPWORDS;

    use super::*;

    #[test]
    fn stopwords_slice_is_strictly_sorted_and_lowercase() {
        for pair in STOPWORDS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "STOPWORDS must be strictly sorted: {} >= {}",
                pair[0],
                pair[1]
            );
            assert_eq!(pair[0], pair[0].to_ascii_lowercase());
        }
    }

    #[test]
    fn integer_log_and_idf_match_reference_q10_values() {
        assert_eq!(slog1p_q10(0), 0);
        assert_eq!(slog1p_q10(1), 710);
        assert_eq!(slog1p_q10(2), 1125);
        assert_eq!(slog1p_q10(3), 1420);
        assert_eq!(slog1p_q10(4), 1648);
        assert_eq!(slog1p_q10(9), 2358);
        for n in 1..200 {
            assert!(slog1p_q10(n) >= slog1p_q10(n - 1));
        }

        let rare = idf_q10(24, 1);
        let mid = idf_q10(24, 6);
        let common = idf_q10(24, 24);
        assert!(rare > mid && mid > common && common >= 1);
        assert!((rare - 2880).abs() <= 2, "rare idf={rare}");
    }

    #[test]
    fn word_and_subword_tokenizers_handle_camel_snake_acronyms_and_utf8() {
        let words = tokenize_words("Fix the SQLite WAL in `crates/myelum-reflex/src/rerank.rs`!");
        assert!(words.contains(&"fix".to_owned()));
        assert!(words.contains(&"sqlite".to_owned()));
        assert!(words.contains(&"wal".to_owned()));
        assert!(words.contains(&"crates/myelum-reflex/src/rerank.rs".to_owned()));
        assert!(!words.contains(&"the".to_owned()));

        let subs = tokenize_subwords("HTTPServer SidecarKeeper lease_ttl_check UTF8 v4");
        assert!(subs.contains(&"http".to_owned()));
        assert!(subs.contains(&"server".to_owned()));
        assert!(subs.contains(&"sidecar".to_owned()));
        assert!(subs.contains(&"keeper".to_owned()));
        assert!(subs.contains(&"lease".to_owned()));
        assert!(subs.contains(&"ttl".to_owned()));
        assert!(subs.contains(&"utf".to_owned()));
        assert!(!subs.contains(&"check".to_owned()));

        let utf8_words = tokenize_words("Verifica rerank_engram pentru fisierul src/rerank.rs");
        assert!(utf8_words.contains(&"rerank_engram".to_owned()));
        assert!(utf8_words.contains(&"src/rerank.rs".to_owned()));
    }

    #[test]
    fn struct_extractor_captures_paths_dirs_basenames_symbols_tags_and_exact_ids() {
        let item = json!({
            "id": "DEC-23cdd624",
            "path": "./crates/myelum-reflex/src/rerank.rs",
            "evidence_symbol": "select_and_pack_rerank",
            "tags": ["Rerank", " Offline "],
            "text": "Keep SidecarKeeper aligned with docs/ARCHITECTURE.md.\n[tags: sqlite, WAL]"
        });
        let text = item["text"].as_str().unwrap_or("");
        let info = extract_struct_info(text, Some(&item));
        assert!(info.paths.contains("crates/myelum-reflex/src/rerank.rs"));
        assert!(info.paths.contains("docs/architecture.md"));
        assert!(info.basenames.contains("rerank.rs"));
        assert!(info.basenames.contains("architecture.md"));
        assert!(info.dirs.contains("crates/myelum-reflex"));
        assert!(info.syms.contains("sidecarkeeper"));
        assert!(info.syms.contains("select_and_pack_rerank"));

        let tags = extract_tags(&item, text);
        assert!(tags.contains("rerank"));
        assert!(tags.contains("offline"));
        assert!(tags.contains("sqlite"));
        assert!(tags.contains("wal"));

        assert!(contains_exact_id(
            "Follow up on DEC-23cdd624 now",
            "DEC-23cdd624"
        ));
        assert!(!contains_exact_id(
            "Follow up on DEC-23cdd6240",
            "DEC-23cdd624"
        ));
        assert!(!contains_exact_id("Fix WAL locking", "DEC-web-1"));
        assert!(!contains_exact_id("Fix a bug", "a"));
    }

    #[test]
    fn parse_heat_milli_handles_int_decimal_negative_and_missing() {
        let half: Value = serde_json::from_str(r#"{"heat": 850.5}"#).expect("json");
        let quarter: Value = serde_json::from_str(r#"{"heat": 850.25}"#).expect("json");
        assert_eq!(parse_heat_milli(&json!({"heat": 850})), 850_000);
        assert_eq!(parse_heat_milli(&half), 850_500);
        assert_eq!(parse_heat_milli(&quarter), 850_250);
        assert_eq!(parse_heat_milli(&json!({"heat": -5})), -5_000);
        assert_eq!(parse_heat_milli(&json!({})), 0);
        assert_eq!(parse_heat_milli(&json!({"heat": "bad"})), 0);
    }

    #[test]
    fn rank_candidates_promotes_path_symbol_tag_and_id_hits_over_high_heat_noise() {
        let cands = vec![
            json!({
                "id": "DEC-ui",
                "heat": 990,
                "title": "Landing page hero gradient",
                "text": "Update Tailwind colors and button radius on marketing page."
            }),
            json!({
                "id": "DEC-path",
                "heat": 400,
                "path": "crates/myelum-reflex/src/rerank.rs",
                "title": "Offline fallback ranker contract",
                "text": "Wire offline_rank into rerank_engram while keeping WorkflowOptions intact.\n[tags: reflex, offline]"
            }),
            json!({
                "id": "DEC-id-hit",
                "heat": 100,
                "title": "Short note",
                "text": "Minimal body without lexical overlap."
            }),
        ];

        let ranked_path = rank_candidates(
            "Upgrade offline rerank_engram in crates/myelum-reflex/src/rerank.rs with reflex tags",
            &cands,
        );
        assert_eq!(ranked_path[0].index, 1);
        assert!(ranked_path[0].bm25_full_q10 > 0);
        assert!(ranked_path[0].struct_q10 > 0);
        assert_eq!(ranked_path[1].index, 0);
        assert_eq!(ranked_path[1].score_q10, 0);
        assert_eq!(ranked_path[2].index, 2);

        let ranked_id = rank_candidates("Revisit DEC-id-hit before release", &cands);
        assert_eq!(ranked_id[0].index, 2);
        assert_eq!(ranked_id[0].struct_q10, 2 * Q10);
    }

    #[test]
    fn rank_candidates_tie_breaks_by_score_heat_then_original_index_deterministically() {
        let cands = vec![
            json!({"id": "M-0", "heat": 500, "text": "alpha beta"}),
            json!({"id": "M-1", "heat": 800, "text": "gamma delta"}),
            json!({"id": "M-2", "heat": 800, "text": "epsilon zeta"}),
            json!({"id": "M-3", "heat": 300, "text": "eta theta"}),
        ];
        let first = rank_candidates("unrelated query xyz", &cands);
        let second = rank_candidates("unrelated query xyz", &cands);
        assert_eq!(first, second);
        let order: Vec<usize> = first.iter().map(|r| r.index).collect();
        assert_eq!(order, vec![1, 2, 0, 3]);
        assert!(first.iter().all(|r| r.score_q10 == 0));
    }

    #[test]
    fn rank_candidates_handles_empty_and_huge_inputs_safely() {
        assert!(rank_candidates("fix bug", &[]).is_empty());
        let huge = "wal_lock ".repeat(20_000);
        let cands = vec![json!({"id": "M-huge", "heat": 500, "text": huge})];
        let ranked = rank_candidates("wal_lock", &cands);
        assert_eq!(ranked.len(), 1);
        assert!(ranked[0].score_q10 > 0);
    }
}
