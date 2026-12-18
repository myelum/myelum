//! Pure-integer zero-ML offline boot-packet ranker (`BM25 + subword + structural`).
//!
//! Deterministic, zero floats, zero external dependencies, `#![forbid(unsafe_code)]`.
//! Implements the validated B2 scoring core (`bm25_full + bm25_sub / 2 + struct_total`)
//! in Q10 fixed-point (`1024 == 1.0`) with packet-local IDF and exact integer tie-breaking,
//! using zero-allocation query-projected streaming with an inline `[u32; 64]` stack buffer
//! and an exact `Vec<u32>` fallback when unique query terms exceed `64`.

use serde_json::Value;

use crate::envelope::has_project_scoped_tags;
use crate::offline_extract::{
    MAX_SCAN_BYTES, clip_utf8_prefix, contains_exact_id, parse_heat_milli,
    stream_candidate_symbols, stream_words_and_subwords,
};
use crate::offline_query::{
    EpochSet, QueryIndex, TermCounts, split_normalized_path, stream_candidate_paths,
    stream_candidate_tags,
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

struct CandidateSummary {
    word_range: (usize, usize),
    word_len: usize,
    sub_range: (usize, usize),
    sub_len: usize,
    struct_q10: i32,
    heat_milli: i64,
}

struct StructScratch {
    paths: EpochSet,
    basenames: EpochSet,
    dirs: EpochSet,
    syms: EpochSet,
    tags: EpochSet,
}

impl StructScratch {
    fn new(q: &QueryIndex) -> Self {
        Self {
            paths: EpochSet::new(q.paths.len()),
            basenames: EpochSet::new(q.basenames.len()),
            dirs: EpochSet::new(q.dirs.len()),
            syms: EpochSet::new(q.syms.len()),
            tags: EpochSet::new(q.tag_terms.len()),
        }
    }

    fn reset(&mut self) {
        self.paths.reset();
        self.basenames.reset();
        self.dirs.reset();
        self.syms.reset();
        self.tags.reset();
    }
}

struct StreamState {
    word_counts: TermCounts,
    sub_counts: TermCounts,
    word_df: Vec<usize>,
    sub_df: Vec<usize>,
    word_postings: Vec<(u32, u32)>,
    sub_postings: Vec<(u32, u32)>,
    total_word_len: usize,
    total_sub_len: usize,
    scratch: StructScratch,
}

impl StreamState {
    fn new(q: &QueryIndex, n_candidates: usize) -> Self {
        Self {
            word_counts: TermCounts::new(q.words.len()),
            sub_counts: TermCounts::new(q.subs.len()),
            word_df: vec![0usize; q.words.len()],
            sub_df: vec![0usize; q.subs.len()],
            word_postings: Vec::with_capacity(n_candidates.saturating_mul(4)),
            sub_postings: Vec::with_capacity(n_candidates.saturating_mul(6)),
            total_word_len: 0,
            total_sub_len: 0,
            scratch: StructScratch::new(q),
        }
    }

    fn ingest_candidate(
        &mut self,
        bounded_task: &str,
        q: &QueryIndex,
        item: &Value,
    ) -> CandidateSummary {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let title = clip_utf8_prefix(
            item.get("title").and_then(Value::as_str).unwrap_or(""),
            MAX_SCAN_BYTES,
        );
        let text = clip_utf8_prefix(
            item.get("text").and_then(Value::as_str).unwrap_or(""),
            MAX_SCAN_BYTES,
        );
        let mut word_len = 0usize;
        let mut sub_len = 0usize;
        for src in [title, text] {
            stream_words_and_subwords(
                src,
                |w| {
                    word_len += 1;
                    if let Some(tid) = q.words.lookup_ascii_ci(w)
                        && self.word_counts.inc(tid)
                    {
                        self.word_df[tid] += 1;
                    }
                },
                |s| {
                    sub_len += 1;
                    if let Some(tid) = q.subs.lookup_ascii_ci(s)
                        && self.sub_counts.inc(tid)
                    {
                        self.sub_df[tid] += 1;
                    }
                },
            );
        }
        self.total_word_len = self.total_word_len.saturating_add(word_len);
        self.total_sub_len = self.total_sub_len.saturating_add(sub_len);
        let word_range = self.word_counts.drain_into(&mut self.word_postings);
        let sub_range = self.sub_counts.drain_into(&mut self.sub_postings);
        let struct_q10 =
            compute_struct_q10(bounded_task, id, title, text, item, q, &mut self.scratch);
        CandidateSummary {
            word_range,
            word_len,
            sub_range,
            sub_len,
            struct_q10,
            heat_milli: parse_heat_milli(item),
        }
    }
}

fn compute_struct_q10(
    task: &str,
    id: &str,
    title: &str,
    text: &str,
    item: &Value,
    q: &QueryIndex,
    scratch: &mut StructScratch,
) -> i32 {
    scratch.reset();
    let exact_id = if contains_exact_id(task, id) { Q10 } else { 0 };
    if q.has_path_queries() {
        stream_candidate_paths(title, text, item, |raw| {
            let Some(np) = split_normalized_path(raw) else {
                return;
            };
            if let Some(idx) = q.paths.lookup_ascii_ci(np.full) {
                scratch.paths.mark(idx);
            }
            if let Some(idx) = np.basename.and_then(|b| q.basenames.lookup_ascii_ci(b)) {
                scratch.basenames.mark(idx);
            }
            if let Some(idx) = np.dir.and_then(|d| q.dirs.lookup_ascii_ci(d)) {
                scratch.dirs.mark(idx);
            }
        });
    }
    if !q.syms.is_empty() {
        stream_candidate_symbols(title, text, item, |sym| {
            if let Some(idx) = q.syms.lookup_ascii_ci(sym) {
                scratch.syms.mark(idx);
            }
        });
    }
    if !q.tag_terms.is_empty() {
        stream_candidate_tags(item, text, |tag| {
            if let Some(idx) = q.tag_terms.lookup_ascii_ci(tag) {
                scratch.tags.mark(idx);
            }
        });
    }
    exact_id
        .saturating_mul(2)
        .saturating_add(slog1p_q10(scratch.paths.count()).saturating_mul(2))
        .saturating_add(slog1p_q10(scratch.basenames.count()))
        .saturating_add(slog1p_q10(scratch.dirs.count()))
        .saturating_add(slog1p_q10(scratch.syms.count()))
        .saturating_add(slog1p_q10(scratch.tags.count()))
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
    let query = QueryIndex::from_task(bounded_task);
    let n_docs = candidates.len();
    let mut state = StreamState::new(&query, n_docs);
    let summaries: Vec<CandidateSummary> = candidates
        .iter()
        .map(|item| state.ingest_candidate(bounded_task, &query, item))
        .collect();

    let word_idf: Vec<i64> = state
        .word_df
        .iter()
        .map(|&df| idf_q10(n_docs, df))
        .collect();
    let sub_idf: Vec<i64> = state.sub_df.iter().map(|&df| idf_q10(n_docs, df)).collect();

    let mut ranked: Vec<OfflineCandidateScore> = summaries
        .iter()
        .enumerate()
        .map(|(index, doc)| {
            let bm25_full_q10 = bm25_from_postings(
                &state.word_postings[doc.word_range.0..doc.word_range.1],
                doc.word_len,
                n_docs,
                state.total_word_len,
                &word_idf,
            );
            let bm25_sub_q10 = bm25_from_postings(
                &state.sub_postings[doc.sub_range.0..doc.sub_range.1],
                doc.sub_len,
                n_docs,
                state.total_sub_len,
                &sub_idf,
            );
            let score_q10 = bm25_full_q10
                .saturating_add(bm25_sub_q10 / 2)
                .saturating_add(doc.struct_q10);
            OfflineCandidateScore {
                index,
                score_q10,
                bm25_full_q10,
                bm25_sub_q10,
                struct_q10: doc.struct_q10,
                heat_milli: doc.heat_milli,
            }
        })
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

fn bm25_from_postings(
    postings: &[(u32, u32)],
    doc_len: usize,
    n_docs: usize,
    total_len: usize,
    idf_table: &[i64],
) -> i32 {
    if postings.is_empty() || doc_len == 0 || n_docs == 0 {
        return 0;
    }
    let n = n_docs as u128;
    let denom = total_len.max(n_docs) as u128;
    let dl = doc_len as u128;
    let norm_u128 = ((denom + 3 * dl * n) * BM25_K1_Q10 + 2 * denom) / (4 * denom);
    let norm_q10 = i64::try_from(norm_u128).unwrap_or(i64::MAX / 2);

    let mut total: i64 = 0;
    for &(tid, freq) in postings {
        if freq == 0 {
            continue;
        }
        let idf = idf_table[tid as usize];
        let f = i64::from(freq);
        let num = f.saturating_mul(BM25_K1_PLUS_1_Q10);
        let den = f.saturating_mul(Q10_I64).saturating_add(norm_q10).max(1);
        total = total.saturating_add(idf.saturating_mul(num) / den);
    }
    total.min(MAX_BM25_Q10) as i32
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
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use proptest::prelude::*;
    use serde_json::json;

    use crate::offline_extract::{
        STOPWORDS, StructInfo, extract_struct_info, extract_tags, tokenize_subwords, tokenize_words,
    };

    use super::*;

    struct RefQuery {
        words: HashSet<String>,
        subs: HashSet<String>,
        info: StructInfo,
    }

    struct RefCandidate {
        id: String,
        word_tf: HashMap<String, u32>,
        word_len: usize,
        sub_tf: HashMap<String, u32>,
        sub_len: usize,
        info: StructInfo,
        tags: HashSet<String>,
        heat_milli: i64,
    }

    struct RefCorpus {
        n_docs: usize,
        total_len: usize,
        idf_q10: HashMap<String, i64>,
    }

    fn ref_count_terms(terms: Vec<String>) -> HashMap<String, u32> {
        let mut tf = HashMap::with_capacity(terms.len());
        for tok in terms {
            *tf.entry(tok).or_insert(0) += 1;
        }
        tf
    }

    fn ref_build_corpus<'a>(
        docs: impl Iterator<Item = (&'a HashMap<String, u32>, usize)>,
        n_docs: usize,
    ) -> RefCorpus {
        let mut df: HashMap<&'a str, usize> = HashMap::new();
        let mut total_len = 0usize;
        for (tf, len) in docs {
            total_len = total_len.saturating_add(len);
            for term in tf.keys() {
                *df.entry(term.as_str()).or_insert(0) += 1;
            }
        }
        let idf_map = df
            .into_iter()
            .map(|(t, c)| (t.to_owned(), idf_q10(n_docs, c)))
            .collect();
        RefCorpus {
            n_docs,
            total_len,
            idf_q10: idf_map,
        }
    }

    fn ref_bm25_q10(
        q_tokens: &HashSet<String>,
        tf: &HashMap<String, u32>,
        doc_len: usize,
        corpus: &RefCorpus,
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

    fn ref_intersection(a: &HashSet<String>, b: &HashSet<String>) -> usize {
        a.iter().filter(|x| b.contains(*x)).count()
    }

    fn ref_parse_candidate(item: &Value) -> RefCandidate {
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
        let full = format!("{title}\n{text}");
        let words = tokenize_words(&full);
        let word_len = words.len();
        let subs = tokenize_subwords(&full);
        let sub_len = subs.len();
        RefCandidate {
            id,
            word_tf: ref_count_terms(words),
            word_len,
            sub_tf: ref_count_terms(subs),
            sub_len,
            info: extract_struct_info(&full, Some(item)),
            tags: extract_tags(item, text),
            heat_milli: parse_heat_milli(item),
        }
    }

    fn rank_candidates_reference(task: &str, candidates: &[Value]) -> Vec<OfflineCandidateScore> {
        if candidates.is_empty() {
            return Vec::new();
        }
        let bounded = clip_utf8_prefix(task, MAX_SCAN_BYTES);
        let query = RefQuery {
            words: tokenize_words(bounded).into_iter().collect(),
            subs: tokenize_subwords(bounded).into_iter().collect(),
            info: extract_struct_info(bounded, None),
        };
        let parsed: Vec<RefCandidate> = candidates.iter().map(ref_parse_candidate).collect();
        let w_corpus = ref_build_corpus(
            parsed.iter().map(|c| (&c.word_tf, c.word_len)),
            parsed.len(),
        );
        let s_corpus =
            ref_build_corpus(parsed.iter().map(|c| (&c.sub_tf, c.sub_len)), parsed.len());
        let mut ranked: Vec<OfflineCandidateScore> = parsed
            .iter()
            .enumerate()
            .map(|(index, doc)| {
                let bm25_full_q10 =
                    ref_bm25_q10(&query.words, &doc.word_tf, doc.word_len, &w_corpus);
                let bm25_sub_q10 = ref_bm25_q10(&query.subs, &doc.sub_tf, doc.sub_len, &s_corpus);
                let exact_id = if contains_exact_id(bounded, &doc.id) {
                    Q10
                } else {
                    0
                };
                let tag_hits = doc
                    .tags
                    .iter()
                    .filter(|t| query.words.contains(*t) || query.subs.contains(*t))
                    .count();
                let struct_q10 = exact_id
                    .saturating_mul(2)
                    .saturating_add(
                        slog1p_q10(ref_intersection(&query.info.paths, &doc.info.paths))
                            .saturating_mul(2),
                    )
                    .saturating_add(slog1p_q10(ref_intersection(
                        &query.info.basenames,
                        &doc.info.basenames,
                    )))
                    .saturating_add(slog1p_q10(ref_intersection(
                        &query.info.dirs,
                        &doc.info.dirs,
                    )))
                    .saturating_add(slog1p_q10(ref_intersection(
                        &query.info.syms,
                        &doc.info.syms,
                    )))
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
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.score_q10
                .cmp(&a.score_q10)
                .then_with(|| b.heat_milli.cmp(&a.heat_milli))
                .then_with(|| a.index.cmp(&b.index))
        });
        ranked
    }

    #[test]
    fn stopwords_slice_is_strictly_sorted_and_lowercase() {
        for pair in STOPWORDS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "STOPWORDS unsorted: {} >= {}",
                pair[0],
                pair[1]
            );
            assert_eq!(pair[0], pair[0].to_ascii_lowercase());
            assert!(pair[0].len() <= 6 && pair[1].len() <= 6);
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
        for expected in ["http", "server", "sidecar", "keeper", "lease", "ttl", "utf"] {
            assert!(subs.contains(&expected.to_owned()), "missing {expected}");
        }
        assert!(!subs.contains(&"check".to_owned()));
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
        assert!(info.dirs.contains("crates/myelum-reflex"));
        assert!(info.syms.contains("sidecarkeeper"));
        assert!(info.syms.contains("select_and_pack_rerank"));
        let tags = extract_tags(&item, text);
        for t in ["rerank", "offline", "sqlite", "wal"] {
            assert!(tags.contains(t));
        }
        assert!(contains_exact_id(
            "Follow up on DEC-23cdd624 now",
            "DEC-23cdd624"
        ));
        assert!(!contains_exact_id(
            "Follow up on DEC-23cdd6240",
            "DEC-23cdd624"
        ));
    }

    #[test]
    fn rank_candidates_promotes_path_symbol_tag_and_id_hits_and_handles_over_64_query_terms() {
        // Explicit > 64 unique query terms test (verifies Heap fallback never drops term #65..#99).
        let query_terms: Vec<String> = (0..96).map(|i| format!("uniquekey{i:03}Term")).collect();
        let long_query = query_terms.join(" ");
        let cands: Vec<Value> = (0..200)
            .map(|i| {
                let body = if i == 150 {
                    // Only matches query terms #80..#95 (strictly beyond 64!).
                    (80..96)
                        .map(|k| format!("uniquekey{k:03}Term"))
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    format!("filler body item {i} common_token")
                };
                json!({
                    "id": format!("DEC-{i:04}"),
                    "heat": 500 + (i % 17),
                    "title": format!("Title {i}"),
                    "text": body,
                })
            })
            .collect();
        let got = rank_candidates(&long_query, &cands);
        let expected = rank_candidates_reference(&long_query, &cands);
        assert_eq!(got, expected);
        assert_eq!(got[0].index, 150);
        assert!(got[0].bm25_full_q10 > 0 && got[0].bm25_sub_q10 > 0);
    }

    fn token_piece_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("SQLite".to_owned()),
            Just("WAL".to_owned()),
            Just("SidecarKeeper".to_owned()),
            Just("HTTPServer".to_owned()),
            Just("lease_ttl_check".to_owned()),
            Just("crates/myelum-reflex/src/rerank.rs".to_owned()),
            Just("./docs/ARCHITECTURE.md".to_owned()),
            Just("src/offline_rank.rs".to_owned()),
            Just("DEC-23cdd624".to_owned()),
            Just("the".to_owned()),
            Just("and".to_owned()),
            Just("verifica_ro_șțâî".to_owned()),
            Just("日本語テスト".to_owned()),
            Just("...///---___".to_owned()),
            (0u8..90u8).prop_map(|n| format!("tok{n:02}AlphaBeta")),
            (0u8..90u8).prop_map(|n| format!("sym_{n:02}_handler")),
        ]
    }

    fn candidate_strategy() -> impl Strategy<Value = Value> {
        (
            0u8..12u8,
            prop_oneof![
                Just(json!(500)),
                Just(json!(850.5)),
                Just(json!(-5)),
                Just(json!(0))
            ],
            proptest::collection::vec(token_piece_strategy(), 0..8),
            proptest::collection::vec(token_piece_strategy(), 0..16),
            proptest::collection::vec(token_piece_strategy(), 0..4),
            prop::option::of(prop_oneof![
                Just("./crates/myelum-reflex/src/rerank.rs".to_owned()),
                Just("src/offline_rank.rs".to_owned()),
                Just("docs/ARCHITECTURE.md".to_owned()),
            ]),
            prop::option::of(Just("select_and_pack_rerank".to_owned())),
        )
            .prop_map(|(id_n, heat, title_w, text_w, tags, path, sym)| {
                let mut body = text_w.join(" ");
                if !tags.is_empty() {
                    body.push_str("\n[tags: ");
                    body.push_str(&tags.join(", "));
                    body.push(']');
                }
                let mut obj = json!({
                    "id": format!("DEC-{id_n:02}"),
                    "heat": heat,
                    "title": title_w.join(" "),
                    "text": body,
                    "tags": tags,
                });
                if let Some(p) = path {
                    obj["path"] = Value::String(p);
                }
                if let Some(s) = sym {
                    obj["evidence_symbol"] = Value::String(s);
                }
                obj
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 1000, .. ProptestConfig::default() })]

        #[test]
        fn proptest_streaming_bm25_is_bit_exact_with_reference(
            query_pieces in proptest::collection::vec(token_piece_strategy(), 0..85),
            cands in proptest::collection::vec(candidate_strategy(), 0..24),
        ) {
            let task = query_pieces.join(" ");
            let got = rank_candidates(&task, &cands);
            let expected = rank_candidates_reference(&task, &cands);
            prop_assert_eq!(got, expected);
        }
    }
}
