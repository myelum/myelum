//! Pre-indexed query lookup tables, inline `[u32; 64]` term counters, and O(1) epoch sets
//! for zero-allocation streaming BM25 + structural ranking.

use std::collections::HashSet;

use serde_json::Value;

use crate::offline_extract::{
    extract_known_path, extract_struct_info, for_each_word_token, tokenize_subwords, tokenize_words,
};

const INLINE_TERM_CAP: usize = 64;

#[inline]
fn fnv1a_ascii_ci(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

/// Compact open-addressing lookup table mapping unique lowercase query terms to dense `0..N` IDs.
/// Supports O(1) zero-allocation ASCII case-insensitive lookup on raw borrowed byte slices.
pub(crate) struct QueryTermTable {
    terms: Vec<String>,
    slots: Vec<u32>,
    mask: usize,
    min_len: usize,
    max_len: usize,
    first_byte_lo: u64,
    first_byte_hi: u64,
}

impl QueryTermTable {
    pub(crate) fn from_iter(iter: impl IntoIterator<Item = String>) -> Self {
        let mut seen = HashSet::new();
        let mut terms = Vec::new();
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        let mut first_byte_lo = 0u64;
        let mut first_byte_hi = 0u64;
        for term in iter {
            if seen.insert(term.clone()) {
                min_len = min_len.min(term.len());
                max_len = max_len.max(term.len());
                if let Some(&b0) = term.as_bytes().first() {
                    let b = b0.to_ascii_lowercase();
                    if b < 64 {
                        first_byte_lo |= 1u64 << b;
                    } else if b < 128 {
                        first_byte_hi |= 1u64 << (b - 64);
                    }
                }
                terms.push(term);
            }
        }
        if terms.is_empty() {
            return Self {
                terms,
                slots: Vec::new(),
                mask: 0,
                min_len: usize::MAX,
                max_len: 0,
                first_byte_lo: 0,
                first_byte_hi: 0,
            };
        }
        let cap = (terms.len().saturating_mul(2)).next_power_of_two().max(4);
        let mask = cap - 1;
        let mut slots = vec![0u32; cap];
        for (idx, term) in terms.iter().enumerate() {
            let mut pos = (fnv1a_ascii_ci(term.as_bytes()) as usize) & mask;
            while slots[pos] != 0 {
                pos = (pos + 1) & mask;
            }
            slots[pos] = (idx as u32) + 1;
        }
        Self {
            terms,
            slots,
            mask,
            min_len,
            max_len,
            first_byte_lo,
            first_byte_hi,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.terms.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    #[inline]
    pub(crate) fn lookup_ascii_ci(&self, raw: &[u8]) -> Option<usize> {
        let len = raw.len();
        if self.terms.is_empty() || len < self.min_len || len > self.max_len {
            return None;
        }
        if let Some(&first) = raw.first() {
            let b0 = first.to_ascii_lowercase();
            let in_mask = if b0 < 64 {
                (self.first_byte_lo & (1u64 << b0)) != 0
            } else if b0 < 128 {
                (self.first_byte_hi & (1u64 << (b0 - 64))) != 0
            } else {
                true
            };
            if !in_mask {
                return None;
            }
        }
        let mut pos = (fnv1a_ascii_ci(raw) as usize) & self.mask;
        loop {
            let slot = self.slots[pos];
            if slot == 0 {
                return None;
            }
            let idx = (slot - 1) as usize;
            if self.terms[idx].as_bytes().eq_ignore_ascii_case(raw) {
                return Some(idx);
            }
            pos = (pos + 1) & self.mask;
        }
    }
}

/// Per-candidate query-projected term counter using an inline `[u32; 64]` stack buffer when
/// unique query terms `<= 64` and an exact `Vec<u32>` fallback when `> 64`.
pub(crate) struct TermCounts {
    inline: [u32; INLINE_TERM_CAP],
    overflow: Vec<u32>,
    touched: Vec<u32>,
}

impl TermCounts {
    pub(crate) fn new(len: usize) -> Self {
        let overflow = if len > INLINE_TERM_CAP {
            vec![0u32; len]
        } else {
            Vec::new()
        };
        Self {
            inline: [0u32; INLINE_TERM_CAP],
            overflow,
            touched: Vec::with_capacity(len.min(INLINE_TERM_CAP)),
        }
    }

    #[inline]
    fn slice_mut(&mut self) -> &mut [u32] {
        if self.overflow.is_empty() {
            &mut self.inline
        } else {
            &mut self.overflow
        }
    }

    /// Increments term `idx`, returning `true` iff this is the first occurrence in the document.
    #[inline]
    pub(crate) fn inc(&mut self, idx: usize) -> bool {
        let slot = &mut self.slice_mut()[idx];
        let is_first = *slot == 0;
        *slot = slot.saturating_add(1);
        if is_first {
            self.touched.push(idx as u32);
        }
        is_first
    }

    /// Appends all non-zero `(term_id, tf)` pairs into `out` and resets touched counts to zero.
    pub(crate) fn drain_into(&mut self, out: &mut Vec<(u32, u32)>) -> (usize, usize) {
        let start = out.len();
        let touched = std::mem::take(&mut self.touched);
        let counts = self.slice_mut();
        for &tid in &touched {
            let tf = std::mem::take(&mut counts[tid as usize]);
            out.push((tid, tf));
        }
        self.touched = touched;
        self.touched.clear();
        (start, out.len())
    }
}

/// Reusable O(1)-reset membership tracker for per-candidate structural intersection counts.
pub(crate) struct EpochSet {
    epochs: Vec<u32>,
    epoch: u32,
    hits: usize,
}

impl EpochSet {
    pub(crate) fn new(len: usize) -> Self {
        Self {
            epochs: vec![0u32; len],
            epoch: 0,
            hits: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.hits = 0;
        if self.epoch == u32::MAX {
            self.epochs.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
    }

    #[inline]
    pub(crate) fn mark(&mut self, idx: usize) {
        if self.epochs[idx] != self.epoch {
            self.epochs[idx] = self.epoch;
            self.hits += 1;
        }
    }

    #[inline]
    pub(crate) fn count(&self) -> usize {
        self.hits
    }
}

/// Complete pre-indexed query tables built once per `rank_candidates` call.
pub(crate) struct QueryIndex {
    pub words: QueryTermTable,
    pub subs: QueryTermTable,
    pub tag_terms: QueryTermTable,
    pub paths: QueryTermTable,
    pub basenames: QueryTermTable,
    pub dirs: QueryTermTable,
    pub syms: QueryTermTable,
}

impl QueryIndex {
    pub(crate) fn from_task(task: &str) -> Self {
        let raw_words = tokenize_words(task);
        let raw_subs = tokenize_subwords(task);
        let tag_iter = raw_words.iter().cloned().chain(raw_subs.iter().cloned());
        let tag_terms = QueryTermTable::from_iter(tag_iter);
        let words = QueryTermTable::from_iter(raw_words);
        let subs = QueryTermTable::from_iter(raw_subs);
        let info = extract_struct_info(task, None);
        Self {
            words,
            subs,
            tag_terms,
            paths: QueryTermTable::from_iter(info.paths),
            basenames: QueryTermTable::from_iter(info.basenames),
            dirs: QueryTermTable::from_iter(info.dirs),
            syms: QueryTermTable::from_iter(info.syms),
        }
    }

    #[inline]
    pub(crate) fn has_path_queries(&self) -> bool {
        !self.paths.is_empty() || !self.basenames.is_empty() || !self.dirs.is_empty()
    }
}

/// Streams raw candidate path strings from `title`, `text`, and structured JSON fields.
pub(crate) fn stream_candidate_paths(
    title: &str,
    text: &str,
    item: &Value,
    mut on_path: impl FnMut(&str),
) {
    for src in [title, text] {
        for_each_word_token(src, |raw| {
            if let Some(path) = extract_known_path(raw) {
                on_path(path);
            }
        });
    }
    for key in ["path", "evidence_path", "evidencePath"] {
        if let Some(p) = item.get(key).and_then(Value::as_str) {
            on_path(p);
        }
    }
    if let Some(p) = item.pointer("/evidence/path").and_then(Value::as_str) {
        on_path(p);
    }
    for key in ["scope_paths", "scopePaths"] {
        if let Some(arr) = item.get(key).and_then(Value::as_array) {
            for p in arr.iter().filter_map(Value::as_str) {
                on_path(p);
            }
        }
    }
}

pub(crate) struct NormalizedPath<'a> {
    pub full: &'a [u8],
    pub basename: Option<&'a [u8]>,
    pub dir: Option<&'a [u8]>,
}

/// Normalizes one path without allocating and yields `(full, basename, top2_dir)` byte slices.
pub(crate) fn split_normalized_path(raw: &str) -> Option<NormalizedPath<'_>> {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s = s.trim_end_matches(['.', '/']);
    if s.is_empty() {
        return None;
    }
    let Some((_, base)) = s.rsplit_once('/') else {
        return Some(NormalizedPath {
            full: s.as_bytes(),
            basename: None,
            dir: None,
        });
    };
    let basename = (!base.is_empty()).then_some(base.as_bytes());
    let dir = s.find('/').and_then(|p1| {
        let rest = &s[p1 + 1..];
        let b_len = rest.find('/').unwrap_or(rest.len());
        (p1 > 0 && b_len > 0).then(|| &s.as_bytes()[..p1 + 1 + b_len])
    });
    Some(NormalizedPath {
        full: s.as_bytes(),
        basename,
        dir,
    })
}

/// Streams candidate tag byte slices from `item["tags"]` and inline `[tags: ...]` directives.
pub(crate) fn stream_candidate_tags(item: &Value, text: &str, mut on_tag: impl FnMut(&[u8])) {
    if let Some(arr) = item.get("tags").and_then(Value::as_array) {
        for raw in arr.iter().filter_map(Value::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                on_tag(trimmed.as_bytes());
            }
        }
    }
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            break;
        };
        if let Some((label, raw_tags)) = after[..close].split_once(':')
            && label.trim().eq_ignore_ascii_case("tags")
        {
            for raw in raw_tags.split(',') {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    on_tag(trimmed.as_bytes());
                }
            }
        }
        rest = &after[close + 1..];
    }
}
