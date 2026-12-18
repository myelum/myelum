//! Zero-copy patience/LIS line diff builder over borrowed `&str` slices.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::ops::Range;

use crate::guard_lexer::RustLexState;

trait DiffKey<'a>: Copy + Eq + Hash {
    fn text(self) -> &'a str;
}

impl<'a> DiffKey<'a> for &'a str {
    fn text(self) -> &'a str {
        self
    }
}

impl<'a> DiffKey<'a> for (RustLexState, &'a str) {
    fn text(self) -> &'a str {
        self.1
    }
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Context(&'a str),
    Remove(&'a str),
    Add(&'a str),
}

enum DiffFrame {
    Range(usize, usize, usize, usize),
    Anchor(usize),
}

/// Build a single complete unified diff hunk starting at `start_line` from borrowed line slices.
pub(crate) fn build_diff_from_slices(
    rel: &str,
    old_l: &[&str],
    new_l: &[&str],
    start_line: usize,
) -> String {
    let ops = diff_lines(old_l, new_l);
    format_diff_ops(rel, old_l.len(), new_l.len(), start_line, &ops)
}

/// Like [`build_diff_from_slices`], pairing each Rust line with its entry [`RustLexState`] so
/// lines promoted out of `#[cfg(test)]`, comments, or strings are emitted as additions.
pub(crate) fn build_rust_diff_from_slices(
    rel: &str,
    old_l: &[&str],
    new_l: &[&str],
    start_line: usize,
    old_init: RustLexState,
    new_init: RustLexState,
) -> String {
    let old_tagged = tag_rust_lines(old_l, old_init);
    let new_tagged = tag_rust_lines(new_l, new_init);
    let ops = diff_lines(&old_tagged, &new_tagged);
    format_diff_ops(rel, old_l.len(), new_l.len(), start_line, &ops)
}

fn tag_rust_lines<'a>(lines: &[&'a str], mut st: RustLexState) -> Vec<(RustLexState, &'a str)> {
    let mut out = Vec::with_capacity(lines.len());
    for &ln in lines {
        let before = st;
        let _ = st.advance_line(ln);
        out.push((before, ln));
    }
    out
}

fn format_diff_ops(
    rel: &str,
    old_len: usize,
    new_len: usize,
    start_line: usize,
    ops: &[DiffOp<'_>],
) -> String {
    if !ops.iter().any(|op| !matches!(op, DiffOp::Context(_))) {
        return String::new();
    }
    let header = format!(
        "--- a/{rel}\n+++ b/{rel}\n@@ -{start_line},{old_len} +{start_line},{new_len} @@\n"
    );
    let body_bytes: usize = ops
        .iter()
        .map(|op| match op {
            DiffOp::Context(s) | DiffOp::Remove(s) | DiffOp::Add(s) => s.len().saturating_add(2),
        })
        .fold(0usize, usize::saturating_add);
    let mut out = String::with_capacity(header.len().saturating_add(body_bytes));
    out.push_str(&header);
    for &op in ops {
        let (prefix, line) = match op {
            DiffOp::Context(s) => (' ', s),
            DiffOp::Remove(s) => ('-', s),
            DiffOp::Add(s) => ('+', s),
        };
        out.push(prefix);
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn diff_lines<'a, K: DiffKey<'a>>(old: &[K], new: &[K]) -> Vec<DiffOp<'a>> {
    let mut ops = Vec::with_capacity(old.len().max(new.len()));
    let mut stack = vec![DiffFrame::Range(0, old.len(), 0, new.len())];
    let mut split_budget = 64usize;
    while let Some(frame) = stack.pop() {
        let DiffFrame::Range(mut o_lo, o_hi, mut n_lo, n_hi) = frame else {
            if let DiffFrame::Anchor(oi) = frame {
                ops.push(DiffOp::Context(old[oi].text()));
            }
            continue;
        };
        while o_lo < o_hi && n_lo < n_hi && old[o_lo] == new[n_lo] {
            ops.push(DiffOp::Context(old[o_lo].text()));
            o_lo += 1;
            n_lo += 1;
        }
        let mut suff = 0usize;
        while o_lo < o_hi - suff
            && n_lo < n_hi - suff
            && old[o_hi - 1 - suff] == new[n_hi - 1 - suff]
        {
            suff += 1;
        }
        let (o_mid, n_mid) = (o_hi - suff, n_hi - suff);
        for k in (0..suff).rev() {
            stack.push(DiffFrame::Anchor(o_mid + k));
        }
        if o_lo == o_mid {
            ops.extend(new[n_lo..n_mid].iter().map(|s| DiffOp::Add(s.text())));
            continue;
        }
        if n_lo == n_mid {
            ops.extend(old[o_lo..o_mid].iter().map(|s| DiffOp::Remove(s.text())));
            continue;
        }
        let anchors = if split_budget > 0 {
            split_budget -= 1;
            unique_lis_anchors(old, o_lo..o_mid, new, n_lo..n_mid)
        } else {
            Vec::new()
        };
        if anchors.is_empty() {
            ops.extend(old[o_lo..o_mid].iter().map(|s| DiffOp::Remove(s.text())));
            ops.extend(new[n_lo..n_mid].iter().map(|s| DiffOp::Add(s.text())));
            continue;
        }
        let (mut cur_o, mut cur_n) = (o_mid, n_mid);
        for &(oi, ni) in anchors.iter().rev() {
            if oi + 1 < cur_o || ni + 1 < cur_n {
                stack.push(DiffFrame::Range(oi + 1, cur_o, ni + 1, cur_n));
            }
            stack.push(DiffFrame::Anchor(oi));
            cur_o = oi;
            cur_n = ni;
        }
        if o_lo < cur_o || n_lo < cur_n {
            stack.push(DiffFrame::Range(o_lo, cur_o, n_lo, cur_n));
        }
    }
    ops
}

fn unique_lis_anchors<'a, K: DiffKey<'a>>(
    old: &[K],
    o_range: Range<usize>,
    new: &[K],
    n_range: Range<usize>,
) -> Vec<(usize, usize)> {
    let mut old_uniq: HashMap<K, Option<usize>> = HashMap::with_capacity(o_range.len());
    for idx in o_range.clone() {
        old_uniq
            .entry(old[idx])
            .and_modify(|v| *v = None)
            .or_insert(Some(idx));
    }
    let mut new_uniq: HashMap<K, Option<usize>> = HashMap::with_capacity(n_range.len());
    for idx in n_range {
        let line = new[idx];
        if old_uniq.get(&line).is_some_and(Option::is_some) {
            new_uniq
                .entry(line)
                .and_modify(|v| *v = None)
                .or_insert(Some(idx));
        }
    }
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for oi in o_range {
        let line = old[oi];
        if matches!(old_uniq.get(&line), Some(Some(_)))
            && let Some(Some(ni)) = new_uniq.get(&line)
        {
            pairs.push((oi, *ni));
        }
    }
    if pairs.is_empty() {
        return Vec::new();
    }
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
    for (idx, &(_, ni)) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&ti| pairs[ti].1 < ni);
        if pos > 0 {
            prev[idx] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(idx);
        } else {
            tails[pos] = idx;
        }
    }
    let mut lis = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(idx) = cur {
        lis.push(pairs[idx]);
        cur = prev[idx];
    }
    lis.reverse();
    lis
}

/// Iterate lines without allocating per-line `String`s, matching `edit_diff::split_lines` semantics.
pub(crate) fn iter_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_inclusive('\n').map(|seg| {
        seg.strip_suffix("\r\n")
            .or_else(|| seg.strip_suffix('\n'))
            .unwrap_or(seg)
    })
}

/// Count lines in `text` in O(N) time with zero heap allocations.
pub(crate) fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    trimmed.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1
}

pub(crate) fn strip_one_final_eol(text: &str) -> Option<&str> {
    if text.is_empty() {
        return None;
    }
    Some(
        text.strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text),
    )
}

pub(crate) fn iter_raw_slice(raw: &str) -> impl Iterator<Item = &str> {
    raw.split('\n')
        .map(|seg| seg.strip_suffix('\r').unwrap_or(seg))
}

pub(crate) fn count_raw_slice_lines(raw: &str) -> usize {
    raw.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1
}

pub(crate) fn split_raw_slice(raw: &str) -> Vec<&str> {
    iter_raw_slice(raw).collect()
}

pub(crate) struct TrimmedRegion<'a> {
    pub(crate) old_mid: Option<&'a str>,
    pub(crate) new_mid: Option<&'a str>,
    pub(crate) start_line: usize,
    pub(crate) has_diff: bool,
}

fn pop_front_span<'a>(
    full: &'a str,
    rem: &mut Option<(usize, usize)>,
) -> Option<(usize, usize, &'a str)> {
    let (lo, hi) = (*rem)?;
    let slice = &full[lo..hi];
    if let Some(pos) = slice.find('\n') {
        let end = lo + pos;
        let line = full[lo..end].strip_suffix('\r').unwrap_or(&full[lo..end]);
        *rem = Some((end + 1, hi));
        Some((lo, end, line))
    } else {
        *rem = None;
        let line = slice.strip_suffix('\r').unwrap_or(slice);
        Some((lo, hi, line))
    }
}

fn pop_back_span<'a>(
    full: &'a str,
    rem: &mut Option<(usize, usize)>,
) -> Option<(usize, usize, &'a str)> {
    let (lo, hi) = (*rem)?;
    let slice = &full[lo..hi];
    if let Some(pos) = slice.rfind('\n') {
        let start = lo + pos + 1;
        let line = full[start..hi]
            .strip_suffix('\r')
            .unwrap_or(&full[start..hi]);
        *rem = Some((lo, lo + pos));
        Some((start, hi, line))
    } else {
        *rem = None;
        let line = slice.strip_suffix('\r').unwrap_or(slice);
        Some((lo, hi, line))
    }
}

fn push_ring<T>(ring: &mut VecDeque<T>, max_len: usize, item: T) {
    if max_len == 0 {
        return;
    }
    if ring.len() == max_len {
        ring.pop_front();
    }
    ring.push_back(item);
}

/// Trim identical prefix and suffix lines in O(1) memory while retaining up to `ctx_lines`
/// matching context lines on both sides so local lookback/lookahead rules keep full context.
pub(crate) fn trim_common_prefix_suffix_with_context<'a>(
    old_text: &'a str,
    new_text: &'a str,
    ctx_lines: usize,
) -> TrimmedRegion<'a> {
    let o_full = strip_one_final_eol(old_text);
    let n_full = strip_one_final_eol(new_text);
    let (Some(of), Some(nf)) = (o_full, n_full) else {
        return TrimmedRegion {
            old_mid: o_full,
            new_mid: n_full,
            start_line: 1,
            has_diff: o_full.is_some() || n_full.is_some(),
        };
    };
    let mut o_rem = Some((0, of.len()));
    let mut n_rem = Some((0, nf.len()));
    let mut pre_ring: VecDeque<(usize, usize, usize, usize)> = VecDeque::with_capacity(ctx_lines);
    let mut prefix_lines = 0usize;
    loop {
        let (mut o_next, mut n_next) = (o_rem, n_rem);
        match (
            pop_front_span(of, &mut o_next),
            pop_front_span(nf, &mut n_next),
        ) {
            (Some((olo, ohi, ol)), Some((nlo, nhi, nl))) if ol == nl => {
                push_ring(&mut pre_ring, ctx_lines, (olo, ohi, nlo, nhi));
                o_rem = o_next;
                n_rem = n_next;
                prefix_lines += 1;
            }
            _ => break,
        }
    }
    if o_rem.is_none() && n_rem.is_none() {
        return TrimmedRegion {
            old_mid: None,
            new_mid: None,
            start_line: 1,
            has_diff: false,
        };
    }
    let mut suf_ring: VecDeque<(usize, usize, usize, usize)> = VecDeque::with_capacity(ctx_lines);
    loop {
        let (mut o_next, mut n_next) = (o_rem, n_rem);
        match (
            pop_back_span(of, &mut o_next),
            pop_back_span(nf, &mut n_next),
        ) {
            (Some((olo, ohi, ol)), Some((nlo, nhi, nl))) if ol == nl => {
                push_ring(&mut suf_ring, ctx_lines, (olo, ohi, nlo, nhi));
                o_rem = o_next;
                n_rem = n_next;
            }
            _ => break,
        }
    }
    let o_start = pre_ring
        .front()
        .map(|t| t.0)
        .or_else(|| o_rem.map(|r| r.0))
        .or_else(|| suf_ring.back().map(|t| t.0));
    let o_end = suf_ring
        .front()
        .map(|t| t.1)
        .or_else(|| o_rem.map(|r| r.1))
        .or_else(|| pre_ring.back().map(|t| t.1));
    let n_start = pre_ring
        .front()
        .map(|t| t.2)
        .or_else(|| n_rem.map(|r| r.0))
        .or_else(|| suf_ring.back().map(|t| t.2));
    let n_end = suf_ring
        .front()
        .map(|t| t.3)
        .or_else(|| n_rem.map(|r| r.1))
        .or_else(|| pre_ring.back().map(|t| t.3));
    TrimmedRegion {
        old_mid: o_start.zip(o_end).map(|(s, e)| &of[s..e]),
        new_mid: n_start.zip(n_end).map(|(s, e)| &nf[s..e]),
        start_line: 1 + prefix_lines.saturating_sub(pre_ring.len()),
        has_diff: true,
    }
}

pub(crate) fn last_n_lines(text: &str, max_lines: usize) -> Vec<&str> {
    if max_lines == 0 || text.is_empty() {
        return Vec::new();
    }
    let Some(cur) = strip_one_final_eol(text) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(max_lines.min(64));
    let mut rem = Some((0, cur.len()));
    while out.len() < max_lines
        && let Some((_, _, ln)) = pop_back_span(cur, &mut rem)
    {
        out.push(ln);
    }
    out.reverse();
    out
}
