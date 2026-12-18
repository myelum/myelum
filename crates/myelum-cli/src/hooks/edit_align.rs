//! Bounded rolling-hash block-anchor alignment for large (>100k-line) overwrites.
//!
//! Finds unique 16-line matching blocks between `old_raw` (<= 2 MiB) and `new_raw`, computes
//! their Longest Increasing Subsequence (LIS), and greedily expands each anchor backward and
//! forward in O(1) memory so unchanged interior regions collapse cleanly instead of being
//! misclassified as removals and additions.

use std::collections::HashMap;

use crate::hooks::edit_patience::iter_raw_slice;

const BLOCK_LINES: usize = 16;
const ROLL_BASE: u64 = 0x9e37_79b9_7f4a_7c15;

pub(crate) struct AlignedGap {
    pub(crate) old_bytes: Option<(usize, usize)>,
    pub(crate) new_bytes: Option<(usize, usize)>,
    pub(crate) old_line_offset: usize,
    pub(crate) new_line_offset: usize,
}

#[derive(Clone, Copy)]
struct Anchor {
    o_s: usize,
    o_e: usize,
    o_line_s: usize,
    o_line_e: usize,
    n_s: usize,
    n_e: usize,
    n_line_s: usize,
    n_line_e: usize,
}

/// Align `old_raw` and `new_raw` into unmatched gaps (each padded with up to `ctx_lines`
/// matching context lines from adjacent anchors). Anchors rejected by `keep_anchor(old_line_off,
/// new_line_off)` are dropped before gap collection so scope-changed blocks are never skipped.
pub(crate) fn align_large_regions(
    old_raw: &str,
    new_raw: &str,
    ctx_lines: usize,
    mut keep_anchor: impl FnMut(usize, usize) -> bool,
) -> Vec<AlignedGap> {
    let old_blocks = index_old_blocks(old_raw);
    if old_blocks.is_empty() {
        return vec![AlignedGap {
            old_bytes: Some((0, old_raw.len())),
            new_bytes: Some((0, new_raw.len())),
            old_line_offset: 0,
            new_line_offset: 0,
        }];
    }
    let matched = match_new_blocks(old_raw, new_raw, &old_blocks);
    let mut anchors = lis_anchors(matched);
    if anchors.is_empty() {
        return vec![AlignedGap {
            old_bytes: Some((0, old_raw.len())),
            new_bytes: Some((0, new_raw.len())),
            old_line_offset: 0,
            new_line_offset: 0,
        }];
    }
    expand_anchors(old_raw, new_raw, &mut anchors);
    anchors.retain(|a| keep_anchor(a.o_line_s, a.n_line_s));
    collect_gaps(old_raw, new_raw, &anchors, ctx_lines)
}

fn hash_line(line: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in line.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

fn line_spans(raw: &str) -> impl Iterator<Item = (usize, usize, &str)> {
    let mut rem = Some((0usize, raw.len()));
    std::iter::from_fn(move || {
        let (lo, hi) = rem?;
        let slice = &raw[lo..hi];
        if let Some(pos) = slice.find('\n') {
            let end = lo + pos;
            let line = raw[lo..end].strip_suffix('\r').unwrap_or(&raw[lo..end]);
            rem = Some((end + 1, hi));
            Some((lo, end, line))
        } else {
            rem = None;
            let line = slice.strip_suffix('\r').unwrap_or(slice);
            Some((lo, hi, line))
        }
    })
}

fn index_old_blocks(old_raw: &str) -> HashMap<u64, Option<(usize, usize, usize)>> {
    let mut map: HashMap<u64, Option<(usize, usize, usize)>> = HashMap::new();
    let mut count = 0usize;
    let mut b_start = 0usize;
    let mut b_line_s = 0usize;
    let mut h = 0u64;
    for (line_idx, (lo, hi, line)) in line_spans(old_raw).enumerate() {
        if count == 0 {
            b_start = lo;
            b_line_s = line_idx;
            h = 0;
        }
        h = h.wrapping_mul(ROLL_BASE).wrapping_add(hash_line(line));
        count += 1;
        if count == BLOCK_LINES {
            map.entry(h)
                .and_modify(|v| *v = None)
                .or_insert(Some((b_start, hi, b_line_s)));
            count = 0;
        }
    }
    map
}

fn match_new_blocks(
    old_raw: &str,
    new_raw: &str,
    old_blocks: &HashMap<u64, Option<(usize, usize, usize)>>,
) -> Vec<Anchor> {
    let p_pow = ROLL_BASE.wrapping_pow(BLOCK_LINES as u32);
    let mut ring = [(0usize, 0usize, 0u64); BLOCK_LINES];
    let mut count = 0usize;
    let mut head = 0usize;
    let mut h = 0u64;
    let mut uniq: HashMap<usize, Option<Anchor>> = HashMap::new();

    for (line_idx, (lo, hi, line)) in line_spans(new_raw).enumerate() {
        let lh = hash_line(line);
        if count < BLOCK_LINES {
            ring[count] = (lo, hi, lh);
            h = h.wrapping_mul(ROLL_BASE).wrapping_add(lh);
            count += 1;
        } else {
            let old_h = ring[head].2;
            ring[head] = (lo, hi, lh);
            head = (head + 1) % BLOCK_LINES;
            h = h
                .wrapping_mul(ROLL_BASE)
                .wrapping_sub(old_h.wrapping_mul(p_pow))
                .wrapping_add(lh);
        }
        if count == BLOCK_LINES
            && let Some(Some((o_s, o_e, o_line_s))) = old_blocks.get(&h).copied()
        {
            let n_s = ring[head].0;
            let n_e = ring[(head + BLOCK_LINES - 1) % BLOCK_LINES].1;
            if raw_slices_line_eq(&old_raw[o_s..o_e], &new_raw[n_s..n_e]) {
                let n_line_s = line_idx + 1 - BLOCK_LINES;
                let anchor = Anchor {
                    o_s,
                    o_e,
                    o_line_s,
                    o_line_e: o_line_s + BLOCK_LINES,
                    n_s,
                    n_e,
                    n_line_s,
                    n_line_e: line_idx + 1,
                };
                uniq.entry(o_s)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(anchor));
            }
        }
    }
    let mut out: Vec<Anchor> = uniq.into_values().flatten().collect();
    out.sort_unstable_by_key(|a| a.o_s);
    out
}

fn raw_slices_line_eq(a: &str, b: &str) -> bool {
    iter_raw_slice(a).eq(iter_raw_slice(b))
}

fn lis_anchors(pairs: Vec<Anchor>) -> Vec<Anchor> {
    if pairs.is_empty() {
        return Vec::new();
    }
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
    for (idx, a) in pairs.iter().enumerate() {
        let pos = tails.partition_point(|&ti| pairs[ti].n_s < a.n_s);
        if pos > 0 {
            prev[idx] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(idx);
        } else {
            tails[pos] = idx;
        }
    }
    let mut raw_lis = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(idx) = cur {
        raw_lis.push(pairs[idx]);
        cur = prev[idx];
    }
    raw_lis.reverse();

    let mut out: Vec<Anchor> = Vec::with_capacity(raw_lis.len());
    for a in raw_lis {
        if let Some(last) = out.last()
            && (a.o_s <= last.o_e || a.n_s <= last.n_e)
        {
            continue;
        }
        out.push(a);
    }
    out
}

fn prev_line_before(raw: &str, pos: usize, prev_end: Option<usize>) -> Option<(usize, &str)> {
    let can = prev_end.map_or(pos > 0, |pe| pos > pe + 1);
    if !can {
        return None;
    }
    let end = pos - 1;
    let start = raw[..end].rfind('\n').map_or(0, |p| p + 1);
    let line = raw[start..end]
        .strip_suffix('\r')
        .unwrap_or(&raw[start..end]);
    Some((start, line))
}

fn next_line_after(raw: &str, pos: usize, next_start: Option<usize>) -> Option<(usize, &str)> {
    let can = next_start.map_or(pos < raw.len(), |ns| pos + 1 < ns);
    if !can {
        return None;
    }
    let start = pos + 1;
    let end = raw[start..].find('\n').map_or(raw.len(), |p| start + p);
    let line = raw[start..end]
        .strip_suffix('\r')
        .unwrap_or(&raw[start..end]);
    Some((end, line))
}

fn expand_anchors(old_raw: &str, new_raw: &str, anchors: &mut [Anchor]) {
    let len = anchors.len();
    for i in 0..len {
        let prev_o = if i > 0 {
            Some(anchors[i - 1].o_e)
        } else {
            None
        };
        let prev_n = if i > 0 {
            Some(anchors[i - 1].n_e)
        } else {
            None
        };
        let next_o = if i + 1 < len {
            Some(anchors[i + 1].o_s)
        } else {
            None
        };
        let next_n = if i + 1 < len {
            Some(anchors[i + 1].n_s)
        } else {
            None
        };
        let a = &mut anchors[i];
        while let (Some((os, ol)), Some((ns, nl))) = (
            prev_line_before(old_raw, a.o_s, prev_o),
            prev_line_before(new_raw, a.n_s, prev_n),
        ) {
            if ol != nl {
                break;
            }
            a.o_s = os;
            a.n_s = ns;
            a.o_line_s -= 1;
            a.n_line_s -= 1;
        }
        while let (Some((oe, ol)), Some((ne, nl))) = (
            next_line_after(old_raw, a.o_e, next_o),
            next_line_after(new_raw, a.n_e, next_n),
        ) {
            if ol != nl {
                break;
            }
            a.o_e = oe;
            a.n_e = ne;
            a.o_line_e += 1;
            a.n_line_e += 1;
        }
    }
}

fn gap_span(
    raw_len: usize,
    prev_end: Option<usize>,
    next_start: Option<usize>,
) -> Option<(usize, usize)> {
    if next_start == Some(0) || prev_end == Some(raw_len) {
        return None;
    }
    let start = prev_end.map_or(0, |e| e + 1);
    let end = next_start.map_or(raw_len, |s| s - 1);
    (start <= end).then_some((start, end))
}

fn walk_back_n(raw: &str, min_start: usize, end: usize, n: usize) -> (usize, usize) {
    let mut cur_end = end;
    let mut start = end;
    let mut moved = 0usize;
    while moved < n {
        start = raw[min_start..cur_end]
            .rfind('\n')
            .map_or(min_start, |p| min_start + p + 1);
        moved += 1;
        if start <= min_start {
            break;
        }
        cur_end = start - 1;
    }
    (start, moved)
}

fn walk_fwd_n(raw: &str, start: usize, max_end: usize, n: usize) -> usize {
    let mut cur = start;
    let mut end = start;
    let mut moved = 0usize;
    while moved < n {
        end = raw[cur..max_end].find('\n').map_or(max_end, |p| cur + p);
        moved += 1;
        if end >= max_end {
            break;
        }
        cur = end + 1;
    }
    end
}

fn collect_gaps(
    old_raw: &str,
    new_raw: &str,
    anchors: &[Anchor],
    ctx_lines: usize,
) -> Vec<AlignedGap> {
    let mut gaps = Vec::new();
    for slot in 0..=anchors.len() {
        let prev = slot.checked_sub(1).map(|i| anchors[i]);
        let next = anchors.get(slot).copied();
        let o_gap = gap_span(old_raw.len(), prev.map(|a| a.o_e), next.map(|a| a.o_s));
        let n_gap = gap_span(new_raw.len(), prev.map(|a| a.n_e), next.map(|a| a.n_s));
        if o_gap.is_none() && n_gap.is_none() {
            continue;
        }
        let mut o_line_off = prev.map_or(0, |a| a.o_line_e);
        let mut n_line_off = prev.map_or(0, |a| a.n_line_e);
        let (pre_o, pre_n) = if let Some(p) = prev
            && ctx_lines > 0
        {
            let (os, om) = walk_back_n(old_raw, p.o_s, p.o_e, ctx_lines);
            let (ns, nm) = walk_back_n(new_raw, p.n_s, p.n_e, om);
            o_line_off = o_line_off.saturating_sub(om);
            n_line_off = n_line_off.saturating_sub(nm);
            (Some((os, p.o_e)), Some((ns, p.n_e)))
        } else {
            (None, None)
        };
        let (suf_o, suf_n) = if let Some(nx) = next
            && ctx_lines > 0
        {
            let oe = walk_fwd_n(old_raw, nx.o_s, nx.o_e, ctx_lines);
            let ne = walk_fwd_n(new_raw, nx.n_s, nx.n_e, ctx_lines);
            (Some((nx.o_s, oe)), Some((nx.n_s, ne)))
        } else {
            (None, None)
        };
        let o_lo = pre_o
            .map(|r| r.0)
            .or_else(|| o_gap.map(|r| r.0))
            .or_else(|| suf_o.map(|r| r.0));
        let o_hi = suf_o
            .map(|r| r.1)
            .or_else(|| o_gap.map(|r| r.1))
            .or_else(|| pre_o.map(|r| r.1));
        let n_lo = pre_n
            .map(|r| r.0)
            .or_else(|| n_gap.map(|r| r.0))
            .or_else(|| suf_n.map(|r| r.0));
        let n_hi = suf_n
            .map(|r| r.1)
            .or_else(|| n_gap.map(|r| r.1))
            .or_else(|| pre_n.map(|r| r.1));
        gaps.push(AlignedGap {
            old_bytes: o_lo.zip(o_hi),
            new_bytes: n_lo.zip(n_hi),
            old_line_offset: o_line_off,
            new_line_offset: n_line_off,
        });
    }
    gaps
}
