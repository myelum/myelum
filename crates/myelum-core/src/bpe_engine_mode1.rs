//! Mode 1 (`PairMerge` / Gemma 4 SentencePiece) BPE execution engine.

use std::collections::BinaryHeap;

use crate::bpe_engine::{HeapMerge, NONE};
use crate::bpe_table::MbtTable;

pub(crate) fn run_mode1(
    table: &MbtTable,
    text: &str,
    with_special: bool,
    mut out: Option<&mut Vec<u32>>,
) -> usize {
    if !with_special || !table.has_added_tokens() {
        return encode_mode1_segment(table, text, out);
    }
    let mut total = 0usize;
    let mut pos = 0usize;
    while pos < text.len() {
        if let Some((start, end, id)) = find_next_added_token(table, text, pos) {
            if start > pos {
                total += encode_mode1_segment(table, &text[pos..start], out.as_deref_mut());
            }
            if let Some(dst) = out.as_deref_mut() {
                dst.push(id);
            }
            total += 1;
            pos = end;
        } else {
            total += encode_mode1_segment(table, &text[pos..], out.as_deref_mut());
            break;
        }
    }
    total
}

fn find_next_added_token(table: &MbtTable, text: &str, from: usize) -> Option<(usize, usize, u32)> {
    let bytes = text.as_bytes();
    let mask = table.added_first_byte_mask();
    let entries = table.added_tokens();
    for (offset, &b) in bytes.get(from..)?.iter().enumerate() {
        if ((mask[usize::from(b >> 6)] >> u32::from(b & 63)) & 1) == 0 {
            continue;
        }
        let pos = from + offset;
        let tail = &bytes[pos..];
        // Entries are sorted longest-first, so the first match at `pos` is leftmost-longest.
        if let Some(hit) = entries
            .iter()
            .find(|entry| tail.starts_with(table.added_token_bytes(entry)))
        {
            return Some((pos, pos + hit.len, hit.id));
        }
    }
    None
}

fn encode_mode1_segment(table: &MbtTable, segment: &str, mut out: Option<&mut Vec<u32>>) -> usize {
    if segment.is_empty() {
        return 0;
    }
    let bytes = segment.as_bytes();
    let max_len = table.max_piece_len();
    let mut prefix_blocks = 0usize;
    let mut prefix_id = 0u32;
    let mut tail = segment;

    // Fast path: collapse a long leading uniform ASCII run (e.g. 500k spaces) without allocating
    // a huge intermediate token buffer.
    if bytes.len() >= max_len.saturating_add(64) && bytes[0] < 0x80 {
        let first_b = bytes[0];
        let run_len = bytes.iter().take_while(|&&b| b == first_b).count();
        if run_len >= max_len.saturating_add(64) {
            let mapped = if first_b == b' ' {
                '\u{2581}'
            } else {
                char::from(first_b)
            };
            if let Some(tid) = table.lookup_char(mapped)
                && let Some((blocks, block_id, consumed)) =
                    try_mode1_uniform_prefix(table, tid, run_len)
            {
                prefix_blocks = blocks;
                prefix_id = block_id;
                tail = &segment[consumed..];
            }
        }
    }

    if prefix_blocks > 0
        && let Some(dst) = out.as_deref_mut()
    {
        dst.reserve(prefix_blocks);
        dst.extend(std::iter::repeat_n(prefix_id, prefix_blocks));
    }

    let mut ids: Vec<u32> = Vec::with_capacity(tail.len());
    let mut utf8_buf = [0u8; 4];
    for ch in tail.chars() {
        let mapped = if ch == ' ' { '\u{2581}' } else { ch };
        if let Some(id) = table.lookup_char(mapped) {
            ids.push(id);
        } else {
            for &b in mapped.encode_utf8(&mut utf8_buf).as_bytes() {
                ids.push(table.byte_fallback(b));
            }
        }
    }
    if ids.len() <= 1 {
        if let (Some(&id), Some(dst)) = (ids.first(), out) {
            dst.push(id);
        }
        return prefix_blocks + ids.len();
    }

    if prefix_blocks == 0
        && let Some(&t) = ids.first()
    {
        let run_len = ids.iter().take_while(|&&x| x == t).count();
        if let Some((blocks, block_id, consumed)) = try_mode1_uniform_prefix(table, t, run_len) {
            if let Some(dst) = out.as_deref_mut() {
                dst.reserve(blocks);
                dst.extend(std::iter::repeat_n(block_id, blocks));
            }
            return blocks + mode1_pair_merge(table, &ids[consumed..], out);
        }
    }
    prefix_blocks + mode1_pair_merge(table, &ids, out)
}

/// Exact O(1) prefix collapse for long leading uniform runs where greedy left-to-right chaining
/// `T -> c_2 -> ... -> c_m` strictly precedes `(T, T)` and `c_m` is inert against `c_1..c_m`.
fn try_mode1_uniform_prefix(
    table: &MbtTable,
    t: u32,
    run_len: usize,
) -> Option<(usize, u32, usize)> {
    let max_len = table.max_piece_len();
    if run_len < max_len.saturating_add(8) {
        return None;
    }
    let (r_tt, mut cur) = table.lookup_pair(t, t)?;
    let mut chain = Vec::with_capacity(32);
    chain.push(t);
    chain.push(cur);
    while chain.len() <= max_len {
        let Some((r_next, merged)) = table.lookup_pair(cur, t) else {
            break;
        };
        if r_next >= r_tt {
            break;
        }
        cur = merged;
        chain.push(cur);
    }
    let m = chain.len();
    if m < 2 || run_len < max_len.saturating_add(m.saturating_mul(2)) {
        return None;
    }
    if chain.iter().any(|&other| {
        table.lookup_pair(cur, other).is_some() || table.lookup_pair(other, cur).is_some()
    }) {
        return None;
    }
    let blocks = (run_len - max_len - m) / m;
    if blocks == 0 {
        return None;
    }
    Some((blocks, cur, blocks * m))
}

struct PairNode {
    id: u32,
    prev: usize,
    next: usize,
    next_rank: u32,
    next_merged: u32,
    alive: bool,
}

fn mode1_pair_merge(table: &MbtTable, ids: &[u32], mut out: Option<&mut Vec<u32>>) -> usize {
    if ids.len() <= 1 {
        if let (Some(&id), Some(dst)) = (ids.first(), out) {
            dst.push(id);
        }
        return ids.len();
    }

    let n = ids.len();
    let mut nodes: Vec<PairNode> = Vec::with_capacity(n);
    let mut heap: BinaryHeap<HeapMerge> = BinaryHeap::with_capacity(n);
    for (i, &id) in ids.iter().enumerate() {
        let next = if i + 1 < n { i + 1 } else { NONE };
        let (next_rank, next_merged) = if next != NONE
            && let Some((rank, merged)) = table.lookup_pair(id, ids[next])
        {
            heap.push(HeapMerge { rank, pos: i });
            (rank, merged)
        } else {
            (u32::MAX, 0)
        };
        nodes.push(PairNode {
            id,
            prev: if i == 0 { NONE } else { i - 1 },
            next,
            next_rank,
            next_merged,
            alive: true,
        });
    }

    while let Some(top) = heap.pop() {
        let pos = top.pos;
        if !nodes[pos].alive || nodes[pos].next_rank != top.rank {
            continue;
        }
        let right = nodes[pos].next;
        if right == NONE || !nodes[right].alive {
            continue;
        }
        let right_next = nodes[right].next;
        nodes[pos].id = nodes[pos].next_merged;
        nodes[pos].next = right_next;
        nodes[right].alive = false;
        nodes[right].next_rank = u32::MAX;
        if right_next != NONE {
            nodes[right_next].prev = pos;
        }

        refresh_pair_node(table, &mut nodes, &mut heap, pos);
        let left_prev = nodes[pos].prev;
        if left_prev != NONE {
            refresh_pair_node(table, &mut nodes, &mut heap, left_prev);
        }
    }

    let mut count = 0usize;
    let mut cur = 0usize;
    while cur != NONE {
        if let Some(dst) = out.as_deref_mut() {
            dst.push(nodes[cur].id);
        }
        count += 1;
        cur = nodes[cur].next;
    }
    count
}

#[inline]
fn refresh_pair_node(
    table: &MbtTable,
    nodes: &mut [PairNode],
    heap: &mut BinaryHeap<HeapMerge>,
    pos: usize,
) {
    let next = nodes[pos].next;
    if next != NONE
        && let Some((rank, merged)) = table.lookup_pair(nodes[pos].id, nodes[next].id)
    {
        nodes[pos].next_rank = rank;
        nodes[pos].next_merged = merged;
        heap.push(HeapMerge { rank, pos });
    } else {
        nodes[pos].next_rank = u32::MAX;
        nodes[pos].next_merged = 0;
    }
}
