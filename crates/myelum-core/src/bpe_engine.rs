//! Universal BPE execution engine: dispatch and Mode 0 (`PieceRank`).

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::bpe_engine_mode1::run_mode1;
use crate::bpe_pretok::PretokIter;
use crate::bpe_table::{MbtMode, MbtTable};

pub(crate) const NONE: usize = usize::MAX;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct HeapMerge {
    pub(crate) rank: u32,
    pub(crate) pos: usize,
}

impl Ord for HeapMerge {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .rank
            .cmp(&self.rank)
            .then_with(|| other.pos.cmp(&self.pos))
    }
}

impl PartialOrd for HeapMerge {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(crate) fn encode(table: &MbtTable, text: &str, with_special: bool) -> Vec<u32> {
    let mut out = Vec::with_capacity(text.len() / 3 + 8);
    run(table, text, with_special, Some(&mut out));
    out
}

pub(crate) fn count(table: &MbtTable, text: &str, with_special: bool) -> usize {
    run(table, text, with_special, None)
}

fn run(table: &MbtTable, text: &str, with_special: bool, out: Option<&mut Vec<u32>>) -> usize {
    if text.is_empty() {
        return 0;
    }
    match table.header().mode {
        MbtMode::PieceRank => run_mode0(table, text, out),
        MbtMode::PairMerge => run_mode1(table, text, with_special, out),
    }
}

fn run_mode0(table: &MbtTable, text: &str, mut out: Option<&mut Vec<u32>>) -> usize {
    let pretok = table.header().pretokenizer;
    let max_len = table.max_piece_len();
    let mut total = 0usize;

    for piece in PretokIter::new(text, pretok) {
        if piece.len() <= max_len
            && let Some(rank) = table.lookup_piece(piece)
        {
            if let Some(buf) = out.as_deref_mut() {
                buf.push(rank);
            }
            total += 1;
            continue;
        }
        if piece.len() >= 64
            && piece.iter().all(|&b| b == piece[0])
            && let Some(n) = try_mode0_uniform_run(table, piece[0], piece.len(), out.as_deref_mut())
        {
            total += n;
            continue;
        }
        if piece.len() < 100 {
            total += mode0_merge_small(table, piece, out.as_deref_mut());
        } else {
            total += mode0_merge_large(table, piece, out.as_deref_mut());
        }
    }
    total
}

/// Exact O(log N) BPE on a pure single-byte run `b^count` whenever the rank monotonicity
/// invariant (`rank(T', T) > rank(T, T)` and `rank(T', T') > rank(T, T)`) holds dynamically.
/// Falls back to general heap BPE (`None`) if any inversion violates the invariant.
fn try_mode0_uniform_run(
    table: &MbtTable,
    byte: u8,
    count: usize,
    out: Option<&mut Vec<u32>>,
) -> Option<usize> {
    let max_len = table.max_piece_len().min(255);
    let buf = [byte; 255];
    let rank_len = |len: usize| -> Option<u32> {
        if len == 0 || len > max_len {
            return None;
        }
        table.lookup_piece(&buf[..len])
    };

    let mut q = count;
    let mut t_len = 1usize;
    let mut suffix: Vec<usize> = Vec::with_capacity(16);

    loop {
        while suffix.first() == Some(&t_len) {
            suffix.remove(0);
            q += 1;
        }
        let r_tt = if q >= 2 {
            rank_len(t_len.saturating_mul(2)).unwrap_or(u32::MAX)
        } else {
            u32::MAX
        };
        let r_ts0 = if q >= 1
            && let Some(&s0) = suffix.first()
        {
            rank_len(t_len.saturating_add(s0)).unwrap_or(u32::MAX)
        } else {
            u32::MAX
        };
        let mut r_s = u32::MAX;
        let mut best_s = 0usize;
        for (j, win) in suffix.windows(2).enumerate() {
            let r = rank_len(win[0].saturating_add(win[1])).unwrap_or(u32::MAX);
            if r < r_s {
                r_s = r;
                best_s = j;
            }
        }

        let min_r = r_tt.min(r_ts0).min(r_s);
        if min_r == u32::MAX {
            break;
        }
        if r_tt == min_r {
            if r_tt >= r_ts0 || r_tt >= r_s {
                return None;
            }
            let t_new = t_len.checked_mul(2)?;
            let r_new_t = rank_len(t_new.saturating_add(t_len)).unwrap_or(u32::MAX);
            let r_new_new = rank_len(t_new.saturating_mul(2)).unwrap_or(u32::MAX);
            if r_new_t <= r_tt || r_new_new <= r_tt {
                return None;
            }
            if !q.is_multiple_of(2) {
                suffix.insert(0, t_len);
            }
            q /= 2;
            t_len = t_new;
        } else if r_ts0 == min_r {
            q -= 1;
            suffix[0] += t_len;
        } else {
            suffix[best_s] += suffix[best_s + 1];
            suffix.remove(best_s + 1);
        }
    }

    let t_rank = if q > 0 { rank_len(t_len)? } else { 0 };
    if let Some(dst) = out {
        dst.reserve(q + suffix.len());
        dst.extend(std::iter::repeat_n(t_rank, q));
        for &s_len in &suffix {
            dst.push(rank_len(s_len)?);
        }
    } else {
        for &s_len in &suffix {
            let _ = rank_len(s_len)?;
        }
    }
    Some(q + suffix.len())
}

fn mode0_merge_small(table: &MbtTable, piece: &[u8], out: Option<&mut Vec<u32>>) -> usize {
    let mut parts: Vec<(usize, u32)> = Vec::with_capacity(piece.len() + 1);
    let mut min_rank = (u32::MAX, usize::MAX);
    for i in 0..piece.len().saturating_sub(1) {
        let rank = table.lookup_piece(&piece[i..i + 2]).unwrap_or(u32::MAX);
        if rank < min_rank.0 {
            min_rank = (rank, i);
        }
        parts.push((i, rank));
    }
    parts.push((piece.len().saturating_sub(1), u32::MAX));
    parts.push((piece.len(), u32::MAX));

    let get_rank = |parts: &[(usize, u32)], i: usize| -> u32 {
        if i + 3 < parts.len() {
            table
                .lookup_piece(&piece[parts[i].0..parts[i + 3].0])
                .unwrap_or(u32::MAX)
        } else {
            u32::MAX
        }
    };

    while min_rank.0 != u32::MAX {
        let i = min_rank.1;
        if i > 0 {
            parts[i - 1].1 = get_rank(&parts, i - 1);
        }
        parts[i].1 = get_rank(&parts, i);
        parts.remove(i + 1);

        min_rank = (u32::MAX, usize::MAX);
        for (idx, &(_, rank)) in parts[..parts.len().saturating_sub(1)].iter().enumerate() {
            if rank < min_rank.0 {
                min_rank = (rank, idx);
            }
        }
    }

    let count = parts.len().saturating_sub(1);
    if let Some(dst) = out {
        for win in parts.windows(2) {
            let rank = table
                .lookup_piece(&piece[win[0].0..win[1].0])
                .unwrap_or(u32::MAX);
            dst.push(rank);
        }
    }
    count
}

struct Mode0State {
    prev: usize,
    end: usize,
    next_end: usize,
    next_rank: u32,
    cur_rank: u32,
}

fn mode0_merge_large(table: &MbtTable, piece: &[u8], mut out: Option<&mut Vec<u32>>) -> usize {
    let mut state = Vec::with_capacity(piece.len());
    state.push(Mode0State {
        prev: NONE,
        end: 1,
        next_end: 2,
        next_rank: u32::MAX,
        cur_rank: u32::MAX,
    });

    let mut heap = BinaryHeap::with_capacity(piece.len());
    for i in 0..piece.len().saturating_sub(1) {
        if let Some(rank) = table.lookup_piece(&piece[i..i + 2]) {
            heap.push(HeapMerge { rank, pos: i });
            state[i].next_rank = rank;
        }
        state.push(Mode0State {
            prev: i,
            end: i + 2,
            next_end: i + 3,
            next_rank: u32::MAX,
            cur_rank: u32::MAX,
        });
    }

    let potential = |state: &mut [Mode0State],
                     heap: &mut BinaryHeap<HeapMerge>,
                     start: usize,
                     next_end: usize| {
        state[start].next_end = next_end;
        state[start].next_rank = u32::MAX;
        if next_end <= piece.len()
            && let Some(rank) = table.lookup_piece(&piece[start..next_end])
        {
            heap.push(HeapMerge { rank, pos: start });
            state[start].next_rank = rank;
        }
    };

    while let Some(top) = heap.pop() {
        if top.rank == u32::MAX {
            break;
        }
        if top.rank != state[top.pos].next_rank {
            continue;
        }
        let left_start = top.pos;
        let right_start = state[left_start].end;
        let right_end = state[left_start].next_end;
        let right_next_end = state[right_start].next_end;

        state[left_start].cur_rank = state[left_start].next_rank;
        state[left_start].end = right_end;
        potential(&mut state, &mut heap, left_start, right_next_end);
        if right_end < state.len() {
            state[right_end].prev = left_start;
        }
        if left_start > 0 {
            let prev_start = state[left_start].prev;
            potential(&mut state, &mut heap, prev_start, right_end);
        }
        state[right_start].next_rank = u32::MAX;
    }

    let mut count = 0usize;
    let mut i = 0usize;
    while i < state.len() {
        if let Some(dst) = out.as_deref_mut() {
            let rank = if state[i].cur_rank != u32::MAX {
                state[i].cur_rank
            } else {
                table
                    .lookup_piece(&piece[i..state[i].end])
                    .unwrap_or(u32::MAX)
            };
            dst.push(rank);
        }
        count += 1;
        i = state[i].end;
    }
    count
}
