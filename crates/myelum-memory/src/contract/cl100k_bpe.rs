//! Precompiled `cl100k_base` vocabulary lookup table and exact OpenAI BPE merge counter.
//!
//! Reads the deterministic little-endian Robin Hood hash table (`cl100k_table.bin`) and byte
//! pool (`cl100k_pool.bin`) emitted by `build.rs` with zero runtime parsing, zero `LazyLock`,
//! and zero `unsafe`.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::contract::cl100k::{MAX_PROBE_DIST, MAX_TOKEN_LEN};

const POOL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cl100k_pool.bin"));
const TABLE_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cl100k_table.bin"));
const TABLE_CAP: usize = 131_072;
const TABLE_MASK: usize = TABLE_CAP - 1;
const SMALL_BPE_LIMIT: usize = 100;

const _: () = assert!(TABLE_BYTES.len() == TABLE_CAP * 8);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Merge {
    start: usize,
    rank: u32,
}

impl Ord for Merge {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .rank
            .cmp(&self.rank)
            .then_with(|| other.start.cmp(&self.start))
    }
}

impl PartialOrd for Merge {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct LargeState {
    prev: usize,
    end: usize,
    next_end: usize,
    next_rank: u32,
}

#[inline]
const fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

#[inline]
fn read_slot(idx: usize) -> u64 {
    let base = idx * 8;
    let Some(chunk) = TABLE_BYTES.get(base..base + 8) else {
        return 0;
    };
    let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
        return 0;
    };
    u64::from_le_bytes(arr)
}

#[inline]
pub(crate) fn lookup_rank(key: &[u8]) -> Option<u32> {
    let len = key.len();
    if !(2..=MAX_TOKEN_LEN).contains(&len) {
        return None;
    }
    let h = hash_bytes(key);
    let tag = (h >> 51) & 0x1FFF;
    let mut idx = (h as usize) & TABLE_MASK;
    for dist in 0..=MAX_PROBE_DIST {
        let slot = read_slot(idx);
        if slot == 0 {
            return None;
        }
        let slot_dist = (slot >> 45) & 0x3F;
        if slot_dist < dist {
            return None;
        }
        let slot_len = ((slot >> 20) & 0xFF) as usize;
        let slot_tag = (slot >> 51) & 0x1FFF;
        if slot_len == len && slot_tag == tag {
            let off = (slot & 0xF_FFFF) as usize;
            if POOL.get(off..off + len) == Some(key) {
                return Some(((slot >> 28) & 0x1_FFFF) as u32);
            }
        }
        idx = (idx + 1) & TABLE_MASK;
    }
    None
}

/// Counts the exact number of `cl100k_base` BPE tokens produced from one pre-tokenizer piece.
#[inline]
pub(crate) fn count_piece(piece: &[u8]) -> usize {
    if piece.len() <= 1 {
        return piece.len();
    }
    if lookup_rank(piece).is_some() {
        return 1;
    }
    if piece.len() < SMALL_BPE_LIMIT {
        bpe_count_small(piece)
    } else {
        bpe_count_large(piece)
    }
}

#[inline]
fn lookup_span(piece: &[u8], start: u8, end: u8) -> u32 {
    piece
        .get(usize::from(start)..usize::from(end))
        .and_then(lookup_rank)
        .unwrap_or(u32::MAX)
}

fn bpe_count_small(piece: &[u8]) -> usize {
    let n = piece.len();
    let mut parts = [(0u8, u32::MAX); SMALL_BPE_LIMIT + 1];
    let mut min_rank = u32::MAX;
    let mut min_idx = usize::MAX;

    for i in 0..n - 1 {
        let rank = piece
            .get(i..i + 2)
            .and_then(lookup_rank)
            .unwrap_or(u32::MAX);
        if rank < min_rank {
            min_rank = rank;
            min_idx = i;
        }
        if let Some(slot) = parts.get_mut(i) {
            *slot = (i as u8, rank);
        }
    }
    if let Some(slot) = parts.get_mut(n - 1) {
        *slot = ((n - 1) as u8, u32::MAX);
    }
    if let Some(slot) = parts.get_mut(n) {
        *slot = (n as u8, u32::MAX);
    }
    let mut count = n + 1;

    while min_rank != u32::MAX {
        let i = min_idx;
        if i > 0 {
            let new_rank = if i + 2 < count {
                lookup_span(piece, parts[i - 1].0, parts[i + 2].0)
            } else {
                u32::MAX
            };
            parts[i - 1].1 = new_rank;
        }
        let new_rank = if i + 3 < count {
            lookup_span(piece, parts[i].0, parts[i + 3].0)
        } else {
            u32::MAX
        };
        parts[i].1 = new_rank;
        parts.copy_within(i + 2..count, i + 1);
        count -= 1;

        min_rank = u32::MAX;
        min_idx = usize::MAX;
        for (idx, &(_, r)) in parts.iter().take(count - 1).enumerate() {
            if r < min_rank {
                min_rank = r;
                min_idx = idx;
            }
        }
    }
    count - 1
}

fn update_large_merge(
    piece: &[u8],
    state: &mut [LargeState],
    heap: &mut BinaryHeap<Merge>,
    start: usize,
    next_end: usize,
) {
    let Some(entry) = state.get_mut(start) else {
        return;
    };
    entry.next_end = next_end;
    entry.next_rank = u32::MAX;
    if next_end <= piece.len()
        && let Some(slice) = piece.get(start..next_end)
        && let Some(rank) = lookup_rank(slice)
    {
        heap.push(Merge { start, rank });
        entry.next_rank = rank;
    }
}

fn bpe_count_large(piece: &[u8]) -> usize {
    let n = piece.len();
    let mut state = Vec::with_capacity(n);
    state.push(LargeState {
        prev: usize::MAX,
        end: 1,
        next_end: 2,
        next_rank: u32::MAX,
    });
    let mut heap = BinaryHeap::with_capacity(n);
    for i in 0..n - 1 {
        if let Some(slice) = piece.get(i..i + 2)
            && let Some(rank) = lookup_rank(slice)
            && let Some(st) = state.get_mut(i)
        {
            heap.push(Merge { start: i, rank });
            st.next_rank = rank;
        }
        state.push(LargeState {
            prev: i,
            end: i + 2,
            next_end: i + 3,
            next_rank: u32::MAX,
        });
    }

    let mut tokens = n;
    while let Some(left) = heap.pop() {
        if left.rank == u32::MAX {
            break;
        }
        let Some(left_st) = state.get(left.start) else {
            continue;
        };
        if left_st.next_rank != left.rank {
            continue;
        }
        let left_start = left.start;
        let right_start = left_st.end;
        let right_end = left_st.next_end;
        let Some(right_next_end) = state.get(right_start).map(|s| s.next_end) else {
            continue;
        };
        tokens -= 1;
        if let Some(st) = state.get_mut(left_start) {
            st.end = right_end;
        }
        update_large_merge(piece, &mut state, &mut heap, left_start, right_next_end);
        if let Some(st) = state.get_mut(right_end) {
            st.prev = left_start;
        }
        if left_start > 0
            && let Some(prev_start) = state.get(left_start).map(|s| s.prev)
        {
            update_large_merge(piece, &mut state, &mut heap, prev_start, right_end);
        }
        if let Some(st) = state.get_mut(right_start) {
            st.next_rank = u32::MAX;
        }
    }
    tokens
}
