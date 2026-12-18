//! Mode 1 (`PairMerge`) structural, reachability, added-token, and Kahn merge-graph validation.

use std::collections::{HashSet, VecDeque};

use crate::bpe_table::{
    AddedTokenEntry, FLAG_BYTE_FALLBACK_SP, FLAG_HAS_ADDED_TOKENS, HEADER_LEN, MbtError, MbtHeader,
    hash_u64, pack_pair_key, read_u16_le, read_u32_le, read_u64_le,
};
use crate::bpe_validate::DenseBitset;

pub(crate) fn validate_mode1(
    bytes: &[u8],
    h: &MbtHeader,
) -> Result<Vec<AddedTokenEntry>, MbtError> {
    let vocab = h.vocab_count as usize;
    let mut piece_len = vec![0u32; vocab];

    let require_bf = (h.flags & FLAG_BYTE_FALLBACK_SP) != 0;
    for b in 0..256usize {
        let id = read_u32_le(bytes, HEADER_LEN + b * 4)
            .ok_or(MbtError::CorruptTable("truncated byte_fallback"))?;
        if id == u32::MAX {
            if require_bf {
                return Err(MbtError::CorruptTable("missing byte_fallback entry"));
            }
        } else if id >= h.vocab_count {
            return Err(MbtError::CorruptTable("byte_fallback id >= vocab_count"));
        } else {
            piece_len[id as usize] = piece_len[id as usize].max(1);
        }
    }

    validate_char_slots(bytes, h, &mut piece_len)?;
    let added = parse_and_validate_added(bytes, h, &mut piece_len)?;
    let merges = validate_pair_slots(bytes, h)?;
    validate_merge_graph_lengths(&merges, &mut piece_len, u32::from(h.max_piece_len))?;
    Ok(added)
}

fn validate_char_slots(bytes: &[u8], h: &MbtHeader, piece_len: &mut [u32]) -> Result<(), MbtError> {
    let count = h.table_a_count as usize;
    let mask = count - 1;
    let off = h.table_a_offset as usize;
    let mut occupied = 0usize;

    for i in 0..count {
        let slot = read_u64_le(bytes, off + i * 8)
            .ok_or(MbtError::CorruptTable("truncated char_slots"))?;
        if (slot >> 63) == 0 {
            if slot != 0 {
                return Err(MbtError::CorruptTable("non-zero empty char_slot"));
            }
            continue;
        }
        occupied += 1;
        let cp = ((slot >> 32) & 0x7FFF_FFFF) as u32;
        let ch = char::from_u32(cp).ok_or(MbtError::CorruptTable(
            "invalid Unicode scalar in char_slots",
        ))?;
        let id = (slot & 0xFFFF_FFFF) as u32;
        if id >= h.vocab_count {
            return Err(MbtError::CorruptTable("char_slot token_id >= vocab_count"));
        }
        let ch_len = ch.len_utf8() as u32;
        if ch_len > u32::from(h.max_piece_len) {
            return Err(MbtError::CorruptTable("char UTF-8 length > max_piece_len"));
        }
        piece_len[id as usize] = piece_len[id as usize].max(ch_len);

        let ideal = (hash_u64(u64::from(cp)) as usize) & mask;
        let dist = i.wrapping_sub(ideal) & mask;
        if dist >= h.max_probe as usize {
            return Err(MbtError::CorruptTable("char_slot probe dist >= max_probe"));
        }
        for step in 0..dist {
            let probe_idx = (ideal + step) & mask;
            let other = read_u64_le(bytes, off + probe_idx * 8)
                .ok_or(MbtError::CorruptTable("char probe out of bounds"))?;
            if other == 0 {
                return Err(MbtError::CorruptTable("unreachable displaced char_slot"));
            }
            if (((other >> 32) & 0x7FFF_FFFF) as u32) == cp {
                return Err(MbtError::CorruptTable("duplicate key in char_slots"));
            }
        }
    }

    if occupied >= count || occupied.saturating_mul(4) > count.saturating_mul(3) {
        return Err(MbtError::CorruptTable(
            "char_slots exceeds 3/4 load factor or lacks empty slot",
        ));
    }
    Ok(())
}

fn validate_pair_slots(bytes: &[u8], h: &MbtHeader) -> Result<Vec<(u32, u32, u32)>, MbtError> {
    let count = h.table_b_count as usize;
    let mask = count - 1;
    let keys_off = h.table_b_offset as usize;
    let ranks_off = keys_off + count * 8;
    let mut occupied = 0usize;

    for i in 0..count {
        let slot = read_u64_le(bytes, keys_off + i * 8)
            .ok_or(MbtError::CorruptTable("truncated pair_keys"))?;
        if (slot >> 63) != 0 {
            occupied += 1;
        }
    }
    if occupied >= count || occupied.saturating_mul(4) > count.saturating_mul(3) {
        return Err(MbtError::CorruptTable(
            "pair_keys exceeds 3/4 load factor or lacks empty slot",
        ));
    }

    let mut rank_seen = DenseBitset::new(occupied);
    let mut merges = Vec::with_capacity(occupied);
    for i in 0..count {
        let slot = read_u64_le(bytes, keys_off + i * 8)
            .ok_or(MbtError::CorruptTable("truncated pair_keys"))?;
        let rank = read_u32_le(bytes, ranks_off + i * 4)
            .ok_or(MbtError::CorruptTable("truncated pair_ranks"))?;
        if (slot >> 63) == 0 {
            if slot != 0 || rank != u32::MAX {
                return Err(MbtError::CorruptTable("non-canonical empty pair slot"));
            }
            continue;
        }
        let left = ((slot >> 42) & 0x1F_FFFF) as u32;
        let right = ((slot >> 21) & 0x1F_FFFF) as u32;
        let merged = (slot & 0x1F_FFFF) as u32;
        if left >= h.vocab_count || right >= h.vocab_count || merged >= h.vocab_count {
            return Err(MbtError::CorruptTable("pair slot token id >= vocab_count"));
        }
        if left == merged || right == merged {
            return Err(MbtError::CorruptTable("self-referential merge cycle"));
        }
        if (rank as usize) >= occupied || !rank_seen.insert(rank as usize) {
            return Err(MbtError::CorruptTable(
                "pair_rank out of range or duplicate",
            ));
        }

        let ideal = (hash_u64(pack_pair_key(left, right)) as usize) & mask;
        let dist = i.wrapping_sub(ideal) & mask;
        if dist >= h.max_probe as usize {
            return Err(MbtError::CorruptTable("pair_key probe dist >= max_probe"));
        }
        let target_hi = slot & !0x1F_FFFFu64;
        for step in 0..dist {
            let probe_idx = (ideal + step) & mask;
            let other = read_u64_le(bytes, keys_off + probe_idx * 8)
                .ok_or(MbtError::CorruptTable("pair probe out of bounds"))?;
            if other == 0 {
                return Err(MbtError::CorruptTable("unreachable displaced pair_key"));
            }
            if (other & !0x1F_FFFFu64) == target_hi {
                return Err(MbtError::CorruptTable("duplicate key in pair_keys"));
            }
        }
        merges.push((left, right, merged));
    }
    Ok(merges)
}

fn parse_and_validate_added(
    bytes: &[u8],
    h: &MbtHeader,
    piece_len: &mut [u32],
) -> Result<Vec<AddedTokenEntry>, MbtError> {
    if (h.flags & FLAG_HAS_ADDED_TOKENS) == 0 {
        return Ok(Vec::new());
    }
    let aux_start = h.aux_offset as usize;
    let aux_end = aux_start + (h.aux_len as usize);
    let count = usize::from(
        read_u16_le(bytes, aux_start)
            .ok_or(MbtError::CorruptTable("missing added_tokens count"))?,
    );
    let mut cursor = aux_start + 2;
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(count);
    let mut entries = Vec::with_capacity(count);

    for _ in 0..count {
        let id = read_u32_le(bytes, cursor).ok_or(MbtError::CorruptTable("truncated added id"))?;
        let len = usize::from(
            read_u16_le(bytes, cursor + 4).ok_or(MbtError::CorruptTable("truncated added len"))?,
        );
        cursor += 6;
        let end = cursor
            .checked_add(len)
            .ok_or(MbtError::CorruptTable("added token length overflow"))?;
        if end > aux_end {
            return Err(MbtError::CorruptTable("added token extends past aux"));
        }
        if id >= h.vocab_count {
            return Err(MbtError::CorruptTable("added token id >= vocab_count"));
        }
        if len == 0 || len > usize::from(h.max_piece_len) {
            return Err(MbtError::CorruptTable(
                "added token len out of 1..=max_piece_len",
            ));
        }
        let slice = &bytes[cursor..end];
        if std::str::from_utf8(slice).is_err() {
            return Err(MbtError::CorruptTable("added token is not valid UTF-8"));
        }
        if !seen.insert(slice) {
            return Err(MbtError::CorruptTable("duplicate added token content"));
        }
        piece_len[id as usize] = piece_len[id as usize].max(len as u32);
        entries.push(AddedTokenEntry {
            id,
            offset: cursor,
            len,
        });
        cursor = end;
    }
    if cursor != aux_end {
        return Err(MbtError::CorruptTable("trailing bytes in added_tokens aux"));
    }
    Ok(entries)
}

/// Exact O(V + E) Kahn topological merge-graph validation: rejects cycles, unreachable merges,
/// and any producible token exceeding `max_piece_len`.
fn validate_merge_graph_lengths(
    merges: &[(u32, u32, u32)],
    piece_len: &mut [u32],
    max_piece_len: u32,
) -> Result<(), MbtError> {
    let vocab = piece_len.len();
    let mut out_count = vec![0u32; vocab];
    let mut in_degree = vec![0u32; vocab];
    let mut merge_ready = vec![0u8; merges.len()];

    for (idx, &(left, right, merged)) in merges.iter().enumerate() {
        let l = left as usize;
        let r = right as usize;
        let m = merged as usize;
        if l == r {
            out_count[l] += 1;
            in_degree[m] += 1;
            merge_ready[idx] = 1;
        } else {
            out_count[l] += 1;
            out_count[r] += 1;
            in_degree[m] += 2;
            merge_ready[idx] = 2;
        }
    }

    let mut offsets = vec![0usize; vocab + 1];
    for u in 0..vocab {
        offsets[u + 1] = offsets[u] + out_count[u] as usize;
    }
    let mut cursor = offsets[..vocab].to_vec();
    let mut adj = vec![0u32; offsets[vocab]];
    for (idx, &(left, right, _)) in merges.iter().enumerate() {
        let idx_u32 = idx as u32;
        let l = left as usize;
        adj[cursor[l]] = idx_u32;
        cursor[l] += 1;
        if right != left {
            let r = right as usize;
            adj[cursor[r]] = idx_u32;
            cursor[r] += 1;
        }
    }

    let mut queue: VecDeque<usize> = VecDeque::new();
    for (u, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(u);
        }
    }

    let mut processed = 0usize;
    while let Some(u) = queue.pop_front() {
        for &m_idx in &adj[offsets[u]..offsets[u + 1]] {
            let idx = m_idx as usize;
            let (left, right, merged) = merges[idx];
            merge_ready[idx] -= 1;
            if merge_ready[idx] == 0 {
                propagate_merge_len(left, right, merged, piece_len, max_piece_len)?;
                processed += 1;
            }
            let m = merged as usize;
            in_degree[m] -= 1;
            if in_degree[m] == 0 {
                queue.push_back(m);
            }
        }
    }

    if processed != merges.len() {
        return Err(MbtError::CorruptTable("cycle detected in merge graph"));
    }
    Ok(())
}

fn propagate_merge_len(
    left: u32,
    right: u32,
    merged: u32,
    piece_len: &mut [u32],
    max_piece_len: u32,
) -> Result<(), MbtError> {
    let pl = piece_len[left as usize];
    let pr = piece_len[right as usize];
    if pl == 0 || pr == 0 {
        return Err(MbtError::CorruptTable("unreachable merge operand"));
    }
    let combined = pl
        .checked_add(pr)
        .ok_or(MbtError::CorruptTable("merged piece length overflow"))?;
    if combined > max_piece_len {
        return Err(MbtError::CorruptTable(
            "merge graph produces token exceeding max_piece_len",
        ));
    }
    let m = merged as usize;
    piece_len[m] = piece_len[m].max(combined);
    Ok(())
}
