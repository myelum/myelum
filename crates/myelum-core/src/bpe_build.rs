//! `.mbt` v1 binary table builders for Mode 1 (`PairMerge` / HF BPE) and tests.

use crate::bpe_table::{
    FLAG_BYTE_FALLBACK_SP, FLAG_HAS_ADDED_TOKENS, HEADER_LEN, MAX_MODE0_VOCAB, MAX_MODE1_VOCAB,
    MAX_POOL_LEN, MAX_PROBE_LIMIT, MBT_MAGIC, MBT_VERSION, MODE_PAIR_MERGE, MODE_PIECE_RANK,
    MbtError, PRETOK_GEMMA4_SP, TABLE_A_OFFSET, hash_bytes, hash_u64, pack_pair_key,
};
use crate::sha256::Sha256;

/// Input specification for compiling a Mode 1 (`PairMerge` / Gemma 4 SentencePiece) `.mbt` v1 file.
#[derive(Debug)]
pub struct Mode1Spec<'a> {
    pub vocab_count: u32,
    pub max_piece_len: u16,
    pub byte_fallback: &'a [u32; 256],
    pub byte_fallback_sp: bool,
    pub chars: &'a [(char, u32)],
    pub merges: &'a [(u32, u32, u32, u32)], // (left_id, right_id, merged_id, rank)
    pub added_tokens: &'a [(u32, &'a str)],
}

/// Serialize a Mode 1 (`PairMerge`) `.mbt` v1 binary image with integrity SHA-256.
pub fn build_mode1_mbt(spec: &Mode1Spec<'_>) -> Result<Vec<u8>, MbtError> {
    if spec.vocab_count == 0 || spec.vocab_count > MAX_MODE1_VOCAB {
        return Err(MbtError::CorruptTable(
            "mode 1 vocab_count out of 21-bit range",
        ));
    }
    if spec.max_piece_len == 0 {
        return Err(MbtError::CorruptTable("max_piece_len must be >= 1"));
    }

    let (char_slots, char_probe) = place_char_slots(spec.chars)?;
    let (pair_keys, pair_ranks, pair_probe) = place_pair_slots(spec.merges)?;
    let max_probe = char_probe.max(pair_probe).max(1);
    if max_probe > MAX_PROBE_LIMIT {
        return Err(MbtError::CorruptTable("probe distance exceeded 256"));
    }

    let aux = encode_added_tokens(spec.added_tokens)?;
    let mut flags = 0u16;
    if spec.byte_fallback_sp {
        flags |= FLAG_BYTE_FALLBACK_SP;
    }
    if !spec.added_tokens.is_empty() {
        flags |= FLAG_HAS_ADDED_TOKENS;
    }

    let table_a_count = u32::try_from(char_slots.len())
        .map_err(|_| MbtError::CorruptTable("char table overflow"))?;
    let table_b_count = u32::try_from(pair_keys.len())
        .map_err(|_| MbtError::CorruptTable("pair table overflow"))?;
    let table_a_bytes = table_a_count
        .checked_mul(8)
        .ok_or(MbtError::CorruptTable("table_a size overflow"))?;
    let table_b_offset = TABLE_A_OFFSET
        .checked_add(table_a_bytes)
        .ok_or(MbtError::CorruptTable("table_b offset overflow"))?;
    let table_b_bytes = table_b_count
        .checked_mul(12)
        .ok_or(MbtError::CorruptTable("table_b size overflow"))?;
    let aux_offset = table_b_offset
        .checked_add(table_b_bytes)
        .ok_or(MbtError::CorruptTable("aux offset overflow"))?;
    let aux_len = u32::try_from(aux.len()).map_err(|_| MbtError::CorruptTable("aux overflow"))?;
    let total_len = aux_offset
        .checked_add(aux_len)
        .ok_or(MbtError::CorruptTable("total file size overflow"))?;

    let mut out = Vec::with_capacity(total_len as usize);
    let header_params = HeaderWriteParams {
        mode: MODE_PAIR_MERGE,
        pretokenizer: PRETOK_GEMMA4_SP,
        flags,
        max_piece_len: spec.max_piece_len,
        vocab_count: spec.vocab_count,
        table_a_count,
        table_b_offset,
        table_b_count,
        aux_offset,
        aux_len,
        max_probe,
    };
    write_header(&mut out, &header_params);
    for &id in spec.byte_fallback {
        out.extend_from_slice(&id.to_le_bytes());
    }
    for &slot in &char_slots {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    for &slot in &pair_keys {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    for &rank in &pair_ranks {
        out.extend_from_slice(&rank.to_le_bytes());
    }
    out.extend_from_slice(&aux);
    stamp_integrity_sha256(&mut out)?;
    Ok(out)
}

/// Serialize a Mode 0 (`PieceRank`) `.mbt` v1 binary image (for unit and negative validation tests).
pub fn build_mode0_mbt(
    pretokenizer: u8,
    max_piece_len: u16,
    vocab_count: u32,
    single_byte: &[u32; 256],
    multi_pieces: &[(&[u8], u32)],
) -> Result<Vec<u8>, MbtError> {
    if vocab_count == 0 || vocab_count > MAX_MODE0_VOCAB {
        return Err(MbtError::CorruptTable("mode 0 vocab_count out of range"));
    }
    if max_piece_len == 0 || max_piece_len > 255 {
        return Err(MbtError::CorruptTable("mode 0 max_piece_len out of range"));
    }

    let mut pool = Vec::new();
    let mut indexed: Vec<(u32, u8, u32)> = Vec::with_capacity(multi_pieces.len());
    for &(piece, rank) in multi_pieces {
        let off = u32::try_from(pool.len()).map_err(|_| MbtError::CorruptTable("pool overflow"))?;
        let len = u8::try_from(piece.len()).map_err(|_| MbtError::CorruptTable("piece len"))?;
        pool.extend_from_slice(piece);
        indexed.push((off, len, rank));
    }
    if pool.len() >= MAX_POOL_LEN {
        return Err(MbtError::CorruptTable("pool exceeds 24-bit limit"));
    }

    let (slots, max_probe) = place_mode0_slots(&pool, &indexed)?;
    let table_a_count =
        u32::try_from(slots.len()).map_err(|_| MbtError::CorruptTable("table_a overflow"))?;
    let table_b_offset = TABLE_A_OFFSET
        .checked_add(
            table_a_count
                .checked_mul(8)
                .ok_or(MbtError::CorruptTable("table_a bytes overflow"))?,
        )
        .ok_or(MbtError::CorruptTable("table_b offset overflow"))?;
    let table_b_count =
        u32::try_from(pool.len()).map_err(|_| MbtError::CorruptTable("pool len overflow"))?;
    let aux_offset = table_b_offset
        .checked_add(table_b_count)
        .ok_or(MbtError::CorruptTable("aux offset overflow"))?;

    let mut out = Vec::with_capacity(aux_offset as usize);
    let header_params = HeaderWriteParams {
        mode: MODE_PIECE_RANK,
        pretokenizer,
        flags: 0,
        max_piece_len,
        vocab_count,
        table_a_count,
        table_b_offset,
        table_b_count,
        aux_offset,
        aux_len: 0,
        max_probe,
    };
    write_header(&mut out, &header_params);
    for &rank in single_byte {
        out.extend_from_slice(&rank.to_le_bytes());
    }
    for &slot in &slots {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    out.extend_from_slice(&pool);
    stamp_integrity_sha256(&mut out)?;
    Ok(out)
}

/// Recompute and write `integrity_sha256 = SHA-256(bytes[0..48] || bytes[80..])` in place.
pub fn stamp_integrity_sha256(bytes: &mut [u8]) -> Result<(), MbtError> {
    if bytes.len() < HEADER_LEN {
        return Err(MbtError::CorruptTable("buffer shorter than 80-byte header"));
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes[0..48]);
    hasher.update(&bytes[HEADER_LEN..]);
    let digest = hasher.finalize();
    bytes[48..80].copy_from_slice(&digest);
    Ok(())
}

struct HeaderWriteParams {
    mode: u8,
    pretokenizer: u8,
    flags: u16,
    max_piece_len: u16,
    vocab_count: u32,
    table_a_count: u32,
    table_b_offset: u32,
    table_b_count: u32,
    aux_offset: u32,
    aux_len: u32,
    max_probe: u32,
}

fn write_header(out: &mut Vec<u8>, p: &HeaderWriteParams) {
    out.extend_from_slice(&MBT_MAGIC);
    out.extend_from_slice(&MBT_VERSION.to_le_bytes());
    out.push(p.mode);
    out.push(p.pretokenizer);
    out.extend_from_slice(&p.flags.to_le_bytes());
    out.extend_from_slice(&p.max_piece_len.to_le_bytes());
    out.extend_from_slice(&p.vocab_count.to_le_bytes());
    out.extend_from_slice(&TABLE_A_OFFSET.to_le_bytes());
    out.extend_from_slice(&p.table_a_count.to_le_bytes());
    out.extend_from_slice(&p.table_b_offset.to_le_bytes());
    out.extend_from_slice(&p.table_b_count.to_le_bytes());
    out.extend_from_slice(&p.aux_offset.to_le_bytes());
    out.extend_from_slice(&p.aux_len.to_le_bytes());
    out.extend_from_slice(&p.max_probe.to_le_bytes());
    out.extend_from_slice(&[0u8; 32]);
}

fn min_slots_ratio(occupied: usize, num: usize, den: usize) -> Result<usize, MbtError> {
    let mut cap = 2usize;
    while occupied >= cap || occupied.saturating_mul(den) > cap.saturating_mul(num) {
        cap = cap
            .checked_mul(2)
            .ok_or(MbtError::CorruptTable("slot count overflow"))?;
    }
    Ok(cap)
}

fn find_empty_slot(slots: &[u64], ideal: usize, mask: usize) -> Option<(usize, usize)> {
    for dist in 0..(MAX_PROBE_LIMIT as usize) {
        let idx = (ideal + dist) & mask;
        if slots[idx] == 0 {
            return Some((idx, dist));
        }
    }
    None
}

fn place_mode0_slots(pool: &[u8], indexed: &[(u32, u8, u32)]) -> Result<(Vec<u64>, u32), MbtError> {
    let mut cap = min_slots_ratio(indexed.len(), 7, 8)?;
    loop {
        let mask = cap - 1;
        let mut slots = vec![0u64; cap];
        let mut worst = 0usize;
        let mut ok = true;
        for &(off, len, rank) in indexed {
            let piece = pool
                .get(off as usize..off as usize + usize::from(len))
                .ok_or(MbtError::CorruptTable("pool slice out of bounds"))?;
            let ideal = (hash_bytes(piece) as usize) & mask;
            let Some((idx, dist)) = find_empty_slot(&slots, ideal, mask) else {
                ok = false;
                break;
            };
            slots[idx] = (1u64 << 63)
                | (u64::from(rank & 0x7FFF_FFFF) << 32)
                | (u64::from(len) << 24)
                | u64::from(off & 0x00FF_FFFF);
            worst = worst.max(dist);
        }
        if ok {
            let max_probe = u32::try_from(worst + 1)
                .map_err(|_| MbtError::CorruptTable("max_probe overflow"))?;
            return Ok((slots, max_probe));
        }
        cap = cap
            .checked_mul(2)
            .ok_or(MbtError::CorruptTable("mode 0 slot cap overflow"))?;
    }
}

fn place_char_slots(chars: &[(char, u32)]) -> Result<(Vec<u64>, u32), MbtError> {
    let mut cap = min_slots_ratio(chars.len(), 3, 4)?;
    loop {
        let mask = cap - 1;
        let mut slots = vec![0u64; cap];
        let mut worst = 0usize;
        let mut ok = true;
        for &(ch, token_id) in chars {
            let cp = ch as u32;
            let ideal = (hash_u64(u64::from(cp)) as usize) & mask;
            let Some((idx, dist)) = find_empty_slot(&slots, ideal, mask) else {
                ok = false;
                break;
            };
            slots[idx] = (1u64 << 63) | (u64::from(cp) << 32) | u64::from(token_id);
            worst = worst.max(dist);
        }
        if ok {
            let max_probe = u32::try_from(worst + 1)
                .map_err(|_| MbtError::CorruptTable("char max_probe overflow"))?;
            return Ok((slots, max_probe));
        }
        cap = cap
            .checked_mul(2)
            .ok_or(MbtError::CorruptTable("char slot cap overflow"))?;
    }
}

fn place_pair_slots(
    merges: &[(u32, u32, u32, u32)],
) -> Result<(Vec<u64>, Vec<u32>, u32), MbtError> {
    let mut cap = min_slots_ratio(merges.len(), 3, 4)?;
    loop {
        let mask = cap - 1;
        let mut keys = vec![0u64; cap];
        let mut ranks = vec![u32::MAX; cap];
        let mut worst = 0usize;
        let mut ok = true;
        for &(left, right, merged, rank) in merges {
            let ideal = (hash_u64(pack_pair_key(left, right)) as usize) & mask;
            let Some((idx, dist)) = find_empty_slot(&keys, ideal, mask) else {
                ok = false;
                break;
            };
            keys[idx] = (1u64 << 63)
                | (u64::from(left & 0x1F_FFFF) << 42)
                | (u64::from(right & 0x1F_FFFF) << 21)
                | u64::from(merged & 0x1F_FFFF);
            ranks[idx] = rank;
            worst = worst.max(dist);
        }
        if ok {
            let max_probe = u32::try_from(worst + 1)
                .map_err(|_| MbtError::CorruptTable("pair max_probe overflow"))?;
            return Ok((keys, ranks, max_probe));
        }
        cap = cap
            .checked_mul(2)
            .ok_or(MbtError::CorruptTable("pair slot cap overflow"))?;
    }
}

fn encode_added_tokens(tokens: &[(u32, &str)]) -> Result<Vec<u8>, MbtError> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let count =
        u16::try_from(tokens.len()).map_err(|_| MbtError::CorruptTable("too many added tokens"))?;
    let mut aux = Vec::new();
    aux.extend_from_slice(&count.to_le_bytes());
    for &(id, content) in tokens {
        let len = u16::try_from(content.len())
            .map_err(|_| MbtError::CorruptTable("added token length overflow"))?;
        aux.extend_from_slice(&id.to_le_bytes());
        aux.extend_from_slice(&len.to_le_bytes());
        aux.extend_from_slice(content.as_bytes());
    }
    Ok(aux)
}
