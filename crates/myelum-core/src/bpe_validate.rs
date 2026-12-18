//! Strict structural, cryptographic, and reachability validation for `.mbt` v1 headers and Mode 0.

use crate::bpe_table::{
    AddedTokenEntry, FLAG_BYTE_FALLBACK_SP, FLAG_HAS_ADDED_TOKENS, HEADER_LEN, MAX_MODE0_VOCAB,
    MAX_MODE1_VOCAB, MAX_POOL_LEN, MAX_PROBE_LIMIT, MBT_MAGIC, MBT_VERSION, MODE_PAIR_MERGE,
    MODE_PIECE_RANK, MbtError, MbtHeader, MbtMode, PRETOK_CL100K, PRETOK_GEMMA4_SP, PRETOK_O200K,
    Pretokenizer, TABLE_A_OFFSET, hash_bytes, read_u16_le, read_u32_le, read_u64_le,
};
use crate::bpe_validate_mode1::validate_mode1;
use crate::sha256::Sha256;

/// Fast header-only parser strictly for compile-time embedded Mode 0 tables.
pub(crate) fn parse_header_fast(bytes: &[u8]) -> Result<MbtHeader, MbtError> {
    if bytes.len() < HEADER_LEN {
        return Err(MbtError::CorruptTable("file shorter than 80-byte header"));
    }
    if bytes.get(0..8) != Some(MBT_MAGIC.as_slice()) {
        return Err(MbtError::CorruptTable("bad .mbt magic"));
    }
    let version = read_u16_le(bytes, 8).ok_or(MbtError::CorruptTable("missing version"))?;
    if version != MBT_VERSION {
        return Err(MbtError::CorruptTable("unsupported .mbt version"));
    }
    let mode = match bytes[10] {
        MODE_PIECE_RANK => MbtMode::PieceRank,
        MODE_PAIR_MERGE => MbtMode::PairMerge,
        _ => return Err(MbtError::CorruptTable("unknown .mbt mode")),
    };
    let pretokenizer = match bytes[11] {
        PRETOK_O200K => Pretokenizer::O200k,
        PRETOK_CL100K => Pretokenizer::Cl100k,
        PRETOK_GEMMA4_SP => Pretokenizer::Gemma4Sp,
        _ => return Err(MbtError::CorruptTable("unknown pretokenizer")),
    };
    let flags = read_u16_le(bytes, 12).ok_or(MbtError::CorruptTable("missing flags"))?;
    let max_piece_len =
        read_u16_le(bytes, 14).ok_or(MbtError::CorruptTable("missing max_piece_len"))?;
    let vocab_count =
        read_u32_le(bytes, 16).ok_or(MbtError::CorruptTable("missing vocab_count"))?;
    let table_a_offset =
        read_u32_le(bytes, 20).ok_or(MbtError::CorruptTable("missing table_a_offset"))?;
    let table_a_count =
        read_u32_le(bytes, 24).ok_or(MbtError::CorruptTable("missing table_a_count"))?;
    let table_b_offset =
        read_u32_le(bytes, 28).ok_or(MbtError::CorruptTable("missing table_b_offset"))?;
    let table_b_count =
        read_u32_le(bytes, 32).ok_or(MbtError::CorruptTable("missing table_b_count"))?;
    let aux_offset = read_u32_le(bytes, 36).ok_or(MbtError::CorruptTable("missing aux_offset"))?;
    let aux_len = read_u32_le(bytes, 40).ok_or(MbtError::CorruptTable("missing aux_len"))?;
    let max_probe = read_u32_le(bytes, 44).ok_or(MbtError::CorruptTable("missing max_probe"))?;
    let digest_slice = bytes
        .get(48..80)
        .ok_or(MbtError::CorruptTable("missing integrity_sha256"))?;
    let integrity_sha256: [u8; 32] = digest_slice
        .try_into()
        .map_err(|_| MbtError::CorruptTable("integrity_sha256 length"))?;

    let header = MbtHeader {
        mode,
        pretokenizer,
        flags,
        max_piece_len,
        vocab_count,
        table_a_offset,
        table_a_count,
        table_b_offset,
        table_b_count,
        aux_offset,
        aux_len,
        max_probe,
        integrity_sha256,
    };
    validate_header_layout(&header, bytes.len())?;
    Ok(header)
}

/// Full fail-closed validation of `.mbt` v1 header, integrity digest, tables, and merge graph.
pub(crate) fn validate_mbt(bytes: &[u8]) -> Result<(MbtHeader, Vec<AddedTokenEntry>), MbtError> {
    let header = parse_header_fast(bytes)?;
    verify_integrity_sha256(bytes, &header.integrity_sha256)?;
    match header.mode {
        MbtMode::PieceRank => {
            validate_mode0(bytes, &header)?;
            Ok((header, Vec::new()))
        }
        MbtMode::PairMerge => {
            let added = validate_mode1(bytes, &header)?;
            Ok((header, added))
        }
    }
}

fn verify_integrity_sha256(bytes: &[u8], expected: &[u8; 32]) -> Result<(), MbtError> {
    let mut hasher = Sha256::new();
    hasher.update(&bytes[0..48]);
    hasher.update(&bytes[HEADER_LEN..]);
    if &hasher.finalize() != expected {
        return Err(MbtError::CorruptTable("integrity_sha256 mismatch"));
    }
    Ok(())
}

fn validate_header_layout(h: &MbtHeader, file_len: usize) -> Result<(), MbtError> {
    if h.max_probe == 0 || h.max_probe > MAX_PROBE_LIMIT {
        return Err(MbtError::CorruptTable("max_probe out of range 1..=256"));
    }
    if h.table_a_offset != TABLE_A_OFFSET || !h.table_a_offset.is_multiple_of(8) {
        return Err(MbtError::CorruptTable("invalid table_a_offset"));
    }
    if h.table_a_count < 2 || !h.table_a_count.is_power_of_two() {
        return Err(MbtError::CorruptTable(
            "table_a_count must be power of 2 >= 2",
        ));
    }
    if !h.table_b_offset.is_multiple_of(8) {
        return Err(MbtError::CorruptTable(
            "table_b_offset must be 8-byte aligned",
        ));
    }
    let table_a_bytes = (h.table_a_count as usize)
        .checked_mul(8)
        .ok_or(MbtError::CorruptTable("table_a_bytes overflow"))?;
    let expected_b_off = (h.table_a_offset as usize)
        .checked_add(table_a_bytes)
        .ok_or(MbtError::CorruptTable("table_b_offset overflow"))?;
    if expected_b_off != h.table_b_offset as usize {
        return Err(MbtError::CorruptTable(
            "non-contiguous table_a/table_b layout",
        ));
    }
    match h.mode {
        MbtMode::PieceRank => validate_mode0_header(h, file_len, expected_b_off),
        MbtMode::PairMerge => validate_mode1_header(h, file_len, expected_b_off),
    }
}

fn validate_mode0_header(h: &MbtHeader, file_len: usize, b_off: usize) -> Result<(), MbtError> {
    if !matches!(h.pretokenizer, Pretokenizer::O200k | Pretokenizer::Cl100k) {
        return Err(MbtError::CorruptTable("invalid mode 0 pretokenizer"));
    }
    if h.flags != 0 {
        return Err(MbtError::CorruptTable("unexpected mode 0 flags"));
    }
    if h.max_piece_len == 0 || h.max_piece_len > 255 {
        return Err(MbtError::CorruptTable(
            "mode 0 max_piece_len must be 1..=255",
        ));
    }
    if h.vocab_count == 0 || h.vocab_count > MAX_MODE0_VOCAB {
        return Err(MbtError::CorruptTable("mode 0 vocab_count out of range"));
    }
    if (h.table_b_count as usize) >= MAX_POOL_LEN {
        return Err(MbtError::CorruptTable("mode 0 pool exceeds 24-bit limit"));
    }
    let expected_aux = b_off
        .checked_add(h.table_b_count as usize)
        .ok_or(MbtError::CorruptTable("mode 0 aux_offset overflow"))?;
    if h.aux_offset as usize != expected_aux || h.aux_len != 0 || expected_aux != file_len {
        return Err(MbtError::CorruptTable(
            "mode 0 layout mismatch or trailing bytes",
        ));
    }
    Ok(())
}

fn validate_mode1_header(h: &MbtHeader, file_len: usize, b_off: usize) -> Result<(), MbtError> {
    if h.pretokenizer != Pretokenizer::Gemma4Sp {
        return Err(MbtError::CorruptTable("invalid mode 1 pretokenizer"));
    }
    if (h.flags & !(FLAG_BYTE_FALLBACK_SP | FLAG_HAS_ADDED_TOKENS)) != 0 {
        return Err(MbtError::CorruptTable("unknown mode 1 flags"));
    }
    if h.max_piece_len == 0 {
        return Err(MbtError::CorruptTable("mode 1 max_piece_len must be >= 1"));
    }
    if h.vocab_count == 0 || h.vocab_count > MAX_MODE1_VOCAB {
        return Err(MbtError::CorruptTable("mode 1 vocab_count out of range"));
    }
    if h.table_b_count < 2 || !h.table_b_count.is_power_of_two() {
        return Err(MbtError::CorruptTable(
            "mode 1 pair table count must be power of 2 >= 2",
        ));
    }
    let pair_bytes = (h.table_b_count as usize)
        .checked_mul(12)
        .ok_or(MbtError::CorruptTable("mode 1 pair table overflow"))?;
    let expected_aux = b_off
        .checked_add(pair_bytes)
        .ok_or(MbtError::CorruptTable("mode 1 aux_offset overflow"))?;
    let expected_end = expected_aux
        .checked_add(h.aux_len as usize)
        .ok_or(MbtError::CorruptTable("mode 1 file length overflow"))?;
    if h.aux_offset as usize != expected_aux || expected_end != file_len {
        return Err(MbtError::CorruptTable(
            "mode 1 layout mismatch or trailing bytes",
        ));
    }
    let has_added = (h.flags & FLAG_HAS_ADDED_TOKENS) != 0;
    if (!has_added && h.aux_len != 0) || (has_added && h.aux_len < 2) {
        return Err(MbtError::CorruptTable("mode 1 aux_len/flag mismatch"));
    }
    Ok(())
}

fn validate_mode0(bytes: &[u8], h: &MbtHeader) -> Result<(), MbtError> {
    let mut rank_seen = DenseBitset::new(h.vocab_count as usize);
    let mut single = [u32::MAX; 256];
    for (b, slot) in single.iter_mut().enumerate() {
        let rank = read_u32_le(bytes, HEADER_LEN + b * 4)
            .ok_or(MbtError::CorruptTable("truncated single_byte table"))?;
        if rank != u32::MAX {
            if rank >= h.vocab_count {
                return Err(MbtError::CorruptTable("single_byte rank >= vocab_count"));
            }
            if !rank_seen.insert(rank as usize) {
                return Err(MbtError::CorruptTable("duplicate rank in single_byte"));
            }
        }
        *slot = rank;
    }

    let count = h.table_a_count as usize;
    let mask = count - 1;
    let slots_off = h.table_a_offset as usize;
    let pool_off = h.table_b_offset as usize;
    let pool_len = h.table_b_count as usize;
    let pool = bytes
        .get(pool_off..pool_off + pool_len)
        .ok_or(MbtError::CorruptTable("truncated pool"))?;
    let mut occupied = 0usize;

    for i in 0..count {
        let slot = read_u64_le(bytes, slots_off + i * 8)
            .ok_or(MbtError::CorruptTable("truncated piece_slots"))?;
        if (slot >> 63) == 0 {
            if slot != 0 {
                return Err(MbtError::CorruptTable("non-zero empty piece_slot"));
            }
            continue;
        }
        occupied += 1;
        let (rank, piece) = decode_mode0_slot(slot, pool, h)?;
        if piece.len() == 1 {
            if single[usize::from(piece[0])] != rank {
                return Err(MbtError::CorruptTable(
                    "1-byte piece_slot conflicts with single_byte",
                ));
            }
        } else if !rank_seen.insert(rank as usize) {
            return Err(MbtError::CorruptTable("duplicate rank in piece_slots"));
        }

        let ideal = (hash_bytes(piece) as usize) & mask;
        let dist = i.wrapping_sub(ideal) & mask;
        if dist >= h.max_probe as usize {
            return Err(MbtError::CorruptTable("piece_slot probe dist >= max_probe"));
        }
        for step in 0..dist {
            let probe_idx = (ideal + step) & mask;
            let other = read_u64_le(bytes, slots_off + probe_idx * 8)
                .ok_or(MbtError::CorruptTable("probe slot out of bounds"))?;
            if other == 0 {
                return Err(MbtError::CorruptTable(
                    "unreachable displaced piece_slot (empty gap)",
                ));
            }
            let (_, other_piece) = decode_mode0_slot(other, pool, h)?;
            if other_piece == piece {
                return Err(MbtError::CorruptTable("duplicate key in piece_slots"));
            }
        }
    }

    if occupied >= count || occupied.saturating_mul(8) > count.saturating_mul(7) {
        return Err(MbtError::CorruptTable(
            "mode 0 piece_slots exceeds 7/8 load factor or lacks empty slot",
        ));
    }
    Ok(())
}

fn decode_mode0_slot<'a>(
    slot: u64,
    pool: &'a [u8],
    h: &MbtHeader,
) -> Result<(u32, &'a [u8]), MbtError> {
    let rank = ((slot >> 32) & 0x7FFF_FFFF) as u32;
    let len = ((slot >> 24) & 0xFF) as usize;
    let p_off = (slot & 0x00FF_FFFF) as usize;
    if rank >= h.vocab_count {
        return Err(MbtError::CorruptTable("piece_slot rank >= vocab_count"));
    }
    if len == 0 || len > usize::from(h.max_piece_len) {
        return Err(MbtError::CorruptTable(
            "piece_slot length out of 1..=max_piece_len",
        ));
    }
    let end = p_off
        .checked_add(len)
        .ok_or(MbtError::CorruptTable("pool slice overflow"))?;
    let piece = pool.get(p_off..end).ok_or(MbtError::CorruptTable(
        "piece_slot pool slice out of bounds",
    ))?;
    Ok((rank, piece))
}

pub(crate) struct DenseBitset {
    words: Vec<u64>,
}

impl DenseBitset {
    pub(crate) fn new(bits: usize) -> Self {
        Self {
            words: vec![0u64; bits.div_ceil(64)],
        }
    }

    pub(crate) fn insert(&mut self, idx: usize) -> bool {
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        let Some(slot) = self.words.get_mut(word) else {
            return false;
        };
        if (*slot & bit) != 0 {
            return false;
        }
        *slot |= bit;
        true
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::bpe_build::{Mode1Spec, build_mode0_mbt, build_mode1_mbt, stamp_integrity_sha256};

    fn sample_mode0() -> Vec<u8> {
        let mut single = [u32::MAX; 256];
        single[usize::from(b'a')] = 0;
        single[usize::from(b'b')] = 1;
        build_mode0_mbt(PRETOK_O200K, 4, 4, &single, &[(b"ab", 2), (b"ba", 3)]).expect("build")
    }

    fn sample_mode1() -> Vec<u8> {
        let mut bf = [u32::MAX; 256];
        for (b, slot) in bf.iter_mut().enumerate() {
            *slot = b as u32;
        }
        let chars = [('a', 256), ('b', 257), ('c', 258)];
        let merges = [(256, 257, 259, 0), (259, 258, 260, 1)];
        let added = [(261, "<bos>")];
        build_mode1_mbt(&Mode1Spec {
            vocab_count: 262,
            max_piece_len: 5,
            byte_fallback: &bf,
            byte_fallback_sp: true,
            chars: &chars,
            merges: &merges,
            added_tokens: &added,
        })
        .expect("build mode1")
    }

    #[test]
    fn valid_mode0_and_mode1_pass_full_validation() {
        assert!(validate_mbt(&sample_mode0()).is_ok());
        assert!(validate_mbt(&sample_mode1()).is_ok());
    }

    #[test]
    fn header_bit_flip_after_digest_fails_closed() {
        let mut data = sample_mode0();
        data[44] = data[44].wrapping_add(1);
        assert_eq!(
            validate_mbt(&data),
            Err(MbtError::CorruptTable("integrity_sha256 mismatch"))
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut data = sample_mode0();
        data.push(0);
        stamp_integrity_sha256(&mut data).expect("stamp");
        assert!(matches!(
            validate_mbt(&data),
            Err(MbtError::CorruptTable(_))
        ));
    }

    #[test]
    fn understated_max_probe_rejected() {
        let mut single = [u32::MAX; 256];
        single[usize::from(b'a')] = 0;
        let mut pieces_owned: Vec<Vec<u8>> = Vec::new();
        for k in 0u8..28 {
            pieces_owned.push(vec![b'a', k]);
        }
        let pieces: Vec<(&[u8], u32)> = pieces_owned
            .iter()
            .enumerate()
            .map(|(i, v)| (v.as_slice(), (i + 1) as u32))
            .collect();
        let mut dense = build_mode0_mbt(PRETOK_O200K, 4, 30, &single, &pieces).expect("dense");
        let real_max_probe = read_u32_le(&dense, 44).unwrap();
        assert!(real_max_probe >= 2, "expected collision in 28/32 table");
        dense[44..48].copy_from_slice(&(real_max_probe - 1).to_le_bytes());
        stamp_integrity_sha256(&mut dense).expect("stamp");
        assert!(matches!(
            validate_mbt(&dense),
            Err(MbtError::CorruptTable(_))
        ));
    }

    #[test]
    fn unreachable_displaced_slot_with_empty_gap_rejected() {
        let mut data = sample_mode0();
        let count = read_u32_le(&data, 24).unwrap() as usize;
        let slots_off = read_u32_le(&data, 20).unwrap() as usize;
        let mut tested = false;
        for i in 0..count {
            let s = read_u64_le(&data, slots_off + i * 8).unwrap();
            let next = (i + 1) & (count - 1);
            let s_next = read_u64_le(&data, slots_off + next * 8).unwrap();
            if s != 0 && s_next == 0 {
                data[slots_off + i * 8..slots_off + (i + 1) * 8].fill(0);
                data[slots_off + next * 8..slots_off + (next + 1) * 8]
                    .copy_from_slice(&s.to_le_bytes());
                data[44..48].copy_from_slice(&8u32.to_le_bytes());
                stamp_integrity_sha256(&mut data).expect("stamp");
                assert_eq!(
                    validate_mbt(&data),
                    Err(MbtError::CorruptTable(
                        "unreachable displaced piece_slot (empty gap)"
                    ))
                );
                tested = true;
                break;
            }
        }
        assert!(
            tested,
            "sample_mode0 must have an occupied slot followed by empty"
        );
    }

    #[test]
    fn duplicate_key_and_duplicate_rank_rejected() {
        let mut single = [u32::MAX; 256];
        single[usize::from(b'a')] = 0;
        let dup_key =
            build_mode0_mbt(PRETOK_O200K, 4, 5, &single, &[(b"ab", 1), (b"ab", 2)]).expect("build");
        assert_eq!(
            validate_mbt(&dup_key),
            Err(MbtError::CorruptTable("duplicate key in piece_slots"))
        );
        let dup_rank =
            build_mode0_mbt(PRETOK_O200K, 4, 5, &single, &[(b"ab", 1), (b"ba", 1)]).expect("build");
        assert_eq!(
            validate_mbt(&dup_rank),
            Err(MbtError::CorruptTable("duplicate rank in piece_slots"))
        );
    }

    #[test]
    fn mode1_understated_max_piece_len_in_merge_graph_rejected() {
        let mut bf = [u32::MAX; 256];
        for (b, slot) in bf.iter_mut().enumerate() {
            *slot = b as u32;
        }
        let data = build_mode1_mbt(&Mode1Spec {
            vocab_count: 261,
            max_piece_len: 2,
            byte_fallback: &bf,
            byte_fallback_sp: true,
            chars: &[('a', 256), ('b', 257), ('c', 258)],
            merges: &[(256, 257, 259, 0), (259, 258, 260, 1)],
            added_tokens: &[],
        })
        .expect("build");
        assert_eq!(
            validate_mbt(&data),
            Err(MbtError::CorruptTable(
                "merge graph produces token exceeding max_piece_len"
            ))
        );
    }

    #[test]
    fn mode1_merge_cycle_and_unreachable_merge_rejected() {
        let mut bf = [u32::MAX; 256];
        for (b, slot) in bf.iter_mut().enumerate() {
            *slot = b as u32;
        }
        let cyclic = build_mode1_mbt(&Mode1Spec {
            vocab_count: 261,
            max_piece_len: 64,
            byte_fallback: &bf,
            byte_fallback_sp: true,
            chars: &[('a', 256)],
            merges: &[(256, 259, 260, 0), (260, 256, 259, 1)],
            added_tokens: &[],
        })
        .expect("build");
        assert_eq!(
            validate_mbt(&cyclic),
            Err(MbtError::CorruptTable("cycle detected in merge graph"))
        );

        let unreach = build_mode1_mbt(&Mode1Spec {
            vocab_count: 261,
            max_piece_len: 64,
            byte_fallback: &bf,
            byte_fallback_sp: true,
            chars: &[('a', 256)],
            merges: &[(256, 259, 260, 0)],
            added_tokens: &[],
        })
        .expect("build");
        assert_eq!(
            validate_mbt(&unreach),
            Err(MbtError::CorruptTable("unreachable merge operand"))
        );
    }

    #[test]
    fn mode1_invalid_utf8_in_added_tokens_rejected() {
        let mut data = sample_mode1();
        let aux_off = read_u32_le(&data, 36).unwrap() as usize;
        data[aux_off + 8] = 0xFF;
        stamp_integrity_sha256(&mut data).expect("stamp");
        assert_eq!(
            validate_mbt(&data),
            Err(MbtError::CorruptTable("added token is not valid UTF-8"))
        );
    }

    #[test]
    fn overflowed_offsets_rejected() {
        let mut data = sample_mode0();
        data[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        stamp_integrity_sha256(&mut data).expect("stamp");
        assert!(matches!(
            validate_mbt(&data),
            Err(MbtError::CorruptTable(_))
        ));
    }
}
