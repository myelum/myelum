//! Zero-copy `.mbt` v1 universal flat-table BPE representation (`#![forbid(unsafe_code)]`).
//!
//! Embedded `o200k_base` / `cl100k_base` tables borrow `&'static [u8]` directly from `.rodata`
//! with zero heap allocation at startup. External tables (such as `gemma4.mbt`) use owned
//! validated `Vec<u8>` buffers loaded through `bpe_loader`.

use std::fmt;

use crate::bpe_engine;
use crate::bpe_validate;

pub const MBT_MAGIC: [u8; 8] = *b"MYBPE01\0";
pub const MBT_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 80;
pub const SINGLE_TABLE_LEN: usize = 1024;
pub const TABLE_A_OFFSET: u32 = (HEADER_LEN + SINGLE_TABLE_LEN) as u32;
pub const MODE_PIECE_RANK: u8 = 0;
pub const MODE_PAIR_MERGE: u8 = 1;
pub const PRETOK_O200K: u8 = 0;
pub const PRETOK_CL100K: u8 = 1;
pub const PRETOK_GEMMA4_SP: u8 = 2;
pub const FLAG_BYTE_FALLBACK_SP: u16 = 1 << 0;
pub const FLAG_HAS_ADDED_TOKENS: u16 = 1 << 1;
pub const MAX_PROBE_LIMIT: u32 = 256;
pub const MAX_MODE0_VOCAB: u32 = (1 << 31) - 1;
pub const MAX_MODE1_VOCAB: u32 = (1 << 21) - 1;
pub const MAX_POOL_LEN: usize = 1 << 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbtError {
    NotFound(String),
    Io(String),
    UntrustedPath(&'static str),
    InsecurePermissions(&'static str),
    FileTooLarge,
    ConcurrentModification,
    Sha256PinMismatch,
    InvalidSha256Pin,
    CorruptTable(&'static str),
    UnsupportedPlatform,
    UnsupportedOperation(&'static str),
}

impl fmt::Display for MbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "tokenizer table not found: {msg}"),
            Self::Io(msg) => write!(f, "tokenizer table I/O error: {msg}"),
            Self::UntrustedPath(msg) => write!(f, "untrusted tokenizer path: {msg}"),
            Self::InsecurePermissions(msg) => {
                write!(f, "insecure tokenizer path permissions: {msg}")
            }
            Self::FileTooLarge => write!(f, "external tokenizer table exceeds 32 MiB limit"),
            Self::ConcurrentModification => {
                write!(f, "tokenizer table changed concurrently during read")
            }
            Self::Sha256PinMismatch => {
                write!(
                    f,
                    "gemma4.mbt SHA-256 does not match MYELUM_GEMMA4_SHA256 pin"
                )
            }
            Self::InvalidSha256Pin => {
                write!(f, "MYELUM_GEMMA4_SHA256 must be a 64-character hex digest")
            }
            Self::CorruptTable(msg) => write!(f, "invalid .mbt v1 table: {msg}"),
            Self::UnsupportedPlatform => {
                write!(f, "external tokenizer confinement requires a Unix platform")
            }
            Self::UnsupportedOperation(msg) => write!(f, "unsupported tokenizer operation: {msg}"),
        }
    }
}

impl std::error::Error for MbtError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MbtMode {
    PieceRank,
    PairMerge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pretokenizer {
    O200k,
    Cl100k,
    Gemma4Sp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbtHeader {
    pub mode: MbtMode,
    pub pretokenizer: Pretokenizer,
    pub flags: u16,
    pub max_piece_len: u16,
    pub vocab_count: u32,
    pub table_a_offset: u32,
    pub table_a_count: u32,
    pub table_b_offset: u32,
    pub table_b_count: u32,
    pub aux_offset: u32,
    pub aux_len: u32,
    pub max_probe: u32,
    pub integrity_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddedTokenEntry {
    pub id: u32,
    pub offset: usize,
    pub len: usize,
}

#[derive(Debug)]
enum MbtBytes {
    Static(&'static [u8]),
    Owned(Vec<u8>),
}

impl MbtBytes {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Static(slice) => slice,
            Self::Owned(vec) => vec.as_slice(),
        }
    }
}

#[derive(Debug)]
pub struct MbtTable {
    bytes: MbtBytes,
    header: MbtHeader,
    added_tokens: Box<[AddedTokenEntry]>,
    added_first_byte_mask: [u64; 4],
}

impl MbtTable {
    /// Validate a `.mbt` v1 byte buffer without allocating a table wrapper.
    pub fn validate_bytes(bytes: &[u8]) -> Result<MbtHeader, MbtError> {
        let (header, _) = bpe_validate::validate_mbt(bytes)?;
        Ok(header)
    }

    /// Validate and construct an owned `.mbt` v1 table (used for external files).
    pub fn from_owned(bytes: Vec<u8>) -> Result<Self, MbtError> {
        let (header, added) = bpe_validate::validate_mbt(&bytes)?;
        Ok(Self::finish(MbtBytes::Owned(bytes), header, added))
    }

    /// Validate and construct a static `.mbt` v1 table.
    pub fn from_static(bytes: &'static [u8]) -> Result<Self, MbtError> {
        let (header, added) = bpe_validate::validate_mbt(bytes)?;
        Ok(Self::finish(MbtBytes::Static(bytes), header, added))
    }

    /// Zero-allocation fast constructor strictly for compile-time embedded Mode 0 tables.
    pub(crate) fn from_static_embedded(bytes: &'static [u8]) -> Result<Self, MbtError> {
        let header = bpe_validate::parse_header_fast(bytes)?;
        if header.mode != MbtMode::PieceRank || header.aux_len != 0 {
            return Err(MbtError::CorruptTable(
                "embedded table must be Mode 0 with empty aux",
            ));
        }
        Ok(Self {
            bytes: MbtBytes::Static(bytes),
            header,
            added_tokens: Box::default(),
            added_first_byte_mask: [0u64; 4],
        })
    }

    fn finish(bytes: MbtBytes, header: MbtHeader, mut added: Vec<AddedTokenEntry>) -> Self {
        let mut mask = [0u64; 4];
        for entry in &added {
            if let Some(&first) = bytes.as_slice().get(entry.offset) {
                let word = usize::from(first >> 6);
                let bit = u32::from(first & 63);
                mask[word] |= 1u64 << bit;
            }
        }
        // Sort longest-first for leftmost-longest added-token matching.
        added.sort_by(|a, b| b.len.cmp(&a.len).then_with(|| a.offset.cmp(&b.offset)));
        Self {
            bytes,
            header,
            added_tokens: added.into_boxed_slice(),
            added_first_byte_mask: mask,
        }
    }

    #[inline]
    #[must_use]
    pub fn header(&self) -> &MbtHeader {
        &self.header
    }

    #[inline]
    #[must_use]
    pub fn max_piece_len(&self) -> usize {
        usize::from(self.header.max_piece_len)
    }

    #[inline]
    #[must_use]
    pub fn has_added_tokens(&self) -> bool {
        !self.added_tokens.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn added_tokens(&self) -> &[AddedTokenEntry] {
        &self.added_tokens
    }

    #[inline]
    #[must_use]
    pub fn added_first_byte_mask(&self) -> &[u64; 4] {
        &self.added_first_byte_mask
    }

    #[inline]
    #[must_use]
    pub fn added_token_bytes(&self, entry: &AddedTokenEntry) -> &[u8] {
        self.bytes
            .as_slice()
            .get(entry.offset..entry.offset + entry.len)
            .unwrap_or(&[])
    }

    #[inline]
    #[must_use]
    pub fn single_byte(&self, byte: u8) -> u32 {
        let off = HEADER_LEN + usize::from(byte) * 4;
        read_u32_le(self.bytes.as_slice(), off).unwrap_or(u32::MAX)
    }

    #[inline]
    #[must_use]
    pub fn byte_fallback(&self, byte: u8) -> u32 {
        self.single_byte(byte)
    }

    /// Look up an exact byte slice in a Mode 0 (`PieceRank`) table.
    #[inline]
    #[must_use]
    pub fn lookup_piece(&self, piece: &[u8]) -> Option<u32> {
        if piece.is_empty() || piece.len() > self.max_piece_len() {
            return None;
        }
        if piece.len() == 1 {
            let rank = self.single_byte(piece[0]);
            return (rank != u32::MAX).then_some(rank);
        }
        let raw = self.bytes.as_slice();
        let count = self.header.table_a_count as usize;
        let mask = count.wrapping_sub(1);
        let slots_off = self.header.table_a_offset as usize;
        let pool_off = self.header.table_b_offset as usize;
        let ideal = (hash_bytes(piece) as usize) & mask;
        let max_probe = self.header.max_probe as usize;

        for dist in 0..max_probe {
            let idx = (ideal + dist) & mask;
            let slot = read_u64_le(raw, slots_off + idx * 8)?;
            if slot == 0 {
                return None;
            }
            let len = ((slot >> 24) & 0xFF) as usize;
            if len != piece.len() {
                continue;
            }
            let p_off = (slot & 0x00FF_FFFF) as usize;
            if raw.get(pool_off + p_off..pool_off + p_off + len) == Some(piece) {
                return Some(((slot >> 32) & 0x7FFF_FFFF) as u32);
            }
        }
        None
    }

    /// Look up a single Unicode scalar in a Mode 1 (`PairMerge`) table.
    #[inline]
    #[must_use]
    pub fn lookup_char(&self, ch: char) -> Option<u32> {
        let raw = self.bytes.as_slice();
        let cp = ch as u32;
        let count = self.header.table_a_count as usize;
        let mask = count.wrapping_sub(1);
        let slots_off = self.header.table_a_offset as usize;
        let ideal = (hash_u64(u64::from(cp)) as usize) & mask;
        let max_probe = self.header.max_probe as usize;

        for dist in 0..max_probe {
            let idx = (ideal + dist) & mask;
            let slot = read_u64_le(raw, slots_off + idx * 8)?;
            if slot == 0 {
                return None;
            }
            let slot_cp = ((slot >> 32) & 0x7FFF_FFFF) as u32;
            if slot_cp == cp {
                return Some((slot & 0xFFFF_FFFF) as u32);
            }
        }
        None
    }

    /// Look up a merge pair `(left, right)` in a Mode 1 (`PairMerge`) table, returning `(rank, merged_id)`.
    #[inline]
    #[must_use]
    pub fn lookup_pair(&self, left: u32, right: u32) -> Option<(u32, u32)> {
        let raw = self.bytes.as_slice();
        let count = self.header.table_b_count as usize;
        let mask = count.wrapping_sub(1);
        let keys_off = self.header.table_b_offset as usize;
        let ranks_off = keys_off + count * 8;
        let target_hi = (1u64 << 63) | (u64::from(left) << 42) | (u64::from(right) << 21);
        let ideal = (hash_u64(pack_pair_key(left, right)) as usize) & mask;
        let max_probe = self.header.max_probe as usize;

        for dist in 0..max_probe {
            let idx = (ideal + dist) & mask;
            let slot = read_u64_le(raw, keys_off + idx * 8)?;
            if slot == 0 {
                return None;
            }
            if (slot & !0x1F_FFFFu64) == target_hi {
                let merged_id = (slot & 0x1F_FFFF) as u32;
                let rank = read_u32_le(raw, ranks_off + idx * 4)?;
                return Some((rank, merged_id));
            }
        }
        None
    }

    #[must_use]
    pub fn encode_ordinary(&self, text: &str) -> Vec<u32> {
        bpe_engine::encode(self, text, false)
    }

    #[must_use]
    pub fn count_ordinary(&self, text: &str) -> usize {
        bpe_engine::count(self, text, false)
    }

    #[must_use]
    pub fn encode_with_special(&self, text: &str) -> Vec<u32> {
        bpe_engine::encode(self, text, true)
    }

    #[must_use]
    pub fn count_with_special(&self, text: &str) -> usize {
        bpe_engine::count(self, text, true)
    }
}

#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off + 8)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

#[inline]
#[must_use]
pub(crate) fn hash_bytes(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

#[inline]
#[must_use]
pub(crate) fn hash_u64(key: u64) -> u64 {
    let mut x = key.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
#[must_use]
pub(crate) fn pack_pair_key(left: u32, right: u32) -> u64 {
    (u64::from(left) << 21) | u64::from(right)
}
