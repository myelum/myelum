#![forbid(unsafe_code)]
//! Build-time compiler for embedded `.mbt` v1 BPE tables and Unicode 16.0.0
//! General Category lookup tables used by the pure-Rust pretokenizers.

use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use regex_syntax::hir::{Class, HirKind};
use sha2::{Digest, Sha256};

const MBT_MAGIC: [u8; 8] = *b"MYBPE01\0";
const MBT_VERSION: u16 = 1;
const HEADER_LEN: usize = 80;
const SINGLE_BYTE_TABLE_LEN: usize = 1024;
const TABLE_A_OFFSET: u32 = (HEADER_LEN + SINGLE_BYTE_TABLE_LEN) as u32;
const MAX_PROBE_LIMIT: usize = 256;

const O200K_SHA256: &str = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d";
const CL100K_SHA256: &str = "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7";

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("myelum-core build.rs failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<(), String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/o200k_base.tiktoken");
    println!("cargo:rerun-if-changed=assets/cl100k_base.tiktoken");

    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").map_err(|e| format!("CARGO_MANIFEST_DIR: {e}"))?,
    );
    let out_dir = PathBuf::from(env::var("OUT_DIR").map_err(|e| format!("OUT_DIR: {e}"))?);

    compile_tiktoken_asset(
        &manifest_dir.join("assets/o200k_base.tiktoken"),
        O200K_SHA256,
        0,
        &out_dir.join("o200k_base.mbt"),
    )?;
    compile_tiktoken_asset(
        &manifest_dir.join("assets/cl100k_base.tiktoken"),
        CL100K_SHA256,
        1,
        &out_dir.join("cl100k_base.mbt"),
    )?;
    generate_unicode_cat_table(&out_dir.join("unicode_cat.rs"))?;
    Ok(())
}

fn compile_tiktoken_asset(
    src_path: &Path,
    expected_sha256: &str,
    pretokenizer: u8,
    dst_path: &Path,
) -> Result<(), String> {
    let raw = fs::read(src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
    let actual_sha = sha256_hex(&raw);
    if actual_sha != expected_sha256 {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_sha256}, got {actual_sha}",
            src_path.display()
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|e| format!("invalid UTF-8 in {}: {e}", src_path.display()))?;

    let mut single_byte = [u32::MAX; 256];
    let mut multi_pieces: Vec<(Vec<u8>, u32)> = Vec::new();
    let mut max_piece_len: usize = 0;
    let mut max_rank: u32 = 0;
    let mut total_entries: usize = 0;

    for (line_no, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let (b64, rank_str) = line
            .split_once(' ')
            .ok_or_else(|| format!("{}:{}: malformed line", src_path.display(), line_no + 1))?;
        let piece = decode_base64(b64).map_err(|e| {
            format!(
                "{}:{}: invalid base64: {e}",
                src_path.display(),
                line_no + 1
            )
        })?;
        let rank: u32 = rank_str
            .parse()
            .map_err(|e| format!("{}:{}: invalid rank: {e}", src_path.display(), line_no + 1))?;
        if piece.is_empty() || piece.len() > 255 {
            return Err(format!(
                "{}:{}: piece length {} out of range 1..=255",
                src_path.display(),
                line_no + 1,
                piece.len()
            ));
        }
        max_piece_len = max_piece_len.max(piece.len());
        max_rank = max_rank.max(rank);
        total_entries += 1;
        if piece.len() == 1 {
            let slot = single_byte
                .get_mut(usize::from(piece[0]))
                .ok_or_else(|| "single byte index out of bounds".to_owned())?;
            if *slot != u32::MAX {
                return Err(format!("duplicate single-byte piece 0x{:02x}", piece[0]));
            }
            *slot = rank;
        } else {
            multi_pieces.push((piece, rank));
        }
    }

    if single_byte.contains(&u32::MAX) {
        return Err(format!("{}: missing single-byte rank", src_path.display()));
    }
    let vocab_count = max_rank
        .checked_add(1)
        .ok_or_else(|| "vocab_count overflow".to_owned())?;
    if usize::try_from(vocab_count).ok() != Some(total_entries) {
        return Err(format!(
            "{}: non-contiguous ranks (entries={total_entries}, vocab_count={vocab_count})",
            src_path.display()
        ));
    }

    let mbt = build_mode0_image(
        pretokenizer,
        u16::try_from(max_piece_len).map_err(|_| "max_piece_len overflow".to_owned())?,
        vocab_count,
        &single_byte,
        &multi_pieces,
    )?;
    fs::write(dst_path, &mbt).map_err(|e| format!("write {}: {e}", dst_path.display()))
}

fn build_mode0_image(
    pretokenizer: u8,
    max_piece_len: u16,
    vocab_count: u32,
    single_byte: &[u32; 256],
    multi_pieces: &[(Vec<u8>, u32)],
) -> Result<Vec<u8>, String> {
    let mut pool = Vec::new();
    let mut indexed: Vec<(u32, u8, u32)> = Vec::with_capacity(multi_pieces.len());
    for (piece, rank) in multi_pieces {
        let off = u32::try_from(pool.len()).map_err(|_| "pool offset overflow".to_owned())?;
        if off >= (1 << 24) {
            return Err("pool offset exceeds 24-bit limit".to_owned());
        }
        let len = u8::try_from(piece.len()).map_err(|_| "piece len overflow".to_owned())?;
        pool.extend_from_slice(piece);
        indexed.push((off, len, *rank));
    }
    if pool.len() >= (1 << 24) {
        return Err("pool length exceeds 24-bit limit".to_owned());
    }

    let mut table_a_count = min_mode0_slots(indexed.len());
    let (slots, max_probe) = loop {
        match place_mode0_slots(table_a_count, &pool, &indexed) {
            Ok(res) => break res,
            Err(()) => {
                table_a_count = table_a_count
                    .checked_mul(2)
                    .ok_or_else(|| "table_a_count overflow".to_owned())?;
            }
        }
    };

    let table_a_count_u32 =
        u32::try_from(table_a_count).map_err(|_| "table_a_count u32 overflow".to_owned())?;
    let table_a_bytes = table_a_count_u32
        .checked_mul(8)
        .ok_or_else(|| "table_a_bytes overflow".to_owned())?;
    let table_b_offset = TABLE_A_OFFSET
        .checked_add(table_a_bytes)
        .ok_or_else(|| "table_b_offset overflow".to_owned())?;
    let table_b_count =
        u32::try_from(pool.len()).map_err(|_| "pool len u32 overflow".to_owned())?;
    let aux_offset = table_b_offset
        .checked_add(table_b_count)
        .ok_or_else(|| "aux_offset overflow".to_owned())?;

    let mut out = Vec::with_capacity(usize::try_from(aux_offset).unwrap_or(0));
    out.extend_from_slice(&MBT_MAGIC);
    out.extend_from_slice(&MBT_VERSION.to_le_bytes());
    out.push(0); // mode 0 = PieceRank
    out.push(pretokenizer);
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&max_piece_len.to_le_bytes());
    out.extend_from_slice(&vocab_count.to_le_bytes());
    out.extend_from_slice(&TABLE_A_OFFSET.to_le_bytes());
    out.extend_from_slice(&table_a_count_u32.to_le_bytes());
    out.extend_from_slice(&table_b_offset.to_le_bytes());
    out.extend_from_slice(&table_b_count.to_le_bytes());
    out.extend_from_slice(&aux_offset.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // aux_len
    out.extend_from_slice(&max_probe.to_le_bytes());
    out.extend_from_slice(&[0u8; 32]); // integrity_sha256 placeholder

    for &rank in single_byte {
        out.extend_from_slice(&rank.to_le_bytes());
    }
    for &slot in &slots {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    out.extend_from_slice(&pool);

    let mut hasher = Sha256::new();
    hasher.update(&out[0..48]);
    hasher.update(&out[80..]);
    let digest: [u8; 32] = hasher.finalize().into();
    out[48..80].copy_from_slice(&digest);
    Ok(out)
}

fn min_mode0_slots(occupied: usize) -> usize {
    let mut cap = 2usize;
    while occupied >= cap || occupied.saturating_mul(8) > cap.saturating_mul(7) {
        cap = cap.saturating_mul(2);
    }
    cap
}

fn place_mode0_slots(
    cap: usize,
    pool: &[u8],
    indexed: &[(u32, u8, u32)],
) -> Result<(Vec<u64>, u32), ()> {
    let mask = cap - 1;
    let mut slots = vec![0u64; cap];
    let mut worst_dist: usize = 0;

    for &(off, len, rank) in indexed {
        let start = off as usize;
        let end = start + usize::from(len);
        let piece = pool.get(start..end).ok_or(())?;
        let ideal = (hash_bytes(piece) as usize) & mask;
        let mut placed = false;
        for dist in 0..MAX_PROBE_LIMIT {
            let idx = (ideal + dist) & mask;
            if slots[idx] == 0 {
                let encoded = (1u64 << 63)
                    | (u64::from(rank & 0x7FFF_FFFF) << 32)
                    | (u64::from(len) << 24)
                    | u64::from(off & 0x00FF_FFFF);
                slots[idx] = encoded;
                worst_dist = worst_dist.max(dist);
                placed = true;
                break;
            }
        }
        if !placed {
            return Err(());
        }
    }
    let max_probe = u32::try_from(worst_dist + 1).map_err(|_| ())?;
    Ok((slots, max_probe))
}

fn hash_bytes(data: &[u8]) -> u64 {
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

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("length must be non-empty multiple of 4".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0F) != 0 {
                return Err("invalid base64 padding".to_owned());
            }
            break;
        }
        let c = b64_val(chunk[2])?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last || (c & 0x03) != 0 {
                return Err("invalid base64 padding".to_owned());
            }
            break;
        }
        let d = b64_val(chunk[3])?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte 0x{byte:02x}")),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(data).into();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn generate_unicode_cat_table(dst_path: &Path) -> Result<(), String> {
    const TOTAL_CPS: usize = 0x11_0000;
    const BLOCK_CPS: usize = 256;
    const PACKED_BLOCK_BYTES: usize = BLOCK_CPS / 2;

    let mut cats = vec![0u8; TOTAL_CPS];
    let specs: [(&str, u8); 8] = [
        (r"\p{Lu}", 1),
        (r"\p{Lt}", 1),
        (r"\p{Ll}", 2),
        (r"\p{Lm}", 3),
        (r"\p{Lo}", 3),
        (r"\p{M}", 4),
        (r"\p{N}", 5),
        (r"\s", 6),
    ];
    for (pattern, code) in specs {
        fill_unicode_class(pattern, code, &mut cats)?;
    }

    let mut block_map: HashMap<[u8; PACKED_BLOCK_BYTES], u8> = HashMap::new();
    let mut stage1: Vec<u8> = Vec::with_capacity(TOTAL_CPS / BLOCK_CPS);
    let mut stage2: Vec<u8> = Vec::new();

    for page in cats.as_chunks::<BLOCK_CPS>().0 {
        let mut packed = [0u8; PACKED_BLOCK_BYTES];
        for (i, pair) in page.as_chunks::<2>().0.iter().enumerate() {
            packed[i] = (pair[0] & 0x0F) | ((pair[1] & 0x0F) << 4);
        }
        let idx = if let Some(&existing) = block_map.get(&packed) {
            existing
        } else {
            let next = u8::try_from(block_map.len())
                .map_err(|_| "more than 256 unique Unicode category blocks".to_owned())?;
            block_map.insert(packed, next);
            stage2.extend_from_slice(&packed);
            next
        };
        stage1.push(idx);
    }

    let mut src = String::with_capacity(stage1.len() * 4 + stage2.len() * 4 + 1024);
    src.push_str("// Auto-generated by myelum-core/build.rs from regex-syntax Unicode 16.0.0.\n");
    src.push_str("pub(crate) const CAT_UPPER_TITLE: u8 = 1;\n");
    src.push_str("pub(crate) const CAT_LOWER: u8 = 2;\n");
    src.push_str("pub(crate) const CAT_CASE_FREE: u8 = 3;\n");
    src.push_str("pub(crate) const CAT_MARK: u8 = 4;\n");
    src.push_str("pub(crate) const CAT_NUM: u8 = 5;\n");
    src.push_str("pub(crate) const CAT_SPACE: u8 = 6;\n\n");
    write_u8_array(&mut src, "STAGE1", &stage1);
    write_u8_array(&mut src, "STAGE2", &stage2);
    src.push_str(
        "#[inline]\npub(crate) fn char_cat(c: char) -> u8 {\n\
         \x20   let cp = c as usize;\n\
         \x20   let block = usize::from(STAGE1.get(cp >> 8).copied().unwrap_or(0));\n\
         \x20   let sub = cp & 0xFF;\n\
         \x20   let byte = STAGE2.get((block << 7) | (sub >> 1)).copied().unwrap_or(0);\n\
         \x20   (byte >> ((sub & 1) << 2)) & 0x0F\n\
         }\n",
    );
    fs::write(dst_path, src).map_err(|e| format!("write {}: {e}", dst_path.display()))
}

fn write_u8_array(out: &mut String, name: &str, data: &[u8]) {
    let _ = writeln!(out, "static {name}: [u8; {}] = [", data.len());
    for chunk in data.chunks(16) {
        out.push_str("    ");
        for &b in chunk {
            let _ = write!(out, "{b},");
        }
        out.push('\n');
    }
    out.push_str("];\n\n");
}

fn fill_unicode_class(pattern: &str, code: u8, cats: &mut [u8]) -> Result<(), String> {
    let hir =
        regex_syntax::parse(pattern).map_err(|e| format!("regex_syntax::parse({pattern}): {e}"))?;
    let HirKind::Class(Class::Unicode(cls)) = hir.into_kind() else {
        return Err(format!("pattern {pattern} did not produce Unicode class"));
    };
    for range in cls.iter() {
        for cp in (range.start() as usize)..=(range.end() as usize) {
            let slot = cats
                .get_mut(cp)
                .ok_or_else(|| format!("codepoint 0x{cp:x} out of range"))?;
            if *slot != 0 && *slot != code {
                return Err(format!(
                    "category overlap at U+{cp:04X}: {} vs {code}",
                    *slot
                ));
            }
            *slot = code;
        }
    }
    Ok(())
}
