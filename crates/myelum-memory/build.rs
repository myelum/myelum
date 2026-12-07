//! Build-time precompiler for the exact `cl100k_base` ordinary BPE table and Unicode classes.
//!
//! Reads the 100,256 `cl100k_base` rank entries from `tiktoken-rs` and the exact `\p{L}`,
//! `\p{N}`, and `\s` Unicode ranges from `regex-syntax` (the parser used by `fancy-regex`),
//! emitting compact, deterministic, little-endian artifacts into `OUT_DIR` for zero-startup
//! runtime loading via `include_bytes!` and `include!`.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;

use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, HirKind};

const VOCAB_SIZE: u32 = 100_256;
const SINGLE_BYTE_RANKS: u32 = 256;
const TABLE_CAP: usize = 131_072;
const TABLE_MASK: usize = TABLE_CAP - 1;
const MAX_OFFSET: usize = (1 << 20) - 1;
const MAX_TOKEN_LEN_CAP: usize = 128;
const MAX_DIST_CAP: u64 = 63;

const CLASS_OTHER: u8 = 0;
const CLASS_LETTER: u8 = 1;
const CLASS_NUMBER: u8 = 2;
const CLASS_SPACE: u8 = 3;

#[derive(Clone, Copy)]
struct Entry {
    offset: u32,
    len: u8,
    rank: u32,
    tag: u16,
    dist: u8,
}

struct VocabArtifacts {
    pool: Vec<u8>,
    table: Vec<u8>,
    max_dist: u64,
    max_len: usize,
}

struct UnicodeTables {
    ascii: [u8; 128],
    non_ascii: Vec<(u32, u32)>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "cargo:rerun-if-changed=build.rs")?;
    // The MSVC default main-thread reserve is 1 MiB, which `init` overflows in debug builds.
    // Raise only the CLI binary to 8 MiB; libraries, tests, and other processes keep their own
    // stack settings. GNU targets use a different linker flag and are not affected here.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        writeln!(stdout, "cargo:rustc-link-arg-bin=engram=/STACK:8388608")?;
    }
    drop(stdout);

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR not set")?);
    let vocab = build_vocab_artifacts()?;
    let unicode = build_unicode_tables()?;
    verify_contraction_case_folding()?;

    fs::write(out_dir.join("cl100k_pool.bin"), &vocab.pool)?;
    fs::write(out_dir.join("cl100k_table.bin"), &vocab.table)?;

    let unicode_rs = render_unicode_module(
        &unicode.ascii,
        &unicode.non_ascii,
        vocab.max_dist,
        vocab.max_len,
    );
    fs::write(out_dir.join("cl100k_unicode.rs"), unicode_rs)?;
    Ok(())
}

fn build_vocab_artifacts() -> Result<VocabArtifacts, Box<dyn Error>> {
    let bpe = tiktoken_rs::cl100k_base()?;
    if bpe.decode_bytes(&[VOCAB_SIZE]).is_ok() {
        return Err("unexpected cl100k_base vocabulary size (> 100256)".into());
    }

    let mut seen_singles = [false; 256];
    for rank in 0..SINGLE_BYTE_RANKS {
        let bytes = bpe.decode_bytes(&[rank])?;
        if bytes.len() != 1 {
            return Err(format!("rank {rank} expected 1 byte, got {}", bytes.len()).into());
        }
        seen_singles[usize::from(bytes[0])] = true;
    }
    if !seen_singles.iter().all(|&present| present) {
        return Err("missing single-byte token in cl100k_base ranks 0..256".into());
    }

    let mut pool = Vec::with_capacity(650_000);
    let mut slots: Vec<Option<Entry>> = vec![None; TABLE_CAP];
    let mut max_len = 0usize;

    for rank in SINGLE_BYTE_RANKS..VOCAB_SIZE {
        let bytes = bpe.decode_bytes(&[rank])?;
        if bytes.len() < 2 || bytes.len() > MAX_TOKEN_LEN_CAP {
            return Err(format!("rank {rank} has unsupported length {}", bytes.len()).into());
        }
        let offset = pool.len();
        if offset > MAX_OFFSET {
            return Err(format!("cl100k_pool exceeded 20-bit offset limit: {offset}").into());
        }
        pool.extend_from_slice(&bytes);
        max_len = max_len.max(bytes.len());

        let h = hash_bytes(&bytes);
        let entry = Entry {
            offset: u32::try_from(offset)?,
            len: u8::try_from(bytes.len())?,
            rank,
            tag: ((h >> 51) & 0x1FFF) as u16,
            dist: 0,
        };
        insert_robin_hood(&mut slots, (h as usize) & TABLE_MASK, entry)?;
    }

    let mut table_bytes = Vec::with_capacity(TABLE_CAP * 8);
    let mut max_dist = 0u64;
    for slot in &slots {
        let word = match slot {
            None => 0u64,
            Some(e) => {
                max_dist = max_dist.max(u64::from(e.dist));
                pack_slot(*e)
            }
        };
        table_bytes.extend_from_slice(&word.to_le_bytes());
    }
    Ok(VocabArtifacts {
        pool,
        table: table_bytes,
        max_dist,
        max_len,
    })
}

fn insert_robin_hood(
    slots: &mut [Option<Entry>],
    mut idx: usize,
    mut entry: Entry,
) -> Result<(), Box<dyn Error>> {
    loop {
        if u64::from(entry.dist) > MAX_DIST_CAP {
            return Err(format!("Robin Hood probe distance overflow: {}", entry.dist).into());
        }
        match slots[idx] {
            None => {
                slots[idx] = Some(entry);
                return Ok(());
            }
            Some(existing) => {
                if existing.dist < entry.dist {
                    slots[idx] = Some(entry);
                    entry = existing;
                }
                idx = (idx + 1) & TABLE_MASK;
                entry.dist = entry.dist.saturating_add(1);
            }
        }
    }
}

const fn pack_slot(e: Entry) -> u64 {
    (e.offset as u64)
        | ((e.len as u64) << 20)
        | ((e.rank as u64) << 28)
        | ((e.dist as u64) << 45)
        | ((e.tag as u64) << 51)
}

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

fn parse_unicode_class(pattern: &str) -> Result<Vec<(u32, u32)>, Box<dyn Error>> {
    let hir = ParserBuilder::new()
        .utf8(true)
        .unicode(true)
        .build()
        .parse(pattern)?;
    match hir.kind() {
        HirKind::Class(Class::Unicode(cu)) => Ok(cu
            .ranges()
            .iter()
            .map(|r| (u32::from(r.start()), u32::from(r.end())))
            .collect()),
        other => Err(format!("expected Unicode class for {pattern}, got {other:?}").into()),
    }
}

fn fill_ascii_range(
    ascii: &mut [u8; 128],
    start: u32,
    end: u32,
    cls: u8,
) -> Result<(), Box<dyn Error>> {
    for b in start..=end {
        let slot = &mut ascii[b as usize];
        if *slot != CLASS_OTHER {
            return Err(format!("overlapping ASCII class at {b}").into());
        }
        *slot = cls;
    }
    Ok(())
}

fn build_unicode_tables() -> Result<UnicodeTables, Box<dyn Error>> {
    let specs = [
        (r"\p{L}", CLASS_LETTER),
        (r"\p{N}", CLASS_NUMBER),
        (r"\s", CLASS_SPACE),
    ];
    let mut ascii = [CLASS_OTHER; 128];
    let mut non_ascii: Vec<(u32, u32, u8)> = Vec::new();

    for (pattern, cls) in specs {
        for (start, end) in parse_unicode_class(pattern)? {
            if start < 128 {
                fill_ascii_range(&mut ascii, start, end.min(127), cls)?;
            }
            if end >= 128 {
                non_ascii.push((start.max(128), end, cls));
            }
        }
    }

    non_ascii.sort_unstable_by_key(|&(start, _, _)| start);
    for pair in non_ascii.windows(2) {
        if pair[0].1 >= pair[1].0 {
            return Err(
                format!("overlapping Unicode ranges: {:?} vs {:?}", pair[0], pair[1]).into(),
            );
        }
    }

    let packed = non_ascii
        .into_iter()
        .map(|(start, end, cls)| (start, (end << 2) | u32::from(cls)))
        .collect();
    Ok(UnicodeTables {
        ascii,
        non_ascii: packed,
    })
}

fn verify_contraction_case_folding() -> Result<(), Box<dyn Error>> {
    let expected: &[(&str, &[char])] = &[
        ("(?i:s)", &['S', 's', '\u{017F}']),
        ("(?i:d)", &['D', 'd']),
        ("(?i:m)", &['M', 'm']),
        ("(?i:t)", &['T', 't']),
        ("(?i:l)", &['L', 'l']),
        ("(?i:v)", &['V', 'v']),
        ("(?i:e)", &['E', 'e']),
        ("(?i:r)", &['R', 'r']),
    ];
    for &(pattern, want) in expected {
        let mut got = Vec::new();
        for (start, end) in parse_unicode_class(pattern)? {
            for cp in start..=end {
                let ch = char::from_u32(cp).ok_or("invalid scalar in case class")?;
                got.push(ch);
            }
        }
        if got != want {
            return Err(format!("case folding mismatch for {pattern}: got {got:?}").into());
        }
    }
    Ok(())
}

fn render_unicode_module(
    ascii: &[u8; 128],
    non_ascii: &[(u32, u32)],
    max_dist: u64,
    max_len: usize,
) -> String {
    let mut out = String::with_capacity(non_ascii.len() * 24 + 512);
    let _ = writeln!(out, "pub(crate) const MAX_PROBE_DIST: u64 = {max_dist};");
    let _ = writeln!(out, "pub(crate) const MAX_TOKEN_LEN: usize = {max_len};");
    let _ = writeln!(out, "const ASCII_CLASS: [u8; 128] = [");
    for chunk in ascii.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            let _ = write!(out, "{b}, ");
        }
        out.push('\n');
    }
    out.push_str("];\n");
    let _ = writeln!(out, "const NON_ASCII_RANGES: &[(u32, u32)] = &[");
    for &(start, end_cls) in non_ascii {
        let _ = writeln!(out, "    ({start}, {end_cls}),");
    }
    out.push_str("];\n");
    out
}
