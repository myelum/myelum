//! Diff tokenization, alpha-renaming, and 3-shingle fingerprinting for `myelum guard loop-check`.

use std::cmp::Ordering;
use std::collections::HashMap;

use crate::guard_loop::TrajectoryStep;

pub(crate) const Q16_ONE: u32 = 65_536;
const HUNK_PROXIMITY_LINES: u32 = 8;

/// Space-separated keywords across Rust/Python/JS/TS/Go/C-family preserved during alpha-renaming.
const KEYWORDS: &str = "False None Self True as async await break case catch class const continue \
    crate def default defer elif else enum except export extern false finally fn for from func \
    function go if impl import in interface is lambda let loop match mod move mut new nil none \
    not null or package pass pub raise range ref return select self static struct super switch \
    throw trait true try type unsafe use var where while with yield";

const TWO_CHAR_OPS: &[&[u8; 2]] = &[
    b"<=", b">=", b"==", b"!=", b"+=", b"-=", b"*=", b"/=", b"&&", b"||", b"->", b"=>", b"::",
    b"..",
];

#[derive(Debug, Default)]
pub(crate) struct StepFingerprint {
    pub(crate) files: Vec<String>,
    pub(crate) hunk_lines: Vec<u32>,
    pub(crate) raw_hash: u64,
    pub(crate) raw_len: usize,
    pub(crate) raw_removed_shingles: Vec<u64>,
    pub(crate) raw_added_shingles: Vec<u64>,
    pub(crate) alpha_removed_shingles: Vec<u64>,
    pub(crate) alpha_added_shingles: Vec<u64>,
    pub(crate) alpha_removed_len: usize,
    pub(crate) alpha_added_len: usize,
    pub(crate) raw_shingles: Vec<u64>,
    pub(crate) alpha_ident_shingles: Vec<u64>,
    pub(crate) alpha_lit_shingles: Vec<u64>,
    pub(crate) structural_count: usize,
}

#[derive(Default)]
struct TokenStreams {
    raw: Vec<String>,
    raw_rem: Vec<String>,
    raw_add: Vec<String>,
    alpha: Vec<String>,
    alpha_rem: Vec<String>,
    alpha_add: Vec<String>,
    alpha_lit: Vec<String>,
    ident_map: HashMap<String, String>,
    structural: usize,
}

pub(crate) fn fingerprint_step(step: &TrajectoryStep) -> StepFingerprint {
    let mut files: Vec<String> = step
        .files
        .iter()
        .map(|f| normalize_path(f))
        .filter(|f| !f.is_empty())
        .collect();
    let mut hunk_lines = Vec::new();
    let mut s = TokenStreams::default();
    for line in step.diff.lines() {
        ingest_diff_line(line, &mut files, &mut hunk_lines, &mut s);
    }
    files.sort();
    files.dedup();
    let raw_hash = s.raw.iter().fold(0xcbf2_9ce4_8422_2325_u64, |acc, t| {
        fnv1a_step(acc, t.as_bytes())
    });
    StepFingerprint {
        files,
        hunk_lines,
        raw_hash,
        raw_len: s.raw.len(),
        raw_removed_shingles: build_shingles(&s.raw_rem),
        raw_added_shingles: build_shingles(&s.raw_add),
        alpha_removed_shingles: build_shingles(&s.alpha_rem),
        alpha_added_shingles: build_shingles(&s.alpha_add),
        alpha_removed_len: s.alpha_rem.len(),
        alpha_added_len: s.alpha_add.len(),
        raw_shingles: build_shingles(&s.raw),
        alpha_ident_shingles: build_shingles(&s.alpha),
        alpha_lit_shingles: build_shingles(&s.alpha_lit),
        structural_count: s.structural,
    }
}

fn ingest_diff_line(
    line: &str,
    files: &mut Vec<String>,
    hunk_lines: &mut Vec<u32>,
    s: &mut TokenStreams,
) {
    if let Some(rest) = line
        .strip_prefix("+++ ")
        .or_else(|| line.strip_prefix("--- "))
    {
        let raw = rest.split('\t').next().unwrap_or("").trim();
        if raw != "/dev/null" && !raw.is_empty() {
            files.push(normalize_path(raw));
        }
        return;
    }
    if line.starts_with("@@") {
        if let Some(pos) = line.find('+')
            && let Ok(n) = line[pos + 1..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse::<u32>()
        {
            hunk_lines.push(n);
        }
        return;
    }
    let (pol, body) = match line.as_bytes().first() {
        Some(b'+') => ("+", &line[1..]),
        Some(b'-') => ("-", &line[1..]),
        _ => return,
    };
    let tokens = tokenize_code_line(body);
    if tokens.is_empty() {
        return;
    }
    s.raw.push(pol.to_owned());
    s.alpha.push(pol.to_owned());
    s.alpha_lit.push(pol.to_owned());
    for (text, kind, is_struct) in tokens {
        s.structural += usize::from(is_struct);
        let alpha = if kind == TokKind::Ident {
            let id = s.ident_map.len();
            s.ident_map
                .entry(text.clone())
                .or_insert_with(|| format!("v{id}"))
                .clone()
        } else {
            text.clone()
        };
        let lit = if kind == TokKind::Literal {
            "LIT".to_owned()
        } else {
            alpha.clone()
        };
        s.raw.push(text.clone());
        s.alpha.push(alpha.clone());
        s.alpha_lit.push(lit);
        if pol == "-" {
            s.raw_rem.push(text);
            s.alpha_rem.push(alpha);
        } else {
            s.raw_add.push(text);
            s.alpha_add.push(alpha);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Keyword,
    Ident,
    Literal,
    Op,
}

fn tokenize_code_line(line: &str) -> Vec<(String, TokKind, bool)> {
    let b = line.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if (b[i] == b'/' && b.get(i + 1) == Some(&b'/'))
            || (b[i] == b'#' && !matches!(b.get(i + 1), Some(b'[' | b'!')))
        {
            break;
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else if b[i] == b'"' || b[i] == b'\'' {
            let end = scan_quoted(b, i);
            out.push((line[i..end].to_owned(), TokKind::Literal, false));
            i = end;
        } else if b[i].is_ascii_digit() {
            let end = scan_while(b, i + 1, |c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.')
            });
            out.push((line[i..end].to_owned(), TokKind::Literal, false));
            i = end;
        } else if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let end = scan_while(b, i + 1, |c| c.is_ascii_alphanumeric() || c == b'_');
            let word = &line[i..end];
            let kw = KEYWORDS.split(' ').any(|k| k == word);
            out.push((
                word.to_owned(),
                if kw { TokKind::Keyword } else { TokKind::Ident },
                kw,
            ));
            i = end;
        } else {
            let (end, is_op) = scan_op(line, b, i);
            out.push((line[i..end].to_owned(), TokKind::Op, is_op));
            i = end;
        }
    }
    out
}

fn scan_while(b: &[u8], mut i: usize, pred: fn(u8) -> bool) -> usize {
    while i < b.len() && pred(b[i]) {
        i += 1;
    }
    i
}

fn scan_quoted(b: &[u8], start: usize) -> usize {
    let (quote, mut i) = (b[start], start + 1);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 2;
        } else if b[i] == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    i
}

fn scan_op(line: &str, b: &[u8], i: usize) -> (usize, bool) {
    if let Some(pair) = b.get(i..i + 2)
        && TWO_CHAR_OPS.iter().any(|op| op.as_slice() == pair)
    {
        return (i + 2, true);
    }
    let len = line[i..].chars().next().map_or(1, char::len_utf8);
    (i + len, b"<>=+-*/%!?".contains(&b[i]))
}

fn build_shingles(tokens: &[String]) -> Vec<u64> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut hashes: Vec<u64> = if tokens.len() < 3 {
        tokens
            .iter()
            .map(|t| fnv1a_step(0xcbf2_9ce4_8422_2325, t.as_bytes()))
            .collect()
    } else {
        tokens
            .windows(3)
            .map(|w| {
                w.iter().fold(0xcbf2_9ce4_8422_2325_u64, |acc, t| {
                    fnv1a_step(acc, t.as_bytes())
                })
            })
            .collect()
    };
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

fn fnv1a_step(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    (hash ^ 0xff).wrapping_mul(0x0100_0000_01b3)
}

pub(crate) fn shingle_jaccard_q16(a: &[u64], b: &[u64]) -> u32 {
    let (mut i, mut j, mut inter) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0
    } else {
        ((inter as u64).saturating_mul(u64::from(Q16_ONE)) / (union as u64)) as u32
    }
}

pub(crate) fn hunks_close(a: &[u32], b: &[u32]) -> bool {
    a.is_empty()
        || b.is_empty()
        || a.iter()
            .any(|&la| b.iter().any(|&lb| la.abs_diff(lb) <= HUNK_PROXIMITY_LINES))
}

fn normalize_path(raw: &str) -> String {
    let r = raw.trim().replace('\\', "/");
    let s = r
        .strip_prefix("a/")
        .or_else(|| r.strip_prefix("b/"))
        .or_else(|| r.strip_prefix("./"))
        .unwrap_or(&r);
    s.trim_matches('/').to_owned()
}

pub(crate) fn files_overlap(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            Ordering::Equal => return true,
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
        }
    }
    false
}
