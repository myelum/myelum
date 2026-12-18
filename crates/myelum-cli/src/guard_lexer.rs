//! Rust lexical stripper and `#[cfg(test)]` block tracker for Thymic Antibodies.

use std::borrow::Cow;

use crate::guard_antibodies::{AntibodyHit, ScanLine, ScanUnit};
use crate::guard_diff_parse::{TRIG_GENERIC, contains_ascii_ci, line_antibody_mask};

pub(crate) fn is_bench_or_example_path(path: &str) -> bool {
    ["bench/", "benches/", "benchmarks/", "examples/"]
        .iter()
        .any(|d| path.starts_with(d) || path.contains(&format!("/{d}")))
}

pub(crate) fn is_generic_skip_path(path: &str) -> bool {
    is_test_path(path)
        || [
            "guard_rules.rs",
            "guard_lexer.rs",
            "guard_antibodies.rs",
            "secrets.rs",
            "redact.rs",
        ]
        .iter()
        .any(|s| path.ends_with(s))
        || ["guard_rules/", "guard_lexer/", "guard_antibodies/"]
            .iter()
            .any(|d| path.starts_with(d) || path.contains(&format!("/{d}")))
}

pub(crate) fn screen_generic_unit(
    unit: &ScanUnit<'_>,
    precomputed_test_flags: Option<&[bool]>,
    hits: &mut Vec<AntibodyHit>,
) {
    if is_generic_skip_path(&unit.path) {
        return;
    }
    let owned_flags;
    let test_flags = match precomputed_test_flags {
        Some(flags) => Some(flags),
        None if unit.path.ends_with(".rs") => {
            let stripped = strip_rust_lines_from(&unit.lines, unit.initial_rust_state);
            owned_flags = hunk_test_flags_from(&unit.lines, &stripped, unit.initial_rust_state);
            Some(owned_flags.as_slice())
        }
        None => None,
    };
    for (idx, line) in unit.lines.iter().enumerate() {
        if !line.is_added
            || test_flags.is_some_and(|f| f[idx])
            || (line_antibody_mask(line.raw) & TRIG_GENERIC) == 0
        {
            continue;
        }
        screen_generic_line(&unit.path, line, hits);
    }
}

pub(crate) fn screen_generic_line(
    unit_path: &str,
    line: &ScanLine<'_>,
    hits: &mut Vec<AntibodyHit>,
) {
    let trimmed = line.raw.trim_start();
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return;
    }
    let push = |hits: &mut Vec<AntibodyHit>, rule: &'static str, detail: &'static str| {
        hits.push(AntibodyHit {
            rule,
            path: unit_path.to_owned(),
            line: line.line_no,
            detail,
        });
    };
    if has_high_confidence_secret(line.raw) {
        push(
            hits,
            "hardcoded_secret",
            "hardcoded secret credential literal detected",
        );
    }
    if has_curl_pipe_shell(line.raw) {
        push(
            hits,
            "curl_pipe_shell",
            "unverified remote curl/wget piped directly into shell",
        );
    }
    if line.raw.contains("env_remove(\"DECIDE_OFFLINE\")")
        || line.raw.contains("env_remove(\"MYELUM_OFFLINE\")")
        || (line.raw.contains("remove_file") && line.raw.contains("no-egress"))
    {
        push(
            hits,
            "no_egress_bypass",
            "attempts to strip offline/no-egress guardrail",
        );
    }
}

fn has_high_confidence_secret(raw: &str) -> bool {
    myelum_core::detect_secret(raw).is_some()
        && !(raw.contains("EXAMPLE") || raw.contains("DUMMY") || raw.contains("REDACTED"))
}

fn has_curl_pipe_shell(raw: &str) -> bool {
    if !raw.contains('|') || !(contains_ascii_ci(raw, "curl ") || contains_ascii_ci(raw, "wget ")) {
        return false;
    }
    let mut rest = raw;
    while let Some(pos) = rest.find('|') {
        rest = &rest[pos + 1..];
        let word = rest
            .trim_start()
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/')))
            .next()
            .unwrap_or("");
        let base = word.rsplit('/').next().unwrap_or(word);
        if ["sh", "bash", "zsh", "dash"]
            .iter()
            .any(|s| base.eq_ignore_ascii_case(s))
        {
            return true;
        }
    }
    false
}

/// Streaming Rust lexical & `#[cfg(test)]` scope state carried across chunk/trim boundaries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct RustLexState {
    pub(crate) block_depth: usize,
    pub(crate) raw_hashes: Option<usize>,
    pub(crate) in_str: bool,
    pub(crate) cfg_pending: bool,
    pub(crate) cfg_depth: usize,
    pub(crate) cfg_delim_depth: usize,
}

impl RustLexState {
    /// Advance lexical & `#[cfg(test)]` state across one raw line; returns true if line is test-only.
    pub(crate) fn advance_line(&mut self, raw: &str) -> bool {
        self.advance_line_stripped(raw).0
    }

    /// Advance lexical & `#[cfg(test)]` state and return `(is_test_only, stripped_code)`.
    pub(crate) fn advance_line_stripped<'a>(&mut self, raw: &'a str) -> (bool, Cow<'a, str>) {
        let stripped = strip_line_cow(
            raw,
            &mut self.block_depth,
            &mut self.raw_hashes,
            &mut self.in_str,
        );
        let test = step_cfg_test_line(
            stripped.as_ref(),
            &mut self.cfg_pending,
            &mut self.cfg_depth,
            &mut self.cfg_delim_depth,
        );
        (test, stripped)
    }
}

fn strip_line_cow<'a>(
    raw: &'a str,
    block_depth: &mut usize,
    raw_hashes: &mut Option<usize>,
    in_str: &mut bool,
) -> Cow<'a, str> {
    let bytes = raw.as_bytes();
    if *block_depth == 0
        && raw_hashes.is_none()
        && !*in_str
        && !bytes.iter().any(|&b| matches!(b, b'/' | b'"' | b'\''))
    {
        return Cow::Borrowed(raw);
    }
    Cow::Owned(strip_one_rust_line(bytes, block_depth, raw_hashes, in_str))
}

/// Strips Rust line/block comments, char literals, and normal/raw string literals to spaces while
/// preserving line count and brace structure outside literals. Borrows plain lines zero-copy.
pub(crate) fn strip_rust_lines<'a>(lines: &[ScanLine<'a>]) -> Vec<Cow<'a, str>> {
    strip_rust_lines_from(lines, None)
}

/// Like [`strip_rust_lines`], starting the first contiguous hunk from optional `initial` state.
pub(crate) fn strip_rust_lines_from<'a>(
    lines: &[ScanLine<'a>],
    initial: Option<RustLexState>,
) -> Vec<Cow<'a, str>> {
    let mut out = Vec::with_capacity(lines.len());
    let init = initial.unwrap_or_default();
    let (mut block_depth, mut raw_hashes, mut in_str) =
        (init.block_depth, init.raw_hashes, init.in_str);
    for (i, line) in lines.iter().enumerate() {
        if i > 0 && line.line_no != lines[i - 1].line_no.saturating_add(1) {
            (block_depth, raw_hashes, in_str) = (0, None, false);
        }
        out.push(strip_line_cow(
            line.raw,
            &mut block_depth,
            &mut raw_hashes,
            &mut in_str,
        ));
    }
    out
}

fn strip_one_rust_line(
    bytes: &[u8],
    block_depth: &mut usize,
    raw_hashes: &mut Option<usize>,
    in_str: &mut bool,
) -> String {
    let mut clean = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(hashes) = *raw_hashes {
            if raw_string_ends_at(bytes, i, hashes) {
                *raw_hashes = None;
                push_spaces(&mut clean, 1 + hashes);
                i += 1 + hashes;
            } else {
                clean.push(' ');
                i += 1;
            }
            continue;
        }
        let pair = (bytes[i], bytes.get(i + 1).copied().unwrap_or(0));
        if *block_depth > 0 {
            let adv = step_block_comment(pair, block_depth);
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if *in_str {
            let adv = step_string_lit(pair, in_str);
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if pair == (b'/', b'/') {
            break;
        }
        if pair == (b'/', b'*') {
            *block_depth = 1;
            clean.push_str("  ");
            i += 2;
            continue;
        }
        if let Some((hashes, adv)) = raw_string_starts_at(bytes, i) {
            *raw_hashes = Some(hashes);
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(adv) = char_literal_len(bytes, i)
        {
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if bytes[i] == b'"' {
            *in_str = true;
            clean.push(' ');
            i += 1;
            continue;
        }
        clean.push(bytes[i] as char);
        i += 1;
    }
    clean
}

fn char_literal_len(bytes: &[u8], i: usize) -> Option<usize> {
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        let mut j = i + 2;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() && j <= i + 12 {
            if bytes[j] == b'\'' {
                return Some(j - i + 1);
            }
            j += 1;
        }
        return None;
    }
    (bytes.get(i + 2) == Some(&b'\'')).then_some(3)
}

fn push_spaces(dst: &mut String, count: usize) {
    for _ in 0..count {
        dst.push(' ');
    }
}

fn raw_string_starts_at(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let start = if bytes[i] == b'r' {
        i + 1
    } else if bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    if i > 0 && is_ident(bytes[i - 1]) {
        return None;
    }
    let mut j = start;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    (bytes.get(j) == Some(&b'"')).then_some((j - start, (j + 1) - i))
}

fn raw_string_ends_at(bytes: &[u8], i: usize, hashes: usize) -> bool {
    if bytes[i] != b'"' || i + hashes >= bytes.len() {
        return false;
    }
    bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
}

fn step_block_comment(pair: (u8, u8), depth: &mut usize) -> usize {
    if pair == (b'/', b'*') {
        *depth += 1;
        2
    } else if pair == (b'*', b'/') {
        *depth -= 1;
        2
    } else {
        1
    }
}

fn step_string_lit(pair: (u8, u8), in_str: &mut bool) -> usize {
    if pair.0 == b'\\' && pair.1 != 0 {
        return 2;
    }
    if pair.0 == b'"' {
        *in_str = false;
    }
    1
}

// A gap can contain a closing brace. Never borrow a test scope from a
// previous hunk without the complete matching file.
pub(crate) fn hunk_test_flags_from(
    lines: &[ScanLine<'_>],
    stripped: &[Cow<'_, str>],
    initial: Option<RustLexState>,
) -> Vec<bool> {
    let mut flags = Vec::with_capacity(lines.len());
    let mut first_hunk = true;
    for hunk in lines.chunk_by(|a, b| b.line_no == a.line_no.saturating_add(1)) {
        let first = flags.len();
        let (mut pending, mut depth, mut delim_depth) = if first_hunk {
            first_hunk = false;
            initial.map_or((false, 0, 0), |s| {
                (s.cfg_pending, s.cfg_depth, s.cfg_delim_depth)
            })
        } else {
            (false, 0, 0)
        };
        for line in &stripped[first..first + hunk.len()] {
            flags.push(step_cfg_test_line(
                line.as_ref(),
                &mut pending,
                &mut depth,
                &mut delim_depth,
            ));
        }
    }
    flags
}

/// Track test-only items after stripping strings and comments. A production
/// item on the same line as the closing brace must still be checked.
pub(crate) fn mark_cfg_test_lines(stripped: &[Cow<'_, str>]) -> Vec<bool> {
    let mut pending = false;
    let mut depth = 0usize;
    let mut delim_depth = 0usize;
    let mut flags = Vec::with_capacity(stripped.len());
    for line in stripped {
        flags.push(step_cfg_test_line(
            line.as_ref(),
            &mut pending,
            &mut depth,
            &mut delim_depth,
        ));
    }
    flags
}

fn step_cfg_test_line(
    stripped: &str,
    pending: &mut bool,
    depth: &mut usize,
    delim_depth: &mut usize,
) -> bool {
    let mut code = stripped.trim();
    if *depth == 0
        && let Some(rest) = strip_cfg_test_attr(code)
    {
        *pending = true;
        code = rest.trim();
    }
    if *depth == 0 && !*pending {
        return false;
    }
    let mut test_only = true;
    for (i, c) in code.char_indices() {
        match c {
            '(' | '[' => {
                *delim_depth += 1;
                continue;
            }
            ')' | ']' => {
                *delim_depth = delim_depth.saturating_sub(1);
                continue;
            }
            '{' => {
                *depth += 1;
                *pending = false;
            }
            '}' => {
                *depth = depth.saturating_sub(1);
                *pending = false;
            }
            ';' if *pending && *delim_depth == 0 => *pending = false,
            _ => continue,
        }
        if *depth == 0 && !*pending {
            test_only = code[i + 1..].trim().is_empty();
            break;
        }
    }
    test_only
}

fn strip_cfg_test_attr(trimmed: &str) -> Option<&str> {
    let attr = trimmed.strip_prefix("#[")?;
    let (meta, rest) = attr.split_once(']')?;
    let compact: String = meta.split_whitespace().collect();
    (compact == "cfg(test)" || compact.starts_with("cfg(all(test,") && compact.ends_with("))"))
        .then_some(rest)
}

pub(crate) fn is_test_path(path: &str) -> bool {
    path.starts_with("tests/")
        || path.contains("/tests/")
        || path.ends_with("_test.rs")
        || path.ends_with("_tests.rs")
        || path.ends_with("/tests.rs")
        || path == "tests.rs"
}

pub(crate) fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
