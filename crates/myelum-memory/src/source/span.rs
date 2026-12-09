//! Line-span content hashing (`engram.v1.span\0<L>`) for symbol anchor relocation and cache v5.

use sha2::{Digest, Sha256};

use crate::store::cache::CachedSymbolRow;

const SPAN_HASH_DOMAIN: &[u8] = b"engram.v1.span\0";

/// Computes the lowercase hex SHA-256 of `"engram.v1.span" || 0x00 || L`, where `L` is lines
/// `first..=last` (1-based inclusive), each stripped of `\n` and at most one trailing `\r`,
/// joined by `\n` with no trailing `\n`. Returns `None` when the range is out of bounds.
#[must_use]
pub fn span_hash(content: &[u8], first: u32, last: u32) -> Option<String> {
    if first == 0 || last < first || content.is_empty() {
        return None;
    }
    let lines = split_normalized_lines(content);
    hash_line_slice(&lines, first, last)
}

/// Populates `span_hash` on declaration rows in `symbols` using one line-index pass over `content`.
/// Call-site rows keep `span_hash = None`.
pub fn span_hashes_for(content: &[u8], symbols: &mut [CachedSymbolRow]) {
    if symbols.iter().all(|s| s.is_call) {
        return;
    }
    let body = content.strip_suffix(b"\n").unwrap_or(content);
    if !content.is_empty() && !body.contains(&b'\r') {
        // LF-only fast path: any line range `first..=last` is already one contiguous slice with
        // `\n` separators intact, letting SHA-256 hash the whole span in a single update call.
        let ranges = lf_line_ranges(body);
        for sym in symbols {
            sym.span_hash = if sym.is_call {
                None
            } else {
                hash_lf_range(body, &ranges, sym.first_line, sym.last_line)
            };
        }
        return;
    }
    let lines = split_normalized_lines(content);
    for sym in symbols {
        sym.span_hash = if sym.is_call {
            None
        } else {
            hash_line_slice(&lines, sym.first_line, sym.last_line)
        };
    }
}

fn lf_line_ranges(body: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::with_capacity(body.len() / 32 + 1);
    let mut start = 0usize;
    for (idx, &b) in body.iter().enumerate() {
        if b == b'\n' {
            ranges.push((start, idx));
            start = idx + 1;
        }
    }
    ranges.push((start, body.len()));
    ranges
}

fn hash_lf_range(body: &[u8], ranges: &[(usize, usize)], first: u32, last: u32) -> Option<String> {
    if first == 0 || last < first {
        return None;
    }
    let start_idx = usize::try_from(first).ok()?.checked_sub(1)?;
    let end_idx = usize::try_from(last).ok()?.checked_sub(1)?;
    let &(byte_start, _) = ranges.get(start_idx)?;
    let &(_, byte_end) = ranges.get(end_idx)?;
    let mut hasher = Sha256::new();
    hasher.update(SPAN_HASH_DOMAIN);
    hasher.update(body.get(byte_start..byte_end)?);
    Some(hex::encode(hasher.finalize()))
}

fn split_normalized_lines(content: &[u8]) -> Vec<&[u8]> {
    if content.is_empty() {
        return Vec::new();
    }
    let body = content.strip_suffix(b"\n").unwrap_or(content);
    body.split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

fn hash_line_slice(lines: &[&[u8]], first: u32, last: u32) -> Option<String> {
    if first == 0 || last < first {
        return None;
    }
    let start = usize::try_from(first).ok()?.checked_sub(1)?;
    let end = usize::try_from(last).ok()?;
    let slice = lines.get(start..end)?;
    let mut hasher = Sha256::new();
    hasher.update(SPAN_HASH_DOMAIN);
    for (idx, line) in slice.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(line);
    }
    Some(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::{span_hash, span_hashes_for};
    use crate::store::cache::CachedSymbolRow;

    const GOLDEN_DEMO_SPAN: &str =
        "be64483de189893f7df21065d5f253d415bac5a3888d25e60bc6380d0dda4dee";

    #[test]
    fn span_hash_golden_matches_lf_and_crlf() {
        let lf = b"pub fn demo() {\n    42\n}\n";
        let lf_no_trailing = b"pub fn demo() {\n    42\n}";
        let crlf = b"pub fn demo() {\r\n    42\r\n}\r\n";

        assert_eq!(span_hash(lf, 1, 3).as_deref(), Some(GOLDEN_DEMO_SPAN));
        assert_eq!(
            span_hash(lf_no_trailing, 1, 3).as_deref(),
            Some(GOLDEN_DEMO_SPAN)
        );
        assert_eq!(span_hash(crlf, 1, 3).as_deref(), Some(GOLDEN_DEMO_SPAN));
    }

    #[test]
    fn span_hash_strips_only_one_trailing_cr_and_handles_empty_lines() {
        let double_cr = b"alpha\r\r\nbeta\n";
        let single_cr = b"alpha\r\nbeta\n";
        assert_ne!(span_hash(double_cr, 1, 1), span_hash(single_cr, 1, 1));

        assert_eq!(span_hash(b"\n", 1, 1), span_hash(b"\r\n", 1, 1));
        assert!(span_hash(b"\n", 1, 1).is_some());
        assert_eq!(span_hash(b"\n", 1, 2), None);
    }

    #[test]
    fn span_hash_out_of_range_returns_none() {
        let src = b"line1\nline2\n";
        assert_eq!(span_hash(b"", 1, 1), None);
        assert_eq!(span_hash(src, 0, 1), None);
        assert_eq!(span_hash(src, 2, 1), None);
        assert_eq!(span_hash(src, 1, 3), None);
        assert_eq!(span_hash(src, 3, 3), None);
    }

    #[test]
    fn span_hashes_for_populates_decls_and_skips_calls() {
        let src = b"pub fn demo() {\n    42\n}\n";
        let make_row = |is_call: bool, first: u32, last: u32| CachedSymbolRow {
            rowid: 0,
            path_key: "src/lib.rs".to_owned(),
            blob_id: "sha256:0".to_owned(),
            parser_version: 1,
            kind: if is_call { "call" } else { "fn" }.to_owned(),
            is_call,
            name: "demo".to_owned(),
            enclosing_symbol: None,
            signature: "pub fn demo()".to_owned(),
            first_line: first,
            last_line: last,
            ordinal: 0,
            span_hash: None,
        };
        let mut rows = vec![make_row(false, 1, 3), make_row(true, 2, 2)];
        span_hashes_for(src, &mut rows);
        assert_eq!(rows[0].span_hash.as_deref(), Some(GOLDEN_DEMO_SPAN));
        assert_eq!(rows[1].span_hash, None);
    }
}
