//! Unified diff header normalization (`diff.mnemonicPrefix`) and Git C-quoted path decoding.

use std::borrow::Cow;

/// Normalizes git `diff.mnemonicPrefix=true` (`c/`, `i/`, `w/`, `o/`) file headers outside hunks
/// to standard `a/` / `b/` headers so path-prefix rules (`.github/workflows/`, `adapters/`) match
/// regardless of user git config. Borrows `diff` with zero allocations when no mnemonic header exists.
pub(crate) fn normalize_mnemonic_diff_headers(diff: &str) -> Cow<'_, str> {
    if !contains_mnemonic_git_header(diff) {
        return Cow::Borrowed(diff);
    }
    let mut out: Option<String> = None;
    let mut offset = 0usize;
    let mut rem_old = 0usize;
    let mut rem_new = 0usize;
    let mut saw_mnemonic_git_header = false;

    for line in diff.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        let bare = line.trim_end_matches(['\r', '\n']);
        let ending = &line[bare.len()..];
        if bare.starts_with("diff --git ") {
            rem_old = 0;
            rem_new = 0;
            saw_mnemonic_git_header = has_mnemonic_diff_git_header(bare);
            if let Some(buf) = out.as_mut() {
                buf.push_str(line);
            }
            continue;
        }
        if let Some((old_cnt, new_cnt)) = parse_hunk_counts(bare) {
            rem_old = old_cnt;
            rem_new = new_cnt;
            saw_mnemonic_git_header = false;
            if let Some(buf) = out.as_mut() {
                buf.push_str(line);
            }
            continue;
        }
        let in_hunk = rem_old > 0 || rem_new > 0;
        if !in_hunk
            && saw_mnemonic_git_header
            && let Some((prefix, rest)) = rewrite_mnemonic_header(bare)
        {
            let buf = ensure_rewrite_buf(&mut out, diff, line_start);
            buf.push_str(prefix);
            buf.push_str(rest);
            buf.push_str(ending);
            continue;
        }
        if in_hunk {
            if bare.starts_with('+') {
                rem_new = rem_new.saturating_sub(1);
            } else if bare.starts_with('-') {
                rem_old = rem_old.saturating_sub(1);
            } else if bare.starts_with(' ') {
                rem_old = rem_old.saturating_sub(1);
                rem_new = rem_new.saturating_sub(1);
            }
        }
        if let Some(buf) = out.as_mut() {
            buf.push_str(line);
        }
    }

    match out {
        Some(buf) => Cow::Owned(buf),
        None => Cow::Borrowed(diff),
    }
}

/// Decodes a unified diff `+++ ` header target (unquoted or Git C-quoted `"..."`), stripping
/// any leading `b/` prefix and returning `None` for `/dev/null` or malformed headers.
pub(crate) fn decode_git_header_path(rest: &str) -> Option<Cow<'_, str>> {
    decode_git_header_path_inner(rest, false).ok().flatten()
}

/// Strict variant of [`decode_git_header_path`] distinguishing `/dev/null` (`Ok(None)`) from
/// malformed or non-UTF-8 C-quoted headers (`Err(reason)`).
pub(crate) fn decode_git_header_path_strict(
    rest: &str,
) -> Result<Option<Cow<'_, str>>, &'static str> {
    decode_git_header_path_inner(rest, true)
}

fn decode_git_header_path_inner(
    rest: &str,
    strict_utf8: bool,
) -> Result<Option<Cow<'_, str>>, &'static str> {
    if let Some(after_open) = rest.strip_prefix('"') {
        let raw_bytes = unquote_git_c_path(after_open)?;
        let decoded = match String::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(err) if !strict_utf8 => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            Err(_) => return Err("non-UTF-8 quoted git diff path cannot be seeded"),
        };
        if decoded == "/dev/null" {
            return Ok(None);
        }
        let rel = match decoded.strip_prefix("b/") {
            Some(stripped) => stripped.to_owned(),
            None => decoded,
        };
        return Ok(Some(Cow::Owned(rel)));
    }
    let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
    if trimmed == "/dev/null" {
        return Ok(None);
    }
    Ok(Some(Cow::Borrowed(
        trimmed.strip_prefix("b/").unwrap_or(trimmed),
    )))
}

fn unquote_git_c_path(after_open: &str) -> Result<Vec<u8>, &'static str> {
    let b = after_open.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let tail = &after_open[i + 1..];
                if !tail.is_empty() && !tail.starts_with('\t') && !tail.trim().is_empty() {
                    return Err("malformed trailing data after quoted git diff path");
                }
                return Ok(out);
            }
            b'\\' => {
                let (byte, adv) = decode_git_escape(b, i + 1)?;
                if byte == 0 {
                    return Err("NUL byte in quoted git diff path");
                }
                out.push(byte);
                i += 1 + adv;
            }
            0 => return Err("NUL byte in quoted git diff path"),
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    Err("unterminated quoted git diff path")
}

fn decode_git_escape(b: &[u8], pos: usize) -> Result<(u8, usize), &'static str> {
    let esc = *b
        .get(pos)
        .ok_or("truncated escape in quoted git diff path")?;
    let single = match esc {
        b'\\' => Some(b'\\'),
        b'"' => Some(b'"'),
        b'a' => Some(0x07),
        b'b' => Some(0x08),
        b't' => Some(b'\t'),
        b'n' => Some(b'\n'),
        b'v' => Some(0x0b),
        b'f' => Some(0x0c),
        b'r' => Some(b'\r'),
        _ => None,
    };
    if let Some(byte) = single {
        return Ok((byte, 1));
    }
    if !matches!(esc, b'0'..=b'3') {
        return Err("unsupported escape in quoted git diff path");
    }
    let d1 = *b
        .get(pos + 1)
        .ok_or("truncated octal escape in git diff path")?;
    let d2 = *b
        .get(pos + 2)
        .ok_or("truncated octal escape in git diff path")?;
    if !matches!(d1, b'0'..=b'7') || !matches!(d2, b'0'..=b'7') {
        return Err("invalid octal escape in quoted git diff path");
    }
    Ok((((esc - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0'), 3))
}

fn rewrite_mnemonic_header(bare: &str) -> Option<(&'static str, &str)> {
    if let Some((quoted, rest)) = strip_mnemonic_header_prefix(bare, "+++ ") {
        return Some((if quoted { "+++ \"b/" } else { "+++ b/" }, rest));
    }
    strip_mnemonic_header_prefix(bare, "--- ")
        .map(|(quoted, rest)| (if quoted { "--- \"a/" } else { "--- a/" }, rest))
}

fn ensure_rewrite_buf<'a>(
    out: &'a mut Option<String>,
    diff: &str,
    line_start: usize,
) -> &'a mut String {
    out.get_or_insert_with(|| {
        let mut s = String::with_capacity(diff.len());
        s.push_str(&diff[..line_start]);
        s
    })
}

fn contains_mnemonic_git_header(diff: &str) -> bool {
    for (pos, _) in diff.match_indices("diff --git ") {
        if pos > 0 && diff.as_bytes()[pos - 1] != b'\n' {
            continue;
        }
        let rest = &diff[pos..];
        let line = rest
            .split('\n')
            .next()
            .unwrap_or(rest)
            .trim_end_matches('\r');
        if has_mnemonic_diff_git_header(line) {
            return true;
        }
    }
    false
}

fn has_mnemonic_diff_git_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("diff --git ") else {
        return false;
    };
    let unquoted_first = rest.trim_start_matches('"');
    let first_is_mnemonic = matches!(
        unquoted_first.as_bytes().get(0..2),
        Some(b"c/" | b"i/" | b"w/" | b"o/")
    );
    first_is_mnemonic
        && [
            " c/", " i/", " w/", " o/", " \"c/", " \"i/", " \"w/", " \"o/",
        ]
        .iter()
        .any(|needle| rest.contains(needle))
}

fn strip_mnemonic_header_prefix<'a>(line: &'a str, marker: &str) -> Option<(bool, &'a str)> {
    let rest = line.strip_prefix(marker)?;
    if let Some(quoted) = rest.strip_prefix('"')
        && matches!(
            quoted.as_bytes().get(0..2),
            Some(b"c/" | b"i/" | b"w/" | b"o/")
        )
    {
        return Some((true, &quoted[2..]));
    }
    matches!(
        rest.as_bytes().get(0..2),
        Some(b"c/" | b"i/" | b"w/" | b"o/")
    )
    .then_some((false, &rest[2..]))
}

fn parse_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_part, after_old) = rest.split_once(" +")?;
    let new_part = after_old.split_once(" @@")?.0;
    let old_cnt = old_part
        .split_once(',')
        .map_or(Some(1), |(_, c)| c.parse().ok())?;
    let new_cnt = new_part
        .split_once(',')
        .map_or(Some(1), |(_, c)| c.parse().ok())?;
    Some((old_cnt, new_cnt))
}
