//! O(N) zero-allocation header scan selecting V10 (Java-only) vs V11 (polyglot/mixed).

use crate::{NociProfile, diff};

/// Selects `Small` (V10) for Java-only diffs and `V11Small` (V11) for polyglot, mixed, or headerless diffs.
#[must_use]
pub fn select_auto_profile(diff_bytes: &[u8]) -> NociProfile {
    let bytes = &diff_bytes[..diff_bytes.len().min(diff::MAX_GUARD_STDIN_BYTES)];
    let (mut saw_java, mut rem_old, mut rem_new, mut pos) = (false, 0usize, 0usize, 0usize);
    while pos < bytes.len() {
        let end = diff::find_newline(bytes, pos).unwrap_or(bytes.len());
        let line = bytes[pos..end]
            .strip_suffix(b"\r")
            .unwrap_or(&bytes[pos..end]);
        pos = end.saturating_add(1);
        if let Some(rest) = line.strip_prefix(b"diff --git ") {
            (rem_old, rem_new) = (0, 0);
            if let Some(p) = last_diff_git_path(rest)
                && classify_auto_ext(p, &mut saw_java)
            {
                return NociProfile::V11Small;
            }
            continue;
        }
        if let Some((o, n)) = parse_hunk_rem(line) {
            (rem_old, rem_new) = (o, n);
            continue;
        }
        if rem_old > 0 || rem_new > 0 {
            if line.first() == Some(&b'+') {
                rem_new = rem_new.saturating_sub(1);
            } else if line.first() == Some(&b'-') {
                rem_old = rem_old.saturating_sub(1);
            } else if line.first() == Some(&b' ') {
                rem_old = rem_old.saturating_sub(1);
                rem_new = rem_new.saturating_sub(1);
            }
            continue;
        }
        if let Some(rest) = line
            .strip_prefix(b"+++ ")
            .or_else(|| line.strip_prefix(b"--- "))
            && let Some(p) = parse_auto_header_path(rest)
            && classify_auto_ext(p, &mut saw_java)
        {
            return NociProfile::V11Small;
        }
    }
    if saw_java {
        NociProfile::Small
    } else {
        NociProfile::V11Small
    }
}

fn parse_auto_header_path(raw: &[u8]) -> Option<&[u8]> {
    let s = raw
        .split(|&b| b == b'\t')
        .next()
        .unwrap_or(raw)
        .trim_ascii();
    let s = s
        .strip_prefix(b"\"")
        .map_or(s, |q| q.split(|&b| b == b'"').next().unwrap_or(q));
    if s == b"/dev/null" {
        return None;
    }
    let s = if matches!(
        s.get(0..2),
        Some(b"a/" | b"b/" | b"c/" | b"i/" | b"w/" | b"o/")
    ) {
        &s[2..]
    } else {
        s
    };
    Some(s)
}

fn last_diff_git_path(rest: &[u8]) -> Option<&[u8]> {
    if let Some(idx) = rest
        .windows(3)
        .rposition(|w| matches!(w, b" b/" | b" w/" | b" i/" | b" o/" | b" c/"))
    {
        return parse_auto_header_path(&rest[idx + 1..]);
    }
    rest.windows(4)
        .rposition(|w| matches!(w, b" \"b/" | b" \"w/" | b" \"i/" | b" \"o/" | b" \"c/"))
        .and_then(|idx| parse_auto_header_path(&rest[idx + 1..]))
}

fn classify_auto_ext(path: &[u8], saw_java: &mut bool) -> bool {
    let fname = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let Some(dot) = fname.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = &fname[dot + 1..];
    if ext.eq_ignore_ascii_case(b"java") {
        *saw_java = true;
        return false;
    }
    if ext.len() > 5 {
        return false;
    }
    let mut lo = [0u8; 5];
    for (dst, &src) in lo.iter_mut().zip(ext.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    matches!(
        &lo[..ext.len()],
        b"rs"
            | b"py"
            | b"go"
            | b"ts"
            | b"tsx"
            | b"js"
            | b"jsx"
            | b"mjs"
            | b"cjs"
            | b"mts"
            | b"cts"
            | b"c"
            | b"cc"
            | b"cpp"
            | b"cxx"
            | b"h"
            | b"hh"
            | b"hpp"
            | b"hxx"
            | b"kt"
            | b"kts"
            | b"rb"
            | b"sh"
            | b"swift"
            | b"zig"
    )
}

fn parse_hunk_rem(line: &[u8]) -> Option<(usize, usize)> {
    let rest = line.strip_prefix(b"@@ -")?;
    let sp = rest.windows(2).position(|w| w == b" +")?;
    let after = &rest[sp + 2..];
    let end = after.windows(3).position(|w| w == b" @@")?;
    Some((hunk_count(&rest[..sp])?, hunk_count(&after[..end])?))
}

fn hunk_count(part: &[u8]) -> Option<usize> {
    let s = part.split(|&b| b == b',').nth(1).unwrap_or(b"1");
    let mut v = 0usize;
    for &b in s {
        v = v
            .checked_mul(10)?
            .checked_add(usize::from(b.checked_sub(b'0')?))?;
    }
    Some(v)
}
