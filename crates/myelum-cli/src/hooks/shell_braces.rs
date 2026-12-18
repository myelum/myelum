//! Bash/Zsh brace-expansion and filename-glob detection plus bounded comma-brace expansion
//! for `hooks::shell_lex`.

use crate::hooks::shell_ansic::decode_ansic_quote;
use crate::hooks::shell_env::is_valid_static_var_name;

const MAX_BRACE_EXPANSIONS: usize = 16;

struct BraceGroup {
    open: usize,
    close: usize,
    spans: Vec<(usize, usize)>,
}

fn is_word_break(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>'
    )
}

fn skip_quoted_or_sub(bytes: &[u8], i: usize) -> Option<usize> {
    match bytes[i] {
        b'\\' if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') => {
            Some(i + 3)
        }
        b'\\' => Some((i + 2).min(bytes.len())),
        b'\'' => {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'\'' {
                j += 1;
            }
            Some((j + 1).min(bytes.len()))
        }
        b'"' => {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                j += if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    2
                } else {
                    1
                };
            }
            Some((j + 1).min(bytes.len()))
        }
        b'$' if bytes.get(i + 1) == Some(&b'\'') => {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j] != b'\'' {
                j += if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    2
                } else {
                    1
                };
            }
            Some((j + 1).min(bytes.len()))
        }
        b'$' if matches!(bytes.get(i + 1), Some(b'(' | b'{')) => {
            let (open, close) = if bytes[i + 1] == b'(' {
                (b'(', b')')
            } else {
                (b'{', b'}')
            };
            let (mut j, mut d) = (i + 2, 1usize);
            while j < bytes.len() && d > 0 {
                if bytes[j] == open {
                    d += 1;
                } else if bytes[j] == close {
                    d -= 1;
                }
                j += 1;
            }
            Some(j)
        }
        _ => None,
    }
}

/// Returns `true` if `bytes[start] == b'{'` opens a Bash/Zsh brace expansion (`{a,b}` or `{1..5}`)
/// within the current word (excluding standalone `{`, `{VAR}>`, `{}`, and `HEAD@{1}`).
pub(crate) fn has_brace_expansion(bytes: &[u8], start: usize) -> bool {
    if bytes.get(start) != Some(&b'{') {
        return false;
    }
    let (mut i, mut depth, mut has_trigger) = (start + 1, 1usize, false);
    while i < bytes.len() {
        if let Some(next) = skip_quoted_or_sub(bytes, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        if is_word_break(b) {
            return false;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return has_trigger;
            }
        } else if depth == 1 && (b == b',' || (b == b'.' && bytes.get(i + 1) == Some(&b'.'))) {
            has_trigger = true;
        }
        i += 1;
    }
    false
}

/// Matches Bash extglob (`@(...)`, `+(...)`, `?(...)`, `*(...)`, `!(...)`), Zsh glob qualifiers
/// (`*env(D)`, `*(D)`), and Zsh glob flags (`(#i)...`) so `(` stays part of the argument word.
pub(crate) fn match_inline_glob_paren(
    bytes: &[u8],
    i: usize,
    (in_word, unquoted_dyn, has_cmd): (bool, bool, bool),
    buf: &str,
) -> Option<usize> {
    let extglob = in_word && buf.ends_with(['?', '*', '+', '@', '!']);
    let zsh_qual = in_word && unquoted_dyn;
    let zsh_flag = !in_word && has_cmd && bytes.get(i + 1) == Some(&b'#');
    if !(extglob || zsh_qual || zsh_flag) {
        return None;
    }
    let (mut j, mut depth) = (i + 1, 1usize);
    while j < bytes.len() && depth > 0 {
        if let Some(next) = skip_quoted_or_sub(bytes, j) {
            j = next;
            continue;
        }
        match bytes[j] {
            b'\n' | b';' => return None,
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    (depth == 0).then_some(j)
}

/// Returns `true` if `bytes[start] == b'['` is a filename glob bracket expression within the word
/// (excluding standalone `[`, `[[`, and array assignments `NAME[sub]=...`).
pub(crate) fn has_unquoted_bracket_glob(
    bytes: &[u8],
    start: usize,
    in_word: bool,
    buf: &str,
) -> bool {
    if bytes.get(start) != Some(&b'[') {
        return false;
    }
    let is_standalone_bracket = bytes.get(start + 1).is_none_or(|&n| is_word_break(n))
        || (bytes.get(start + 1) == Some(&b'[')
            && bytes.get(start + 2).is_none_or(|&n| is_word_break(n)));
    if !in_word && is_standalone_bracket {
        return false;
    }
    let is_var_prefix = in_word && is_valid_static_var_name(buf);
    let mut i = start + 1;
    while i < bytes.len() {
        if let Some(next) = skip_quoted_or_sub(bytes, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        if is_word_break(b) {
            return false;
        }
        if b == b'['
            && bytes.get(i + 1) == Some(&b':')
            && let Some(rel) = bytes[i + 2..].windows(2).position(|w| w == b":]")
        {
            i += 4 + rel;
            continue;
        }
        if b == b']' {
            let is_assign_sub = is_var_prefix
                && (bytes.get(i + 1) == Some(&b'=')
                    || (bytes.get(i + 1) == Some(&b'+') && bytes.get(i + 2) == Some(&b'=')));
            return !is_assign_sub;
        }
        i += 1;
    }
    false
}

fn scan_brace_group_at(bytes: &[u8], open: usize) -> Option<BraceGroup> {
    let (mut j, mut depth, mut part_start) = (open + 1, 1usize, open + 1);
    let mut spans = Vec::new();
    while j < bytes.len() {
        if let Some(next) = skip_quoted_or_sub(bytes, j) {
            j = next;
            continue;
        }
        match bytes[j] {
            b'{' => depth += 1,
            b',' if depth == 1 => {
                spans.push((part_start, j));
                part_start = j + 1;
            }
            b'}' if depth == 1 => {
                if spans.is_empty() {
                    return None;
                }
                spans.push((part_start, j));
                return Some(BraceGroup {
                    open,
                    close: j,
                    spans,
                });
            }
            b'}' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    None
}

fn find_first_comma_brace(word: &str) -> Option<BraceGroup> {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_quoted_or_sub(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'{'
            && let Some(group) = scan_brace_group_at(bytes, i)
        {
            return Some(group);
        }
        i += 1;
    }
    None
}

fn has_any_brace_expansion(word: &str) -> bool {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_quoted_or_sub(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'{' && has_brace_expansion(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

/// Expand bounded (<= 16) unquoted comma brace lists in `raw_word` into `(unquoted_text, raw_alt, quoted)`.
/// Returns `None` if expansion exceeds the bound, leaves a sequence range (`{a..b}`) unexpanded,
/// or encounters an unsupported/invalid ANSI-C escape inside a brace alternative.
pub(crate) fn expand_brace_word_raw(raw_word: &str) -> Option<Vec<(String, String, bool)>> {
    let mut pending = vec![raw_word.to_owned()];
    let mut done: Vec<String> = Vec::new();
    while let Some(cur) = pending.pop() {
        let Some(group) = find_first_comma_brace(&cur) else {
            if has_any_brace_expansion(&cur) {
                return None;
            }
            done.push(cur);
            if done.len() > MAX_BRACE_EXPANSIONS {
                return None;
            }
            continue;
        };
        if done.len() + pending.len() + group.spans.len() > MAX_BRACE_EXPANSIONS {
            return None;
        }
        let prefix = &cur[..group.open];
        let suffix = &cur[group.close + 1..];
        for (s, e) in group.spans.into_iter().rev() {
            pending.push(format!("{prefix}{}{suffix}", &cur[s..e]));
        }
    }
    if done.len() <= 1 {
        return None;
    }
    done.into_iter()
        .map(|raw_alt| {
            let (text, quoted) = unquote_brace_alt(&raw_alt)?;
            Some((text, raw_alt, quoted))
        })
        .collect()
}

fn unquote_double_segment(raw: &str, bytes: &[u8], mut i: usize, out: &mut String) -> usize {
    while i < bytes.len() && bytes[i] != b'"' {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n')
        {
            i += 3;
            continue;
        }
        if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'"' | b'\\' | b'$' | b'`' | b'\n')
        {
            if bytes[i + 1] != b'\n' {
                out.push(bytes[i + 1] as char);
            }
            i += 2;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    (i + 1).min(bytes.len())
}

fn unquote_brace_alt(raw: &str) -> Option<(String, bool)> {
    let bytes = raw.as_bytes();
    let (mut i, mut out, mut quoted) = (0usize, String::with_capacity(raw.len()), false);
    while i < bytes.len() {
        match bytes[i] {
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                quoted = true;
                let (next, err) = decode_ansic_quote(raw, i, &mut out);
                if err.is_some() {
                    return None;
                }
                i = next;
            }
            b'\'' => {
                quoted = true;
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    let ch = raw[i..].chars().next().unwrap_or(' ');
                    out.push(ch);
                    i += ch.len_utf8();
                }
                i = (i + 1).min(bytes.len());
            }
            b'"' => {
                quoted = true;
                i = unquote_double_segment(raw, bytes, i + 1, &mut out);
            }
            b'\\' if bytes.get(i + 1) == Some(&b'\n') => i += 2,
            b'\\' if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') => {
                i += 3;
            }
            b'\\' if i + 1 < bytes.len() => {
                quoted = true;
                let ch = raw[i + 1..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += 1 + ch.len_utf8();
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Some((out, quoted))
}
