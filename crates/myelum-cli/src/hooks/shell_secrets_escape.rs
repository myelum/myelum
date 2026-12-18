//! Line-continuation stripping and language-level string escape decoding for
//! `hooks::shell_secrets_inline` and `hooks::shell_secrets_tools`.

use std::borrow::Cow;

pub(crate) fn strip_odd_continuations(code: &str) -> Cow<'_, str> {
    if !code.contains("\\\n")
        && !code.contains("\\\r")
        && !code.contains("\\\u{2028}")
        && !code.contains("\\\u{2029}")
    {
        return Cow::Borrowed(code);
    }
    let bytes = code.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let mut j = i;
        while j < bytes.len() && bytes[j] == b'\\' {
            j += 1;
        }
        let nl = match bytes.get(j) {
            Some(b'\r') if bytes.get(j + 1) == Some(&b'\n') => 2,
            Some(b'\n' | b'\r') => 1,
            Some(0xE2)
                if bytes.get(j + 1) == Some(&0x80)
                    && matches!(bytes.get(j + 2), Some(0xA8 | 0xA9)) =>
            {
                3
            }
            _ => 0,
        };
        if nl > 0 && (j - i) % 2 == 1 {
            out.extend_from_slice(&bytes[i..j - 1]);
            i = j + nl;
        } else {
            out.extend_from_slice(&bytes[i..j]);
            i = j;
        }
    }
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| code.to_owned()))
}

fn parse_radix_char(tok: &str, radix: u32, max_digits: usize) -> Option<char> {
    let norm = tok.trim_start_matches('0');
    let norm = if norm.is_empty() { "0" } else { norm };
    (norm.len() <= max_digits)
        .then(|| {
            u32::from_str_radix(norm, radix)
                .ok()
                .and_then(char::from_u32)
        })
        .flatten()
}

fn parse_fixed_hex_char(s: &str, start: usize, len: usize) -> Option<char> {
    let slice = s.get(start..start + len)?;
    slice
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| parse_radix_char(slice, 16, 6))
        .flatten()
}

fn parse_hex_byte_char(s: &str, start: usize) -> Option<(char, usize)> {
    let bytes = s.as_bytes();
    if !bytes.get(start).is_some_and(u8::is_ascii_hexdigit) {
        return None;
    }
    let len = usize::from(bytes.get(start + 1).is_some_and(u8::is_ascii_hexdigit)) + 1;
    let val = u8::from_str_radix(&s[start..start + len], 16).ok()?;
    Some((char::from(val), start + len))
}

fn parse_braced_hex_chars(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut end = start;
    while end < bytes.len() && bytes[end] != b'}' {
        if !(bytes[end].is_ascii_hexdigit() || matches!(bytes[end], b' ' | b'\t')) {
            return None;
        }
        end += 1;
    }
    if bytes.get(end) != Some(&b'}') {
        return None;
    }
    let mut out = String::new();
    for tok in s[start..end].split_ascii_whitespace() {
        out.push(parse_radix_char(tok, 16, 6)?);
    }
    (!out.is_empty()).then_some((out, end + 1))
}

fn parse_braced_octal_char(s: &str, start: usize) -> Option<(char, usize)> {
    let bytes = s.as_bytes();
    let mut end = start;
    while end < bytes.len() && matches!(bytes[end], b'0'..=b'7') {
        end += 1;
    }
    if end == start || bytes.get(end) != Some(&b'}') {
        return None;
    }
    Some((parse_radix_char(&s[start..end], 8, 8)?, end + 1))
}

fn parse_octal_byte_char(bytes: &[u8], start: usize) -> (char, usize) {
    let d1 = bytes[start] - b'0';
    if let Some(&b2) = bytes.get(start + 1)
        && matches!(b2, b'0'..=b'7')
    {
        let v2 = d1 * 8 + (b2 - b'0');
        if let Some(&b3) = bytes.get(start + 2)
            && matches!(b3, b'0'..=b'7')
            && let Ok(byte3) = u8::try_from(u16::from(v2) * 8 + u16::from(b3 - b'0'))
        {
            return (char::from(byte3), start + 3);
        }
        return (char::from(v2), start + 2);
    }
    (char::from(d1), start + 1)
}

fn parse_named_unicode(s: &str, start: usize) -> Option<(char, usize)> {
    let bytes = s.as_bytes();
    let limit = (start + 64).min(bytes.len());
    let mut end = start;
    while end < limit && !matches!(bytes[end], b'}' | b'\n' | b'\r') {
        end += 1;
    }
    if bytes.get(end) != Some(&b'}') {
        return None;
    }
    let name = s[start..end].trim().to_ascii_uppercase();
    let ch = match name.as_str() {
        "FULL STOP" | "PERIOD" => Some('.'),
        "SOLIDUS" => Some('/'),
        "HYPHEN-MINUS" => Some('-'),
        "LOW LINE" => Some('_'),
        _ if name.starts_with("U+") => {
            let hex = &name[2..];
            hex.bytes()
                .all(|b| b.is_ascii_hexdigit())
                .then(|| parse_radix_char(hex, 16, 6))
                .flatten()
        }
        _ if name.starts_with("LATIN SMALL LETTER ") => {
            let rest = &name["LATIN SMALL LETTER ".len()..];
            (rest.len() == 1 && rest.as_bytes()[0].is_ascii_uppercase())
                .then(|| char::from(rest.as_bytes()[0].to_ascii_lowercase()))
        }
        _ if name.starts_with("LATIN CAPITAL LETTER ") => {
            let rest = &name["LATIN CAPITAL LETTER ".len()..];
            (rest.len() == 1 && rest.as_bytes()[0].is_ascii_uppercase())
                .then(|| char::from(rest.as_bytes()[0]))
        }
        _ if name.starts_with("DIGIT ") => {
            let rest = &name["DIGIT ".len()..];
            "ZERO ONE TWO THREE FOUR FIVE SIX SEVEN EIGHT NINE"
                .split(' ')
                .position(|w| w == rest)
                .and_then(|d| u8::try_from(d).ok())
                .map(|d| char::from(b'0' + d))
        }
        _ => None,
    }?;
    Some((ch, end + 1))
}

fn decode_escape_at(s: &str, i: usize, out: &mut String) -> (usize, bool) {
    let bytes = s.as_bytes();
    let Some(&next) = bytes.get(i + 1) else {
        out.push('\\');
        return (i + 1, false);
    };
    let braced = bytes.get(i + 2) == Some(&b'{');
    match next {
        // Keep escaped quotes and `\\` intact so benign `\"`/`\'`, trailing `\\"`, and
        // escaped escape sequences (`\\x2eenv`, `\\\\\\x2eenv`) preserve backslash parity.
        b'"' | b'\'' | b'`' => {
            out.push('\\');
            out.push(char::from(next));
            return (i + 2, false);
        }
        b'\\' => {
            out.push_str("\\\\");
            return (i + 2, false);
        }
        b'u' | b'x' if braced => {
            if let Some((chars, end)) = parse_braced_hex_chars(s, i + 3) {
                out.push_str(&chars);
                return (end, true);
            }
        }
        b'o' if braced => {
            if let Some((ch, end)) = parse_braced_octal_char(s, i + 3) {
                out.push(ch);
                return (end, true);
            }
        }
        b'N' if braced => {
            if let Some((ch, end)) = parse_named_unicode(s, i + 3) {
                out.push(ch);
                return (end, true);
            }
        }
        b'U' | b'u' => {
            let len = if next == b'U' { 8 } else { 4 };
            if let Some(ch) = parse_fixed_hex_char(s, i + 2, len) {
                out.push(ch);
                return (i + 2 + len, true);
            }
        }
        b'x' => {
            if let Some((ch, end)) = parse_hex_byte_char(s, i + 2) {
                out.push(ch);
                return (end, true);
            }
        }
        b'0'..=b'7' => {
            let (ch, end) = parse_octal_byte_char(bytes, i + 1);
            out.push(ch);
            return (end, true);
        }
        _ => {}
    }
    let decoded = match next {
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'f' => '\x0c',
        b'b' => '\x08',
        0x20..=0x7E => char::from(next),
        _ => {
            let ch = s[i + 1..].chars().next().unwrap_or('\0');
            out.push('\\');
            out.push(ch);
            return (i + 1 + ch.len_utf8(), false);
        }
    };
    out.push(decoded);
    (i + 2, true)
}

fn decode_escapes_into(s: &str, out: &mut String) -> bool {
    let bytes = s.as_bytes();
    let (mut changed, mut i) = (false, 0usize);
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            let ch = s[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let (next_i, step_changed) = decode_escape_at(s, i, out);
        changed |= step_changed;
        i = next_i;
    }
    changed
}

/// Decodes language-level string escapes in a single pass, preserving `\\` parity.
pub(crate) fn decode_script_escapes(code: &str) -> Cow<'_, str> {
    if !code.contains('\\') {
        return Cow::Borrowed(code);
    }
    let mut out = String::with_capacity(code.len());
    if decode_escapes_into(code, &mut out) {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(code)
    }
}

fn py_str_prefix(bytes: &[u8], i: usize) -> Option<(usize, bool, bool)> {
    if matches!(bytes[i], b'\'' | b'"') {
        return Some((i, false, false));
    }
    if i > 0
        && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] >= 0x80)
    {
        return None;
    }
    let c0 = bytes[i].to_ascii_lowercase();
    if matches!(bytes.get(i + 1), Some(b'\'' | b'"'))
        && matches!(c0, b'r' | b'b' | b'u' | b'f' | b't')
    {
        return Some((i + 1, c0 == b'r', matches!(c0, b'f' | b't')));
    }
    if let Some(&b1) = bytes.get(i + 1)
        && matches!(bytes.get(i + 2), Some(b'\'' | b'"'))
    {
        let c1 = b1.to_ascii_lowercase();
        if matches!(
            (c0, c1),
            (b'r', b'b' | b'f' | b't') | (b'b' | b'f' | b't', b'r')
        ) {
            return Some((
                i + 2,
                true,
                matches!(c0, b'f' | b't') || matches!(c1, b'f' | b't'),
            ));
        }
    }
    None
}

fn scan_py_fmt_brace(bytes: &[u8], start: usize, triple: bool) -> Option<usize> {
    if bytes.get(start + 1) == Some(&b'{') {
        return Some(start + 2);
    }
    let mut k = start + 1;
    while k < bytes.len() && bytes[k] != b'}' {
        let fb = bytes[k];
        if matches!(fb, b'\'' | b'"' | b'\\' | b'#' | b'{')
            || (!triple && matches!(fb, b'\n' | b'\r'))
        {
            return None;
        }
        k += 1;
    }
    (bytes.get(k) == Some(&b'}')).then_some(k + 1)
}

fn scan_py_string(
    bytes: &[u8],
    body_start: usize,
    q: u8,
    triple: bool,
    is_fmt: bool,
) -> Option<(usize, usize)> {
    let mut k = body_start;
    while k < bytes.len() {
        let b = bytes[k];
        if is_fmt && b == b'{' {
            k = scan_py_fmt_brace(bytes, k, triple)?;
            continue;
        }
        if b == b'\\' {
            let &next = bytes.get(k + 1)?;
            k += match next {
                b'\r' if bytes.get(k + 2) == Some(&b'\n') => 3,
                b'\\' | b'\n' | b'\r' => 2,
                c if c == q => 2,
                _ => 1,
            };
            continue;
        }
        if !triple && matches!(b, b'\n' | b'\r') {
            return None;
        }
        if b == q && !triple {
            return Some((k, k + 1));
        }
        if b == q && bytes.get(k + 1) == Some(&q) && bytes.get(k + 2) == Some(&q) {
            return Some((k, k + 3));
        }
        k += 1;
    }
    None
}

fn decode_python_escapes(code: &str) -> Cow<'_, str> {
    if !code.contains('\\') {
        return Cow::Borrowed(code);
    }
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let (mut changed, mut i) = (false, 0usize);
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let mut end = i;
            while end < bytes.len() && !matches!(bytes[end], b'\n' | b'\r') {
                end += 1;
            }
            out.push_str(&code[i..end]);
            i = end;
            continue;
        }
        if let Some((quote_pos, is_raw, is_fmt)) = py_str_prefix(bytes, i) {
            let q = bytes[quote_pos];
            let triple =
                bytes.get(quote_pos + 1) == Some(&q) && bytes.get(quote_pos + 2) == Some(&q);
            let body_start = quote_pos + if triple { 3 } else { 1 };
            let Some((close_start, end_pos)) = scan_py_string(bytes, body_start, q, triple, is_fmt)
            else {
                changed |= decode_escapes_into(&code[i..], &mut out);
                break;
            };
            if is_raw {
                out.push_str(&code[i..end_pos]);
            } else {
                out.push_str(&code[i..body_start]);
                changed |= decode_escapes_into(&code[body_start..close_start], &mut out);
                out.push_str(&code[close_start..end_pos]);
            }
            i = end_pos;
            continue;
        }
        if bytes[i] == b'\\' {
            let (next_i, step_changed) = decode_escape_at(code, i, &mut out);
            changed |= step_changed;
            i = next_i;
            continue;
        }
        let ch = code[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(code)
    }
}

/// Decodes language-level string escapes in a single pass, preserving Python raw strings
/// and `#` line comments while failing closed on unclosed strings or complex interpolations.
pub(crate) fn decode_script_escapes_for_bin<'a>(bin: &str, code: &'a str) -> Cow<'a, str> {
    if matches!(bin, "python" | "python3") {
        decode_python_escapes(code)
    } else {
        decode_script_escapes(code)
    }
}
