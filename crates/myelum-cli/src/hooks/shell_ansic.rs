//! Shared Bash ANSI-C (`$'...'`) escape decoder used by both `hooks::shell_quotes`
//! (main lexer) and `hooks::shell_braces` (brace-alternative reconstruction).

fn set_err(err: &mut Option<&'static str>, reason: &'static str) {
    if err.is_none() {
        *err = Some(reason);
    }
}

/// Decode a Bash ANSI-C (`$'...'`) quote starting at `start` (`$` index), appending
/// decoded UTF-8 text to `out` and returning `(next_index, first_error)`.
pub(crate) fn decode_ansic_quote(
    cmd: &str,
    start: usize,
    out: &mut String,
) -> (usize, Option<&'static str>) {
    let bytes = cmd.as_bytes();
    let mut i = start + 2;
    let mut raw: Vec<u8> = Vec::new();
    let mut err: Option<&'static str> = None;
    while i < bytes.len() && bytes[i] != b'\'' {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                set_err(&mut err, "truncated ANSI-C escape");
                i += 1;
                break;
            }
            i = decode_ansic_escape(cmd, bytes, i, &mut raw, &mut err);
        } else {
            let ch = cmd[i..].chars().next().unwrap_or(' ');
            let mut tmp = [0u8; 4];
            raw.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
            i += ch.len_utf8();
        }
    }
    if let Ok(decoded) = std::str::from_utf8(&raw) {
        out.push_str(decoded);
    } else {
        set_err(&mut err, "non-UTF-8 bytes in ANSI-C quote");
        out.push_str(&String::from_utf8_lossy(&raw));
    }
    if i >= bytes.len() {
        set_err(&mut err, "unclosed ANSI-C quote");
        return (i, err);
    }
    (i + 1, err)
}

fn decode_ansic_escape(
    cmd: &str,
    bytes: &[u8],
    i: usize,
    raw: &mut Vec<u8>,
    err: &mut Option<&'static str>,
) -> usize {
    match bytes[i + 1] {
        b'a' => push_byte(raw, 0x07, i + 2),
        b'b' => push_byte(raw, 0x08, i + 2),
        b'e' | b'E' => push_byte(raw, 0x1b, i + 2),
        b'f' => push_byte(raw, 0x0c, i + 2),
        b'n' => push_byte(raw, b'\n', i + 2),
        b'r' => push_byte(raw, b'\r', i + 2),
        b't' => push_byte(raw, b'\t', i + 2),
        b'v' => push_byte(raw, 0x0b, i + 2),
        b'\\' => push_byte(raw, b'\\', i + 2),
        b'\'' => push_byte(raw, b'\'', i + 2),
        b'"' => push_byte(raw, b'"', i + 2),
        b'?' => push_byte(raw, b'?', i + 2),
        b'x' => decode_hex_byte(bytes, i + 2, raw, err),
        b'0'..=b'7' => decode_octal_byte(bytes, i + 1, raw, err),
        b'u' => decode_unicode_escape(bytes, i + 2, 4, raw, err),
        b'U' => decode_unicode_escape(bytes, i + 2, 8, raw, err),
        b'c' => decode_ctrl_escape(cmd, bytes, i + 2, raw, err),
        _ => {
            set_err(err, "unsupported ANSI-C escape");
            let step = cmd[i + 1..].chars().next().map_or(1, char::len_utf8);
            i + 1 + step
        }
    }
}

fn push_byte(raw: &mut Vec<u8>, b: u8, next: usize) -> usize {
    raw.push(b);
    next
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a') + 10),
        b'A'..=b'F' => Some(u32::from(b - b'A') + 10),
        _ => None,
    }
}

fn decode_hex_byte(
    bytes: &[u8],
    start: usize,
    raw: &mut Vec<u8>,
    err: &mut Option<&'static str>,
) -> usize {
    let mut val = 0u32;
    let mut count = 0usize;
    let mut j = start;
    while count < 2
        && j < bytes.len()
        && let Some(d) = hex_val(bytes[j])
    {
        val = (val << 4) | d;
        j += 1;
        count += 1;
    }
    if count == 0 {
        set_err(err, "invalid ANSI-C \\x escape");
        return start;
    }
    if val == 0 {
        set_err(err, "NUL byte in ANSI-C quote");
        return j;
    }
    raw.push(val as u8);
    j
}

fn decode_octal_byte(
    bytes: &[u8],
    start: usize,
    raw: &mut Vec<u8>,
    err: &mut Option<&'static str>,
) -> usize {
    let mut val = 0u32;
    let mut count = 0usize;
    let mut j = start;
    while count < 3 && j < bytes.len() && matches!(bytes[j], b'0'..=b'7') {
        val = (val << 3) | u32::from(bytes[j] - b'0');
        j += 1;
        count += 1;
    }
    if val == 0 {
        set_err(err, "NUL byte in ANSI-C quote");
        return j;
    }
    if val > 0xff {
        set_err(err, "out-of-range octal escape in ANSI-C quote");
        return j;
    }
    raw.push(val as u8);
    j
}

fn decode_unicode_escape(
    bytes: &[u8],
    start: usize,
    max_digits: usize,
    raw: &mut Vec<u8>,
    err: &mut Option<&'static str>,
) -> usize {
    let mut cp = 0u32;
    let mut count = 0usize;
    let mut j = start;
    while count < max_digits
        && j < bytes.len()
        && let Some(d) = hex_val(bytes[j])
    {
        cp = (cp << 4) | d;
        j += 1;
        count += 1;
    }
    if count == 0 {
        set_err(err, "invalid ANSI-C unicode escape");
        return start;
    }
    if cp == 0 {
        set_err(err, "NUL byte in ANSI-C quote");
        return j;
    }
    if let Some(ch) = char::from_u32(cp) {
        let mut tmp = [0u8; 4];
        raw.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
    } else {
        set_err(err, "invalid unicode scalar in ANSI-C quote");
    }
    j
}

fn decode_ctrl_escape(
    cmd: &str,
    bytes: &[u8],
    start: usize,
    raw: &mut Vec<u8>,
    err: &mut Option<&'static str>,
) -> usize {
    if start >= bytes.len() {
        set_err(err, "truncated ANSI-C \\c escape");
        return start;
    }
    match bytes[start] {
        b'?' => push_byte(raw, 0x7f, start + 1),
        c @ (b'A'..=b'Z' | b'a'..=b'z' | b'[' | b']' | b'^' | b'_') => {
            push_byte(raw, c.to_ascii_uppercase() ^ 0x40, start + 1)
        }
        b'@' => {
            set_err(err, "NUL byte in ANSI-C \\c@ escape");
            start + 1
        }
        b'\'' => {
            set_err(err, "unsupported ANSI-C \\c' escape");
            start
        }
        _ => {
            set_err(err, "unsupported ANSI-C \\c escape");
            let step = cmd[start..].chars().next().map_or(1, char::len_utf8);
            start + step
        }
    }
}
