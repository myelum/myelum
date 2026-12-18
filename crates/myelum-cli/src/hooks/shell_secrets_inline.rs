//! Fail-closed secret-mention scanner and simple-read `.env.{example,sample,template}`
//! allowlist for inline interpreter scripts (`python`/`python3 -c`, `node`/`perl`/`ruby -e`).
//!
//! Screens literal secret mentions plus line continuations and language-level string escapes
//! (`\056`, `\x2e`, `\u002e`, `\u{...}`, `\U...`, `\o{...}`, `\N{...}`), preserving Python
//! raw strings and `#` line comments (failing closed on unclosed literals or complex
//! interpolations). Intentionally does NOT attempt multi-language
//! expression/concatenation/interpolation/regex/ASI parsing (runtime-obfuscated filenames
//! belong to OS sandboxing). Any inline script mentioning `.env` that uses syntax outside
//! the strict simple-read allowlist fails closed (DENY).

use std::borrow::Cow;

use crate::hooks::shell_secrets_escape::{decode_script_escapes_for_bin, strip_odd_continuations};

const DIRECT_READ_CALLEES: &[&str] = &["open", "readFileSync", "readFile", "file_get_contents"];

const FORBIDDEN_IDENTS: &str = "def lambda function sub class alias define_method eval exec \
compile import from as del delete undef with local my our use getattr setattr delattr hasattr \
globals locals vars dir type super str repr ascii format name builtins Reflect Object Proxy \
Function globalThis window global process constructor prototype defineProperty assign \
setPrototypeOf q qq qw qx tr";

fn is_forbidden_ident(ident: &str) -> bool {
    ident.starts_with("__")
        || FORBIDDEN_IDENTS
            .split_ascii_whitespace()
            .any(|w| w == ident)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_forbidden_inline_byte(b: u8) -> bool {
    !(b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n'))
        || b"\\=+*%[]{}$#?:!~^&|<>@".contains(&b)
}

fn mask_simple_quote(bytes: &[u8], start: usize, q: u8, masked: &mut Vec<u8>) -> Option<usize> {
    if bytes.get(start + 1) == Some(&q) && bytes.get(start + 2) == Some(&q) {
        return None;
    }
    masked.push(q);
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != q {
        if bytes[i] == b'\n' || is_forbidden_inline_byte(bytes[i]) {
            return None;
        }
        masked.push(b' ');
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    masked.push(q);
    let next = i + 1;
    // Reject direct method calls on string literals (e.g. `"x.env".lstrip("x")`).
    let mut peek = next;
    while peek < bytes.len() && matches!(bytes[peek], b' ' | b'\t') {
        peek += 1;
    }
    if bytes.get(peek) == Some(&b'.') {
        return None;
    }
    Some(next)
}

/// Validates that `code` belongs to the strict ASCII simple-read subset and masks quoted
/// string interiors with spaces. Returns `None` (fail closed) on any disallowed character,
/// `/` outside quotes, triple quote, multiline quote, or unclosed quote.
fn validate_and_mask_simple_inline(code: &str) -> Option<String> {
    let bytes = code.as_bytes();
    let mut masked = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if is_forbidden_inline_byte(b) {
            return None;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            i = mask_simple_quote(bytes, i, b, &mut masked)?;
            continue;
        }
        if b == b'/' {
            return None;
        }
        masked.push(b);
        i += 1;
    }
    String::from_utf8(masked).ok()
}

fn is_direct_literal_arg_start(bytes: &[u8], lparen: usize, allow_perl_handle: bool) -> bool {
    let mut k = lparen + 1;
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t' | b'\n') {
        k += 1;
    }
    if bytes
        .get(k)
        .is_some_and(|&b| matches!(b, b'\'' | b'"' | b'`'))
    {
        return true;
    }
    // Optional 1-2 char Python non-format string prefix (`r`, `b`, `u`, etc.) before quote.
    let mut p = k;
    while p < bytes.len()
        && p - k < 2
        && matches!(bytes[p], b'r' | b'R' | b'b' | b'B' | b'u' | b'U')
    {
        p += 1;
    }
    if p > k && bytes.get(p).is_some_and(|&b| matches!(b, b'\'' | b'"')) {
        return true;
    }
    if !allow_perl_handle
        || !bytes
            .get(k)
            .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
    {
        return false;
    }
    while k < bytes.len() && is_ident_byte(bytes[k]) {
        k += 1;
    }
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
        k += 1;
    }
    if bytes.get(k) != Some(&b',') {
        return false;
    }
    k += 1;
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
        k += 1;
    }
    bytes.get(k).is_some_and(|&b| matches!(b, b'\'' | b'"'))
}

fn is_simple_safe_inline_script(code: &str) -> bool {
    let Some(masked) = validate_and_mask_simple_inline(code) else {
        return false;
    };
    let bytes = masked.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let ident = &masked[start..i];
        if is_forbidden_ident(ident) {
            return false;
        }
        if DIRECT_READ_CALLEES.contains(&ident) {
            let mut k = i;
            while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                k += 1;
            }
            if bytes.get(k) != Some(&b'(')
                || !is_direct_literal_arg_start(bytes, k, ident == "open")
            {
                return false;
            }
        }
    }
    true
}

fn callee_before_paren(bytes: &[u8], paren_pos: usize) -> Option<&str> {
    let mut end = paren_pos;
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    (start < end)
        .then(|| std::str::from_utf8(&bytes[start..end]).ok())
        .flatten()
}

fn is_perl_open_before_comma(bytes: &[u8], comma_pos: usize) -> bool {
    let mut j = comma_pos;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    let handle_end = j;
    while j > 0 && is_ident_byte(bytes[j - 1]) {
        j -= 1;
    }
    if j == handle_end {
        return false;
    }
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    j > 0 && bytes[j - 1] == b'(' && callee_before_paren(bytes, j - 1) == Some("open")
}

fn is_direct_read_call_before(bytes: &[u8], open_q: usize) -> bool {
    let (mut k, mut pfx) = (open_q, 0usize);
    while k > 0 && pfx < 2 && matches!(bytes[k - 1], b'r' | b'R' | b'b' | b'B' | b'u' | b'U') {
        k -= 1;
        pfx += 1;
    }
    if pfx > 0 && k > 0 && is_ident_byte(bytes[k - 1]) {
        return false;
    }
    while k > 0 && matches!(bytes[k - 1], b' ' | b'\t' | b'\n') {
        k -= 1;
    }
    if k == 0 {
        return false;
    }
    match bytes[k - 1] {
        b'(' => callee_before_paren(bytes, k - 1)
            .is_some_and(|name| DIRECT_READ_CALLEES.contains(&name)),
        b',' => is_perl_open_before_comma(bytes, k - 1),
        _ => false,
    }
}

fn is_unwrapped_safe_dotenv_arg(bytes: &[u8], idx: usize, after: &str) -> bool {
    let mut k = idx;
    let open_q = loop {
        if k == 0 {
            return false;
        }
        let b = bytes[k - 1];
        if matches!(b, b'"' | b'\'' | b'`') {
            if k < idx && bytes[idx - 1] != b'/' {
                return false;
            }
            break (k - 1, b);
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')) {
            return false;
        }
        k -= 1;
    };
    if !is_direct_read_call_before(bytes, open_q.0) {
        return false;
    }
    [".example", ".sample", ".template"]
        .into_iter()
        .any(|safe| {
            after
                .strip_prefix(safe)
                .and_then(|rest| rest.as_bytes().strip_prefix(&[open_q.1]))
                .is_some_and(|tail| {
                    let mut m = 0usize;
                    while m < tail.len() && matches!(tail[m], b' ' | b'\t' | b'\n') {
                        m += 1;
                    }
                    matches!(tail.get(m), Some(b')' | b','))
                })
        })
}

fn step_quote_scan(bytes: &[u8], i: usize, in_q: &mut Option<(u8, bool)>) -> usize {
    match *in_q {
        Some((q, triple)) => {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                return i + 2;
            }
            if triple
                && i + 2 < bytes.len()
                && bytes[i] == q
                && bytes[i + 1] == q
                && bytes[i + 2] == q
            {
                *in_q = None;
                return i + 3;
            }
            if !triple && bytes[i] == q {
                *in_q = None;
            }
            i + 1
        }
        None => {
            let b = bytes[i];
            if matches!(b, b'\'' | b'"' | b'`') {
                let triple =
                    b != b'`' && bytes.get(i + 1) == Some(&b) && bytes.get(i + 2) == Some(&b);
                *in_q = Some((b, triple));
                return i + if triple { 3 } else { 1 };
            }
            i + 1
        }
    }
}

/// Returns `true` if `target` lies inside a quoted string literal or if quotes are imbalanced.
fn idx_in_or_ambiguous_quote(bytes: &[u8], target: usize) -> bool {
    let mut k = target;
    while k > 0
        && (bytes[k - 1].is_ascii_alphanumeric()
            || matches!(bytes[k - 1], b'.' | b'_' | b'-' | b'/'))
    {
        k -= 1;
    }
    if k > 0 && matches!(bytes[k - 1], b'\'' | b'"' | b'`') {
        return true;
    }
    let (mut i, mut in_q, mut quoted) = (0usize, None, false);
    while i < bytes.len() {
        let next = step_quote_scan(bytes, i, &mut in_q);
        if i <= target && target < next && in_q.is_some() {
            quoted = true;
        }
        i = next;
    }
    quoted || in_q.is_some()
}

fn has_secret_mention(code: &str) -> bool {
    if code.contains("auth.json") {
        return true;
    }
    let bytes = code.as_bytes();
    let mut pos = 0usize;
    let mut simple_ok: Option<bool> = None;
    while let Some(rel) = code[pos..].find(".env") {
        let idx = pos + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after = &code[idx + 4..];
        let boundary_after = after.is_empty()
            || after.starts_with(['\u{2028}', '\u{2029}'])
            || b"\"'` \t\n\r/),;.\\${}%]>".contains(&after.as_bytes()[0]);
        let simple = *simple_ok.get_or_insert_with(|| is_simple_safe_inline_script(code));
        if before_ok && boundary_after {
            if !(simple && is_unwrapped_safe_dotenv_arg(bytes, idx, after)) {
                return true;
            }
        } else if !simple && idx_in_or_ambiguous_quote(bytes, idx) {
            return true;
        }
        pos = idx + 4;
    }
    false
}

pub(crate) fn mentions_secret_inline(bin: &str, code: &str) -> bool {
    if has_secret_mention(code) {
        return true;
    }
    let decoded_raw = decode_script_escapes_for_bin(bin, code);
    if matches!(decoded_raw, Cow::Owned(_)) {
        if has_secret_mention(&decoded_raw) {
            return true;
        }
        let stripped_decoded = strip_odd_continuations(&decoded_raw);
        if matches!(stripped_decoded, Cow::Owned(_)) && has_secret_mention(&stripped_decoded) {
            return true;
        }
    }
    let stripped = strip_odd_continuations(code);
    if matches!(stripped, Cow::Owned(_)) {
        if has_secret_mention(&stripped) {
            return true;
        }
        let decoded = decode_script_escapes_for_bin(bin, &stripped);
        if matches!(decoded, Cow::Owned(_)) && has_secret_mention(&decoded) {
            return true;
        }
    }
    false
}
