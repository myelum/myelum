//! Warning-prefix checks and unified failure anchor classification.

use aho_corasick::{AhoCorasick, MatchKind};
use std::{ops::Range, sync::OnceLock};

static SUBSTRING_PREFILTER: OnceLock<AhoCorasick> = OnceLock::new();

const SUBSTRING_PREFILTER_PATTERNS: &[&str] = &[
    " FAILED [",
    "ERROR_SHARING_VIOLATION",
    "ERROR_ACCESS_DENIED",
    "STATUS_ACCESS_VIOLATION",
    "STATUS_STACK_OVERFLOW",
    "error LNK",
    "error C2",
    "os error ",
    "error TS",
    "undefined reference to ",
    "ld: error:",
    "Segmentation fault",
    "SIGSEGV",
    "SIGABRT",
    "SIGBUS",
    "SIGKILL",
    "SIGILL",
    "exit status",
    "exit code",
];

fn substring_prefilter() -> &'static AhoCorasick {
    SUBSTRING_PREFILTER.get_or_init(|| {
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .build(SUBSTRING_PREFILTER_PATTERNS)
            .expect("static anchor prefilter")
    })
}

pub(crate) fn chunk_has_anchor_substring(slice: &[u8]) -> bool {
    substring_prefilter().is_match(slice)
}

fn is_anchor_prefix_start(b: u8) -> bool {
    matches!(
        b,
        b'e' | b'#'
            | b':'
            | b'F'
            | b'T'
            | b'L'
            | b'('
            | b't'
            | b'S'
            | b'='
            | b'E'
            | b'U'
            | b'A'
            | b'R'
            | b'M'
            | b'I'
            | b'K'
            | b'V'
            | b'D'
            | b'f'
    )
}

pub(crate) const EXCEPTIONS: &[&str] = &[
    "AssertionError",
    "TypeError",
    "ReferenceError",
    "SyntaxError",
    "RangeError",
    "ModuleNotFoundError",
    "ImportError",
    "KeyError",
    "ValueError",
    "AttributeError",
    "RuntimeError",
];

/// Unified classification match carrying the exact byte span (in the trimmed line)
/// that triggered failure detection, plus any second required prefix/token span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnchorMatch {
    pub kind: &'static str,
    pub required_prefix: Option<Range<usize>>,
    pub span: Range<usize>,
    pub anchor_at_end: bool,
}

impl AnchorMatch {
    fn new(
        kind: &'static str,
        required_prefix: Option<Range<usize>>,
        span: Range<usize>,
        anchor_at_end: bool,
    ) -> Self {
        Self {
            kind,
            required_prefix,
            span,
            anchor_at_end,
        }
    }
    fn single(kind: &'static str, span: Range<usize>) -> Self {
        Self::new(kind, None, span, false)
    }
    fn two_part(kind: &'static str, req: Range<usize>, span: Range<usize>) -> Self {
        Self::new(kind, Some(req), span, false)
    }
    fn end_anchored(kind: &'static str, req: Range<usize>, span: Range<usize>) -> Self {
        Self::new(kind, Some(req), span, true)
    }
}

pub(crate) fn is_warning_start(line: &str) -> bool {
    is_warning_start_trimmed(line.trim())
}

fn is_warning_start_trimmed(t: &str) -> bool {
    t.starts_with("warning:")
        || t.starts_with("warning[")
        || t.starts_with("##[warning]")
        || t.starts_with("::warning")
}

/// Classify a cleaned line or open truncated head segment as a failure anchor.
/// When `is_segment_end` is `false`, end-anchored and right-boundary-sensitive matches
/// touching the truncation cut are deferred instead of accepted prematurely.
pub(crate) fn classify_anchor_bounded(line: &str, is_segment_end: bool) -> Option<&'static str> {
    classify_anchor_match_impl(line, None, is_segment_end, true).map(|m| m.kind)
}

/// Fast-path variant for pre-trimmed ASCII complete lines when the caller already ran
/// [`chunk_has_anchor_substring`] on the raw backing chunk.
pub(crate) fn classify_anchor_pretrimmed_fast(
    t_open: &str,
    t: &str,
    may_have_sub: bool,
) -> Option<&'static str> {
    classify_anchor_trimmed_impl(t_open, t, None, true, may_have_sub).map(|m| m.kind)
}

/// Single authoritative failure anchor classifier with explicit left/right boundary awareness.
/// When `line` has no leading whitespace and `left_prev` is non-whitespace, start-of-line prefix
/// rules are suppressed (e.g., `aerror:`, `foo/error:`, `aFAIL `, `aValueError:`); when
/// `left_prev` is ASCII alphanumeric, offset-0 signal tokens (e.g., `aSIGSEGV`) are also rejected.
/// All returned byte spans index into `line.trim()`.
pub(crate) fn classify_anchor_match_bounded(
    line: &str,
    left_prev: Option<char>,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
    classify_anchor_match_impl(line, left_prev, is_segment_end, true)
}

fn classify_anchor_match_impl(
    line: &str,
    left_prev: Option<char>,
    is_segment_end: bool,
    may_have_sub: bool,
) -> Option<AnchorMatch> {
    let t_open = line.trim_start();
    let t = t_open.trim_end();
    let boundary_prev = (t_open.len() == line.len()).then_some(left_prev).flatten();
    classify_anchor_trimmed_impl(t_open, t, boundary_prev, is_segment_end, may_have_sub)
}

fn classify_anchor_trimmed_impl(
    t_open: &str,
    t: &str,
    boundary_prev: Option<char>,
    is_segment_end: bool,
    may_have_sub: bool,
) -> Option<AnchorMatch> {
    let &first = t.as_bytes().first()?;
    if matches!(first, b'w' | b'#' | b':') && is_warning_start_trimmed(t) {
        return None;
    }
    let allow_prefix = boundary_prev.is_none_or(char::is_whitespace);
    let prefix_candidate = allow_prefix && is_anchor_prefix_start(first);
    let has_sub = may_have_sub && substring_prefilter().is_match(t_open);
    if !prefix_candidate && !has_sub {
        return None;
    }
    let open_left_alnum = boundary_prev.is_some_and(|c| c.is_ascii_alphanumeric());
    if prefix_candidate {
        if first == b'e'
            && let Some(m) = match_prefix_any(t, "cargo_error", &["error[", "error:"])
        {
            return Some(m);
        }
        if matches!(first, b'#' | b':')
            && let Some(m) = match_prefix_any(t, "gha_error", &["##[error]", "::error"])
        {
            return Some(m);
        }
        if let Some(m) = classify_test_prefix(first, t, t_open, is_segment_end) {
            return Some(m);
        }
    }
    if has_sub
        && let Some(cc) = t.find("::")
        && let Some(rel) = t[cc + 2..].find(" FAILED [")
    {
        let fl = cc + 2 + rel;
        return Some(AnchorMatch::two_part(
            "test_failure",
            cc..cc + 2,
            fl..fl + " FAILED [".len(),
        ));
    }
    if prefix_candidate
        && first == b't'
        && let Some(rest) = t.strip_prefix("thread '")
        && let Some(rel) = rest.find(" panicked at ")
    {
        let pos = "thread '".len() + rel;
        return Some(AnchorMatch::two_part(
            "rust_panic",
            0.."thread '".len(),
            pos..pos + " panicked at ".len(),
        ));
    }
    if has_sub {
        if let Some(span) = find_win_error_span(t, t_open, is_segment_end) {
            return Some(AnchorMatch::single("win_error", span));
        }
        if let Some(pos) = t.find("error TS") {
            return Some(AnchorMatch::single("ts_error", pos..pos + "error TS".len()));
        }
    }
    if prefix_candidate
        && matches!(
            first,
            b'T' | b'E' | b'U' | b'A' | b'R' | b'S' | b'M' | b'I' | b'K' | b'V'
        )
        && let Some(m) = classify_py_error(first, t)
    {
        return Some(m);
    }
    if has_sub && let Some(m) = classify_gha_exit_code(t_open, is_segment_end) {
        return Some(m);
    }
    classify_generic_failure(
        first,
        t,
        t_open,
        prefix_candidate,
        has_sub,
        open_left_alnum,
        is_segment_end,
    )
}

fn classify_gha_exit_code(t_open: &str, is_segment_end: bool) -> Option<AnchorMatch> {
    const PREFIX: &str = "Process completed with exit code ";
    let mut offset = 0;
    while let Some(rel) = t_open[offset..].find(PREFIX) {
        let pos = offset + rel;
        let prefix_end = pos + PREFIX.len();
        offset = prefix_end;
        let trimmed = t_open[prefix_end..].trim_start();
        if trimmed.is_empty() {
            return None;
        }
        let code_start = t_open.len() - trimmed.len();
        let bytes = trimmed.as_bytes();
        let sign_len = usize::from(matches!(bytes[0], b'-' | b'+'));
        let digits_len = bytes[sign_len..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            continue;
        }
        let digits = &trimmed[sign_len..sign_len + digits_len];
        if !digits.bytes().any(|b| b != b'0') {
            continue;
        }
        let after_digits = &trimmed[sign_len + digits_len..];
        let (dot_len, rest) = match after_digits.strip_prefix('.') {
            Some(r) => (1, r),
            None => (0, after_digits),
        };
        let boundary_ok = match rest.chars().next() {
            None => is_segment_end,
            Some(c) => c.is_whitespace(),
        };
        if !boundary_ok {
            continue;
        }
        let code_len = sign_len + digits_len + dot_len;
        return Some(AnchorMatch::two_part(
            "gha_error",
            pos..prefix_end,
            code_start..code_start + code_len,
        ));
    }
    None
}

fn match_prefix_any(t: &str, kind: &'static str, prefixes: &[&str]) -> Option<AnchorMatch> {
    prefixes
        .iter()
        .find(|p| t.starts_with(**p))
        .map(|p| AnchorMatch::single(kind, 0..p.len()))
}

fn match_two_part_count(
    t_open: &str,
    prefix: &str,
    kind: &'static str,
    keyword: &str,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
    let rest = t_open.strip_prefix(prefix)?;
    let span = find_positive_count_span(rest, keyword, is_segment_end)?;
    let p = prefix.len();
    Some(AnchorMatch::two_part(
        kind,
        0..p,
        p + span.start..p + span.end,
    ))
}

fn classify_test_prefix(
    first: u8,
    t: &str,
    t_open: &str,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
    match first {
        b'F' => match_prefix_any(t, "test_failure", &["FAIL [", "FAIL "]).or_else(|| {
            t.strip_prefix("FAILED ")
                .filter(|rest| !rest.trim_start().starts_with('['))
                .map(|_| AnchorMatch::single("test_failure", 0.."FAILED ".len()))
        }),
        b'T' => match_prefix_any(t, "test_failure", &["TIMEOUT ["]),
        b'L' => match_prefix_any(t, "test_failure", &["LEAK ["]),
        b'(' => match_prefix_any(t, "test_failure", &["(fail) "]),
        b't' => {
            if !t.starts_with("test ") {
                return None;
            }
            if let Some(m) = match_prefix_any(t, "test_failure", &["test result: FAILED"]) {
                return Some(m);
            }
            if is_segment_end
                && let Some(rest) = t.strip_prefix("test ")
                && let Some(rel) = rest.len().checked_sub(" ... FAILED".len())
                && rest.ends_with(" ... FAILED")
            {
                return Some(AnchorMatch::end_anchored(
                    "test_failure",
                    0.."test ".len(),
                    "test ".len() + rel..t.len(),
                ));
            }
            match_two_part_count(
                t_open,
                "test result:",
                "test_failure",
                "failed",
                is_segment_end,
            )
        }
        b'S' => match_two_part_count(
            t_open,
            "Summary [",
            "test_failure",
            "failed",
            is_segment_end,
        ),
        b'=' => match_two_part_count(t_open, "===", "test_failure", "failed", is_segment_end),
        _ => None,
    }
}

fn find_win_error_span(t: &str, t_open: &str, is_segment_end: bool) -> Option<Range<usize>> {
    const WIN_MARKERS: &[&str] = &[
        "ERROR_SHARING_VIOLATION",
        "ERROR_ACCESS_DENIED",
        "STATUS_ACCESS_VIOLATION",
        "STATUS_STACK_OVERFLOW",
        "exit code: 0xc000",
        "fatal error LNK",
        "error LNK",
        "error C2",
    ];
    for marker in WIN_MARKERS {
        if let Some(pos) = t.find(marker) {
            return Some(pos..pos + marker.len());
        }
    }
    find_nonzero_os_error_span(t_open, is_segment_end)
}

fn match_exc_colon(t: &str, exc: &str) -> Option<AnchorMatch> {
    (t.starts_with(exc) && t.as_bytes().get(exc.len()) == Some(&b':'))
        .then(|| AnchorMatch::single("py_error", 0..exc.len() + 1))
}

fn classify_py_error(first: u8, t: &str) -> Option<AnchorMatch> {
    match first {
        b'T' => {
            if t.starts_with("Traceback (most recent call last):") {
                return Some(AnchorMatch::single(
                    "py_error",
                    0.."Traceback (most recent call last):".len(),
                ));
            }
            match_exc_colon(t, "TypeError")
        }
        b'E' => t
            .starts_with("E       ")
            .then(|| AnchorMatch::single("py_error", 0.."E       ".len())),
        b'U' => t
            .starts_with("UnhandledPromiseRejection")
            .then(|| AnchorMatch::single("py_error", 0.."UnhandledPromiseRejection".len())),
        b'A' => {
            match_exc_colon(t, "AssertionError").or_else(|| match_exc_colon(t, "AttributeError"))
        }
        b'R' => match_exc_colon(t, "ReferenceError")
            .or_else(|| match_exc_colon(t, "RangeError"))
            .or_else(|| match_exc_colon(t, "RuntimeError")),
        b'S' => match_exc_colon(t, "SyntaxError"),
        b'M' => match_exc_colon(t, "ModuleNotFoundError"),
        b'I' => match_exc_colon(t, "ImportError"),
        b'K' => match_exc_colon(t, "KeyError"),
        b'V' => match_exc_colon(t, "ValueError"),
        _ => None,
    }
}

fn classify_generic_failure(
    first: u8,
    t: &str,
    t_open: &str,
    allow_prefix: bool,
    has_sub: bool,
    left_prev_alnum: bool,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
    if has_sub {
        for marker in [
            "undefined reference to ",
            "ld: error:",
            "Segmentation fault",
        ] {
            if let Some(pos) = t.find(marker) {
                return Some(AnchorMatch::single(
                    "generic_error",
                    pos..pos + marker.len(),
                ));
            }
        }
    }
    if allow_prefix
        && matches!(first, b'f' | b'D')
        && let Some(m) = match_prefix_any(t, "generic_error", &["fatal:", "Diff in "])
    {
        return Some(m);
    }
    if has_sub {
        if let Some(span) = find_signal_token_span(t_open, left_prev_alnum, is_segment_end) {
            return Some(AnchorMatch::single("generic_error", span));
        }
        if let Some(span) = find_nonzero_exit_status_span(t_open, is_segment_end) {
            return Some(AnchorMatch::single("generic_error", span));
        }
    }
    if allow_prefix && first == b'F' {
        return match_two_part_count(t_open, "Found ", "generic_error", "error", is_segment_end);
    }
    None
}

fn find_signal_token_span(
    t_open: &str,
    left_prev_alnum: bool,
    is_segment_end: bool,
) -> Option<Range<usize>> {
    for (start, end, tok) in ascii_alnum_spans(t_open) {
        if (start > 0 || !left_prev_alnum)
            && (is_segment_end || end < t_open.len())
            && matches!(tok, "SIGSEGV" | "SIGABRT" | "SIGBUS" | "SIGKILL" | "SIGILL")
        {
            return Some(start..end);
        }
    }
    None
}

fn has_valid_code_boundary(rest: &str, is_segment_end: bool) -> bool {
    let mut chars = rest.chars();
    match chars.next() {
        None => is_segment_end,
        Some('.') => chars.next().map_or(is_segment_end, |c| {
            c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';')
        }),
        Some(c) => c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';' | ':'),
    }
}

fn find_nonzero_exit_status_span(t_open: &str, is_segment_end: bool) -> Option<Range<usize>> {
    for prefix in ["exit status: ", "exit status ", "exit code: ", "exit code "] {
        let mut offset = 0;
        while let Some(rel) = t_open[offset..].find(prefix) {
            let pos = offset + rel;
            let code_start = pos + prefix.len();
            let after = &t_open[code_start..];
            let bytes = after.as_bytes();
            let sign_len = usize::from(bytes.first().is_some_and(|b| matches!(b, b'-' | b'+')));
            let digits_len = bytes[sign_len..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let digits = &after[sign_len..sign_len + digits_len];
            let rest = &after[sign_len + digits_len..];
            if digits_len > 0
                && digits.bytes().any(|b| b != b'0')
                && has_valid_code_boundary(rest, is_segment_end)
            {
                return Some(pos..code_start + sign_len + digits_len);
            }
            offset = code_start;
        }
    }
    None
}

fn find_nonzero_os_error_span(t_open: &str, is_segment_end: bool) -> Option<Range<usize>> {
    let prefix = "os error ";
    let mut offset = 0;
    while let Some(rel) = t_open[offset..].find(prefix) {
        let pos = offset + rel;
        let digits_start = pos + prefix.len();
        let digits_len = t_open[digits_start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let rest = &t_open[digits_start + digits_len..];
        if let Ok(code) = t_open[digits_start..digits_start + digits_len].parse::<u64>()
            && code != 0
            && has_valid_code_boundary(rest, is_segment_end)
        {
            return Some(pos..digits_start + digits_len);
        }
        offset = digits_start;
    }
    None
}

pub(crate) fn find_positive_count_span(
    line: &str,
    keyword: &str,
    is_segment_end: bool,
) -> Option<Range<usize>> {
    let mut prev: Option<(usize, usize, &str)> = None;
    for (start, end, tok) in ascii_alnum_spans(line) {
        let matches_kw = tok.eq_ignore_ascii_case(keyword)
            || (keyword == "error" && tok.eq_ignore_ascii_case("errors"));
        if matches_kw
            && (is_segment_end || end < line.len())
            && let Some((prev_start, _, prev_tok)) = prev
            && is_nonzero_ascii_digits(prev_tok)
        {
            return Some(prev_start..end);
        }
        prev = Some((start, end, tok));
    }
    None
}

fn is_nonzero_ascii_digits(tok: &str) -> bool {
    !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()) && tok.bytes().any(|b| b != b'0')
}

fn ascii_alnum_spans(line: &str) -> impl Iterator<Item = (usize, usize, &str)> {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    std::iter::from_fn(move || {
        while idx < bytes.len() && !bytes[idx].is_ascii_alphanumeric() {
            idx += 1;
        }
        if idx >= bytes.len() {
            return None;
        }
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphanumeric() {
            idx += 1;
        }
        Some((start, idx, &line[start..idx]))
    })
}

#[cfg(test)]
pub(crate) fn classify_anchor(line: &str) -> Option<&'static str> {
    classify_anchor_bounded(line, true)
}

#[cfg(test)]
pub(crate) fn classify_anchor_match(line: &str) -> Option<AnchorMatch> {
    classify_anchor_match_bounded(line, None, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warning_lines_are_not_classified_as_failure_anchors() {
        assert!(is_warning_start("warning: unused variable"));
        assert!(is_warning_start("  ##[warning]deprecated"));
        assert_eq!(classify_anchor("warning: unused variable"), None);
        assert_eq!(
            classify_anchor("error[E0308]: mismatched"),
            Some("cargo_error")
        );
    }

    #[test]
    fn two_part_rules_enforce_strict_ordering_and_positive_integer_counts() {
        for rejected in [
            " FAILED [100%] tests/a.py::case",
            "xxxx FAILED [100%] tests/a.py::case",
            "FAILED [100%]",
            "test ... FAILED",
            " panicked at src/lib.rs:1:1 thread 'worker'",
            "Summary [0 failed",
            "Summary [   failed",
            "Summary [1s] failed",
            "Summary [1s] 0 failed",
            "=== failed ===",
            "=== 0 failed ===",
            "test result: ok. 1 passed; 0 failed",
            "Found error in src/a.ts",
            "Found 0 errors in src/a.ts",
            " 1 failed Summary [",
        ] {
            assert_eq!(classify_anchor(rejected), None, "must reject {rejected:?}");
        }
        for (accepted, expected) in [
            ("tests/a.py::case FAILED [100%]", "test_failure"),
            (
                "FAILED [100%] tests/a.py::case FAILED [100%]",
                "test_failure",
            ),
            ("FAILED tests/a.py::case - AssertionError", "test_failure"),
            ("test foo ... FAILED", "test_failure"),
            ("thread 'worker' panicked at src/lib.rs:1:1", "rust_panic"),
            ("Summary [1s] 1 failed", "test_failure"),
            ("Summary [1s] 0 failed, 2 failed", "test_failure"),
            ("=== 1 failed in 0.1s ===", "test_failure"),
            (
                "test result: ok. 1 passed; 999999999999999999999999999 failed",
                "test_failure",
            ),
            ("Found 1 error in src/a.ts", "generic_error"),
            ("Found 2 errors in src/a.ts", "generic_error"),
        ] {
            let m = classify_anchor_match(accepted)
                .unwrap_or_else(|| panic!("must accept {accepted:?}"));
            assert_eq!(m.kind, expected, "{accepted:?}");
            if let Some(req) = m.required_prefix {
                assert!(
                    req.end <= m.span.start,
                    "prefix_end {} > suffix_start {} for {accepted:?}",
                    req.end,
                    m.span.start
                );
            }
        }
    }

    #[test]
    fn open_truncated_segments_defer_unconfirmed_right_boundary_matches() {
        for deferred in [
            "Summary [1 failed",
            "Found 1 error",
            "Found 1 errors",
            "test foo ... FAILED",
            "test foo ... FAILED   ",
            "prefix SIGSEGV",
            "prefix exit status: 1",
            "prefix exit status: 1.",
            "prefix os error 32",
            "prefix os error 32.",
            "Process completed with exit code 1",
            "Process completed with exit code 1.",
        ] {
            assert_eq!(
                classify_anchor_bounded(deferred, false),
                None,
                "must defer open boundary match for {deferred:?}"
            );
            assert!(
                classify_anchor_bounded(deferred, true).is_some(),
                "must accept complete match for {deferred:?}"
            );
        }
        for confirmed in [
            ("Summary [1 failed ", "test_failure"),
            ("Found 1 error ", "generic_error"),
            ("Found 1 errors,", "generic_error"),
            ("prefix SIGSEGV ", "generic_error"),
            ("prefix exit status: 1 ", "generic_error"),
            ("prefix exit status: 1. ", "generic_error"),
            ("prefix os error 32)", "win_error"),
            ("prefix os error 32. ", "win_error"),
            ("Process completed with exit code 1 ", "gha_error"),
            ("Process completed with exit code 1. ", "gha_error"),
        ] {
            assert_eq!(
                classify_anchor_bounded(confirmed.0, false),
                Some(confirmed.1),
                "must accept confirmed boundary match for {:?}",
                confirmed.0
            );
        }
        for sig in ["SIGSEGV ", "SIGABRT ", "SIGBUS ", "SIGKILL ", "SIGILL "] {
            assert_eq!(
                classify_anchor_match_bounded(sig, Some('a'), true),
                None,
                "alnum left context must reject {sig:?}"
            );
            assert_eq!(
                classify_anchor_match_bounded(&format!(" {sig}"), Some('a'), true).map(|m| m.kind),
                Some("generic_error"),
                "leading space breaks left alnum context for {sig:?}"
            );
            assert_eq!(
                classify_anchor_match_bounded(&format!("foo {sig}"), Some('a'), true)
                    .map(|m| m.kind),
                Some("generic_error"),
                "later token unaffected by left context for {sig:?}"
            );
        }
        for (sample, expected) in [
            ("error: issue", "cargo_error"),
            ("error[E0308]: bad", "cargo_error"),
            ("fatal: boom", "generic_error"),
            ("FAIL pkg", "test_failure"),
            ("FAILED pkg", "test_failure"),
            ("ValueError: bad", "py_error"),
            ("Traceback (most recent call last):", "py_error"),
            ("Summary [1 failed", "test_failure"),
            ("Found 1 error", "generic_error"),
            ("##[error]boom", "gha_error"),
        ] {
            for prev in ['a', '_', '/', '-', '.'] {
                assert_eq!(
                    classify_anchor_match_bounded(sample, Some(prev), true),
                    None,
                    "non-whitespace left context {prev:?} must reject {sample:?}"
                );
            }
            assert_eq!(
                classify_anchor_match_bounded(sample, Some(' '), true).map(|m| m.kind),
                Some(expected),
                "space left context must accept {sample:?}"
            );
        }
    }
}
