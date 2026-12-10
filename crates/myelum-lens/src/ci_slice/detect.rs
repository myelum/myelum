//! Warning-prefix checks and unified failure anchor classification.

use aho_corasick::{AhoCorasick, MatchKind};
use std::sync::OnceLock;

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
    let t_open = line.trim_start();
    let t = t_open.trim_end();
    classify_anchor_trimmed_impl(t_open, t, is_segment_end, true)
}

/// Fast-path variant for pre-trimmed ASCII complete lines when the caller already ran
/// [`chunk_has_anchor_substring`] on the raw backing chunk.
pub(crate) fn classify_anchor_pretrimmed_fast(
    t_open: &str,
    t: &str,
    may_have_sub: bool,
) -> Option<&'static str> {
    classify_anchor_trimmed_impl(t_open, t, true, may_have_sub)
}

fn classify_anchor_trimmed_impl(
    t_open: &str,
    t: &str,
    is_segment_end: bool,
    may_have_sub: bool,
) -> Option<&'static str> {
    let &first = t.as_bytes().first()?;
    if matches!(first, b'w' | b'#' | b':') && is_warning_start_trimmed(t) {
        return None;
    }
    let prefix_candidate = is_anchor_prefix_start(first);
    let has_sub = may_have_sub && substring_prefilter().is_match(t_open);
    if !prefix_candidate && !has_sub {
        return None;
    }
    if prefix_candidate {
        if first == b'e' && (t.starts_with("error[") || t.starts_with("error:")) {
            return Some("cargo_error");
        }
        if matches!(first, b'#' | b':') && (t.starts_with("##[error]") || t.starts_with("::error"))
        {
            return Some("gha_error");
        }
        if let Some(kind) = classify_test_prefix(first, t, t_open, is_segment_end) {
            return Some(kind);
        }
    }
    if has_sub
        && t.find("::")
            .is_some_and(|cc| t[cc + 2..].contains(" FAILED ["))
    {
        return Some("test_failure");
    }
    if prefix_candidate
        && first == b't'
        && t.strip_prefix("thread '")
            .is_some_and(|rest| rest.contains(" panicked at "))
    {
        return Some("rust_panic");
    }
    if has_sub {
        if has_win_error(t, t_open, is_segment_end) {
            return Some("win_error");
        }
        if t.contains("error TS") {
            return Some("ts_error");
        }
    }
    if prefix_candidate
        && matches!(
            first,
            b'T' | b'E' | b'U' | b'A' | b'R' | b'S' | b'M' | b'I' | b'K' | b'V'
        )
        && is_py_error(first, t)
    {
        return Some("py_error");
    }
    if has_sub && is_gha_exit_code(t_open, is_segment_end) {
        return Some("gha_error");
    }
    classify_generic_failure(first, t, t_open, prefix_candidate, has_sub, is_segment_end)
}

fn is_gha_exit_code(t_open: &str, is_segment_end: bool) -> bool {
    const PREFIX: &str = "Process completed with exit code ";
    let mut offset = 0;
    while let Some(rel) = t_open[offset..].find(PREFIX) {
        let prefix_end = offset + rel + PREFIX.len();
        offset = prefix_end;
        let trimmed = t_open[prefix_end..].trim_start();
        if trimmed.is_empty() {
            return false;
        }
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
        let rest = after_digits.strip_prefix('.').unwrap_or(after_digits);
        let boundary_ok = match rest.chars().next() {
            None => is_segment_end,
            Some(c) => c.is_whitespace(),
        };
        if boundary_ok {
            return true;
        }
    }
    false
}

fn classify_test_prefix(
    first: u8,
    t: &str,
    t_open: &str,
    is_segment_end: bool,
) -> Option<&'static str> {
    let matched = match first {
        b'F' => {
            t.starts_with("FAIL [")
                || t.starts_with("FAIL ")
                || t.strip_prefix("FAILED ")
                    .is_some_and(|rest| !rest.trim_start().starts_with('['))
        }
        b'T' => t.starts_with("TIMEOUT ["),
        b'L' => t.starts_with("LEAK ["),
        b'(' => t.starts_with("(fail) "),
        b't' => {
            t.starts_with("test ")
                && (t.starts_with("test result: FAILED")
                    || (is_segment_end
                        && t.strip_prefix("test ")
                            .is_some_and(|rest| rest.ends_with(" ... FAILED")))
                    || t_open
                        .strip_prefix("test result:")
                        .is_some_and(|rest| has_positive_count(rest, "failed", is_segment_end)))
        }
        b'S' => t_open
            .strip_prefix("Summary [")
            .is_some_and(|rest| has_positive_count(rest, "failed", is_segment_end)),
        b'=' => t_open
            .strip_prefix("===")
            .is_some_and(|rest| has_positive_count(rest, "failed", is_segment_end)),
        _ => false,
    };
    matched.then_some("test_failure")
}

fn has_win_error(t: &str, t_open: &str, is_segment_end: bool) -> bool {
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
    WIN_MARKERS.iter().any(|marker| t.contains(marker))
        || has_nonzero_os_error(t_open, is_segment_end)
}

fn is_exc_colon(t: &str, exc: &str) -> bool {
    t.starts_with(exc) && t.as_bytes().get(exc.len()) == Some(&b':')
}

fn is_py_error(first: u8, t: &str) -> bool {
    match first {
        b'T' => t.starts_with("Traceback (most recent call last):") || is_exc_colon(t, "TypeError"),
        b'E' => t.starts_with("E       "),
        b'U' => t.starts_with("UnhandledPromiseRejection"),
        b'A' => is_exc_colon(t, "AssertionError") || is_exc_colon(t, "AttributeError"),
        b'R' => {
            is_exc_colon(t, "ReferenceError")
                || is_exc_colon(t, "RangeError")
                || is_exc_colon(t, "RuntimeError")
        }
        b'S' => is_exc_colon(t, "SyntaxError"),
        b'M' => is_exc_colon(t, "ModuleNotFoundError"),
        b'I' => is_exc_colon(t, "ImportError"),
        b'K' => is_exc_colon(t, "KeyError"),
        b'V' => is_exc_colon(t, "ValueError"),
        _ => false,
    }
}

fn classify_generic_failure(
    first: u8,
    t: &str,
    t_open: &str,
    allow_prefix: bool,
    has_sub: bool,
    is_segment_end: bool,
) -> Option<&'static str> {
    if has_sub
        && [
            "undefined reference to ",
            "ld: error:",
            "Segmentation fault",
        ]
        .iter()
        .any(|marker| t.contains(marker))
    {
        return Some("generic_error");
    }
    if allow_prefix
        && matches!(first, b'f' | b'D')
        && (t.starts_with("fatal:") || t.starts_with("Diff in "))
    {
        return Some("generic_error");
    }
    if has_sub
        && (has_signal_token(t_open, is_segment_end)
            || has_nonzero_exit_status(t_open, is_segment_end))
    {
        return Some("generic_error");
    }
    if allow_prefix
        && first == b'F'
        && t_open
            .strip_prefix("Found ")
            .is_some_and(|rest| has_positive_count(rest, "error", is_segment_end))
    {
        return Some("generic_error");
    }
    None
}

fn has_signal_token(t_open: &str, is_segment_end: bool) -> bool {
    ascii_alnum_spans(t_open).any(|(_, end, tok)| {
        (is_segment_end || end < t_open.len())
            && matches!(tok, "SIGSEGV" | "SIGABRT" | "SIGBUS" | "SIGKILL" | "SIGILL")
    })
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

fn has_nonzero_exit_status(t_open: &str, is_segment_end: bool) -> bool {
    for prefix in ["exit status: ", "exit status ", "exit code: ", "exit code "] {
        let mut offset = 0;
        while let Some(rel) = t_open[offset..].find(prefix) {
            let code_start = offset + rel + prefix.len();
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
                return true;
            }
            offset = code_start;
        }
    }
    false
}

fn has_nonzero_os_error(t_open: &str, is_segment_end: bool) -> bool {
    let prefix = "os error ";
    let mut offset = 0;
    while let Some(rel) = t_open[offset..].find(prefix) {
        let digits_start = offset + rel + prefix.len();
        let digits_len = t_open[digits_start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let rest = &t_open[digits_start + digits_len..];
        if let Ok(code) = t_open[digits_start..digits_start + digits_len].parse::<u64>()
            && code != 0
            && has_valid_code_boundary(rest, is_segment_end)
        {
            return true;
        }
        offset = digits_start;
    }
    false
}

fn has_positive_count(line: &str, keyword: &str, is_segment_end: bool) -> bool {
    let mut prev: Option<&str> = None;
    for (_, end, tok) in ascii_alnum_spans(line) {
        let matches_kw = tok.eq_ignore_ascii_case(keyword)
            || (keyword == "error" && tok.eq_ignore_ascii_case("errors"));
        if matches_kw
            && (is_segment_end || end < line.len())
            && prev.is_some_and(is_nonzero_ascii_digits)
        {
            return true;
        }
        prev = Some(tok);
    }
    false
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
mod tests {
    use super::*;

    fn classify_anchor(line: &str) -> Option<&'static str> {
        classify_anchor_bounded(line, true)
    }

    #[test]
    fn warning_lines_are_not_classified_as_failure_anchors() {
        assert!(is_warning_start_trimmed("warning: unused variable".trim()));
        assert!(is_warning_start_trimmed("  ##[warning]deprecated".trim()));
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
            assert_eq!(
                classify_anchor(accepted),
                Some(expected),
                "must accept {accepted:?}"
            );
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
    }
}
