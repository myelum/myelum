//! Makes stored text safe to print as Markdown: image syntax and raw HTML get a backslash, so a
//! renderer fetches and runs nothing. All other printable text stays as it was.

/// Returns `markdown` with a backslash before each `![` and each `<` that could open raw HTML.
///
/// Code spans and autolinks stay as they are. Code spans are trusted only when every renderer must
/// end each of them where it seems to end: a table, an unmatched backtick or a link destination
/// that could hold one means escaping inside all of them. Terminal control characters (such as ESC,
/// BEL, NUL, DEL, and C1 CSI) are stripped from all text even when neither `!` nor `<` is present;
/// text that can hold either active construct also drops CR so no renderer can join split markers.
#[must_use]
pub fn neutralise_active_markdown(markdown: &str) -> String {
    if !markdown.contains(['!', '<']) {
        if !markdown.chars().any(is_terminal_control) {
            return markdown.to_owned();
        }
        return markdown
            .chars()
            .filter(|&c| !is_terminal_control(c))
            .collect();
    }
    let chars: Vec<char> = markdown
        .chars()
        .filter(|&c| !is_active_stripped_control(c))
        .collect();
    let mut escapes = active_positions(&chars).into_iter().peekable();
    let mut out = String::with_capacity(chars.len());
    for (i, c) in chars.into_iter().enumerate() {
        if escapes.next_if_eq(&i).is_some() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn is_terminal_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\n' | '\r' | '\t')
}

fn is_active_stripped_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\n' | '\t')
}

/// The ascending indexes of the `!` and `<` that need a backslash.
fn active_positions(chars: &[char]) -> Vec<usize> {
    let tabled = chars.split(|&c| c == '\n').any(is_table_rule);
    let (found, spans_held) = scan(chars, !tabled);
    if spans_held {
        return found;
    }
    // One doubtful backtick spoils them all: some parsers then misread earlier spans too.
    scan(chars, false).0
}

/// One pass that skips code spans while `spans_hold`; also returns whether it still held at the end.
fn scan(chars: &[char], mut spans_hold: bool) -> (Vec<usize>, bool) {
    let mut found = Vec::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let next = chars.get(i + 1).copied();
        let mut step = 1;
        match c {
            '\\' if next.is_some_and(|n| n.is_ascii_punctuation()) => step = 2,
            '`' => {
                let run = backtick_run(&chars[i..]);
                let span = spans_hold.then(|| span_len(&chars[i..], run)).flatten();
                spans_hold = span.is_some();
                step = span.unwrap_or(run);
            }
            ']' if next == Some('(') => spans_hold &= closes_plainly(&chars[i + 2..], ')'),
            ']' if next == Some('[') => spans_hold &= closes_plainly(&chars[i + 2..], ']'),
            '!' if next == Some('[') => found.push(i),
            '<' if next.is_some_and(|n| n.is_ascii_alphabetic() || "/!?".contains(n))
                && !is_autolink(&chars[i + 1..]) =>
            {
                found.push(i);
            }
            _ => {}
        }
        i += step;
    }
    (found, spans_hold)
}

fn backtick_run(chars: &[char]) -> usize {
    chars.iter().take_while(|&&c| c == '`').count()
}

/// The length of the code span that `rest` opens with `run` backticks, if it closes on its line.
fn span_len(rest: &[char], run: usize) -> Option<usize> {
    let mut i = run;
    while rest.get(i).is_some_and(|&c| c != '\n') {
        let ticks = backtick_run(&rest[i..]);
        if ticks == run {
            return Some(i + ticks);
        }
        i += ticks.max(1);
    }
    None
}

/// Whether a link destination or label reaches `close` with nothing that could make it swallow a
/// later backtick, which would then open no code span.
fn closes_plainly(rest: &[char], close: char) -> bool {
    let stop = rest
        .iter()
        .find(|&&c| c == close || c.is_whitespace() || matches!(c, '`' | '(' | '[' | '<' | '\\'));
    stop == Some(&close)
}

/// A GFM delimiter row: its table splits cells before code spans are read.
fn is_table_rule(line: &[char]) -> bool {
    line.contains(&'-')
        && line.iter().any(|&c| matches!(c, '|' | ':'))
        && line
            .iter()
            .all(|&c| matches!(c, '|' | '-' | ':' | ' ' | '\t' | '>'))
}

/// Whether `rest`, just after a `<`, completes a URL or email autolink: a link, never raw HTML.
/// One that holds a backtick does not count, so its `<` is escaped and no code span is misread.
fn is_autolink(rest: &[char]) -> bool {
    let stop = rest
        .iter()
        .position(|&c| c.is_whitespace() || matches!(c, '<' | '>' | '`'));
    let Some(end) = stop.filter(|&end| rest[end] == '>') else {
        return false;
    };
    let body: String = rest[..end].iter().collect();
    let made_of = |part: &str, extra: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    };
    if let Some((scheme, _)) = body.split_once(':') {
        return (2..=32).contains(&scheme.len())
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && made_of(scheme, "+.-");
    }
    body.split_once('@')
        .is_some_and(|(local, domain)| made_of(local, "._+-") && made_of(domain, ".-"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn strips_terminal_control_chars_even_without_active_markdown_markers() {
        assert_eq!(
            neutralise_active_markdown("\x1b[31mred\x1b[0m"),
            "[31mred[0m"
        );
        assert_eq!(
            neutralise_active_markdown("path/\x07bell\x00\u{9b}name\x7f\n\tok"),
            "path/bellname\n\tok"
        );
        assert_eq!(
            neutralise_active_markdown("plain heading\n\tindented"),
            "plain heading\n\tindented"
        );
        // CR in plain text survives for legacy JSON envelopes while active markers still drop CR.
        assert_eq!(neutralise_active_markdown("line.\rkept"), "line.\rkept");
        assert_eq!(neutralise_active_markdown("!\r[alt](url)"), "\\![alt](url)");
    }

    proptest! {
        #[test]
        fn proptest_output_never_contains_disallowed_control_chars(
            s in "[a-zA-Z0-9 !<>\\[\\]`()\\n\\t\\r\\x00\\x07\\x1b\\x7f🚀é]{0,128}"
        ) {
            let out = neutralise_active_markdown(&s);
            prop_assert!(
                out.chars().all(|c| !is_terminal_control(c)),
                "disallowed terminal control char survived in {out:?}"
            );
        }

        #[test]
        fn proptest_plain_printable_text_without_active_markers_roundtrips(
            s in "[a-zA-Z0-9 _./:,;\\n\\t🚀é]{0,128}"
        ) {
            prop_assert_eq!(neutralise_active_markdown(&s), s);
        }
    }
}
