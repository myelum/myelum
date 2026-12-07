//! Tree-sitter CST boundary analysis for JS/TS/JSX/TSX clip cuts.
//!
//! Avoids hand-rolled regex-vs-division heuristics on syntactically valid blocks by using the
//! compiled-in JavaScript/TypeScript/TSX grammars to locate exact comments, strings, template
//! literals, regex literals, and decorators. Falls back to the lexical scanner on syntax errors
//! or timeout.

use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use tree_sitter::{Language, ParseOptions, ParseState, Parser};

const PARSE_DEADLINE: Duration = Duration::from_millis(20);

/// Returns a prefix-cut table (`safe_prefix[k]` is the clean cut length within `lines[..k]`)
/// when `lines[1..]` parses cleanly as JS/TS/JSX/TSX without syntax errors.
pub(super) fn js_clean_prefixes(lines: &[&str], language: &str) -> Option<Vec<usize>> {
    let lang = grammar_for(language)?;
    let body_lines = lines.get(1..)?;
    if body_lines.is_empty() {
        return Some(vec![1; lines.len() + 1]);
    }
    let (body, line_ranges) = join_with_ranges(body_lines);
    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    let deadline = Instant::now() + PARSE_DEADLINE;
    let mut cb = |_state: &ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let opts = ParseOptions::new().progress_callback(&mut cb);
    let bytes = body.as_bytes();
    let tree = parser.parse_with_options(
        &mut |offset, _| bytes.get(offset..).unwrap_or(&[]),
        None,
        Some(opts),
    )?;
    if tree.root_node().has_error() {
        return None;
    }

    let n = body_lines.len();
    let mut inside_open = vec![false; n];
    let mut trivia_spans: Vec<(usize, usize)> = Vec::new();
    let mut multiline_comments: Vec<(usize, usize)> = Vec::new();

    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        let kind = node.kind();
        let start_row = node.start_position().row;
        let end_row = node.end_position().row;
        if is_atomic_span(kind) && start_row < end_row {
            for flag in inside_open.iter_mut().take(end_row.min(n)).skip(start_row) {
                *flag = true;
            }
        }
        if matches!(kind, "comment" | "decorator") {
            trivia_spans.push((node.start_byte(), node.end_byte()));
            if kind == "comment" && start_row < end_row && end_row < n {
                multiline_comments.push((start_row, end_row));
            }
            // No need to descend into comments or decorators.
        } else if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Some(build_prefixes(
                    bytes,
                    &line_ranges,
                    &inside_open,
                    &mut trivia_spans,
                    &multiline_comments,
                ));
            }
        }
    }
}

fn grammar_for(language: &str) -> Option<Language> {
    match language {
        "javascript" | "jsx" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "typescript" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        "tsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        _ => None,
    }
}

fn is_atomic_span(kind: &str) -> bool {
    matches!(
        kind,
        "comment" | "string" | "template_string" | "regex" | "decorator"
    )
}

fn join_with_ranges(body_lines: &[&str]) -> (String, Vec<(usize, usize)>) {
    let cap: usize = body_lines.iter().map(|l| l.len() + 1).sum();
    let mut out = String::with_capacity(cap);
    let mut ranges = Vec::with_capacity(body_lines.len());
    for (idx, line) in body_lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let start = out.len();
        out.push_str(line);
        ranges.push((start, out.len()));
    }
    (out, ranges)
}

fn build_prefixes(
    bytes: &[u8],
    line_ranges: &[(usize, usize)],
    inside_open: &[bool],
    trivia_spans: &mut [(usize, usize)],
    multiline_comments: &[(usize, usize)],
) -> Vec<usize> {
    trivia_spans.sort_unstable();
    let n = line_ranges.len();
    let mut has_code = vec![false; n];
    let mut span_idx = 0usize;
    for (row, &(start, end)) in line_ranges.iter().enumerate() {
        while span_idx < trivia_spans.len() && trivia_spans[span_idx].1 <= start {
            span_idx += 1;
        }
        let mut pos = start;
        let mut local = span_idx;
        while pos < end {
            if local < trivia_spans.len() && trivia_spans[local].0 <= pos {
                pos = pos.max(trivia_spans[local].1);
                local += 1;
                continue;
            }
            let stop = if local < trivia_spans.len() {
                end.min(trivia_spans[local].0)
            } else {
                end
            };
            if bytes[pos..stop].iter().any(|b| !b.is_ascii_whitespace()) {
                has_code[row] = true;
                break;
            }
            pos = stop;
        }
    }
    // A block comment opened after real code carries `Code` to its closing line.
    for &(start_row, end_row) in multiline_comments {
        if has_code[start_row] {
            has_code[end_row] = true;
        }
    }
    let mut prefixes = Vec::with_capacity(n + 2);
    prefixes.push(1);
    prefixes.push(1);
    let mut best = 1usize;
    for row in 0..n {
        if has_code[row] && !inside_open[row] {
            best = row + 2;
        }
        prefixes.push(best);
    }
    prefixes
}

/// A `/` after an operator, opener or line start begins a JS regex literal, not a division.
pub(super) fn regex_allowed(prev: u8) -> bool {
    prev == 0 || b"(,=:[!&|?{};+-*/%<>~^".contains(&prev)
}

/// JS keywords that introduce an expression, so a following `/` begins a regex literal.
pub(super) fn js_regex_keyword(word: &[u8]) -> bool {
    matches!(
        word,
        b"return"
            | b"case"
            | b"throw"
            | b"in"
            | b"instanceof"
            | b"typeof"
            | b"void"
            | b"delete"
            | b"new"
            | b"yield"
            | b"await"
            | b"of"
            | b"else"
            | b"do"
    )
}

/// JS control-flow keywords whose `(...)` header can be followed directly by a regex statement.
pub(super) fn js_cond_keyword(word: &[u8]) -> bool {
    matches!(word, b"if" | b"while" | b"for" | b"with")
}

/// Skips a one-line JS regex literal; an unterminated one is treated as a lone `/`.
pub(super) fn skip_regex(b: &[u8], start: usize) -> usize {
    let (mut i, mut class) = (start + 1, false);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => return i + 1,
            _ => {}
        }
        i += 1;
    }
    start + 1
}
