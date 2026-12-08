//! Line windows around kept lines (call sites, changed lines) for `engram-lens pack`.
//! Every hidden run is replaced by a visible `... N lines folded` marker.

use super::elide::{LeafSpan, comment_prefix};
use super::fold::{FoldCtx, Gutter, PackedBlock};
use super::sig::{SigStyle, byte_slice, format_indented_full_block, line_range};
use std::fmt::Write as _;

/// Lines kept visible on each side of a call-site or changed line.
pub(crate) const CONTEXT_LINES: usize = 2;
/// A shorter run of hidden lines stays visible: its marker would save nothing.
const MIN_ELIDED_RUN: usize = 3;

pub(crate) enum Window {
    /// Head, kept lines with context, and markers for the hidden runs.
    Text(PackedBlock),
    /// Nothing would be hidden: the item is short enough to show whole.
    Full,
    /// No kept line lies inside the body: the plain fold says as much in one line.
    Fold,
}

pub(crate) fn window_text(
    ctx: FoldCtx<'_>,
    span: &LeafSpan<'_>,
    indent: &str,
    style: SigStyle,
    has_keep: bool,
) -> Window {
    if !has_keep {
        return Window::Fold;
    }
    let (first, last) = (span.start_line, span.end_line);
    let closes = style != SigStyle::Python;
    let body_last = if closes { last.saturating_sub(1) } else { last };
    let inner: Vec<usize> = ctx
        .aux
        .keep_lines
        .range(span.head_end_line + 1..=body_last.max(span.head_end_line + 1))
        .copied()
        .filter(|line| *line <= body_last)
        .collect();
    if inner.is_empty() {
        return Window::Fold;
    }
    let mut kept: Vec<bool> = (first..=last)
        .map(|line| line <= span.head_end_line || (closes && line == last))
        .collect();
    for line in inner {
        let lo = line.saturating_sub(CONTEXT_LINES).max(first);
        let hi = (line + CONTEXT_LINES).min(last);
        for near in lo..=hi {
            kept[near - first] = true;
        }
    }
    bridge_short_gaps(&mut kept);
    if kept.iter().all(|k| *k) {
        return Window::Full;
    }
    Window::Text(window_block(ctx, span, indent, style, &kept))
}

/// Renders a raw line range (`first_line..=last_line`) windowed around any `ctx.aux.keep_lines`
/// within +-`CONTEXT_LINES`, or in full when nothing would be hidden.
pub(crate) fn window_range(
    ctx: FoldCtx<'_>,
    start_byte: usize,
    end_byte: usize,
    first_line: usize,
    last_line: usize,
    indent: &str,
    style: SigStyle,
) -> PackedBlock {
    let mut kept = vec![false; last_line.saturating_sub(first_line) + 1];
    for &line in ctx.aux.keep_lines.range(first_line..=last_line) {
        let lo = line.saturating_sub(CONTEXT_LINES).max(first_line);
        let hi = line.saturating_add(CONTEXT_LINES).min(last_line);
        for near in lo..=hi {
            kept[near - first_line] = true;
        }
    }
    bridge_short_gaps(&mut kept);
    if kept.iter().all(|k| *k) {
        let text = format_indented_full_block(
            ctx.src,
            start_byte,
            end_byte,
            ctx.display_path,
            first_line,
            last_line,
            indent,
            comment_prefix(style),
        );
        return PackedBlock::folded(text)
            .covering(first_line, last_line, 0)
            .exact()
            .numbered(ctx.aux.numbered, ctx.display_path);
    }
    let span = LeafSpan {
        id: start_byte,
        start_byte,
        start_line: first_line,
        head_end_line: first_line,
        end_byte,
        end_line: last_line,
        name: None,
        is_test: false,
    };
    window_block(ctx, &span, indent, style, &kept)
}

fn hidden_count(kept: &[bool]) -> usize {
    kept.iter().filter(|k| !**k).count()
}

fn bridge_short_gaps(kept: &mut [bool]) {
    let mut idx = 0usize;
    while idx < kept.len() {
        if kept[idx] {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < kept.len() && !kept[idx] {
            idx += 1;
        }
        if idx - start < MIN_ELIDED_RUN {
            kept[start..idx].fill(true);
        }
    }
}

/// Renders the kept lines of `span`, each hidden run replaced by an unnumbered marker.
fn window_block(
    ctx: FoldCtx<'_>,
    span: &LeafSpan<'_>,
    indent: &str,
    style: SigStyle,
    kept: &[bool],
) -> PackedBlock {
    let src = ctx.src;
    let lines = ctx.aux.lines;
    let (first, last) = (span.start_line, span.end_line);
    let line_start = lines.start(src, first);
    let prefix = byte_slice(src, line_start, span.start_byte);
    let base_indent = if prefix.bytes().all(|b| b == b' ' || b == b'\t') {
        prefix
    } else {
        ""
    };
    let cp = comment_prefix(style);
    let range = line_range(first, last);
    let mut out = format!("{indent}{cp} {}:{range}", ctx.display_path);
    let line_text = |line: usize| {
        let start = if line == first {
            span.start_byte
        } else {
            lines.start(src, line)
        };
        let end = lines.end(src, line).min(span.end_byte.max(start));
        byte_slice(src, start, end)
    };
    let rebase = |line: usize, raw: &str| -> String {
        if raw.trim().is_empty() {
            String::new()
        } else if line == first {
            format!("{indent}{raw}")
        } else if let Some(rest) = raw.strip_prefix(base_indent) {
            format!("{indent}{rest}")
        } else {
            raw.to_owned()
        }
    };
    let mut gutter = Gutter::after_header(ctx.display_path);
    let mut line = first;
    while line <= last {
        out.push('\n');
        if kept[line - first] {
            out.push_str(&rebase(line, line_text(line)));
            gutter.push(ctx.aux.numbered.then_some(line));
            line += 1;
            continue;
        }
        gutter.push(None);
        let run_start = line;
        while line <= last && !kept[line - first] {
            line += 1;
        }
        let shown = (run_start..line)
            .map(|l| rebase(l, line_text(l)))
            .find(|text| !text.is_empty())
            .unwrap_or_default();
        let pad = &shown[..shown.len() - shown.trim_start().len()];
        let hidden = line - run_start;
        let _ = match style {
            SigStyle::Python => write!(out, "{pad}# ... {hidden} lines folded"),
            SigStyle::Rust | SigStyle::Js => write!(out, "{pad}/* ... {hidden} lines folded */"),
        };
    }
    PackedBlock::folded(out)
        .covering(first, last, hidden_count(kept))
        .with_gutter(gutter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_gaps_are_bridged_and_long_gaps_stay_hidden() {
        let mut kept = vec![true, false, false, true, false, false, false, true];
        bridge_short_gaps(&mut kept);
        assert_eq!(
            kept,
            vec![true, true, true, true, false, false, false, true]
        );
        assert_eq!(hidden_count(&kept), 3);
    }
}
