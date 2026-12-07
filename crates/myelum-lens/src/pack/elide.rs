//! Explicit elision for `engram-lens pack`: ladder leaf states and call-site line windows.
//! Nothing inside an item is dropped without a visible marker.

use super::fold::{FileMode, FoldCtx, PackedBlock};
use super::sig::{SigStyle, byte_slice, format_indented_full_block};
use super::tokens::units;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};
use tree_sitter::Node;

/// Lines kept visible on each side of a call-site or changed line.
pub(crate) const CONTEXT_LINES: usize = 2;
/// A shorter run of hidden lines stays visible: its marker would save nothing.
const MIN_ELIDED_RUN: usize = 3;
/// A fold made to save tokens must save more than this many units to hide an item.
const MIN_FOLD_GAIN: usize = 8;

/// Byte offsets of line starts, for 1-based line lookups without rescanning the source.
pub(crate) struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    pub(crate) fn new(src: &str) -> Self {
        let mut starts = vec![0usize];
        starts.extend(src.match_indices('\n').map(|(idx, _)| idx + 1));
        Self { starts }
    }

    /// Byte offset where 1-based `line` starts (the source length past the last line).
    pub(crate) fn start(&self, src: &str, line: usize) -> usize {
        self.starts
            .get(line.saturating_sub(1))
            .copied()
            .unwrap_or(src.len())
    }

    /// Byte offset just past the text of 1-based `line`, excluding its line terminator.
    pub(crate) fn end(&self, src: &str, line: usize) -> usize {
        let next = self.starts.get(line).copied().unwrap_or(src.len());
        let start = self.start(src, line);
        let text = byte_slice(src, start, next);
        start + text.trim_end_matches(['\n', '\r']).len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafState {
    Full,
    Window,
    Fold,
}

/// What a leaf without an explicit override becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeepPolicy {
    /// Every leaf in full: the top rung of a whole-file target.
    AllFull,
    /// Leaves holding a kept line in full, the rest folded (`--since` targets).
    KeptFull,
    /// Leaves holding a kept line windowed, the rest folded (callers).
    KeptWindow,
}

/// One rung of the degradation ladder for one file.
pub(crate) struct LadderPlan {
    pub policy: KeepPolicy,
    pub overrides: BTreeMap<usize, LeafState>,
    /// Explicitly requested symbols that stay full as high-priority targets under the ladder.
    pub target_symbols: BTreeSet<String>,
    /// Folds made to save tokens say `folded`; a caller's plain signature fold does not.
    pub note: bool,
}

impl LadderPlan {
    pub(crate) fn new(policy: KeepPolicy, note: bool) -> Self {
        Self {
            policy,
            overrides: BTreeMap::new(),
            target_symbols: BTreeSet::new(),
            note,
        }
    }

    pub(crate) fn with_target_symbols(mut self, target_symbols: BTreeSet<String>) -> Self {
        self.target_symbols = target_symbols;
        self
    }

    pub(crate) fn state(&self, id: usize, has_keep: bool) -> LeafState {
        if let Some(state) = self.overrides.get(&id) {
            return *state;
        }
        match (self.policy, has_keep) {
            (KeepPolicy::AllFull, _) | (KeepPolicy::KeptFull, true) => LeafState::Full,
            (KeepPolicy::KeptWindow, true) => LeafState::Window,
            (KeepPolicy::KeptFull | KeepPolicy::KeptWindow, false) => LeafState::Fold,
        }
    }
}

/// Measured alternatives of one leaf, recorded during a survey pass.
pub(crate) struct LeafInfo {
    pub id: usize,
    pub name: Option<String>,
    pub is_test: bool,
    pub is_pub: bool,
    pub has_keep: bool,
    pub full_units: usize,
    /// Units of the windowed rendering: the full or folded size when no window applies.
    pub window_units: usize,
    /// Units of the folded rendering: the full size when folding would save nothing.
    pub fold_units: usize,
}

#[derive(Default)]
pub(crate) struct Survey {
    pub leaves: Vec<LeafInfo>,
    /// Names declared at the top level of the file (functions, types, constants, classes).
    pub decls: BTreeSet<String>,
}

/// Per-render inputs and counters shared by every item of one file.
pub(crate) struct FoldAux<'a> {
    pub lines: &'a LineIndex,
    /// 1-based lines that must stay visible (call sites, changed lines).
    pub keep_lines: &'a BTreeSet<usize>,
    pub survey: Option<&'a RefCell<Survey>>,
    /// Leaves this render folded or windowed under a ladder plan.
    pub folded: Cell<usize>,
}

impl<'a> FoldAux<'a> {
    pub(crate) fn new(lines: &'a LineIndex, keep_lines: &'a BTreeSet<usize>) -> Self {
        Self {
            lines,
            keep_lines,
            survey: None,
            folded: Cell::new(0),
        }
    }
}

/// Source extent of one leaf item: its leading trivia, its head (signature) and its end.
pub(crate) struct LeafSpan<'a> {
    /// Start byte of the item node; stable across renders of one parse.
    pub id: usize,
    pub start_byte: usize,
    pub start_line: usize,
    /// Last line of the head; a window always shows the lines up to here.
    pub head_end_line: usize,
    pub end_byte: usize,
    pub end_line: usize,
    pub name: Option<&'a str>,
    pub is_test: bool,
}

impl<'a> LeafSpan<'a> {
    /// A span from `node`, widened to leading trivia at `trivia_start` (byte, line), whose head
    /// ends on `head_end_line` (the item's own first line when it has no body).
    pub(crate) fn new(
        node: Node<'_>,
        trivia_start: Option<(usize, usize)>,
        head_end_line: Option<usize>,
        name: Option<&'a str>,
    ) -> Self {
        let first_line = node.start_position().row + 1;
        let (start_byte, start_line) = trivia_start.unwrap_or((node.start_byte(), first_line));
        Self {
            id: node.start_byte(),
            start_byte,
            start_line,
            head_end_line: head_end_line.unwrap_or(first_line).max(first_line),
            end_byte: node.end_byte(),
            end_line: node.end_position().row + 1,
            name,
            is_test: false,
        }
    }

    pub(crate) fn test(mut self, is_test: bool) -> Self {
        self.is_test = is_test;
        self
    }
}

pub(crate) fn comment_prefix(style: SigStyle) -> &'static str {
    if style == SigStyle::Python { "#" } else { "//" }
}

/// Renders one leaf item. Outside ladder mode this is the plain signature fold; under a ladder
/// plan the leaf is emitted in full, as line windows around kept lines, or folded.
pub(crate) fn emit_leaf(
    ctx: FoldCtx<'_>,
    span: &LeafSpan<'_>,
    indent: &str,
    style: SigStyle,
    fold: impl FnOnce() -> String,
) -> PackedBlock {
    let folded = fold();
    let FileMode::Ladder(plan) = ctx.mode else {
        return PackedBlock::folded(folded);
    };
    let has_keep = ctx
        .aux
        .keep_lines
        .range(span.start_line..=span.end_line)
        .next()
        .is_some();
    let full = full_text(ctx, span, indent, style);
    // A budget fold that saves next to nothing keeps the item whole.
    let fold_pays = !plan.note || units(&full) > units(&folded) + MIN_FOLD_GAIN;
    let window = match window_text(ctx, span, indent, style, has_keep) {
        Window::Fold if !fold_pays => Window::Full,
        other => other,
    };
    if let Some(survey) = ctx.aux.survey {
        let fold_units = if fold_pays {
            units(&folded)
        } else {
            units(&full)
        };
        survey.borrow_mut().leaves.push(LeafInfo {
            id: span.id,
            name: span.name.map(str::to_owned),
            is_test: span.is_test,
            is_pub: is_public(ctx.src, span, style),
            has_keep,
            full_units: units(&full),
            window_units: match &window {
                Window::Text(text) => units(text),
                Window::Full => units(&full),
                Window::Fold => fold_units,
            },
            fold_units,
        });
    }
    let (text, degraded) = match (plan.state(span.id, has_keep), window) {
        (LeafState::Full, _) | (LeafState::Window, Window::Full) => (full, false),
        (LeafState::Window, Window::Text(text)) => (text, true),
        (LeafState::Fold, _) | (LeafState::Window, Window::Fold) if fold_pays => (folded, true),
        (LeafState::Fold, _) | (LeafState::Window, Window::Fold) => (full, false),
    };
    if degraded && plan.note {
        ctx.aux.folded.set(ctx.aux.folded.get() + 1);
    }
    PackedBlock::folded(text)
}

fn full_text(ctx: FoldCtx<'_>, span: &LeafSpan<'_>, indent: &str, style: SigStyle) -> String {
    format_indented_full_block(
        ctx.src,
        span.start_byte,
        span.end_byte,
        ctx.display_path,
        span.start_line,
        span.end_line,
        indent,
        comment_prefix(style),
    )
}

fn is_public(src: &str, span: &LeafSpan<'_>, style: SigStyle) -> bool {
    if style == SigStyle::Python {
        return span.name.is_some_and(|name| !name.starts_with('_'));
    }
    let head = byte_slice(src, span.id, span.end_byte);
    head.starts_with("pub ") || head.starts_with("pub(") || head.starts_with("export ")
}

enum Window {
    /// Head, kept lines with context, and markers for the hidden runs.
    Text(String),
    /// Nothing would be hidden: the item is short enough to show whole.
    Full,
    /// No kept line lies inside the body: the plain fold says as much in one line.
    Fold,
}

fn window_text(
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
    Window::Text(render_window(ctx, span, indent, style, &kept))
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
) -> String {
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
        return format_indented_full_block(
            ctx.src,
            start_byte,
            end_byte,
            ctx.display_path,
            first_line,
            last_line,
            indent,
            comment_prefix(style),
        );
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
    render_window(ctx, &span, indent, style, &kept)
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

fn render_window(
    ctx: FoldCtx<'_>,
    span: &LeafSpan<'_>,
    indent: &str,
    style: SigStyle,
    kept: &[bool],
) -> String {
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
    let mut out = format!("{indent}{cp} {}:{first}-{last}", ctx.display_path);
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
    let mut line = first;
    while line <= last {
        out.push('\n');
        if kept[line - first] {
            out.push_str(&rebase(line, line_text(line)));
            line += 1;
            continue;
        }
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
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_index_maps_lines_without_terminators() {
        let src = "alpha\r\nbeta\n\ngamma";
        let idx = LineIndex::new(src);
        let text = |line| byte_slice(src, idx.start(src, line), idx.end(src, line));
        assert_eq!(text(1), "alpha");
        assert_eq!(text(2), "beta");
        assert_eq!(text(3), "");
        assert_eq!(text(4), "gamma");
        assert_eq!(text(9), "");
    }

    #[test]
    fn short_gaps_are_bridged_and_long_gaps_stay_hidden() {
        let mut kept = vec![true, false, false, true, false, false, false, true];
        bridge_short_gaps(&mut kept);
        assert_eq!(
            kept,
            vec![true, true, true, true, false, false, false, true]
        );
    }

    #[test]
    fn plan_state_follows_policy_and_overrides() {
        let mut plan = LadderPlan::new(KeepPolicy::KeptWindow, false);
        assert_eq!(plan.state(1, true), LeafState::Window);
        assert_eq!(plan.state(1, false), LeafState::Fold);
        plan.overrides.insert(1, LeafState::Full);
        assert_eq!(plan.state(1, false), LeafState::Full);
        assert_eq!(
            LadderPlan::new(KeepPolicy::AllFull, true).state(7, false),
            LeafState::Full
        );
        assert_eq!(
            LadderPlan::new(KeepPolicy::KeptFull, true).state(7, false),
            LeafState::Fold
        );
    }
}
