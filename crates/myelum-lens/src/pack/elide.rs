//! Explicit elision for `engram-lens pack`: ladder leaf states and call-site line windows.
//! Nothing inside an item is dropped without a visible marker.

use super::fold::{FileMode, FoldCtx, PackedBlock};
use super::sig::{SigStyle, byte_slice, format_indented_full_block};
use super::tokens::units;
use super::window::{Window, window_text};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
};
use tree_sitter::Node;

/// A fold made to save tokens must save more than this many units to hide an item.
const MIN_FOLD_GAIN: usize = 8;

/// Byte offsets of line starts, for 1-based line lookups without rescanning the source.
pub(crate) struct LineIndex {
    starts: Vec<usize>,
    len: usize,
}

impl LineIndex {
    pub(crate) fn new(src: &str) -> Self {
        let mut starts = vec![0usize];
        starts.extend(src.match_indices('\n').map(|(idx, _)| idx + 1));
        Self {
            starts,
            len: src.len(),
        }
    }

    /// Lines a reader numbers: a final terminator does not open another line.
    pub(crate) fn line_count(&self) -> usize {
        let trailing = self.starts.last().is_some_and(|&start| start == self.len);
        self.starts.len() - usize::from(trailing)
    }

    /// Bytes of 1-based `line`, its terminator included (0 past the end).
    pub(crate) fn span(&self, line: usize) -> usize {
        let Some(&start) = self.starts.get(line.wrapping_sub(1)) else {
            return 0;
        };
        self.starts.get(line).copied().unwrap_or(self.len) - start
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
    /// `--line-numbers`: copied source lines carry their numbers.
    pub numbered: bool,
    /// Leaves this render folded or windowed under a ladder plan.
    pub folded: Cell<usize>,
}

impl<'a> FoldAux<'a> {
    pub(crate) fn new(lines: &'a LineIndex, keep_lines: &'a BTreeSet<usize>) -> Self {
        Self {
            lines,
            keep_lines,
            survey: None,
            numbered: false,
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

/// Source lines of `first_line..=last_line` that a rendering of `text` (after its one-line
/// location header) does not reproduce line for line.
pub(crate) fn hidden_by(text: &str, first_line: usize, last_line: usize) -> usize {
    let span = last_line.saturating_sub(first_line).saturating_add(1);
    let shown = text.lines().count().saturating_sub(1);
    span.saturating_sub(shown)
}

/// Total hidden source lines across `blocks`.
pub(crate) fn hidden_in(blocks: &[PackedBlock]) -> usize {
    blocks
        .iter()
        .fold(0usize, |acc, b| acc.saturating_add(b.hidden_lines))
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
    let (first, last) = (span.start_line, span.end_line);
    let FileMode::Ladder(plan) = ctx.mode else {
        let hidden = hidden_by(&folded, first, last);
        return PackedBlock::folded(folded).covering(first, last, hidden);
    };
    let has_keep = ctx
        .aux
        .keep_lines
        .range(span.start_line..=span.end_line)
        .next()
        .is_some();
    let full = full_block(ctx, span, indent, style);
    // A budget fold that saves next to nothing keeps the item whole.
    let fold_pays = !plan.note || full.units() > units(&folded) + MIN_FOLD_GAIN;
    let window = match window_text(ctx, span, indent, style, has_keep) {
        Window::Fold if !fold_pays => Window::Full,
        other => other,
    };
    if let Some(survey) = ctx.aux.survey {
        let fold_units = if fold_pays {
            units(&folded)
        } else {
            full.units()
        };
        survey.borrow_mut().leaves.push(LeafInfo {
            id: span.id,
            name: span.name.map(str::to_owned),
            is_test: span.is_test,
            is_pub: is_public(ctx.src, span, style),
            has_keep,
            full_units: full.units(),
            window_units: match &window {
                Window::Text(block) => block.units(),
                Window::Full => full.units(),
                Window::Fold => fold_units,
            },
            fold_units,
        });
    }
    let block = match (plan.state(span.id, has_keep), window) {
        (LeafState::Full, _) | (LeafState::Window, Window::Full) => return full,
        (LeafState::Window, Window::Text(block)) => block,
        (LeafState::Fold, _) | (LeafState::Window, Window::Fold) if fold_pays => {
            let hidden = hidden_by(&folded, first, last);
            PackedBlock::folded(folded).covering(first, last, hidden)
        }
        (LeafState::Fold, _) | (LeafState::Window, Window::Fold) => return full,
    };
    if plan.note {
        ctx.aux.folded.set(ctx.aux.folded.get() + 1);
    }
    block
}

fn full_block(ctx: FoldCtx<'_>, span: &LeafSpan<'_>, indent: &str, style: SigStyle) -> PackedBlock {
    let text = format_indented_full_block(
        ctx.src,
        span.start_byte,
        span.end_byte,
        ctx.display_path,
        span.start_line,
        span.end_line,
        indent,
        comment_prefix(style),
    );
    PackedBlock::folded(text)
        .covering(span.start_line, span.end_line, 0)
        .exact()
        .numbered(ctx.aux.numbered, ctx.display_path)
}

fn is_public(src: &str, span: &LeafSpan<'_>, style: SigStyle) -> bool {
    if style == SigStyle::Python {
        return span.name.is_some_and(|name| !name.starts_with('_'));
    }
    let head = byte_slice(src, span.id, span.end_byte);
    head.starts_with("pub ") || head.starts_with("pub(") || head.starts_with("export ")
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
        assert_eq!(idx.line_count(), 4);
        assert_eq!(
            (idx.span(1), idx.span(2), idx.span(4), idx.span(5)),
            (7, 5, 5, 0)
        );
        assert_eq!(idx.span(0), 0);
        assert_eq!(LineIndex::new("a\n").line_count(), 1);
        assert_eq!(LineIndex::new("").line_count(), 0);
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
