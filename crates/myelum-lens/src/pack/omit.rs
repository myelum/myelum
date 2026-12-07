//! Explicit markers for declarations a folder does not render (imports, `use` lists, loose
//! statements), so nothing disappears from a packed file silently.

use super::elide::{KeepPolicy, comment_prefix};
use super::fold::{FileMode, FoldCtx, PackedBlock};
use super::sig::{SigStyle, format_indented_full_block, line_range};
use super::window::window_range;
use tree_sitter::Node;

/// What kind of top-level syntax a run of omitted nodes holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OmitKind {
    Uses,
    Imports,
    Other,
}

/// A run of adjacent nodes the folder does not render, reported as one marker block.
pub(crate) struct OmitRun<'a> {
    ctx: FoldCtx<'a>,
    indent: &'a str,
    style: SigStyle,
    kind: Option<OmitKind>,
    first_byte: usize,
    last_byte: usize,
    first_line: usize,
    last_line: usize,
    count: usize,
}

impl<'a> OmitRun<'a> {
    pub(crate) fn new(ctx: FoldCtx<'a>, indent: &'a str, style: SigStyle) -> Self {
        Self {
            ctx,
            indent,
            style,
            kind: None,
            first_byte: 0,
            last_byte: 0,
            first_line: 0,
            last_line: 0,
            count: 0,
        }
    }

    /// Adds `node` to the run, first flushing a run of another kind.
    pub(crate) fn push(&mut self, node: Node<'_>, kind: OmitKind, blocks: &mut Vec<PackedBlock>) {
        if self.kind.is_some_and(|k| k != kind) {
            self.flush(blocks);
        }
        if self.kind.is_none() {
            self.kind = Some(kind);
            self.count = 0;
            self.first_byte = node.start_byte();
            self.first_line = node.start_position().row + 1;
        }
        self.last_byte = node.end_byte();
        self.last_line = node.end_position().row + 1;
        self.count += 1;
    }

    /// Emits the pending marker, if any, at the position of the next rendered item.
    pub(crate) fn flush(&mut self, blocks: &mut Vec<PackedBlock>) {
        let Some(kind) = self.kind.take() else {
            return;
        };
        let (ctx, indent, style) = (self.ctx, self.indent, self.style);
        let (first, last) = (self.first_line, self.last_line);
        if let Some(policy) = self.kept_policy() {
            let block = match policy {
                KeepPolicy::KeptFull => PackedBlock::folded(format_indented_full_block(
                    ctx.src,
                    self.first_byte,
                    self.last_byte,
                    ctx.display_path,
                    first,
                    last,
                    indent,
                    comment_prefix(style),
                ))
                .covering(first, last, 0)
                .exact(),
                KeepPolicy::KeptWindow => {
                    let (text, hidden) = window_range(
                        ctx,
                        self.first_byte,
                        self.last_byte,
                        first,
                        last,
                        indent,
                        style,
                    );
                    PackedBlock::folded(text).covering(first, last, hidden)
                }
                KeepPolicy::AllFull => unreachable!("kept_policy only returns KeptFull/KeptWindow"),
            };
            blocks.push(block);
            return;
        }
        let plural = self.count != 1;
        let label = match (kind, style, plural) {
            (OmitKind::Uses, _, false) => "use declaration",
            (OmitKind::Uses, _, true) => "use declarations",
            (OmitKind::Imports, _, false) => "import",
            (OmitKind::Imports, _, true) => "imports",
            (OmitKind::Other, SigStyle::Rust, false) => "item",
            (OmitKind::Other, SigStyle::Rust, true) => "items",
            (OmitKind::Other, _, false) => "statement",
            (OmitKind::Other, _, true) => "statements",
        };
        let range = line_range(first, last);
        let (path, count) = (ctx.display_path, self.count);
        let text = match style {
            SigStyle::Python => format!("{indent}# {path}:{range} ... {count} {label} omitted"),
            SigStyle::Rust | SigStyle::Js => {
                format!("{indent}// {path}:{range} /* ... {count} {label} omitted */")
            }
        };
        let hidden = last.saturating_sub(first).saturating_add(1);
        blocks.push(PackedBlock::marker(text).covering(first, last, hidden));
    }

    /// Under `--since` (`KeptFull`) or caller windowing (`KeptWindow`), a run holding a kept line
    /// is shown (full or windowed) instead of summarised as an omission marker.
    fn kept_policy(&self) -> Option<KeepPolicy> {
        let FileMode::Ladder(plan) = self.ctx.mode else {
            return None;
        };
        let keeps = matches!(plan.policy, KeepPolicy::KeptFull | KeepPolicy::KeptWindow)
            && self
                .ctx
                .aux
                .keep_lines
                .range(self.first_line..=self.last_line)
                .next()
                .is_some();
        keeps.then_some(plan.policy)
    }
}
