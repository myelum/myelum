//! One packed block and the bytes it emits, with the opt-in `--line-numbers` gutter.
//!
//! `text` is always unprefixed, so syntax analysis never sees a line number. The `N: ` prefixes
//! are priced by [`PackedBlock::units`] and written only by [`PackedBlock::render`] (or the clip
//! of a block), which keeps every budget figure equal to the bytes actually emitted.

use super::tokens;
use std::{borrow::Cow, fmt::Write as _};

/// Bytes of the `N: ` prefix of source line `line`, the format `engram-lens read` prints.
pub(crate) fn prefix_units(line: usize) -> usize {
    line.checked_ilog10().map_or(1, |d| d as usize + 1) + 2
}

/// Bytes the prefixes of source lines `1..=count` add together.
pub(crate) fn whole_file_prefix_units(count: usize) -> usize {
    (1..=count).fold(0, |acc, line| acc.saturating_add(prefix_units(line)))
}

/// Text lines a location header naming `path` spans: a Unix path may itself hold newlines.
pub(crate) fn header_lines(path: &str) -> usize {
    path.bytes().filter(|&b| b == b'\n').count() + 1
}

/// Source line copied by each `\n`-separated line of a block's text: `Some(n)` for a copy of
/// source line `n`, `None` for headers, folded signatures and markers (and past the last entry).
/// A block without any numbered line emits its text unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Gutter {
    lines: Vec<Option<usize>>,
    units: usize,
}

impl Gutter {
    /// Records the source line of the next text line.
    pub(crate) fn push(&mut self, number: Option<usize>) {
        self.units = self.units.saturating_add(number.map_or(0, prefix_units));
        self.lines.push(number);
    }

    /// A gutter already past the unnumbered location header naming `path`.
    pub(crate) fn after_header(path: &str) -> Self {
        let mut gutter = Self::default();
        for _ in 0..header_lines(path) {
            gutter.push(None);
        }
        gutter
    }

    /// The header naming `path` followed by source lines `first..=last` copied in order.
    fn verbatim(path: &str, text: &str, first: usize, last: usize) -> Self {
        let mut gutter = Self::after_header(path);
        let total = text.split_inclusive('\n').count();
        let body = total.saturating_sub(gutter.lines.len());
        let span = last.saturating_sub(first).saturating_add(1);
        for offset in 0..body.min(span) {
            gutter.push(Some(first.saturating_add(offset)));
        }
        gutter
    }

    fn number(&self, idx: usize) -> Option<usize> {
        self.lines.get(idx).copied().flatten()
    }

    /// Prefix bytes of text line `idx`.
    pub(crate) fn line_units(&self, idx: usize) -> usize {
        self.number(idx).map_or(0, prefix_units)
    }

    /// `lines`, the leading lines of the block's text, joined with their prefixes.
    pub(crate) fn join<'a>(&self, lines: impl IntoIterator<Item = &'a str>) -> String {
        let mut out = String::new();
        for (idx, line) in lines.into_iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if let Some(number) = self.number(idx) {
                let _ = write!(out, "{number}: ");
            }
            out.push_str(line);
        }
        out
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PackedBlock {
    pub text: String,
    pub is_target: bool,
    /// An elision marker standing in for omitted declarations, not an item of its own.
    pub is_marker: bool,
    /// First 1-based source line this block stands for (0 when the block has no source span).
    pub first_line: usize,
    /// Last 1-based source line this block stands for (inclusive).
    pub last_line: usize,
    /// Source lines inside `first_line..=last_line` not reproduced verbatim (folded or elided).
    pub hidden_lines: usize,
    /// Every line after the location header is a verbatim source line, in order.
    pub verbatim: bool,
    /// Line numbers to emit; empty unless `--line-numbers` asked for them.
    pub gutter: Gutter,
}

impl PackedBlock {
    fn new(text: String, is_target: bool, is_marker: bool) -> Self {
        Self {
            text,
            is_target,
            is_marker,
            first_line: 0,
            last_line: 0,
            hidden_lines: 0,
            verbatim: false,
            gutter: Gutter::default(),
        }
    }

    pub(crate) fn target(text: String) -> Self {
        Self::new(text, true, false)
    }

    pub(crate) fn folded(text: String) -> Self {
        Self::new(text, false, false)
    }

    pub(crate) fn marker(text: String) -> Self {
        Self::new(text, false, true)
    }

    /// A targeted item copied verbatim from `first_line..=last_line` under a location header.
    pub(crate) fn verbatim(text: String, first_line: usize, last_line: usize) -> Self {
        Self::target(text)
            .covering(first_line, last_line, 0)
            .exact()
    }

    /// Records the source lines this block stands for and how many of them it hides.
    pub(crate) fn covering(mut self, first_line: usize, last_line: usize, hidden: usize) -> Self {
        self.first_line = first_line;
        self.last_line = last_line.max(first_line);
        self.hidden_lines = hidden.min(self.source_lines());
        self
    }

    /// Marks the block body as a verbatim copy of its source span.
    pub(crate) fn exact(mut self) -> Self {
        self.verbatim = true;
        self
    }

    /// Numbers the body of a verbatim block, headed by the location of `path`, when `on`.
    pub(crate) fn numbered(mut self, on: bool, path: &str) -> Self {
        if on && self.verbatim && self.first_line > 0 {
            self.gutter = Gutter::verbatim(path, &self.text, self.first_line, self.last_line);
        }
        self
    }

    /// Attaches the line numbers of a windowed, truncated or composed block.
    pub(crate) fn with_gutter(mut self, gutter: Gutter) -> Self {
        self.gutter = gutter;
        self
    }

    /// Number of source lines this block stands for (0 when unknown).
    pub(crate) fn source_lines(&self) -> usize {
        if self.first_line == 0 {
            0
        } else {
            self.last_line - self.first_line + 1
        }
    }

    /// Budget units (bytes) this block emits, line-number prefixes included.
    pub(crate) fn units(&self) -> usize {
        tokens::units(&self.text).saturating_add(self.gutter.units)
    }

    /// The block exactly as emitted.
    pub(crate) fn render(&self) -> Cow<'_, str> {
        if self.gutter.units == 0 {
            return Cow::Borrowed(&self.text);
        }
        Cow::Owned(self.gutter.join(self.text.split('\n')))
    }
}

/// Appends each child to `out` on its own lines (`out` is empty or ends with a newline) and
/// returns the gutter of the composed text.
pub(crate) fn append_children(out: &mut String, children: &[PackedBlock]) -> Gutter {
    let mut gutter = Gutter::default();
    let mut at = out.matches('\n').count();
    for child in children {
        let height = child.text.matches('\n').count() + 1;
        if child.gutter.units > 0 {
            while gutter.lines.len() < at {
                gutter.push(None);
            }
            for idx in 0..height {
                gutter.push(child.gutter.number(idx));
            }
        }
        at += height;
        out.push_str(&child.text);
        out.push('\n');
    }
    gutter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_match_read_and_are_priced_exactly() {
        for (line, len) in [(1, 3), (9, 3), (10, 4), (99_999, 7), (100_000, 8)] {
            assert_eq!(prefix_units(line), len, "{line}");
            assert_eq!(prefix_units(line), format!("{line}: ").len());
        }
        assert_eq!(whole_file_prefix_units(0), 0);
        assert_eq!(whole_file_prefix_units(10), 9 * 3 + 4);

        let block = PackedBlock::verbatim("// a:98-101\nx\n\ny\nz".to_owned(), 98, 101);
        assert_eq!(block.render(), block.text);
        assert_eq!(block.units(), block.text.len());
        let numbered = block.clone().numbered(true, "a");
        assert_eq!(
            numbered.render(),
            "// a:98-101\n98: x\n99: \n100: y\n101: z"
        );
        assert_eq!(numbered.units(), numbered.render().len());
        assert_eq!(block.clone().numbered(false, "a").render(), block.text);
        // Folded signatures and markers are never numbered, whatever the flag says.
        let folded = PackedBlock::folded("// a:3\nfn f();".to_owned()).covering(3, 3, 0);
        assert_eq!(folded.clone().numbered(true, "a").render(), folded.text);
    }

    #[test]
    fn every_line_of_a_header_naming_a_path_with_newlines_stays_bare() {
        let path = "a\nb\nc";
        assert_eq!(header_lines("a"), 1);
        assert_eq!(header_lines(path), 3);
        let text = format!("// {path}:4-5\nx\ny");
        let block = PackedBlock::verbatim(text, 4, 5).numbered(true, path);
        assert_eq!(block.render(), "// a\nb\nc:4-5\n4: x\n5: y");
        assert_eq!(block.units(), block.render().len());
    }

    #[test]
    fn a_trailing_newline_never_gets_a_number_of_its_own() {
        let block = PackedBlock::verbatim("// a:1-3\nx\n".to_owned(), 1, 3).numbered(true, "a");
        assert_eq!(block.render(), "// a:1-3\n1: x\n");
        assert_eq!(block.units(), block.render().len());
    }

    #[test]
    fn composed_children_keep_their_numbers_at_their_new_offsets() {
        let plain = PackedBlock::folded("  // a:2\n  fn f() {}".to_owned());
        let body =
            PackedBlock::verbatim("  // a:7-8\n  x\n  y".to_owned(), 7, 8).numbered(true, "a");
        let mut out = "// a:1\nimpl A {\n".to_owned();
        let gutter = append_children(&mut out, &[plain.clone(), body, plain]);
        out.push('}');
        let block = PackedBlock::folded(out).with_gutter(gutter);
        assert_eq!(
            block.render(),
            "// a:1\nimpl A {\n  // a:2\n  fn f() {}\n  // a:7-8\n7:   x\n8:   y\n  // a:2\n  fn f() {}\n}"
        );
        assert_eq!(block.units(), block.render().len());
    }
}
