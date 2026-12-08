//! Exact, runnable expand hints for sections `engram-lens pack` folded, clipped or omitted.
//!
//! Every hint is a complete command line for the `engram-lens` binary (also reachable through
//! the `myelum` multi-call compatibility name), with paths relative to the pack root and
//! shell-quoted when they hold anything beyond a conservative safe character set. A `pack` hint
//! is offered only when its budget fits under the `--budget-tokens` ceiling; past that, and for
//! every line range, the hint is one `read` page that returns each line it names in full.

use super::block::{prefix_units, whole_file_prefix_units};
use super::elide::LineIndex;
use super::fold::PackedBlock;
use super::tokens::tokens_for;
use super::window::CONTEXT_LINES;
use myelum_core::HintRoot;
use std::fmt::Write as _;
use std::sync::Arc;

/// The binary every hint invokes.
pub(crate) const PROGRAM: &str = "engram-lens";
/// Hard ceiling accepted by `--budget-tokens`.
const MAX_BUDGET_TOKENS: usize = 1_000_000;
/// A call-site line list longer than this falls back to a `read` range hint.
const MAX_HINT_LINES_BYTES: usize = 120;
/// Units a single-file pack adds around its content (location header, separators, newline).
const PACK_OVERHEAD_UNITS: usize = 64;
/// Default line ceiling of `engram-lens read`.
const READ_PAGE_LINES: usize = 100;
/// Default byte ceiling of `engram-lens read` output, `N: ` line prefixes included.
const READ_PAGE_BYTES: usize = 12_000;
/// Largest `--max-bytes` accepted by `engram-lens read`.
const MAX_READ_BYTES: usize = 1_048_576;
/// Largest line number accepted by `engram-lens read`.
const MAX_READ_LINE: usize = 1_000_000_000;

/// What an expand hint restores for one section.
#[derive(Clone, Copy)]
pub(crate) enum Expand<'a> {
    /// The whole file, verbatim when the suggested budget allows.
    WholeFile,
    /// The requested symbols in full, with siblings folded; the blocks locate them for `read`.
    Symbols(&'a [String], &'a [PackedBlock]),
    /// The folded caller with its call-site windows.
    Caller(&'a [usize]),
}

impl Expand<'_> {
    /// Inclusive source lines a `read` fallback covers.
    fn read_span(self) -> (usize, usize) {
        let whole = (1, MAX_READ_LINE);
        match self {
            Expand::WholeFile => whole,
            Expand::Symbols(_, blocks) => blocks
                .iter()
                .filter(|b| b.is_target && b.first_line > 0)
                .map(|b| (b.first_line, b.last_line))
                .reduce(|(lo, hi), (a, b)| (lo.min(a), hi.max(b)))
                .unwrap_or(whole),
            Expand::Caller(lines) => match (lines.iter().min(), lines.iter().max()) {
                (Some(&lo), Some(&hi)) => (
                    lo.saturating_sub(CONTEXT_LINES).max(1),
                    hi.saturating_add(CONTEXT_LINES),
                ),
                _ => whole,
            },
        }
    }
}

/// One `read` call that returns every line of `from..=to` in full: at most 100 lines and 12,000
/// output bytes, or a single longer line with an exact `--max-bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadPage {
    pub from: usize,
    pub to: usize,
    pub max_bytes: Option<usize>,
}

impl ReadPage {
    /// The exact command, with `program` naming the binary (`engram-lens` or `myelum lens`).
    pub fn command(&self, program: &str, path: &str) -> String {
        self.command_in(program, path, None)
    }

    /// The exact command, qualifying `path` under `root` when invoked outside the pack root.
    pub fn command_in(&self, program: &str, path: &str, root: Option<&str>) -> String {
        let target = join_root(root, path);
        let mut out = format!(
            "{program} read {} --from {} --to {}",
            quote_path(&target),
            self.from,
            self.to
        );
        if let Some(bytes) = self.max_bytes {
            let _ = write!(out, " --max-bytes {bytes}");
        }
        out
    }
}

/// Line layout of one source file, so a `read` hint never promises lines its page cuts off, and
/// the options a `pack` hint must repeat.
#[derive(Clone)]
pub(crate) struct ReadPages {
    index: Arc<LineIndex>,
    hint_root: HintRoot,
    line_numbers: bool,
}

impl ReadPages {
    #[cfg(test)]
    pub(crate) fn new(index: Arc<LineIndex>) -> Self {
        Self::with_root(index, HintRoot::Local)
    }

    pub(crate) fn with_root(index: Arc<LineIndex>, hint_root: HintRoot) -> Self {
        Self {
            index,
            hint_root,
            line_numbers: false,
        }
    }

    /// Repeats `--line-numbers` on `pack` hints (`read` always numbers its lines).
    pub(crate) fn numbered(mut self, line_numbers: bool) -> Self {
        self.line_numbers = line_numbers;
        self
    }

    /// Whether this section was packed with `--line-numbers`.
    pub(crate) fn is_numbered(&self) -> bool {
        self.line_numbers
    }

    /// Bytes the line-number prefixes add to the whole file (0 when off).
    pub(crate) fn prefix_units(&self) -> usize {
        if self.line_numbers {
            whole_file_prefix_units(self.index.line_count())
        } else {
            0
        }
    }

    pub(crate) fn hint_root(&self) -> &HintRoot {
        &self.hint_root
    }

    /// The first page of `from..=to` (at least line `from`, clamped to the file); `None` past
    /// the end of the file or when line `from` alone exceeds every `read` byte ceiling.
    pub(crate) fn page(&self, from: usize, to: usize) -> Option<ReadPage> {
        let from = from.max(1);
        let last = to
            .max(from)
            .min(self.index.line_count())
            .min(from.saturating_add(READ_PAGE_LINES - 1));
        if from > last {
            return None;
        }
        let (mut end, mut used) = (from - 1, 0usize);
        for line in from..=last {
            used = used.saturating_add(self.output_bytes(line));
            if used > READ_PAGE_BYTES {
                break;
            }
            end = line;
        }
        if end >= from {
            return Some(ReadPage {
                from,
                to: end,
                max_bytes: None,
            });
        }
        let bytes = self.output_bytes(from);
        (bytes <= MAX_READ_BYTES).then_some(ReadPage {
            from,
            to: from,
            max_bytes: Some(bytes),
        })
    }

    /// `engram-lens read ...` for [`Self::page`].
    pub(crate) fn hint(&self, path: &str, from: usize, to: usize) -> Option<String> {
        if self.hint_root.is_suppressed() {
            return None;
        }
        self.page(from, to)
            .map(|page| page.command_in(PROGRAM, path, self.hint_root.as_explicit()))
    }

    /// Bytes `read` prints for `line`: its `N: ` prefix plus the raw line and terminator.
    fn output_bytes(&self, line: usize) -> usize {
        prefix_units(line) + self.index.span(line)
    }
}

/// A budget (in tokens) comfortably above `needed_units`, rounded up to a multiple of 100, or
/// `None` when it would exceed the `--budget-tokens` ceiling (no pack could restore it).
pub(crate) fn required_budget(needed_units: usize) -> Option<usize> {
    let tokens = tokens_for(needed_units.saturating_add(PACK_OVERHEAD_UNITS));
    let padded = tokens.saturating_add(tokens / 8).saturating_add(32);
    let rounded = padded.div_ceil(100).saturating_mul(100).max(100);
    (rounded <= MAX_BUDGET_TOKENS).then_some(rounded)
}

/// `engram-lens pack ...` restoring `expand` for `path` alone under a budget fitting
/// `needed_units`; past the budget ceiling (or for an over-long caller line list), the first
/// `read` page of the span instead. `None` only when no command can return that content.
pub(crate) fn pack_hint(
    path: &str,
    expand: Expand<'_>,
    needed_units: usize,
    pages: &ReadPages,
) -> Option<String> {
    if pages.hint_root().is_suppressed() {
        return None;
    }
    required_budget(needed_units)
        .and_then(|budget| {
            let root = pages.hint_root().as_explicit();
            pack_command(path, expand, budget, root, pages.line_numbers)
        })
        .or_else(|| {
            let (from, to) = expand.read_span();
            pages.hint(path, from, to)
        })
}

fn pack_command(
    path: &str,
    expand: Expand<'_>,
    budget: usize,
    root: Option<&str>,
    line_numbers: bool,
) -> Option<String> {
    let mut out = format!("{PROGRAM} pack");
    if let Some(dir) = root {
        let _ = write!(out, " --root {}", quote_path(dir));
    }
    match expand {
        Expand::WholeFile => {
            let _ = write!(out, " --target {}", quote_path(path));
        }
        Expand::Symbols(symbols, _) => {
            for sym in symbols {
                let _ = write!(out, " --target {}", quote_path(&format!("{path}:{sym}")));
            }
        }
        Expand::Caller(lines) => {
            let _ = write!(out, " --caller {}", quote_path(path));
            if !lines.is_empty() {
                let list = lines
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                if list.len() > MAX_HINT_LINES_BYTES {
                    return None;
                }
                let spec = format!("{path}:{list}");
                let _ = write!(out, " --call-site-lines {}", quote_path(&spec));
            }
        }
    }
    let _ = write!(out, " --budget-tokens {budget}");
    if line_numbers {
        out.push_str(" --line-numbers");
    }
    Some(out)
}

/// Byte length of the longest hint `pack_hint` can produce for `path` and `expand`.
pub(crate) fn pack_hint_upper_len(
    path: &str,
    expand: Expand<'_>,
    root: &HintRoot,
    line_numbers: bool,
) -> usize {
    if root.is_suppressed() {
        return 0;
    }
    let explicit = root.as_explicit();
    let pack = pack_command(path, expand, MAX_BUDGET_TOKENS, explicit, line_numbers)
        .map_or(0, |h| h.len());
    let read = ReadPage {
        from: MAX_READ_LINE,
        to: MAX_READ_LINE,
        max_bytes: Some(MAX_READ_BYTES),
    };
    pack.max(read.command_in(PROGRAM, path, explicit).len())
}

fn join_root(root: Option<&str>, path: &str) -> String {
    match root {
        Some(dir) => {
            let trimmed = dir.trim_end_matches(['/', '\\']);
            if trimmed.is_empty() {
                format!("/{path}")
            } else {
                format!("{trimmed}/{path}")
            }
        }
        None => path.to_owned(),
    }
}

/// Quotes `arg` for a POSIX shell when it holds anything outside a conservative safe set, and
/// prefixes a leading `-` with `./` so it never parses as a flag.
fn quote_path(arg: &str) -> String {
    let arg = if arg.starts_with('-') {
        format!("./{arg}")
    } else {
        arg.to_owned()
    };
    let safe = !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b',' | b'@')
        });
    if safe {
        arg
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
pub(crate) fn pages_of(src: &str) -> ReadPages {
    ReadPages::new(Arc::new(LineIndex::new(src)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short_lines(n: usize) -> ReadPages {
        pages_of(&"x\n".repeat(n))
    }

    #[test]
    fn hints_are_exact_commands_with_quoted_paths() {
        let pages = short_lines(1200);
        let hint = |path, expand, units| pack_hint(path, expand, units, &pages);
        assert_eq!(
            hint("src/foo.rs", Expand::WholeFile, 4000).as_deref(),
            Some("engram-lens pack --target src/foo.rs --budget-tokens 1200")
        );
        let syms = vec!["Engine::start".to_owned(), "run".to_owned()];
        assert_eq!(
            hint("src/a b.rs", Expand::Symbols(&syms, &[]), 400).as_deref(),
            Some(
                "engram-lens pack --target 'src/a b.rs:Engine::start' --target 'src/a b.rs:run' --budget-tokens 200"
            )
        );
        assert_eq!(
            hint("src/c.rs", Expand::Caller(&[3, 9]), 0).as_deref(),
            Some(
                "engram-lens pack --caller src/c.rs --call-site-lines src/c.rs:3,9 --budget-tokens 100"
            )
        );
        assert_eq!(
            hint("src/c.rs", Expand::Caller(&[]), 0).as_deref(),
            Some("engram-lens pack --caller src/c.rs --budget-tokens 100")
        );
        let many: Vec<usize> = (1000..1100).collect();
        assert_eq!(
            hint("src/c.rs", Expand::Caller(&many), 0).as_deref(),
            Some("engram-lens read src/c.rs --from 998 --to 1097")
        );
        assert_eq!(
            pages.hint("README.md", 4, 269).as_deref(),
            Some("engram-lens read README.md --from 4 --to 103")
        );
        assert_eq!(
            pages.hint("it's.rs", 0, 0).as_deref(),
            Some("engram-lens read 'it'\\''s.rs' --from 1 --to 1")
        );
        assert_eq!(pages.hint("a.rs", 1201, 1300), None);
        assert_eq!(quote_path("-x.rs"), "./-x.rs");
    }

    #[test]
    fn read_pages_fit_both_the_line_and_the_byte_ceiling() {
        // 100-line pages of 200-byte lines would print ~20 KB; pages stop under 12,000 bytes.
        let src = format!("{}\n", "y".repeat(199)).repeat(300);
        let pages = pages_of(&src);
        let page = pages.page(91, 300).unwrap();
        let printed: usize = (page.from..=page.to)
            .map(|line| line.to_string().len() + 2 + 200)
            .sum();
        assert!(printed <= READ_PAGE_BYTES, "{page:?}");
        assert!(
            printed + 205 > READ_PAGE_BYTES,
            "page stopped early: {page:?}"
        );
        assert_eq!((page.from, page.to, page.max_bytes), (91, 148, None));
        // One line longer than a page is read alone with an exact byte ceiling.
        let wide = pages_of(&format!("short\n{}\nend\n", "z".repeat(20_000)));
        assert_eq!(
            wide.hint("w.txt", 2, 3).as_deref(),
            Some("engram-lens read w.txt --from 2 --to 2 --max-bytes 20004")
        );
        // A line past what `read` can ever print yields no hint at all.
        let huge = pages_of(&"q".repeat(MAX_READ_BYTES));
        assert_eq!(huge.page(1, 1), None);
        assert_eq!(pages_of("").page(1, 100), None);
    }

    #[test]
    fn budgets_past_the_ceiling_fall_back_to_read_pages() {
        assert_eq!(required_budget(0), Some(100));
        assert_eq!(required_budget(usize::MAX), None);
        let mut prev = 0;
        for units in (0..3_000_000).step_by(9_973) {
            let next = required_budget(units).unwrap();
            assert!(next >= prev && next.is_multiple_of(100));
            assert!(next >= tokens_for(units));
            prev = next;
        }
        // A 5 MB file needs more than 1,000,000 tokens: never suggest a pack that cannot fit.
        let pages = short_lines(1200);
        let whole = pack_hint("big.txt", Expand::WholeFile, 5_000_000, &pages);
        assert_eq!(
            whole.as_deref(),
            Some("engram-lens read big.txt --from 1 --to 100")
        );
        let block = PackedBlock::verbatim("// big.txt:40-90\nx".to_owned(), 40, 90);
        let syms = vec!["giant".to_owned()];
        let symbols = Expand::Symbols(&syms, std::slice::from_ref(&block));
        assert_eq!(
            pack_hint("big.txt", symbols, 5_000_000, &pages).as_deref(),
            Some("engram-lens read big.txt --from 40 --to 90")
        );
        let upper = pack_hint_upper_len("big.txt", Expand::WholeFile, &HintRoot::Local, false);
        assert!(upper >= whole.map_or(0, |h| h.len()));
        assert!(
            upper
                >= pack_hint("big.txt", Expand::WholeFile, 10, &pages)
                    .unwrap()
                    .len()
        );
        let explicit = HintRoot::Explicit("/tmp/my repo".to_owned());
        let rooted = ReadPages::with_root(
            Arc::new(LineIndex::new(&"x\n".repeat(1200))),
            explicit.clone(),
        );
        assert_eq!(
            pack_hint("src/foo.rs", Expand::WholeFile, 4000, &rooted).as_deref(),
            Some("engram-lens pack --root '/tmp/my repo' --target src/foo.rs --budget-tokens 1200")
        );
        assert_eq!(
            pack_hint("src/foo.rs", Expand::WholeFile, 5_000_000, &rooted).as_deref(),
            Some("engram-lens read '/tmp/my repo/src/foo.rs' --from 1 --to 100")
        );
        assert!(
            pack_hint_upper_len("src/foo.rs", Expand::WholeFile, &explicit, false)
                >= pack_hint("src/foo.rs", Expand::WholeFile, 4000, &rooted)
                    .unwrap()
                    .len()
        );
        let suppressed = ReadPages::with_root(
            Arc::new(LineIndex::new(&"x\n".repeat(1200))),
            HintRoot::Suppressed,
        );
        assert_eq!(
            pack_hint("src/foo.rs", Expand::WholeFile, 4000, &suppressed),
            None
        );
        assert_eq!(suppressed.hint("src/foo.rs", 1, 10), None);
        assert_eq!(
            pack_hint_upper_len("src/foo.rs", Expand::WholeFile, &HintRoot::Suppressed, true),
            0
        );
    }

    #[test]
    fn numbered_pack_hints_repeat_the_flag_and_stay_under_their_upper_bound() {
        let index = Arc::new(LineIndex::new(&"x\n".repeat(1200)));
        let syms = vec!["Engine::start".to_owned(), "run".to_owned()];
        let lines = [3usize, 99_999];
        for root in [
            HintRoot::Local,
            HintRoot::Explicit("/tmp/my repo".to_owned()),
        ] {
            let pages = ReadPages::with_root(Arc::clone(&index), root.clone()).numbered(true);
            for expand in [
                Expand::WholeFile,
                Expand::Symbols(&syms, &[]),
                Expand::Caller(&lines),
                Expand::Caller(&[]),
            ] {
                let upper = pack_hint_upper_len("src/a b.rs", expand, &root, true);
                // The largest budget a pack hint can name.
                for needed in [0, 4_000, 3_500_000] {
                    let hint = pack_hint("src/a b.rs", expand, needed, &pages).unwrap();
                    assert!(hint.ends_with(" --line-numbers"), "{hint}");
                    assert!(upper >= hint.len(), "{upper} < {}: {hint}", hint.len());
                }
                assert!(upper >= pack_hint_upper_len("src/a b.rs", expand, &root, false));
            }
            // When the `pack` form is the longest, the bound grows by exactly the flag.
            let many: Vec<String> = (0..12).map(|i| format!("symbol_{i}")).collect();
            let expand = Expand::Symbols(&many, &[]);
            assert_eq!(
                pack_hint_upper_len("src/a b.rs", expand, &root, true),
                pack_hint_upper_len("src/a b.rs", expand, &root, false) + " --line-numbers".len()
            );
            // `read` prints line numbers already.
            let read = pack_hint("src/a b.rs", Expand::WholeFile, 5_000_000, &pages).unwrap();
            assert!(read.starts_with("engram-lens read "), "{read}");
            assert!(!read.contains("--line-numbers"), "{read}");
        }
        assert_eq!(short_lines(1200).prefix_units(), 0);
        assert_eq!(short_lines(10).numbered(true).prefix_units(), 9 * 3 + 4);
    }
}
