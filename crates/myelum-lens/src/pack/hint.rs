//! Exact, runnable expand hints for sections `engram-lens pack` folded, clipped or omitted.
//!
//! Every hint is a complete command line for the `engram-lens` binary (also reachable through
//! the `myelum` multi-call compatibility name), with paths relative to the pack root and
//! shell-quoted when they hold anything beyond a conservative safe character set.

use super::tokens::tokens_for;
use super::window::CONTEXT_LINES;
use std::fmt::Write as _;

/// The binary every hint invokes.
pub(crate) const PROGRAM: &str = "engram-lens";
/// Hard ceiling accepted by `--budget-tokens`.
const MAX_BUDGET_TOKENS: usize = 1_000_000;
/// A call-site line list longer than this falls back to a `read` range hint.
const MAX_HINT_LINES_BYTES: usize = 120;
/// Units a single-file pack adds around its content (location header, separators, newline).
const PACK_OVERHEAD_UNITS: usize = 64;

/// What an expand hint restores for one section.
#[derive(Clone, Copy)]
pub(crate) enum Expand<'a> {
    /// The whole file, verbatim when the suggested budget allows.
    WholeFile,
    /// The requested symbols in full, with siblings folded.
    Symbols(&'a [String]),
    /// The folded caller with its call-site windows.
    Caller(&'a [usize]),
}

/// A budget (in tokens) comfortably above `needed_units`, rounded up to a multiple of 100.
pub(crate) fn suggest_budget(needed_units: usize) -> usize {
    let tokens = tokens_for(needed_units.saturating_add(PACK_OVERHEAD_UNITS));
    let padded = tokens.saturating_add(tokens / 8).saturating_add(32);
    padded
        .div_ceil(100)
        .saturating_mul(100)
        .clamp(100, MAX_BUDGET_TOKENS)
}

/// `engram-lens pack ...` restoring `expand` for `path` alone under a budget fitting `needed_units`.
pub(crate) fn pack_hint(path: &str, expand: Expand<'_>, needed_units: usize) -> String {
    let mut out = format!("{PROGRAM} pack");
    match expand {
        Expand::WholeFile => {
            let _ = write!(out, " --target {}", quote_path(path));
        }
        Expand::Symbols(symbols) => {
            for sym in symbols {
                let _ = write!(out, " --target {}", quote_path(&format!("{path}:{sym}")));
            }
        }
        Expand::Caller(lines) => {
            let _ = write!(out, " --caller {}", quote_path(path));
            if let (Some(&lo), Some(&hi)) = (lines.iter().min(), lines.iter().max()) {
                let list = lines
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                if list.len() > MAX_HINT_LINES_BYTES {
                    let from = lo.saturating_sub(CONTEXT_LINES).max(1);
                    return read_hint(path, from, hi.saturating_add(CONTEXT_LINES));
                }
                let spec = format!("{path}:{list}");
                let _ = write!(out, " --call-site-lines {}", quote_path(&spec));
            }
        }
    }
    let _ = write!(out, " --budget-tokens {}", suggest_budget(needed_units));
    out
}

/// Byte length of the longest hint `pack_hint` can produce for `path` and `expand`.
pub(crate) fn pack_hint_upper_len(path: &str, expand: Expand<'_>) -> usize {
    pack_hint(path, expand, usize::MAX).len()
}

/// Default line ceiling of `engram-lens read`; hints never promise more lines than one page.
const DEFAULT_READ_PAGE_LINES: usize = 100;

/// `engram-lens read <path> --from <from> --to <to>` bounded to one default `read` page (<=100 lines).
pub(crate) fn read_hint(path: &str, from: usize, to: usize) -> String {
    let from = from.max(1);
    let page_end = to
        .max(from)
        .min(from.saturating_add(DEFAULT_READ_PAGE_LINES - 1));
    format!(
        "{PROGRAM} read {} --from {from} --to {page_end}",
        quote_path(path),
    )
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
mod tests {
    use super::*;

    #[test]
    fn hints_are_exact_commands_with_quoted_paths() {
        assert_eq!(
            pack_hint("src/foo.rs", Expand::WholeFile, 4000),
            "engram-lens pack --target src/foo.rs --budget-tokens 1200"
        );
        let syms = vec!["Engine::start".to_owned(), "run".to_owned()];
        assert_eq!(
            pack_hint("src/a b.rs", Expand::Symbols(&syms), 400),
            "engram-lens pack --target 'src/a b.rs:Engine::start' --target 'src/a b.rs:run' --budget-tokens 200"
        );
        assert_eq!(
            pack_hint("src/c.rs", Expand::Caller(&[3, 9]), 0),
            "engram-lens pack --caller src/c.rs --call-site-lines src/c.rs:3,9 --budget-tokens 100"
        );
        assert_eq!(
            pack_hint("src/c.rs", Expand::Caller(&[]), 0),
            "engram-lens pack --caller src/c.rs --budget-tokens 100"
        );
        let many: Vec<usize> = (1000..1100).collect();
        assert_eq!(
            pack_hint("src/c.rs", Expand::Caller(&many), 0),
            "engram-lens read src/c.rs --from 998 --to 1097"
        );
        assert_eq!(
            read_hint("README.md", 4, 269),
            "engram-lens read README.md --from 4 --to 103"
        );
        assert_eq!(
            read_hint("it's.rs", 0, 0),
            "engram-lens read 'it'\\''s.rs' --from 1 --to 1"
        );
        assert_eq!(quote_path("-x.rs"), "./-x.rs");
    }

    #[test]
    fn suggested_budgets_are_bounded_and_monotonic() {
        assert_eq!(suggest_budget(0), 100);
        assert_eq!(suggest_budget(usize::MAX), MAX_BUDGET_TOKENS);
        let mut prev = 0;
        for units in (0..200_000).step_by(997) {
            let next = suggest_budget(units);
            assert!(next >= prev && next.is_multiple_of(100));
            assert!(next >= tokens_for(units));
            prev = next;
        }
        let upper = pack_hint_upper_len("src/foo.rs", Expand::WholeFile);
        assert_eq!(
            upper,
            pack_hint("src/foo.rs", Expand::WholeFile, usize::MAX).len()
        );
        assert!(upper >= pack_hint("src/foo.rs", Expand::WholeFile, 10).len());
    }
}
