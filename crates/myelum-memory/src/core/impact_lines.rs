//! Pure deterministic Rust-aware line-budget calculator for D923 `engram impact --blast`.
//!
//! Zero SQL, filesystem, git subprocess, harness names, or system clock access.

use crate::contract::{ImpactLineBudget, LineBudgetStatus};

/// Reference soft product-line limit (advisory unless a repo opts in to strict enforcement).
pub const SOFT_LINE_LIMIT: usize = 450;
/// Reference split threshold used only when a repo enables strict line-budget enforcement.
pub const SPLIT_THRESHOLD: usize = 550;
/// Reference hard product-line cap (advisory headroom unless a repo enables strict enforcement).
pub const HARD_LINE_LIMIT: usize = 600;

/// Optional repository-configured file-size thresholds and enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineBudgetPolicy {
    pub soft_limit: usize,
    pub split_threshold: usize,
    pub hard_limit: usize,
    pub enforce_blocker: bool,
}

impl LineBudgetPolicy {
    /// Default advisory measurement policy (never emits a universal `SPLIT_REQUIRED` blocker).
    #[must_use]
    pub const fn advisory() -> Self {
        Self {
            soft_limit: SOFT_LINE_LIMIT,
            split_threshold: SPLIT_THRESHOLD,
            hard_limit: HARD_LINE_LIMIT,
            enforce_blocker: false,
        }
    }

    /// Opt-in strict repository policy that flags `SPLIT_REQUIRED` at `split_threshold`.
    #[must_use]
    pub const fn strict(soft_limit: usize, split_threshold: usize, hard_limit: usize) -> Self {
        Self {
            soft_limit,
            split_threshold,
            hard_limit,
            enforce_blocker: true,
        }
    }
}

/// Measures `(total_lines, product_lines)` for a file.
///
/// For Rust (`.rs`) files, `product_lines` counts every line outside actual inline
/// `#[cfg(test)]` `mod ... { ... }` blocks (preserving lexical state across block comments,
/// strings, and raw strings). For non-Rust files, `product_lines == total_lines`.
#[must_use]
pub fn measure_product_lines(path: &str, text: &str) -> (usize, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let product_lines = if path.ends_with(".rs") {
        count_rust_product_lines(&lines)
    } else {
        total_lines
    };
    (total_lines, product_lines)
}

/// Computes advisory `ImpactLineBudget` purely from file path and UTF-8 text.
///
/// Without an explicit opt-in [`LineBudgetPolicy`], large files are reported as `WATCH`
/// (advisory measurement) and never trigger a hard-coded `SPLIT_REQUIRED` blocker.
#[must_use]
pub fn compute_line_budget(path: &str, text: &str) -> ImpactLineBudget {
    compute_line_budget_with_policy(path, text, None)
}

/// Computes `ImpactLineBudget` using an optional repository-configured [`LineBudgetPolicy`].
#[must_use]
pub fn compute_line_budget_with_policy(
    path: &str,
    text: &str,
    policy: Option<&LineBudgetPolicy>,
) -> ImpactLineBudget {
    let (total_lines, product_lines) = measure_product_lines(path, text);
    let active = policy.copied().unwrap_or_else(LineBudgetPolicy::advisory);
    let hard_i64 = i64::try_from(active.hard_limit).unwrap_or(i64::MAX);
    let prod_i64 = i64::try_from(product_lines).unwrap_or(i64::MAX);
    let headroom_to_hard = hard_i64.saturating_sub(prod_i64);
    let status = if active.enforce_blocker && product_lines >= active.split_threshold {
        LineBudgetStatus::SplitRequired
    } else if product_lines >= active.soft_limit {
        LineBudgetStatus::Watch
    } else {
        LineBudgetStatus::Ok
    };
    ImpactLineBudget {
        total_lines,
        product_lines,
        soft_limit: active.soft_limit,
        hard_limit: active.hard_limit,
        headroom_to_hard,
        status,
    }
}

/// Counts lines outside all actual inline Rust `#[cfg(test)] ... mod <name> { ... }` blocks,
/// maintaining lexical state continuously from line 0 so commented or string-embedded
/// `#[cfg(test)]` text is never misclassified.
fn count_rust_product_lines(lines: &[&str]) -> usize {
    let mut lex = RustLexState::default();
    let mut product = 0;
    let mut i = 0;
    while i < lines.len() {
        if lex.is_normal()
            && is_cfg_test_attr_start(lines[i].trim_start())
            && let Some((end_idx, end_col)) = find_inline_test_mod_end(lines, i)
        {
            // Advance lexical state over any trailing text after closing `}` on `end_idx`.
            // If non-whitespace, non-comment code follows `}` on that line, count it as a product line.
            if lex.advance_slice_has_code(&lines[end_idx][end_col..]) {
                product += 1;
            }
            i = end_idx + 1;
            continue;
        }
        let _ = lex.advance_slice_has_code(lines[i]);
        product += 1;
        i += 1;
    }
    product
}

fn is_cfg_test_attr_start(trimmed: &str) -> bool {
    trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test,")
}

/// If the `#[cfg(test)]` attribute at `start` attaches to an inline `mod <name> { ... }` block
/// (either on the same line or on a subsequent line after attributes/comments), returns
/// `(end_line_idx, byte_col_after_closing_brace)`. Returns `None` for standalone items and
/// external `mod tests;` declarations.
fn find_inline_test_mod_end(lines: &[&str], start: usize) -> Option<(usize, usize)> {
    let (mod_line, mod_col) = locate_attached_mod(lines, start)?;
    let mut lex = RustLexState::default();
    let mut brace_depth: usize = 0;
    let mut saw_open = false;

    for (idx, line) in lines.iter().enumerate().skip(mod_line) {
        let start_col = if idx == mod_line { mod_col } else { 0 };
        match lex.scan_mod_slice(line, start_col, &mut brace_depth, &mut saw_open) {
            ScanOutcome::ExternalMod => return None,
            ScanOutcome::ClosedAt(col) => return Some((idx, col)),
            ScanOutcome::Continue => {}
        }
    }
    saw_open.then(|| (lines.len().saturating_sub(1), lines[lines.len() - 1].len()))
}

/// Walks past `#[cfg(test)]` and any intervening attributes, whitespace, or comments (on the same
/// line or following lines) to locate the attached `mod` keyword, returning `(line_idx, byte_col)`.
fn locate_attached_mod(lines: &[&str], start: usize) -> Option<(usize, usize)> {
    let first_col = lines[start].len() - lines[start].trim_start().len();
    let mut line_idx = start;
    let mut col = first_col;
    let mut attr_depth: usize = 0;
    let mut block_comment: usize = 0;

    while line_idx < lines.len() {
        let line = lines[line_idx];
        let b = line.as_bytes();
        if col >= b.len() {
            line_idx += 1;
            col = 0;
            continue;
        }
        if block_comment > 0 {
            col = step_comment_only(b, col, &mut block_comment);
            continue;
        }
        if attr_depth > 0 {
            col = step_attr_brackets(b, col, &mut attr_depth);
            continue;
        }
        if b[col].is_ascii_whitespace() {
            col += 1;
            continue;
        }
        if b.get(col..col + 2) == Some(b"//") {
            line_idx += 1;
            col = 0;
            continue;
        }
        if b.get(col..col + 2) == Some(b"/*") {
            block_comment = 1;
            col += 2;
            continue;
        }
        if b.get(col..col + 2) == Some(b"#[") {
            attr_depth = 1;
            col += 2;
            continue;
        }
        return is_mod_decl_prefix(&line[col..]).then_some((line_idx, col));
    }
    None
}

fn is_mod_decl_prefix(rest: &str) -> bool {
    rest.starts_with("mod ")
        || rest.starts_with("pub mod ")
        || rest.starts_with("pub(crate) mod ")
        || rest.starts_with("pub(super) mod ")
        || (rest.starts_with("pub(in ") && rest.contains(") mod "))
}

fn step_comment_only(b: &[u8], col: usize, depth: &mut usize) -> usize {
    if b.get(col..col + 2) == Some(b"/*") {
        *depth += 1;
        return col + 2;
    }
    if b.get(col..col + 2) == Some(b"*/") {
        *depth -= 1;
        return col + 2;
    }
    col + 1
}

fn step_attr_brackets(b: &[u8], col: usize, depth: &mut usize) -> usize {
    match b[col] {
        b'[' => *depth = depth.saturating_add(1),
        b']' => *depth = depth.saturating_sub(1),
        _ => {}
    }
    col + 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanOutcome {
    Continue,
    ClosedAt(usize),
    ExternalMod,
}

#[derive(Debug, Default)]
struct RustLexState {
    block_comment_depth: usize,
    in_string: bool,
    raw_string_hashes: Option<usize>,
}

impl RustLexState {
    const fn is_normal(&self) -> bool {
        self.block_comment_depth == 0 && !self.in_string && self.raw_string_hashes.is_none()
    }

    /// Advances lexical state across a slice and returns `true` iff any non-whitespace,
    /// non-comment token appears outside block/line comments.
    fn advance_slice_has_code(&mut self, slice: &str) -> bool {
        let b = slice.as_bytes();
        let mut i = 0;
        let mut has_code = false;
        while i < b.len() {
            if self.block_comment_depth > 0 {
                i = self.step_block_comment(b, i);
                continue;
            }
            if let Some(hashes) = self.raw_string_hashes {
                has_code = true;
                i = self.step_raw_string(b, i, hashes);
                continue;
            }
            if self.in_string {
                has_code = true;
                i = self.step_string(b, i);
                continue;
            }
            if b.get(i..i + 2) == Some(b"//") {
                break;
            }
            if b.get(i..i + 2) == Some(b"/*") {
                self.block_comment_depth = 1;
                i += 2;
                continue;
            }
            if b[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            has_code = true;
            i = self.step_non_code(b, i).unwrap_or(i + 1);
        }
        has_code
    }

    fn step_non_code(&mut self, b: &[u8], i: usize) -> Option<usize> {
        if self.block_comment_depth > 0 {
            return Some(self.step_block_comment(b, i));
        }
        if let Some(hashes) = self.raw_string_hashes {
            return Some(self.step_raw_string(b, i, hashes));
        }
        if self.in_string {
            return Some(self.step_string(b, i));
        }
        if b.get(i..i + 2) == Some(b"/*") {
            self.block_comment_depth = 1;
            return Some(i + 2);
        }
        if let Some((hashes, next_i)) = try_raw_string_start(b, i) {
            self.raw_string_hashes = Some(hashes);
            return Some(next_i);
        }
        if b[i] == b'"' {
            self.in_string = true;
            return Some(i + 1);
        }
        if b[i] == b'\'' {
            return try_skip_char_literal(b, i);
        }
        None
    }

    fn step_block_comment(&mut self, b: &[u8], i: usize) -> usize {
        if b.get(i..i + 2) == Some(b"/*") {
            self.block_comment_depth += 1;
            return i + 2;
        }
        if b.get(i..i + 2) == Some(b"*/") {
            self.block_comment_depth -= 1;
            return i + 2;
        }
        i + 1
    }

    fn step_raw_string(&mut self, b: &[u8], i: usize, hashes: usize) -> usize {
        let closes = b[i] == b'"'
            && b.get(i + 1..i + 1 + hashes)
                .is_some_and(|s| s.iter().all(|&c| c == b'#'));
        if closes {
            self.raw_string_hashes = None;
            return i + 1 + hashes;
        }
        i + 1
    }

    fn step_string(&mut self, b: &[u8], i: usize) -> usize {
        if b[i] == b'\\' {
            return i + 2;
        }
        self.in_string = b[i] != b'"';
        i + 1
    }

    fn scan_mod_slice(
        &mut self,
        line: &str,
        start_col: usize,
        brace_depth: &mut usize,
        saw_open: &mut bool,
    ) -> ScanOutcome {
        let b = line.as_bytes();
        let mut i = start_col;
        while i < b.len() {
            if let Some(next_i) = self.step_non_code(b, i) {
                i = next_i;
                continue;
            }
            if b.get(i..i + 2) == Some(b"//") {
                break;
            }
            match step_brace_byte(b[i], brace_depth, saw_open) {
                BraceStep::ExternalMod => return ScanOutcome::ExternalMod,
                BraceStep::Closed => return ScanOutcome::ClosedAt(i + 1),
                BraceStep::Next => i += 1,
            }
        }
        ScanOutcome::Continue
    }
}

enum BraceStep {
    Next,
    Closed,
    ExternalMod,
}

fn step_brace_byte(byte: u8, brace_depth: &mut usize, saw_open: &mut bool) -> BraceStep {
    match byte {
        b';' if !*saw_open => BraceStep::ExternalMod,
        b'{' => {
            *saw_open = true;
            *brace_depth = brace_depth.saturating_add(1);
            BraceStep::Next
        }
        b'}' if *saw_open => {
            *brace_depth = brace_depth.saturating_sub(1);
            if *brace_depth == 0 {
                BraceStep::Closed
            } else {
                BraceStep::Next
            }
        }
        _ => BraceStep::Next,
    }
}

fn try_raw_string_start(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let start = if b[i] == b'r' {
        i + 1
    } else if b[i] == b'b' && b.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
        return None;
    }
    let mut j = start;
    while j < b.len() && b[j] == b'#' {
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j - start, j + 1))
}

fn try_skip_char_literal(b: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= b.len() {
        return None;
    }
    if b[i + 1] == b'\\' {
        let mut j = i + 2;
        while j < b.len() && j <= i + 10 {
            if b[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        return None;
    }
    let rest = std::str::from_utf8(&b[i + 1..]).ok()?;
    let ch = rest.chars().next()?;
    let close_idx = i + 1 + ch.len_utf8();
    (b.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_external_files_are_advisory_watch_by_default_never_split_required() {
        let gin_go = "func handle() {}\n".repeat(861);
        let gin_budget = compute_line_budget("gin.go", &gin_go);
        assert_eq!(gin_budget.total_lines, 861);
        assert_eq!(gin_budget.product_lines, 861);
        assert_eq!(gin_budget.status, LineBudgetStatus::Watch);

        let flask_app = "def route():\n    pass\n".repeat(843);
        let flask_budget = compute_line_budget("src/flask/app.py", &flask_app);
        assert_eq!(flask_budget.total_lines, 1_686);
        assert_eq!(flask_budget.product_lines, 1_686);
        assert_eq!(flask_budget.status, LineBudgetStatus::Watch);
    }

    #[test]
    fn opt_in_strict_policy_enforces_configured_split_threshold() {
        let policy = LineBudgetPolicy::strict(450, 550, 600);
        let rust_560 = "pub fn f() {}\n".repeat(560);
        let strict = compute_line_budget_with_policy("src/big.rs", &rust_560, Some(&policy));
        assert_eq!(strict.status, LineBudgetStatus::SplitRequired);

        let custom = LineBudgetPolicy::strict(800, 1_000, 1_200);
        let gin_go = "func handle() {}\n".repeat(861);
        let gin_custom = compute_line_budget_with_policy("gin.go", &gin_go, Some(&custom));
        assert_eq!(gin_custom.status, LineBudgetStatus::Watch);
        assert_eq!(gin_custom.soft_limit, 800);
        assert_eq!(gin_custom.hard_limit, 1_200);
        assert_eq!(gin_custom.headroom_to_hard, 339);

        let flask_app = "x = 1\n".repeat(1_686);
        let flask_custom =
            compute_line_budget_with_policy("src/flask/app.py", &flask_app, Some(&custom));
        assert_eq!(flask_custom.status, LineBudgetStatus::SplitRequired);
    }
}
