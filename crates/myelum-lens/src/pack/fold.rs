//! Deterministic tree-sitter AST folding dispatcher and shared tree helpers.

pub(crate) use super::elide::{FoldAux, LadderPlan, hidden_by, hidden_in};
pub(crate) use super::sig::{
    SigStyle, byte_slice, clip_utf8, collapse_signature_for, format_full_block,
    format_indented_full_block, line_range,
};
pub(crate) use super::trivia::{Trivia, extract_body_safety_comments};
use super::{fold_js, fold_py, fold_rust};
use std::{
    collections::BTreeSet, fmt::Write as _, io, ops::ControlFlow, path::Path, time::Instant,
};
use tree_sitter::{Language, Node, ParseOptions, ParseState, Parser, Point, Tree};

const MAX_FALLBACK_LINES: usize = 24;
const MAX_FALLBACK_LINE_BYTES: usize = 160;
const MAX_AST_DEPTH: usize = 128;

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
    /// Every line after the one-line location header is a verbatim source line, in order.
    pub verbatim: bool,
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

    /// Number of source lines this block stands for (0 when unknown).
    pub(crate) fn source_lines(&self) -> usize {
        if self.first_line == 0 {
            0
        } else {
            self.last_line - self.first_line + 1
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Jsx,
    Python,
    Unsupported,
}

impl Lang {
    pub(crate) fn from_path(path: &Path) -> Self {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return Self::Unsupported;
        };
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "ts" | "mts" | "cts" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "js" | "mjs" | "cjs" => Self::JavaScript,
            "jsx" => Self::Jsx,
            "py" | "pyi" => Self::Python,
            _ => Self::Unsupported,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Jsx => "jsx",
            Self::Python => "python",
            Self::Unsupported => "text",
        }
    }

    fn ts_language(self) -> Option<Language> {
        match self {
            Self::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
            Self::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
            Self::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
            Self::JavaScript | Self::Jsx => Some(tree_sitter_javascript::LANGUAGE.into()),
            Self::Python => Some(tree_sitter_python::LANGUAGE.into()),
            Self::Unsupported => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FileMode<'a> {
    FullFile,
    TargetSymbols(&'a BTreeSet<String>),
    FoldAll,
    /// Per-item full, windowed or folded rendering chosen by a degradation ladder plan.
    Ladder(&'a LadderPlan),
}

impl FileMode<'_> {
    pub(crate) fn has_target_symbols(self) -> bool {
        match self {
            Self::TargetSymbols(wanted) => !wanted.is_empty(),
            Self::Ladder(plan) => !plan.target_symbols.is_empty(),
            Self::FullFile | Self::FoldAll => false,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FoldCtx<'a> {
    pub src: &'a str,
    pub display_path: &'a str,
    pub mode: FileMode<'a>,
    pub deadline: Instant,
    pub aux: &'a FoldAux<'a>,
}

impl FoldCtx<'_> {
    /// Suffix of a fold marker: folds made to save tokens or by `--since` say so.
    pub(crate) fn fold_word(self) -> &'static str {
        match self.mode {
            FileMode::Ladder(plan) if plan.note => " folded",
            _ => "",
        }
    }

    /// Records a name declared at the top level of the file during a survey pass.
    pub(crate) fn declare(self, name: &str) {
        if let Some(survey) = self.aux.survey {
            survey.borrow_mut().decls.insert(name.to_owned());
        }
    }
}

pub(crate) struct FoldedFile {
    pub language: Lang,
    pub blocks: Vec<PackedBlock>,
    pub found_symbols: BTreeSet<String>,
    /// Items a noted ladder plan folded or windowed in this render.
    pub folded_items: usize,
}

/// A source file parsed once and rendered as often as the ladder needs.
pub(crate) struct Parsed {
    pub language: Lang,
    tree: Option<Tree>,
}

impl Parsed {
    /// True when the file has a grammar, so items can be folded individually.
    pub(crate) fn has_tree(&self) -> bool {
        self.tree.is_some()
    }

    pub(crate) fn tree_ref(&self) -> Option<&Tree> {
        self.tree.as_ref()
    }
}

/// Parses `source` unless `mode` emits the file verbatim or the language has no grammar.
pub(crate) fn parse_source(
    display_path: &str,
    path: &Path,
    source: &str,
    mode: FileMode<'_>,
    deadline: Instant,
) -> io::Result<Parsed> {
    check_deadline(deadline)?;
    let language = Lang::from_path(path);
    let tree = match language.ts_language() {
        Some(ts_lang) if !matches!(mode, FileMode::FullFile) => Some(parse_with_deadline(
            display_path,
            source,
            &ts_lang,
            deadline,
        )?),
        _ => None,
    };
    Ok(Parsed { language, tree })
}

/// Renders a parsed file under `ctx.mode`.
pub(crate) fn render_parsed(parsed: &Parsed, ctx: FoldCtx<'_>) -> io::Result<FoldedFile> {
    check_deadline(ctx.deadline)?;
    let (language, source, display_path) = (parsed.language, ctx.src, ctx.display_path);
    if matches!(ctx.mode, FileMode::FullFile) {
        let block = if source.is_empty() {
            PackedBlock::target(format!("// {display_path} (empty)"))
        } else {
            let total_lines = source.lines().count().max(1);
            let text =
                format_full_block(display_path, 1, total_lines, source.trim_end_matches('\n'));
            PackedBlock::verbatim(text, 1, total_lines)
        };
        return Ok(FoldedFile {
            language,
            blocks: vec![block],
            found_symbols: BTreeSet::new(),
            folded_items: 0,
        });
    }
    let Some(tree) = &parsed.tree else {
        if let FileMode::TargetSymbols(syms) = ctx.mode
            && !syms.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{display_path}: unsupported language for symbol target extraction"),
            ));
        }
        return Ok(fallback_fold(display_path, language, source));
    };

    let mut blocks = Vec::new();
    let mut found_symbols = BTreeSet::new();
    match language {
        Lang::Rust => fold_rust::fold_tree(tree.root_node(), ctx, &mut blocks, &mut found_symbols)?,
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Jsx => {
            fold_js::fold_tree(tree.root_node(), ctx, &mut blocks, &mut found_symbols)?
        }
        Lang::Python => fold_py::fold_tree(tree.root_node(), ctx, &mut blocks, &mut found_symbols)?,
        Lang::Unsupported => {}
    }

    // A file whose only output would be omission markers shows its first lines instead.
    if blocks.iter().all(|b| b.is_marker) && !source.trim().is_empty() {
        return Ok(fallback_fold(display_path, language, source));
    }
    Ok(FoldedFile {
        language,
        blocks,
        found_symbols,
        folded_items: ctx.aux.folded.get(),
    })
}

fn parse_with_deadline(
    display_path: &str,
    source: &str,
    ts_lang: &Language,
    deadline: Instant,
) -> io::Result<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(ts_lang)
        .map_err(|e| io::Error::other(format!("tree-sitter language error: {e}")))?;
    let src_bytes = source.as_bytes();
    let mut timed_out = false;
    let mut progress = |_state: &ParseState| {
        if Instant::now() >= deadline {
            timed_out = true;
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let opts = ParseOptions::new().progress_callback(&mut progress);
    let mut read_cb = |byte: usize, _pos: Point| src_bytes.get(byte..).unwrap_or(&[]);
    let tree = parser.parse_with_options(&mut read_cb, None, Some(opts));
    if timed_out {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "pack timed out"));
    }
    tree.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{display_path}: failed to parse source"),
        )
    })
}

pub(crate) fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "pack timed out"));
    }
    Ok(())
}

pub(crate) fn within_depth(depth: usize) -> bool {
    depth <= MAX_AST_DEPTH
}

pub(crate) fn node_slice<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    byte_slice(src, node.start_byte(), node.end_byte())
}

pub(crate) fn line_count(node: Node<'_>) -> usize {
    node.end_position()
        .row
        .saturating_sub(node.start_position().row)
        + 1
}

pub(crate) fn has_blank_line_between(src: &str, prev_end: usize, next_start: usize) -> bool {
    byte_slice(src, prev_end, next_start)
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        >= 2
}

pub(crate) fn join_enclosing(parent: Option<&str>, child: Option<&str>) -> Option<String> {
    match (parent, child) {
        (Some(p), Some(c)) if !p.is_empty() && !c.is_empty() => Some(format!("{p}::{c}")),
        (_, Some(c)) if !c.is_empty() => Some(c.to_owned()),
        (Some(p), _) if !p.is_empty() => Some(p.to_owned()),
        _ => None,
    }
}

/// Match requested target symbols by bare name or qualified `Parent::name`, recording matched keys.
pub(crate) fn match_target_symbol(
    mode: FileMode<'_>,
    name: &str,
    enclosing: Option<&str>,
    found: &mut BTreeSet<String>,
) -> bool {
    let wanted = match mode {
        FileMode::TargetSymbols(wanted) => wanted,
        FileMode::Ladder(plan) if !plan.target_symbols.is_empty() => &plan.target_symbols,
        _ => return false,
    };
    let mut matched = false;
    if let Some(parent) = enclosing {
        let qualified = format!("{parent}::{name}");
        if wanted.contains(&qualified) {
            found.insert(qualified);
            matched = true;
        }
        if let Some(short_parent) = parent.rsplit("::").next()
            && short_parent != parent
        {
            let short_qual = format!("{short_parent}::{name}");
            if wanted.contains(&short_qual) {
                found.insert(short_qual);
                matched = true;
            }
        }
    }
    if wanted.contains(name) {
        found.insert(name.to_owned());
        matched = true;
    }
    matched
}

fn fallback_fold(display_path: &str, language: Lang, source: &str) -> FoldedFile {
    let all_lines: Vec<&str> = source.lines().collect();
    let total = all_lines.len();
    if total == 0 {
        return FoldedFile {
            language,
            blocks: Vec::new(),
            found_symbols: BTreeSet::new(),
            folded_items: 0,
        };
    }
    let kept: Vec<&str> = all_lines
        .iter()
        .take(MAX_FALLBACK_LINES)
        .map(|line| clip_utf8(line, MAX_FALLBACK_LINE_BYTES))
        .collect();
    let shown = kept.len();
    let mut block = format!(
        "// {display_path}:{}\n{}",
        line_range(1, shown),
        kept.join("\n")
    );
    if total > shown {
        let _ = write!(block, "\n// /* ... {} more lines */", total - shown);
    }
    let cut_lines = all_lines
        .iter()
        .take(MAX_FALLBACK_LINES)
        .filter(|line| line.len() > MAX_FALLBACK_LINE_BYTES)
        .count();
    let hidden = (total - shown).saturating_add(cut_lines);
    FoldedFile {
        language,
        blocks: vec![PackedBlock::folded(block).covering(1, total, hidden)],
        found_symbols: BTreeSet::new(),
        folded_items: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parse_with_deadline_cancels_via_progress_callback() {
        let mut big = String::new();
        for i in 0..300 {
            let _ = writeln!(big, "pub fn f_{i}(x: i32) -> i32 {{ x + {i} }}");
        }
        let lang: Language = tree_sitter_rust::LANGUAGE.into();
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let err = parse_with_deadline("big.rs", &big, &lang, expired).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
