//! Progressive AST degradation ladder and call-site reference discovery for `engram-lens pack`.

use super::TargetPlan;
use super::block::whole_file_prefix_units;
use super::budget::{PackedSection, blocks_units};
use super::elide::{FoldAux, KeepPolicy, LadderPlan, LeafInfo, LeafState, LineIndex, Survey};
use super::fold::{
    FileMode, FoldCtx, FoldedFile, Lang, Parsed, check_deadline, hidden_in, node_slice,
    parse_source_for_lang, render_full_file, render_parsed,
};
use super::hint::ReadPages;
use super::read_source;
use super::refs::{collect_text_references, collect_tree_references, is_ident_kind};
use super::tokens::units;
use myelum_core::HintRoot;
use std::{
    cell::{OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    sync::Arc,
    time::Instant,
};

/// A loaded source file parsed lazily on demand for survey, call-site discovery, and ladder rendering.
pub(crate) struct SourceFile {
    pub display: String,
    pub source: String,
    language: Lang,
    parsed: OnceCell<Parsed>,
    raw_tokens: OnceCell<usize>,
    lines: Arc<LineIndex>,
    hint_root: HintRoot,
    line_numbers: bool,
    deadline: Instant,
}

impl SourceFile {
    pub(crate) fn load(
        display: &str,
        canon: &Path,
        hint_root: HintRoot,
        line_numbers: bool,
        deadline: Instant,
    ) -> io::Result<Self> {
        let source = read_source(canon, deadline)?;
        let language = Lang::from_path(canon);
        let lines = Arc::new(LineIndex::new(&source));
        Ok(Self {
            display: display.to_owned(),
            source,
            language,
            parsed: OnceCell::new(),
            raw_tokens: OnceCell::new(),
            lines,
            hint_root,
            line_numbers,
            deadline,
        })
    }

    fn raw_tokens(&self) -> usize {
        *self
            .raw_tokens
            .get_or_init(|| super::tokens::estimate_tokens(&self.source))
    }

    fn parsed(&self) -> io::Result<&Parsed> {
        if let Some(p) = self.parsed.get() {
            return Ok(p);
        }
        let p = parse_source_for_lang(&self.display, self.language, &self.source, self.deadline)?;
        let _ = self.parsed.set(p);
        Ok(self.parsed.get().expect("parsed initialized"))
    }

    /// Budget units of the whole file as emitted, line-number prefixes included.
    pub(crate) fn emitted_units(&self) -> usize {
        let prefixes = if self.line_numbers {
            whole_file_prefix_units(self.lines.line_count())
        } else {
            0
        };
        units(&self.source).saturating_add(prefixes)
    }

    /// Top-level declared symbol names in this file (used to infer caller search symbols).
    pub(crate) fn names(&self) -> BTreeSet<String> {
        if !self.language.has_grammar() {
            return BTreeSet::new();
        }
        let Ok(parsed) = self.parsed() else {
            return BTreeSet::new();
        };
        if !parsed.has_tree() {
            return BTreeSet::new();
        }
        let empty = BTreeSet::new();
        let survey = RefCell::new(Survey::default());
        let mut aux = FoldAux::new(&self.lines, &empty);
        aux.survey = Some(&survey);
        let ctx = FoldCtx {
            src: &self.source,
            display_path: &self.display,
            mode: FileMode::FoldAll,
            deadline: self.deadline,
            aux: &aux,
        };
        let _ = render_parsed(parsed, ctx);
        survey.into_inner().decls
    }

    /// Add 1-based line numbers referencing any symbol in `names` to `out`.
    pub(crate) fn add_reference_lines(
        &self,
        names: &BTreeSet<String>,
        out: &mut BTreeSet<usize>,
    ) -> io::Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        check_deadline(self.deadline)?;
        if self.language.has_grammar()
            && let Some(tree) = self.parsed()?.tree_ref()
        {
            collect_tree_references(
                tree.root_node(),
                &self.source,
                self.language,
                names,
                out,
                self.deadline,
            )
        } else {
            collect_text_references(&self.source, names, out, self.deadline)
        }
    }

    /// Render this file as a folded caller, keeping +-2 context around any `keep_lines`.
    pub(crate) fn caller(&self, keep_lines: &BTreeSet<usize>) -> io::Result<PackedSection> {
        let folded = if keep_lines.is_empty() {
            self.render(FileMode::FoldAll, keep_lines, None)?
        } else {
            let plan = LadderPlan::new(KeepPolicy::KeptWindow, false);
            self.render(FileMode::Ladder(&plan), keep_lines, None)?
        };
        let mut section = self.make_section(Vec::new(), folded);
        section.keep_lines = keep_lines.iter().copied().collect();
        Ok(section)
    }

    /// Render this file as a target under `allocated_units`, degrading by folding bodies if needed.
    pub(crate) fn target(
        &self,
        plan: &TargetPlan,
        changes: Option<&BTreeSet<usize>>,
        skeleton: bool,
        allocated_units: usize,
    ) -> io::Result<PackedSection> {
        let empty = BTreeSet::new();
        let requested_symbols: Vec<String> = plan.symbols.iter().cloned().collect();

        // Always validate explicitly requested symbols even when combined with a whole-file target.
        let explicit_render = if !plan.symbols.is_empty() {
            let rendered = self.render(FileMode::TargetSymbols(&plan.symbols), &empty, None)?;
            for wanted in &plan.symbols {
                if !rendered.found_symbols.contains(wanted) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{}: target symbol '{wanted}' not found", self.display),
                    ));
                }
            }
            Some(rendered)
        } else {
            None
        };

        if skeleton {
            let folded = self.render(FileMode::FoldAll, &empty, None)?;
            return Ok(self.make_section(requested_symbols, folded));
        }

        if let Some(rendered) = explicit_render
            && !plan.whole_file
            && changes.is_none()
        {
            let mut section = self.make_section(requested_symbols, rendered);
            section.symbol_only = true;
            return Ok(section);
        }

        // Whole-file or `--since` target.
        if let Some(changed_lines) = changes {
            let (folded, steps) = self.render_ladder(
                KeepPolicy::KeptFull,
                changed_lines,
                &plan.symbols,
                allocated_units,
            )?;
            let mut section = self.make_section(requested_symbols, folded);
            section.budget_degraded = steps > 0;
            return Ok(section);
        }

        // Plain whole-file target: emit verbatim when it already fits in the allocated budget
        // without paying tree-sitter parse overhead.
        let full = self.render(FileMode::FullFile, &empty, None)?;
        let fits = if myelum_core::tokens::Tokenizer::current()
            == myelum_core::tokens::Tokenizer::Reference
            || self.line_numbers
        {
            blocks_units(&full.blocks) <= allocated_units
        } else {
            self.raw_tokens() <= allocated_units / super::tokens::UNITS_PER_TOKEN
        };
        if fits || !self.language.has_grammar() {
            return Ok(self.make_section(requested_symbols, full));
        }

        let (degraded, steps) =
            self.render_ladder(KeepPolicy::AllFull, &empty, &plan.symbols, allocated_units)?;
        let mut section = self.make_section(requested_symbols, degraded);
        section.budget_degraded = steps > 0 || hidden_in(&section.blocks) > 0;
        Ok(section)
    }

    /// Renders under a ladder plan, applying degradation steps until `allocated_units` fit.
    /// Also returns how many steps were applied.
    fn render_ladder(
        &self,
        policy: KeepPolicy,
        keep_lines: &BTreeSet<usize>,
        target_symbols: &BTreeSet<String>,
        allocated_units: usize,
    ) -> io::Result<(FoldedFile, usize)> {
        if !self.language.has_grammar() {
            let mode = if policy == KeepPolicy::KeptFull && keep_lines.is_empty() {
                FileMode::FoldAll
            } else {
                FileMode::FullFile
            };
            return Ok((self.render(mode, keep_lines, None)?, 0));
        }

        let mut plan = LadderPlan::new(policy, true).with_target_symbols(target_symbols.clone());
        let survey_cell = RefCell::new(Survey::default());
        let mut rendered = self.render(FileMode::Ladder(&plan), keep_lines, Some(&survey_cell))?;
        let mut current_units = blocks_units(&rendered.blocks);
        if current_units <= allocated_units {
            return Ok((rendered, 0));
        }

        let survey = survey_cell.into_inner();
        let ref_counts = self.count_non_test_ident_refs(&survey.leaves)?;
        let steps = plan_degradation_steps(&survey.leaves, &plan, &ref_counts);

        let mut applied = 0usize;
        for (idx, step) in steps.iter().enumerate() {
            if current_units <= allocated_units {
                break;
            }
            plan.overrides.insert(step.id, step.target_state);
            current_units = current_units.saturating_sub(step.savings);
            applied = idx + 1;
        }
        rendered = self.render(FileMode::Ladder(&plan), keep_lines, None)?;

        // Guard against any minor separator rounding by stepping down any remaining candidates.
        for step in &steps[applied..] {
            if blocks_units(&rendered.blocks) <= allocated_units {
                break;
            }
            plan.overrides.insert(step.id, step.target_state);
            applied += 1;
            rendered = self.render(FileMode::Ladder(&plan), keep_lines, None)?;
        }
        Ok((rendered, applied))
    }

    fn render(
        &self,
        mode: FileMode<'_>,
        keep_lines: &BTreeSet<usize>,
        survey: Option<&RefCell<Survey>>,
    ) -> io::Result<FoldedFile> {
        let mut aux = FoldAux::new(&self.lines, keep_lines);
        aux.survey = survey;
        aux.numbered = self.line_numbers;
        let ctx = FoldCtx {
            src: &self.source,
            display_path: &self.display,
            mode,
            deadline: self.deadline,
            aux: &aux,
        };
        if matches!(mode, FileMode::FullFile) {
            return render_full_file(self.language, ctx);
        }
        render_parsed(self.parsed()?, ctx)
    }

    fn make_section(&self, symbols: Vec<String>, folded: FoldedFile) -> PackedSection {
        PackedSection {
            display: self.display.clone(),
            language: folded.language.as_str(),
            symbols,
            raw_bytes: self.source.len(),
            raw_tokens: self.raw_tokens(),
            blocks: folded.blocks,
            folded_items: folded.folded_items,
            fallback_truncated: folded.fallback_truncated,
            symbol_only: false,
            budget_degraded: false,
            keep_lines: Vec::new(),
            pages: ReadPages::with_root(Arc::clone(&self.lines), self.hint_root.clone())
                .numbered(self.line_numbers),
            caller_score: 0,
        }
    }

    fn count_non_test_ident_refs(
        &self,
        leaves: &[LeafInfo],
    ) -> io::Result<BTreeMap<String, usize>> {
        let tracked: BTreeSet<String> = leaves
            .iter()
            .filter(|leaf| !leaf.is_test)
            .filter_map(|leaf| leaf.name.clone())
            .collect();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        if tracked.is_empty() || !self.language.has_grammar() {
            return Ok(counts);
        }
        let Some(tree) = self.parsed()?.tree_ref() else {
            return Ok(counts);
        };
        let test_ids: BTreeSet<usize> = leaves
            .iter()
            .filter(|leaf| leaf.is_test)
            .map(|leaf| leaf.id)
            .collect();
        let mut cursor = tree.root_node().walk();
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps.is_multiple_of(4096) {
                check_deadline(self.deadline)?;
            }
            let node = cursor.node();
            let skip_children = test_ids.contains(&node.start_byte());
            if !skip_children && is_ident_kind(self.language, node.kind()) {
                let text = node_slice(node, &self.source).trim();
                if tracked.contains(text) {
                    *counts.entry(text.to_owned()).or_default() += 1;
                }
            }
            if !skip_children && cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(counts);
                }
            }
        }
    }
}

struct DegradationStep {
    id: usize,
    target_state: LeafState,
    savings: usize,
    /// Smaller key degrades FIRST.
    key: (u8, usize, usize),
}

fn plan_degradation_steps(
    leaves: &[LeafInfo],
    initial: &LadderPlan,
    ref_counts: &BTreeMap<String, usize>,
) -> Vec<DegradationStep> {
    let mut steps = Vec::new();
    let total = leaves.len();
    for (pos, leaf) in leaves.iter().enumerate() {
        let current = initial.state(leaf.id, leaf.has_keep);
        if current == LeafState::Fold {
            continue;
        }
        // Subtract 1 for the item's own declaration occurrence.
        let refs = leaf
            .name
            .as_deref()
            .and_then(|n| ref_counts.get(n))
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        // Reverse position breaks ties by folding later items first while keeping early items intact.
        let rev_pos = total.saturating_sub(pos);

        if leaf.is_test {
            let savings = leaf.full_units.saturating_sub(leaf.fold_units);
            if savings > 0 {
                steps.push(DegradationStep {
                    id: leaf.id,
                    target_state: LeafState::Fold,
                    savings,
                    key: (0, 0, rev_pos),
                });
            }
            continue;
        }

        if leaf.has_keep {
            if current == LeafState::Full && leaf.window_units < leaf.full_units {
                steps.push(DegradationStep {
                    id: leaf.id,
                    target_state: LeafState::Window,
                    savings: leaf.full_units.saturating_sub(leaf.window_units),
                    key: (3, refs, rev_pos),
                });
                if leaf.fold_units < leaf.window_units {
                    steps.push(DegradationStep {
                        id: leaf.id,
                        target_state: LeafState::Fold,
                        savings: leaf.window_units.saturating_sub(leaf.fold_units),
                        key: (4, refs, rev_pos),
                    });
                }
            } else if leaf.fold_units < leaf.full_units {
                steps.push(DegradationStep {
                    id: leaf.id,
                    target_state: LeafState::Fold,
                    savings: leaf.full_units.saturating_sub(leaf.fold_units),
                    key: (4, refs, rev_pos),
                });
            }
            continue;
        }

        let savings = leaf.full_units.saturating_sub(leaf.fold_units);
        if savings == 0 {
            continue;
        }
        let tier = if leaf.is_pub { 2 } else { 1 };
        steps.push(DegradationStep {
            id: leaf.id,
            target_state: LeafState::Fold,
            savings,
            key: (tier, refs, rev_pos),
        });
    }
    steps.sort_by_key(|step| step.key);
    steps
}
