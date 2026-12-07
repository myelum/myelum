//! Progressive AST degradation ladder and call-site reference discovery for `engram-lens pack`.

use super::TargetPlan;
use super::budget::{PackedSection, blocks_units};
use super::elide::{FoldAux, KeepPolicy, LadderPlan, LeafInfo, LeafState, LineIndex, Survey};
use super::fold::{
    FileMode, FoldCtx, FoldedFile, Lang, Parsed, check_deadline, node_slice, parse_source,
    render_parsed,
};
use super::read_source;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    time::Instant,
};

/// A loaded, parsed source file ready for survey, call-site discovery, and ladder rendering.
pub(crate) struct SourceFile {
    pub display: String,
    pub source: String,
    parsed: Parsed,
    lines: LineIndex,
    deadline: Instant,
}

impl SourceFile {
    pub(crate) fn load(display: &str, canon: &Path, deadline: Instant) -> io::Result<Self> {
        let source = read_source(canon, deadline)?;
        let parsed = parse_source(display, canon, &source, FileMode::FoldAll, deadline)?;
        let lines = LineIndex::new(&source);
        Ok(Self {
            display: display.to_owned(),
            source,
            parsed,
            lines,
            deadline,
        })
    }

    /// Top-level declared symbol names in this file (used to infer caller search symbols).
    pub(crate) fn names(&self) -> BTreeSet<String> {
        if !self.parsed.has_tree() {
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
        let _ = render_parsed(&self.parsed, ctx);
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
        if let Some(tree) = self.parsed.tree_ref() {
            collect_tree_references(
                tree.root_node(),
                &self.source,
                self.parsed.language,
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
        Ok(self.make_section(Vec::new(), folded))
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
            return Ok(self.make_section(requested_symbols, rendered));
        }

        // Whole-file or `--since` target.
        if let Some(changed_lines) = changes {
            let folded = self.render_ladder(
                KeepPolicy::KeptFull,
                changed_lines,
                &plan.symbols,
                allocated_units,
            )?;
            return Ok(self.make_section(requested_symbols, folded));
        }

        // Plain whole-file target: emit verbatim when it already fits in the allocated budget.
        let full = self.render(FileMode::FullFile, &empty, None)?;
        if blocks_units(&full.blocks) <= allocated_units || !self.parsed.has_tree() {
            return Ok(self.make_section(requested_symbols, full));
        }

        let degraded =
            self.render_ladder(KeepPolicy::AllFull, &empty, &plan.symbols, allocated_units)?;
        Ok(self.make_section(requested_symbols, degraded))
    }

    fn render_ladder(
        &self,
        policy: KeepPolicy,
        keep_lines: &BTreeSet<usize>,
        target_symbols: &BTreeSet<String>,
        allocated_units: usize,
    ) -> io::Result<FoldedFile> {
        if !self.parsed.has_tree() {
            let mode = if policy == KeepPolicy::KeptFull && keep_lines.is_empty() {
                FileMode::FoldAll
            } else {
                FileMode::FullFile
            };
            return self.render(mode, keep_lines, None);
        }

        let mut plan = LadderPlan::new(policy, true).with_target_symbols(target_symbols.clone());
        let survey_cell = RefCell::new(Survey::default());
        let mut rendered = self.render(FileMode::Ladder(&plan), keep_lines, Some(&survey_cell))?;
        let mut current_units = blocks_units(&rendered.blocks);
        if current_units <= allocated_units {
            return Ok(rendered);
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
            rendered = self.render(FileMode::Ladder(&plan), keep_lines, None)?;
        }
        Ok(rendered)
    }

    fn render(
        &self,
        mode: FileMode<'_>,
        keep_lines: &BTreeSet<usize>,
        survey: Option<&RefCell<Survey>>,
    ) -> io::Result<FoldedFile> {
        let mut aux = FoldAux::new(&self.lines, keep_lines);
        aux.survey = survey;
        let ctx = FoldCtx {
            src: &self.source,
            display_path: &self.display,
            mode,
            deadline: self.deadline,
            aux: &aux,
        };
        render_parsed(&self.parsed, ctx)
    }

    fn make_section(&self, symbols: Vec<String>, folded: FoldedFile) -> PackedSection {
        PackedSection {
            display: self.display.clone(),
            language: folded.language.as_str(),
            symbols,
            raw_bytes: self.source.len(),
            blocks: folded.blocks,
            folded_items: folded.folded_items,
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
        if tracked.is_empty() {
            return Ok(counts);
        }
        let Some(tree) = self.parsed.tree_ref() else {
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
            if !skip_children && is_ident_kind(self.parsed.language, node.kind()) {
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

fn is_ident_kind(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Rust => matches!(
            kind,
            "identifier" | "type_identifier" | "field_identifier" | "shorthand_field_identifier"
        ),
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Jsx => matches!(
            kind,
            "identifier"
                | "property_identifier"
                | "type_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ),
        Lang::Python => kind == "identifier",
        Lang::Unsupported => false,
    }
}

fn collect_tree_references(
    root: tree_sitter::Node<'_>,
    src: &str,
    lang: Lang,
    names: &BTreeSet<String>,
    out: &mut BTreeSet<usize>,
    deadline: Instant,
) -> io::Result<()> {
    let mut cursor = root.walk();
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps.is_multiple_of(4096) {
            check_deadline(deadline)?;
        }
        let node = cursor.node();
        if is_ident_kind(lang, node.kind()) {
            let text = node_slice(node, src).trim();
            if names.contains(text) {
                out.insert(node.start_position().row + 1);
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Ok(());
            }
        }
    }
}

fn collect_text_references(
    src: &str,
    names: &BTreeSet<String>,
    out: &mut BTreeSet<usize>,
    deadline: Instant,
) -> io::Result<()> {
    for (idx, line) in src.lines().enumerate() {
        if idx.is_multiple_of(512) {
            check_deadline(deadline)?;
        }
        for token in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if !token.is_empty() && names.contains(token) {
                out.insert(idx + 1);
                break;
            }
        }
    }
    Ok(())
}
