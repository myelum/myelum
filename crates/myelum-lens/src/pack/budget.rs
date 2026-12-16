//! Deterministic token budget enforcement for `engram-lens pack`.
//!
//! The final prompt text, footer included, must fit the active tokenizer budget.

use super::clip::clip_block;
use super::fold::{PackedBlock, clip_utf8};
use super::hint::{Expand, ReadPages, pack_hint};
use super::report::{PackReport, SectionCompleteness, SectionReport};
use super::tokens::estimate_tokens;
use super::tokens::{UNITS_PER_TOKEN, tokens_for, units};
use myelum_core::tokens::Tokenizer;
use std::borrow::Cow;

/// Upper bound on top-level `expand_hints` entries.
const MAX_EXPAND_HINTS: usize = 16;
const EXPAND_SEP: &str = "; expand: ";

pub(crate) struct PackedSection {
    pub display: String,
    pub language: &'static str,
    pub symbols: Vec<String>,
    pub raw_bytes: usize,
    pub raw_tokens: usize,
    pub blocks: Vec<PackedBlock>,
    pub folded_items: usize,
    /// `fallback_fold` omitted or clipped lines on an unsupported/marker-only file.
    pub fallback_truncated: bool,
    /// A target requested only by symbol: its expand hint re-packs those symbols alone.
    pub symbol_only: bool,
    /// The degradation ladder folded or elided lines to fit the allocated budget.
    pub budget_degraded: bool,
    /// Caller lines kept visible (call sites and references), for caller expand hints.
    pub keep_lines: Vec<usize>,
    /// Source line layout, so `read` hints only promise lines one page returns in full.
    pub pages: ReadPages,
    /// Static cross-reference and module-proximity relevance score for caller ranking.
    pub caller_score: u64,
}

impl PackedSection {
    /// The expand hint this section gets when budget assembly clips or omits it.
    pub(crate) fn degraded_hint(&self, is_caller: bool) -> Option<String> {
        if is_caller {
            self.hint(Expand::Caller(&self.keep_lines), blocks_units(&self.blocks))
        } else if self.symbol_only {
            let expand = Expand::Symbols(&self.symbols, &self.blocks);
            self.hint(expand, blocks_units(&self.blocks))
        } else {
            self.whole_file_hint()
        }
    }

    fn whole_file_hint(&self) -> Option<String> {
        let needed = self.raw_bytes.saturating_add(self.pages.prefix_units());
        self.hint(Expand::WholeFile, needed)
    }

    fn hint(&self, expand: Expand<'_>, needed_units: usize) -> Option<String> {
        pack_hint(&self.display, expand, needed_units, &self.pages)
    }
}

/// What budget assembly did with one block.
pub(super) enum Slot {
    Kept,
    Clipped { text: String, lost_lines: usize },
    Dropped,
}

/// Running size of the emitted content, with `\n\n` between consecutive blocks.
pub(super) struct Ledger {
    used: usize,
    blocks: usize,
    cap: usize,
}

impl Ledger {
    pub(super) fn room(&self) -> usize {
        let sep = if self.blocks > 0 { 2 } else { 0 };
        self.cap.saturating_sub(self.used.saturating_add(sep))
    }

    pub(super) fn take(&mut self, len: usize) -> bool {
        if len > self.room() {
            return false;
        }
        let sep = if self.blocks > 0 { 2 } else { 0 };
        self.used = self.used.saturating_add(sep).saturating_add(len);
        self.blocks += 1;
        true
    }
}

/// Budget units required by `blocks` joined with `\n\n`.
pub(crate) fn blocks_units(blocks: &[PackedBlock]) -> usize {
    let mut total = 0usize;
    for (idx, block) in blocks.iter().enumerate() {
        if idx > 0 {
            total = total.saturating_add(2);
        }
        total = total.saturating_add(block.units());
    }
    total
}

/// Budget units required by `sections` joined with `\n\n`.
pub(crate) fn section_units(sections: &[PackedSection]) -> usize {
    let mut total = 0usize;
    let mut emitted = 0usize;
    for section in sections {
        if section.blocks.is_empty() {
            continue;
        }
        if emitted > 0 {
            total = total.saturating_add(2);
        }
        total = total.saturating_add(blocks_units(&section.blocks));
        emitted += 1;
    }
    total
}

fn footer_base(degraded: usize, callers: usize, budget_tokens: usize) -> String {
    format!(
        "// [truncated: {degraded} target(s) degraded, {callers} caller(s) omitted or truncated; budget_tokens={budget_tokens}"
    )
}

fn footer_short(budget_tokens: usize) -> String {
    format!("// [truncated; budget_tokens={budget_tokens}]")
}

/// Bytes reserved for the truncation footer plus its separating blank line. The footer never
/// claims more than a quarter (with an expand hint) or a third (counts only) of the budget.
pub(crate) fn footer_reserve(
    budget_tokens: usize,
    targets: usize,
    callers: usize,
    max_hint_len: usize,
) -> usize {
    let budget_bytes = budget_tokens.saturating_mul(UNITS_PER_TOKEN);
    let plain = footer_base(targets, callers, budget_tokens).len() + 1;
    let hinted = plain + EXPAND_SEP.len() + max_hint_len;
    let footer = if max_hint_len > 0 && (hinted + 2).saturating_mul(4) <= budget_bytes {
        hinted
    } else if (plain + 2).saturating_mul(3) <= budget_bytes {
        plain
    } else {
        footer_short(budget_tokens).len()
    };
    footer + 2
}

/// Placement uses byte offsets, including UTF-8 clipping and line ranges. BPE joins
/// are non-additive. Reuse the parsed sections and measure each complete candidate.
pub(crate) fn assemble_within_budget(
    targets: Vec<PackedSection>,
    callers: Vec<PackedSection>,
    budget_tokens: usize,
) -> PackReport {
    let mut ceiling = budget_tokens.saturating_mul(UNITS_PER_TOKEN);
    if Tokenizer::current() != Tokenizer::Reference {
        // Both embedded vocabularies have at most 128 ordinary bytes per token.
        ceiling = joined_units(&targets, &callers).min(budget_tokens.saturating_mul(128));
    }
    for _ in 0..8 {
        let report = place(&targets, &callers, budget_tokens, ceiling);
        if report.emitted_tokens <= budget_tokens {
            return report;
        }
        ceiling = (report.text.len().saturating_mul(budget_tokens) / report.emitted_tokens)
            .max("// [truncated]".len());
    }
    // Each ordinary BPE token consumes at least a byte. A complete marker always fits.
    let mut minimal = place(&targets, &callers, budget_tokens, budget_tokens);
    if budget_tokens < "// [truncated]".len() {
        minimal = place(&targets, &callers, budget_tokens, 0);
        minimal.text = "// [truncated]".to_owned();
        minimal.emitted_tokens = estimate_tokens(&minimal.text);
    }
    minimal
}

fn place(
    targets: &[PackedSection],
    callers: &[PackedSection],
    budget_tokens: usize,
    budget_bytes: usize,
) -> PackReport {
    let all_kept = |sections: &[PackedSection]| -> Vec<Vec<Slot>> {
        sections
            .iter()
            .map(|s| s.blocks.iter().map(|_| Slot::Kept).collect())
            .collect()
    };
    if joined_units(targets, callers) <= budget_bytes {
        let (t_slots, c_slots) = (all_kept(targets), all_kept(callers));
        return finish(
            targets,
            t_slots,
            callers,
            c_slots,
            budget_tokens,
            false,
            budget_bytes,
        );
    }

    let max_hint = targets
        .iter()
        .map(|s| s.degraded_hint(false).map_or(0, |h| h.len()))
        .chain(
            callers
                .iter()
                .map(|s| s.degraded_hint(true).map_or(0, |h| h.len())),
        )
        .max()
        .unwrap_or(0);
    let reserve = footer_reserve(budget_tokens, targets.len(), callers.len(), max_hint);
    let mut ledger = Ledger {
        used: 0,
        blocks: 0,
        cap: budget_bytes.saturating_sub(reserve),
    };
    let (t_slots, overflow) = place_targets(targets, &mut ledger);
    let c_slots = super::submodular::place_callers_submodular(callers, &mut ledger, overflow);
    finish(
        targets,
        t_slots,
        callers,
        c_slots,
        budget_tokens,
        true,
        budget_bytes,
    )
}

/// Places targeted symbol blocks (`is_target == true`) ahead of folded siblings so late targeted
/// symbols are never evicted by earlier folded siblings under a tight budget. Only targeted
/// blocks are clipped; anything after the first overflow is dropped.
fn place_targets(targets: &[PackedSection], ledger: &mut Ledger) -> (Vec<Vec<Slot>>, bool) {
    let mut slots: Vec<Vec<Slot>> = targets
        .iter()
        .map(|s| s.blocks.iter().map(|_| Slot::Dropped).collect())
        .collect();
    for want_target in [true, false] {
        for (s_idx, section) in targets.iter().enumerate() {
            for (b_idx, block) in section.blocks.iter().enumerate() {
                if block.is_target != want_target {
                    continue;
                }
                if ledger.take(block.units()) {
                    slots[s_idx][b_idx] = Slot::Kept;
                    continue;
                }
                if want_target {
                    let (room, lang) = (ledger.room(), section.language);
                    let clipped = clip_block(block, room, lang, &section.display, &section.pages);
                    if !clipped.text.is_empty() && ledger.take(units(&clipped.text)) {
                        slots[s_idx][b_idx] = Slot::Clipped {
                            text: clipped.text,
                            lost_lines: clipped.lost_lines,
                        };
                    }
                }
                return (slots, true);
            }
        }
    }
    (slots, false)
}

fn finish(
    targets: &[PackedSection],
    t_slots: Vec<Vec<Slot>>,
    callers: &[PackedSection],
    c_slots: Vec<Vec<Slot>>,
    budget_tokens: usize,
    clipped_path: bool,
    budget_bytes: usize,
) -> PackReport {
    let raw_bytes = targets
        .iter()
        .chain(callers)
        .fold(0usize, |acc, s| acc.saturating_add(s.raw_bytes));
    let folded_items = targets
        .iter()
        .chain(callers)
        .fold(0usize, |acc, s| acc.saturating_add(s.folded_items));
    let any_fallback_truncated = targets.iter().chain(callers).any(|s| s.fallback_truncated);
    let mut hints: Vec<String> = Vec::new();
    let mut push_hint = |hint: &Option<String>| {
        if let Some(hint) = hint
            && hints.len() < MAX_EXPAND_HINTS
            && !hints.contains(hint)
        {
            hints.push(hint.clone());
        }
    };
    let mut degraded_targets = 0usize;
    let mut target_reports = Vec::with_capacity(targets.len());
    for (section, slots) in targets.iter().zip(t_slots) {
        let report = section_report(section, &slots, false);
        if report.budget_degraded {
            degraded_targets += 1;
            push_hint(&report.expand_hint);
        }
        target_reports.push(report);
    }
    let mut truncated_callers = 0usize;
    let mut caller_reports = Vec::with_capacity(callers.len());
    for (section, slots) in callers.iter().zip(c_slots) {
        let report = section_report(section, &slots, true);
        if report.budget_degraded {
            truncated_callers += 1;
            push_hint(&report.expand_hint);
        }
        caller_reports.push(report);
    }

    let mut text = target_reports
        .iter()
        .chain(&caller_reports)
        .map(|r| r.content.as_str())
        .filter(|c| !c.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");

    if clipped_path {
        let base = footer_base(degraded_targets, truncated_callers, budget_tokens);
        let mut tiers: Vec<String> = hints
            .iter()
            .map(|hint| format!("{base}{EXPAND_SEP}{hint}]"))
            .collect();
        tiers.push(format!("{base}]"));
        tiers.push(footer_short(budget_tokens));
        tiers.push("// [truncated]".to_owned());
        append_footer(&mut text, &tiers, budget_bytes);
        if units(&text) < budget_bytes && !text.ends_with('\n') {
            text.push('\n');
        }
    } else if !text.is_empty() {
        text.push('\n');
    }
    PackReport {
        budget_tokens,
        raw_tokens: if Tokenizer::current() == Tokenizer::Reference {
            tokens_for(raw_bytes)
        } else {
            targets.iter().chain(callers).map(|s| s.raw_tokens).sum()
        },
        emitted_tokens: estimate_tokens(&text),
        truncated: clipped_path || folded_items > 0 || any_fallback_truncated,
        degraded_targets,
        truncated_callers,
        folded_items,
        targets: target_reports,
        callers: caller_reports,
        expand_hints: hints,
        text,
    }
}

/// Builds the report of one section from its assembly slots.
fn section_report(section: &PackedSection, slots: &[Slot], is_caller: bool) -> SectionReport {
    let mut parts: Vec<Cow<'_, str>> = Vec::with_capacity(slots.len());
    let mut omitted_lines = 0usize;
    let mut cut = false;
    for (block, slot) in section.blocks.iter().zip(slots) {
        let lost = match slot {
            Slot::Kept => {
                parts.push(block.render());
                block.hidden_lines
            }
            Slot::Clipped { text, lost_lines } => {
                parts.push(Cow::Borrowed(text.as_str()));
                cut = true;
                *lost_lines
            }
            Slot::Dropped => {
                cut = true;
                block.source_lines()
            }
        };
        omitted_lines = omitted_lines.saturating_add(lost);
    }
    let content = parts.join("\n\n");
    let completeness = if section.blocks.is_empty() {
        SectionCompleteness::Full
    } else if content.is_empty() {
        SectionCompleteness::Omitted
    } else if cut {
        SectionCompleteness::Clipped
    } else if omitted_lines > 0 || section.folded_items > 0 {
        SectionCompleteness::Folded
    } else {
        SectionCompleteness::Full
    };
    let expand_hint = match completeness {
        SectionCompleteness::Full => None,
        SectionCompleteness::Folded => section.whole_file_hint(),
        SectionCompleteness::Clipped | SectionCompleteness::Omitted => {
            section.degraded_hint(is_caller)
        }
    };
    let lost = matches!(
        completeness,
        SectionCompleteness::Clipped | SectionCompleteness::Omitted
    );
    let budget_degraded = if is_caller {
        lost
    } else {
        lost || (section.budget_degraded && completeness != SectionCompleteness::Full)
    };
    SectionReport {
        raw_tokens: section.raw_tokens,
        emitted_bytes: content.len(),
        emitted_tokens: estimate_tokens(&content),
        truncated: cut || section.folded_items > 0 || section.fallback_truncated,
        budget_degraded,
        completeness,
        folded_items: section.folded_items,
        omitted_lines,
        expand_hint,
        read_page: section.pages.page(1, usize::MAX),
        line_number_bytes: section.pages.prefix_units(),
        content,
        path: section.display.clone(),
        language: section.language,
        symbols: section.symbols.clone(),
        raw_bytes: section.raw_bytes,
    }
}

/// Units of every non-empty section joined with `\n\n`, plus the trailing newline.
fn joined_units(targets: &[PackedSection], callers: &[PackedSection]) -> usize {
    let mut total = 0usize;
    let mut emitted = 0usize;
    for section in targets.iter().chain(callers) {
        if section.blocks.is_empty() {
            continue;
        }
        if emitted > 0 {
            total = total.saturating_add(2);
        }
        total = total.saturating_add(blocks_units(&section.blocks));
        emitted += 1;
    }
    total + usize::from(emitted > 0)
}

/// Appends the most informative footer tier that fits after `text`; when none fits, the text is
/// replaced by the shortest tier cut to the budget so the invariant always holds.
fn append_footer(text: &mut String, tiers: &[String], budget_bytes: usize) {
    let cur = units(text);
    for footer in tiers {
        if text.is_empty() {
            if footer.len() <= budget_bytes {
                text.push_str(footer);
                return;
            }
            continue;
        }
        for sep in ["\n\n", "\n"] {
            if cur.saturating_add(sep.len()).saturating_add(footer.len()) <= budget_bytes {
                text.push_str(sep);
                text.push_str(footer);
                return;
            }
        }
    }
    let shortest = tiers.last().map_or("", String::as_str);
    *text = clip_utf8(shortest, budget_bytes).to_owned();
}
