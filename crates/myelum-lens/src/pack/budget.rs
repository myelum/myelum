//! Deterministic token budget enforcement and text/JSON rendering for `engram-lens pack`.

use super::fold::{PackedBlock, clip_utf8};
use super::sig::clip_block_on_line_boundary;
use super::tokens::{TOKEN_ESTIMATOR, UNITS_PER_TOKEN, tokens_for, units};
use crate::doctor::json_str;
use std::fmt::Write as _;

pub(crate) struct PackedSection {
    pub display: String,
    pub language: &'static str,
    pub symbols: Vec<String>,
    pub raw_bytes: usize,
    pub blocks: Vec<PackedBlock>,
    pub folded_items: usize,
}

struct EmittedSection {
    display: String,
    language: &'static str,
    symbols: Vec<String>,
    raw_bytes: usize,
    content: String,
    truncated: bool,
}

pub(crate) struct PackOutcome {
    pub budget_tokens: usize,
    pub raw_tokens: usize,
    pub emitted_tokens: usize,
    pub truncated: bool,
    pub truncated_callers: usize,
    pub folded_items: usize,
    targets: Vec<EmittedSection>,
    callers: Vec<EmittedSection>,
    pub text: String,
}

/// Budget units required by `blocks` joined with `\n\n`.
pub(crate) fn blocks_units(blocks: &[PackedBlock]) -> usize {
    let mut total = 0usize;
    for (idx, block) in blocks.iter().enumerate() {
        if idx > 0 {
            total = total.saturating_add(2);
        }
        total = total.saturating_add(units(&block.text));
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

/// Bytes needed for the caller truncation footer plus its separating blank line.
pub(crate) fn caller_footer_reserve(callers_len: usize, budget_tokens: usize) -> usize {
    format_footer(callers_len.max(1), budget_tokens, true)
        .len()
        .saturating_add(2)
}

/// Assemble target and caller blocks strictly within `budget_tokens` (`ceil(bytes / 4)`).
pub(crate) fn assemble_within_budget(
    targets: Vec<PackedSection>,
    callers: Vec<PackedSection>,
    budget_tokens: usize,
) -> PackOutcome {
    let budget_bytes = budget_tokens.saturating_mul(UNITS_PER_TOKEN);
    let raw_bytes: usize = targets
        .iter()
        .chain(callers.iter())
        .map(|s| s.raw_bytes)
        .sum();
    let raw_tokens = tokens_for(raw_bytes);
    let folded_items: usize = targets
        .iter()
        .chain(callers.iter())
        .map(|s| s.folded_items)
        .sum();

    let full_text = join_all_sections(&targets, &callers);
    if units(&full_text) <= budget_bytes {
        let emitted_tokens = tokens_for(units(&full_text));
        return PackOutcome {
            budget_tokens,
            raw_tokens,
            emitted_tokens,
            truncated: folded_items > 0,
            truncated_callers: 0,
            folded_items,
            targets: targets.into_iter().map(into_full_emitted).collect(),
            callers: callers.into_iter().map(into_full_emitted).collect(),
            text: full_text,
        };
    }

    let target_footer = format_footer(0, budget_tokens, false);
    let max_footer_len = if callers.is_empty() {
        target_footer.len()
    } else {
        format_footer(callers.len().max(1), budget_tokens, true)
            .len()
            .max(target_footer.len())
    };
    let content_cap = budget_bytes.saturating_sub(max_footer_len.saturating_add(2));

    let mut text = String::with_capacity(budget_bytes.min(full_text.len()));
    let (emitted_targets, target_overflow) = pack_targets(targets, content_cap, &mut text);
    let (emitted_callers, truncated_callers) =
        pack_callers(callers, content_cap, target_overflow, &mut text);

    let footer = format_footer(truncated_callers, budget_tokens, truncated_callers > 0);
    append_footer(&mut text, &footer, budget_bytes);
    if units(&text) < budget_bytes && !text.ends_with('\n') {
        text.push('\n');
    }

    let emitted_tokens = tokens_for(units(&text));
    PackOutcome {
        budget_tokens,
        raw_tokens,
        emitted_tokens,
        truncated: true,
        truncated_callers,
        folded_items,
        targets: emitted_targets,
        callers: emitted_callers,
        text,
    }
}

fn allocate_phase(
    targets: &[PackedSection],
    want_target: bool,
    content_cap: usize,
    used_bytes: &mut usize,
    kept_slots: &mut [Vec<Option<String>>],
    section_clipped: &mut [bool],
) -> bool {
    for (s_idx, section) in targets.iter().enumerate() {
        for (b_idx, block) in section.blocks.iter().enumerate() {
            if block.is_target != want_target {
                continue;
            }
            let sep_len = if *used_bytes == 0 { 0 } else { 2 };
            let next_len = used_bytes
                .saturating_add(sep_len)
                .saturating_add(units(&block.text));
            if next_len <= content_cap {
                kept_slots[s_idx][b_idx] = Some(block.text.clone());
                *used_bytes = next_len;
            } else {
                if want_target {
                    section_clipped[s_idx] = true;
                    let avail = content_cap.saturating_sub(used_bytes.saturating_add(sep_len));
                    let clipped = clip_block_on_line_boundary(&block.text, avail, section.language);
                    if !clipped.is_empty() {
                        *used_bytes = used_bytes
                            .saturating_add(sep_len)
                            .saturating_add(units(&clipped));
                        kept_slots[s_idx][b_idx] = Some(clipped);
                    }
                }
                return true;
            }
        }
    }
    false
}

/// Prioritize targeted symbol blocks (`is_target == true`) ahead of folded siblings so late
/// targeted symbols are never evicted by earlier folded siblings under a tight budget.
fn pack_targets(
    targets: Vec<PackedSection>,
    content_cap: usize,
    text: &mut String,
) -> (Vec<EmittedSection>, bool) {
    let mut kept_slots: Vec<Vec<Option<String>>> =
        targets.iter().map(|s| vec![None; s.blocks.len()]).collect();
    let mut section_clipped = vec![false; targets.len()];
    let mut used_bytes = 0usize;

    let target_overflow = allocate_phase(
        &targets,
        true,
        content_cap,
        &mut used_bytes,
        &mut kept_slots,
        &mut section_clipped,
    );
    let sibling_overflow = !target_overflow
        && allocate_phase(
            &targets,
            false,
            content_cap,
            &mut used_bytes,
            &mut kept_slots,
            &mut section_clipped,
        );

    let mut emitted = Vec::with_capacity(targets.len());
    for ((section, slots), clipped) in targets.into_iter().zip(kept_slots).zip(section_clipped) {
        let mut truncated = clipped || section.folded_items > 0;
        let mut parts = Vec::new();
        for slot in slots {
            match slot {
                Some(b) => parts.push(b),
                None => truncated = true,
            }
        }
        let content = parts.join("\n\n");
        if !content.is_empty() {
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&content);
        }
        emitted.push(EmittedSection {
            display: section.display,
            language: section.language,
            symbols: section.symbols,
            raw_bytes: section.raw_bytes,
            content,
            truncated,
        });
    }
    (emitted, target_overflow || sibling_overflow)
}

fn pack_callers(
    callers: Vec<PackedSection>,
    content_cap: usize,
    initial_overflow: bool,
    text: &mut String,
) -> (Vec<EmittedSection>, usize) {
    let mut emitted_callers = Vec::with_capacity(callers.len());
    let mut truncated_callers = 0usize;
    let mut caller_overflow = initial_overflow;

    for section in callers {
        if caller_overflow {
            truncated_callers = truncated_callers.saturating_add(1);
            emitted_callers.push(EmittedSection {
                display: section.display,
                language: section.language,
                symbols: Vec::new(),
                raw_bytes: section.raw_bytes,
                content: String::new(),
                truncated: true,
            });
            continue;
        }
        let outer_sep_len = if text.is_empty() { 0 } else { 2 };
        let mut kept = String::new();
        let mut section_truncated = false;
        for block in &section.blocks {
            let inner_sep = if kept.is_empty() { "" } else { "\n\n" };
            let next_len = units(text)
                .saturating_add(outer_sep_len)
                .saturating_add(units(&kept))
                .saturating_add(inner_sep.len())
                .saturating_add(units(&block.text));
            if next_len <= content_cap {
                kept.push_str(inner_sep);
                kept.push_str(&block.text);
            } else {
                section_truncated = true;
                caller_overflow = true;
                break;
            }
        }
        if !kept.is_empty() {
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&kept);
        }
        if section_truncated {
            truncated_callers = truncated_callers.saturating_add(1);
        }
        emitted_callers.push(EmittedSection {
            display: section.display,
            language: section.language,
            symbols: Vec::new(),
            raw_bytes: section.raw_bytes,
            content: kept,
            truncated: section_truncated,
        });
    }
    (emitted_callers, truncated_callers)
}

fn join_blocks(blocks: &[PackedBlock]) -> String {
    blocks
        .iter()
        .map(|b| b.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn join_all_sections(targets: &[PackedSection], callers: &[PackedSection]) -> String {
    let mut joined = targets
        .iter()
        .chain(callers.iter())
        .filter(|s| !s.blocks.is_empty())
        .map(|s| join_blocks(&s.blocks))
        .collect::<Vec<_>>()
        .join("\n\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn into_full_emitted(section: PackedSection) -> EmittedSection {
    let content = join_blocks(&section.blocks);
    EmittedSection {
        display: section.display,
        language: section.language,
        symbols: section.symbols,
        raw_bytes: section.raw_bytes,
        content,
        truncated: section.folded_items > 0,
    }
}

fn append_footer(text: &mut String, footer: &str, budget_bytes: usize) {
    let cur = units(text);
    if !text.is_empty() && cur.saturating_add(2).saturating_add(footer.len()) <= budget_bytes {
        text.push_str("\n\n");
        text.push_str(footer);
    } else if text.is_empty() && footer.len() <= budget_bytes {
        text.push_str(footer);
    } else if !text.is_empty() && cur.saturating_add(1).saturating_add(footer.len()) <= budget_bytes
    {
        text.push('\n');
        text.push_str(footer);
    } else {
        *text = clip_utf8(footer, budget_bytes).to_owned();
    }
}

fn format_footer(truncated_callers: usize, budget_tokens: usize, has_callers: bool) -> String {
    if has_callers {
        format!(
            "// [truncated_callers: {truncated_callers} caller(s) omitted or truncated; budget_tokens={budget_tokens}]"
        )
    } else {
        format!("// [truncated: target output clipped; budget_tokens={budget_tokens}]")
    }
}

pub(crate) fn render_json(outcome: &PackOutcome) -> String {
    let reduction_pct = if outcome.raw_tokens == 0 {
        0.0
    } else {
        ((1.0 - (outcome.emitted_tokens as f64 / outcome.raw_tokens as f64)) * 100.0)
            .clamp(0.0, 100.0)
    };
    let mut out = String::with_capacity(outcome.text.len().saturating_add(512));
    let _ = write!(
        out,
        "{{\n  \"schema\": \"engram-lens.pack.v1\",\n  \"budget_tokens\": {},\n  \"token_estimator\": {},\n  \"raw_tokens\": {},\n  \"emitted_tokens\": {},\n  \"reduction_pct\": {:.1},\n  \"truncated\": {},\n  \"truncated_callers\": {},\n  \"folded_items\": {},\n  \"targets\": [\n",
        outcome.budget_tokens,
        json_str(TOKEN_ESTIMATOR),
        outcome.raw_tokens,
        outcome.emitted_tokens,
        reduction_pct,
        outcome.truncated,
        outcome.truncated_callers,
        outcome.folded_items,
    );
    write_sections_json(&mut out, &outcome.targets, true);
    out.push_str("  ],\n  \"callers\": [\n");
    write_sections_json(&mut out, &outcome.callers, false);
    let _ = write!(out, "  ],\n  \"text\": {}\n}}\n", json_str(&outcome.text));
    out
}

fn write_sections_json(out: &mut String, sections: &[EmittedSection], include_symbols: bool) {
    for (idx, s) in sections.iter().enumerate() {
        let sep = if idx + 1 < sections.len() { "," } else { "" };
        let _ = write!(
            out,
            "    {{\n      \"path\": {},\n      \"language\": {},\n",
            json_str(&s.display),
            json_str(s.language),
        );
        if include_symbols {
            let syms = s
                .symbols
                .iter()
                .map(|sym| json_str(sym))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "      \"symbols\": [{syms}],");
        }
        let _ = write!(
            out,
            "      \"raw_bytes\": {},\n      \"emitted_bytes\": {},\n      \"truncated\": {},\n      \"content\": {}\n    }}{sep}\n",
            s.raw_bytes,
            s.content.len(),
            s.truncated,
            json_str(&s.content),
        );
    }
}
