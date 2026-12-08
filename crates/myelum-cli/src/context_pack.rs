//! Single-pass `engram-lens pack` calls for `myelum context` via `pack_in_process_detailed`.
//!
//! Reads completeness, budget degradation, and raw token counts directly from `engram_lens`
//! without JSON re-parsing or a second pack pass.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use engram_lens::{
    CallSiteLines, PackArgs, PackFormat, PackReport as LensPackReport, ReadPage,
    SectionCompleteness, SectionReport, TargetSpec, estimate_tokens, pack_in_process_detailed,
};

const PACK_DEADLINE: Duration = Duration::from_secs(10);
const UNBOUNDED_TOKENS: usize = 1_000_000;
/// Below this the packer cannot fit its own truncation footer without chopping it.
const MIN_PACK_TOKENS: usize = 32;

/// One packer invocation that can be executed in-process.
pub(super) struct PackRequest<'a> {
    pub label: &'static str,
    pub root: &'a Path,
    pub explicit_root: Option<&'a Path>,
    pub targets: &'a [TargetSpec],
    pub symbols: &'a [String],
    pub call_sites: &'a [CallSiteLines],
    pub since: Option<&'a str>,
    pub skeleton: bool,
    pub line_numbers: bool,
}

/// Packed text plus single-pass completeness metadata from `pack_in_process_detailed`.
#[derive(Debug, Default)]
pub(super) struct PackReport {
    pub text: String,
    pub degraded_targets: Vec<String>,
    pub omitted_callers: Vec<String>,
    /// True when any target section was folded, clipped, or omitted (even without budget pressure,
    /// e.g. `--since` folding unchanged functions).
    pub targets_incomplete: bool,
    /// Actionable expand hints from `engram-lens` for any folded/clipped/omitted targets.
    pub target_hints: Vec<String>,
    pub folded_items: u64,
    pub raw_tokens: u64,
    /// Estimated size of the same pack without budget pressure (used to suggest a larger budget).
    pub full_tokens: usize,
    /// First byte- and line-bounded `read` page of every packed file, keyed by root path.
    pub read_pages: BTreeMap<String, ReadPage>,
}

impl PackReport {
    pub(super) fn budget_clipped(&self) -> bool {
        !self.degraded_targets.is_empty() || !self.omitted_callers.is_empty()
    }
}

impl PackRequest<'_> {
    /// Pack within `budget_tokens` in a single in-process pass.
    pub(super) fn pack(&self, budget_tokens: usize) -> Result<PackReport, String> {
        if budget_tokens < MIN_PACK_TOKENS {
            return self.omitted(budget_tokens);
        }
        let detailed = self.run(budget_tokens)?;
        Ok(from_detailed(detailed))
    }

    /// Budget too small to pack at all: still validate targets, then say so explicitly. Every
    /// validated section is omitted (empty files included), whatever the validation pack kept.
    fn omitted(&self, budget_tokens: usize) -> Result<PackReport, String> {
        let full = self.run(UNBOUNDED_TOKENS)?;
        let degraded_targets: Vec<String> = full.targets.iter().map(|s| s.path.clone()).collect();
        let omitted_callers: Vec<String> = full.callers.iter().map(|s| s.path.clone()).collect();
        let target_hints: Vec<String> = full
            .targets
            .iter()
            .filter_map(|s| s.expand_hint.clone())
            .collect();
        let marker = format!("// [{} omitted: budget_tokens={budget_tokens}]", self.label);
        let text = if estimate_tokens(&marker) <= budget_tokens {
            marker
        } else {
            String::new()
        };
        let prefix_bytes: usize = full
            .targets
            .iter()
            .chain(&full.callers)
            .map(|s| s.line_number_bytes)
            .sum();
        let full_tokens = full
            .raw_tokens
            .saturating_add(prefix_bytes.div_ceil(4))
            .max(estimate_tokens(full.text.trim_end()));
        Ok(PackReport {
            full_tokens,
            read_pages: read_pages(&full),
            text,
            targets_incomplete: !degraded_targets.is_empty(),
            target_hints,
            degraded_targets,
            omitted_callers,
            folded_items: u64::try_from(full.folded_items).unwrap_or(u64::MAX),
            raw_tokens: u64::try_from(full.raw_tokens).unwrap_or(u64::MAX),
        })
    }

    fn run(&self, budget_tokens: usize) -> Result<LensPackReport, String> {
        let capped = budget_tokens.clamp(1, UNBOUNDED_TOKENS);
        let args = PackArgs {
            targets: self.targets.to_vec(),
            callers: self
                .call_sites
                .iter()
                .map(|site| site.path.clone())
                .collect(),
            symbols: self.symbols.to_vec(),
            call_sites: self.call_sites.to_vec(),
            since: self.since.map(str::to_owned),
            skeleton: self.skeleton,
            budget_tokens: u32::try_from(capped).unwrap_or(u32::MAX),
            format: PackFormat::Text,
            root: Some(self.explicit_root.unwrap_or(self.root).to_path_buf()),
            line_numbers: self.line_numbers,
        };
        pack_in_process_detailed(&args, Instant::now() + PACK_DEADLINE).map_err(|e| {
            format!(
                "{} pack failed: {}",
                self.label,
                myelum_core::safe_text_label(&e.to_string())
            )
        })
    }
}

fn from_detailed(detailed: LensPackReport) -> PackReport {
    let text = detailed.text.trim_end().to_owned();
    let emitted = estimate_tokens(&text);
    let degraded_targets: Vec<String> = detailed
        .targets
        .iter()
        .filter(|s| s.budget_degraded)
        .map(|s| s.path.clone())
        .collect();
    let omitted_callers: Vec<String> = detailed
        .callers
        .iter()
        .filter(|s| s.budget_degraded)
        .map(|s| s.path.clone())
        .collect();
    let targets_incomplete = detailed
        .targets
        .iter()
        .any(|s| s.completeness != SectionCompleteness::Full);
    let target_hints: Vec<String> = detailed
        .targets
        .iter()
        .filter(|s| s.completeness != SectionCompleteness::Full)
        .filter_map(|s| s.expand_hint.clone())
        .collect();
    let full_tokens = if degraded_targets.is_empty() && omitted_callers.is_empty() {
        emitted
    } else {
        // Upper bound for budget suggestion without running a second unbounded pack pass.
        let need: usize = detailed
            .targets
            .iter()
            .chain(&detailed.callers)
            .map(|s| {
                if s.budget_degraded {
                    whole_tokens(s).saturating_add(16)
                } else {
                    s.emitted_tokens
                }
            })
            .sum();
        need.max(emitted)
    };
    PackReport {
        read_pages: read_pages(&detailed),
        text,
        degraded_targets,
        omitted_callers,
        targets_incomplete,
        target_hints,
        folded_items: u64::try_from(detailed.folded_items).unwrap_or(u64::MAX),
        raw_tokens: u64::try_from(detailed.raw_tokens).unwrap_or(u64::MAX),
        full_tokens,
    }
}

/// Tokens of one section's file shown whole, line-number prefixes included when they are on.
fn whole_tokens(section: &SectionReport) -> usize {
    section
        .raw_tokens
        .saturating_add(section.line_number_bytes.div_ceil(4))
}

fn read_pages(report: &LensPackReport) -> BTreeMap<String, ReadPage> {
    let sections = report.targets.iter().chain(&report.callers);
    sections
        .filter_map(|s: &SectionReport| Some((s.path.clone(), s.read_page?)))
        .collect()
}
