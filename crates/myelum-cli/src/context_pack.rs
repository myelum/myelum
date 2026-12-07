//! `engram-lens pack` calls for `myelum context`, with budget-loss detection.
//!
//! The packer's own `truncated` flag also covers intentional folding (caller signatures, sibling
//! items beside a `path:symbol` target, unchanged bodies under `--since`). Here a file counts as
//! degraded only when its emitted content differs from the same pack under an effectively
//! unbounded budget, i.e. when a larger budget would actually return more.

use std::path::Path;
use std::time::{Duration, Instant};

use engram_lens::{
    CallSiteLines, PackArgs, PackFormat, TargetSpec, estimate_tokens, pack_in_process,
};
use serde_json::Value;

const PACK_DEADLINE: Duration = Duration::from_secs(10);
const UNBOUNDED_TOKENS: usize = 1_000_000;
/// Below this the packer cannot fit its own truncation footer without chopping it.
const MIN_PACK_TOKENS: usize = 32;

/// One packer invocation that can be replayed at a different budget.
pub(super) struct PackRequest<'a> {
    pub label: &'static str,
    pub root: &'a Path,
    pub targets: &'a [TargetSpec],
    pub symbols: &'a [String],
    pub call_sites: &'a [CallSiteLines],
    pub since: Option<&'a str>,
    pub skeleton: bool,
}

/// Packed text plus the completeness metadata taken from `PackFormat::Json`.
#[derive(Debug, Default)]
pub(super) struct PackReport {
    pub text: String,
    pub degraded_targets: Vec<String>,
    pub omitted_callers: Vec<String>,
    pub folded_items: u64,
    pub raw_tokens: u64,
    /// Size of the same pack without budget pressure (used to suggest a larger budget).
    pub full_tokens: usize,
}

impl PackReport {
    pub(super) fn budget_clipped(&self) -> bool {
        !self.degraded_targets.is_empty() || !self.omitted_callers.is_empty()
    }
}

impl PackRequest<'_> {
    /// Pack within `budget_tokens`; every loss is reported and marked in the emitted text.
    pub(super) fn pack(&self, budget_tokens: usize) -> Result<PackReport, String> {
        if budget_tokens < MIN_PACK_TOKENS {
            return self.omitted(budget_tokens);
        }
        let packed = self.run(budget_tokens)?;
        let mut report = report_from(&packed);
        if packed.get("truncated").and_then(Value::as_bool) != Some(true) {
            return Ok(report);
        }
        let full = self.run(UNBOUNDED_TOKENS)?;
        report.degraded_targets = differing_paths(&packed, &full, "targets");
        report.omitted_callers = differing_paths(&packed, &full, "callers");
        report.full_tokens = estimate_tokens(text_of(&full, "text"));
        Ok(report)
    }

    /// Budget too small to pack at all: still validate targets, then say so explicitly.
    fn omitted(&self, budget_tokens: usize) -> Result<PackReport, String> {
        let full = self.run(UNBOUNDED_TOKENS)?;
        let mut report = report_from(&full);
        let marker = format!("// [{} omitted: budget_tokens={budget_tokens}]", self.label);
        report.text = if estimate_tokens(&marker) <= budget_tokens {
            marker
        } else {
            String::new()
        };
        report.degraded_targets = differing_paths(&full, &Value::Null, "targets");
        report.omitted_callers = differing_paths(&full, &Value::Null, "callers");
        Ok(report)
    }

    fn run(&self, budget_tokens: usize) -> Result<Value, String> {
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
            format: PackFormat::Json,
            root: Some(self.root.to_path_buf()),
        };
        let raw = pack_in_process(&args, Instant::now() + PACK_DEADLINE)
            .map_err(|e| format!("{} pack failed: {e}", self.label))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("{} pack returned invalid JSON: {e}", self.label))
    }
}

fn report_from(packed: &Value) -> PackReport {
    let text = text_of(packed, "text").trim_end().to_owned();
    let count = |key: &str| packed.get(key).and_then(Value::as_u64).unwrap_or(0);
    PackReport {
        full_tokens: estimate_tokens(&text),
        text,
        degraded_targets: Vec::new(),
        omitted_callers: Vec::new(),
        folded_items: count("folded_items"),
        raw_tokens: count("raw_tokens"),
    }
}

fn text_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn sections_of<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Paths under `key` whose content in `packed` differs from `full` (absent counts as empty).
fn differing_paths(packed: &Value, full: &Value, key: &str) -> Vec<String> {
    sections_of(packed, key)
        .filter(|section| {
            let path = text_of(section, "path");
            let reference = sections_of(full, key)
                .find(|other| text_of(other, "path") == path)
                .map_or("", |other| text_of(other, "content"));
            text_of(section, "content") != reference
        })
        .map(|section| text_of(section, "path").to_owned())
        .collect()
}
