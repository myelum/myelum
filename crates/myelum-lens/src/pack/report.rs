//! Structured completeness report for `engram-lens pack` and its `engram-lens.pack.v1` JSON.
//!
//! The JSON rendering only ever adds fields to the original schema: every key that existed
//! before keeps its name, type and position relative to the other original keys.

use super::hint::ReadPage;
use super::tokens::TOKEN_ESTIMATOR;
use crate::doctor::json_str;
use std::fmt::{self, Write as _};

/// How much of one packed section reached the output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionCompleteness {
    /// No source line was folded, elided, clipped or dropped.
    Full,
    /// Every block was emitted, but some items are folded to signatures or elided windows.
    Folded,
    /// Some blocks were cut on a line boundary or dropped to honor the token budget.
    Clipped,
    /// Nothing from the section fit in the token budget.
    Omitted,
}

impl SectionCompleteness {
    /// Lowercase wire name used by the JSON report (`full`, `folded`, `clipped`, `omitted`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Folded => "folded",
            Self::Clipped => "clipped",
            Self::Omitted => "omitted",
        }
    }
}

impl fmt::Display for SectionCompleteness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Completeness and size accounting for one target or caller section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionReport {
    /// Path relative to the pack root (or working directory).
    pub path: String,
    pub language: &'static str,
    /// Explicitly requested target symbols (always empty for callers).
    pub symbols: Vec<String>,
    pub raw_bytes: usize,
    pub emitted_bytes: usize,
    pub raw_tokens: usize,
    pub emitted_tokens: usize,
    pub completeness: SectionCompleteness,
    /// Legacy flag: the section lost content to budget clipping or budget-driven folding.
    pub truncated: bool,
    /// True when budget pressure degraded, clipped, or omitted this section (intentional
    /// folding such as `--skeleton` or unclipped callers stays `false`).
    pub budget_degraded: bool,
    /// Items folded or windowed by the degradation ladder.
    pub folded_items: usize,
    /// Source lines not shown verbatim: folded bodies, collapsed signatures, elided runs,
    /// clipped tails and dropped blocks (a lower bound inside clipped folded containers).
    pub omitted_lines: usize,
    /// Exact command restoring the missing content whenever `completeness != Full` and some
    /// command can (`None` when even one `read` line exceeds every byte ceiling).
    pub expand_hint: Option<String>,
    /// First `read` page of the whole file that returns every line it names in full (`None`
    /// for an empty file or a first line longer than any `read` byte ceiling).
    pub read_page: Option<ReadPage>,
    /// Bytes the `--line-numbers` prefixes add to the whole file (0 when off), on top of
    /// `raw_bytes` when estimating what showing it in full would cost.
    pub line_number_bytes: usize,
    /// The section's emitted text.
    pub content: String,
}

/// Structured result of an in-process `engram-lens pack` run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackReport {
    pub budget_tokens: usize,
    pub raw_tokens: usize,
    pub emitted_tokens: usize,
    pub truncated: bool,
    /// Targets folded under budget pressure, clipped or omitted (an explicit `skeleton` request
    /// counts only when the skeleton itself was clipped or omitted).
    pub degraded_targets: usize,
    pub truncated_callers: usize,
    pub folded_items: usize,
    pub targets: Vec<SectionReport>,
    pub callers: Vec<SectionReport>,
    /// Deduplicated, bounded expand commands for degraded targets and clipped or omitted callers.
    pub expand_hints: Vec<String>,
    /// The packed text exactly as `--format text` prints it.
    pub text: String,
}

impl PackReport {
    /// Percentage of raw tokens saved by packing, clamped to `0.0..=100.0`.
    pub fn reduction_pct(&self) -> f64 {
        if self.raw_tokens == 0 {
            return 0.0;
        }
        ((1.0 - (self.emitted_tokens as f64 / self.raw_tokens as f64)) * 100.0).clamp(0.0, 100.0)
    }
}

/// Renders `report` as `engram-lens.pack.v1` JSON with a deterministic key order.
pub(crate) fn render_json(report: &PackReport) -> String {
    let mut out = String::with_capacity(report.text.len().saturating_mul(2).saturating_add(512));
    let hints = report
        .expand_hints
        .iter()
        .map(|hint| json_str(hint))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = write!(
        out,
        "{{\n  \"schema\": \"engram-lens.pack.v1\",\n  \"budget_tokens\": {},\n  \"token_estimator\": {},\n  \"raw_tokens\": {},\n  \"emitted_tokens\": {},\n  \"reduction_pct\": {:.1},\n  \"truncated\": {},\n  \"truncated_callers\": {},\n  \"folded_items\": {},\n  \"degraded_targets\": {},\n  \"expand_hints\": [{hints}],\n  \"targets\": [\n",
        report.budget_tokens,
        json_str(TOKEN_ESTIMATOR),
        report.raw_tokens,
        report.emitted_tokens,
        report.reduction_pct(),
        report.truncated,
        report.truncated_callers,
        report.folded_items,
        report.degraded_targets,
    );
    write_sections_json(&mut out, &report.targets, true);
    out.push_str("  ],\n  \"callers\": [\n");
    write_sections_json(&mut out, &report.callers, false);
    let _ = write!(out, "  ],\n  \"text\": {}\n}}\n", json_str(&report.text));
    out
}

fn write_sections_json(out: &mut String, sections: &[SectionReport], include_symbols: bool) {
    for (idx, s) in sections.iter().enumerate() {
        let sep = if idx + 1 < sections.len() { "," } else { "" };
        let _ = write!(
            out,
            "    {{\n      \"path\": {},\n      \"language\": {},\n",
            json_str(&s.path),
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
        let hint = s
            .expand_hint
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_str);
        let _ = write!(
            out,
            "      \"raw_bytes\": {},\n      \"emitted_bytes\": {},\n      \"truncated\": {},\n      \"completeness\": {},\n      \"folded_items\": {},\n      \"omitted_lines\": {},\n      \"expand_hint\": {hint},\n      \"content\": {}\n    }}{sep}\n",
            s.raw_bytes,
            s.emitted_bytes,
            s.truncated,
            json_str(s.completeness.as_str()),
            s.folded_items,
            s.omitted_lines,
            json_str(&s.content),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completeness_names_are_lowercase_and_stable() {
        let all = [
            SectionCompleteness::Full,
            SectionCompleteness::Folded,
            SectionCompleteness::Clipped,
            SectionCompleteness::Omitted,
        ];
        let names: Vec<String> = all.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["full", "folded", "clipped", "omitted"]);
    }

    #[test]
    fn json_adds_fields_without_duplicates_and_escapes_hints() {
        let section = SectionReport {
            path: "src/a \"b\".rs".to_owned(),
            language: "rust",
            symbols: vec!["run".to_owned()],
            raw_bytes: 10,
            emitted_bytes: 4,
            raw_tokens: 3,
            emitted_tokens: 1,
            completeness: SectionCompleteness::Clipped,
            truncated: true,
            budget_degraded: true,
            folded_items: 0,
            omitted_lines: 7,
            expand_hint: Some("engram-lens pack --target 'src/a \"b\".rs:run'".to_owned()),
            read_page: None,
            line_number_bytes: 0,
            content: "x".to_owned(),
        };
        let caller = SectionReport {
            completeness: SectionCompleteness::Full,
            budget_degraded: false,
            expand_hint: None,
            symbols: Vec::new(),
            ..section.clone()
        };
        let report = PackReport {
            budget_tokens: 5,
            raw_tokens: 3,
            emitted_tokens: 1,
            truncated: true,
            degraded_targets: 1,
            truncated_callers: 0,
            folded_items: 0,
            targets: vec![section],
            callers: vec![caller],
            expand_hints: vec!["engram-lens pack --target 'src/a \"b\".rs:run'".to_owned()],
            text: "x\n".to_owned(),
        };
        let json = render_json(&report);
        assert!(json.contains("\"degraded_targets\": 1,\n  \"expand_hints\": [\"engram-lens pack --target 'src/a \\\"b\\\".rs:run'\"],"));
        assert!(json.contains("\"completeness\": \"clipped\""), "{json}");
        assert!(json.contains("\"completeness\": \"full\""), "{json}");
        assert!(json.contains("\"expand_hint\": null"), "{json}");
        assert_eq!(json.matches("\"degraded_targets\"").count(), 1);
        assert_eq!(json.matches("\"omitted_lines\": 7").count(), 2);
        assert_eq!(json.matches("\"schema\"").count(), 1);
    }
}
