//! Secret-safe packet error inspection and bounded blast-radius diagnostics.

use std::fmt::Write as _;

use engram::contract::secrets::detect_secret;
use myelum_core::scrub_home_paths;
use serde_json::{Value, json};

use crate::context_ledger::Section;

const MAX_DIAG_ITEMS: usize = 3;
const MAX_DIAG_LABEL_BYTES: usize = 64;
const MAX_DIAG_MSG_BYTES: usize = 120;

#[derive(Default)]
pub(super) struct ImpactDiagnostics {
    pub partial: bool,
    pub budget_err: bool,
    pub non_budget_err: bool,
    pub incomplete: bool,
}

pub(super) fn append_impact_diagnostics(
    impact: Option<&Value>,
    omitted_paths: &[String],
    lines: &mut Vec<(String, String)>,
) -> ImpactDiagnostics {
    let mut diag = ImpactDiagnostics::default();
    if let Some((code, msg)) = packet_error(impact) {
        let short_msg = truncate_bytes(&safe_diag_text(msg), MAX_DIAG_MSG_BYTES);
        lines.push((
            format!("- note: impact unavailable ({code}): {short_msg}"),
            format!("- note: impact unavailable ({code})"),
        ));
        diag.budget_err |= is_budget_error_code(code);
        diag.non_budget_err |= !is_budget_error_code(code);
        diag.incomplete = true;
    } else if impact.is_none() && omitted_paths.is_empty() {
        lines.push((
            "- note: impact unavailable; blast coverage is absent".to_owned(),
            "- note: impact unavailable".to_owned(),
        ));
        diag.non_budget_err = true;
        diag.incomplete = true;
    }
    if is_truncated_packet(impact) {
        lines.push((
            "- note: impact packet truncated; caller/co-change lists are partial".to_owned(),
            "- note: impact truncated".to_owned(),
        ));
        diag.partial = true;
        diag.incomplete = true;
    }
    let omitted: Vec<String> = omitted_paths.iter().map(|p| safe_diag_path(p)).collect();
    push_diag_list(
        lines,
        ("omitted unrepresentable path(s)", "impact omitted paths"),
        omitted,
        &mut diag.incomplete,
    );
    push_diag_list(
        lines,
        ("unknown path(s)", "impact unknown paths"),
        impact_unknown_paths(impact),
        &mut diag.incomplete,
    );
    let failed: Vec<String> = impact_failed_paths(impact)
        .iter()
        .map(|entry| {
            let code = entry.get("code").and_then(Value::as_str).unwrap_or("");
            let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
            diag.budget_err |= is_budget_error_code(code);
            format!("{} ({code})", safe_diag_path(path))
        })
        .collect();
    push_diag_list(
        lines,
        ("failed path(s)", "impact failed paths"),
        failed,
        &mut diag.incomplete,
    );
    diag
}

fn push_diag_list(
    lines: &mut Vec<(String, String)>,
    (kind, short_kind): (&str, &str),
    items: Vec<String>,
    incomplete: &mut bool,
) {
    if items.is_empty() {
        return;
    }
    let capped: Vec<String> = items
        .iter()
        .take(MAX_DIAG_ITEMS)
        .map(|s| truncate_bytes(s, MAX_DIAG_LABEL_BYTES))
        .collect();
    let mut rendered = capped.join(", ");
    if items.len() > MAX_DIAG_ITEMS {
        let _ = write!(rendered, " (+{} more)", items.len() - MAX_DIAG_ITEMS);
    }
    lines.push((
        format!("- note: impact {kind}: {rendered}; blast coverage is partial"),
        format!("- note: {short_kind} ({})", items.len()),
    ));
    *incomplete = true;
}

/// Fit diagnostic notes and blast items into `budget_tokens`.
///
/// Prefers full diagnostic notes, but degrades them to their compact form whenever doing so
/// retains more valid caller/gate lines or (at equal item count) more warning notes, and skips
/// oversized individual item lines so shorter following entries (such as gates) are not hidden.
pub(super) fn fit_blast_lines(
    diag_lines: &[(String, String)],
    item_lines: Vec<String>,
    budget_tokens: usize,
) -> Section {
    let (full_sec, full_diags, full_items) =
        render_blast_layout(diag_lines, &item_lines, budget_tokens, false);
    if diag_lines.is_empty() || (full_diags == diag_lines.len() && full_items == item_lines.len()) {
        return full_sec;
    }
    let (compact_sec, compact_diags, compact_items) =
        render_blast_layout(diag_lines, &item_lines, budget_tokens, true);
    if (compact_items, compact_diags) > (full_items, full_diags) {
        compact_sec
    } else {
        full_sec
    }
}

fn render_blast_layout(
    diag_lines: &[(String, String)],
    item_lines: &[String],
    budget_tokens: usize,
    force_compact: bool,
) -> (Section, usize, usize) {
    let mut section = Section {
        cap: budget_tokens,
        ..Section::default()
    };
    let mut kept_diags = 0usize;
    for (full, compact) in diag_lines {
        if !force_compact && try_push_line(&mut section, full, budget_tokens) {
            kept_diags += 1;
            continue;
        }
        section.mark_budget_clipped();
        if try_push_line(&mut section, compact, budget_tokens) {
            kept_diags += 1;
        }
    }
    let mut kept_items = 0usize;
    let mut last_target_kept = true;
    for line in item_lines {
        let is_callers = line.starts_with("  callers: ");
        if is_callers && !last_target_kept {
            section.mark_budget_clipped();
            continue;
        }
        if try_push_line(&mut section, line, budget_tokens) {
            kept_items += 1;
            if !is_callers {
                last_target_kept = true;
            }
        } else {
            section.mark_budget_clipped();
            if !is_callers {
                last_target_kept = false;
            }
        }
    }
    (section, kept_diags, kept_items)
}

pub(super) fn try_push_line(section: &mut Section, line: &str, budget_tokens: usize) -> bool {
    let sep = usize::from(!section.text.is_empty());
    if section
        .text
        .len()
        .saturating_add(sep + line.len())
        .div_ceil(4)
        > budget_tokens
    {
        return false;
    }
    if !section.text.is_empty() {
        section.text.push('\n');
    }
    section.text.push_str(line);
    true
}

pub(super) fn boot_error_note(code: &str, msg: &str, budget_tokens: usize) -> String {
    let short_msg = truncate_bytes(&safe_diag_text(msg), MAX_DIAG_MSG_BYTES);
    let full = format!("- note: memory boot unavailable ({code}): {short_msg}");
    if full.len().div_ceil(4) <= budget_tokens {
        full
    } else {
        format!("- note: memory boot unavailable ({code})")
    }
}

pub(super) fn is_budget_error_code(code: &str) -> bool {
    matches!(code, "budget_too_small" | "pins_over_budget")
}

pub(super) fn is_truncated_packet(packet: Option<&Value>) -> bool {
    packet
        .and_then(|v| v.get("truncated"))
        .and_then(Value::as_bool)
        == Some(true)
}

pub(super) fn packet_error(packet: Option<&Value>) -> Option<(&str, &str)> {
    let val = packet?;
    let is_err =
        val.get("ok").and_then(Value::as_bool) == Some(false) || val.get("error").is_some();
    if !is_err {
        return None;
    }
    let code = val
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("unknown_error");
    let msg = val
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| val.get("error").and_then(Value::as_str))
        .unwrap_or("memory operation failed");
    Some((code, msg))
}

pub(super) fn packet_error_json(packet: Option<&Value>) -> Value {
    match packet_error(packet) {
        Some((code, msg)) => json!({
            "code": code,
            "message": safe_diag_text(msg),
        }),
        None => Value::Null,
    }
}

pub(super) fn impact_unknown_paths(impact: Option<&Value>) -> Vec<String> {
    impact
        .and_then(|v| v.pointer("/data/unknown"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(safe_diag_path)
        .collect()
}

pub(super) fn impact_failed_paths(impact: Option<&Value>) -> Vec<Value> {
    let mut failed: Vec<Value> = impact
        .and_then(|v| v.pointer("/data/failed"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    if failed.is_empty() {
        failed.extend(
            impact
                .and_then(|v| v.pointer("/error/details/failed"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .cloned(),
        );
    }
    for entry in &mut failed {
        if let Some(obj) = entry.as_object_mut() {
            if let Some(path) = obj.get("path").and_then(Value::as_str).map(safe_diag_path) {
                obj.insert("path".to_owned(), Value::String(path));
            }
            if let Some(msg) = obj
                .get("message")
                .and_then(Value::as_str)
                .map(safe_diag_text)
            {
                obj.insert("message".to_owned(), Value::String(msg));
            }
        }
    }
    failed
}

pub(super) fn safe_diag_path(raw: &str) -> String {
    if detect_secret(raw).is_some() {
        "<redacted:secret_blocked>".to_owned()
    } else {
        scrub_home_paths(raw)
    }
}

fn safe_diag_text(raw: &str) -> String {
    if detect_secret(raw).is_some() {
        "<redacted:secret_blocked>".to_owned()
    } else {
        raw.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .pipe_scrub_home()
    }
}

trait PipeScrubHome {
    fn pipe_scrub_home(self) -> String;
}

impl PipeScrubHome for String {
    fn pipe_scrub_home(self) -> String {
        scrub_home_paths(&self)
    }
}

fn truncate_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &raw[..end])
}
