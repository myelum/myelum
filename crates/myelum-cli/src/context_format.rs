//! Deterministic memory, blast-radius, and caller formatting for `myelum context`.
//!
//! Pinned memories feed the byte-stable prelude; hot memories and blast radius are volatile and
//! stay in the dynamic tail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use engram_lens::CallSiteLines;
use serde_json::Value;

use crate::context_ledger::Section;

const MAX_CO_CHANGED: usize = 5;
const MAX_CALLER_REFS: usize = 5;

pub(super) struct BlastCallers {
    pub callers: Vec<String>,
    pub symbols: Vec<String>,
    pub call_sites: Vec<CallSiteLines>,
}

pub(super) fn format_pinned_memories(
    boot: &Value,
    budget_tokens: usize,
) -> (Section, BTreeSet<String>) {
    let mut rows: Vec<(String, String)> = array_at(Some(boot), "/data/hot")
        .filter(|item| item.get("pinned").and_then(Value::as_bool) == Some(true))
        .map(|item| (str_of(item, "id").to_owned(), format_memory_line(item)))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let ids: BTreeSet<String> = rows
        .iter()
        .filter(|(id, _)| !id.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    let mut section = lines_section(rows.into_iter().map(|(_, line)| line), budget_tokens);
    if is_budget_error(Some(boot)) {
        section.mark_budget_clipped();
    }
    (section, ids)
}

pub(super) fn format_hot_memories(
    boot: &Value,
    impact: Option<&Value>,
    exclude_ids: &BTreeSet<String>,
    budget_tokens: usize,
) -> Section {
    let mut seen = exclude_ids.clone();
    let mut lines = Vec::new();
    for item in array_at(Some(boot), "/data/hot") {
        if item.get("pinned").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        push_unique_memory(item, &mut seen, &mut lines);
    }
    let impact_mems = array_at(impact, "/data/items")
        .filter_map(|entry| entry.get("memories").and_then(Value::as_array))
        .flatten();
    for mem in impact_mems {
        push_unique_memory(mem, &mut seen, &mut lines);
    }
    let mut section = lines_section(lines.into_iter(), budget_tokens);
    // The boot packet itself drops unpinned memories first when it runs out of budget.
    if is_truncated_packet(Some(boot)) || is_budget_error(Some(boot)) {
        section.mark_budget_clipped();
    }
    section
}

fn push_unique_memory(item: &Value, seen: &mut BTreeSet<String>, lines: &mut Vec<String>) {
    let id = str_of(item, "id");
    if !id.is_empty() && seen.insert(id.to_owned()) {
        lines.push(format_memory_line(item));
    }
}

fn format_memory_line(item: &Value) -> String {
    let id = item.get("id").and_then(Value::as_str).unwrap_or("?");
    let kind = item
        .get("kind")
        .and_then(Value::as_str)
        .or_else(|| item.get("reason").and_then(Value::as_str))
        .unwrap_or("note");
    let title = collapse_ws(str_of(item, "title"));
    let text = collapse_ws(str_of(item, "text"));
    if !title.is_empty() && !text.is_empty() && !text.starts_with(&title) {
        format!("- [{id}] ({kind}) {title}: {text}")
    } else if !text.is_empty() {
        format!("- [{id}] ({kind}) {text}")
    } else {
        format!("- [{id}] ({kind}) {title}")
    }
}

/// Per-file caller and co-change lines followed by one deduplicated gate list.
/// Returns `(section, blast_recoverable)` where `blast_recoverable` is true when valid impact
/// entries were truncated, capped, or budget-clipped (so rerunning `myelum impact` can recover
/// them, as opposed to paths unrepresentable by memory's contract).
pub(super) fn format_blast_summary(
    impact: Option<&Value>,
    omitted_paths: &[String],
    budget_tokens: usize,
) -> (Section, bool) {
    let mut lines = Vec::new();
    let partial = is_truncated_packet(impact);
    if partial {
        lines
            .push("- note: impact packet truncated; caller/co-change lists are partial".to_owned());
    }
    if !omitted_paths.is_empty() {
        lines.push(format!(
            "- note: impact omitted unrepresentable path(s): {}; blast coverage is partial",
            omitted_paths.join(", ")
        ));
    }
    let mut capped = false;
    for item in array_at(impact, "/data/items") {
        capped |= append_blast_item_lines(item, &mut lines);
    }
    append_gate_lines(impact, &mut lines);
    let mut section = lines_section(lines.into_iter(), budget_tokens);
    let budget_err = is_budget_error(impact);
    if budget_err {
        section.mark_budget_clipped();
    }
    let recoverable = partial || capped || section.budget_clipped;
    section.truncated |= partial || capped || !omitted_paths.is_empty();
    (section, recoverable)
}

/// Returns true when a display cap left out callers or co-changed files.
fn append_blast_item_lines(item: &Value, lines: &mut Vec<String>) -> bool {
    let path = item.get("path").and_then(Value::as_str).unwrap_or("?");
    let callers: Vec<&Value> = array_at(Some(item), "/callers").collect();
    let co_changed: Vec<String> = array_at(Some(item), "/coChanged")
        .filter_map(|c| c.get("path").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let mut line = format!("- {path}: direct_callers={}", callers.len());
    if let Some(status) = item.get("cacheStatus").and_then(Value::as_str)
        && status != "fresh"
    {
        let _ = write!(line, " index={status}");
    }
    if !co_changed.is_empty() {
        let _ = write!(
            line,
            " git_co_changed=[{}]",
            capped_list(&co_changed, MAX_CO_CHANGED)
        );
    }
    lines.push(line);
    if !callers.is_empty() {
        let refs: Vec<String> = callers.iter().map(|c| caller_ref(c)).collect();
        lines.push(format!(
            "  callers: {}",
            capped_list(&refs, MAX_CALLER_REFS)
        ));
    }
    callers.len() > MAX_CALLER_REFS || co_changed.len() > MAX_CO_CHANGED
}

fn capped_list(items: &[String], cap: usize) -> String {
    let mut out = items[..items.len().min(cap)].join(", ");
    if items.len() > cap {
        let _ = write!(out, " (+{} more)", items.len() - cap);
    }
    out
}

/// `path:line(symbol)`, dropping whichever parts the index did not record.
fn caller_ref(caller: &Value) -> String {
    let mut out = caller
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_owned();
    if let Some(line) = caller.get("line").and_then(Value::as_u64)
        && line > 0
    {
        let _ = write!(out, ":{line}");
    }
    let symbol = str_of(caller, "symbol");
    if !symbol.is_empty() {
        let _ = write!(out, "({symbol})");
    }
    out
}

/// Every distinct `(severity, command)` once, in order of first appearance.
fn append_gate_lines(impact: Option<&Value>, lines: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    let gates = array_at(impact, "/data/items")
        .filter_map(|item| item.get("gates").and_then(Value::as_array))
        .flatten();
    for gate in gates {
        let Some(cmd) = gate.get("command").and_then(Value::as_str) else {
            continue;
        };
        let severity = gate
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("required");
        if seen.insert((severity, cmd)) {
            lines.push(format!("- gate({severity}): {cmd}"));
        }
    }
}

pub(super) fn extract_blast_callers(
    impact: Option<&Value>,
    canon_root: &Path,
    target_files: &BTreeSet<String>,
) -> BlastCallers {
    let mut caller_lines: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut symbols = BTreeSet::new();
    let callers_iter = array_at(impact, "/data/items")
        .filter_map(|item| item.get("callers").and_then(Value::as_array))
        .flatten();
    for caller in callers_iter {
        let Some(raw_path) = caller.get("path").and_then(Value::as_str) else {
            continue;
        };
        let Some(rel) = confine_existing_file(Path::new(raw_path), canon_root) else {
            continue;
        };
        if target_files.contains(&rel) {
            continue;
        }
        let symbol = str_of(caller, "symbol");
        if !symbol.is_empty() {
            symbols.insert(symbol.to_owned());
        }
        let entry = caller_lines.entry(rel).or_default();
        if let Some(line) = caller.get("line").and_then(Value::as_u64)
            && let Ok(ln) = usize::try_from(line)
            && ln > 0
        {
            entry.insert(ln);
        }
    }
    let callers = caller_lines.keys().cloned().collect();
    let call_sites = caller_lines
        .into_iter()
        .map(|(path, lines)| CallSiteLines {
            path: PathBuf::from(path),
            lines: lines.into_iter().collect(),
        })
        .collect();
    BlastCallers {
        callers,
        symbols: symbols.into_iter().collect(),
        call_sites,
    }
}

pub(super) fn confine_existing_file(raw: &Path, canon_root: &Path) -> Option<String> {
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        canon_root.join(raw)
    };
    let canon = candidate.canonicalize().ok()?;
    if !canon.starts_with(canon_root) || !canon.is_file() {
        return None;
    }
    Some(
        canon
            .strip_prefix(canon_root)
            .ok()?
            .to_string_lossy()
            .replace('\\', "/"),
    )
}

/// Keep whole leading lines that fit `budget_tokens`; report any that did not.
fn lines_section(lines: impl Iterator<Item = String>, budget_tokens: usize) -> Section {
    let mut section = Section {
        cap: budget_tokens,
        ..Section::default()
    };
    for line in lines {
        let sep = usize::from(!section.text.is_empty());
        let next = section.text.len().saturating_add(sep + line.len());
        if next.div_ceil(4) > budget_tokens {
            section.mark_budget_clipped();
            break;
        }
        if !section.text.is_empty() {
            section.text.push('\n');
        }
        section.text.push_str(&line);
    }
    section
}

fn array_at<'a>(value: Option<&'a Value>, pointer: &str) -> impl Iterator<Item = &'a Value> {
    value
        .and_then(|v| v.pointer(pointer))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn str_of<'a>(item: &'a Value, key: &str) -> &'a str {
    item.get(key).and_then(Value::as_str).unwrap_or("")
}

fn is_truncated_packet(packet: Option<&Value>) -> bool {
    packet
        .and_then(|v| v.get("truncated"))
        .and_then(Value::as_bool)
        == Some(true)
}

fn is_budget_error(packet: Option<&Value>) -> bool {
    packet
        .and_then(|v| v.pointer("/error/code"))
        .and_then(Value::as_str)
        == Some("budget_too_small")
}

fn collapse_ws(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gate(severity: &str, command: &str) -> Value {
        json!({ "severity": severity, "command": command })
    }

    #[test]
    fn gates_dedupe_by_severity_and_command_in_first_appearance_order() {
        let impact = json!({ "ok": true, "data": { "items": [
            { "path": "a.rs", "gates": [gate("required", "fmt"), gate("required", "test -p a")] },
            { "path": "b.rs", "gates": [
                gate("required", "fmt"), gate("warning", "fmt"), gate("required", "test -p b"),
            ] },
        ] } });
        let (section, recoverable) = format_blast_summary(Some(&impact), &[], 1000);
        assert_eq!(
            section.text,
            "- a.rs: direct_callers=0\n- b.rs: direct_callers=0\n\
             - gate(required): fmt\n- gate(required): test -p a\n\
             - gate(warning): fmt\n- gate(required): test -p b"
        );
        assert!(!section.truncated && !recoverable);
    }

    #[test]
    fn caller_overflow_partial_packets_and_stale_indexes_are_explicit() {
        let callers: Vec<Value> = (1..=7)
            .map(|n| json!({ "path": format!("c{n}.rs"), "line": n, "symbol": "f" }))
            .collect();
        let impact = json!({ "ok": true, "truncated": true, "data": { "items": [
            { "path": "a.rs", "cacheStatus": "stale", "callers": callers },
        ] } });
        let (section, recoverable) = format_blast_summary(Some(&impact), &[], 1000);
        assert!(
            section.text.contains("impact packet truncated"),
            "{}",
            section.text
        );
        assert!(
            section.text.contains("direct_callers=7 index=stale"),
            "{}",
            section.text
        );
        assert!(
            section.text.contains("c5.rs:5(f) (+2 more)"),
            "{}",
            section.text
        );
        assert!(!section.text.contains("c6.rs"), "{}", section.text);
        assert!(section.truncated && recoverable);
        assert!(
            !section.budget_clipped,
            "a display cap is not a budget loss"
        );
    }

    #[test]
    fn budget_loss_is_recorded_on_memory_and_blast_sections() {
        let boot = json!({ "ok": true, "truncated": true, "data": { "hot": [] } });
        let hot = format_hot_memories(&boot, None, &BTreeSet::new(), 100);
        assert!(hot.truncated && hot.budget_clipped);

        let failed = json!({ "ok": false, "error": { "code": "budget_too_small" } });
        let (pinned, _) = format_pinned_memories(&failed, 100);
        assert!(pinned.truncated);

        let impact = json!({ "data": { "items": [{ "path": "a.rs" }] } });
        let (blast, recoverable) = format_blast_summary(Some(&impact), &[], 1);
        assert!(blast.text.is_empty() && blast.budget_clipped && recoverable);
    }
}
