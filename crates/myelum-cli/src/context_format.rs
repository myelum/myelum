//! Deterministic formatting and blast-caller extraction for `myelum context`.
//!
//! Keeps the session prelude (pinned memories + path-sorted skeletons) byte-stable across
//! turns while placing volatile hot memories and blast radius at the tail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use engram_lens::{
    CallSiteLines, PackArgs, PackFormat, TargetSpec, estimate_tokens, pack_in_process,
};
use serde_json::Value;

const PACK_DEADLINE: Duration = Duration::from_secs(10);

pub(super) struct BlastCallers {
    pub callers: Vec<String>,
    pub symbols: Vec<String>,
    pub call_sites: Vec<CallSiteLines>,
}

pub(super) fn build_stable_prelude(
    canon_root: &Path,
    boot: &Value,
    target_files: &BTreeSet<String>,
    total_budget: usize,
) -> Result<(String, BTreeSet<String>), String> {
    let prelude_budget = (total_budget / 2).max(1);
    let (pinned_block, pinned_ids) =
        format_pinned_memories(boot, (total_budget / 5).min(prelude_budget));
    let skel_budget = prelude_budget
        .saturating_sub(estimate_tokens(&pinned_block))
        .saturating_sub(12);
    let skel_block = if !target_files.is_empty() && skel_budget >= 32 {
        pack_skeletons(canon_root, target_files, skel_budget)?
    } else {
        String::new()
    };
    if pinned_block.is_empty() && skel_block.is_empty() {
        return Ok((String::new(), pinned_ids));
    }
    let mut out = String::from("=== STABLE CONTEXT PRELUDE ===\n");
    if !pinned_block.is_empty() {
        let _ = writeln!(out, "## Pinned Memories\n{pinned_block}");
    }
    if !skel_block.is_empty() {
        if !pinned_block.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "## Code Skeletons\n{}", skel_block.trim_end());
    }
    Ok((out.trim_end().to_owned(), pinned_ids))
}

fn pack_skeletons(
    canon_root: &Path,
    sorted_paths: &BTreeSet<String>,
    budget_tokens: usize,
) -> Result<String, String> {
    let targets = sorted_paths
        .iter()
        .map(|p| TargetSpec {
            raw: std::ffi::OsString::from(p),
            path: PathBuf::from(p),
            symbol: None,
        })
        .collect();
    let args = PackArgs {
        targets,
        callers: Vec::new(),
        symbols: Vec::new(),
        call_sites: Vec::new(),
        since: None,
        skeleton: true,
        budget_tokens: u32::try_from(budget_tokens.clamp(1, 1_000_000)).unwrap_or(1_000_000),
        format: PackFormat::Text,
        root: Some(canon_root.to_path_buf()),
    };
    pack_in_process(&args, Instant::now() + PACK_DEADLINE)
        .map_err(|e| format!("skeleton pack failed: {e}"))
}

pub(super) fn pack_code_section(
    canon_root: &Path,
    target_specs: &[TargetSpec],
    blast: &BlastCallers,
    since: Option<&str>,
    budget_tokens: usize,
) -> Result<String, String> {
    let args = PackArgs {
        targets: target_specs.to_vec(),
        callers: blast.callers.iter().map(PathBuf::from).collect(),
        symbols: blast.symbols.clone(),
        call_sites: blast.call_sites.clone(),
        since: since.map(str::to_owned),
        skeleton: false,
        budget_tokens: u32::try_from(budget_tokens.clamp(1, 1_000_000)).unwrap_or(1_000_000),
        format: PackFormat::Text,
        root: Some(canon_root.to_path_buf()),
    };
    pack_in_process(&args, Instant::now() + PACK_DEADLINE)
        .map_err(|e| format!("code pack failed: {e}"))
}

fn format_pinned_memories(boot: &Value, budget_tokens: usize) -> (String, BTreeSet<String>) {
    let Some(hot) = boot.pointer("/data/hot").and_then(Value::as_array) else {
        return (String::new(), BTreeSet::new());
    };
    let mut rows: Vec<(String, String)> = hot
        .iter()
        .filter(|item| item.get("pinned").and_then(Value::as_bool) == Some(true))
        .map(|item| {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            (id.to_owned(), format_memory_line(item))
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let ids: BTreeSet<String> = rows
        .iter()
        .filter(|(id, _)| !id.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    let text = join_lines_within_budget(rows.into_iter().map(|(_, line)| line), budget_tokens);
    (text, ids)
}

pub(super) fn format_hot_memories(
    boot: &Value,
    impact: Option<&Value>,
    exclude_ids: &BTreeSet<String>,
    budget_tokens: usize,
) -> String {
    let mut seen = exclude_ids.clone();
    let mut lines = Vec::new();
    for item in boot
        .pointer("/data/hot")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if item.get("pinned").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        push_unique_memory(item, &mut seen, &mut lines);
    }
    let impact_mems = impact
        .and_then(|v| v.pointer("/data/items"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("memories").and_then(Value::as_array))
        .flatten();
    for mem in impact_mems {
        push_unique_memory(mem, &mut seen, &mut lines);
    }
    join_lines_within_budget(lines.into_iter(), budget_tokens)
}

fn push_unique_memory(item: &Value, seen: &mut BTreeSet<String>, lines: &mut Vec<String>) {
    let id = item.get("id").and_then(Value::as_str).unwrap_or("");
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
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .map(collapse_ws)
        .unwrap_or_default();
    let text = item
        .get("text")
        .and_then(Value::as_str)
        .map(collapse_ws)
        .unwrap_or_default();
    if !title.is_empty() && !text.is_empty() && !text.starts_with(&title) {
        format!("- [{id}] ({kind}) {title}: {text}")
    } else if !text.is_empty() {
        format!("- [{id}] ({kind}) {text}")
    } else {
        format!("- [{id}] ({kind}) {title}")
    }
}

pub(super) fn format_blast_summary(impact: Option<&Value>, budget_tokens: usize) -> String {
    let mut lines = Vec::new();
    for item in impact
        .and_then(|v| v.pointer("/data/items"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        append_blast_item_lines(item, &mut lines);
    }
    join_lines_within_budget(lines.into_iter(), budget_tokens)
}

fn append_blast_item_lines(item: &Value, lines: &mut Vec<String>) {
    let path = item.get("path").and_then(Value::as_str).unwrap_or("?");
    let callers_n = item
        .get("callers")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let co_changed: Vec<&str> = item
        .get("coChanged")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("path").and_then(Value::as_str))
        .take(5)
        .collect();
    let mut line = format!("- {path}: callers={callers_n}");
    if !co_changed.is_empty() {
        let _ = write!(line, " co_changed=[{}]", co_changed.join(", "));
    }
    lines.push(line);
    for gate in item
        .get("gates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(4)
    {
        if let Some(cmd) = gate.get("command").and_then(Value::as_str) {
            let sev = gate
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("required");
            lines.push(format!("  gate({sev}): {cmd}"));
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
    let callers_iter = impact
        .and_then(|v| v.pointer("/data/items"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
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
        if let Some(sym) = caller.get("symbol").and_then(Value::as_str)
            && !sym.is_empty()
        {
            symbols.insert(sym.to_owned());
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

pub(super) fn assemble_dynamic(packed_code: &str, hot: &str, blast: &str) -> String {
    let mut out = String::from("=== DYNAMIC CONTEXT ===\n");
    if !packed_code.trim().is_empty() {
        let _ = writeln!(out, "## Packed Code\n{}", packed_code.trim_end());
    }
    if !hot.trim().is_empty() {
        let _ = writeln!(out, "\n## Hot Memories\n{}", hot.trim_end());
    }
    if !blast.trim().is_empty() {
        let _ = writeln!(out, "\n## Blast Radius\n{}", blast.trim_end());
    }
    out.trim_end().to_owned()
}

pub(super) fn join_prelude_and_dynamic(prelude: &str, dynamic: &str) -> String {
    let mut out = String::new();
    if !prelude.is_empty() {
        out.push_str(prelude);
    }
    if !dynamic.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(dynamic);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

pub(super) fn trim_to_token_budget(text: &str, budget_tokens: usize) -> String {
    join_lines_within_budget(text.lines().map(str::to_owned), budget_tokens)
}

fn join_lines_within_budget(lines: impl Iterator<Item = String>, budget_tokens: usize) -> String {
    if budget_tokens == 0 {
        return String::new();
    }
    let mut out = String::new();
    for line in lines {
        let sep = usize::from(!out.is_empty());
        let next = out.len().saturating_add(sep).saturating_add(line.len());
        if next.div_ceil(4) > budget_tokens {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

fn collapse_ws(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}
