//! Unified diff synthesis preserving Rust `#[cfg(test)]` / `#[allow(...)]` context.

use std::path::Path;

use serde_json::Value;

use crate::hooks::edit_git::{MAX_DIFF_BYTES, read_regular_bounded, truncate_utf8_lines};

pub(crate) const MAX_FILE_SCAN_BYTES: usize = 512 * 1024;
pub(crate) const MAX_STEP_DIFF_BYTES: usize = 8 * 1024;

pub(crate) fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let norm = text.replace("\r\n", "\n");
    let trimmed = norm.strip_suffix('\n').unwrap_or(&norm);
    trimmed.split('\n').map(str::to_owned).collect()
}

pub(crate) fn extract_chunks(
    tool_name: &str,
    args: &Value,
) -> Vec<(String, String, Option<usize>)> {
    let get_str = |obj: &Value, k: &str| -> String {
        obj.get(k).and_then(Value::as_str).unwrap_or("").to_owned()
    };
    let get_ln = |obj: &Value, k: &str| -> Option<usize> {
        obj.get(k)
            .and_then(Value::as_u64)
            .filter(|&n| n >= 1)
            .and_then(|n| usize::try_from(n).ok())
    };
    match tool_name {
        "edit_file" => {
            if let Some(edits) = args.get("Edits").and_then(Value::as_array)
                && !edits.is_empty()
            {
                return edits
                    .iter()
                    .filter(|it| it.is_object())
                    .map(|it| (get_str(it, "Target"), get_str(it, "Replacement"), None))
                    .collect();
            }
            vec![(get_str(args, "Target"), get_str(args, "Replacement"), None)]
        }
        "write_file" | "write_to_file" => {
            let body = if args.get("Content").is_some() {
                get_str(args, "Content")
            } else {
                get_str(args, "CodeContent")
            };
            if body.is_empty() {
                Vec::new()
            } else {
                vec![(String::new(), body, Some(1))]
            }
        }
        "replace_file_content" => vec![(
            get_str(args, "TargetContent"),
            get_str(args, "ReplacementContent"),
            get_ln(args, "StartLine"),
        )],
        "multi_replace_file_content" => args
            .get("ReplacementChunks")
            .and_then(Value::as_array)
            .map(|chunks| {
                chunks
                    .iter()
                    .filter(|c| c.is_object())
                    .map(|c| {
                        (
                            get_str(c, "TargetContent"),
                            get_str(c, "ReplacementContent"),
                            get_ln(c, "StartLine"),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

type LineSpan = (usize, usize, Vec<String>, Vec<String>);

fn find_line_spans(
    content: &str,
    old_t: &str,
    new_t: &str,
    start_hint: Option<usize>,
    match_all: bool,
) -> Vec<LineSpan> {
    if old_t.is_empty() {
        return Vec::new();
    }
    let mut search_from = 0usize;
    if !match_all
        && let Some(hint) = start_hint
        && hint > 1
    {
        let hint_off: usize = content
            .split_inclusive('\n')
            .take(hint.saturating_sub(2))
            .map(str::len)
            .sum();
        if content[hint_off..].contains(old_t) {
            search_from = hint_off;
        }
    }
    let mut spans = Vec::new();
    while let Some(rel_pos) = content[search_from..].find(old_t) {
        let pos = search_from + rel_pos;
        let line_start = content[..pos].rfind('\n').map_or(0, |p| p + 1);
        let end_pos = pos + old_t.len();
        let trimmed_end = if old_t.ends_with('\n') {
            end_pos - 1
        } else {
            end_pos
        };
        let line_end = content[trimmed_end..]
            .find('\n')
            .map_or(content.len(), |p| trimmed_end + p);
        let full_old = &content[line_start..line_end];
        let full_new = format!(
            "{}{}{}",
            &content[line_start..pos],
            new_t,
            &content[end_pos..line_end]
        );
        let s_idx = content[..line_start]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        let old_lines = split_lines(full_old);
        let e_idx = s_idx + old_lines.len();
        spans.push((s_idx, e_idx, old_lines, split_lines(&full_new)));
        if !match_all {
            break;
        }
        search_from = end_pos;
    }
    spans
}

fn build_rust_context_diff(
    rel: &str,
    content: &str,
    chunks: &[(String, String, Option<usize>)],
    match_all: bool,
) -> String {
    let file_lines = split_lines(content);
    let mut spans: Vec<LineSpan> = Vec::new();
    let mut unmatched: Vec<(String, String, usize)> = Vec::new();
    for (old_t, new_t, start_hint) in chunks {
        let found = find_line_spans(content, old_t, new_t, *start_hint, match_all);
        if !found.is_empty() {
            spans.extend(found);
        } else if !old_t.is_empty() || !new_t.is_empty() {
            unmatched.push((old_t.clone(), new_t.clone(), start_hint.unwrap_or(1)));
        }
    }
    spans.sort_by_key(|s| (s.0, s.1));
    let mut body: Vec<String> = Vec::new();
    let mut cursor = 0usize;
    let mut old_cnt = 0usize;
    let mut new_cnt = 0usize;
    for (s_idx, e_idx, old_l, new_l) in spans {
        if s_idx < cursor {
            unmatched.push((old_l.join("\n"), new_l.join("\n"), s_idx + 1));
            continue;
        }
        let ctx = &file_lines[cursor.min(file_lines.len())..s_idx.min(file_lines.len())];
        for ln in ctx {
            body.push(format!(" {ln}"));
        }
        for ln in &old_l {
            body.push(format!("-{ln}"));
        }
        for ln in &new_l {
            body.push(format!("+{ln}"));
        }
        old_cnt += ctx.len() + old_l.len();
        new_cnt += ctx.len() + new_l.len();
        cursor = e_idx;
    }
    let mut hunks = Vec::new();
    if !body.is_empty() {
        hunks.push(format!(
            "@@ -1,{old_cnt} +1,{new_cnt} @@\n{}",
            body.join("\n")
        ));
    }
    for (old_t, new_t, start) in unmatched {
        let old_l = split_lines(&old_t);
        let new_l = split_lines(&new_t);
        if !old_l.is_empty() || !new_l.is_empty() {
            let ctx = &file_lines[..start.saturating_sub(1).min(file_lines.len())];
            let mut lines = vec![format!(
                "@@ -1,{} +1,{} @@",
                ctx.len() + old_l.len(),
                ctx.len() + new_l.len()
            )];
            lines.extend(ctx.iter().map(|ln| format!(" {ln}")));
            lines.extend(old_l.iter().map(|ln| format!("-{ln}")));
            lines.extend(new_l.iter().map(|ln| format!("+{ln}")));
            hunks.push(lines.join("\n"));
        }
    }
    if hunks.is_empty() {
        String::new()
    } else {
        format!("--- a/{rel}\n+++ b/{rel}\n{}\n", hunks.join("\n"))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DiffOptions {
    pub limit: usize,
    pub post: bool,
    pub rust_context: bool,
}

/// Build a PreToolUse unified diff with full Rust context or exact file line spans.
pub(crate) fn build_pre_tool_diff(
    tool_name: &str,
    args: &Value,
    rel: &str,
    real_target: &Path,
) -> String {
    if let Some(diff) = try_non_rust_span_diff(tool_name, args, rel, real_target) {
        return diff;
    }
    build_edit_diff(
        tool_name,
        args,
        rel,
        real_target,
        DiffOptions {
            limit: MAX_DIFF_BYTES,
            post: false,
            rust_context: true,
        },
    )
}

fn try_non_rust_span_diff(
    tool_name: &str,
    args: &Value,
    rel: &str,
    real_target: &Path,
) -> Option<String> {
    if real_target.as_os_str().is_empty()
        || rel.ends_with(".rs")
        || matches!(tool_name, "write_file" | "write_to_file")
    {
        return None;
    }
    let chunks = extract_chunks(tool_name, args);
    if chunks.is_empty() {
        return None;
    }
    let raw = read_regular_bounded(real_target, MAX_FILE_SCAN_BYTES)?;
    let file_text = String::from_utf8_lossy(&raw).replace("\r\n", "\n");
    let match_all = tool_name == "edit_file";
    let mut hunks = Vec::new();
    for (old_t, new_t, start_hint) in &chunks {
        append_chunk_hunks(&file_text, old_t, new_t, *start_hint, match_all, &mut hunks);
    }
    (!hunks.is_empty()).then(|| {
        truncate_utf8_lines(
            &format!("--- a/{rel}\n+++ b/{rel}\n{}\n", hunks.join("\n")),
            MAX_DIFF_BYTES,
        )
    })
}

fn append_chunk_hunks(
    file_text: &str,
    old_t: &str,
    new_t: &str,
    start_hint: Option<usize>,
    match_all: bool,
    hunks: &mut Vec<String>,
) {
    let spans = find_line_spans(file_text, old_t, new_t, start_hint, match_all);
    if !spans.is_empty() {
        for (s_idx, _, old_l, new_l) in spans {
            hunks.push(format_hunk(s_idx + 1, &old_l, &new_l));
        }
        return;
    }
    let old_l = split_lines(old_t);
    let new_l = split_lines(new_t);
    if !old_l.is_empty() || !new_l.is_empty() {
        hunks.push(format_hunk(start_hint.unwrap_or(1), &old_l, &new_l));
    }
}

/// Build a bounded unified diff for edit/write tools (pre-tool or post-tool loop tracking).
pub(crate) fn build_edit_diff(
    tool_name: &str,
    args: &Value,
    rel: &str,
    real_target: &Path,
    opts: DiffOptions,
) -> String {
    let chunks = extract_chunks(tool_name, args);
    if chunks.is_empty() {
        return String::new();
    }
    let file_text = if !real_target.as_os_str().is_empty()
        && !matches!(tool_name, "write_file" | "write_to_file")
    {
        read_regular_bounded(real_target, MAX_FILE_SCAN_BYTES)
            .map(|raw| String::from_utf8_lossy(&raw).replace("\r\n", "\n"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    if opts.rust_context && rel.ends_with(".rs") && !file_text.is_empty() {
        let diff = build_rust_context_diff(rel, &file_text, &chunks, tool_name == "edit_file");
        return if diff.is_empty() {
            String::new()
        } else {
            truncate_utf8_lines(&diff, opts.limit)
        };
    }
    let mut hunks = Vec::new();
    for (old_t, new_t, start_hint) in &chunks {
        let old_l = split_lines(old_t);
        let new_l = split_lines(new_t);
        if old_l.is_empty() && new_l.is_empty() {
            continue;
        }
        let mut start = start_hint.unwrap_or(1);
        if start_hint.is_none() && !file_text.is_empty() {
            let needles = if opts.post {
                [new_t.as_str(), old_t.as_str()]
            } else {
                [old_t.as_str(), new_t.as_str()]
            };
            if let Some(pos) = needles
                .iter()
                .filter(|n| !n.is_empty())
                .find_map(|n| file_text.find(n))
            {
                start = file_text[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
            }
        }
        hunks.push(format_hunk(start, &old_l, &new_l));
    }
    if hunks.is_empty() {
        String::new()
    } else {
        truncate_utf8_lines(
            &format!("--- a/{rel}\n+++ b/{rel}\n{}\n", hunks.join("\n")),
            opts.limit,
        )
    }
}

fn format_hunk(start: usize, old_l: &[String], new_l: &[String]) -> String {
    let mut lines = Vec::with_capacity(1 + old_l.len() + new_l.len());
    lines.push(format!(
        "@@ -{start},{} +{start},{} @@",
        old_l.len(),
        new_l.len()
    ));
    lines.extend(old_l.iter().map(|x| format!("-{x}")));
    lines.extend(new_l.iter().map(|x| format!("+{x}")));
    lines.join("\n")
}

/// Extract new file text for `write_file` / `write_to_file`, rejecting malformed or conflicting args.
pub(crate) fn extract_write_content(args: &Value) -> Result<&str, &'static str> {
    let empty_flag = args.get("EmptyFile").and_then(Value::as_bool) == Some(true);
    if let Some(v) = args.get("Content").or_else(|| args.get("CodeContent")) {
        let s = v
            .as_str()
            .ok_or("malformed write tool: Content/CodeContent must be a string")?;
        if empty_flag && !s.is_empty() {
            return Err("malformed write tool: EmptyFile conflicts with non-empty content");
        }
        return Ok(s);
    }
    if empty_flag {
        return Ok("");
    }
    Err("malformed write tool: missing Content or CodeContent")
}

/// Validate recognized edit tool arguments; returns `Ok(true)` for identical-text no-op edits,
/// `Ok(false)` for valid edits, or `Err(reason)` for structurally malformed inputs.
pub(crate) fn validate_edit_args(tool_name: &str, args: &Value) -> Result<bool, &'static str> {
    match tool_name {
        "write_file" | "write_to_file" => extract_write_content(args).map(|_| false),
        "edit_file" => {
            if let Some(edits_val) = args.get("Edits") {
                let edits = edits_val
                    .as_array()
                    .filter(|a| !a.is_empty())
                    .ok_or("malformed edit_file: Edits must be a non-empty array")?;
                return validate_chunk_pairs(edits, "Target", "Replacement");
            }
            validate_single_pair(args, "Target", "Replacement")
        }
        "replace_file_content" => validate_single_pair(args, "TargetContent", "ReplacementContent"),
        "multi_replace_file_content" => {
            let chunks = args
                .get("ReplacementChunks")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .ok_or(
                    "malformed multi_replace_file_content: missing non-empty ReplacementChunks",
                )?;
            validate_chunk_pairs(chunks, "TargetContent", "ReplacementContent")
        }
        _ => Err("malformed edit tool: unrecognized tool"),
    }
}

fn validate_single_pair(args: &Value, tk: &str, rk: &str) -> Result<bool, &'static str> {
    let target = args
        .get(tk)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("malformed edit tool: missing non-empty target content")?;
    let repl = args
        .get(rk)
        .and_then(Value::as_str)
        .ok_or("malformed edit tool: missing replacement content")?;
    Ok(target == repl)
}

fn validate_chunk_pairs(items: &[Value], tk: &str, rk: &str) -> Result<bool, &'static str> {
    let mut all_noop = true;
    for item in items {
        if !item.is_object() {
            return Err("malformed edit tool: chunk entry must be an object");
        }
        if !validate_single_pair(item, tk, rk)? {
            all_noop = false;
        }
    }
    Ok(all_noop)
}
