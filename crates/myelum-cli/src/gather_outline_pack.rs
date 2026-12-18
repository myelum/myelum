//! Antigravity `run_command` prefix auto-packer for `gather --outline`.
//!
//! Keeps stdout `<= AG_RUN_COMMAND_MAX_BYTES` by emitting complete per-file JSON lines in
//! order, or trimming the first oversized JSON envelope on whole-item boundaries with
//! `"truncated": true` and a concise continuation footer (or whole lines for non-JSON).

use std::fmt::Write as _;

use serde_json::Value;

fn file_preview(items: &[(&str, &str)], limit: usize) -> String {
    let mut names: Vec<&str> = items.iter().take(limit).map(|(p, _)| *p).collect();
    if items.len() > limit {
        names.push("...");
    }
    names.join(", ")
}

fn format_outline_items_footer(
    rem_items: usize,
    path: &str,
    next_line: Option<u64>,
    omitted_files: &[(&str, &str)],
) -> String {
    let line_note = next_line.map_or_else(String::new, |ln| format!(" (next line {ln})"));
    if omitted_files.is_empty() {
        format!("[ag-cap: omitted {rem_items} item(s) in {path}{line_note}; pass --budget-bytes]\n")
    } else {
        let prev = file_preview(omitted_files, 3);
        format!(
            "[ag-cap: omitted {rem_items} item(s) in {path}{line_note} + {} file(s): {prev}; pass --budget-bytes]\n",
            omitted_files.len()
        )
    }
}

fn pack_outline_json_items(
    target: &str,
    raw: &str,
    omitted_files: &[(&str, &str)],
    max_bytes: usize,
) -> Option<String> {
    let mut val: Value = serde_json::from_str(raw.trim()).ok()?;
    let orig_items = val.pointer("/data/items")?.as_array()?.clone();
    if orig_items.is_empty() {
        return None;
    }
    val.as_object_mut()?
        .insert("truncated".into(), Value::Bool(true));
    if let Some(arr) = val.pointer_mut("/data/items").and_then(Value::as_array_mut) {
        arr.clear();
    }
    let base_len = serde_json::to_string(&val).ok()?.len() + 1;
    let mut kept = Vec::new();
    let mut items_len = 0usize;
    for (idx, item) in orig_items.iter().enumerate() {
        let item_bytes = serde_json::to_string(item).ok()?.len() + usize::from(idx > 0);
        let rem = orig_items.len() - (idx + 1);
        let ft = if rem == 0 && omitted_files.is_empty() {
            String::new()
        } else {
            let next_item = orig_items.get(idx + 1);
            let path = next_item
                .and_then(|v| v.get("path"))
                .and_then(Value::as_str)
                .unwrap_or(target);
            let next_line = next_item
                .and_then(|v| v.get("firstLine"))
                .and_then(Value::as_u64);
            format_outline_items_footer(rem, path, next_line, omitted_files)
        };
        if base_len + items_len + item_bytes + ft.len() <= max_bytes {
            items_len += item_bytes;
            kept.push(item.clone());
        } else {
            break;
        }
    }
    if kept.is_empty() {
        return None;
    }
    let rem = orig_items.len() - kept.len();
    let next_item = orig_items.get(kept.len());
    let path = next_item
        .and_then(|v| v.get("path"))
        .and_then(Value::as_str)
        .unwrap_or(target);
    let next_line = next_item
        .and_then(|v| v.get("firstLine"))
        .and_then(Value::as_u64);
    let ft = format_outline_items_footer(rem, path, next_line, omitted_files);
    if let Some(arr) = val.pointer_mut("/data/items").and_then(Value::as_array_mut) {
        *arr = kept;
    }
    let mut out = serde_json::to_string(&val).ok()?;
    out.push('\n');
    if rem > 0 || !omitted_files.is_empty() {
        out.push_str(&ft);
    }
    (out.len() <= max_bytes).then_some(out)
}

fn pack_outline_lines(raw: &str, max_bytes: usize) -> Option<String> {
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() <= 1 {
        return None;
    }
    let mut acc = 0usize;
    let mut best = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        acc += line.len() + 1;
        let rem = lines.len() - (idx + 1);
        let ft = format!("[ag-cap: omitted {rem} line(s); pass --budget-bytes]\n");
        if acc + ft.len() <= max_bytes {
            best = idx + 1;
        } else {
            break;
        }
    }
    if best == 0 {
        return None;
    }
    let rem = lines.len() - best;
    let mut out = String::with_capacity(max_bytes.min(raw.len()));
    for line in &lines[..best] {
        out.push_str(line);
        out.push('\n');
    }
    let _ = writeln!(out, "[ag-cap: omitted {rem} line(s); pass --budget-bytes]");
    (out.len() <= max_bytes).then_some(out)
}

/// Prefix-packs `gather --outline` outputs into `<= max_bytes` with a continuation footer.
pub(crate) fn pack_ag_outline(chunks: &[(&str, &str)], max_bytes: usize) -> Result<String, String> {
    let total: usize = chunks.iter().map(|(_, s)| s.len()).sum();
    if total <= max_bytes {
        let mut all = String::with_capacity(total);
        for (_, s) in chunks {
            all.push_str(s);
        }
        return Ok(all);
    }
    let mut out = String::with_capacity(max_bytes.min(total));
    let mut taken = 0usize;
    for (idx, (_, chunk)) in chunks.iter().enumerate() {
        let rem = &chunks[idx + 1..];
        let ft_len = if rem.is_empty() {
            0
        } else {
            let prev = file_preview(rem, 3);
            format!(
                "[ag-cap: omitted {} file(s): {prev}; query fewer files or pass --budget-bytes]\n",
                rem.len()
            )
            .len()
        };
        if out.len() + chunk.len() + ft_len <= max_bytes {
            out.push_str(chunk);
            taken += 1;
        } else {
            break;
        }
    }
    if taken > 0 {
        let rem = &chunks[taken..];
        let prev = file_preview(rem, 3);
        let _ = writeln!(
            out,
            "[ag-cap: omitted {} file(s): {prev}; query fewer files or pass --budget-bytes]",
            rem.len()
        );
        return Ok(out);
    }
    let (first_label, first_chunk) = chunks[0];
    if let Some(packed) = pack_outline_json_items(first_label, first_chunk, &chunks[1..], max_bytes)
    {
        return Ok(packed);
    }
    if let Some(packed) = pack_outline_lines(first_chunk, max_bytes) {
        return Ok(packed);
    }
    Err(format!(
        "outline output is {total} bytes (> {max_bytes}B run_command limit); query fewer files per call or pass --budget-bytes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gather_guard::AG_RUN_COMMAND_MAX_BYTES;

    #[test]
    fn pack_outline_trims_single_json_envelope_and_keeps_valid_json() {
        let items: Vec<Value> = (1..=80)
            .map(|i| {
                serde_json::json!({
                    "path": "many.rs",
                    "kind": "fn",
                    "name": format!("long_generated_function_name_{i:03}"),
                    "signature": format!("pub fn long_generated_function_name_{i:03}(a: i32) -> i32"),
                    "firstLine": i,
                    "lastLine": i,
                })
            })
            .collect();
        let raw = format!(
            "{}\n",
            serde_json::json!({"v":1,"ok":true,"data":{"items":items,"coverage":"verified"},"truncated":false})
        );
        let packed = pack_ag_outline(&[("many.rs", &raw)], AG_RUN_COMMAND_MAX_BYTES).expect("pack");
        assert!(packed.len() <= AG_RUN_COMMAND_MAX_BYTES);
        let (json_line, footer) = packed.split_once('\n').expect("two lines");
        let parsed: Value = serde_json::from_str(json_line).expect("valid json");
        assert_eq!(parsed["truncated"], true);
        let kept = parsed["data"]["items"].as_array().expect("items").len();
        assert!(kept > 5 && kept < 80, "kept={kept}");
        assert!(
            footer.contains(&format!("(next line {})", kept + 1)),
            "{footer}"
        );
    }

    #[test]
    fn pack_outline_prefix_packs_complete_files_and_lists_omitted() {
        let a = format!("{{\"file\":\"a.rs\",\"pad\":\"{}\"}}\n", "x".repeat(4800));
        let b = format!("{{\"file\":\"b.rs\",\"pad\":\"{}\"}}\n", "y".repeat(4800));
        let c = format!("{{\"file\":\"c.rs\",\"pad\":\"{}\"}}\n", "z".repeat(1200));
        let packed = pack_ag_outline(
            &[("a.rs", &a), ("b.rs", &b), ("c.rs", &c)],
            AG_RUN_COMMAND_MAX_BYTES,
        )
        .expect("pack");
        assert!(packed.len() <= AG_RUN_COMMAND_MAX_BYTES);
        assert!(packed.contains("\"file\":\"a.rs\""), "{packed}");
        assert!(!packed.contains("\"file\":\"b.rs\""), "{packed}");
        assert!(
            packed.contains("[ag-cap: omitted 2 file(s): b.rs, c.rs;"),
            "{packed}"
        );
    }
}
