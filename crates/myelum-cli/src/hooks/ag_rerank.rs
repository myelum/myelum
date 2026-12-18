//! Local BM25+struct boot reranking for Antigravity `SessionStart` with wide-pool candidate
//! fetching, final tokenizer budget packing, and `myelum-reflex` cache reuse.
//! Gated cleanly under `#[cfg(feature = "reflex")]` with zero-cost fallback under `--no-default-features`.

use std::path::Path;
use std::process::{Command, Stdio};

use myelum_core::tokens::Tokenizer;
use serde_json::Value;

#[cfg(feature = "reflex")]
use std::env;

#[cfg(feature = "reflex")]
const DEFAULT_RERANK_MIN_HOT: usize = 12;
#[cfg(feature = "reflex")]
const DEFAULT_RERANK_MIN_TOKENS: usize = 3500;
#[cfg(feature = "reflex")]
const DEFAULT_RERANK_TOP_K: usize = 6;
#[cfg(feature = "reflex")]
const TINY_DIFF_MAX_LINES: usize = 100;
#[cfg(feature = "reflex")]
const TINY_DIFF_MAX_FILES: usize = 4;
#[cfg(feature = "reflex")]
const TINY_DIFF_TOP_K: usize = 4;

#[derive(Debug, Default)]
pub(crate) struct RerankMeta {
    pub reranked: bool,
    pub rerank_ms: u64,
    pub hot_kept: usize,
    pub hot_total: usize,
}

pub(crate) struct RerankInput<'a> {
    pub payload: &'a Value,
    pub pool_val: &'a Value,
    pub pool_tokens: usize,
    pub pool_hot_total: usize,
    pub baseline_stdout: &'a str,
    pub baseline_tokens: usize,
    pub baseline_ids: &'a [String],
    pub pool_exceeded_budget: bool,
    pub changed_files: &'a [String],
    pub changed_lines: usize,
    pub budget: usize,
    pub codec: Tokenizer,
}

pub(crate) fn extract_user_prompt(payload: &Value) -> &str {
    for key in ["lastUserInput", "prompt", "userPrompt", "initialPrompt"] {
        if let Some(val) = payload.get(key).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return val;
        }
    }
    ""
}

/// Builds a sanitized single-line `BootArgs.focus` string (`<= 512` UTF-8 bytes, no controls)
/// from dirty git paths and the user prompt by delegating to `context::derive_boot_focus`.
pub(crate) fn build_boot_focus(payload: &Value, changed_files: &[String]) -> Option<String> {
    let prompt = extract_user_prompt(payload);
    crate::context::derive_boot_focus(prompt, changed_files)
}

/// Returns true when local reflex reranking is compiled in and not disabled by env.
#[cfg(feature = "reflex")]
pub(crate) fn rerank_enabled() -> bool {
    if env::var("ENGRAM_RERANK_DISABLE").as_deref() == Ok("1") {
        return false;
    }
    !env::var("ENGRAM_RERANK_MODE")
        .ok()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("remote"))
}

#[cfg(not(feature = "reflex"))]
pub(crate) fn rerank_enabled() -> bool {
    false
}

/// Extracts ordered memory IDs from `packet["data"]["hot"]`.
pub(crate) fn hot_ids(packet: &Value) -> Vec<String> {
    packet
        .pointer("/data/hot")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Packs a boot JSON packet into `<= budget` tokens under `codec`, keeping pinned items first
/// and greedily scanning ranked ordinary items (skipping oversized entries and continuing to pack
/// subsequent fitting items, setting `truncated: true`). Returns `None` if even the mandatory
/// pinned prefix exceeds `budget`.
pub(crate) fn pack_boot_json_to_budget(
    packet: &Value,
    budget: usize,
    codec: Tokenizer,
) -> Option<(String, usize, Vec<String>)> {
    let full = serde_json::to_string(packet).ok()?;
    let full_tokens = codec.count(&full);
    if full_tokens <= budget {
        return Some((full, full_tokens, hot_ids(packet)));
    }
    let hot = packet.pointer("/data/hot")?.as_array()?;
    let mut pins = Vec::new();
    let mut ordinary = Vec::new();
    for item in hot {
        if item.get("pinned").and_then(Value::as_bool) == Some(true) {
            pins.push(item.clone());
        } else {
            ordinary.push(item.clone());
        }
    }

    let mut clone = packet.clone();
    if let Some(obj) = clone.as_object_mut() {
        obj.insert("truncated".to_owned(), Value::Bool(true));
    }
    if let Some(data) = clone.get_mut("data").and_then(Value::as_object_mut) {
        data.insert("hot".to_owned(), Value::Array(pins));
    }
    let mut best_enc = serde_json::to_string(&clone).ok()?;
    let mut best_tok = codec.count(&best_enc);
    if best_tok > budget {
        return None;
    }
    for item in ordinary {
        if let Some(arr) = clone.pointer_mut("/data/hot").and_then(Value::as_array_mut) {
            arr.push(item);
        }
        let enc = serde_json::to_string(&clone).ok()?;
        let tok = codec.count(&enc);
        if tok <= budget {
            best_enc = enc;
            best_tok = tok;
        } else if let Some(arr) = clone.pointer_mut("/data/hot").and_then(Value::as_array_mut) {
            arr.pop();
        }
    }
    Some((best_enc, best_tok, hot_ids(&clone)))
}

#[cfg(feature = "reflex")]
pub(crate) fn maybe_local_rerank(input: &RerankInput<'_>) -> (String, usize, RerankMeta) {
    let default_meta = RerankMeta {
        reranked: false,
        rerank_ms: 0,
        hot_kept: input.baseline_ids.len(),
        hot_total: input.pool_hot_total,
    };
    let Some((task_hint, top_k)) = resolve_rerank_params(input) else {
        return (
            input.baseline_stdout.to_owned(),
            input.baseline_tokens,
            default_meta,
        );
    };
    let Some((final_stdout, final_tokens, meta)) = run_local_rerank(input, &task_hint, top_k)
    else {
        return (
            input.baseline_stdout.to_owned(),
            input.baseline_tokens,
            default_meta,
        );
    };
    (final_stdout, final_tokens, meta)
}

#[cfg(feature = "reflex")]
fn resolve_rerank_params(input: &RerankInput<'_>) -> Option<(String, usize)> {
    if !rerank_enabled() {
        return None;
    }
    let min_hot = env::var("ENGRAM_RERANK_MIN_HOT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RERANK_MIN_HOT);
    let min_tokens = env::var("ENGRAM_RERANK_MIN_TOKENS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RERANK_MIN_TOKENS);
    if !input.pool_exceeded_budget
        && input.pool_hot_total < min_hot
        && input.pool_tokens <= min_tokens
    {
        return None;
    }
    let tiny_diff = (1..=TINY_DIFF_MAX_LINES).contains(&input.changed_lines)
        && (1..=TINY_DIFF_MAX_FILES).contains(&input.changed_files.len());
    let task_hint = build_rerank_task(input.payload, input.pool_val, input.changed_files);
    if task_hint.trim().is_empty() {
        return None;
    }
    let default_k = if tiny_diff {
        TINY_DIFF_TOP_K
    } else {
        DEFAULT_RERANK_TOP_K
    };
    let top_k = env::var("ENGRAM_RERANK_TOP_K")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default_k);
    Some((task_hint, top_k))
}

#[cfg(feature = "reflex")]
fn run_local_rerank(
    input: &RerankInput<'_>,
    task_hint: &str,
    top_k: usize,
) -> Option<(String, usize, RerankMeta)> {
    let cfg = engram_reflex::Config {
        offline: true,
        ..engram_reflex::Config::default()
    };
    let client = engram_reflex::Client::new(cfg).ok()?;
    let cache_dir = crate::hooks::common::autopilot_state_dir().join("rerank-cache");
    let opts = engram_reflex::WorkflowOptions {
        local_only: true,
        offline: true,
        cache_dir: Some(cache_dir),
        ..engram_reflex::WorkflowOptions::default()
    };
    let engram_reflex::RerankResult::Filtered {
        ok: true,
        packet,
        stats,
    } = engram_reflex::rerank_engram(&client, input.pool_val, task_hint, top_k, 1.0, &opts).ok()?
    else {
        return None;
    };
    if stats.fallback_used || stats.error.is_some() {
        return None;
    }
    let (final_stdout, final_tokens, final_ids) =
        pack_boot_json_to_budget(&packet, input.budget, input.codec)?;
    let accepted = if input.pool_exceeded_budget {
        // Wide pool exceeded final budget: accept whenever reranking reordered, promoted from
        // beyond the raw truncation cutoff, or reduced token footprint.
        final_ids.as_slice() != input.baseline_ids || final_tokens < input.baseline_tokens
    } else {
        // Entire pool already fit in budget: enforce strict zero-savings guard.
        stats.dropped > 0
            && final_ids.len() < input.pool_hot_total
            && final_tokens < input.baseline_tokens
    };
    if !accepted {
        return None;
    }
    Some((
        final_stdout,
        final_tokens,
        RerankMeta {
            reranked: true,
            rerank_ms: if stats.cache_hit { 0 } else { stats.latency_ms },
            hot_kept: final_ids.len(),
            hot_total: input.pool_hot_total,
        },
    ))
}

#[cfg(not(feature = "reflex"))]
pub(crate) fn maybe_local_rerank(input: &RerankInput<'_>) -> (String, usize, RerankMeta) {
    let _ = (
        input.payload,
        input.pool_val,
        input.pool_tokens,
        input.pool_exceeded_budget,
        input.changed_files,
        input.changed_lines,
        input.budget,
        input.codec,
    );
    (
        input.baseline_stdout.to_owned(),
        input.baseline_tokens,
        RerankMeta {
            reranked: false,
            rerank_ms: 0,
            hot_kept: input.baseline_ids.len(),
            hot_total: input.pool_hot_total,
        },
    )
}

pub(crate) fn git_dirty_context(root: &Path) -> (Vec<String>, usize) {
    let mut cmd = Command::new("git");
    for k in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        cmd.env_remove(k);
    }
    let Ok(out) = cmd
        .arg("-C")
        .arg(root)
        .args(["diff", "--numstat", "HEAD"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return (Vec::new(), 0);
    };
    if !out.status.success() {
        return (Vec::new(), 0);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut files = Vec::new();
    let mut total_lines = 0usize;
    for line in text.lines() {
        let mut parts = line.split('\t');
        let (Some(added), Some(removed), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(n) = added.parse::<usize>() {
            total_lines += n;
        }
        if let Ok(n) = removed.parse::<usize>() {
            total_lines += n;
        }
        files.push(path.to_owned());
    }
    (files, total_lines)
}

#[cfg(feature = "reflex")]
fn build_rerank_task(payload: &Value, boot_val: &Value, changed_files: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let prompt = extract_user_prompt(payload).trim();
    if !prompt.is_empty() {
        parts.push(prompt.chars().take(400).collect());
    }
    if !changed_files.is_empty() {
        let joined = changed_files
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("Changed files: {joined}"));
    }
    if let Some(ho) = boot_val
        .pointer("/data/latestHandoff")
        .and_then(Value::as_object)
    {
        if let Some(steps) = ho.get("nextSteps").and_then(Value::as_array) {
            let txt: String = steps
                .iter()
                .take(3)
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("; ");
            if !txt.is_empty() {
                parts.push(format!(
                    "Next steps: {}",
                    txt.chars().take(300).collect::<String>()
                ));
            }
        } else if let Some(summary) = ho.get("summary").and_then(Value::as_str)
            && !summary.trim().is_empty()
        {
            parts.push(format!(
                "Handoff: {}",
                summary.trim().chars().take(240).collect::<String>()
            ));
        }
    }
    parts.join(" | ").chars().take(800).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn build_boot_focus_sanitizes_multiline_and_truncates_utf8_bytes() {
        let multiline = "first line\n\tsecond line\r\nthird\x07line";
        let payload = json!({ "lastUserInput": multiline });
        let focus = build_boot_focus(&payload, &["src/a.rs".to_owned()]).expect("focus");
        assert!(
            focus.len() <= engram::contract::limits::QUERY,
            "focus exceeds 512 bytes: {}",
            focus.len()
        );
        assert!(
            !focus.chars().any(char::is_control),
            "focus contains control char: {focus:?}"
        );
        assert!(
            focus.contains("first line second line third line"),
            "{focus:?}"
        );

        let multibyte = "țară ☕ 🚀 ".repeat(100);
        let mb_payload = json!({ "lastUserInput": multibyte });
        let mb_focus = build_boot_focus(&mb_payload, &[]).expect("multibyte focus");
        assert!(
            mb_focus.len() <= engram::contract::limits::QUERY,
            "multibyte focus exceeds 512 UTF-8 bytes: {}",
            mb_focus.len()
        );
        assert!(
            !mb_focus.chars().any(char::is_control),
            "multibyte focus contains control char: {mb_focus:?}"
        );
    }

    #[test]
    fn pack_boot_json_skips_oversized_item_and_keeps_smaller_fitting_item() {
        let large_text = "alpha beta gamma delta epsilon zeta eta theta ".repeat(40);
        let packet = json!({
            "v": 1,
            "ok": true,
            "truncated": false,
            "data": {
                "hot": [
                    { "id": "P-1", "pinned": true, "text": "pin" },
                    { "id": "LARGE", "text": large_text },
                    { "id": "SMALL", "text": "tiny fit" }
                ]
            }
        });
        let codec = Tokenizer::Reference;
        let base_only = json!({
            "v": 1,
            "ok": true,
            "truncated": true,
            "data": {
                "hot": [
                    { "id": "P-1", "pinned": true, "text": "pin" },
                    { "id": "SMALL", "text": "tiny fit" }
                ]
            }
        });
        let budget = codec.count(&serde_json::to_string(&base_only).unwrap()) + 2;
        let (encoded, tokens, ids) =
            pack_boot_json_to_budget(&packet, budget, codec).expect("packed");
        assert!(tokens <= budget, "{tokens} > {budget}: {encoded}");
        assert_eq!(ids, vec!["P-1".to_owned(), "SMALL".to_owned()]);
    }
}
