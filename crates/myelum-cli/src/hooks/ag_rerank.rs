//! Local BM25+struct boot reranking for Antigravity `SessionStart` with UTF-8 zero-savings guard.
//! Gated cleanly under `#[cfg(feature = "reflex")]` with zero-cost fallback under `--no-default-features`.

use std::path::Path;

use myelum_core::tokens::Tokenizer;
use serde_json::Value;

#[cfg(feature = "reflex")]
use std::env;
#[cfg(feature = "reflex")]
use std::process::{Command, Stdio};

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
    pub root: &'a Path,
    pub payload: &'a Value,
    pub boot_val: &'a Value,
    pub raw_boot_stdout: &'a str,
    pub raw_boot_tokens: usize,
    pub hot_total: usize,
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

#[cfg(feature = "reflex")]
pub(crate) fn maybe_local_rerank(input: &RerankInput<'_>) -> (String, usize, RerankMeta) {
    let default_meta = RerankMeta {
        reranked: false,
        rerank_ms: 0,
        hot_kept: input.hot_total,
        hot_total: input.hot_total,
    };
    let Some((task_hint, top_k)) = resolve_rerank_params(input) else {
        return (
            input.raw_boot_stdout.to_owned(),
            input.raw_boot_tokens,
            default_meta,
        );
    };
    let cache_key = rerank_cache_key(input, &task_hint, top_k);
    if let Some(hit) = load_rerank_cache(&cache_key, input.raw_boot_tokens, input.hot_total) {
        return hit;
    }
    let Some((pruned_stdout, pruned_tokens, meta)) = run_local_rerank(input, &task_hint, top_k)
    else {
        return (
            input.raw_boot_stdout.to_owned(),
            input.raw_boot_tokens,
            default_meta,
        );
    };
    save_rerank_cache(&cache_key, &pruned_stdout, pruned_tokens, &meta);
    (pruned_stdout, pruned_tokens, meta)
}

#[cfg(feature = "reflex")]
fn resolve_rerank_params(input: &RerankInput<'_>) -> Option<(String, usize)> {
    if env::var("ENGRAM_RERANK_DISABLE").as_deref() == Ok("1") {
        return None;
    }
    if env::var("ENGRAM_RERANK_MODE")
        .ok()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("remote"))
    {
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
    if input.hot_total < min_hot && input.raw_boot_tokens <= min_tokens {
        return None;
    }
    let (changed_files, changed_lines) = git_dirty_context(input.root);
    let tiny_diff = (1..=TINY_DIFF_MAX_LINES).contains(&changed_lines)
        && (1..=TINY_DIFF_MAX_FILES).contains(&changed_files.len());
    let task_hint = build_rerank_task(input.payload, input.boot_val, &changed_files);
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
    let opts = engram_reflex::WorkflowOptions {
        local_only: true,
        offline: true,
        ..engram_reflex::WorkflowOptions::default()
    };
    let engram_reflex::RerankResult::Filtered {
        ok: true,
        packet,
        stats,
    } = engram_reflex::rerank_engram(&client, input.boot_val, task_hint, top_k, 1.0, &opts).ok()?
    else {
        return None;
    };
    if stats.fallback_used
        || stats.error.is_some()
        || stats.dropped == 0
        || stats.kept >= stats.total_hot
    {
        return None;
    }
    let pruned_stdout = serde_json::to_string(&packet).ok()?;
    let pruned_tokens = input.codec.count(&pruned_stdout);
    // Strict zero-savings guard: only accept rerank when actual token count strictly drops!
    if pruned_tokens >= input.raw_boot_tokens {
        return None;
    }
    Some((
        pruned_stdout,
        pruned_tokens,
        RerankMeta {
            reranked: true,
            rerank_ms: stats.latency_ms,
            hot_kept: stats.kept,
            hot_total: stats.total_hot,
        },
    ))
}

#[cfg(feature = "reflex")]
fn rerank_cache_key(input: &RerankInput<'_>, task_hint: &str, top_k: usize) -> String {
    let key_src = format!(
        "v1|{}|{}|{top_k}|{}|{}",
        input.codec.name(),
        input.codec.revision_id(),
        myelum_core::sha256_hex(input.raw_boot_stdout.as_bytes()),
        myelum_core::sha256_hex(task_hint.as_bytes()),
    );
    myelum_core::sha256_hex(key_src.as_bytes())[..24].to_owned()
}

#[cfg(feature = "reflex")]
fn load_rerank_cache(
    key: &str,
    raw_boot_tokens: usize,
    hot_total: usize,
) -> Option<(String, usize, RerankMeta)> {
    let dir = crate::hooks::common::autopilot_state_dir().join("rerank-cache");
    let canon_dir = dir.canonicalize().ok()?;
    let canon_path = dir.join(format!("{key}.json")).canonicalize().ok()?;
    if !canon_path.starts_with(&canon_dir) {
        return None;
    }
    let raw = std::fs::read_to_string(&canon_path).ok()?;
    let obj: Value = serde_json::from_str(&raw).ok()?;
    let pruned = obj.get("stdout").and_then(Value::as_str)?.to_owned();
    let tokens = usize::try_from(obj.get("tokens").and_then(Value::as_u64)?).ok()?;
    let kept = usize::try_from(obj.get("hot_kept").and_then(Value::as_u64)?).ok()?;
    if tokens >= raw_boot_tokens || kept >= hot_total {
        return None;
    }
    Some((
        pruned,
        tokens,
        RerankMeta {
            reranked: true,
            rerank_ms: 0,
            hot_kept: kept,
            hot_total,
        },
    ))
}

#[cfg(feature = "reflex")]
fn save_rerank_cache(key: &str, pruned_stdout: &str, tokens: usize, meta: &RerankMeta) {
    let dir = crate::hooks::common::autopilot_state_dir().join("rerank-cache");
    let val = serde_json::json!({
        "stdout": pruned_stdout,
        "tokens": tokens,
        "hot_kept": meta.hot_kept,
    });
    if let Ok(bytes) = serde_json::to_vec(&val) {
        let _ = crate::hooks::common::atomic_write_private(&dir, &format!("{key}.json"), &bytes);
    }
}

#[cfg(not(feature = "reflex"))]
pub(crate) fn maybe_local_rerank(input: &RerankInput<'_>) -> (String, usize, RerankMeta) {
    let _ = (input.root, input.payload, input.boot_val, input.codec);
    (
        input.raw_boot_stdout.to_owned(),
        input.raw_boot_tokens,
        RerankMeta {
            reranked: false,
            rerank_ms: 0,
            hot_kept: input.hot_total,
            hot_total: input.hot_total,
        },
    )
}

#[cfg(feature = "reflex")]
fn git_dirty_context(root: &Path) -> (Vec<String>, usize) {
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
