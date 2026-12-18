//! Telemetry JSONL record assembly and in-process `meter` pricing for Antigravity `Stop`.

use std::path::Path;

use serde_json::{Value, json};

use crate::hooks::ag_telemetry::TelemetryStats;
use crate::hooks::common::{format_utc_iso8601, now_unix_secs};
use crate::meter::measure_usage_json;

pub(crate) fn build_telemetry_record(
    conv_id: &str,
    payload: &Value,
    stats: &TelemetryStats,
    boot_meta: &Value,
    is_subagent: bool,
    parent_id: &str,
) -> Value {
    let has_boot = boot_meta.as_object().is_some_and(|o| !o.is_empty());
    let reranked = boot_meta.get("reranked").and_then(Value::as_bool) == Some(true);
    let repo_name = boot_meta
        .get("repo")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            payload
                .get("cwd")
                .and_then(Value::as_str)
                .and_then(|c| Path::new(c).file_name())
                .map(|n| n.to_string_lossy().into_owned())
        });
    let total_prompt = stats
        .total_input_tokens
        .saturating_add(stats.total_cache_read_tokens);
    let cache_hit_ratio = if total_prompt > 0 {
        ((stats.total_cache_read_tokens as f64 / total_prompt as f64) * 1000.0).round() / 1000.0
    } else {
        0.0
    };
    let uncached_per_turn = if stats.turns > 0 {
        ((stats.total_input_tokens as f64 / stats.turns as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };

    let (delta, rows, total_cost) = measure_models(stats, boot_meta);

    json!({
        "ts": format_utc_iso8601(now_unix_secs()),
        "event": "session_stop",
        "myelum_version": env!("CARGO_PKG_VERSION"),
        "tokenizer": boot_meta.get("tokenizer").cloned().unwrap_or(Value::Null),
        "tokenizer_rev": boot_meta.get("tokenizer_rev").cloned().unwrap_or(Value::Null),
        "conversationId": conv_id,
        "role": if is_subagent { "subagent" } else { "main" },
        "parentConversationId": if parent_id.is_empty() { Value::Null } else { json!(parent_id) },
        "repo": repo_name,
        "model": if stats.model.is_empty() { Value::Null } else { json!(stats.model) },
        "turns": stats.turns,
        "toolCalls": stats.tool_calls,
        "compactions": stats.compactions,
        "totalInputTokens": stats.total_input_tokens,
        "totalCacheReadTokens": stats.total_cache_read_tokens,
        "totalOutputTokens": stats.total_output_tokens,
        "peakContextTokens": stats.peak_context_tokens,
        "lastContextTokens": stats.last_context_tokens,
        "uncachedInputPerTurn": uncached_per_turn,
        "cacheHitRatio": cache_hit_ratio,
        "engramBootTokens": boot_meta.get("boot_tokens").cloned().unwrap_or(Value::Null),
        "engramBootTokensRaw": boot_meta.get("raw_boot_tokens").cloned().unwrap_or(Value::Null),
        "engramReranked": if has_boot { Value::Bool(reranked) } else { Value::Null },
        "engramRerankMs": if reranked { boot_meta.get("rerank_ms").cloned().unwrap_or(Value::Null) } else { Value::Null },
        "repeatedNumberedTokens": stats.read_tokens,
        "skippedReadPackets": stats.read_skips,
        "usageComplete": stats.usage_complete,
        "rerankPacketDelta": delta,
        "usageByModel": rows,
        "estimatedCostUsd": total_cost,
        "engramHotKept": boot_meta.get("hot_kept").cloned().unwrap_or(Value::Null),
        "engramHotTotal": boot_meta.get("hot_total").cloned().unwrap_or(Value::Null),
        "engramVerdict": stats.verdict,
        "engramNote": stats.note,
    })
}

fn measure_models(
    stats: &TelemetryStats,
    boot_meta: &Value,
) -> (Option<i64>, Vec<Value>, Option<f64>) {
    let raw = boot_meta.get("raw_boot_tokens").and_then(Value::as_u64);
    let sent = boot_meta.get("boot_tokens").and_then(Value::as_u64);
    let tok_ok = matches!(
        boot_meta.get("tokenizer").and_then(Value::as_str),
        Some("o200k_base" | "gemma4")
    );
    let mut pairs = if tok_ok
        && boot_meta.get("reranked").and_then(Value::as_bool) == Some(true)
        && let (Some(r), Some(s)) = (raw, sent)
        && r > 0
        && s > 0
    {
        vec![json!({"baseline": r, "payload": s, "reread": 0})]
    } else {
        Vec::new()
    };

    let mut rows = Vec::new();
    let mut delta: Option<i64> = None;
    let mut all_priced = true;
    let mut cost_sum = 0.0f64;

    for (model, &[fresh, cached, out]) in &stats.by_model {
        let model_id = if model.is_empty() {
            "unknown"
        } else {
            model.as_str()
        };
        let input_total = fresh.saturating_add(cached);
        let req = json!({
            "model": model_id,
            "input_tokens": input_total,
            "cached_input_tokens": cached,
            "output_tokens": out,
            "comparisons": pairs,
        });
        let metered = measure_usage_json(&req);
        if let Some(ref res) = metered
            && !pairs.is_empty()
            && let Some(d) = res.get("delta_tokens").and_then(Value::as_i64)
        {
            delta = Some(d);
            pairs.clear();
        }
        let cost = metered
            .as_ref()
            .filter(|res| {
                stats.usage_complete
                    && !model.is_empty()
                    && res.get("pricing").and_then(Value::as_str) == Some("configured")
            })
            .and_then(|res| res.get("cost_usd").and_then(Value::as_f64))
            .filter(|c| c.is_finite() && *c >= 0.0);
        if let Some(c) = cost {
            cost_sum += c;
        } else {
            all_priced = false;
        }
        rows.push(json!({
            "model": model_id,
            "input_tokens": input_total,
            "cached_input_tokens": cached,
            "uncached_input_tokens": fresh,
            "output_tokens": out,
            "cost_usd": cost,
        }));
    }
    let total_cost = (!rows.is_empty() && all_priced).then_some(cost_sum);
    (delta, rows, total_cost)
}
