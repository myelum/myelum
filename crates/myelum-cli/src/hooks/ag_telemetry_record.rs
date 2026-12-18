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
        let cost = resolve_model_cost(
            model,
            fresh,
            cached,
            out,
            stats.usage_complete,
            metered.as_ref(),
        );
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

#[derive(Debug, Clone, Copy)]
struct PulseRate {
    model: &'static str,
    // Trillionths of USD per token (== USD per 1M tokens * 1_000_000).
    fresh_trillionths: i128,
    cached_trillionths: i128,
    output_trillionths: i128,
    max_req_input: Option<u64>,
}

const TRILLION_USD: f64 = 1_000_000_000_000.0;

// 1:1 parity with myelum-pulse/docs/rates.json and engine/src/pricing.rs (verified 2026-12-17).
// Unverified models (gemini-4-hydrogen-tiered, gemini-4-argon, gemini-flash-worker-agy,
// gemini-pro-orchestrator-neon, codex-auto-review) stay intentionally unpriced.
const PULSE_RATES: &[PulseRate] = &[
    PulseRate {
        model: "gpt-6.3-astra",
        fresh_trillionths: 8_000_000,
        cached_trillionths: 400_000,
        output_trillionths: 40_000_000,
        max_req_input: Some(272_000),
    },
    PulseRate {
        model: "gpt-6.2-astra",
        fresh_trillionths: 8_000_000,
        cached_trillionths: 400_000,
        output_trillionths: 40_000_000,
        max_req_input: Some(272_000),
    },
    PulseRate {
        model: "gpt-6.2-sol",
        fresh_trillionths: 2_000_000,
        cached_trillionths: 100_000,
        output_trillionths: 10_000_000,
        max_req_input: Some(272_000),
    },
    PulseRate {
        model: "gpt-6.1-sol",
        fresh_trillionths: 2_000_000,
        cached_trillionths: 100_000,
        output_trillionths: 10_000_000,
        max_req_input: Some(272_000),
    },
    PulseRate {
        model: "gpt-6.1-terra",
        fresh_trillionths: 1_000_000,
        cached_trillionths: 50_000,
        output_trillionths: 5_000_000,
        max_req_input: Some(272_000),
    },
    PulseRate {
        model: "gemini-4-neon",
        fresh_trillionths: 3_000_000,
        cached_trillionths: 150_000,
        output_trillionths: 15_000_000,
        max_req_input: None,
    },
    PulseRate {
        model: "gemini-4-carbon",
        fresh_trillionths: 4_000_000,
        cached_trillionths: 200_000,
        output_trillionths: 20_000_000,
        max_req_input: None,
    },
    PulseRate {
        model: "gemini-4-hydrogen",
        fresh_trillionths: 1_500_000,
        cached_trillionths: 75_000,
        output_trillionths: 7_500_000,
        max_req_input: None,
    },
    PulseRate {
        model: "gemini-helium",
        fresh_trillionths: 1_500_000,
        cached_trillionths: 75_000,
        output_trillionths: 7_500_000,
        max_req_input: None,
    },
    PulseRate {
        model: "gemini-3.8-flash",
        fresh_trillionths: 750_000,
        cached_trillionths: 75_000,
        output_trillionths: 3_750_000,
        max_req_input: None,
    },
    PulseRate {
        model: "claude-fable-5-1",
        fresh_trillionths: 10_000_000,
        cached_trillionths: 250_000,
        output_trillionths: 50_000_000,
        max_req_input: None,
    },
    PulseRate {
        model: "claude-fable-5-2",
        fresh_trillionths: 8_000_000,
        cached_trillionths: 200_000,
        output_trillionths: 40_000_000,
        max_req_input: None,
    },
    PulseRate {
        model: "claude-opus-5-5",
        fresh_trillionths: 4_000_000,
        cached_trillionths: 200_000,
        output_trillionths: 20_000_000,
        max_req_input: None,
    },
    PulseRate {
        model: "claude-sonnet-5-5",
        fresh_trillionths: 2_000_000,
        cached_trillionths: 100_000,
        output_trillionths: 10_000_000,
        max_req_input: None,
    },
    PulseRate {
        model: "claude-haiku-5-5",
        fresh_trillionths: 100_000,
        cached_trillionths: 10_000,
        output_trillionths: 500_000,
        max_req_input: Some(100_000),
    },
];

fn lookup_pulse_rate(model: &str) -> Option<&'static PulseRate> {
    let norm = match model {
        "helium" => "gemini-helium",
        "helium-low" => "gemini-helium-low",
        "helium-medium" => "gemini-helium-medium",
        "helium-high" => "gemini-helium-high",
        "helium-xhigh" => "gemini-helium-xhigh",
        other => other,
    };
    PULSE_RATES.iter().find(|r| {
        norm == r.model
            || matches!(
                norm.strip_prefix(r.model),
                Some("-low" | "-medium" | "-high" | "-xhigh")
            )
    })
}

fn pulse_cost_usd(model: &str, fresh: u64, cached: u64, out: u64) -> Option<f64> {
    let rate = lookup_pulse_rate(model)?;
    if rate
        .max_req_input
        .is_some_and(|limit| fresh.saturating_add(cached) > limit)
    {
        return None;
    }
    let total_trillionths = i128::from(fresh) * rate.fresh_trillionths
        + i128::from(cached) * rate.cached_trillionths
        + i128::from(out) * rate.output_trillionths;
    let usd = total_trillionths as f64 / TRILLION_USD;
    (usd.is_finite() && usd >= 0.0).then_some(usd)
}

fn resolve_model_cost(
    model: &str,
    fresh: u64,
    cached: u64,
    out: u64,
    usage_complete: bool,
    metered: Option<&Value>,
) -> Option<f64> {
    if !usage_complete || model.is_empty() {
        return None;
    }
    let res = metered?;
    match res.get("pricing").and_then(Value::as_str) {
        Some("configured") => res
            .get("cost_usd")
            .and_then(Value::as_f64)
            .filter(|c| c.is_finite() && *c >= 0.0),
        Some("unavailable") => pulse_cost_usd(model, fresh, cached, out),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pulse_table_matches_exact_rates_for_all_15_families() {
        let expected: &[(&str, f64, f64, f64, Option<u64>)] = &[
            ("gpt-6.3-astra", 8.0, 0.4, 40.0, Some(272_000)),
            ("gpt-6.2-astra", 8.0, 0.4, 40.0, Some(272_000)),
            ("gpt-6.2-sol", 2.0, 0.1, 10.0, Some(272_000)),
            ("gpt-6.1-sol", 2.0, 0.1, 10.0, Some(272_000)),
            ("gpt-6.1-terra", 1.0, 0.05, 5.0, Some(272_000)),
            ("gemini-4-neon", 3.0, 0.15, 15.0, None),
            ("gemini-4-carbon", 4.0, 0.2, 20.0, None),
            ("gemini-4-hydrogen", 1.5, 0.075, 7.5, None),
            ("gemini-helium", 1.5, 0.075, 7.5, None),
            ("gemini-3.8-flash", 0.75, 0.075, 3.75, None),
            ("claude-fable-5-1", 10.0, 0.25, 50.0, None),
            ("claude-fable-5-2", 8.0, 0.2, 40.0, None),
            ("claude-opus-5-5", 4.0, 0.2, 20.0, None),
            ("claude-sonnet-5-5", 2.0, 0.1, 10.0, None),
            ("claude-haiku-5-5", 0.1, 0.01, 0.5, Some(100_000)),
        ];
        assert_eq!(PULSE_RATES.len(), expected.len());
        for &(id, fresh, cached, out, limit) in expected {
            let rate = lookup_pulse_rate(id).unwrap_or_else(|| panic!("missing {id}"));
            assert!(
                (rate.fresh_trillionths as f64 / 1e6 - fresh).abs() < 1e-12,
                "{id}"
            );
            assert!(
                (rate.cached_trillionths as f64 / 1e6 - cached).abs() < 1e-12,
                "{id}"
            );
            assert!(
                (rate.output_trillionths as f64 / 1e6 - out).abs() < 1e-12,
                "{id}"
            );
            assert_eq!(rate.max_req_input, limit, "{id}");
            for suffix in ["", "-low", "-medium", "-high", "-xhigh"] {
                let full = format!("{id}{suffix}");
                let cost = pulse_cost_usd(&full, 50_000, 40_000, 10_000).expect(&full);
                let want = (50_000.0 * fresh + 40_000.0 * cached + 10_000.0 * out) / 1e6;
                assert!((cost - want).abs() < 1e-12, "{full}: {cost} != {want}");
            }
        }
    }

    #[test]
    fn helium_aliases_neon_astra_terra_and_claude_mixed_math() {
        for id in [
            "gemini-helium",
            "gemini-helium-low",
            "gemini-helium-medium",
            "gemini-helium-high",
            "gemini-helium-xhigh",
            "helium",
            "helium-low",
            "helium-medium",
            "helium-high",
            "helium-xhigh",
        ] {
            let cost = pulse_cost_usd(id, 18_605, 14_203, 245).expect(id);
            assert!((cost - 0.030810225).abs() < 1e-12, "{id}: {cost}");
        }
        // Real telemetry.jsonl Helium + Neon rows:
        let h2 = pulse_cost_usd("gemini-helium-xhigh", 657_006, 10_539_369, 119_080).unwrap();
        assert!((h2 - 2.669061675).abs() < 1e-12, "helium: {h2}");
        let neon = pulse_cost_usd("gemini-4-neon-high", 668_198, 5_829_865, 17_863).unwrap();
        assert!((neon - 3.14701875).abs() < 1e-12, "neon: {neon}");
        // Astra 6.3 and Terra 6.1 (within 272K context limit):
        let astra = pulse_cost_usd("gpt-6.3-astra", 10_000, 90_000, 5_000).unwrap();
        assert!((astra - 0.316).abs() < 1e-12, "astra: {astra}");
        let terra = pulse_cost_usd("gpt-6.1-terra-high", 10_000, 90_000, 5_000).unwrap();
        assert!((terra - 0.0395).abs() < 1e-12, "terra: {terra}");
        // Active AG Claude & Carbon & Flash models:
        assert!(
            (pulse_cost_usd("claude-opus-5-5-high", 100_000, 100_000, 10_000).unwrap() - 0.62)
                .abs()
                < 1e-12
        );
        assert!(
            (pulse_cost_usd("claude-sonnet-5-5-high", 100_000, 100_000, 10_000).unwrap() - 0.31)
                .abs()
                < 1e-12
        );
        assert!(
            (pulse_cost_usd("gemini-4-carbon-high", 100_000, 100_000, 10_000).unwrap() - 0.62)
                .abs()
                < 1e-12
        );
        assert!(
            (pulse_cost_usd("gemini-3.8-flash-medium", 100_000, 100_000, 10_000).unwrap() - 0.12)
                .abs()
                < 1e-12
        );

        // Catalog override wins over fallback when pricing is configured.
        let configured = json!({"pricing": "configured", "cost_usd": 1.25});
        assert_eq!(
            resolve_model_cost(
                "gemini-helium-xhigh",
                18_605,
                14_203,
                245,
                true,
                Some(&configured)
            ),
            Some(1.25)
        );
        // Combined Helium + Neon stop record prices both and sums them cleanly.
        let mut stats = TelemetryStats {
            usage_complete: true,
            turns: 2,
            total_input_tokens: 18_605 + 668_198,
            total_cache_read_tokens: 14_203 + 5_829_865,
            total_output_tokens: 245 + 17_863,
            model: "gemini-helium-xhigh".into(),
            ..TelemetryStats::default()
        };
        stats
            .by_model
            .insert("gemini-helium-xhigh".into(), [18_605, 14_203, 245]);
        stats
            .by_model
            .insert("gemini-4-neon-high".into(), [668_198, 5_829_865, 17_863]);
        let rec = build_telemetry_record("conv-hn", &json!({}), &stats, &json!({}), false, "");
        let est = rec["estimatedCostUsd"]
            .as_f64()
            .expect("non-null combined cost");
        assert!(
            (est - (0.030810225 + 3.14701875)).abs() < 1e-12,
            "got {est}"
        );
    }

    #[test]
    fn unverified_variants_context_limits_and_incomplete_usage_stay_none() {
        let unavailable = json!({"pricing": "unavailable", "cost_usd": Value::Null});
        for bad in [
            "",
            "unknown",
            "gemini-4-hydrogen-tiered",
            "gemini-4-hydrogen-tiered-high",
            "gemini-4-hydrogen-tiered-xhigh",
            "gemini-4-argon",
            "gemini-flash-worker-agy",
            "gemini-pro-orchestrator-neon",
            "codex-auto-review",
            "gemini-helium-tiered-high",
            "gemini-helium-other",
            "gpt-6.3-astra-other",
            "helium-other",
            "astra",
            "terra",
        ] {
            assert_eq!(
                resolve_model_cost(bad, 1000, 500, 100, true, Some(&unavailable)),
                None,
                "{bad}"
            );
        }
        // Context-window limits fail closed just like meter.rs.
        assert_eq!(pulse_cost_usd("gpt-6.3-astra", 272_001, 0, 0), None);
        assert_eq!(pulse_cost_usd("gpt-6.1-terra", 100_000, 172_001, 0), None);
        assert_eq!(pulse_cost_usd("claude-haiku-5-5", 100_001, 0, 0), None);
        assert!(pulse_cost_usd("gpt-6.3-astra", 272_000, 0, 0).is_some());
        assert!(pulse_cost_usd("claude-haiku-5-5", 100_000, 0, 0).is_some());
        assert_eq!(
            resolve_model_cost(
                "gemini-helium-xhigh",
                1000,
                500,
                100,
                false,
                Some(&unavailable)
            ),
            None
        );
        assert_eq!(
            resolve_model_cost("gemini-helium-xhigh", 1000, 500, 100, true, None),
            None
        );
    }
}
