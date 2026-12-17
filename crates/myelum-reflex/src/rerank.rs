//! Batched fail-open reranking for Engram boot packets.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::Client;
use crate::client_http::elapsed_millis;
use crate::config::Provider;
use crate::envelope::{is_protected_memory, validate_engram_envelope};
use crate::offline_extract::{MAX_SCAN_BYTES, clip_utf8_prefix};
use crate::offline_rank::{OFFLINE_RANKER_MODEL, partition_offline_ranked, rank_candidates};
use crate::param_profiles::{
    DECIDE_RERANK_MODEL_ENV, DEFAULT_RERANK_FALLBACK_MODEL, resolve_env_model_with,
};
use crate::rerank_cache::{CacheKeyInput, CacheSlot};
use crate::rerank_pack::{
    build_rerank_fallback, build_rerank_request, build_skip_result, dry_run_preview,
    local_dry_run_preview, pack_scored_rerank, select_scored_pairs,
};

/// Maximum characters included per memory snippet when reranking.
pub const MAX_MEMORY_SNIPPET_CHARS: usize = 500;

/// Optional routing and execution overrides for `rerank_engram`.
#[derive(Debug, Clone, Default)]
pub struct WorkflowOptions {
    pub provider: Option<Provider>,
    pub model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub dry_run: bool,
    pub offline: bool,
    /// Run deterministic local BM25+struct selection directly (`min_score` applies only to
    /// remote `0..3` rubric scoring and does not filter or key local selections).
    pub local_only: bool,
    pub no_cache: bool,
    pub min_candidates: Option<usize>,
    pub cache_dir: Option<PathBuf>,
}

/// Score record emitted in `RerankStats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryScore {
    pub id: String,
    pub score: f64,
}

/// Telemetry and accounting statistics for an executed `rerank_engram` run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RerankStats {
    pub total_hot: usize,
    pub pinned: usize,
    pub candidates: usize,
    pub kept: usize,
    pub kept_candidates: usize,
    pub dropped: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub est_tokens_saved: usize,
    pub latency_ms: u64,
    pub cost_usd: Option<f64>,
    pub input_tokens: Option<u64>,
    pub provider: Option<Provider>,
    pub model: Option<String>,
    pub fallback_used: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache_hit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept_scores: Option<Vec<MemoryScore>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_scores: Option<Vec<MemoryScore>>,
}

/// Preview statistics emitted when `rerank_engram` runs with `dry_run: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerankDryRunStats {
    pub total_hot: usize,
    pub pinned: usize,
    pub candidates: usize,
    pub question_count: usize,
    pub state_bytes: usize,
    pub fallback_used: bool,
}

/// Result of `rerank_engram` (either a filtered packet with stats, or a dry-run preview).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RerankResult {
    Filtered {
        ok: bool,
        packet: Value,
        stats: RerankStats,
    },
    DryRun {
        ok: bool,
        dry_run: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<Provider>,
        model: String,
        stats: RerankDryRunStats,
    },
}

impl RerankResult {
    /// Extract the filtered Engram boot packet if this was not a dry run.
    pub fn packet(&self) -> Option<&Value> {
        match self {
            Self::Filtered { packet, .. } => Some(packet),
            Self::DryRun { .. } => None,
        }
    }
}

struct RerankContext<'a> {
    boot_json: &'a Value,
    pinned: &'a [Value],
    candidates: &'a [Value],
    task: &'a str,
    snapshot: &'a str,
    top_k: usize,
    min_score: f64,
    started: Instant,
    opts: &'a WorkflowOptions,
}

impl<'a> RerankContext<'a> {
    fn key_input(
        &self,
        route_scope: &'a str,
        min_score: f64,
        task_bytes: &'a [u8],
    ) -> CacheKeyInput<'a> {
        CacheKeyInput {
            route_scope,
            top_k: self.top_k,
            min_score,
            snapshot: self.snapshot,
            candidates: self.candidates,
            task_bytes,
        }
    }
}

/// Filter non-protected Engram hot memories in ONE batched call; fail closed on invalid envelopes
/// and fail open on upstream API errors.
///
/// `min_score` applies only to remote `0..3` rubric scoring; local BM25+struct selection
/// (`opts.local_only` or offline fallback) ranks by `top_k` and ignores `min_score` in both
/// selection and cache keying.
pub fn rerank_engram(
    client: &Client,
    boot_json: &Value,
    task: &str,
    top_k: usize,
    min_score: f64,
    opts: &WorkflowOptions,
) -> Result<RerankResult, String> {
    let started = Instant::now();
    if task.trim().is_empty() {
        return Err("task must be a non-empty string".to_owned());
    }
    if !min_score.is_finite() || !(0.0..=3.0).contains(&min_score) {
        return Err("min_score must be a finite number between 0.0 and 3.0".to_owned());
    }
    let (protected, candidates): (Vec<Value>, Vec<Value>) = validate_engram_envelope(boot_json)?
        .into_iter()
        .partition(is_protected_memory);
    if !opts.dry_run && protected.len() > top_k {
        eprintln!(
            "engram-reflex: warning: {} protected memories (pinned/invariant/security/data-safety) exceed top_k budget ({}); retaining all protected memories",
            protected.len(),
            top_k
        );
    }
    let snapshot = boot_json
        .pointer("/data/snapshot")
        .and_then(Value::as_str)
        .unwrap_or("");
    let ctx = RerankContext {
        boot_json,
        pinned: &protected,
        candidates: &candidates,
        task,
        snapshot,
        top_k,
        min_score,
        started,
        opts,
    };
    let counts = (protected.len(), candidates.len());
    if opts.dry_run && opts.local_only {
        return Ok(local_dry_run_preview(counts));
    }
    if !opts.dry_run
        && let Some(min_cands) = opts.min_candidates
        && candidates.len() < min_cands
    {
        let is_offline =
            opts.local_only || opts.offline || client.effective_offline_reason().is_some();
        return Ok(build_skip_result(
            boot_json,
            counts,
            is_offline,
            opts.local_only.then(|| OFFLINE_RANKER_MODEL.to_owned()),
            elapsed_millis(started),
        ));
    }
    if !opts.dry_run && opts.local_only {
        return run_local_rerank(&ctx, None);
    }
    if !opts.dry_run
        && let Some(error) = client.effective_offline_reason().or_else(|| {
            opts.offline
                .then(|| "offline mode enabled (zero-egress)".to_owned())
        })
    {
        return run_local_rerank(&ctx, Some(error));
    }
    if candidates.is_empty() {
        return Ok(build_skip_result(boot_json, counts, false, None, 0));
    }
    run_remote_rerank(client, &ctx)
}

fn run_remote_rerank(client: &Client, ctx: &RerankContext<'_>) -> Result<RerankResult, String> {
    let counts = (ctx.pinned.len(), ctx.candidates.len());
    let req = build_rerank_request(ctx.task, ctx.candidates, ctx.opts);
    let primary_model = resolve_env_model_with(
        ctx.opts.model.as_deref(),
        DECIDE_RERANK_MODEL_ENV,
        &client.config().default_text_model,
        |name| std::env::var(name).ok(),
    );
    if ctx.opts.dry_run {
        return Ok(dry_run_preview(client, &req, primary_model, counts));
    }

    let mut preview = req.clone();
    preview.model.get_or_insert_with(|| primary_model.clone());
    let (prov, resolved_model) = client.resolve_route(&preview);
    let cache = CacheSlot::for_remote(
        client,
        prov,
        &resolved_model,
        ctx.opts,
        &ctx.key_input("", ctx.min_score, ctx.task.trim().as_bytes()),
    );
    if let Some(entry) = cache.as_ref().and_then(|c| c.load(ctx.candidates.len())) {
        let stats = RerankStats {
            latency_ms: elapsed_millis(ctx.started),
            cost_usd: Some(0.0),
            input_tokens: Some(0),
            provider: entry.provider.or(Some(prov)),
            model: Some(resolved_model),
            cache_hit: true,
            ..Default::default()
        };
        return pack_scored_rerank(
            ctx.boot_json,
            (ctx.pinned, ctx.candidates),
            (&entry.kept, &entry.dropped),
            stats,
        );
    }

    let budget_ms = ctx.opts.timeout_ms.unwrap_or(client.config().timeout_ms);
    let deadline = ctx.started + Duration::from_millis(budget_ms);
    let fb_model = if prov == Provider::OpenRouter && client.effective_allow_paid_fallback() {
        DEFAULT_RERANK_FALLBACK_MODEL
    } else {
        ""
    };
    let out = client.decide_with_failover_deadline(&req, &primary_model, fb_model, deadline);
    finish_remote_response(ctx, counts, &out, cache)
}

fn finish_remote_response(
    ctx: &RerankContext<'_>,
    counts: (usize, usize),
    out: &crate::client::FailoverDecision,
    cache: Option<CacheSlot>,
) -> Result<RerankResult, String> {
    if !out.response.ok {
        let err = out
            .response
            .error
            .clone()
            .unwrap_or_else(|| "rerank decision failed".to_owned());
        if out.response.offline && out.attempts == 0 {
            return run_local_rerank(ctx, Some(err));
        }
        return Ok(build_rerank_fallback(
            ctx.boot_json,
            counts,
            Some(&out.response),
            out.response.offline,
            Some(err),
        ));
    }
    let (kept, dropped) =
        match select_scored_pairs(ctx.candidates, &out.response, ctx.top_k, ctx.min_score) {
            Ok(pairs) => pairs,
            Err(msg) => {
                return Ok(build_rerank_fallback(
                    ctx.boot_json,
                    counts,
                    Some(&out.response),
                    false,
                    Some(msg),
                ));
            }
        };
    if !out.failover_used
        && let Some(slot) = cache
    {
        slot.store(
            ctx.candidates.len(),
            &kept,
            &dropped,
            Some(out.response.provider),
        );
    }
    let stats = RerankStats {
        latency_ms: out.response.latency_ms,
        cost_usd: out.response.cost_usd,
        input_tokens: out.response.input_tokens,
        provider: Some(out.response.provider),
        model: Some(out.response.model.clone()),
        fallback_used: out.failover_used,
        ..Default::default()
    };
    pack_scored_rerank(
        ctx.boot_json,
        (ctx.pinned, ctx.candidates),
        (&kept, &dropped),
        stats,
    )
}

fn run_local_rerank(
    ctx: &RerankContext<'_>,
    fallback_error: Option<String>,
) -> Result<RerankResult, String> {
    let scope = if fallback_error.is_some() {
        "offline:offline-bm25-struct"
    } else {
        "local:offline-bm25-struct"
    };
    let local_task = clip_utf8_prefix(ctx.task, MAX_SCAN_BYTES);
    let cache = CacheSlot::for_scope(
        ctx.opts.no_cache,
        ctx.opts.cache_dir.as_deref(),
        &ctx.key_input(scope, 0.0, local_task.as_bytes()),
    );
    let (kept, dropped, cache_hit) =
        if let Some(entry) = cache.as_ref().and_then(|c| c.load(ctx.candidates.len())) {
            (entry.kept, entry.dropped, true)
        } else {
            let ranked = rank_candidates(ctx.task, ctx.candidates);
            let (kept, dropped) = partition_offline_ranked(&ranked, ctx.candidates, ctx.top_k);
            if let Some(slot) = cache {
                slot.store(ctx.candidates.len(), &kept, &dropped, None);
            }
            (kept, dropped, false)
        };
    let stats = RerankStats {
        latency_ms: elapsed_millis(ctx.started),
        cost_usd: Some(0.0),
        input_tokens: Some(0),
        model: Some(OFFLINE_RANKER_MODEL.to_owned()),
        fallback_used: fallback_error.is_some(),
        offline: true,
        error: fallback_error,
        cache_hit,
        ..Default::default()
    };
    pack_scored_rerank(
        ctx.boot_json,
        (ctx.pinned, ctx.candidates),
        (&kept, &dropped),
        stats,
    )
}
