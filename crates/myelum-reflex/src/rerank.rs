//! Batched fail-open reranking for Engram boot packets.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::Client;
use crate::config::Provider;
use crate::envelope::{is_protected_memory, replace_hot_items, validate_engram_envelope};
use crate::offline_rank::{OFFLINE_RANKER_MODEL, partition_offline_ranked, rank_candidates};
use crate::param_profiles::{
    DECIDE_RERANK_MODEL_ENV, DEFAULT_RERANK_FALLBACK_MODEL, resolve_env_model_with,
};
use crate::types::{Answer, DecisionRequest, DecisionResponse, Question};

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
}

const RELEVANCE_RUBRIC: [&str; 4] = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
];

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
        provider: Provider,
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

/// Filter non-protected Engram hot memories in ONE batched call; fail closed on invalid envelopes
/// and fail open on upstream API errors.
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
    if !opts.dry_run
        && let Some(error) = client.effective_offline_reason().or_else(|| {
            opts.offline
                .then(|| "offline mode enabled (zero-egress)".to_owned())
        })
    {
        return offline_rerank(
            boot_json,
            (&protected, &candidates),
            (task, top_k, error, started),
        );
    }
    let counts = (protected.len(), candidates.len());
    if candidates.is_empty() {
        let mut res = build_rerank_fallback(boot_json, counts, None, false, None);
        if let RerankResult::Filtered { ref mut stats, .. } = res {
            stats.kept_scores = Some(Vec::new());
            stats.dropped_scores = Some(Vec::new());
        }
        return Ok(res);
    }

    let req = build_rerank_request(task, &candidates, opts);
    let primary_model = resolve_env_model_with(
        opts.model.as_deref(),
        DECIDE_RERANK_MODEL_ENV,
        &client.config().default_text_model,
        |name| std::env::var(name).ok(),
    );
    if opts.dry_run {
        return Ok(dry_run_preview(client, &req, primary_model, counts));
    }

    let budget_ms = opts.timeout_ms.unwrap_or(client.config().timeout_ms);
    let deadline = started + Duration::from_millis(budget_ms);
    let (eff_provider, _) = client.resolve_route(&req);
    let fb_model = if eff_provider == Provider::OpenRouter && client.config().allow_paid_fallback {
        DEFAULT_RERANK_FALLBACK_MODEL
    } else {
        ""
    };
    let out = client.decide_with_failover_deadline(&req, &primary_model, fb_model, deadline);
    if !out.response.ok {
        let err = out
            .response
            .error
            .clone()
            .unwrap_or_else(|| "rerank decision failed".to_owned());
        if out.response.offline && out.attempts == 0 {
            return offline_rerank(
                boot_json,
                (&protected, &candidates),
                (task, top_k, err, started),
            );
        }
        return Ok(build_rerank_fallback(
            boot_json,
            counts,
            Some(&out.response),
            out.response.offline,
            Some(err),
        ));
    }
    select_and_pack_rerank(
        boot_json,
        (&protected, &candidates),
        &out.response,
        (top_k, min_score, out.failover_used),
    )
}

fn dry_run_preview(
    client: &Client,
    req: &DecisionRequest,
    primary_model: String,
    (pinned, candidates): (usize, usize),
) -> RerankResult {
    let mut preview = req.clone();
    preview.model.get_or_insert(primary_model);
    let (provider, model) = client.resolve_route(&preview);
    RerankResult::DryRun {
        ok: true,
        dry_run: true,
        provider,
        model,
        stats: RerankDryRunStats {
            total_hot: pinned + candidates,
            pinned,
            candidates,
            question_count: req.questions.len(),
            state_bytes: req.text.len(),
            fallback_used: false,
        },
    }
}

fn format_memory_line(idx: usize, mem_id: &str, kind: &str, item: &Value) -> String {
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    let raw = item.get("text").and_then(Value::as_str).unwrap_or("");
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let snippet = match collapsed.char_indices().nth(MAX_MEMORY_SNIPPET_CHARS) {
        Some((cut, _)) => format!("{}...", &collapsed[..cut]),
        None => collapsed,
    };
    if title.is_empty() {
        format!("[m_{idx}] id={mem_id} kind={kind} | {snippet}")
    } else {
        format!("[m_{idx}] id={mem_id} kind={kind} title={title} | {snippet}")
    }
}

fn build_rerank_request(
    task: &str,
    candidates: &[Value],
    opts: &WorkflowOptions,
) -> DecisionRequest {
    let mut lines = vec![
        format!("Task:\n{}", task.trim()),
        String::new(),
        "Candidate project memories:".to_owned(),
    ];
    lines.reserve(candidates.len());

    let mut questions = BTreeMap::new();
    for (idx, item) in candidates.iter().enumerate() {
        let mem_id = item
            .get("id")
            .and_then(Value::as_str)
            .map_or_else(|| format!("idx-{idx}"), str::to_owned);
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
        lines.push(format_memory_line(idx, &mem_id, kind, item));
        questions.insert(
            format!("m_{idx}"),
            Question::score(
                format!(
                    "Rate how relevant memory [m_{idx}] ({mem_id}, {kind}) is to completing the Task above. \
                     Score overlap with the task's subsystem, language, files, project tags, or bug; \
                     score unrelated project-scoped notes or invariants (e.g. winvm/navo or website/UI notes during an unrelated backend/ML task) as 0."
                ),
                RELEVANCE_RUBRIC,
            ),
        );
    }

    DecisionRequest {
        text: lines.join("\n"),
        questions,
        provider: opts.provider,
        model: opts.model.clone(),
        timeout_ms: opts.timeout_ms,
    }
}

fn compact_byte_len(val: &Value) -> usize {
    serde_json::to_vec(val).map(|b| b.len()).unwrap_or(0)
}

fn build_rerank_fallback(
    boot_json: &Value,
    (pinned, candidates): (usize, usize),
    resp: Option<&DecisionResponse>,
    offline: bool,
    error: Option<String>,
) -> RerankResult {
    let total = pinned + candidates;
    let bytes_total = compact_byte_len(boot_json);
    RerankResult::Filtered {
        ok: true,
        packet: boot_json.clone(),
        stats: RerankStats {
            total_hot: total,
            pinned,
            candidates,
            kept: total,
            kept_candidates: candidates,
            bytes_before: bytes_total,
            bytes_after: bytes_total,
            latency_ms: resp.map_or(0, |r| r.latency_ms),
            cost_usd: resp.map_or(Some(0.0), |r| r.cost_usd),
            input_tokens: resp.map_or(Some(0), |r| r.input_tokens),
            provider: resp.map(|r| r.provider),
            model: resp.map(|r| r.model.clone()),
            fallback_used: error.is_some(),
            offline,
            error,
            ..Default::default()
        },
    }
}

fn offline_rerank(
    boot_json: &Value,
    (pinned, candidates): (&[Value], &[Value]),
    (task, top_k, error, started): (&str, usize, String, Instant),
) -> Result<RerankResult, String> {
    let ranked = rank_candidates(task, candidates);
    let (kept, dropped) = partition_offline_ranked(&ranked, candidates, top_k);
    let stats = RerankStats {
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cost_usd: Some(0.0),
        input_tokens: Some(0),
        model: Some(OFFLINE_RANKER_MODEL.to_owned()),
        fallback_used: true,
        offline: true,
        error: Some(error),
        ..Default::default()
    };
    pack_scored_rerank(boot_json, (pinned, candidates), (&kept, &dropped), stats)
}

fn select_and_pack_rerank(
    boot_json: &Value,
    (pinned, candidates): (&[Value], &[Value]),
    resp: &DecisionResponse,
    (top_k, min_score, failover_used): (usize, f64, bool),
) -> Result<RerankResult, String> {
    let mut scored = Vec::with_capacity(candidates.len());
    for (idx, item) in candidates.iter().enumerate() {
        let qid = format!("m_{idx}");
        let Some(score) = resp
            .answers
            .get(&qid)
            .and_then(Answer::as_score)
            .filter(|s| s.is_finite())
        else {
            let msg = format!("incomplete rerank response: missing answer {qid}");
            return Ok(build_rerank_fallback(
                boot_json,
                (pinned.len(), candidates.len()),
                Some(resp),
                false,
                Some(msg),
            ));
        };
        let heat = item.get("heat").and_then(Value::as_f64).unwrap_or(0.0);
        scored.push((score, heat, idx));
    }

    let mut eligible = scored.clone();
    eligible.retain(|r| r.0 >= min_score);
    eligible.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    eligible.truncate(top_k);

    let kept_ids: HashSet<usize> = eligible.iter().map(|r| r.2).collect();
    let kept: Vec<_> = eligible.iter().map(|r| (r.2, r.0)).collect();
    let dropped: Vec<_> = scored
        .iter()
        .filter(|r| !kept_ids.contains(&r.2))
        .map(|r| (r.2, r.0))
        .collect();
    let stats = RerankStats {
        latency_ms: resp.latency_ms,
        cost_usd: resp.cost_usd,
        input_tokens: resp.input_tokens,
        provider: Some(resp.provider),
        model: Some(resp.model.clone()),
        fallback_used: failover_used,
        ..Default::default()
    };
    pack_scored_rerank(boot_json, (pinned, candidates), (&kept, &dropped), stats)
}

type ScoredPair = (usize, f64);

fn pack_scored_rerank(
    boot_json: &Value,
    (pinned, candidates): (&[Value], &[Value]),
    (kept, dropped): (&[ScoredPair], &[ScoredPair]),
    mut stats: RerankStats,
) -> Result<RerankResult, String> {
    let mut packet = boot_json.clone();
    let mut new_hot = Vec::with_capacity(pinned.len() + kept.len());
    new_hot.extend(pinned.iter().cloned());
    new_hot.extend(kept.iter().map(|&(idx, _)| candidates[idx].clone()));
    replace_hot_items(&mut packet, new_hot)?;

    let bytes_before = compact_byte_len(boot_json);
    let bytes_after = compact_byte_len(&packet);
    let to_score = |&(idx, raw): &(usize, f64)| MemoryScore {
        id: candidates[idx]
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        score: (raw * 10_000.0).round() / 10_000.0,
    };

    stats.total_hot = pinned.len() + candidates.len();
    stats.pinned = pinned.len();
    stats.candidates = candidates.len();
    stats.kept = pinned.len() + kept.len();
    stats.kept_candidates = kept.len();
    stats.dropped = dropped.len();
    stats.bytes_before = bytes_before;
    stats.bytes_after = bytes_after;
    stats.est_tokens_saved =
        ((bytes_before.saturating_sub(bytes_after)) as f64 / 4.0).round() as usize;
    stats.kept_scores = Some(kept.iter().map(to_score).collect());
    stats.dropped_scores = Some(dropped.iter().map(to_score).collect());
    Ok(RerankResult::Filtered {
        ok: true,
        packet,
        stats,
    })
}
