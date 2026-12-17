//! Pure stateless request formatting, score selection, and boot-packet packing for `rerank_engram`.

use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use crate::client::Client;
use crate::envelope::replace_hot_items;
use crate::offline_rank::OFFLINE_RANKER_MODEL;
use crate::rerank::{
    MAX_MEMORY_SNIPPET_CHARS, MemoryScore, RerankDryRunStats, RerankResult, RerankStats,
    WorkflowOptions,
};
use crate::types::{Answer, DecisionRequest, DecisionResponse, Question};

const RELEVANCE_RUBRIC: [&str; 4] = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
];

pub(crate) type ScoredPair = (usize, f64);

pub(crate) fn dry_run_preview(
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
        provider: Some(provider),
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

pub(crate) fn local_dry_run_preview((pinned, candidates): (usize, usize)) -> RerankResult {
    RerankResult::DryRun {
        ok: true,
        dry_run: true,
        provider: None,
        model: OFFLINE_RANKER_MODEL.to_owned(),
        stats: RerankDryRunStats {
            total_hot: pinned + candidates,
            pinned,
            candidates,
            question_count: 0,
            state_bytes: 0,
            fallback_used: false,
        },
    }
}

fn format_memory_line(idx: usize, mem_id: &str, kind: &str, item: &Value) -> String {
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    let collapsed = item
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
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

pub(crate) fn build_rerank_request(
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

pub(crate) fn build_skip_result(
    boot_json: &Value,
    counts: (usize, usize),
    offline: bool,
    model: Option<String>,
    latency_ms: u64,
) -> RerankResult {
    let mut res = build_rerank_fallback(boot_json, counts, None, offline, None);
    if let RerankResult::Filtered { ref mut stats, .. } = res {
        stats.latency_ms = latency_ms;
        stats.model = model;
        stats.kept_scores = Some(Vec::new());
        stats.dropped_scores = Some(Vec::new());
    }
    res
}

pub(crate) fn build_rerank_fallback(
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

pub(crate) fn select_scored_pairs(
    candidates: &[Value],
    resp: &DecisionResponse,
    top_k: usize,
    min_score: f64,
) -> Result<(Vec<ScoredPair>, Vec<ScoredPair>), String> {
    let mut scored = Vec::with_capacity(candidates.len());
    for (idx, item) in candidates.iter().enumerate() {
        let qid = format!("m_{idx}");
        let Some(score) = resp
            .answers
            .get(&qid)
            .and_then(Answer::as_score)
            .filter(|s| s.is_finite())
        else {
            return Err(format!("incomplete rerank response: missing answer {qid}"));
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
    let kept = eligible.iter().map(|r| (r.2, r.0)).collect();
    let dropped = scored
        .iter()
        .filter(|r| !kept_ids.contains(&r.2))
        .map(|r| (r.2, r.0))
        .collect();
    Ok((kept, dropped))
}

pub(crate) fn pack_scored_rerank(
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
