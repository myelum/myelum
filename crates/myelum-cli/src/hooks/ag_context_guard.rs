//! Native Antigravity 250K context guard: strict positive-main lineage gate,
//! `checkpoint_key` / `unknown_resp_offset` / `+100K` rearm state, and throttled
//! atomic `live_hud.json` publisher.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use engram::transport::cli_ops::status_value;
use serde_json::{Value, json};

use crate::hooks::ag_lineage::{data_dir_of, is_top_level_interactive};
use crate::hooks::ag_tail_scan::{MAX_LINE_BYTES, read_tail_state};
use crate::hooks::common::{
    atomic_write_private, autopilot_state_dir, format_with_commas, live_hud_path, now_secs_f64,
    sanitize_id,
};

pub(crate) const DEFAULT_THRESHOLD: i64 = 250_000;
pub(crate) const REARM_DELTA: i64 = 100_000;

/// Evaluate Antigravity PreInvocation context-guard and return an optional rollover warning.
pub(crate) fn evaluate(payload: &Value) -> Option<String> {
    if env::var("ENGRAM_AUTOPILOT_DISABLE").as_deref() == Ok("1") {
        return None;
    }
    let is_worker = ["agent_id", "agentId"].into_iter().any(|k| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    });
    if is_worker {
        return None;
    }
    let inv_num = payload
        .get("invocationNum")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if inv_num <= 1 {
        return None;
    }
    let transcript_raw = payload.get("transcriptPath").and_then(Value::as_str)?;
    let conv_id = payload.get("conversationId").and_then(Value::as_str)?;
    if transcript_raw.is_empty() || conv_id.is_empty() || sanitize_id(conv_id).is_empty() {
        return None;
    }
    let transcript = Path::new(transcript_raw);
    let threshold = env::var("ENGRAM_HANDOFF_THRESHOLD_TOKENS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_THRESHOLD);

    let top_level = is_top_level_interactive(conv_id, transcript);
    let state = read_tail_state(transcript);

    if top_level && state.unknown_resp_offset.is_none() && state.tokens > 0 {
        publish_live_hud(
            &live_hud_path(),
            conv_id,
            state.tokens,
            threshold,
            &state.model,
            transcript,
        );
    }
    if !top_level {
        return None;
    }
    if let Some(unknown_off) = state.unknown_resp_offset {
        if !claim_notification(
            conv_id,
            0,
            "",
            state.checkpoint_step,
            &state.checkpoint_key(),
            Some(unknown_off),
        ) {
            return None;
        }
        let root = find_registered_engram_root(payload);
        return Some(build_unknown_message(threshold, root.as_deref()));
    }
    clear_unknown_response_state(conv_id);
    if state.tokens < threshold {
        return None;
    }
    if !claim_notification(
        conv_id,
        state.tokens,
        &state.model,
        state.checkpoint_step,
        &state.checkpoint_key(),
        None,
    ) {
        return None;
    }
    let root = find_registered_engram_root(payload);
    Some(build_rollover_message(
        state.tokens,
        threshold,
        &state.model,
        root.as_deref(),
    ))
}

pub(crate) fn publish_live_hud(
    dst: &Path,
    conv_id: &str,
    tokens: i64,
    threshold: i64,
    model: &str,
    transcript: &Path,
) {
    if tokens <= 0 || conv_id.is_empty() || sanitize_id(conv_id).is_empty() {
        return;
    }
    let now = now_secs_f64();
    if let Ok(raw) = fs::read_to_string(dst)
        && let Ok(prev) = serde_json::from_str::<Value>(&raw)
    {
        let prev_id = prev
            .get("conversationId")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !prev_id.is_empty()
            && prev_id != conv_id
            && let Some(data_dir) = data_dir_of(transcript)
        {
            let child_link = data_dir
                .join("brain")
                .join(prev_id)
                .join(".system_generated/subagents")
                .join(format!("{conv_id}.json"));
            if child_link.is_file() {
                return;
            }
        }
        let prev_tok = prev.get("tokens").and_then(Value::as_i64).unwrap_or(-1);
        let prev_ts = prev.get("updatedAt").and_then(Value::as_f64).unwrap_or(0.0);
        if prev_id == conv_id && prev_tok == tokens && (now - prev_ts) < 5.0 {
            return;
        }
    }
    let Some(parent) = dst.parent() else {
        return;
    };
    let Some(fname) = dst.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let payload = json!({
        "conversationId": conv_id,
        "tokens": tokens,
        "threshold": threshold,
        "model": model,
        "updatedAt": now,
    });
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        let _ = atomic_write_private(parent, fname, &bytes);
    }
}

fn prev_checkpoint_key(prev: &Value) -> Option<String> {
    if let Some(k) = prev.get("checkpoint_key").and_then(Value::as_str) {
        return Some(k.to_owned());
    }
    if prev.get("checkpoint_unknown").and_then(Value::as_bool) == Some(true) {
        return Some("oversized:legacy".to_owned());
    }
    prev.get("checkpoint_step")
        .and_then(Value::as_i64)
        .map(|s| format!("step:{s}"))
}

fn clear_unknown_response_state(conv_id: &str) {
    let safe = sanitize_id(conv_id);
    if safe.is_empty() {
        return;
    }
    let dir = autopilot_state_dir();
    let fname = format!("{safe}.json");
    let (Ok(canon_dir), Ok(canon_path)) = (dir.canonicalize(), dir.join(&fname).canonicalize())
    else {
        return;
    };
    if !canon_path.starts_with(&canon_dir) {
        return;
    }
    let Ok(raw) = fs::read_to_string(&canon_path) else {
        return;
    };
    let Ok(mut prev) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let Some(obj) = prev.as_object_mut() else {
        return;
    };
    let has_off = obj.get("unknown_resp_offset").is_some_and(|v| !v.is_null());
    let has_flag = obj.get("unknown_response").and_then(Value::as_bool) == Some(true);
    if !has_off && !has_flag {
        return;
    }
    obj.insert("unknown_resp_offset".into(), Value::Null);
    obj.insert("unknown_response".into(), Value::Bool(false));
    if let Ok(bytes) = serde_json::to_vec(&prev) {
        let _ = atomic_write_private(&dir, &fname, &bytes);
    }
}

fn claim_notification(
    conv_id: &str,
    tokens: i64,
    model: &str,
    checkpoint_step: i64,
    checkpoint_key: &str,
    unknown_resp_offset: Option<u64>,
) -> bool {
    let safe = sanitize_id(conv_id);
    if safe.is_empty() {
        return false;
    }
    let dir = autopilot_state_dir();
    let fname = format!("{safe}.json");
    let prev: Value = dir
        .canonicalize()
        .ok()
        .and_then(|canon_dir| {
            let canon_path = dir.join(&fname).canonicalize().ok()?;
            canon_path
                .starts_with(&canon_dir)
                .then(|| fs::read_to_string(&canon_path).ok())
                .flatten()
        })
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));

    let same_ckpt = prev_checkpoint_key(&prev).as_deref() == Some(checkpoint_key);
    let prev_notified = prev
        .get("notified_tokens")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if let Some(off) = unknown_resp_offset {
        if same_ckpt && prev.get("unknown_resp_offset").and_then(Value::as_u64) == Some(off) {
            return false;
        }
    } else if same_ckpt && tokens < prev_notified + REARM_DELTA {
        return false;
    }

    let kept_notified = if same_ckpt { prev_notified } else { 0 };
    let record = json!({
        "conversation_id": conv_id,
        "checkpoint_step": checkpoint_step,
        "checkpoint_key": checkpoint_key,
        "unknown_resp_offset": unknown_resp_offset,
        "notified_tokens": if unknown_resp_offset.is_some() { kept_notified } else { tokens },
        "model": model,
    });
    if let Ok(bytes) = serde_json::to_vec(&record) {
        let _ = atomic_write_private(&dir, &fname, &bytes);
    }
    true
}

fn find_registered_engram_root(payload: &Value) -> Option<String> {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut cands = Vec::new();
    if let Some(cwd) = payload.get("cwd").and_then(Value::as_str)
        && !cwd.is_empty()
    {
        cands.push(myelum_core::expand_tilde_path(Path::new(cwd)));
    }
    if let Some(arr) = payload.get("workspacePaths").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str()
                && !s.is_empty()
            {
                cands.push(myelum_core::expand_tilde_path(Path::new(s)));
            }
        }
    }
    for cand in cands {
        if !seen.insert(cand.clone()) || !cand.is_dir() {
            continue;
        }
        if status_value(Some(&cand), true).is_ok() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

const ROLLOVER_BIN: &str = "~/.local/bin/engram-rollover";

fn build_unknown_message(threshold: i64, engram_root: Option<&str>) -> String {
    let cap = format_with_commas(MAX_LINE_BYTES as i64);
    let thr = format_with_commas(threshold);
    match engram_root {
        None => format!(
            "ENGRAM AUTOPILOT CONTEXT GUARD: Active context token count is unknown because the \
             newest PLANNER_RESPONSE entry exceeded the {cap}-byte bounded scan cap \
             (threshold {thr} tokens). Check context size and consider `/compact` or a \
             clean rollover via `{ROLLOVER_BIN} --force --title \"<short title>\"` \
             at the next safe break."
        ),
        Some(root) => format!(
            "ENGRAM AUTOPILOT CONTEXT GUARD: Active context token count is unknown because the \
             newest PLANNER_RESPONSE entry exceeded the {cap}-byte bounded scan cap \
             (threshold {thr} tokens). At the next safe break (once no edits or background \
             tasks are running), verify context usage or roll over cleanly:\n\
             1. Record any new root causes/decisions via `engram --root {root} remember ...`.\n\
             2. Save a checkpoint via `engram --root {root} handoff-save --supersede-latest \
             --session \"$ANTIGRAVITY_CONVERSATION_ID\" --summary \"...\" --next-step \"...\" --notes \"...\"`.\n\
             3. Launch a fresh continuation session via:\n\
                `{ROLLOVER_BIN} --root {root} --handoff-id <id> --title \"<short title>\"`\n\
             4. Give the user the returned `[<title>](conversation://<new-id>)` link and end the turn cleanly."
        ),
    }
}

fn build_rollover_message(
    tokens: i64,
    threshold: i64,
    model: &str,
    engram_root: Option<&str>,
) -> String {
    let tok = format_with_commas(tokens);
    let thr = format_with_commas(threshold);
    let model_label = if model.is_empty() { "current" } else { model };
    match engram_root {
        None => format!(
            "ENGRAM AUTOPILOT CONTEXT GUARD: Active context is {tok} tokens \
             (>= {thr} threshold). Suggest `/compact` or a clean rollover via \
             `{ROLLOVER_BIN} --force --title \"<short title>\"` at the next safe break."
        ),
        Some(root) => format!(
            "ENGRAM AUTOPILOT CONTEXT GUARD: Active context is {tok} tokens \
             (>= {thr} threshold; model={model_label}). \
             At the next safe break (once no edits or background tasks are running):\n\
             1. Record any new root causes/decisions via `engram --root {root} remember ...`.\n\
             2. Save a rich checkpoint via `engram --root {root} handoff-save --supersede-latest \
             --session \"$ANTIGRAVITY_CONVERSATION_ID\" --token-count {tokens} \
             --summary \"...\" --next-step \"...\" --notes \"...\"`.\n\
             3. Launch a fresh continuation session via:\n\
                `{ROLLOVER_BIN} --root {root} --handoff-id <id> --title \"<short title>\"`\n\
             4. Give the user the returned `[<title>](conversation://<new-id>)` link and end the turn cleanly."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollover_and_unknown_messages_include_supersede_latest_flag_and_rust_rollover_bin() {
        let msg = build_rollover_message(260_000, 250_000, "gemini-3", Some("/tmp/repo"));
        assert!(msg.contains("handoff-save --supersede-latest"), "{msg}");
        assert!(
            msg.contains("~/.local/bin/engram-rollover --root /tmp/repo"),
            "{msg}"
        );
        assert!(
            !msg.contains("rollover.py") && !msg.contains("python3"),
            "{msg}"
        );
        let unk = build_unknown_message(250_000, Some("/tmp/repo"));
        assert!(unk.contains("handoff-save --supersede-latest"), "{unk}");
        assert!(
            unk.contains("~/.local/bin/engram-rollover --root /tmp/repo"),
            "{unk}"
        );
        assert!(
            !unk.contains("rollover.py") && !unk.contains("python3"),
            "{unk}"
        );
        let bare = build_rollover_message(260_000, 250_000, "gemini-3", None);
        assert!(
            bare.contains("~/.local/bin/engram-rollover --force"),
            "{bare}"
        );
        assert!(
            !bare.contains("rollover.py") && !bare.contains("python3"),
            "{bare}"
        );
    }
}
