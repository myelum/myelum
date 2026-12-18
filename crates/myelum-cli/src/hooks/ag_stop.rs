//! Unified Antigravity `Stop` hook:
//! 1. On `fullyIdle == true`: runs in-process `auto_checkpoint` ONLY if root is registered
//!    (eliminates unregistered log spam; skips when `ENGRAM_AUTO_CHECKPOINT=off`).
//! 2. On `fullyIdle != false`: runs incremental byte-offset transcript telemetry scanner.

use std::env;
use std::path::Path;
use std::time::{Duration, Instant};

use engram::transport::cli_ops::{auto_checkpoint_until, resolve_bound_paths};
use serde_json::Value;

use crate::hooks::ag_telemetry;
use crate::hooks::common::{
    emit_empty_obj, env_is_off, env_non_empty, is_valid_session_id, plain_str,
};

const AUTO_CHECKPOINT_DEADLINE: Duration = Duration::from_millis(1500);

/// Execute unified Antigravity `Stop` hook and always emit `{}`.
pub(crate) fn run(payload: &Value) {
    let fully_idle = payload.get("fullyIdle").and_then(Value::as_bool);
    if fully_idle == Some(true) {
        maybe_auto_checkpoint(payload);
    }
    if fully_idle != Some(false) && env::var("ENGRAM_AUTOPILOT_DISABLE").as_deref() != Ok("1") {
        ag_telemetry::record_stop(payload);
    }
    emit_empty_obj();
}

fn maybe_auto_checkpoint(payload: &Value) {
    if env_is_off("ENGRAM_AUTO_CHECKPOINT") {
        return;
    }
    let Some(session) = plain_str(payload.get("conversationId")) else {
        return;
    };
    if !is_valid_session_id(session) {
        return;
    }
    let root = env_non_empty("ENGRAM_ROOT").or_else(|| {
        payload
            .get("workspacePaths")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|v| plain_str(Some(v)))
            .map(str::to_owned)
    });
    let Some(root_str) = root else {
        return;
    };
    let root_path = Path::new(&root_str);
    if !root_path.is_absolute() {
        return;
    }
    // Check registration BEFORE auto_checkpoint to avoid unregistered log spam.
    if resolve_bound_paths(Some(root_path)).is_err() {
        return;
    }
    let _ = auto_checkpoint_until(
        root_path,
        env_non_empty("ENGRAM_STORY"),
        Some(session.to_owned()),
        Instant::now() + AUTO_CHECKPOINT_DEADLINE,
    );
}
