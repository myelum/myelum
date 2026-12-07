//! In-process story lease state machine for `myelum hook` lifecycle events.
//!
//! Replaces `engram-hook.sh` shell/jq/timeout/subprocess forks with direct in-process
//! `AppDispatcher` calls while preserving exact fence safety, 20s heartbeat throttling,
//! retryable release fencing, and `Stop`/`StopFailure` lease retention.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use engram::app::{AppDispatcher, Capabilities, Clock, SystemClock};
use engram::contract::{
    ClaimArgs, HeartbeatArgs, LeaseMode, OperationV1, ReleaseArgs, RequestBudget, RequestV1,
    WIRE_VERSION, validate_request,
};
use engram::transport::cli_ops::{new_uuid_v4, resolve_bound_paths};
use serde_json::Value;

use crate::hook::{HookEvent, HookInput};
use crate::hook_state::{
    LeaseState, deterministic_uuid_fields, is_valid_lease_session_id, lease_state_key,
    load_matching_state, open_state_root, save_state,
};
pub(super) use crate::hook_state::{acquire_file_lock, create_private_file, env_non_empty};

const HEARTBEAT_THROTTLE_SECS: i64 = 20;
const LOCK_WAIT_NORMAL: Duration = Duration::from_secs(4);
const LOCK_WAIT_SESSION_END: Duration = Duration::from_secs(1);
const RELEASE_DEADLINE: Duration = Duration::from_millis(1500);
const RELEASE_ATTEMPT_CAP: Duration = Duration::from_millis(500);
const HOOK_RW_DEADLINE: Duration = Duration::from_secs(3);

/// Handle one lifecycle event for `story` under a per-(harness, root, session, story) file lock.
pub(super) fn handle_lifecycle_lease(event: HookEvent, input: &HookInput, story: &str) {
    if !is_valid_lease_session_id(&input.session_id) || story.is_empty() {
        return;
    }
    let Some(state_root) = open_state_root() else {
        return;
    };
    let canonical_root = resolve_canonical_lease_root(input);
    if canonical_root.is_empty() {
        return;
    }
    let harness = env_non_empty("ENGRAM_CLAIM_HARNESS").unwrap_or_else(|| "claude".to_owned());
    let state_key = lease_state_key(&harness, &canonical_root, &input.session_id, story);
    let state_path = state_root.join(format!("{state_key}.json"));
    let lock_path = state_root.join(format!("{state_key}.lock"));

    let lock_wait = if event == HookEvent::SessionEnd {
        LOCK_WAIT_SESSION_END
    } else {
        LOCK_WAIT_NORMAL
    };
    let Some(_guard) = acquire_file_lock(&lock_path, lock_wait) else {
        return;
    };

    let now = SystemClock.now_utc_secs();
    let loaded = load_matching_state(&state_path, &canonical_root, &input.session_id, story);
    let mut state = loaded.unwrap_or_else(|| LeaseState {
        run: new_uuid_v4(),
        session_id: input.session_id.clone(),
        story_id: story.to_owned(),
        root: canonical_root.clone(),
        model: input.model.clone(),
        claim_id: String::new(),
        claim_attempt: 0,
        beat_seq: 0,
        last_beat_at: 0,
        pending_beat_seq: 0,
        pending_beat_model: String::new(),
    });

    match event {
        HookEvent::SessionStart => {
            state.root = canonical_root;
            if input.model != "unknown" {
                state.model.clone_from(&input.model);
            }
            let _ = save_state(&state_path, &state);
        }
        HookEvent::UserPromptSubmit => {
            handle_user_prompt(&mut state, &state_path, input, &harness, now);
        }
        HookEvent::PreToolUse
        | HookEvent::PostToolUse
        | HookEvent::Stop
        | HookEvent::StopFailure => {
            let model = effective_model(&input.model, &state.model);
            do_heartbeat(&mut state, &state_path, input, &model, now, false);
        }
        HookEvent::SessionEnd => {
            let should_clear = if !state.claim_id.is_empty() && !state.run.is_empty() {
                let root = resolve_lease_root(input, &state.root);
                release_fence(
                    &root,
                    &harness,
                    &state.story_id,
                    &state.claim_id,
                    &state.run,
                ) == ReleaseOutcome::ClearState
            } else {
                true
            };
            if should_clear {
                let _ = fs::remove_file(&state_path);
            }
        }
        HookEvent::Match | HookEvent::Preflight => {}
    }
}

fn handle_user_prompt(
    state: &mut LeaseState,
    state_path: &Path,
    input: &HookInput,
    harness: &str,
    now: i64,
) {
    let model = effective_model(&input.model, &state.model);
    if !state.claim_id.is_empty() {
        // Probe fence liveness on resume; if lease expired or was revoked, reacquire below.
        do_heartbeat(state, state_path, input, &model, now, true);
    }
    if !state.claim_id.is_empty() {
        return;
    }
    let root = resolve_lease_root(input, &state.root);
    let turn = if input.turn_id.is_empty() {
        format!("prompt-{now}-{}", state.claim_attempt)
    } else {
        input.turn_id.clone()
    };
    let attempt_str = state.claim_attempt.to_string();
    let req_id = deterministic_uuid_fields(&[
        b"myelum.hook.claim.v2",
        harness.as_bytes(),
        state.root.as_bytes(),
        state.run.as_bytes(),
        state.session_id.as_bytes(),
        state.story_id.as_bytes(),
        turn.as_bytes(),
        attempt_str.as_bytes(),
    ]);
    let op = OperationV1::Claim(ClaimArgs {
        story: state.story_id.clone(),
        request_id: req_id,
        run: state.run.clone(),
        turn,
        session: state.session_id.clone(),
        harness: harness.to_owned(),
        model: model.clone(),
        lease_mode: LeaseMode::Event,
        ttl_seconds: None,
    });
    if let DispatchOutcome::Response(resp) =
        dispatch_rw_until(&root, op, Instant::now() + HOOK_RW_DEADLINE)
        && resp.get("ok").and_then(Value::as_bool) == Some(true)
        && let Some(new_cid) = resp.pointer("/data/claimId").and_then(Value::as_str)
    {
        state.claim_id = new_cid.to_owned();
        state.root = root;
        state.beat_seq = 0;
        state.last_beat_at = now;
        state.model = model;
        state.pending_beat_seq = 0;
        state.pending_beat_model.clear();
        let _ = save_state(state_path, state);
    }
}

fn do_heartbeat(
    state: &mut LeaseState,
    state_path: &Path,
    input: &HookInput,
    model: &str,
    now: i64,
    force: bool,
) {
    if state.claim_id.is_empty() {
        return;
    }
    let root = resolve_lease_root(input, &state.root);
    let (send_seq, send_model) = if state.pending_beat_seq > 0 {
        let pending_m = if state.pending_beat_model.is_empty() {
            model.to_owned()
        } else {
            state.pending_beat_model.clone()
        };
        (state.pending_beat_seq, pending_m)
    } else {
        if !force && now.saturating_sub(state.last_beat_at) < HEARTBEAT_THROTTLE_SECS {
            return;
        }
        let next_seq = state.beat_seq.saturating_add(1);
        state.pending_beat_seq = next_seq;
        state.pending_beat_model = model.to_owned();
        let _ = save_state(state_path, state);
        (next_seq, model.to_owned())
    };

    let op = OperationV1::Heartbeat(HeartbeatArgs {
        story: state.story_id.clone(),
        claim_id: state.claim_id.clone(),
        run: state.run.clone(),
        beat_seq: send_seq,
        model: Some(send_model.clone()),
        ttl_seconds: None,
    });
    let DispatchOutcome::Response(resp) =
        dispatch_rw_until(&root, op, Instant::now() + HOOK_RW_DEADLINE)
    else {
        return;
    };
    if resp.get("ok").and_then(Value::as_bool) == Some(true) {
        state.beat_seq = send_seq;
        state.last_beat_at = now;
        state.model = send_model;
        state.pending_beat_seq = 0;
        state.pending_beat_model.clear();
        let _ = save_state(state_path, state);
    } else if resp.pointer("/error/code").and_then(Value::as_str) == Some("lease_lost") {
        state.claim_id.clear();
        state.claim_attempt = state.claim_attempt.saturating_add(1);
        state.beat_seq = 0;
        state.pending_beat_seq = 0;
        state.pending_beat_model.clear();
        let _ = save_state(state_path, state);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseOutcome {
    ClearState,
    PreserveState,
}

enum DispatchOutcome {
    Response(Value),
    Failed { retryable: bool },
}

fn release_response_clears_state(resp: &Value) -> bool {
    if resp.get("ok").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    matches!(
        resp.pointer("/error/code").and_then(Value::as_str),
        Some("lease_lost" | "not_found" | "conflict")
    )
}

fn release_fence(
    root: &str,
    harness: &str,
    story: &str,
    claim_id: &str,
    run_id: &str,
) -> ReleaseOutcome {
    let req_id = deterministic_uuid_fields(&[
        b"myelum.hook.release.v2",
        harness.as_bytes(),
        root.as_bytes(),
        run_id.as_bytes(),
        claim_id.as_bytes(),
    ]);
    let deadline = Instant::now() + RELEASE_DEADLINE;
    for attempt in 0..3 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let attempt_deadline = deadline.min(now + RELEASE_ATTEMPT_CAP);
        let op = OperationV1::Release(ReleaseArgs {
            story: story.to_owned(),
            claim_id: claim_id.to_owned(),
            run: run_id.to_owned(),
            request_id: req_id.clone(),
        });
        let retryable = match dispatch_rw_until(root, op, attempt_deadline) {
            DispatchOutcome::Response(resp) => {
                if release_response_clears_state(&resp) {
                    return ReleaseOutcome::ClearState;
                }
                resp.pointer("/error/retryable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            }
            DispatchOutcome::Failed { retryable } => retryable,
        };
        if !retryable {
            break;
        }
        if attempt < 2 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(Duration::from_millis(100).min(rem));
        }
    }
    ReleaseOutcome::PreserveState
}

fn dispatch_rw_until(root: &str, op: OperationV1, deadline: Instant) -> DispatchOutcome {
    if root.is_empty() {
        return DispatchOutcome::Failed { retryable: false };
    }
    if Instant::now() >= deadline {
        return DispatchOutcome::Failed { retryable: true };
    }
    let Ok(req) = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget: RequestBudget::default(),
    }) else {
        return DispatchOutcome::Failed { retryable: false };
    };
    let paths = match resolve_bound_paths(Some(Path::new(root))) {
        Ok(p) => p,
        Err(err) => {
            return DispatchOutcome::Failed {
                retryable: err.code.retryable(),
            };
        }
    };
    let mut dispatcher = match AppDispatcher::open_until(
        paths,
        Capabilities::full(),
        Arc::new(SystemClock),
        deadline,
    ) {
        Ok(d) => d,
        Err(err) => {
            return DispatchOutcome::Failed {
                retryable: err.code.retryable(),
            };
        }
    };
    let resp = dispatcher.dispatch(req);
    match serde_json::from_str(&resp.json_with_lf) {
        Ok(val) => DispatchOutcome::Response(val),
        Err(_) => DispatchOutcome::Failed { retryable: false },
    }
}

fn resolve_canonical_lease_root(input: &HookInput) -> String {
    let raw = resolve_lease_root(input, "");
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(paths) = resolve_bound_paths(Some(Path::new(&raw))) {
        return paths.root_path.to_string_lossy().into_owned();
    }
    fs::canonicalize(&raw)
        .unwrap_or_else(|_| PathBuf::from(&raw))
        .to_string_lossy()
        .into_owned()
}

fn resolve_lease_root(input: &HookInput, stored: &str) -> String {
    if let Some(env_root) = env_non_empty("ENGRAM_ROOT") {
        return env_root;
    }
    if !stored.is_empty() {
        return stored.to_owned();
    }
    if !input.cwd.is_empty() {
        return input.cwd.clone();
    }
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn effective_model(input_model: &str, stored_model: &str) -> String {
    if input_model != "unknown" && !input_model.is_empty() {
        input_model.to_owned()
    } else if !stored_model.is_empty() {
        stored_model.to_owned()
    } else {
        "unknown".to_owned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::hook_state::MAX_LEASE_SESSION_BYTES;
    use serde_json::json;

    #[test]
    fn release_response_clears_only_on_success_or_explicit_missing_mismatch() {
        assert!(release_response_clears_state(&json!({ "ok": true })));
        for code in ["lease_lost", "not_found", "conflict"] {
            assert!(
                release_response_clears_state(&json!({
                    "ok": false,
                    "error": { "code": code, "retryable": false }
                })),
                "{code} should clear lease state"
            );
        }
        for code in [
            "busy",
            "deadline_exceeded",
            "io_error",
            "corrupt",
            "internal_error",
        ] {
            assert!(
                !release_response_clears_state(&json!({
                    "ok": false,
                    "error": { "code": code, "retryable": true }
                })),
                "{code} must preserve lease state"
            );
        }
    }

    #[test]
    fn lease_state_key_prevents_delimiter_and_root_collisions() {
        assert_ne!(
            lease_state_key("claude", "/repo", "s:t", "u"),
            lease_state_key("claude", "/repo", "s", "t:u")
        );
        assert_ne!(
            lease_state_key("claude", "/repo-a", "sess-1", "S-1"),
            lease_state_key("claude", "/repo-b", "sess-1", "S-1")
        );
        assert_ne!(
            lease_state_key("claude", "/repo", "sess-1", "S-1"),
            lease_state_key("codex", "/repo", "sess-1", "S-1")
        );
    }

    #[test]
    fn lease_session_id_validation_rejects_empty_control_and_oversized() {
        assert!(is_valid_lease_session_id("sess-1"));
        assert!(is_valid_lease_session_id("s:t"));
        assert!(!is_valid_lease_session_id(""));
        assert!(!is_valid_lease_session_id("bad\0nul"));
        assert!(!is_valid_lease_session_id("bad\nline"));
        assert!(!is_valid_lease_session_id("bad\x7fdel"));
        assert!(!is_valid_lease_session_id(
            &"a".repeat(MAX_LEASE_SESSION_BYTES + 1)
        ));
    }

    #[test]
    fn load_matching_state_verifies_root_session_and_story_and_persists_exact_keys() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("state.json");
        let state = LeaseState {
            run: "run-1".to_owned(),
            session_id: "sess-1".to_owned(),
            story_id: "S-1".to_owned(),
            root: "/repo-a".to_owned(),
            model: "m".to_owned(),
            claim_id: "42".to_owned(),
            claim_attempt: 0,
            beat_seq: 1,
            last_beat_at: 100,
            pending_beat_seq: 0,
            pending_beat_model: String::new(),
        };
        save_state(&path, &state).unwrap();
        let raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["root"], "/repo-a");
        assert_eq!(raw["session_id"], "sess-1");
        assert_eq!(raw["story_id"], "S-1");

        assert!(load_matching_state(&path, "/repo-a", "sess-1", "S-1").is_some());
        assert!(load_matching_state(&path, "/repo-b", "sess-1", "S-1").is_none());
        assert!(load_matching_state(&path, "/repo-a", "sess-2", "S-1").is_none());
        assert!(load_matching_state(&path, "/repo-a", "sess-1", "S-2").is_none());
    }
}
