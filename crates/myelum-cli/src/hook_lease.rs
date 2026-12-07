//! In-process story lease state machine for `myelum hook` lifecycle events.
//!
//! Replaces `engram-hook.sh` shell/jq/timeout/subprocess forks with direct in-process
//! `AppDispatcher` calls while preserving exact fence safety, 20s heartbeat throttling,
//! retryable release fencing, and `Stop`/`StopFailure` lease retention.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use engram::app::{AppDispatcher, Capabilities, Clock, SystemClock};
use engram::contract::{
    ClaimArgs, HeartbeatArgs, LeaseMode, OperationV1, ReleaseArgs, RequestBudget, RequestV1,
    WIRE_VERSION, validate_request,
};
use engram::store::{
    compute_project_key, ensure_private_dir, resolve_data_dir, verify_private_path,
};
use engram::transport::cli_ops::{new_uuid_v4, resolve_bound_paths};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hook::{HookEvent, HookInput};

const HEARTBEAT_THROTTLE_SECS: i64 = 20;
const LOCK_WAIT_NORMAL: Duration = Duration::from_secs(4);
const LOCK_WAIT_SESSION_END: Duration = Duration::from_secs(1);
const RELEASE_DEADLINE: Duration = Duration::from_millis(1500);
const LOCK_POLL: Duration = Duration::from_millis(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LeaseState {
    run: String,
    session: String,
    story: String,
    root: String,
    model: String,
    #[serde(default)]
    claim_id: String,
    #[serde(default)]
    claim_attempt: u64,
    #[serde(default)]
    beat_seq: u64,
    #[serde(default)]
    last_beat_at: i64,
    #[serde(default)]
    pending_beat_seq: u64,
    #[serde(default)]
    pending_beat_model: String,
}

/// Handle one lifecycle event for `story` under a per-(harness, session, story) file lock.
pub(super) fn handle_lifecycle_lease(event: HookEvent, input: &HookInput, story: &str) {
    if input.session_id.is_empty() {
        return;
    }
    let Some(state_root) = open_state_root() else {
        return;
    };
    let harness = env_non_empty("ENGRAM_CLAIM_HARNESS").unwrap_or_else(|| "claude".to_owned());
    let key_seed = format!("{harness}:{}:{story}", input.session_id);
    let key_hex = compute_project_key(None, Path::new(&key_seed));
    let state_key = &key_hex[..32.min(key_hex.len())];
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
    let default_root = resolve_lease_root(input, "");
    let mut state = load_state(&state_path).unwrap_or_else(|| LeaseState {
        run: new_uuid_v4(),
        session: input.session_id.clone(),
        story: story.to_owned(),
        root: default_root.clone(),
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
            state.root = default_root;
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
            if !state.claim_id.is_empty() && !state.run.is_empty() {
                let root = resolve_lease_root(input, &state.root);
                release_fence(&root, &harness, &state.story, &state.claim_id, &state.run);
            }
            let _ = fs::remove_file(&state_path);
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
    let req_id = deterministic_uuid(&format!(
        "{harness}:claim:{}:{}:{}:{turn}:{}",
        state.run, state.session, state.story, state.claim_attempt
    ));
    let op = OperationV1::Claim(ClaimArgs {
        story: state.story.clone(),
        request_id: req_id,
        run: state.run.clone(),
        turn,
        session: state.session.clone(),
        harness: harness.to_owned(),
        model: model.clone(),
        lease_mode: LeaseMode::Event,
        ttl_seconds: None,
    });
    if let Some(resp) = dispatch_rw(&root, op)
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
        story: state.story.clone(),
        claim_id: state.claim_id.clone(),
        run: state.run.clone(),
        beat_seq: send_seq,
        model: Some(send_model.clone()),
        ttl_seconds: None,
    });
    let Some(resp) = dispatch_rw(&root, op) else {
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

fn release_fence(root: &str, harness: &str, story: &str, claim_id: &str, run_id: &str) {
    let req_id = deterministic_uuid(&format!("{harness}:release:{run_id}:{claim_id}"));
    let deadline = Instant::now() + RELEASE_DEADLINE;
    for attempt in 0..3 {
        if Instant::now() >= deadline {
            break;
        }
        let op = OperationV1::Release(ReleaseArgs {
            story: story.to_owned(),
            claim_id: claim_id.to_owned(),
            run: run_id.to_owned(),
            request_id: req_id.clone(),
        });
        let retryable = dispatch_rw(root, op)
            .and_then(|resp| resp.pointer("/error/retryable").and_then(Value::as_bool))
            .unwrap_or(false);
        if !retryable {
            break;
        }
        if attempt < 2 {
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn dispatch_rw(root: &str, op: OperationV1) -> Option<Value> {
    if root.is_empty() {
        return None;
    }
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget: RequestBudget::default(),
    })
    .ok()?;
    let paths = resolve_bound_paths(Some(Path::new(root))).ok()?;
    let mut dispatcher =
        AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock)).ok()?;
    let resp = dispatcher.dispatch(req);
    serde_json::from_str(&resp.json_with_lf).ok()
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

fn open_state_root() -> Option<PathBuf> {
    let base = resolve_data_dir().ok()?;
    let dir = base.join("adapter-state");
    ensure_private_dir(&dir).ok()?;
    verify_private_path(&dir, true).ok()?;
    Some(dir)
}

fn load_state(path: &Path) -> Option<LeaseState> {
    if verify_private_path(path, false).is_err() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_state(path: &Path, state: &LeaseState) -> Option<()> {
    let bytes = serde_json::to_vec(state).ok()?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let mut file = create_private_file(&tmp)?;
    file.write_all(&bytes).ok()?;
    file.write_all(b"\n").ok()?;
    file.flush().ok()?;
    drop(file);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return None;
    }
    Some(())
}

pub(super) fn create_private_file(path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).ok()
}

pub(super) fn acquire_file_lock(lock_path: &Path, timeout: Duration) -> Option<File> {
    if lock_path.exists() && verify_private_path(lock_path, false).is_err() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path).ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        if file.try_lock().is_ok() {
            return Some(file);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(LOCK_POLL);
    }
}

fn deterministic_uuid(seed: &str) -> String {
    let hex = compute_project_key(None, Path::new(seed));
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

pub(super) fn env_non_empty(key: &str) -> Option<String> {
    let val = std::env::var(key).ok()?;
    (!val.is_empty()).then_some(val)
}
