//! Private `guard-loop` trajectory persistence, match-queue writer, and in-process
//! doom-loop evaluation for Antigravity PostToolUse and PreInvocation hooks.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::guard_loop::{Trajectory, TrajectoryStep, evaluate_trajectory};
use crate::hooks::ag_pre_invocation::enqueue_match_path;
use crate::hooks::common::{engram_plugin_data, is_valid_session_id, plain_str};
use crate::hooks::edit_diff::{DiffOptions, MAX_STEP_DIFF_BYTES, build_edit_diff};
use crate::hooks::edit_guard::{
    is_edit_tool, is_read_or_edit_tool, normalized_workspaces, resolve_tool_target,
};
use crate::hooks::shell_parse::ParsedShell;
use crate::hooks::shell_runtime::is_check_command;

const MAX_STATE_BYTES: u64 = 512 * 1024;
const MAX_STEPS: usize = 24;
const MAX_ERR_SIG: usize = 200;
const LOCK_TIMEOUT: Duration = Duration::from_millis(800);
const LOCK_POLL: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredStep {
    files: Vec<String>,
    diff: String,
    ci_failures: Option<u32>,
    error_signature: String,
    blast_files: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LoopState {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    total_steps: usize,
    #[serde(default)]
    last_alerted_step: usize,
    #[serde(default)]
    steps: Vec<StoredStep>,
}

fn default_version() -> u32 {
    1
}

impl Default for LoopState {
    fn default() -> Self {
        Self {
            version: 1,
            total_steps: 0,
            last_alerted_step: 0,
            steps: Vec::new(),
        }
    }
}

/// Record Antigravity PostToolUse side effects: match queue (for read/edit) + guard-loop state.
pub(crate) fn record_ag_post_tool(
    tool_name: &str,
    payload: &Value,
    parsed_shell: Option<&ParsedShell>,
) {
    if is_read_or_edit_tool(tool_name) {
        enqueue_match_path(payload);
    }
    if crate::hooks::common::guard_disabled() {
        return;
    }
    let Some(session) = plain_str(payload.get("conversationId")) else {
        return;
    };
    if !is_valid_session_id(session) {
        return;
    }
    let Some(args) = payload.pointer("/toolCall/args") else {
        return;
    };
    let err = payload.get("error").and_then(Value::as_str).unwrap_or("");

    if is_edit_tool(tool_name) && err.is_empty() {
        record_edit_step(tool_name, args, payload, session);
    } else if tool_name == "run_command" && parsed_shell.is_some_and(is_check_command) {
        record_check_step(session, err);
    }
}

fn record_edit_step(tool_name: &str, args: &Value, payload: &Value, session: &str) {
    let (workspaces, base_cwd) = normalized_workspaces(payload);
    let (rel, real_t, _) = resolve_tool_target(tool_name, args, &workspaces, &base_cwd);
    if rel.is_empty() {
        return;
    }
    let diff = build_edit_diff(
        tool_name,
        args,
        &rel,
        &real_t,
        DiffOptions {
            limit: MAX_STEP_DIFF_BYTES,
            post: true,
            rust_context: false,
        },
    );
    if diff.is_empty() {
        return;
    }
    let Some(gdir) = resolve_guard_dir(true) else {
        return;
    };
    let Some(_lock) = acquire_session_lock(&gdir, session) else {
        return;
    };
    let Some(mut state) = load_loop_state(&gdir.join(format!("{session}.json"))) else {
        return;
    };
    if state.steps.len() >= MAX_STEPS {
        let drain_count = state.steps.len() - (MAX_STEPS - 1);
        state.steps.drain(0..drain_count);
    }
    state.steps.push(StoredStep {
        files: vec![rel],
        diff,
        ci_failures: None,
        error_signature: String::new(),
        blast_files: 1,
    });
    let unique_count = state
        .steps
        .iter()
        .flat_map(|s| s.files.iter().map(String::as_str))
        .collect::<BTreeSet<_>>()
        .len();
    if let Some(last) = state.steps.last_mut() {
        last.blast_files = u32::try_from(unique_count).unwrap_or(u32::MAX);
    }
    state.total_steps = state.total_steps.saturating_add(1);
    let _ = save_loop_state(&gdir, session, &state);
}

fn record_check_step(session: &str, err: &str) {
    let Some(gdir) = resolve_guard_dir(false) else {
        return;
    };
    let Some(_lock) = acquire_session_lock(&gdir, session) else {
        return;
    };
    let Some(mut state) = load_loop_state(&gdir.join(format!("{session}.json"))) else {
        return;
    };
    let Some(latest) = state.steps.last_mut() else {
        return;
    };
    if err.trim().is_empty() {
        latest.ci_failures = Some(0);
        latest.error_signature.clear();
    } else {
        latest.ci_failures = Some(1);
        let collapsed: String = err.split_whitespace().collect::<Vec<_>>().join(" ");
        latest.error_signature = collapsed.chars().take(MAX_ERR_SIG).collect();
    }
    let _ = save_loop_state(&gdir, session, &state);
}

/// Evaluate `guard-loop/<session>.json` in-process during Antigravity PreInvocation.
pub(crate) fn check_pre_invocation_loop(payload: &Value) -> Option<String> {
    if crate::hooks::common::guard_disabled() {
        return None;
    }
    let session = plain_str(payload.get("conversationId"))?;
    if !is_valid_session_id(session) {
        return None;
    }
    let gdir = resolve_guard_dir(false)?;
    let state_path = gdir.join(format!("{session}.json"));
    if fs::symlink_metadata(&state_path).is_err() {
        return None;
    }
    let state = {
        let _lock = acquire_session_lock(&gdir, session)?;
        load_loop_state(&state_path)?
    };
    let total = if state.total_steps == 0 {
        state.steps.len()
    } else {
        state.total_steps
    };
    if state.steps.len() < 2 || state.last_alerted_step == total {
        return None;
    }
    let traj = Trajectory {
        version: Some(1),
        steps: state
            .steps
            .iter()
            .map(|s| TrajectoryStep {
                step: None,
                files: s.files.clone(),
                diff: s.diff.clone(),
                post_blob_hash: None,
                ci_failures: s.ci_failures,
                ci_run_id: None,
                error_signature: s.error_signature.clone(),
                blast_files: s.blast_files,
            })
            .collect(),
    };
    let verdict = evaluate_trajectory(&traj);
    if !verdict.blocked {
        return None;
    }
    {
        let _lock = acquire_session_lock(&gdir, session)?;
        let mut fresh = load_loop_state(&state_path)?;
        fresh.last_alerted_step = fresh.last_alerted_step.max(total);
        if !save_loop_state(&gdir, session, &fresh) {
            return None;
        }
    }
    Some(format_loop_warning(&verdict))
}

fn format_loop_warning(verdict: &crate::guard_loop::LoopVerdict) -> String {
    let mut sigs = Vec::new();
    if verdict.signals.exact_repeat {
        sigs.push("exact_repeat");
    }
    if verdict.signals.alpha_repeat {
        sigs.push("alpha_repeat");
    }
    if verdict.signals.flip_flop {
        sigs.push("flip_flop");
    }
    if verdict.signals.cbf_barrier_tripped {
        sigs.push("cbf_barrier_tripped");
    }
    if verdict.signals.error_stuck {
        sigs.push("error_stuck");
    }
    let sig_str = if sigs.is_empty() {
        "loop".to_owned()
    } else {
        sigs.join(", ")
    };
    let reason = if verdict.reason.is_empty() {
        "edit loop detected"
    } else {
        verdict.reason.as_str()
    };
    format!(
        "myelum guard loop-check warning: {reason} ({sig_str}). \
         Pause, inspect the root cause, and change approach instead of repeating or reverting edits."
    )
}

fn resolve_guard_dir(create: bool) -> Option<PathBuf> {
    let base = engram_plugin_data()?;
    let guard_dir = base.join("guard-loop");
    verify_or_create_dir(&base, create, true, false)?;
    verify_or_create_dir(&guard_dir, create, false, true)?;
    let _ = myelum_core::state_prune::prune_opportunistic(&guard_dir);
    Some(guard_dir)
}

#[cfg(unix)]
fn verify_or_create_dir(path: &Path, create: bool, parents: bool, tighten: bool) -> Option<()> {
    use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat};
    use std::os::unix::fs::DirBuilderExt;

    if fs::symlink_metadata(path).is_err() {
        if !create {
            return None;
        }
        let mut b = fs::DirBuilder::new();
        b.recursive(parents).mode(0o700);
        let _ = b.create(path);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(rustix::fs::CWD, path, flags, Mode::empty()).ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != rustix::process::geteuid().as_raw()
    {
        return None;
    }
    if tighten {
        let _ = fchmod(&fd, Mode::from_raw_mode(0o700));
    }
    Some(())
}

#[cfg(not(unix))]
fn verify_or_create_dir(path: &Path, create: bool, parents: bool, _tighten: bool) -> Option<()> {
    if !path.exists() {
        if !create {
            return None;
        }
        if parents {
            fs::create_dir_all(path).ok()?;
        } else {
            fs::create_dir(path).ok()?;
        }
    }
    path.is_dir().then_some(())
}

fn acquire_session_lock(guard_dir: &Path, session: &str) -> Option<File> {
    let lock_name = format!(".{session}.lock");
    #[cfg(unix)]
    let file = {
        use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat};
        let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir_fd = openat(rustix::fs::CWD, guard_dir, dflags, Mode::empty()).ok()?;
        let fflags = OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&dir_fd, &lock_name, fflags, Mode::from_raw_mode(0o600)).ok()?;
        let st = fstat(&fd).ok()?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != rustix::process::geteuid().as_raw()
        {
            return None;
        }
        let _ = fchmod(&fd, Mode::from_raw_mode(0o600));
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(guard_dir.join(lock_name))
        .ok()?;

    let deadline = Instant::now() + LOCK_TIMEOUT;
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

fn load_loop_state(state_path: &Path) -> Option<LoopState> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat};
        use rustix::io::Errno;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match openat(rustix::fs::CWD, state_path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Some(LoopState::default()),
            Err(_) => return None,
        };
        let st = fstat(&fd).ok()?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != rustix::process::geteuid().as_raw()
            || (st.st_size as u64) > MAX_STATE_BYTES
        {
            return None;
        }
        let _ = fchmod(&fd, Mode::from_raw_mode(0o600));
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = match File::open(state_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(LoopState::default()),
        Err(_) => return None,
    };

    let mut raw = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut raw).ok()?;
    if (raw.len() as u64) > MAX_STATE_BYTES {
        return None;
    }
    let Ok(mut data) = serde_json::from_slice::<LoopState>(&raw) else {
        return Some(LoopState::default());
    };
    if data.steps.len() > MAX_STEPS {
        let drop_n = data.steps.len() - MAX_STEPS;
        data.steps.drain(0..drop_n);
    }
    Some(data)
}

fn save_loop_state(guard_dir: &Path, session: &str, state: &LoopState) -> bool {
    let filename = format!("{session}.json");
    let state_path = guard_dir.join(&filename);
    if let Ok(meta) = fs::symlink_metadata(&state_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != rustix::process::geteuid().as_raw() {
                return false;
            }
        }
    }
    let Ok(bytes) = serde_json::to_vec(state) else {
        return false;
    };
    crate::hooks::common::atomic_write_private(guard_dir, &filename, &bytes).is_ok()
}
