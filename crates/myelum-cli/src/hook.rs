//! Native in-process `myelum hook <event>` entrypoint for Claude Code and Antigravity harnesses.
//!
//! Replaces shell/`jq` forks and Python subprocesses with direct in-process `MyelumConfig`,
//! `myelum-memory`, and optional `myelum-reflex` execution. Always fails open to `{}` (exit 0)
//! on malformed stdin or unregistered roots while strictly enforcing fail-closed zero-egress.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use engram::contract::{BootArgs, OperationV1, RequestBudget};
use engram::transport::cli_ops::auto_checkpoint_until;
use myelum_core::{check_cwd_and_pwd_sentinel, check_no_egress_sentinel};
use serde_json::{Value, json};

use crate::context::{dispatch_on, open_gated_ro_dispatcher};
use crate::dispatch::RuntimeContext;
use crate::hook_lease::{env_non_empty, handle_lifecycle_lease};
use crate::hook_match::{clean_text, is_valid_session_id, run_match_hook};
#[cfg(feature = "reflex")]
use crate::reflex_bridge::build_reflex_client;

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;
const PREFLIGHT_CONTEXT_CAP: usize = 4096;
const AUTO_CHECKPOINT_DEADLINE: Duration = Duration::from_millis(1000);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HookEvent {
    SessionStart,
    PreToolUse,
    PostToolUse,
    UserPromptSubmit,
    Stop,
    StopFailure,
    SessionEnd,
    Match,
    Preflight,
}

impl HookEvent {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "session-start" | "SessionStart" => Some(Self::SessionStart),
            "pre-tool-use" | "PreToolUse" => Some(Self::PreToolUse),
            "post-tool-use" | "PostToolUse" => Some(Self::PostToolUse),
            "user-prompt-submit" | "UserPromptSubmit" => Some(Self::UserPromptSubmit),
            "stop" | "Stop" => Some(Self::Stop),
            "stop-failure" | "StopFailure" => Some(Self::StopFailure),
            "session-end" | "SessionEnd" => Some(Self::SessionEnd),
            "match" => Some(Self::Match),
            "preflight" => Some(Self::Preflight),
            _ => None,
        }
    }
}

pub(super) struct HookInput {
    pub session_id: String,
    pub cwd: String,
    pub model: String,
    pub turn_id: String,
    pub file_path: String,
    #[cfg_attr(not(feature = "reflex"), allow(dead_code))]
    pub prompt: String,
}

/// Entrypoint for `myelum hook <event>`. Never breaks a harness session: always emits valid
/// JSON on stdout and exits 0 (failing open to `{}` on malformed stdin or unregistered roots).
pub fn run(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let Some(first) = subargs.first().and_then(|s| s.to_str()) else {
        let _ = io::stdout().write_all(HOOK_HELP.as_bytes());
        return ExitCode::SUCCESS;
    };
    if matches!(first, "-h" | "--help") {
        let _ = io::stdout().write_all(HOOK_HELP.as_bytes());
        return ExitCode::SUCCESS;
    }

    // Always drain bounded stdin cleanly so the caller never sees EPIPE.
    let raw_stdin = read_bounded_stdin();
    let Some(event) = HookEvent::parse(first) else {
        return emit_empty();
    };
    let Some(input) = parse_hook_input(&raw_stdin) else {
        return emit_empty();
    };

    let story = env_non_empty("ENGRAM_STORY");
    match event {
        HookEvent::SessionStart
        | HookEvent::PreToolUse
        | HookEvent::UserPromptSubmit
        | HookEvent::Stop
        | HookEvent::StopFailure => {
            if let Some(ref st) = story {
                handle_lifecycle_lease(event, &input, st);
            }
            emit_empty()
        }
        HookEvent::PostToolUse => {
            if let Some(ref st) = story {
                handle_lifecycle_lease(event, &input, st);
            }
            match run_match_hook(&input) {
                Some(text) => emit_additional_context("PostToolUse", &text),
                None => emit_empty(),
            }
        }
        HookEvent::SessionEnd => {
            if let Some(ref st) = story {
                handle_lifecycle_lease(event, &input, st);
            }
            run_auto_checkpoint(&input, story);
            emit_empty()
        }
        HookEvent::Match => match run_match_hook(&input) {
            Some(text) => emit_additional_context("PostToolUse", &text),
            None => emit_empty(),
        },
        HookEvent::Preflight => match run_hook_preflight(&input, ctx) {
            Some(text) => emit_additional_context("SessionStart", &text),
            None => emit_empty(),
        },
    }
}

fn run_auto_checkpoint(input: &HookInput, story: Option<String>) {
    if env_non_empty("ENGRAM_AUTO_CHECKPOINT").as_deref() == Some("off") {
        return;
    }
    // Root must come from ENGRAM_ROOT or payload cwd, never a stray PWD.
    let root = env_non_empty("ENGRAM_ROOT").unwrap_or_else(|| input.cwd.clone());
    if root.is_empty() || !is_valid_session_id(&input.session_id) {
        return;
    }
    let _ = auto_checkpoint_until(
        Path::new(&root),
        story,
        Some(input.session_id.clone()),
        Instant::now() + AUTO_CHECKPOINT_DEADLINE,
    );
}

fn run_hook_preflight(input: &HookInput, ctx: &RuntimeContext) -> Option<String> {
    let root_raw = env_non_empty("ENGRAM_ROOT")
        .or_else(|| (!input.cwd.is_empty()).then(|| input.cwd.clone()))?;
    let root_raw_path = PathBuf::from(&root_raw);
    let root = root_raw_path.canonicalize().ok()?;
    let resolved_target = resolve_preflight_target(input, &root_raw_path, &root);
    let effective_offline = is_preflight_offline(
        ctx,
        input,
        &root_raw_path,
        &root,
        resolved_target.as_deref(),
    );

    let mut dispatcher = open_gated_ro_dispatcher(Some(&root)).ok()?;
    let budget = ctx.loaded.config.default_budget_tokens;
    let boot = dispatch_on(
        &mut dispatcher,
        OperationV1::Boot(BootArgs::default()),
        RequestBudget {
            tokens: Some(budget),
            bytes: None,
        },
    );
    if boot.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }

    let (effective_boot, sockets_dialed, offline_flag) = maybe_run_hook_reflex(
        &boot,
        input,
        resolved_target.as_deref(),
        ctx,
        effective_offline,
    );

    let mut out =
        format!("myelum preflight (offline={offline_flag} sockets_dialed={sockets_dialed}):\n");
    for item in effective_boot
        .pointer("/data/hot")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(12)
    {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("?");
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
        let text = item
            .get("text")
            .and_then(Value::as_str)
            .map(clean_text)
            .unwrap_or_default();
        let line = format!("  [{kind}] {id}: {}", first_line(&text));
        if out.len().saturating_add(line.len()).saturating_add(1) > PREFLIGHT_CONTEXT_CAP {
            break;
        }
        let _ = writeln!(out, "{line}");
    }
    if let Some(summary) = effective_boot
        .pointer("/data/latestHandoff/summary")
        .and_then(Value::as_str)
    {
        let cleaned = clean_text(summary);
        let clean_sum = first_line(&cleaned);
        let line = format!("  [handoff] {clean_sum}");
        if out.len().saturating_add(line.len()).saturating_add(1) <= PREFLIGHT_CONTEXT_CAP {
            let _ = writeln!(out, "{line}");
        }
    }
    Some(out.trim_end().to_owned())
}

fn resolve_preflight_target(
    input: &HookInput,
    root_raw: &Path,
    canon_root: &Path,
) -> Option<PathBuf> {
    if input.file_path.is_empty() {
        return None;
    }
    let raw_target = Path::new(&input.file_path);
    if raw_target.is_absolute() {
        return Some(raw_target.to_path_buf());
    }
    let base = if input.cwd.is_empty() {
        root_raw.to_path_buf()
    } else {
        let cwd_path = PathBuf::from(&input.cwd);
        if cwd_path.is_absolute() {
            cwd_path
        } else {
            canon_root.join(cwd_path)
        }
    };
    Some(base.join(raw_target))
}

fn is_preflight_offline(
    ctx: &RuntimeContext,
    input: &HookInput,
    root_raw: &Path,
    canon_root: &Path,
    resolved_target: Option<&Path>,
) -> bool {
    if ctx.effective_offline()
        || check_no_egress_sentinel(root_raw).is_blocked()
        || check_no_egress_sentinel(canon_root).is_blocked()
        || check_cwd_and_pwd_sentinel(canon_root).is_blocked()
    {
        return true;
    }
    if !input.cwd.is_empty() {
        let cwd_path = Path::new(&input.cwd);
        let resolved_cwd = if cwd_path.is_absolute() {
            cwd_path.to_path_buf()
        } else {
            canon_root.join(cwd_path)
        };
        if check_no_egress_sentinel(&resolved_cwd).is_blocked() {
            return true;
        }
    }
    if let Some(target) = resolved_target {
        if check_no_egress_sentinel(target).is_blocked() {
            return true;
        }
        if let Ok(canon_target) = target.canonicalize()
            && check_no_egress_sentinel(&canon_target).is_blocked()
        {
            return true;
        }
        let raw_fp = Path::new(&input.file_path);
        if !raw_fp.is_absolute() && check_no_egress_sentinel(&canon_root.join(raw_fp)).is_blocked()
        {
            return true;
        }
    }
    false
}

#[cfg(feature = "reflex")]
fn maybe_run_hook_reflex(
    boot: &Value,
    input: &HookInput,
    resolved_target: Option<&Path>,
    ctx: &RuntimeContext,
    effective_offline: bool,
) -> (Value, u64, bool) {
    if effective_offline || !ctx.effective_reflex_enabled() {
        return (boot.clone(), 0, true);
    }
    let Ok(client) = build_reflex_client(&ctx.loaded.config.reflex, false) else {
        return (boot.clone(), 0, true);
    };
    let timeout_ms = ctx
        .loaded
        .config
        .reflex
        .timeout_ms
        .unwrap_or(ctx.loaded.config.preflight_timeout_ms);
    let paths = match resolved_target {
        Some(path) => vec![path.to_string_lossy().into_owned()],
        None => Vec::new(),
    };
    let opts = engram_reflex::BatchPreflightOptions {
        role: None,
        context: None,
        paths,
        requested_tier: None,
        manifest_path: None,
        playbooks_dir: None,
        roles_path: None,
        max_playbooks: None,
        min_score: None,
        min_hot: None,
        top_k: None,
        model: None,
        timeout_ms: Some(timeout_ms),
        offline: false,
    };
    let brief = if input.prompt.trim().is_empty() {
        "session preflight"
    } else {
        input.prompt.as_str()
    };
    match engram_reflex::batch_preflight(&client, boot, brief, &opts) {
        Ok(res) => {
            let chosen = if res.rerank.boot.is_object() {
                res.rerank.boot
            } else {
                boot.clone()
            };
            (chosen, u64::from(res.http_requests), res.offline)
        }
        Err(_) => (boot.clone(), 0, true),
    }
}

#[cfg(not(feature = "reflex"))]
fn maybe_run_hook_reflex(
    boot: &Value,
    _input: &HookInput,
    _resolved_target: Option<&Path>,
    _ctx: &RuntimeContext,
    _effective_offline: bool,
) -> (Value, u64, bool) {
    (boot.clone(), 0, true)
}

fn read_bounded_stdin() -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = io::stdin().take(MAX_STDIN_BYTES).read_to_end(&mut buf);
    buf
}

fn parse_hook_input(raw: &[u8]) -> Option<HookInput> {
    let val: Value = serde_json::from_slice(raw).ok()?;
    if !val.is_object() {
        return None;
    }
    let session_id = plain_str(val.get("session_id"))
        .or_else(|| env_non_empty("CLAUDE_SESSION_ID"))
        .or_else(|| env_non_empty("ENGRAM_SESSION"))
        .unwrap_or_default();
    let cwd = plain_str(val.get("cwd")).unwrap_or_default();
    let model = plain_str(val.get("model"))
        .or_else(|| env_non_empty("ENGRAM_MODEL"))
        .unwrap_or_else(|| "unknown".to_owned());
    let turn_id = plain_str(val.get("turn_id")).unwrap_or_default();
    let file_path = plain_str(val.pointer("/tool_input/file_path"))
        .or_else(|| plain_str(val.pointer("/tool_input/path")))
        .or_else(|| plain_str(val.get("file_path")))
        .or_else(|| plain_str(val.get("path")))
        .unwrap_or_default();
    let prompt = val
        .get("prompt")
        .or_else(|| val.get("brief"))
        .and_then(Value::as_str)
        .map(|s| s.chars().take(1024).collect())
        .unwrap_or_default();

    Some(HookInput {
        session_id,
        cwd,
        model,
        turn_id,
        file_path,
        prompt,
    })
}

fn plain_str(val: Option<&Value>) -> Option<String> {
    let s = val?.as_str()?;
    if s.is_empty() || s.bytes().any(|b| b <= 0x1f) {
        return None;
    }
    Some(s.to_owned())
}

fn first_line(text: &str) -> &str {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("")
}

fn emit_empty() -> ExitCode {
    let _ = io::stdout().write_all(b"{}\n");
    ExitCode::SUCCESS
}

fn emit_additional_context(event_name: &str, context: &str) -> ExitCode {
    let payload = json!({
        "hookSpecificOutput": {
            "hookEventName": event_name,
            "additionalContext": context,
        }
    });
    if let Ok(line) = serde_json::to_string(&payload) {
        let _ = writeln!(io::stdout(), "{line}");
    } else {
        let _ = io::stdout().write_all(b"{}\n");
    }
    ExitCode::SUCCESS
}

const HOOK_HELP: &str = "\
myelum hook - Native in-process Claude Code / Antigravity hook entrypoint

USAGE:
  myelum hook <EVENT>

EVENTS:
  session-start | pre-tool-use | post-tool-use | user-prompt-submit |
  stop | stop-failure | session-end | match | preflight

Reads hook JSON from stdin and writes valid hook JSON to stdout (fail-open `{}`).
";
