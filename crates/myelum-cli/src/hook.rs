//! Native in-process `myelum hook <event>` entrypoint for Claude Code and Antigravity harnesses.
//!
//! Replaces shell/`jq` forks and Python subprocesses with direct in-process `MyelumConfig`,
//! `myelum-memory`, and optional `myelum-reflex` execution. Always fails open to `{}` (exit 0)
//! on malformed stdin or unregistered roots while strictly enforcing fail-closed zero-egress.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use engram::transport::cli_ops::auto_checkpoint_until;
use serde_json::{Value, json};

use crate::dispatch::RuntimeContext;
use crate::hook_lease::{env_non_empty, handle_lifecycle_lease};
use crate::hook_match::{is_valid_session_id, run_match_hook};
use crate::hook_preflight::run_hook_preflight;

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;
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
    #[cfg_attr(not(feature = "reflex"), allow(dead_code))]
    pub prompt_has_secret: bool,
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
    let raw_prompt = val
        .get("prompt")
        .or_else(|| val.get("brief"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let prompt_has_secret = myelum_core::detect_secret(raw_prompt).is_some();
    let prompt = raw_prompt.chars().take(1024).collect();

    Some(HookInput {
        session_id,
        cwd,
        model,
        turn_id,
        file_path,
        prompt,
        prompt_has_secret,
    })
}

fn plain_str(val: Option<&Value>) -> Option<String> {
    let s = val?.as_str()?;
    if s.is_empty() || s.bytes().any(|b| b <= 0x1f) {
        return None;
    }
    Some(s.to_owned())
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
