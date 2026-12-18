//! Native zero-subprocess hook router for Antigravity and Codex:
//! - `myelum --offline hook antigravity <session-start|pre-invocation|pre-tool-use|post-tool-use|stop>`
//! - `myelum --offline hook codex <user-prompt-submit|pre-tool-use|post-tool-use>`

pub(crate) mod ag_context_guard;
pub(crate) mod ag_git_cache;
pub(crate) mod ag_lineage;
pub(crate) mod ag_pre_invocation;
pub(crate) mod ag_read_nudge;
pub(crate) mod ag_reads;
pub(crate) mod ag_rerank;
pub(crate) mod ag_session_start;
mod ag_session_start_brief;
pub(crate) mod ag_stop;
pub(crate) mod ag_tail_scan;
pub(crate) mod ag_telemetry;
pub(crate) mod ag_telemetry_record;
pub(crate) mod codex;
pub(crate) mod common;
pub(crate) mod edit_align;
pub(crate) mod edit_diff;
pub(crate) mod edit_git;
pub(crate) mod edit_git_chunker;
pub(crate) mod edit_git_commit_flags;
pub(crate) mod edit_git_commits;
pub(crate) mod edit_git_lookahead;
pub(crate) mod edit_git_overlap;
pub(crate) mod edit_git_postimage;
pub(crate) mod edit_git_rust_step;
pub(crate) mod edit_git_split;
pub(crate) mod edit_git_stream;
pub(crate) mod edit_git_uses;
pub(crate) mod edit_guard;
pub(crate) mod edit_loop;
pub(crate) mod edit_patience;
pub(crate) mod edit_stream;
pub(crate) mod edit_stream_chunks;
pub(crate) mod shell_ansic;
pub(crate) mod shell_arith;
pub(crate) mod shell_braces;
pub(crate) mod shell_builtins;
pub(crate) mod shell_c;
pub(crate) mod shell_commits;
pub(crate) mod shell_dirs;
pub(crate) mod shell_env;
pub(crate) mod shell_glob;
pub(crate) mod shell_glob_compile;
pub(crate) mod shell_guard;
pub(crate) mod shell_lex;
pub(crate) mod shell_opts;
pub(crate) mod shell_parse;
pub(crate) mod shell_quotes;
pub(crate) mod shell_runtime;
pub(crate) mod shell_scope;
pub(crate) mod shell_secrets;
pub(crate) mod shell_secrets_escape;
pub(crate) mod shell_secrets_inline;
pub(crate) mod shell_secrets_tools;
pub(crate) mod sync;

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Value, json};

use crate::hooks::common::{
    GuardOnError, StdinRead, diag, emit_empty_obj, emit_line, format_ag_decision,
    format_codex_deny, guard_disabled, guard_on_error_policy, home_dir, now_secs_f64,
    now_unix_secs, read_bounded_stdin,
};
use crate::hooks::edit_git_commits::{
    GitCommitScope, GitCommitTarget, extract_git_commits_with_logical_cwd,
};
use crate::hooks::edit_guard::{
    EditScreenResult, GitCommitScreenResult, cwd_has_strict_sentinel, has_strict_sentinel,
    is_edit_tool, normalized_workspaces, payload_has_strict_sentinel, screen_edit_tool,
    screen_git_commits,
};
use crate::hooks::edit_loop::record_ag_post_tool;
use crate::hooks::shell_guard::{
    extract_command, extract_command_checked, fast_search_violation, is_ask_tool,
    is_forbidden_worker_cmd, is_shell_tool, policy_violation,
};
use crate::hooks::shell_parse::parse_shell_command;
use crate::hooks::shell_runtime::{flag_long_call, remember_start, remote_mode_on};

const NATIVE_HOOK_HELP: &str = "\
myelum hook <antigravity|codex> <EVENT> - Native zero-subprocess harness hooks

USAGE:
  myelum --offline hook antigravity <session-start|pre-invocation|pre-tool-use|post-tool-use|stop>
  myelum --offline hook codex <user-prompt-submit|pre-tool-use|post-tool-use>
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Harness {
    Antigravity,
    Codex,
}

/// Fast-path entrypoint for `myelum [--offline] hook <antigravity|codex> <event>`.
pub fn run(subargs: &[OsString]) -> ExitCode {
    let Some(harness_str) = subargs.first().and_then(|s| s.to_str()) else {
        let _ = io::stdout().write_all(NATIVE_HOOK_HELP.as_bytes());
        return ExitCode::SUCCESS;
    };
    let harness = match harness_str {
        "antigravity" => Harness::Antigravity,
        "codex" => Harness::Codex,
        _ => {
            emit_empty_obj();
            return ExitCode::SUCCESS;
        }
    };
    let Some(event) = subargs.get(1).and_then(|s| s.to_str()) else {
        let _ = io::stdout().write_all(NATIVE_HOOK_HELP.as_bytes());
        return ExitCode::SUCCESS;
    };
    if matches!(event, "-h" | "--help") {
        let _ = io::stdout().write_all(NATIVE_HOOK_HELP.as_bytes());
        return ExitCode::SUCCESS;
    }

    let is_pre_tool = event == "pre-tool-use";
    let stdin_res = read_bounded_stdin();
    let payload = match parse_stdin_with_policy(stdin_res, harness, is_pre_tool) {
        StdinParsed::Payload(val) => val,
        StdinParsed::Handled => return ExitCode::SUCCESS,
    };

    match (harness, event) {
        (Harness::Antigravity, "session-start") => ag_session_start::run(&payload),
        (Harness::Antigravity, "pre-invocation") => ag_pre_invocation::run(&payload),
        (Harness::Antigravity, "pre-tool-use") => {
            if let Some(out) = evaluate_ag_pre_tool(&payload, now_secs_f64()) {
                let _ = emit_line(&out);
            }
        }
        (Harness::Antigravity, "post-tool-use") => run_ag_post_tool(&payload),
        (Harness::Antigravity, "stop") => ag_stop::run(&payload),
        (Harness::Codex, "user-prompt-submit") => codex::run_user_prompt_submit(&payload),
        (Harness::Codex, "pre-tool-use") => codex::run_pre_tool_use(&payload),
        (Harness::Codex, "post-tool-use") => codex::run_post_tool_use(&payload),
        _ => emit_empty_obj(),
    }
    ExitCode::SUCCESS
}

enum StdinParsed {
    Payload(Value),
    Handled,
}

fn parse_stdin_with_policy(
    stdin_res: StdinRead,
    harness: Harness,
    is_pre_tool: bool,
) -> StdinParsed {
    let raw = match stdin_res {
        StdinRead::Ok(s) => s,
        StdinRead::Empty => {
            handle_pre_tool_input_error(harness, is_pre_tool, "empty hook JSON input");
            return StdinParsed::Handled;
        }
        StdinRead::Oversized => {
            handle_pre_tool_input_error(harness, is_pre_tool, "hook stdin exceeds byte limit");
            return StdinParsed::Handled;
        }
        StdinRead::InvalidUtf8 | StdinRead::IoError => {
            handle_pre_tool_input_error(harness, is_pre_tool, "unreadable hook JSON input");
            return StdinParsed::Handled;
        }
    };
    let parsed: Option<Value> = serde_json::from_str(&raw).ok().filter(Value::is_object);
    match parsed {
        Some(val) => StdinParsed::Payload(val),
        None => {
            handle_pre_tool_input_error(harness, is_pre_tool, "malformed hook JSON input");
            StdinParsed::Handled
        }
    }
}

pub(crate) fn pre_tool_error_decision(
    harness: Harness,
    payload: Option<&Value>,
    extra_ws: Option<&Path>,
    reason: &str,
) -> Option<String> {
    if guard_disabled() {
        return None;
    }
    let on_error = guard_on_error_policy();
    let strict = extra_ws.is_some_and(has_strict_sentinel)
        || payload.is_some_and(payload_has_strict_sentinel)
        || cwd_has_strict_sentinel();
    if on_error == GuardOnError::Closed || strict {
        diag(reason);
        let msg = format!("myelum guard fail-closed (strict): {reason}");
        let out = match harness {
            Harness::Antigravity => format_ag_decision("deny", &msg),
            Harness::Codex => format_codex_deny(&msg),
        };
        Some(out)
    } else if on_error == GuardOnError::Warn {
        diag(reason);
        let msg = format!("myelum guard review required: {reason}");
        let out = match harness {
            Harness::Antigravity => format_ag_decision("ask", &msg),
            Harness::Codex => format_codex_deny(&msg),
        };
        Some(out)
    } else {
        if reason != "empty hook JSON input" {
            diag(reason);
        }
        None
    }
}

fn handle_pre_tool_input_error(harness: Harness, is_pre_tool: bool, reason: &str) {
    if !is_pre_tool {
        emit_empty_obj();
        return;
    }
    if let Some(out) = pre_tool_error_decision(harness, None, None, reason) {
        let _ = emit_line(&out);
    }
}

fn extract_ag_tool_call(payload: &Value) -> Result<(&str, &str, &Value), &'static str> {
    let tc = payload
        .get("toolCall")
        .filter(|v| v.is_object())
        .ok_or("malformed AG pre-tool-use payload: missing toolCall object")?;
    let name = tc
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("malformed AG pre-tool-use payload: missing toolCall.name")?;
    let args = tc
        .get("args")
        .filter(|v| v.is_object())
        .ok_or("malformed AG pre-tool-use payload: missing toolCall.args object")?;
    let id = tc.get("id").and_then(Value::as_str).unwrap_or("");
    Ok((name, id, args))
}

/// Evaluate Antigravity `PreToolUse` in-process (returns `None` on allow -> empty stdout!).
pub(crate) fn evaluate_ag_pre_tool(payload: &Value, now: f64) -> Option<String> {
    let (tool_name, tool_use_id, tool_input) = match extract_ag_tool_call(payload) {
        Ok(parts) => parts,
        Err(reason) => {
            return pre_tool_error_decision(Harness::Antigravity, Some(payload), None, reason);
        }
    };
    let agent_id = payload
        .get("agent_id")
        .or_else(|| payload.get("agentId"))
        .and_then(Value::as_str);
    let agent_type = payload
        .get("agent_type")
        .or_else(|| payload.get("agentType"))
        .and_then(Value::as_str);

    if is_shell_tool(tool_name) {
        let cmd_cow = match extract_command_checked(tool_input) {
            Ok(c) => c,
            Err(reason) => {
                return pre_tool_error_decision(Harness::Antigravity, Some(payload), None, reason);
            }
        };
        let cmd = cmd_cow.as_ref();
        let parsed = parse_shell_command(cmd);

        let is_subagent = agent_id.is_some_and(|s| !s.is_empty());
        let is_deployer = agent_type == Some("deployer");
        if is_subagent && !is_deployer && is_forbidden_worker_cmd(&parsed) {
            return Some(format_ag_decision(
                "deny",
                "Blocked by worker-guard: subagents do not push, merge, release or deploy. Report to the orchestrator instead.",
            ));
        }
        if let Some(msg) = policy_violation(&parsed) {
            return Some(format_ag_decision("deny", msg));
        }
        if let Some(msg) = fast_search_violation(&parsed) {
            return Some(format_ag_decision("deny", msg));
        }
        if !guard_disabled()
            && let Some(verdict) = screen_ag_shell_commits_and_ambiguity(payload, &parsed)
        {
            return Some(verdict);
        }
        let session = payload
            .get("conversationId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let bg = tool_input
            .get("run_in_background")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        remember_start(session, tool_name, tool_use_id, bg, now);
    } else if is_edit_tool(tool_name) {
        return evaluate_ag_edit_tool(payload, tool_name, tool_input);
    } else if is_ask_tool(tool_name) {
        let state_file = env::var_os("REMOTE_STATE_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".local/state/cockpit/remote-mode"));
        if remote_mode_on(&state_file, now_unix_secs()) {
            return Some(format_ag_decision(
                "deny",
                "Remote mode: the owner cannot see option pickers right now. Ask the same question in plain chat text, with numbered options, and end your turn.",
            ));
        }
    }
    None
}

fn evaluate_ag_edit_tool(payload: &Value, tool_name: &str, tool_input: &Value) -> Option<String> {
    if guard_disabled() {
        return None;
    }
    let (workspaces, base_cwd) = normalized_workspaces(payload);
    match screen_edit_tool(tool_name, tool_input, &workspaces, &base_cwd) {
        EditScreenResult::Allow => None,
        EditScreenResult::Verdict(v) => Some(format_ag_decision(v.decision, &v.reason)),
        EditScreenResult::Malformed { reason, ws_root } => pre_tool_error_decision(
            Harness::Antigravity,
            Some(payload),
            ws_root.as_deref(),
            reason,
        ),
    }
}

fn screen_ag_shell_commits_and_ambiguity(
    payload: &Value,
    parsed: &shell_parse::ParsedShell,
) -> Option<String> {
    let (_workspaces, base_cwd) = normalized_workspaces(payload);
    let strict_sentinel = payload_has_strict_sentinel(payload);
    let on_error = guard_on_error_policy();

    if let Some(amb_reason) = parsed.ambiguity {
        if strict_sentinel || on_error == GuardOnError::Closed {
            diag(&format!("ambiguous shell command: {amb_reason}"));
            return Some(format_ag_decision(
                "deny",
                &format!(
                    "myelum guard fail-closed (strict): ambiguous shell command ({amb_reason})"
                ),
            ));
        }
        if !base_cwd.as_os_str().is_empty()
            && let GitCommitScreenResult::Verdict(v) = screen_git_commits(&[GitCommitTarget {
                dir: base_cwd.clone(),
                scope: GitCommitScope::Index,
            }])
        {
            return Some(format_ag_decision(v.decision, &v.reason));
        }
        if on_error == GuardOnError::Warn {
            diag(&format!("ambiguous shell command: {amb_reason}"));
            return Some(format_ag_decision(
                "ask",
                &format!("myelum guard review required: ambiguous shell command ({amb_reason})"),
            ));
        }
    }

    let raw_cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && Path::new(s).is_absolute())
        .or_else(|| {
            payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter().find_map(|item| {
                        let s = item
                            .as_str()
                            .filter(|p| !p.is_empty() && Path::new(p).is_absolute())?;
                        (std::fs::canonicalize(s).ok().as_deref() == Some(base_cwd.as_path()))
                            .then_some(s)
                    })
                })
        })
        .map(Path::new)
        .unwrap_or(base_cwd.as_path());
    let commits = extract_git_commits_with_logical_cwd(parsed, raw_cwd, &base_cwd);
    if commits.is_empty() {
        return None;
    }
    screen_ag_commits_result(payload, &commits)
}

fn screen_ag_commits_result(payload: &Value, commits: &[GitCommitTarget]) -> Option<String> {
    match screen_git_commits(commits) {
        GitCommitScreenResult::Allow => None,
        GitCommitScreenResult::Verdict(v) => Some(format_ag_decision(v.decision, &v.reason)),
        GitCommitScreenResult::Error { reason, repo_root } => pre_tool_error_decision(
            Harness::Antigravity,
            Some(payload),
            Some(&repo_root),
            reason,
        ),
    }
}

fn run_ag_post_tool(payload: &Value) {
    if let Some(tc) = payload.get("toolCall") {
        let tool_name = tc.get("name").and_then(Value::as_str).unwrap_or("");
        let tool_use_id = tc.get("id").and_then(Value::as_str).unwrap_or("");
        let empty_obj = json!({});
        let tool_input = tc.get("args").unwrap_or(&empty_obj);
        let session = payload
            .get("conversationId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let parsed = if is_shell_tool(tool_name) {
            let _ = flag_long_call(session, tool_name, tool_use_id, now_secs_f64());
            let cmd = extract_command(tool_input);
            Some(parse_shell_command(cmd.as_ref()))
        } else {
            None
        };
        record_ag_post_tool(tool_name, payload, parsed.as_ref());
        ag_read_nudge::record_ag_post_tool(tool_name, payload, parsed.as_ref());
    }
    // Antigravity PostToolUse schema only accepts `{}` or `{overwriteResult}`.
    emit_empty_obj();
}
