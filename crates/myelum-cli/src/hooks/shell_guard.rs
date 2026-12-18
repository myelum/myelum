//! Pure-Rust shell policy, worker, fast-search, and secret-read guards for native `myelum hook`.

use std::borrow::Cow;

use serde_json::Value;

use crate::hooks::shell_commits::{
    has_env_ignore_flag, is_env_assign, is_known_noarg_env_flag, match_env_flag,
};
use crate::hooks::shell_env::{is_sensitive_argv_env_assign, is_sensitive_argv_unset_name};
use crate::hooks::shell_opts::GlobOpts;
use crate::hooks::shell_parse::{ParsedShell, basename, extract_shell_c, is_shell_bin};
use crate::hooks::shell_scope::ScopeOp;
use crate::hooks::shell_secrets::{any_secret_input_redir, is_secret_read_cmd};

pub(crate) fn is_shell_tool(name: &str) -> bool {
    matches!(
        name,
        "Bash"
            | "run_command"
            | "shell"
            | "shell_command"
            | "exec_command"
            | "functions.exec_command"
    )
}

pub(crate) fn is_ask_tool(name: &str) -> bool {
    matches!(name, "AskUserQuestion" | "ask_question")
}

/// Extract command string from AG/Codex `tool_input` (`command`, `CommandLine`, `cmd`),
/// supporting both plain strings and argv arrays with `sh -c` unwrapping.
pub(crate) fn extract_command(input: &Value) -> Cow<'_, str> {
    extract_command_checked(input).unwrap_or(Cow::Borrowed(""))
}

/// Strictly extract command string from `tool_input`, returning `Err` if missing or wrong type.
pub(crate) fn extract_command_checked(input: &Value) -> Result<Cow<'_, str>, &'static str> {
    let Some(value) = ["command", "CommandLine", "cmd"]
        .iter()
        .find_map(|key| input.get(key))
    else {
        return Err("malformed shell tool payload: missing command");
    };
    if let Some(cmd) = value.as_str() {
        return Ok(Cow::Borrowed(cmd));
    }
    let Some(arr) = value.as_array() else {
        return Err("malformed shell tool payload: command must be string or string array");
    };
    if arr.is_empty() {
        return Err("malformed shell tool payload: empty command argv");
    }
    let Some(argv) = arr.iter().map(Value::as_str).collect::<Option<Vec<_>>>() else {
        return Err("malformed shell tool payload: non-string element in command argv");
    };
    if let Some(script) = shell_script_from_argv(&argv) {
        return Ok(Cow::Borrowed(script));
    }
    Ok(Cow::Owned(
        argv.iter()
            .map(|arg| {
                if !arg.is_empty()
                    && arg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_./=+-:".contains(&b))
                {
                    (*arg).to_owned()
                } else {
                    format!("'{}'", arg.replace('\'', "'\\''"))
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    ))
}

fn shell_script_from_argv<'a>(argv: &[&'a str]) -> Option<&'a str> {
    let mut i = 0;
    while i < argv.len() {
        let tok = argv[i];
        if is_sensitive_argv_env_assign(tok) {
            return None;
        }
        if is_env_assign(tok) {
            i += 1;
            continue;
        }
        match basename(tok) {
            "command" | "nohup" | "time" | "exec" | "builtin" => i += 1,
            "env" => i = skip_argv_env(argv, i + 1)?,
            bin if is_shell_bin(bin) => {
                let inv = extract_shell_c(bin, &argv[i + 1..], None, false)?;
                if inv.allexport
                    || inv.physical_cd.is_some()
                    || inv.dynamic_opts
                    || inv.startup_rcfile
                    || inv.loads_startup_profile
                    || inv.glob_opts.any()
                {
                    return None;
                }
                return Some(inv.script);
            }
            _ => break,
        }
    }
    None
}

fn skip_argv_env(argv: &[&str], mut i: usize) -> Option<usize> {
    while i < argv.len() {
        let t = argv[i];
        if t == "--" {
            return Some(i + 1);
        }
        if is_sensitive_argv_env_assign(t) || has_env_ignore_flag(t) {
            return None;
        }
        if let Some((flag, inline_arg)) = match_env_flag(t) {
            if matches!(flag, b'S' | b'F' | b'C' | b'P') {
                return None;
            }
            let (val, next_i) = if !inline_arg.is_empty() || t.contains('=') {
                ((!inline_arg.is_empty()).then_some(inline_arg), i + 1)
            } else {
                (argv.get(i + 1).copied(), i + 2)
            };
            if (flag == b'u' && val.is_some_and(is_sensitive_argv_unset_name))
                || (flag == b'a' && val.is_some_and(|v| v.starts_with('-')))
            {
                return None;
            }
            i = next_i;
        } else if is_known_noarg_env_flag(t) || is_env_assign(t) {
            i += 1;
        } else if t.starts_with('-') {
            return None;
        } else {
            break;
        }
    }
    Some(i)
}

fn merge_scope_glob_opts(glob_opts: &mut GlobOpts, scopes: &[ScopeOp]) {
    for op in scopes {
        if let ScopeOp::EnterInlineShell(spec) = op {
            glob_opts.merge(if spec.loads_startup_profile {
                GlobOpts::ALL
            } else {
                spec.glob_opts
            });
        }
    }
}

/// Check if a parsed shell command violates a mechanically enforceable cross-harness policy rule.
pub(crate) fn policy_violation(parsed: &ParsedShell) -> Option<&'static str> {
    let mut glob_opts = parsed.inherited.glob_opts;
    for cmd in &parsed.commands {
        merge_scope_glob_opts(&mut glob_opts, &cmd.scopes_before);
        if any_secret_input_redir(&cmd.input_redirs, glob_opts) {
            return Some(
                "Policy guard: never print `.env` or `auth.json` secrets to stdout/transcripts.",
            );
        }
        if let Some(first) = cmd.argv.first() {
            if cmd.argv_unexpanded_brace.first().copied().unwrap_or(false) {
                return Some(
                    "Policy guard: unexpanded brace expansion in command position cannot be screened safely.",
                );
            }
            if cmd.after_semi && is_commit_push_or_rm(&cmd.argv, &cmd.argv_unexpanded_brace) {
                return Some(
                    "Policy guard: chain commands with `&&`, never `;`, before `git commit`, `git push`, or `rm`.",
                );
            }
            let bin = basename(first);
            let arg_braces = &cmd.argv_unexpanded_brace[1..];
            if bin == "git"
                && let Some(msg) = check_git_policy(&cmd.argv[1..], arg_braces)
            {
                return Some(msg);
            }
            if matches!(bin, "trap" | "eval") && arg_braces.iter().any(|&b| b) {
                return Some(
                    "Policy guard: unexpanded brace expansion in trap/eval cannot be screened safely.",
                );
            }
            if matches!(bin, "agyw" | "agy" | "antigravity")
                && (arg_braces.iter().any(|&b| b)
                    || cmd.argv[1..]
                        .iter()
                        .any(|t| t == "--agent" || t.starts_with("--agent=")))
            {
                return Some(
                    "Policy guard: never pass `--agent` in Antigravity (4x quota penalty). Use default Agent / built-in subagents.",
                );
            }
            if is_secret_read_cmd(
                bin,
                &cmd.argv[1..],
                &cmd.argv_raw[1..],
                arg_braces,
                &cmd.input_redirs,
                glob_opts,
            ) {
                return Some(
                    "Policy guard: never print `.env` or `auth.json` secrets to stdout/transcripts.",
                );
            }
        }
        glob_opts.merge(cmd.scope_glob_opts);
        if cmd.scope_opaque_exec {
            glob_opts.merge(GlobOpts::ALL);
        }
    }
    None
}

fn check_git_policy(args: &[String], unexpanded_braces: &[bool]) -> Option<&'static str> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if unexpanded_braces.get(i).copied().unwrap_or(false) {
            return Some(
                "Policy guard: unexpanded brace expansion in git command cannot be screened safely.",
            );
        }
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
            if unexpanded_braces.get(i + 1).copied().unwrap_or(false) {
                return Some(
                    "Policy guard: unexpanded brace expansion in git command cannot be screened safely.",
                );
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        let rest = &args[i + 1..];
        let rest_braces = &unexpanded_braces[(i + 1).min(unexpanded_braces.len())..];
        let has_rest_brace = rest_braces.iter().any(|&b| b);
        match a {
            "add"
                if has_rest_brace
                    || rest
                        .iter()
                        .any(|t| matches!(t.as_str(), "-A" | "--all" | "." | "./")) =>
            {
                return Some(
                    "Policy guard: stage files by name (`git add <file>`), never `git add -A`, `--all`, or `.`.",
                );
            }
            "worktree"
                if (has_rest_brace
                    && matches!(rest.first().map(String::as_str), Some("add") | None))
                    || (rest.first().map(String::as_str) == Some("add")
                        && rest.iter().any(|t| t == "-B"))
                    || rest_braces.first().copied().unwrap_or(false) =>
            {
                return Some(
                    "Policy guard: use `git worktree add -b <branch>` (never `-B`, which resets an existing branch).",
                );
            }
            "push"
                if has_rest_brace
                    || rest.iter().any(|t| {
                        matches!(t.as_str(), "-f" | "--force" | "--force-with-lease")
                            || t.starts_with("--force-with-lease=")
                            || (t.starts_with('+') && t.len() > 1)
                    }) =>
            {
                return Some("Policy guard: never force-push or rewrite pushed git history.");
            }
            _ => {}
        }
        break;
    }
    None
}

fn is_commit_push_or_rm(argv: &[String], unexpanded_braces: &[bool]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let bin = basename(first);
    if bin == "rm" {
        return unexpanded_braces[1..].iter().any(|&b| b)
            || argv[1..].iter().any(|a| {
                a == "--recursive"
                    || (a.starts_with('-')
                        && !a.starts_with("--")
                        && (a.contains('r') || a.contains('R')))
            });
    }
    if bin != "git" {
        return false;
    }
    let mut i = 1;
    while i < argv.len() {
        if unexpanded_braces.get(i).copied().unwrap_or(false) {
            return true;
        }
        let t = argv[i].as_str();
        if matches!(t, "-C" | "-c" | "--git-dir" | "--work-tree") {
            if unexpanded_braces.get(i + 1).copied().unwrap_or(false) {
                return true;
            }
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        return matches!(t, "commit" | "push");
    }
    false
}

/// Check if a parsed command invokes a forbidden worker action (`git push`/`merge`,
/// `gh release`/`pr merge`, `deploy.sh`).
pub(crate) fn is_forbidden_worker_cmd(parsed: &ParsedShell) -> bool {
    for cmd in &parsed.commands {
        let Some(first) = cmd.argv.first() else {
            continue;
        };
        if cmd.argv_unexpanded_brace.first().copied().unwrap_or(false) {
            return true;
        }
        let bin = basename(first);
        let arg_braces = &cmd.argv_unexpanded_brace[1..];
        if bin == "deploy.sh" || first.ends_with("/deploy.sh") {
            return true;
        }
        if is_shell_bin(bin)
            && (arg_braces.iter().any(|&b| b)
                || cmd.argv[1..]
                    .iter()
                    .any(|a| basename(a) == "deploy.sh" || a.ends_with("/deploy.sh")))
        {
            return true;
        }
        if bin == "git" && is_git_push_or_merge(&cmd.argv[1..], arg_braces) {
            return true;
        }
        if bin == "gh" {
            if arg_braces.first().copied().unwrap_or(false)
                || arg_braces.get(1).copied().unwrap_or(false)
            {
                return true;
            }
            if let Some(sub) = cmd.argv.get(1).map(String::as_str)
                && (sub == "release"
                    || (sub == "pr" && cmd.argv.get(2).map(String::as_str) == Some("merge")))
            {
                return true;
            }
        }
    }
    false
}

fn is_git_push_or_merge(args: &[String], unexpanded_braces: &[bool]) -> bool {
    let mut i = 0;
    while i < args.len() {
        if unexpanded_braces.get(i).copied().unwrap_or(false) {
            return true;
        }
        let next = args[i].as_str();
        if matches!(next, "-C" | "-c" | "--git-dir" | "--work-tree") {
            if unexpanded_braces.get(i + 1).copied().unwrap_or(false) {
                return true;
            }
            i += 2;
            continue;
        }
        if next.starts_with('-') {
            i += 1;
            continue;
        }
        return matches!(next, "push" | "merge");
    }
    false
}

/// Check if a parsed command uses recursive `grep` or bare `find` without `-maxdepth`/`-printf`/`-prune`.
pub(crate) fn fast_search_violation(parsed: &ParsedShell) -> Option<&'static str> {
    for cmd in &parsed.commands {
        let Some(first) = cmd.argv.first() else {
            continue;
        };
        let bin = basename(first);
        if matches!(bin, "grep" | "egrep" | "fgrep") && has_recursive_grep_flag(&cmd.argv[1..]) {
            return Some(
                "Fast-search guard: use `rg <pattern> <path>` instead of recursive `grep` (skips target/ and node_modules/).",
            );
        }
        if bin == "find" && !has_safe_find_flag(&cmd.argv[1..]) {
            return Some(
                "Fast-search guard: use `fd <pattern> <path>` instead of bare `find` (skips target/ and node_modules/; use `find ... -maxdepth` or `-printf` only when POSIX formatting is required).",
            );
        }
    }
    None
}

fn has_recursive_grep_flag(args: &[String]) -> bool {
    args.iter().any(|arg| {
        arg == "--recursive"
            || arg == "--dereference-recursive"
            || arg.strip_prefix('-').is_some_and(|flags| {
                !arg.starts_with("--") && (flags.contains('r') || flags.contains('R'))
            })
    })
}

fn has_safe_find_flag(args: &[String]) -> bool {
    args.iter()
        .any(|a| matches!(a.as_str(), "-maxdepth" | "-printf" | "-prune"))
}
