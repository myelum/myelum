//! Shell wrapper stripping (`env`, `sudo`, `command`, `timeout`, `exec`, keywords) and
//! inline environment classification.

use crate::hooks::shell_arith::assign_subscript_arith_taints;
pub(crate) use crate::hooks::shell_env::{
    assign_lhs_name, cdpath_env_assign, dangerous_env_assign, git_override_env_assign,
    globignore_env_assign, has_env_ignore_flag, is_cdpath_var_name, is_dangerous_env_name,
    is_env_assign, is_git_override_env_name, is_known_noarg_env_flag, is_path_var_name,
    is_shellopts_assign, is_startup_hook_assign, match_env_flag, path_env_assign,
};
use crate::hooks::shell_opts::GlobOpts;
use crate::hooks::shell_parse::{ShellToken, basename};

pub(crate) struct StrippedPrefixes<'a> {
    pub tokens: &'a [ShellToken],
    pub env_chdirs: Vec<(String, bool)>,
    pub git_env_override: bool,
    pub cdpath_assign: bool,
    pub path_override: bool,
    pub shellopts_inline: bool,
    pub startup_hook_inline: bool,
    pub env_cleared_shellopts: bool,
    pub glob_opts: GlobOpts,
    pub login_argv0: bool,
    pub coproc_var: Option<(String, bool)>,
    pub negated: bool,
    pub ambiguity: Option<&'static str>,
    pub split_scripts: Vec<String>,
}

fn record_amb(slot: &mut Option<&'static str>, reason: &'static str) {
    if slot.is_none() {
        *slot = Some(reason);
    }
}

#[derive(Default)]
struct PrefixState {
    env_chdirs: Vec<(String, bool)>,
    git_env_override: bool,
    cdpath_assign: bool,
    path_override: bool,
    shellopts_inline: bool,
    startup_hook_inline: bool,
    env_cleared_shellopts: bool,
    glob_opts: GlobOpts,
    login_argv0: bool,
    coproc_var: Option<(String, bool)>,
    negated: bool,
    ambiguity: Option<&'static str>,
    split_scripts: Vec<String>,
}

impl PrefixState {
    fn mark_env_cleared(&mut self) {
        self.git_env_override = true;
        self.path_override = true;
        self.env_cleared_shellopts = true;
    }

    fn classify_inline_assign(&mut self, tok: &str, is_dynamic: bool) -> bool {
        let mut matched = false;
        if assign_subscript_arith_taints(tok) {
            self.git_env_override = true;
            self.cdpath_assign = true;
            self.path_override = true;
            self.shellopts_inline = true;
            self.startup_hook_inline = true;
            matched = true;
        }
        if dangerous_env_assign(tok) {
            record_amb(
                &mut self.ambiguity,
                "inline startup/hook environment variable",
            );
            self.shellopts_inline |= is_shellopts_assign(tok);
            self.startup_hook_inline |= is_startup_hook_assign(tok);
            if assign_lhs_name(tok) == Some("BASHOPTS") {
                self.glob_opts = GlobOpts::ALL;
            }
            return true;
        }
        if globignore_env_assign(tok, is_dynamic) {
            self.glob_opts.dotglob = true;
            return true;
        }
        if git_override_env_assign(tok) {
            self.git_env_override = true;
            return true;
        }
        if cdpath_env_assign(tok, is_dynamic) {
            self.cdpath_assign = true;
            return true;
        }
        if path_env_assign(tok) {
            self.path_override = true;
            return true;
        }
        matched
    }
}

pub(crate) fn strip_prefixes(tokens: &[ShellToken]) -> StrippedPrefixes<'_> {
    let mut i = 0;
    let mut st = PrefixState::default();
    while i < tokens.len() {
        let tok = tokens[i].text.as_str();
        if st.classify_inline_assign(tok, tokens[i].dynamic) {
            i += 1;
            continue;
        }
        if !tokens[i].quoted_or_escaped && !tokens[i].dynamic && tok == "!" {
            st.negated = !st.negated;
            i += 1;
            continue;
        }
        if is_env_assign(tok) {
            i += 1;
            continue;
        }
        match basename(tok) {
            "noglob" | "nocorrect" => i += 1,
            "nohup" | "builtin" => i = skip_opt_sep(tokens, i + 1),
            "time" => i = skip_time_wrapper(tokens, i + 1),
            "coproc" => i = skip_coproc_wrapper(tokens, i + 1, &mut st),
            "exec" => i = skip_exec_wrapper(tokens, i + 1, &mut st),
            "command" => i = skip_command_wrapper(tokens, i + 1, &mut st),
            "env" => i = skip_env_wrapper(tokens, i + 1, &mut st),
            "sudo" => {
                st.path_override = true;
                i = skip_flag_wrapper(
                    tokens,
                    i + 1,
                    &["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T"],
                    true,
                    &mut st,
                );
            }
            "nice" => {
                i += 1;
                if tokens.get(i).is_some_and(|t| t.text == "-n") {
                    i += 2;
                } else if tokens.get(i).is_some_and(|t| t.text.starts_with('-')) {
                    i += 1;
                }
            }
            "timeout" => i = skip_timeout_wrapper(tokens, i + 1),
            _ => break,
        }
    }
    StrippedPrefixes {
        tokens: &tokens[i.min(tokens.len())..],
        env_chdirs: st.env_chdirs,
        git_env_override: st.git_env_override,
        cdpath_assign: st.cdpath_assign,
        path_override: st.path_override,
        shellopts_inline: st.shellopts_inline,
        startup_hook_inline: st.startup_hook_inline,
        env_cleared_shellopts: st.env_cleared_shellopts,
        glob_opts: st.glob_opts,
        login_argv0: st.login_argv0,
        coproc_var: st.coproc_var,
        negated: st.negated,
        ambiguity: st.ambiguity,
        split_scripts: st.split_scripts,
    }
}

fn skip_opt_sep(tokens: &[ShellToken], i: usize) -> usize {
    if tokens.get(i).is_some_and(|t| t.text == "--" && !t.dynamic) {
        i + 1
    } else {
        i
    }
}

fn skip_time_wrapper(tokens: &[ShellToken], mut i: usize) -> usize {
    while let Some(tok) = tokens.get(i) {
        if tok.dynamic {
            break;
        }
        if tok.text == "--" {
            return i + 1;
        }
        if tok.text == "-p" {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn skip_command_wrapper(tokens: &[ShellToken], mut i: usize, st: &mut PrefixState) -> usize {
    let mut query_only = false;
    let mut has_dyn = false;
    while i < tokens.len() {
        let t = tokens[i].text.as_str();
        if t == "--" && !tokens[i].dynamic {
            i += 1;
            break;
        }
        if !t.starts_with('-') || t == "-" {
            break;
        }
        if tokens[i].dynamic {
            st.path_override = true;
            has_dyn = true;
        } else if !t.starts_with("--") {
            let bytes = &t.as_bytes()[1..];
            st.path_override |= bytes.contains(&b'p');
            query_only |= bytes.contains(&b'v') || bytes.contains(&b'V');
        }
        i += 1;
    }
    if query_only && !has_dyn {
        st.path_override = false;
        tokens.len()
    } else {
        i
    }
}

fn skip_flag_wrapper(
    tokens: &[ShellToken],
    mut i: usize,
    value_flags: &[&str],
    allow_env: bool,
    st: &mut PrefixState,
) -> usize {
    while i < tokens.len() {
        let t = tokens[i].text.as_str();
        if t == "--" {
            return i + 1;
        }
        if value_flags.contains(&t) {
            i += 2;
        } else if (allow_env
            && (st.classify_inline_assign(t, tokens[i].dynamic) || is_env_assign(t)))
            || t.starts_with('-')
        {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn apply_env_flag(flag: u8, val: Option<(&str, bool)>, st: &mut PrefixState) {
    match flag {
        b'S' => {
            record_amb(
                &mut st.ambiguity,
                "env -S / --split-string unsupported in static shell analysis",
            );
            if let Some((s, _)) = val {
                st.split_scripts.push(s.to_owned());
            }
        }
        b'F' => record_amb(
            &mut st.ambiguity,
            "env --env0-from unsupported in static shell analysis",
        ),
        b'C' => {
            if let Some((d, dyn_val)) = val {
                st.env_chdirs.push((d.to_owned(), dyn_val));
            }
        }
        b'P' => st.path_override = true,
        b'a' if val.is_some_and(|(v, d)| d || v.starts_with('-')) => st.login_argv0 = true,
        b'u' => {
            let Some((v, dyn_val)) = val else {
                return;
            };
            if is_dangerous_env_name(v) {
                record_amb(
                    &mut st.ambiguity,
                    "env -u modifies startup/hook environment variable",
                );
                st.env_cleared_shellopts |= v == "SHELLOPTS";
            }
            if dyn_val || is_git_override_env_name(v) {
                st.git_env_override = true;
            }
            if dyn_val || is_path_var_name(v) {
                st.path_override = true;
            }
        }
        _ => {}
    }
}

fn skip_env_wrapper(tokens: &[ShellToken], mut i: usize, st: &mut PrefixState) -> usize {
    while i < tokens.len() {
        let t = tokens[i].text.as_str();
        if t == "--" {
            return i + 1;
        }
        if let Some((flag, inline_arg)) = match_env_flag(t) {
            if has_env_ignore_flag(t) {
                st.mark_env_cleared();
            }
            let (val, next_i) = if !inline_arg.is_empty() || t.contains('=') {
                (
                    (!inline_arg.is_empty()).then_some((inline_arg, tokens[i].dynamic)),
                    i + 1,
                )
            } else if let Some(tok) = tokens.get(i + 1) {
                (Some((tok.text.as_str(), tok.dynamic)), i + 2)
            } else {
                (None, i + 1)
            };
            apply_env_flag(flag, val, st);
            i = next_i;
        } else if st.classify_inline_assign(t, tokens[i].dynamic) {
            i += 1;
        } else if is_known_noarg_env_flag(t) || is_env_assign(t) {
            if has_env_ignore_flag(t) {
                st.mark_env_cleared();
            }
            i += 1;
        } else if t.starts_with('-') {
            record_amb(
                &mut st.ambiguity,
                "unrecognized env option unsupported in static shell analysis",
            );
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn skip_timeout_wrapper(tokens: &[ShellToken], mut i: usize) -> usize {
    while i < tokens.len() {
        let t = tokens[i].text.as_str();
        if matches!(t, "-k" | "--kill-after" | "-s" | "--signal") {
            i += 2;
        } else if t.starts_with('-') {
            i += 1;
        } else {
            return i + 1;
        }
    }
    i
}

fn skip_coproc_wrapper(tokens: &[ShellToken], i: usize, st: &mut PrefixState) -> usize {
    record_amb(
        &mut st.ambiguity,
        "coproc coprocess unsupported in static shell analysis",
    );
    let Some(cand) = tokens.get(i) else {
        return i;
    };
    let next_is_compound = match tokens.get(i + 1) {
        None => true,
        Some(n) => {
            !n.quoted_or_escaped
                && matches!(
                    n.text.as_str(),
                    "{" | "if" | "while" | "until" | "for" | "select" | "case" | "[[" | "(("
                )
        }
    };
    if next_is_compound {
        st.coproc_var = Some((cand.text.clone(), cand.dynamic));
        return i + 1;
    }
    i
}

fn exec_a_is_login(tokens: &[ShellToken], i: usize, pos: usize, bytes_len: usize) -> (bool, usize) {
    if pos + 1 == bytes_len {
        let is_login = tokens
            .get(i + 1)
            .is_some_and(|arg0| arg0.dynamic || arg0.text.starts_with('-'));
        (is_login, i + 2)
    } else {
        let is_login = tokens[i].dynamic || tokens[i].text[pos + 2..].starts_with('-');
        (is_login, i + 1)
    }
}

fn skip_exec_wrapper(tokens: &[ShellToken], mut i: usize, st: &mut PrefixState) -> usize {
    while i < tokens.len() {
        let t = tokens[i].text.as_str();
        if t == "--" {
            return i + 1;
        }
        if t == "-a" {
            if tokens
                .get(i + 1)
                .is_some_and(|arg0| arg0.dynamic || arg0.text.starts_with('-'))
            {
                st.login_argv0 = true;
            }
            i += 2;
        } else if t.starts_with('-') && !t.starts_with("--") && t.len() > 1 {
            let bytes = &t.as_bytes()[1..];
            if bytes.contains(&b'c') {
                st.mark_env_cleared();
            }
            st.login_argv0 |= bytes.contains(&b'l');
            if let Some(pos) = bytes.iter().position(|&b| b == b'a') {
                let (is_login, next_i) = exec_a_is_login(tokens, i, pos, bytes.len());
                st.login_argv0 |= is_login;
                i = next_i;
            } else {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

pub(crate) fn is_posix_special_builtin(head: &str) -> bool {
    matches!(
        head,
        ":" | "export"
            | "readonly"
            | "set"
            | "unset"
            | "shift"
            | "times"
            | "trap"
            | "return"
            | "break"
            | "continue"
            | "exec"
    )
}
