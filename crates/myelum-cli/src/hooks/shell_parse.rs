//! O(N) recursive bash/POSIX shell parser (depth <= 3) with unconditional fail-closed
//! ambiguity classification, redirection handling, and compound scope annotation.

use std::ffi::OsString;

use crate::hooks::shell_builtins::{ScopeEnvEffects, compute_scope_env_effects, record_var_effect};
pub(crate) use crate::hooks::shell_c::{
    extract_shell_c, is_bash_like_shell, is_shell_bin, shell_has_rcfile_flag,
};
use crate::hooks::shell_commits::{
    assign_lhs_name, is_dangerous_env_name, is_posix_special_builtin, strip_prefixes,
};
pub(crate) use crate::hooks::shell_env::InheritedShellEnv;
use crate::hooks::shell_env::{InlineShellSpec, ParamEnvTaint, inspect_inherited_env};
use crate::hooks::shell_lex::lex_segments;
pub(crate) use crate::hooks::shell_opts::{
    CdModeSet, GlobOpts, parse_glob_opt_builtin, parse_shell_opt_builtin,
};
use crate::hooks::shell_scope::{ListOp, ScopeOp, annotate_compound_scopes};

pub(crate) const MAX_PARSE_DEPTH: u8 = 3;

#[derive(Debug, Clone)]
pub(crate) struct ShellToken {
    pub text: String,
    pub raw: String,
    pub dynamic: bool,
    pub unquoted_dynamic: bool,
    pub quoted_or_escaped: bool,
    pub unexpanded_brace: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InputRedir {
    pub path: String,
    pub raw: String,
    pub unexpanded_brace: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SimpleCommand {
    pub after_semi: bool,
    pub op_before: ListOp,
    pub negated: bool,
    pub argv: Vec<String>,
    pub argv_raw: Vec<String>,
    pub argv_dynamic: Vec<bool>,
    pub argv_unquoted_dynamic: Vec<bool>,
    pub argv_quoted: Vec<bool>,
    pub argv_unexpanded_brace: Vec<bool>,
    pub input_redirs: Vec<InputRedir>,
    pub env_chdirs: Vec<(String, bool)>,
    pub git_env_override: bool,
    pub cdpath_assign: bool,
    pub path_override: bool,
    pub shellopts_inline: bool,
    pub startup_hook_inline: bool,
    pub env_cleared_shellopts: bool,
    pub scope_git_env_override: bool,
    pub scope_cdpath_assign: bool,
    pub scope_path_override: bool,
    pub scope_shellopts_exported: bool,
    pub scope_startup_env_hook: bool,
    pub scope_opaque_exec: bool,
    pub scope_glob_opts: GlobOpts,
    pub scope_physical_cd: Option<CdModeSet>,
    pub scopes_before: Vec<ScopeOp>,
}

pub(crate) struct RawSegment {
    pub after_semi: bool,
    pub op_before: ListOp,
    pub op_after: ListOp,
    pub paren_opens_before: u16,
    pub paren_closes_after: u16,
    pub negated: bool,
    pub scopes_before: Vec<ScopeOp>,
    pub scopes_after: Vec<ScopeOp>,
    pub tokens: Vec<ShellToken>,
    pub input_redirs: Vec<InputRedir>,
    pub cmd_subs: Vec<String>,
    pub param_env: ParamEnvTaint,
    pub opaque_scope: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ParsedShell {
    pub commands: Vec<SimpleCommand>,
    pub ambiguity: Option<&'static str>,
    pub inherited: InheritedShellEnv,
    pending_scopes: Vec<ScopeOp>,
}

impl ParsedShell {
    fn mark_ambiguous(&mut self, reason: &'static str) {
        if self.ambiguity.is_none() {
            self.ambiguity = Some(reason);
        }
    }
}

/// Parse a shell command string using the live process environment for ambiguity & Git env checks.
pub(crate) fn parse_shell_command(cmd: &str) -> ParsedShell {
    parse_shell_command_with_env(cmd, std::env::vars_os())
}

/// Testable shell parser accepting an explicit environment iterator.
pub(crate) fn parse_shell_command_with_env<I>(cmd: &str, env_vars: I) -> ParsedShell
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut out = ParsedShell::default();
    let (amb, inh) = inspect_inherited_env(env_vars);
    if let Some(reason) = amb {
        out.mark_ambiguous(reason);
    }
    out.inherited = inh;
    parse_inner(cmd, 0, &mut out);
    out
}

pub(crate) fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn parse_inner(cmd: &str, depth: u8, out: &mut ParsedShell) {
    if depth > MAX_PARSE_DEPTH {
        out.mark_ambiguous("shell nesting depth exceeds 3");
        return;
    }
    let mut segs: Vec<RawSegment> = Vec::new();
    if let Some(reason) = lex_segments(cmd, depth, &mut segs) {
        out.mark_ambiguous(reason);
    }
    if let Some(reason) = annotate_compound_scopes(&mut segs) {
        out.mark_ambiguous(reason);
    }
    for mut seg in segs {
        out.pending_scopes
            .extend(std::mem::take(&mut seg.scopes_before));
        let cmd_subs = std::mem::take(&mut seg.cmd_subs);
        let scopes_after = std::mem::take(&mut seg.scopes_after);
        analyze_segment(seg, depth, out);
        for sub in cmd_subs {
            out.pending_scopes.push(ScopeOp::EnterSubshell(None));
            parse_inner(&sub, depth + 1, out);
            out.pending_scopes.push(ScopeOp::ExitSubshell);
        }
        out.pending_scopes.extend(scopes_after);
    }
}

fn check_command_ambiguity(head: &str, stripped: &[ShellToken], out: &mut ParsedShell) {
    if stripped[0].dynamic {
        out.mark_ambiguous("dynamic command-position variable");
    }
    if matches!(head, "eval" | "source" | "." | "alias" | "function") {
        out.mark_ambiguous("dynamic shell builtin (eval/source/alias/function)");
    }
    if matches!(head, "export" | "declare" | "typeset")
        && stripped[1..].iter().any(|t| {
            let name = assign_lhs_name(&t.text).unwrap_or(t.text.as_str());
            !t.text.starts_with('-') && is_dangerous_env_name(name)
        })
    {
        out.mark_ambiguous("inline startup/hook environment variable");
    }
}

fn extract_inline_shell(
    head: &str,
    argv: &[String],
    argv_dynamic: &[bool],
    login_argv0: bool,
    out: &mut ParsedShell,
) -> Option<(String, ScopeOp)> {
    if !is_shell_bin(head) {
        return None;
    }
    let refs: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
    if shell_has_rcfile_flag(&refs) {
        out.mark_ambiguous("shell --rcfile/--init-file startup script");
    }
    extract_shell_c(head, &refs, Some(&argv_dynamic[1..]), login_argv0).map(|inv| {
        if inv.expand_aliases {
            out.mark_ambiguous("bash -O expand_aliases");
        }
        (
            inv.script.to_owned(),
            ScopeOp::EnterInlineShell(InlineShellSpec {
                allexport: inv.allexport,
                physical_cd: inv.physical_cd,
                dynamic_opts: inv.dynamic_opts,
                is_bash_like: is_bash_like_shell(head),
                loads_startup_profile: inv.loads_startup_profile,
                glob_opts: inv.glob_opts,
            }),
        )
    })
}

fn analyze_segment(seg: RawSegment, depth: u8, out: &mut ParsedShell) {
    let res = strip_prefixes(&seg.tokens);
    if let Some(reason) = res.ambiguity {
        out.mark_ambiguous(reason);
    }
    for script in &res.split_scripts {
        out.pending_scopes.push(ScopeOp::EnterSubshell(None));
        parse_inner(script, depth + 1, out);
        out.pending_scopes.push(ScopeOp::ExitSubshell);
    }
    let stripped = res.tokens;
    let Some(first) = stripped.first() else {
        push_assign_only_segment(&seg, &res, out);
        return;
    };
    let head = basename(&first.text);
    check_command_ambiguity(head, stripped, out);

    let argv: Vec<String> = stripped.iter().map(|t| t.text.clone()).collect();
    let argv_raw: Vec<String> = stripped.iter().map(|t| t.raw.clone()).collect();
    let argv_dynamic: Vec<bool> = stripped.iter().map(|t| t.dynamic).collect();
    let argv_unquoted_dynamic: Vec<bool> = stripped.iter().map(|t| t.unquoted_dynamic).collect();
    let argv_quoted: Vec<bool> = stripped.iter().map(|t| t.quoted_or_escaped).collect();
    let argv_unexpanded_brace: Vec<bool> = stripped.iter().map(|t| t.unexpanded_brace).collect();
    let inline_shell = extract_inline_shell(head, &argv, &argv_dynamic, res.login_argv0, out);
    let (opt_allexport, scope_physical_cd) =
        parse_shell_opt_builtin(head, &argv[1..], &argv_dynamic[1..]);
    let mut eff = compute_scope_env_effects(head, &argv, &argv_dynamic);
    eff.glob_opts
        .merge(parse_glob_opt_builtin(head, &argv[1..], &argv_dynamic[1..]));
    merge_segment_effects(head, opt_allexport, &seg, &res, &mut eff, out);
    let scopes_before = std::mem::take(&mut out.pending_scopes);
    out.commands.push(SimpleCommand {
        after_semi: seg.after_semi,
        op_before: seg.op_before,
        negated: seg.negated ^ res.negated,
        argv,
        argv_raw,
        argv_dynamic,
        argv_unquoted_dynamic,
        argv_quoted,
        argv_unexpanded_brace,
        input_redirs: seg.input_redirs,
        env_chdirs: res.env_chdirs,
        git_env_override: res.git_env_override,
        cdpath_assign: res.cdpath_assign,
        path_override: res.path_override,
        shellopts_inline: res.shellopts_inline,
        startup_hook_inline: res.startup_hook_inline,
        env_cleared_shellopts: res.env_cleared_shellopts,
        scope_git_env_override: eff.git_ov,
        scope_cdpath_assign: eff.cdpath,
        scope_path_override: eff.path_ov,
        scope_shellopts_exported: eff.shellopts_exported,
        scope_startup_env_hook: eff.startup_env_hook,
        scope_opaque_exec: eff.opaque_exec,
        scope_glob_opts: eff.glob_opts,
        scope_physical_cd,
        scopes_before,
    });
    if let Some((inline, mut enter_op)) = inline_shell {
        if let ScopeOp::EnterInlineShell(ref mut spec) = enter_op {
            spec.glob_opts.merge(res.glob_opts);
        }
        out.pending_scopes.push(enter_op);
        parse_inner(&inline, depth + 1, out);
        out.pending_scopes.push(ScopeOp::ExitSubshell);
    }
    for script in eff.inline_scripts {
        out.pending_scopes
            .push(ScopeOp::EnterInlineShell(InlineShellSpec::OPAQUE));
        parse_inner(&script, depth + 1, out);
        out.pending_scopes.push(ScopeOp::ExitSubshell);
    }
}

fn merge_segment_effects(
    head: &str,
    opt_allexport: bool,
    seg: &RawSegment,
    res: &crate::hooks::shell_commits::StrippedPrefixes<'_>,
    eff: &mut ScopeEnvEffects,
    out: &mut ParsedShell,
) {
    if let Some((ref var, is_dyn)) = res.coproc_var {
        record_var_effect(var, is_dyn, true, eff);
    }
    if let Some(reason) = eff.ambiguity {
        out.mark_ambiguous(reason);
    }
    eff.git_ov |= opt_allexport | seg.param_env.git_ov;
    eff.cdpath |= seg.param_env.cdpath;
    eff.path_ov |= seg.param_env.path_ov;
    eff.shellopts_exported |= seg.param_env.shellopts;
    eff.startup_env_hook |= seg.param_env.startup_hook;
    eff.opaque_exec |= seg.opaque_scope;
    eff.glob_opts.merge(seg.param_env.glob_opts);
    if is_posix_special_builtin(head) {
        eff.git_ov |= res.git_env_override;
        eff.cdpath |= res.cdpath_assign;
        eff.path_ov |= res.path_override;
        eff.shellopts_exported |= res.shellopts_inline;
        eff.startup_env_hook |= res.startup_hook_inline;
        eff.glob_opts.merge(res.glob_opts);
    }
}

fn push_assign_only_segment(
    seg: &RawSegment,
    res: &crate::hooks::shell_commits::StrippedPrefixes<'_>,
    out: &mut ParsedShell,
) {
    let mut glob_opts = res.glob_opts;
    glob_opts.merge(seg.param_env.glob_opts);
    let mut eff = ScopeEnvEffects {
        git_ov: res.git_env_override || seg.param_env.git_ov,
        cdpath: res.cdpath_assign || seg.param_env.cdpath,
        path_ov: res.path_override || seg.param_env.path_ov,
        shellopts_exported: res.shellopts_inline || seg.param_env.shellopts,
        startup_env_hook: res.startup_hook_inline || seg.param_env.startup_hook,
        opaque_exec: seg.opaque_scope,
        glob_opts,
        ambiguity: None,
        inline_scripts: Vec::new(),
    };
    if let Some((ref var, is_dyn)) = res.coproc_var {
        record_var_effect(var, is_dyn, true, &mut eff);
    }
    if !eff.git_ov
        && !eff.cdpath
        && !eff.path_ov
        && !eff.shellopts_exported
        && !eff.startup_env_hook
        && !eff.opaque_exec
        && !eff.glob_opts.any()
        && seg.input_redirs.is_empty()
    {
        return;
    }
    let scopes_before = std::mem::take(&mut out.pending_scopes);
    out.commands.push(SimpleCommand {
        after_semi: seg.after_semi,
        op_before: seg.op_before,
        negated: seg.negated ^ res.negated,
        argv: Vec::new(),
        argv_raw: Vec::new(),
        argv_dynamic: Vec::new(),
        argv_unquoted_dynamic: Vec::new(),
        argv_quoted: Vec::new(),
        argv_unexpanded_brace: Vec::new(),
        input_redirs: seg.input_redirs.clone(),
        env_chdirs: res.env_chdirs.clone(),
        git_env_override: eff.git_ov,
        cdpath_assign: eff.cdpath,
        path_override: eff.path_ov,
        shellopts_inline: res.shellopts_inline,
        startup_hook_inline: res.startup_hook_inline,
        env_cleared_shellopts: res.env_cleared_shellopts,
        scope_git_env_override: eff.git_ov,
        scope_cdpath_assign: eff.cdpath,
        scope_path_override: eff.path_ov,
        scope_shellopts_exported: eff.shellopts_exported,
        scope_startup_env_hook: eff.startup_env_hook,
        scope_opaque_exec: eff.opaque_exec,
        scope_glob_opts: eff.glob_opts,
        scope_physical_cd: None,
        scopes_before,
    });
}
