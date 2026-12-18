//! Builtin variable-mutation, nameref, `trap`, `eval`, and opaque-execution effects
//! for `hooks::shell_parse`.

use crate::hooks::shell_arith::{
    cond_arith_taints, inspect_arith_expr_with, var_subscript_arith_taints,
};
use crate::hooks::shell_env::{
    is_cdpath_var_name, is_git_override_env_name, is_globignore_var_name, is_path_var_name,
    is_startup_hook_var_name, is_valid_static_var_name, split_assign_lhs,
};
use crate::hooks::shell_opts::GlobOpts;

#[derive(Default)]
pub(crate) struct ScopeEnvEffects {
    pub git_ov: bool,
    pub cdpath: bool,
    pub path_ov: bool,
    pub shellopts_exported: bool,
    pub startup_env_hook: bool,
    pub opaque_exec: bool,
    pub glob_opts: GlobOpts,
    pub ambiguity: Option<&'static str>,
    pub inline_scripts: Vec<String>,
}

impl ScopeEnvEffects {
    fn taint_all_vars(&mut self, allow_non_unset: bool) {
        self.git_ov = true;
        self.path_ov = true;
        self.cdpath |= allow_non_unset;
        self.shellopts_exported |= allow_non_unset;
        self.startup_env_hook |= allow_non_unset;
        if allow_non_unset {
            self.glob_opts = GlobOpts::ALL;
        }
    }

    fn mark_opaque(&mut self) {
        self.taint_all_vars(true);
        self.opaque_exec = true;
    }
}

fn flag_at(flags: &[bool], i: usize) -> bool {
    flags.get(i).copied().unwrap_or(false)
}

pub(crate) fn compute_scope_env_effects(
    head: &str,
    argv: &[String],
    dyn_flags: &[bool],
) -> ScopeEnvEffects {
    let mut eff = ScopeEnvEffects::default();
    let (args, flags) = (&argv[1..], &dyn_flags[1..]);
    match head {
        "eval" => inspect_eval_effects(args, flags, &mut eff),
        "trap" => inspect_trap_effects(args, flags, &mut eff),
        "source" | "." | "alias" | "function" => eff.mark_opaque(),
        "shopt" if shopt_enables_expand_aliases(args, flags) => {
            eff.mark_opaque();
            eff.ambiguity = Some("shopt -s expand_aliases");
        }
        "[[" | "[" | "test" if cond_arith_taints(head == "[[", args, flags) => {
            eff.taint_all_vars(true);
        }
        "export" | "unset" | "declare" | "typeset" | "local" | "readonly" => {
            inspect_declare_effects(head, args, flags, &mut eff);
        }
        "read" => inspect_read_effects(args, flags, &mut eff),
        "mapfile" | "readarray" => inspect_mapfile_effects(args, flags, &mut eff),
        "getopts" => inspect_getopts_effects(args, flags, &mut eff),
        "vared" => inspect_vared_effects(args, flags, &mut eff),
        "printf" => {
            if let Some((var, is_dyn)) = find_printf_v_var(args, flags) {
                record_var_effect(var, is_dyn, true, &mut eff);
            }
        }
        "let" => inspect_let_effects(args, flags, &mut eff),
        "hash" => {
            for (i, arg) in args.iter().enumerate() {
                let is_dyn = flag_at(flags, i);
                if !is_dyn && arg == "--" {
                    break;
                }
                if is_dyn || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('p')) {
                    eff.path_ov = true;
                }
            }
        }
        _ => {}
    }
    eff
}

fn inspect_eval_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    eff.mark_opaque();
    let start = usize::from(args.first().is_some_and(|a| a == "--") && !flag_at(flags, 0));
    let joined = args[start..].join(" ");
    if !joined.trim().is_empty() {
        eff.inline_scripts.push(joined);
    }
}

fn inspect_trap_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    let mut i = 0usize;
    let mut display_only = false;
    while i < args.len() {
        let a = args[i].as_str();
        let is_dyn = flag_at(flags, i);
        if a == "--" {
            if is_dyn {
                eff.ambiguity = Some("dynamic trap option");
                eff.mark_opaque();
            }
            i += 1;
            break;
        }
        if a == "-" || !a.starts_with('-') {
            break;
        }
        if is_dyn || a.starts_with("--") {
            eff.ambiguity = Some("dynamic or unrecognized trap option");
            eff.mark_opaque();
            return;
        }
        if a.as_bytes()[1..]
            .iter()
            .all(|&b| matches!(b, b'l' | b'p' | b'P'))
        {
            display_only = true;
            i += 1;
            continue;
        }
        eff.ambiguity = Some("unrecognized trap option");
        eff.mark_opaque();
        return;
    }
    if display_only || i >= args.len() {
        return;
    }
    let pos_count = args.len() - i;
    let action = args[i].as_str();
    let action_dyn = flag_at(flags, i);
    if pos_count == 1 {
        if action_dyn {
            eff.ambiguity = Some("dynamic trap handler");
            eff.mark_opaque();
            if !action.trim().is_empty() {
                eff.inline_scripts.push(action.to_owned());
            }
        }
        return;
    }
    let benign_reset = !action_dyn
        && (action.is_empty() || action == "-" || action.bytes().all(|b| b.is_ascii_digit()));
    if benign_reset {
        return;
    }
    eff.mark_opaque();
    if action_dyn {
        eff.ambiguity = Some("dynamic trap handler");
    }
    if !action.trim().is_empty() {
        eff.inline_scripts.push(action.to_owned());
    }
}

fn apply_declare_flag(
    head: &str,
    arg: &str,
    is_dyn: bool,
    has_fx: &mut (bool, bool),
    eff: &mut ScopeEnvEffects,
) {
    if is_dyn {
        eff.mark_opaque();
        return;
    }
    if arg.starts_with("--") {
        return;
    }
    let bytes = &arg.as_bytes()[1..];
    if matches!(head, "declare" | "typeset" | "local")
        && (bytes.contains(&b'n') || bytes.contains(&b'T') || bytes.contains(&b'i'))
    {
        eff.mark_opaque();
    }
    if head == "export" && bytes.contains(&b'f') {
        eff.mark_opaque();
        eff.ambiguity = Some("export -f exports shell function");
    }
    if matches!(head, "declare" | "typeset") {
        has_fx.0 |= bytes.contains(&b'f');
        has_fx.1 |= bytes.contains(&b'x');
        if has_fx.0 && has_fx.1 {
            eff.mark_opaque();
            eff.ambiguity = Some("declare/typeset -fx exports shell function");
        }
    }
}

fn inspect_declare_effects(head: &str, args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    let allow_non_unset = head != "unset";
    let is_decl = matches!(head, "declare" | "typeset" | "local");
    let mut after_sep = false;
    let mut has_fx = (false, false);
    for (i, arg) in args.iter().enumerate() {
        let is_dyn = flag_at(flags, i);
        if !after_sep && !is_dyn && arg == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && arg.starts_with('-') {
            apply_declare_flag(head, arg, is_dyn, &mut has_fx, eff);
            continue;
        }
        if is_decl && is_dyn && !arg.contains('=') {
            eff.mark_opaque();
        }
        record_var_effect(arg, is_dyn, allow_non_unset, eff);
    }
}

pub(crate) fn record_var_effect(
    arg: &str,
    is_dyn: bool,
    allow_non_unset: bool,
    eff: &mut ScopeEnvEffects,
) {
    let (raw_name, non_empty) = match split_assign_lhs(arg) {
        Some((lhs, val)) => (lhs, !val.is_empty() || is_dyn),
        None => (arg, true),
    };
    let name = raw_name.split('[').next().unwrap_or(raw_name);
    if var_subscript_arith_taints(raw_name) {
        eff.taint_all_vars(true);
    }
    if is_git_override_env_name(name) {
        eff.git_ov = true;
    } else if allow_non_unset && is_cdpath_var_name(name) && non_empty {
        eff.cdpath = true;
    } else if is_path_var_name(name) {
        eff.path_ov = true;
    } else if allow_non_unset && name == "SHELLOPTS" {
        eff.shellopts_exported = true;
    } else if allow_non_unset && is_startup_hook_var_name(name) && non_empty {
        eff.startup_env_hook = true;
    } else if allow_non_unset && is_globignore_var_name(name) && non_empty {
        eff.glob_opts.dotglob = true;
    } else if allow_non_unset && name == "BASHOPTS" {
        eff.glob_opts = GlobOpts::ALL;
    } else if is_dyn && (!arg.contains('=') || !is_valid_static_var_name(name)) {
        eff.taint_all_vars(allow_non_unset);
    }
}

fn shopt_enables_expand_aliases(args: &[String], flags: &[bool]) -> bool {
    let (mut has_s, mut has_dyn_flag, mut has_ea, mut has_dyn_opt, mut after_sep) =
        (false, false, false, false, false);
    for (i, a) in args.iter().enumerate() {
        let is_dyn = flag_at(flags, i);
        if !after_sep && !is_dyn && a == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && a.starts_with('-') {
            has_dyn_flag |= is_dyn;
            has_s |= !is_dyn && !a.starts_with("--") && a.as_bytes()[1..].contains(&b's');
            continue;
        }
        has_dyn_opt |= is_dyn;
        has_ea |= !is_dyn && a == "expand_aliases";
    }
    (has_s || has_dyn_flag) && (has_ea || has_dyn_opt)
}

fn inspect_let_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    for (i, arg) in args.iter().enumerate() {
        if flag_at(flags, i)
            || inspect_arith_expr_with(arg, |name| record_var_effect(name, false, true, eff))
        {
            eff.taint_all_vars(true);
        }
    }
}

fn inspect_read_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    let (mut i, mut after_sep) = (0, false);
    while i < args.len() {
        let a = args[i].as_str();
        let is_dyn = flag_at(flags, i);
        if !after_sep && !is_dyn && a == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && a.starts_with('-') && a.len() > 1 {
            if is_dyn {
                eff.taint_all_vars(true);
                i += 1;
                continue;
            }
            i = step_read_short_opt(args, flags, i, eff);
            continue;
        }
        record_var_effect(a, is_dyn, true, eff);
        i += 1;
    }
}

fn step_read_short_opt(
    args: &[String],
    flags: &[bool],
    i: usize,
    eff: &mut ScopeEnvEffects,
) -> usize {
    let a = args[i].as_str();
    let bytes = &a.as_bytes()[1..];
    for (pos, &b) in bytes.iter().enumerate() {
        if !matches!(b, b'a' | b'd' | b'i' | b'n' | b'N' | b'p' | b't' | b'u') {
            continue;
        }
        let rest = &a[pos + 2..];
        if b == b'a' {
            if !rest.is_empty() {
                record_var_effect(rest, flag_at(flags, i), true, eff);
            } else if let Some(var) = args.get(i + 1) {
                record_var_effect(var, flag_at(flags, i + 1), true, eff);
            }
        }
        return i + if rest.is_empty() { 2 } else { 1 };
    }
    i + 1
}

fn inspect_mapfile_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    let (mut i, mut after_sep) = (0, false);
    while i < args.len() {
        let a = args[i].as_str();
        let is_dyn = flag_at(flags, i);
        if !after_sep && !is_dyn && a == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && a.starts_with('-') && a.len() > 1 {
            if is_dyn || a.starts_with("--") {
                eff.taint_all_vars(true);
                return;
            }
            match step_mapfile_short_opt(a, i, eff) {
                Some(next) => i = next,
                None => return,
            }
            continue;
        }
        record_var_effect(a, is_dyn, true, eff);
        return;
    }
}

fn step_mapfile_short_opt(a: &str, i: usize, eff: &mut ScopeEnvEffects) -> Option<usize> {
    let bytes = &a.as_bytes()[1..];
    for (pos, &b) in bytes.iter().enumerate() {
        match b {
            b't' => {}
            b'C' => {
                eff.ambiguity = Some("mapfile/readarray -C callback executes shell command");
                eff.mark_opaque();
                return None;
            }
            b'd' | b'n' | b'O' | b's' | b'u' | b'c' => {
                return Some(i + if pos + 1 == bytes.len() { 2 } else { 1 });
            }
            _ => {
                eff.taint_all_vars(true);
                return None;
            }
        }
    }
    Some(i + 1)
}

fn inspect_getopts_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    let start = usize::from(args.first().is_some_and(|a| a == "--") && !flag_at(flags, 0));
    if flag_at(flags, start) {
        eff.taint_all_vars(true);
    }
    if let Some(var) = args.get(start + 1) {
        record_var_effect(var, flag_at(flags, start + 1), true, eff);
    }
}

fn inspect_vared_effects(args: &[String], flags: &[bool], eff: &mut ScopeEnvEffects) {
    let (mut i, mut after_sep) = (0, false);
    while i < args.len() {
        let a = args[i].as_str();
        let is_dyn = flag_at(flags, i);
        if !after_sep && !is_dyn && a == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep && a.starts_with('-') && a.len() > 1 {
            if is_dyn {
                eff.taint_all_vars(true);
                return;
            }
            let takes_val = matches!(a, "-p" | "-r" | "-M" | "-m" | "-i" | "-f" | "-t");
            i += if takes_val { 2 } else { 1 };
            continue;
        }
        record_var_effect(a, is_dyn, true, eff);
        i += 1;
    }
}

fn find_printf_v_var<'a>(args: &'a [String], flags: &[bool]) -> Option<(&'a str, bool)> {
    for (i, a) in args.iter().enumerate() {
        if a == "--" {
            break;
        }
        if a == "-v" {
            return Some((args.get(i + 1)?.as_str(), flag_at(flags, i + 1)));
        }
        if let Some(rest) = a.strip_prefix("-v") {
            return Some((rest, flag_at(flags, i)));
        }
        if !a.starts_with('-') {
            break;
        }
    }
    None
}
