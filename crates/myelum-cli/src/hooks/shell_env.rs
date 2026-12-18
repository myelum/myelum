//! Shell environment variable classification, inherited process-env inspection, and
//! scope/inline-shell environment flag transitions for `hooks::shell_*`.

use std::ffi::OsString;

use crate::hooks::shell_opts::{CdModeSet, GlobOpts};

pub(crate) fn is_cdpath_var_name(name: &str) -> bool {
    matches!(name, "CDPATH" | "cdpath")
}

pub(crate) fn is_globignore_var_name(name: &str) -> bool {
    name == "GLOBIGNORE"
}

pub(crate) fn globignore_env_assign(tok: &str, is_dynamic: bool) -> bool {
    let Some((_, val)) = tok.split_once('=') else {
        return false;
    };
    assign_lhs_name(tok).is_some_and(is_globignore_var_name) && (!val.is_empty() || is_dynamic)
}

pub(crate) fn is_path_var_name(name: &str) -> bool {
    matches!(name, "PATH" | "path")
}

pub(crate) fn split_assign_lhs(tok: &str) -> Option<(&str, &str)> {
    let bytes = tok.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == 0 || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    if bytes.get(i) == Some(&b'[') {
        let (mut depth, mut brace_depth) = (1usize, 0usize);
        i += 1;
        while i < bytes.len() && depth > 0 {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() => i += 1,
                b'{' => brace_depth += 1,
                b'}' if brace_depth > 0 => brace_depth -= 1,
                b'[' if brace_depth == 0 => depth += 1,
                b']' if brace_depth == 0 => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        if depth != 0 {
            return None;
        }
    }
    let lhs_end = i;
    if bytes.get(i) == Some(&b'+') {
        i += 1;
    }
    if bytes.get(i) != Some(&b'=') {
        return None;
    }
    Some((&tok[..lhs_end], &tok[i + 1..]))
}

pub(crate) fn assign_lhs_name(tok: &str) -> Option<&str> {
    let (lhs, _) = tok.split_once('=')?;
    let base = lhs.strip_suffix('+').unwrap_or(lhs);
    let name = base.split('[').next().unwrap_or(base);
    (!name.is_empty()).then_some(name)
}

pub(crate) fn is_valid_static_var_name(name: &str) -> bool {
    let Some(&b0) = name.as_bytes().first() else {
        return false;
    };
    (b0.is_ascii_alphabetic() || b0 == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn is_env_assign(tok: &str) -> bool {
    assign_lhs_name(tok).is_some_and(is_valid_static_var_name)
}

pub(crate) fn is_inherited_git_override_env_name(name: &str) -> bool {
    is_git_override_env_name(name) && !matches!(name, "HOME" | "XDG_CONFIG_HOME" | "PWD")
}

pub(crate) fn is_git_override_env_name(name: &str) -> bool {
    matches!(
        name,
        "HOME"
            | "XDG_CONFIG_HOME"
            | "PWD"
            | "GIT_DIR"
            | "GIT_WORK_TREE"
            | "GIT_INDEX_FILE"
            | "GIT_COMMON_DIR"
            | "GIT_OBJECT_DIRECTORY"
            | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
            | "GIT_NAMESPACE"
            | "GIT_SUPER_PREFIX"
            | "GIT_CEILING_DIRECTORIES"
            | "GIT_DISCOVERY_ACROSS_FILESYSTEM"
            | "GIT_EXEC_PATH"
            | "GIT_CONFIG"
            | "GIT_CONFIG_PARAMETERS"
            | "GIT_CONFIG_COUNT"
            | "GIT_CONFIG_GLOBAL"
            | "GIT_CONFIG_SYSTEM"
            | "GIT_CONFIG_NOSYSTEM"
            | "GIT_ATTR_NOSYSTEM"
            | "GIT_ATTR_SOURCE"
            | "GIT_LITERAL_PATHSPECS"
            | "GIT_GLOB_PATHSPECS"
            | "GIT_NOGLOB_PATHSPECS"
            | "GIT_ICASE_PATHSPECS"
            | "GIT_EXTERNAL_DIFF"
            | "GIT_DIFF_OPTS"
    ) || name.starts_with("GIT_CONFIG_KEY_")
        || name.starts_with("GIT_CONFIG_VALUE_")
}

pub(crate) fn git_override_env_assign(tok: &str) -> bool {
    assign_lhs_name(tok).is_some_and(is_git_override_env_name)
}

pub(crate) fn cdpath_env_assign(tok: &str, is_dynamic: bool) -> bool {
    let Some((_, val)) = tok.split_once('=') else {
        return false;
    };
    assign_lhs_name(tok).is_some_and(is_cdpath_var_name) && (!val.is_empty() || is_dynamic)
}

pub(crate) fn path_env_assign(tok: &str) -> bool {
    assign_lhs_name(tok).is_some_and(is_path_var_name)
}

pub(crate) fn is_shellopts_assign(tok: &str) -> bool {
    assign_lhs_name(tok) == Some("SHELLOPTS")
}

pub(crate) fn is_startup_hook_var_name(name: &str) -> bool {
    matches!(name, "BASH_ENV" | "ENV" | "ZDOTDIR") || name.starts_with("BASH_FUNC_")
}

pub(crate) fn is_startup_hook_assign(tok: &str) -> bool {
    assign_lhs_name(tok).is_some_and(is_startup_hook_var_name)
}

pub(crate) fn is_dangerous_env_name(name: &str) -> bool {
    matches!(
        name,
        "BASH_ENV"
            | "ENV"
            | "PROMPT_COMMAND"
            | "IFS"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "SHELLOPTS"
            | "BASHOPTS"
            | "ZDOTDIR"
    ) || name.starts_with("BASH_FUNC_")
}

pub(crate) fn dangerous_env_assign(tok: &str) -> bool {
    assign_lhs_name(tok).is_some_and(is_dangerous_env_name)
}

pub(crate) fn is_sensitive_argv_env_assign(tok: &str) -> bool {
    dangerous_env_assign(tok)
        || git_override_env_assign(tok)
        || cdpath_env_assign(tok, false)
        || path_env_assign(tok)
        || globignore_env_assign(tok, false)
}

pub(crate) fn is_sensitive_argv_unset_name(name: &str) -> bool {
    is_dangerous_env_name(name) || is_git_override_env_name(name) || is_path_var_name(name)
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ParamEnvTaint {
    pub git_ov: bool,
    pub cdpath: bool,
    pub path_ov: bool,
    pub shellopts: bool,
    pub startup_hook: bool,
    pub glob_opts: GlobOpts,
}

impl ParamEnvTaint {
    pub(crate) fn any(self) -> bool {
        self.git_ov
            || self.cdpath
            || self.path_ov
            || self.shellopts
            || self.startup_hook
            || self.glob_opts.any()
    }

    pub(crate) fn taint_all(&mut self) {
        self.git_ov = true;
        self.cdpath = true;
        self.path_ov = true;
        self.shellopts = true;
        self.startup_hook = true;
        self.glob_opts = GlobOpts::ALL;
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct InheritedShellEnv {
    pub git_env_override: bool,
    pub cdpath: bool,
    pub physical_cd: bool,
    pub shellopts_exported: bool,
    pub startup_env_hook: bool,
    pub glob_opts: GlobOpts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InlineShellSpec {
    pub allexport: bool,
    pub physical_cd: Option<bool>,
    pub dynamic_opts: bool,
    pub is_bash_like: bool,
    pub loads_startup_profile: bool,
    pub glob_opts: GlobOpts,
}

impl InlineShellSpec {
    pub(crate) const OPAQUE: Self = Self {
        allexport: true,
        physical_cd: None,
        dynamic_opts: true,
        is_bash_like: true,
        loads_startup_profile: true,
        glob_opts: GlobOpts::ALL,
    };
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ScopeEnvFlags {
    pub git_override: bool,
    pub cdpath: bool,
    pub path_override: bool,
    pub shellopts_exported: bool,
    pub inherited_phys_shellopts: bool,
    pub startup_env_hook: bool,
}

impl ScopeEnvFlags {
    pub(crate) fn from_inherited(inh: InheritedShellEnv) -> Self {
        Self {
            git_override: inh.git_env_override || inh.startup_env_hook,
            cdpath: inh.cdpath,
            path_override: inh.startup_env_hook,
            shellopts_exported: inh.shellopts_exported,
            inherited_phys_shellopts: inh.physical_cd,
            startup_env_hook: inh.startup_env_hook,
        }
    }

    pub(crate) fn mark_opaque(&mut self) {
        self.git_override = true;
        self.cdpath = true;
        self.path_override = true;
        self.shellopts_exported = true;
        self.startup_env_hook = true;
    }

    pub(crate) fn merge_up(&mut self, child: Self) {
        self.git_override |= child.git_override;
        self.cdpath |= child.cdpath;
        self.path_override |= child.path_override;
        self.shellopts_exported |= child.shellopts_exported;
        self.startup_env_hook |= child.startup_env_hook;
    }

    pub(crate) fn as_last_cmd(self) -> LastCmdEnv {
        LastCmdEnv {
            git_override: self.git_override,
            cdpath: self.cdpath,
            path_override: self.path_override,
            ..LastCmdEnv::default()
        }
    }

    pub(crate) fn for_inline_shell(
        self,
        last: LastCmdEnv,
        parent_phys: bool,
        spec: InlineShellSpec,
    ) -> (Self, CdModeSet, bool) {
        let inline_so = last.shellopts_inline;
        let cleared_so = last.env_cleared_shellopts && !inline_so;
        let child_so_exported = (self.shellopts_exported && !cleared_so) || inline_so;
        let child_inherited_phys = self.inherited_phys_shellopts && !cleared_so;
        let child_startup_hook =
            last.startup_hook_inline || (self.startup_env_hook && !last.env_cleared_shellopts);
        let profile_taint = spec.loads_startup_profile || child_startup_hook;
        let inherited_so_phys = spec.is_bash_like
            && (inline_so || child_inherited_phys || (child_so_exported && parent_phys));
        let child_mode = if spec.dynamic_opts || profile_taint {
            CdModeSet::BOTH
        } else {
            match spec.physical_cd {
                Some(true) => CdModeSet::PHYSICAL,
                Some(false) | None if inherited_so_phys => CdModeSet::BOTH,
                Some(false) | None => CdModeSet::LOGICAL,
            }
        };
        let mut env = Self {
            git_override: last.git_override || spec.allexport || spec.dynamic_opts,
            cdpath: last.cdpath,
            path_override: last.path_override,
            shellopts_exported: child_so_exported,
            inherited_phys_shellopts: child_inherited_phys || inline_so,
            startup_env_hook: child_startup_hook,
        };
        if profile_taint {
            env.mark_opaque();
        }
        (env, child_mode, profile_taint)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct LastCmdEnv {
    pub git_override: bool,
    pub cdpath: bool,
    pub path_override: bool,
    pub shellopts_inline: bool,
    pub startup_hook_inline: bool,
    pub env_cleared_shellopts: bool,
}

pub(crate) fn inspect_inherited_env<I>(vars: I) -> (Option<&'static str>, InheritedShellEnv)
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut amb: Option<&'static str> = None;
    let mut inh = InheritedShellEnv::default();
    for (k, v) in vars {
        let ks = k.to_string_lossy();
        if ks.starts_with("BASH_FUNC_") {
            amb.get_or_insert("inherited BASH_FUNC_* exported function");
            inh.startup_env_hook = true;
        } else if (ks == "BASH_ENV" || ks == "ENV") && !v.is_empty() {
            amb.get_or_insert("inherited BASH_ENV/ENV startup hook");
            inh.startup_env_hook = true;
        } else if ks == "SHELLOPTS" {
            inh.shellopts_exported = true;
            let vs = v.to_string_lossy();
            inh.git_env_override |= vs.split(':').any(|o| o == "allexport");
            inh.physical_cd |= vs.split(':').any(|o| o == "physical");
        } else if ks == "BASHOPTS" {
            let vs = v.to_string_lossy();
            if vs.split(':').any(|o| o == "expand_aliases") {
                amb.get_or_insert("inherited BASHOPTS expand_aliases");
            }
            for o in vs.split(':') {
                inh.glob_opts.apply_named(o, true);
            }
        }
        if is_inherited_git_override_env_name(&ks) {
            inh.git_env_override = true;
        }
        if ks == "CDPATH" && !v.is_empty() {
            inh.cdpath = true;
        }
        if ks == "GLOBIGNORE" && !v.is_empty() {
            inh.glob_opts.dotglob = true;
        }
    }
    if inh.startup_env_hook {
        inh.glob_opts = GlobOpts::ALL;
    }
    (amb, inh)
}

const ENV_LONG_VAL_FLAGS: &[(&str, u8)] = &[
    ("--chdir", b'C'),
    ("--split-string", b'S'),
    ("--unset", b'u'),
    ("--argv0", b'a'),
    ("--env0-from", b'F'),
];

pub(crate) fn match_env_flag(flag: &str) -> Option<(u8, &str)> {
    for &(long, code) in ENV_LONG_VAL_FLAGS {
        if flag == long {
            return Some((code, ""));
        }
        if let Some(rest) = flag.strip_prefix(long).and_then(|s| s.strip_prefix('=')) {
            return Some((code, rest));
        }
    }
    if !flag.starts_with('-') || flag.starts_with("--") || flag.len() < 2 {
        return None;
    }
    for (idx, &b) in flag.as_bytes().iter().enumerate().skip(1) {
        if matches!(b, b'S' | b'C' | b'u' | b'a' | b'P') {
            return Some((b, &flag[idx + 1..]));
        }
        if !matches!(b, b'i' | b'0' | b'v') {
            return None;
        }
    }
    None
}

pub(crate) fn is_known_noarg_env_flag(t: &str) -> bool {
    matches!(
        t,
        "-" | "--ignore-environment"
            | "--null"
            | "--debug"
            | "--list-signal-handling"
            | "--block-signal"
            | "--default-signal"
            | "--ignore-signal"
            | "--help"
            | "--version"
    ) || t.starts_with("--block-signal=")
        || t.starts_with("--default-signal=")
        || t.starts_with("--ignore-signal=")
        || t.strip_prefix('-').is_some_and(|rest| {
            !rest.is_empty()
                && !rest.starts_with('-')
                && rest.bytes().all(|b| matches!(b, b'i' | b'0' | b'v'))
        })
}

pub(crate) fn has_env_ignore_flag(t: &str) -> bool {
    if matches!(t, "-" | "--ignore-environment") {
        return true;
    }
    if !t.starts_with('-') || t.starts_with("--") || t.len() < 2 {
        return false;
    }
    for &b in &t.as_bytes()[1..] {
        if b == b'i' {
            return true;
        }
        if matches!(b, b'S' | b'C' | b'u' | b'a' | b'P') {
            break;
        }
    }
    false
}
