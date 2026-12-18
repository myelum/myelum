//! Shell builtin option parsers (`cd`, `set`/`setopt`/`shopt`) and logical vs physical
//! directory path resolution for `hooks::shell_parse` and `hooks::shell_dirs`.

use std::path::{Component, Path, PathBuf};

use crate::hooks::shell_dirs::DirSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CdModeSet {
    pub(crate) logical: bool,
    pub(crate) physical: bool,
}

impl CdModeSet {
    pub(crate) const EMPTY: Self = Self {
        logical: false,
        physical: false,
    };
    pub(crate) const LOGICAL: Self = Self {
        logical: true,
        physical: false,
    };
    pub(crate) const PHYSICAL: Self = Self {
        logical: false,
        physical: true,
    };
    pub(crate) const BOTH: Self = Self {
        logical: true,
        physical: true,
    };

    pub(crate) fn from_physical(phys: bool) -> Self {
        if phys { Self::PHYSICAL } else { Self::LOGICAL }
    }

    pub(crate) fn is_empty(self) -> bool {
        !self.logical && !self.physical
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.logical |= other.logical;
        self.physical |= other.physical;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GlobOpts {
    pub(crate) dotglob: bool,
    pub(crate) nocaseglob: bool,
    pub(crate) extglob: bool,
}

impl GlobOpts {
    pub(crate) const ALL: Self = Self {
        dotglob: true,
        nocaseglob: true,
        extglob: true,
    };

    pub(crate) fn any(self) -> bool {
        self.dotglob || self.nocaseglob || self.extglob
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.dotglob |= other.dotglob;
        self.nocaseglob |= other.nocaseglob;
        self.extglob |= other.extglob;
    }

    pub(crate) fn apply_named(&mut self, opt: &str, enable: bool) {
        let low = opt.to_ascii_lowercase().replace('_', "");
        match low.as_str() {
            "globdots" | "dotglob" if enable => self.dotglob = true,
            "noglobdots" | "nodotglob" if !enable => self.dotglob = true,
            "nocaseglob" if enable => self.nocaseglob = true,
            "caseglob" if !enable => self.nocaseglob = true,
            "extendedglob" | "kshglob" | "extglob" if enable => self.extglob = true,
            "noextendedglob" | "nokshglob" | "noextglob" if !enable => self.extglob = true,
            _ => {}
        }
    }
}

pub(crate) fn is_cd_mode_builtin(head: &str) -> bool {
    matches!(head, "set" | "setopt" | "unsetopt" | "shopt")
}

pub(crate) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !path.is_absolute() {
                    out.push(comp);
                }
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => out.push(comp),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(if path.is_absolute() { "/" } else { "." })
    } else {
        out
    }
}

pub(crate) fn resolve_step(base: Option<&Path>, target: &str, physical: bool) -> PathBuf {
    let raw = match base {
        Some(d) if physical => std::fs::canonicalize(d)
            .unwrap_or_else(|_| d.to_path_buf())
            .join(target),
        Some(d) => d.join(target),
        None => PathBuf::from(target),
    };
    if physical {
        std::fs::canonicalize(&raw).unwrap_or_else(|_| lexical_normalize(&raw))
    } else {
        lexical_normalize(&raw)
    }
}

fn is_cdpath_exempt(path: &str) -> bool {
    Path::new(path).is_absolute()
        || path == "."
        || path == ".."
        || path.starts_with("./")
        || path.starts_with("../")
}

fn parse_cd_short_flags(flags: &str, explicit_phys: &mut Option<bool>) -> bool {
    for &b in flags.as_bytes() {
        match b {
            b'L' => *explicit_phys = Some(false),
            b'P' => *explicit_phys = Some(true),
            b'e' => {}
            _ => return false,
        }
    }
    true
}

pub(crate) fn next_cd_dirs(
    args: &[String],
    dyn_flags: &[bool],
    seg_dirs: &DirSet,
    in_loop: bool,
    cdpath_active: bool,
    cd_mode: CdModeSet,
) -> DirSet {
    let mut after_sep = false;
    let mut explicit_phys: Option<bool> = None;
    let mut target: Option<(&str, bool)> = None;
    for (idx, a) in args.iter().enumerate() {
        let is_dyn = dyn_flags.get(idx).copied().unwrap_or(false);
        if !after_sep && a == "--" && !is_dyn {
            after_sep = true;
            continue;
        }
        if !after_sep && a.starts_with('-') && a.as_str() != "-" {
            if is_dyn || a.starts_with("--") || !parse_cd_short_flags(&a[1..], &mut explicit_phys) {
                return seg_dirs.with_unknown();
            }
            continue;
        }
        if target.is_some() {
            return seg_dirs.with_unknown();
        }
        target = Some((a.as_str(), is_dyn));
    }
    let Some((path, is_dyn)) = target else {
        return seg_dirs.with_unknown();
    };
    let mut out = match explicit_phys {
        Some(phys) => seg_dirs.apply_path(path, is_dyn, in_loop, phys),
        None if cd_mode.logical && cd_mode.physical => {
            let mut combined = seg_dirs.apply_path(path, is_dyn, in_loop, false);
            combined.union_from(&seg_dirs.apply_path(path, is_dyn, in_loop, true));
            combined
        }
        None => seg_dirs.apply_path(path, is_dyn, in_loop, cd_mode.physical),
    };
    if cdpath_active && !is_cdpath_exempt(path) {
        out.mark_unknown();
    }
    out
}

pub(crate) fn parse_shell_opt_builtin(
    head: &str,
    args: &[String],
    dyn_flags: &[bool],
) -> (bool, Option<CdModeSet>) {
    match head {
        "set" => parse_set_flags(args, dyn_flags),
        "setopt" | "unsetopt" => parse_setopt_flags(head == "setopt", args, dyn_flags),
        "shopt" => parse_shopt_flags(args, dyn_flags),
        _ => (false, None),
    }
}

fn parse_set_flags(args: &[String], dyn_flags: &[bool]) -> (bool, Option<CdModeSet>) {
    let mut i = 0;
    let mut allexport = false;
    let mut phys: Option<CdModeSet> = None;
    while i < args.len() {
        let a = args[i].as_str();
        let is_dyn = dyn_flags.get(i).copied().unwrap_or(false);
        if !is_dyn && matches!(a, "--" | "-") {
            break;
        }
        if is_dyn {
            allexport = true;
            phys = Some(CdModeSet::BOTH);
            i += 1;
            continue;
        }
        let enable = if a.starts_with('-') {
            true
        } else if a.starts_with('+') {
            false
        } else {
            break;
        };
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        let mut o_count = 0usize;
        for &b in &a.as_bytes()[1..] {
            match b {
                b'a' if enable => allexport = true,
                b'P' => phys = Some(CdModeSet::from_physical(enable)),
                b'o' => o_count += 1,
                _ => {}
            }
        }
        i += 1;
        for _ in 0..o_count {
            let Some(opt) = args.get(i) else { break };
            let opt_dyn = dyn_flags.get(i).copied().unwrap_or(false);
            if opt_dyn {
                allexport |= enable;
                phys = Some(CdModeSet::BOTH);
            } else if opt == "allexport" && enable {
                allexport = true;
            } else if opt == "physical" {
                phys = Some(CdModeSet::from_physical(enable));
            }
            i += 1;
        }
    }
    (allexport, phys)
}

fn parse_setopt_flags(
    enable: bool,
    args: &[String],
    dyn_flags: &[bool],
) -> (bool, Option<CdModeSet>) {
    let mut allexport = false;
    let mut phys: Option<CdModeSet> = None;
    for (idx, a) in args.iter().enumerate() {
        if dyn_flags.get(idx).copied().unwrap_or(false) {
            allexport = true;
            phys = Some(CdModeSet::BOTH);
            continue;
        }
        let low = a.to_ascii_lowercase().replace('_', "");
        match low.as_str() {
            "allexport" if enable => allexport = true,
            "noallexport" if !enable => allexport = true,
            "chaselinks" | "chasedots" => phys = Some(CdModeSet::from_physical(enable)),
            "nochaselinks" | "nochasedots" => phys = Some(CdModeSet::from_physical(!enable)),
            _ => {}
        }
    }
    (allexport, phys)
}

fn parse_shopt_flags(args: &[String], dyn_flags: &[bool]) -> (bool, Option<CdModeSet>) {
    let (mut has_o, mut has_s, mut has_u) = (false, false, false);
    let (mut has_dyn_flag, mut has_dyn_opt) = (false, false);
    let (mut has_phys, mut has_allexport) = (false, false);
    let mut after_sep = false;
    for (idx, a) in args.iter().enumerate() {
        let is_dyn = dyn_flags.get(idx).copied().unwrap_or(false);
        if !after_sep && !is_dyn && a == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && (is_dyn || a.starts_with('-')) {
            if is_dyn {
                has_dyn_flag = true;
            } else if !a.starts_with("--") {
                let bytes = &a.as_bytes()[1..];
                has_o |= bytes.contains(&b'o');
                has_s |= bytes.contains(&b's');
                has_u |= bytes.contains(&b'u');
            }
            continue;
        }
        if is_dyn {
            has_dyn_opt = true;
        } else if a == "physical" {
            has_phys = true;
        } else if a == "allexport" {
            has_allexport = true;
        }
    }
    if has_dyn_flag {
        return (true, Some(CdModeSet::BOTH));
    }
    if !has_o || (!has_s && !has_u) {
        return (false, None);
    }
    let allexport = has_s && (has_allexport || has_dyn_opt);
    let phys = if has_dyn_opt || (has_phys && has_s && has_u) {
        Some(CdModeSet::BOTH)
    } else if has_phys {
        Some(CdModeSet::from_physical(has_s))
    } else {
        None
    };
    (allexport, phys)
}

pub(crate) fn parse_glob_opt_builtin(head: &str, args: &[String], dyn_flags: &[bool]) -> GlobOpts {
    match head {
        "shopt" => parse_shopt_glob_opts(args, dyn_flags),
        "setopt" | "unsetopt" => parse_setopt_glob_opts(head == "setopt", args, dyn_flags),
        "set" => parse_set_glob_opts(args, dyn_flags),
        _ => GlobOpts::default(),
    }
}

fn parse_shopt_glob_opts(args: &[String], dyn_flags: &[bool]) -> GlobOpts {
    let (mut has_s, mut has_dyn_flag, mut after_sep) = (false, false, false);
    let mut opts = GlobOpts::default();
    let mut has_dyn_opt = false;
    for (idx, a) in args.iter().enumerate() {
        let is_dyn = dyn_flags.get(idx).copied().unwrap_or(false);
        if !after_sep && !is_dyn && a == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && a.starts_with('-') {
            has_dyn_flag |= is_dyn;
            has_s |= !is_dyn && !a.starts_with("--") && a.as_bytes()[1..].contains(&b's');
            continue;
        }
        if is_dyn {
            has_dyn_opt = true;
        } else {
            opts.apply_named(a, true);
        }
    }
    if !(has_s || has_dyn_flag) {
        return GlobOpts::default();
    }
    if has_dyn_opt || (has_dyn_flag && !opts.any()) {
        GlobOpts::ALL
    } else {
        opts
    }
}

fn parse_setopt_glob_opts(enable: bool, args: &[String], dyn_flags: &[bool]) -> GlobOpts {
    let mut opts = GlobOpts::default();
    for (idx, a) in args.iter().enumerate() {
        if dyn_flags.get(idx).copied().unwrap_or(false) {
            return GlobOpts::ALL;
        }
        opts.apply_named(a, enable);
    }
    opts
}

fn parse_set_glob_opts(args: &[String], dyn_flags: &[bool]) -> GlobOpts {
    let mut opts = GlobOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let is_dyn = dyn_flags.get(i).copied().unwrap_or(false);
        if !is_dyn && matches!(a, "--" | "-") {
            break;
        }
        if is_dyn {
            return GlobOpts::ALL;
        }
        let Some(enable) = a
            .starts_with('-')
            .then_some(true)
            .or_else(|| a.starts_with('+').then_some(false))
        else {
            break;
        };
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        let o_count = a.as_bytes()[1..].iter().filter(|&&b| b == b'o').count();
        i += 1;
        for _ in 0..o_count {
            let Some(opt) = args.get(i) else { break };
            if dyn_flags.get(i).copied().unwrap_or(false) {
                return GlobOpts::ALL;
            }
            opts.apply_named(opt, enable);
            i += 1;
        }
    }
    opts
}
