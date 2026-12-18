//! Inline shell invocation (`sh`/`bash`/`zsh`/`dash`/`ksh -c`) flag and startup-profile
//! parser for `hooks::shell_parse` and `hooks::shell_guard`.

use crate::hooks::shell_opts::GlobOpts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShellCInvocation<'a> {
    pub script: &'a str,
    pub allexport: bool,
    pub physical_cd: Option<bool>,
    pub dynamic_opts: bool,
    pub startup_rcfile: bool,
    pub expand_aliases: bool,
    pub loads_startup_profile: bool,
    pub glob_opts: GlobOpts,
}

pub(crate) fn is_shell_bin(bin: &str) -> bool {
    matches!(bin, "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash")
}

pub(crate) fn is_bash_like_shell(bin: &str) -> bool {
    matches!(bin, "bash" | "sh")
}

pub(crate) fn shell_has_rcfile_flag(args: &[&str]) -> bool {
    args.iter().take_while(|&&a| a != "--").any(|&a| {
        matches!(a, "--rcfile" | "--init-file")
            || a.starts_with("--rcfile=")
            || a.starts_with("--init-file=")
    })
}

#[derive(Default)]
struct ShellCState {
    has_c: bool,
    allexport: bool,
    physical_cd: Option<bool>,
    dynamic_opts: bool,
    startup_rcfile: bool,
    expand_aliases: bool,
    login: bool,
    interactive: bool,
    noprofile: bool,
    norc: bool,
    zsh_no_rcs: bool,
    zsh_no_globalrcs: bool,
    glob_opts: GlobOpts,
}

impl ShellCState {
    fn loads_startup_profile(&self, bin: &str) -> bool {
        if self.startup_rcfile || self.dynamic_opts || self.expand_aliases {
            return true;
        }
        match bin {
            "bash" => (self.login && !self.noprofile) || (self.interactive && !self.norc),
            "zsh" => !(self.zsh_no_rcs && self.zsh_no_globalrcs),
            _ => self.login || self.interactive,
        }
    }

    fn apply_long(&mut self, bin: &str, flag: &str) {
        match flag {
            "--login" => self.login = true,
            "--interactive" => self.interactive = true,
            "--noprofile" => self.noprofile = true,
            "--norc" => self.norc = true,
            "--no-rcs" if bin == "zsh" => self.zsh_no_rcs = true,
            "--rcs" if bin == "zsh" => self.zsh_no_rcs = false,
            "--no-globalrcs" if bin == "zsh" => self.zsh_no_globalrcs = true,
            "--globalrcs" if bin == "zsh" => self.zsh_no_globalrcs = false,
            _ => {}
        }
    }

    fn apply_named(&mut self, bin: &str, opt: &str, enable: bool) {
        self.glob_opts.apply_named(opt, enable);
        let low = opt.to_ascii_lowercase().replace('_', "");
        match low.as_str() {
            "allexport" if enable => self.allexport = true,
            "noallexport" if !enable => self.allexport = true,
            "physical" | "chaselinks" | "chasedots" => self.physical_cd = Some(enable),
            "nochaselinks" | "nochasedots" => self.physical_cd = Some(!enable),
            "login" if enable => self.login = true,
            "login" if bin == "zsh" => self.login = false,
            "nologin" if !enable => self.login = true,
            "interactive" if enable => self.interactive = true,
            "nointeractive" if !enable => self.interactive = true,
            "rcs" if bin == "zsh" => self.zsh_no_rcs = !enable,
            "norcs" if bin == "zsh" => self.zsh_no_rcs = enable,
            "globalrcs" if bin == "zsh" => self.zsh_no_globalrcs = !enable,
            "noglobalrcs" if bin == "zsh" => self.zsh_no_globalrcs = enable,
            _ => {}
        }
    }

    fn apply_short(&mut self, bin: &str, flags: &str, enable: bool) -> (usize, usize) {
        let (mut o_count, mut cap_o_count) = (0usize, 0usize);
        for &b in flags.as_bytes() {
            match b {
                b'c' if enable => self.has_c = true,
                b'a' if enable => self.allexport = true,
                b'P' if bin != "zsh" => self.physical_cd = Some(enable),
                b'l' if enable => self.login = true,
                b'l' if bin == "zsh" => self.login = false,
                b'i' if enable => self.interactive = true,
                b'i' if bin == "zsh" => self.interactive = false,
                b'f' if bin == "zsh" => self.zsh_no_rcs = enable,
                b'o' => o_count += 1,
                b'O' if bin == "bash" => cap_o_count += 1,
                _ => {}
            }
        }
        (o_count, cap_o_count)
    }

    fn consume_opt_args(
        &mut self,
        bin: &str,
        args: &[&str],
        dyn_flags: Option<&[bool]>,
        i: &mut usize,
        (o_count, cap_o_count, enable): (usize, usize, bool),
    ) {
        let is_dyn = |idx: usize| dyn_flags.and_then(|d| d.get(idx)).copied().unwrap_or(false);
        for _ in 0..o_count {
            let Some(&opt) = args.get(*i) else { break };
            if is_dyn(*i) {
                self.dynamic_opts = true;
            } else {
                self.apply_named(bin, opt, enable);
            }
            *i += 1;
        }
        for _ in 0..cap_o_count {
            let Some(&opt) = args.get(*i) else { break };
            if is_dyn(*i) {
                self.dynamic_opts = true;
            } else if enable {
                self.expand_aliases |= opt == "expand_aliases";
                self.glob_opts.apply_named(opt, true);
            }
            *i += 1;
        }
    }
}

pub(crate) fn extract_shell_c<'a>(
    bin: &str,
    args: &[&'a str],
    dyn_flags: Option<&[bool]>,
    login_argv0: bool,
) -> Option<ShellCInvocation<'a>> {
    let mut i = 0;
    let mut st = ShellCState {
        login: login_argv0,
        ..ShellCState::default()
    };
    let is_dyn_at = |idx: usize| dyn_flags.and_then(|d| d.get(idx)).copied().unwrap_or(false);
    while i < args.len() {
        let a = args[i];
        let a_dyn = is_dyn_at(i);
        if !a_dyn && matches!(a, "--" | "-") {
            i += 1;
            break;
        }
        if matches!(a, "--rcfile" | "--init-file") {
            st.startup_rcfile = true;
            st.dynamic_opts |= a_dyn || is_dyn_at(i + 1);
            i += 2;
        } else if a.starts_with("--rcfile=") || a.starts_with("--init-file=") {
            st.startup_rcfile = true;
            st.dynamic_opts |= a_dyn;
            i += 1;
        } else if a.starts_with("--") {
            st.dynamic_opts |= a_dyn;
            if !a_dyn {
                st.apply_long(bin, a);
            }
            i += 1;
        } else if let Some((enable, flags)) = split_short_flag(a) {
            st.dynamic_opts |= a_dyn;
            let (o_count, cap_o_count) = st.apply_short(bin, flags, enable);
            i += 1;
            st.consume_opt_args(bin, args, dyn_flags, &mut i, (o_count, cap_o_count, enable));
        } else if a_dyn && !st.has_c && remaining_has_c(&args[i + 1..]) {
            st.dynamic_opts = true;
            i += 1;
        } else {
            break;
        }
    }
    if !st.has_c {
        return None;
    }
    let loads_startup_profile = st.loads_startup_profile(bin);
    let glob_opts = if loads_startup_profile || st.dynamic_opts {
        GlobOpts::ALL
    } else {
        st.glob_opts
    };
    args.get(i).copied().map(|script| ShellCInvocation {
        script,
        allexport: st.allexport,
        physical_cd: st.physical_cd,
        dynamic_opts: st.dynamic_opts,
        startup_rcfile: st.startup_rcfile,
        expand_aliases: st.expand_aliases,
        loads_startup_profile,
        glob_opts,
    })
}

fn split_short_flag(a: &str) -> Option<(bool, &str)> {
    a.strip_prefix('-')
        .filter(|f| !f.is_empty())
        .map(|f| (true, f))
        .or_else(|| {
            a.strip_prefix('+')
                .filter(|f| !f.is_empty())
                .map(|f| (false, f))
        })
}

fn remaining_has_c(rest: &[&str]) -> bool {
    rest.iter()
        .any(|s| s.starts_with('-') && !s.starts_with("--") && s.as_bytes()[1..].contains(&b'c'))
}
