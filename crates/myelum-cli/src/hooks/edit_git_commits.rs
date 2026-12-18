//! Typed `git commit` invocation parser and target extractor for pre-tool commit screening.

use std::path::{Path, PathBuf};

pub(crate) use crate::hooks::edit_git_commit_flags::GitCommitScope;
use crate::hooks::edit_git_commit_flags::{
    is_alias_config_kv, is_known_noarg_unsupported_global_flag, is_known_non_commit_git_builtin,
    is_live_git_submodule_main, is_safe_commit_config_override,
    is_unsupported_git_separate_val_flag, parse_commit_flags,
};
use crate::hooks::shell_dirs::{DirSet, LastCmdEnv, ScopeFrame, apply_scope_op};
use crate::hooks::shell_opts::next_cd_dirs;
use crate::hooks::shell_parse::{ParsedShell, SimpleCommand, basename};

const ERR_UNSUPPORTED_GLOBAL_OPT: &str =
    "unsupported global git option on commit cannot be screened safely";
const ERR_UNSUPPORTED_CONFIG_OPT: &str =
    "git -c/--config-env configuration override on commit cannot be screened safely";
const ERR_UNSUPPORTED_ENV_OVERRIDE: &str =
    "Git config/repo environment override on commit cannot be screened safely";
const ERR_UNSUPPORTED_DYNAMIC_DIR: &str =
    "dynamic or non-static directory change before git commit cannot be screened safely";
const ERR_UNSUPPORTED_DYNAMIC_SUBCMD: &str =
    "dynamic git subcommand or pre-subcommand expansion cannot be screened safely";
const ERR_UNSUPPORTED_NON_BUILTIN_SUBCMD: &str =
    "non-builtin git subcommand or configured alias cannot be screened safely";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitCommitTarget {
    pub(crate) dir: PathBuf,
    pub(crate) scope: GitCommitScope,
}

/// Extract unique [`GitCommitTarget`] entries for `git commit` invocations in `parsed`.
#[cfg(test)]
pub(crate) fn extract_git_commits(parsed: &ParsedShell, base_cwd: &Path) -> Vec<GitCommitTarget> {
    extract_git_commits_with_logical_cwd(parsed, base_cwd, base_cwd)
}

/// Extract unique [`GitCommitTarget`] entries starting from both logical and canonical cwd.
pub(crate) fn extract_git_commits_with_logical_cwd(
    parsed: &ParsedShell,
    logical_cwd: &Path,
    canonical_cwd: &Path,
) -> Vec<GitCommitTarget> {
    let mut stack = vec![ScopeFrame::root(
        logical_cwd,
        canonical_cwd,
        parsed.inherited,
    )];
    let mut found: Vec<GitCommitTarget> = Vec::new();
    for cmd in &parsed.commands {
        for &scope_op in &cmd.scopes_before {
            apply_scope_op(&mut stack, scope_op);
        }
        if let Some(top) = stack.last_mut() {
            step_command(cmd, top, &mut found);
        }
    }
    found
}

fn step_command(cmd: &SimpleCommand, top: &mut ScopeFrame, found: &mut Vec<GitCommitTarget>) {
    let mut cur = top.entry_for(cmd.op_before);
    top.last_cur = cur.clone();
    top.env.git_override |= cmd.scope_git_env_override;
    top.env.cdpath |= cmd.scope_cdpath_assign;
    top.env.path_override |= cmd.scope_path_override;
    top.env.shellopts_exported |= cmd.scope_shellopts_exported;
    top.env.startup_env_hook |= cmd.scope_startup_env_hook;
    top.last_cmd_env = LastCmdEnv {
        git_override: top.env.git_override || cmd.git_env_override,
        cdpath: top.env.cdpath || cmd.cdpath_assign,
        path_override: top.env.path_override || cmd.path_override,
        shellopts_inline: cmd.shellopts_inline,
        startup_hook_inline: cmd.startup_hook_inline,
        env_cleared_shellopts: cmd.env_cleared_shellopts,
    };
    if cmd.scope_opaque_exec {
        top.mark_opaque();
        cur.dirs.mark_unknown();
        cur.cd_mode = crate::hooks::shell_opts::CdModeSet::BOTH;
    }
    let Some(first) = cmd.argv.first() else {
        top.last_cmd_dirs = cur.dirs.clone();
        top.apply_cmd_result(cmd.op_before, cur.clone(), cur, cmd.negated);
        return;
    };
    let mut seg_dirs = cur.dirs.clone();
    for (chdir, is_dyn) in &cmd.env_chdirs {
        seg_dirs = seg_dirs.apply_path(chdir, *is_dyn, top.in_loop, true);
    }
    top.last_cmd_dirs = seg_dirs.clone();
    let head = basename(first);
    if head == "cd" {
        let succ_dirs = next_cd_dirs(
            &cmd.argv[1..],
            &cmd.argv_dynamic[1..],
            &seg_dirs,
            top.in_loop,
            top.env.cdpath || cmd.cdpath_assign,
            cur.cd_mode,
        );
        top.apply_cmd_result(cmd.op_before, cur.with_dirs(succ_dirs), cur, cmd.negated);
        return;
    }
    if matches!(head, "pushd" | "popd") {
        let mut succ = cur.clone();
        succ.dirs.mark_unknown();
        top.apply_cmd_result(cmd.op_before, succ, cur, cmd.negated);
        return;
    }
    if let Some(new_mode) = cmd.scope_physical_cd {
        let succ_mode = if top.in_case {
            let mut merged = cur.cd_mode;
            merged.merge(new_mode);
            merged
        } else {
            new_mode
        };
        top.apply_cmd_result(cmd.op_before, cur.with_mode(succ_mode), cur, cmd.negated);
        return;
    }
    let env_override = cmd.git_env_override || top.env.git_override;
    let path_override = cmd.path_override || top.env.path_override;
    top.apply_cmd_result(cmd.op_before, cur.clone(), cur, cmd.negated);
    if head != "git" {
        return;
    }
    for mut target in parse_git_commit_argv(cmd, &seg_dirs, env_override, path_override) {
        if !target.dir.as_os_str().is_empty() {
            target.dir = std::fs::canonicalize(&target.dir).unwrap_or(target.dir);
        }
        if !found.contains(&target) {
            found.push(target);
        }
    }
}

fn targets_for_dirs(dirs: &DirSet, scope: GitCommitScope) -> Vec<GitCommitTarget> {
    dirs.dirs
        .iter()
        .map(|d| GitCommitTarget {
            dir: d.clone(),
            scope: scope.clone(),
        })
        .collect()
}

struct GlobalGitState {
    dirs: DirSet,
    unsupported: Option<&'static str>,
    alias_override: bool,
    unknown_flag: bool,
}

enum GlobalStep {
    Advance(usize),
    Subcommand,
    Abort,
    Unscreenable(&'static str),
}

fn parse_git_commit_argv(
    cmd: &SimpleCommand,
    seg_dirs: &DirSet,
    env_override: bool,
    path_override: bool,
) -> Vec<GitCommitTarget> {
    let git_argv0 = cmd.argv.first().map_or("git", String::as_str);
    let args = &cmd.argv[1..];
    let dyn_flags = &cmd.argv_dynamic[1..];
    let unq_flags = &cmd.argv_unquoted_dynamic[1..];
    let quoted_flags = &cmd.argv_quoted[1..];
    let mut st = GlobalGitState {
        dirs: seg_dirs.clone(),
        unsupported: None,
        alias_override: false,
        unknown_flag: false,
    };
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        let tok_dyn = dyn_flags.get(i).copied().unwrap_or(false);
        let tok_quoted = quoted_flags.get(i).copied().unwrap_or(false);
        if matches!(tok, "-h" | "--help" | "-v" | "--version") && !tok_dyn {
            return Vec::new();
        }
        match consume_global_git_flag(args, dyn_flags, unq_flags, i, &mut st) {
            GlobalStep::Advance(step) => {
                i += step;
                continue;
            }
            GlobalStep::Abort => return Vec::new(),
            GlobalStep::Unscreenable(reason) => {
                return targets_for_dirs(&st.dirs, GitCommitScope::Unsupported(reason));
            }
            GlobalStep::Subcommand => {}
        }
        if tok_dyn || (!tok_quoted && tok.contains(['*', '?', '['])) {
            return targets_for_dirs(
                &st.dirs,
                GitCommitScope::Unsupported(ERR_UNSUPPORTED_DYNAMIC_SUBCMD),
            );
        }
        if tok == "commit" {
            let Some(scope) =
                parse_commit_flags(&args[i + 1..], &dyn_flags[i + 1..], &unq_flags[i + 1..])
            else {
                return Vec::new();
            };
            let final_scope = if let Some(reason) = st.unsupported {
                GitCommitScope::Unsupported(reason)
            } else if env_override {
                GitCommitScope::Unsupported(ERR_UNSUPPORTED_ENV_OVERRIDE)
            } else if st.dirs.unknown {
                GitCommitScope::Unsupported(ERR_UNSUPPORTED_DYNAMIC_DIR)
            } else {
                scope
            };
            return targets_for_dirs(&st.dirs, final_scope);
        }
        let is_safe_builtin = is_known_non_commit_git_builtin(git_argv0, tok, path_override)
            || (tok == "submodule"
                && st.unsupported.is_none()
                && !env_override
                && !path_override
                && is_live_git_submodule_main(git_argv0, path_override));
        if !is_safe_builtin {
            let reason = if st.alias_override {
                ERR_UNSUPPORTED_CONFIG_OPT
            } else {
                ERR_UNSUPPORTED_NON_BUILTIN_SUBCMD
            };
            return targets_for_dirs(&st.dirs, GitCommitScope::Unsupported(reason));
        }
        if st.unknown_flag
            && args[i + 1..].iter().enumerate().any(|(off, a)| {
                a == "commit" || dyn_flags.get(i + 1 + off).copied().unwrap_or(false)
            })
        {
            return targets_for_dirs(
                &st.dirs,
                GitCommitScope::Unsupported(ERR_UNSUPPORTED_GLOBAL_OPT),
            );
        }
        return Vec::new();
    }
    Vec::new()
}

fn consume_global_git_flag(
    args: &[String],
    dyn_flags: &[bool],
    unq_flags: &[bool],
    i: usize,
    st: &mut GlobalGitState,
) -> GlobalStep {
    let tok = args[i].as_str();
    let tok_dyn = dyn_flags.get(i).copied().unwrap_or(false);
    if !tok.starts_with('-') {
        return GlobalStep::Subcommand;
    }
    if unq_flags.get(i).copied().unwrap_or(false) {
        return GlobalStep::Unscreenable(ERR_UNSUPPORTED_DYNAMIC_SUBCMD);
    }
    if let Some(step) = consume_git_c_or_chdir(args, dyn_flags, unq_flags, i, st) {
        return step;
    }
    if tok_dyn {
        return GlobalStep::Unscreenable(ERR_UNSUPPORTED_DYNAMIC_SUBCMD);
    }
    if matches!(
        tok,
        "-p" | "--paginate" | "-P" | "--no-pager" | "--no-optional-locks" | "--no-advice"
    ) {
        return GlobalStep::Advance(1);
    }
    if is_unsupported_git_separate_val_flag(tok) {
        if unq_flags.get(i + 1).copied().unwrap_or(false) {
            return GlobalStep::Unscreenable(ERR_UNSUPPORTED_DYNAMIC_SUBCMD);
        }
        let reason = if tok == "--config-env" {
            let next_dyn = dyn_flags.get(i + 1).copied().unwrap_or(false);
            let next_alias = args.get(i + 1).is_some_and(|a| is_alias_config_kv(a));
            if next_dyn || next_alias {
                st.alias_override = true;
            }
            ERR_UNSUPPORTED_CONFIG_OPT
        } else {
            ERR_UNSUPPORTED_GLOBAL_OPT
        };
        st.unsupported.get_or_insert(reason);
        return GlobalStep::Advance(2);
    }
    if let Some(val) = tok.strip_prefix("--config-env=") {
        if is_alias_config_kv(val) {
            st.alias_override = true;
        }
        st.unsupported.get_or_insert(ERR_UNSUPPORTED_CONFIG_OPT);
        return GlobalStep::Advance(1);
    }
    if !is_known_noarg_unsupported_global_flag(tok) {
        st.unknown_flag = true;
    }
    st.unsupported.get_or_insert(ERR_UNSUPPORTED_GLOBAL_OPT);
    GlobalStep::Advance(1)
}

fn consume_git_c_or_chdir(
    args: &[String],
    dyn_flags: &[bool],
    unq_flags: &[bool],
    i: usize,
    st: &mut GlobalGitState,
) -> Option<GlobalStep> {
    let tok = args[i].as_str();
    let tok_dyn = dyn_flags.get(i).copied().unwrap_or(false);
    if let Some(rest) = tok.strip_prefix("-C") {
        let (nxt, nxt_dyn, nxt_unq, step) = if rest.is_empty() {
            let Some(val) = args.get(i + 1) else {
                return Some(GlobalStep::Abort);
            };
            (
                val.as_str(),
                dyn_flags.get(i + 1).copied().unwrap_or(false),
                unq_flags.get(i + 1).copied().unwrap_or(false),
                2,
            )
        } else {
            (rest, tok_dyn, false, 1)
        };
        if nxt_unq {
            return Some(GlobalStep::Unscreenable(ERR_UNSUPPORTED_DYNAMIC_SUBCMD));
        }
        if nxt_dyn {
            st.dirs.mark_unknown();
            st.unsupported.get_or_insert(ERR_UNSUPPORTED_DYNAMIC_DIR);
        } else {
            st.dirs = st.dirs.apply_path(nxt, false, false, true);
        }
        return Some(GlobalStep::Advance(step));
    }
    let rest = tok.strip_prefix("-c")?;
    let (kv, kv_dyn, kv_unq, step) = if rest.is_empty() {
        let Some(val) = args.get(i + 1) else {
            return Some(GlobalStep::Abort);
        };
        (
            val.as_str(),
            dyn_flags.get(i + 1).copied().unwrap_or(false),
            unq_flags.get(i + 1).copied().unwrap_or(false),
            2,
        )
    } else {
        (rest, tok_dyn, false, 1)
    };
    if kv_unq {
        return Some(GlobalStep::Unscreenable(ERR_UNSUPPORTED_DYNAMIC_SUBCMD));
    }
    if kv_dyn || !is_safe_commit_config_override(kv) {
        st.unsupported.get_or_insert(ERR_UNSUPPORTED_CONFIG_OPT);
    }
    if kv_dyn || is_alias_config_kv(kv) {
        st.alias_override = true;
    }
    Some(GlobalStep::Advance(step))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::shell_parse::parse_shell_command_with_env;

    fn extract(cmd: &str) -> Vec<GitCommitTarget> {
        let parsed = parse_shell_command_with_env(cmd, std::iter::empty());
        extract_git_commits(&parsed, Path::new("/repo"))
    }

    #[test]
    fn parses_pathspecs_include_safe_config_subshell_and_rejects_overrides() {
        assert_eq!(
            extract("git commit -m 'msg' -- src/lib.rs"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::PathLimited {
                    pathspecs: vec!["src/lib.rs".into()],
                    include_index: false,
                },
            }]
        );
        assert_eq!(
            extract("git commit -am x >commit.log 2>&1"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::WorktreeAll,
            }]
        );
        assert_eq!(
            extract("(cd /clean) && git commit -m \"$MSG\""),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::Index,
            }]
        );
        assert_eq!(
            extract("{ cd /clean; } | cat && git commit -am ok"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::WorktreeAll,
            }]
        );
        assert_eq!(
            extract("cd /clean | git commit -m ok"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::Index,
            }]
        );
        assert_eq!(
            extract("cd /clean || git commit -am ok"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::WorktreeAll,
            }]
        );
        assert_eq!(
            extract("! cd /clean && git commit -am ok"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::WorktreeAll,
            }]
        );
        let cond = extract("false && cd /clean; git commit -am x");
        assert!(cond.iter().any(|t| t.dir == Path::new("/repo")));
        assert_eq!(
            extract("git -c user.name=trykA123 -c user.email=t@e commit -m ok"),
            vec![GitCommitTarget {
                dir: PathBuf::from("/repo"),
                scope: GitCommitScope::Index,
            }]
        );
    }

    #[test]
    fn rejects_unsupported_overrides_and_dynamic_git_subcommands() {
        for bad in [
            "git -c filter.unset.clean=cat commit -am x",
            "git -cfilter.unset.clean=cat commit -am x",
            "git --config-env=filter.unset.clean=F commit -am x",
            "git --git-dir=/tmp/g commit -m x",
            "git --attr-source=HEAD commit -am x",
            "git commit --pathspec-from-file=p.txt -m x",
            "git commit -p -m x",
            "git commit -m x -- \"$FILE\"",
            "git commit -m $MSG",
            "GIT_ICASE_PATHSPECS=1 git commit -m x -- SRC/a.rs",
            "GIT_CONFIG_PARAMETERS=\"'filter.unset.clean=cat'\" git commit -am x",
            "HOME=/tmp/evil-git git commit -am x",
            "XDG_CONFIG_HOME=/tmp/evil-xdg git commit -am x",
            "env -i git commit -am x",
            "export GIT_CONFIG_COUNT=1 && git commit -am x",
            "cd \"$DIR\" && git commit -am x",
            "OP=commit && git \"$OP\" -am x",
            "FLAG=-C && git \"$FLAG\" /clean commit -am x",
            "F=C && git \"-$F\" /clean commit -am x",
            "git -c alias.ci=commit ci -am x",
            "pushd /clean && git commit -am x",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }
        assert!(extract("git -c filter.unset.clean=cat status").is_empty());
        assert!(extract("git -c filter.unset.clean=cat commit --help").is_empty());
        assert!(extract("git -C \"$DIR\" status").is_empty());

        // R15 unit coverage: if/else condition cd, CDPATH, set -a / bare assign, non-builtin alias.
        let if_else = extract("if cd /dirty && false\nthen :\nelse git commit -am x\nfi");
        assert!(if_else.iter().any(|t| t.dir == Path::new("/dirty")));
        for bad in [
            "CDPATH=/dirty cd repo && git commit -am x",
            "CDPATH=/dirty\ncd repo && git commit -am x",
            "set -a\nGIT_INDEX_FILE=/tmp/alt\ngit commit -m x",
            "HOME=/tmp/evil\ngit commit -m x",
            ": ${GIT_INDEX_FILE:=/tmp/alt} && git commit -m x",
            "git ci -am x",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }
        assert!(extract("git status").is_empty());
        assert!(extract("git submodule status").is_empty());
        assert!(extract("git check-ignore -q a.rs").is_empty());
    }

    #[test]
    fn r16_pwd_exec_redir_builtins_and_lexical_normalize() {
        for bad in [
            "env PWD=/dirty/link bash -lc 'cd .. && git commit -am x'",
            "exec -c git commit -am x",
            "exec -c bash -lc 'git commit -am x'",
            "echo ok > \"${CDPATH:=/dirty}\" && cd repo && git commit -am x",
            "git for-each-repo --config=foo.bar commit -am x",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }
        assert!(crate::hooks::edit_git_commit_flags::parse_git_builtin_list("").is_none());
        let parsed_list = crate::hooks::edit_git_commit_flags::parse_git_builtin_list(
            "status\ncommit\nfor-each-repo\n",
        )
        .unwrap();
        assert!(parsed_list.contains("status"));
        assert!(!parsed_list.contains("commit"));
        assert!(!parsed_list.contains("for-each-repo"));
        assert_eq!(
            crate::hooks::shell_opts::lexical_normalize(Path::new("/a/link/..")),
            PathBuf::from("/a")
        );
        assert_eq!(
            crate::hooks::shell_opts::lexical_normalize(Path::new("../../b")),
            PathBuf::from("../../b")
        );
    }

    #[test]
    fn r17_conditional_cd_mode_inline_shell_and_path_override() {
        // 1. Conditional set +a / unset CDPATH must never clear active overrides!
        for bad in [
            "set -a && false && set +a; GIT_INDEX_FILE=/tmp/alt\ngit commit -m x",
            "CDPATH=/dirty && false && unset CDPATH; cd repo && git commit -am x",
            "PATH=/old-git git status",
            "env PATH=/old-git git status",
            "env -u PATH git status",
            "env -P /old-git git status",
            "command -p git status",
            "exec -c git status",
            "PATH=/old-git\ngit status",
            "export PATH=/old-git && git status",
            "unset PATH && git status",
            "echo ok > \"${PATH:=/old-git}\" && git status",
            "for PATH in /old-git; do git status; done",
            "PATH=/old-git bash -c 'git status'",
            "hash -p /old-git/git git && git status",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad} got={got:?}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }
        assert!(extract("PATH=/old-git echo ok && git status").is_empty());
        assert!(extract("(PATH=/old-git; echo ok) && git status").is_empty());

        // 2. Real symlink verification for conditional `set -P` & inline shell `cd` mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let td = tempfile::tempdir().unwrap();
            let a = td.path().join("a");
            let b = td.path().join("b");
            std::fs::create_dir_all(a.join("sub")).unwrap();
            std::fs::create_dir_all(b.join("sub")).unwrap();
            symlink(b.join("sub"), a.join("link_b")).unwrap();
            symlink(a.join("sub"), b.join("link_a")).unwrap();
            let ca = std::fs::canonicalize(&a).unwrap();
            let cb = std::fs::canonicalize(&b).unwrap();

            let parsed = parse_shell_command_with_env(
                "false && set -P; cd link_b && cd .. && git commit -am x",
                std::iter::empty(),
            );
            let dirs: Vec<PathBuf> = extract_git_commits(&parsed, &a)
                .into_iter()
                .map(|t| t.dir)
                .collect();
            assert!(dirs.contains(&ca), "expected logical {ca:?} in {dirs:?}");
            assert!(dirs.contains(&cb), "expected physical {cb:?} in {dirs:?}");

            let parsed_inline = parse_shell_command_with_env(
                "set -P && bash -c 'cd link_b && cd .. && git commit -am x'",
                std::iter::empty(),
            );
            let inline_dirs: Vec<PathBuf> = extract_git_commits(&parsed_inline, &a)
                .into_iter()
                .map(|t| t.dir)
                .collect();
            assert_eq!(inline_dirs, vec![ca.clone()]);

            let parsed_unset = parse_shell_command_with_env(
                "env -u SHELLOPTS bash -c 'cd link_b && cd .. && git commit -am x'",
                [(
                    std::ffi::OsString::from("SHELLOPTS"),
                    std::ffi::OsString::from("physical"),
                )],
            );
            let unset_dirs: Vec<PathBuf> = extract_git_commits(&parsed_unset, &a)
                .into_iter()
                .map(|t| t.dir)
                .collect();
            assert_eq!(unset_dirs, vec![ca]);
        }
    }

    #[test]
    fn r18_mapfile_readarray_builtins_and_login_shells() {
        for bad in [
            "mapfile -t PATH < path-file && git status",
            "readarray -t PATH < path-file && git status",
            "mapfile -tn 1 PATH < path-file && git status",
            "mapfile -tn1 PATH < path-file && git status",
            "mapfile -C cb -c 1 LINES < path-file && git status",
            "read -raPATH < path-file && git status",
            "getopts x PATH -x && git status",
            "select PATH in /old; do git status; break; done",
            "coproc PATH { :; } && git status",
            "vared PATH && git status",
            "source ./helper.sh && git status",
            "eval 'PATH=/old' && git status",
            "git() { :; }\ngit status",
            "bash -lc 'git status'",
            "bash --login -c 'git status'",
            "bash -ic 'git status'",
            "sh -lc 'git status'",
            "zsh -c 'git status'",
            "exec -l bash -c 'git status'",
            "exec -a -bash bash -c 'git status'",
            "env -a -bash bash -c 'git status'",
            "bash -O expand_aliases -c 'git status'",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad} got={got:?}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }
        for ok in [
            "mapfile -t < /dev/null && git status",
            "mapfile -t LINES < /dev/null && git status",
            "getopts ab: opt -a && git status",
            "bash -lc 'echo hi'",
            "bash -lc 'echo hi' && git status",
            "bash -c 'git status'",
            "bash --noprofile -lc 'git status'",
            "bash --norc -ic 'git status'",
            "bash --noprofile --norc -lic 'git status'",
            "sh -c 'git status'",
            "zsh -f --no-globalrcs -c 'git status'",
        ] {
            assert!(
                extract(ok).is_empty(),
                "benign cmd={ok} got={:?}",
                extract(ok)
            );
        }
    }

    #[test]
    fn r19_trap_handlers_namerefs_and_builtin_wrappers() {
        for bad in [
            "trap 'git commit -am x' EXIT && true",
            "trap 'git commit -am x' EXIT",
            "trap -- 'git commit -am x' EXIT",
            "trap 'PATH=/alt' DEBUG && git status",
            "trap 'cd /dirty' ERR && git commit -am x",
            "trap \"$CMD\" EXIT && git status",
            "eval 'git commit -am x'",
            "declare -n REF=PATH && printf -v REF %s /example && git status",
            "typeset -n REF=PATH && git status",
            "local -n REF=PATH && git status",
            "declare -gn REF && git status",
            "typeset -T PATH path && git status",
            "declare \"$F\" REF=PATH && git status",
            "export -f foo && git status",
            "declare -fx foo && git status",
            "printf -v 'PATH[0]' %s /example && git status",
            "read 'PATH[0]' <<< /example && git status",
            "unset 'PATH[0]' && git status",
            "(( PATH = 1 )) && git status",
            "(( PATH++ )) && git status",
            "for (( PATH = 0; PATH < 1; PATH++ )); do git status; done",
            "builtin -- mapfile -t PATH < f && git status",
            "builtin -- declare -n REF=PATH && git status",
            "builtin -- trap 'git commit -am x' EXIT && true",
            "noglob trap 'git commit -am x' EXIT && true",
            "time -p git commit -am x",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad} got={got:?}");
            assert!(
                matches!(
                    got[0].scope,
                    GitCommitScope::Unsupported(_) | GitCommitScope::WorktreeAll
                ),
                "cmd={bad} got={got:?}"
            );
        }
        // Inherited BASH_FUNC_* must fail closed even in open mode (not trust live git builtins)!
        let parsed_bf = parse_shell_command_with_env(
            "git status",
            [(
                std::ffi::OsString::from("BASH_FUNC_git%%"),
                std::ffi::OsString::from("() { :; }"),
            )],
        );
        let bf_got = extract_git_commits(&parsed_bf, Path::new("/repo"));
        assert_eq!(bf_got.len(), 1, "BASH_FUNC_git%% got={bf_got:?}");
        assert!(matches!(bf_got[0].scope, GitCommitScope::Unsupported(_)));

        // Benign trap read-only/reset/ignore, benign arithmetic, and command -v controls ALLOW!
        for ok in [
            "trap && git status",
            "trap -l && git status",
            "trap -p && git status",
            "trap -p EXIT && git status",
            "trap - EXIT && git status",
            "trap -- - EXIT && git status",
            "trap '' INT && git status",
            "trap -- '' INT && git status",
            "trap 0 EXIT && git status",
            "trap EXIT && git status",
            "trap 'rm -f /tmp/my.lock' EXIT && echo ok",
            "(( x = 1 )) && git status",
            "command -v cd && git status",
            "declare -r FOO=1 && git status",
        ] {
            assert!(
                extract(ok).is_empty(),
                "benign cmd={ok} got={:?}",
                extract(ok)
            );
        }

        // `builtin -- cd /dirty && git commit -am x` must track `/dirty`!
        let bcd = extract("builtin -- cd /dirty && git commit -am x");
        assert_eq!(bcd.len(), 1);
        assert_eq!(bcd[0].dir, PathBuf::from("/dirty"));
    }

    #[test]
    fn r20_brace_expansion_trap_and_recursive_arith_eval() {
        // 1. Word-start brace expansion, globs, and `shopt -sq expand_aliases`!
        for bad in [
            "trap {'git commit -am x',EXIT} && true",
            "{'git',commit,-am,x}",
            "git {status,commit} -am x",
            "export {A,PATH}=/alt && git status",
            "declare {-n,REF=PATH} && git status",
            "mapfile -t {A,PATH} < f && git status",
            "shopt -sq expand_aliases && git status",
            "cd /tmp/d* && git commit -am x",
            // 2. Recursive Bash arithmetic evaluation of unknown variables!
            "X='PATH=1' && (( X )) && git status",
            "X='PATH=1' && (( Y = X )) && git status",
            "X='PATH=1' && (( X += 1 )) && git status",
            "X='PATH=1' && : $(( X )) && git status",
            "X='PATH=1' && echo ok > \"$(( X ))\" && git status",
            "X='PATH=1' && let X && git status",
            "X='PATH=1' && let 'a=X' && git status",
            "X='PATH=1' && declare -i Y=X && git status",
            "X='PATH=1' && declare -i Y && Y=X && git status",
            "X='PATH=1' && typeset -i Y=X && git status",
            "X='PATH=1' && local -i Y=X && git status",
            "X='PATH=1' && [[ X -eq 0 ]] && git status",
            "X='PATH=1' && [[ -v A[X] ]] && git status",
            "X='PATH=1' && [ -v 'A[X]' ] && git status",
            "X='PATH=1' && : \"${A:X}\" && git status",
            "X='PATH=1' && : \"${A:0:X}\" && git status",
            "X='PATH=1' && A[X]=1 && git status",
            "X='PATH=1' && : \"${A[X]}\" && git status",
            "X='PATH=1' && : \"${#A[X]}\" && git status",
            "X='PATH=1' && unset 'A[X]' && git status",
            "X='PATH=1' && printf -v 'A[X]' %s 1 && git status",
            "trap {--,'git commit -am x',EXIT} && true",
            "trap {$'git commit -am x',EXIT} && true",
            "X='PATH=1' && : \"$[ X ]\" && git status",
            "X='PATH=1' && : $[ X ] && git status",
            "X='PATH=1' && : \"${@:X}\" && git status",
            "X='PATH=1' && T='A[X]' && : \"${!T}\" && git status",
            "X='PATH=1' && A=( [X]=1 ) && git status",
            "X='PATH=1' && if (( X )); then git status; fi",
            "let 'a=1, PATH=2' && git status",
            "T='A[X]' && [[ -v \"$T\" ]] && git status",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad} got={got:?}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }

        // Benign controls: compound `{ ... }`, `{}` placeholder, `HEAD@{1}`, pure numeric arith, `$#`/`$?`, non-git arith!
        for ok in [
            "{ echo a,b; } && git status",
            "git show HEAD@{1}",
            "(( 1 + 2 )) && git status",
            "(( x = 1 )) && git status",
            "if (( 1 + 2 )); then git status; fi",
            "echo $(( 1 + 2 )) && git status",
            "[[ $# -eq 0 ]] && git status",
            "[[ $? -ne 0 ]] && git status",
            "[[ -v A[0] ]] && git status",
            ": \"${A:0:3}\" && git status",
            ": \"${@:1:2}\" && git status",
            ": \"${A:-default}\" && git status",
            ": \"${A[0]}\" && git status",
            ": \"${A[@]}\" && git status",
            ": \"${!ARR[@]}\" && git status",
            "A[0]=1 && git status",
            "A=( [0]=1 ) && git status",
            "let 'x=1' && git status",
            "(( i++ )) && echo hi",
            "shopt -q expand_aliases && git status",
        ] {
            assert!(
                extract(ok).is_empty(),
                "benign cmd={ok} got={:?}",
                extract(ok)
            );
        }
    }

    #[test]
    fn r21_tracked_arith_lhs_and_nested_subscript_taint() {
        let extract = |cmd: &str| {
            extract_git_commits(
                &parse_shell_command_with_env(cmd, std::iter::empty()),
                Path::new("/repo"),
            )
        };
        for bad in [
            "A=abcdef && echo \"${A:PATH=1}\" && git status",
            "A=abcdef && echo \"${A:0:PATH=1}\" && git status",
            "A=abcdef && echo \"${A:GIT_INDEX_FILE=1}\" && git status",
            "A=abcdef && echo \"${A:CDPATH=1}\" && git status",
            "echo \"${A[PATH=1]}\" && git status",
            "A[PATH=1]=0 && git status",
            "declare 'A[PATH=1]=0' && git status",
            "unset 'A[PATH=1]' && git status",
            "[[ PATH=1 -eq 0 ]] && git status",
            "[[ -v A[PATH=1] ]] && git status",
            "A=( [PATH=1]=0 ) && git status",
            "echo \"${A[${B:-PATH=1}]}\" && git status",
            "echo \"${A[${X}]}\" && git status",
            "echo \"${A[0}\" && git status",
            "(( BASH_ENV = 1 )) && bash -c 'git status'",
            "X='BASH_ENV=1' && (( X )) && bash -c 'git status'",
            "A=abcdef && echo \"${A:SHELLOPTS=1}\" && bash -c 'git status'",
        ] {
            let got = extract(bad);
            assert_eq!(got.len(), 1, "cmd={bad} got={got:?}");
            assert!(
                matches!(got[0].scope, GitCommitScope::Unsupported(_)),
                "cmd={bad} got={got:?}"
            );
        }

        // Pure benign non-tracked LHS write inside arithmetic stays clean.
        for ok in [
            "A=abcdef && echo \"${A:x=1}\" && git status",
            "echo \"${A[x=0]}\" && git status",
            "A[x=0]=1 && git status",
        ] {
            assert!(
                extract(ok).is_empty(),
                "benign cmd={ok} got={:?}",
                extract(ok)
            );
        }
    }
}
