//! Subcommand flag, pathspec, and live Git builtin parser for `git commit` pre-tool screening.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use crate::hooks::edit_git::SCRUB_GIT_ENV;

pub(crate) const ERR_UNSUPPORTED_DYNAMIC_ARG: &str =
    "dynamic shell expansion in git commit arguments cannot be screened safely";
const ERR_UNSUPPORTED_PATHSPEC_FILE: &str =
    "git commit --pathspec-from-file cannot be screened statically";
const ERR_UNSUPPORTED_INTERACTIVE: &str =
    "interactive git commit (-p/--patch/--interactive) cannot be screened statically";
const ERR_UNSUPPORTED_COMMIT_OPT: &str =
    "unsupported git commit option cannot be screened statically";

const COMMIT_SHORT_VAL_FLAGS: &[u8] = b"mFCctU";
const COMMIT_SHORT_OPT_ATTACHED_FLAGS: &[u8] = b"uS";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitCommitScope {
    /// Plain `git commit` -> staged index (`--cached`).
    Index,
    /// `git commit -a` / `--all` -> all tracked worktree modifications.
    WorktreeAll,
    /// Path-limited commit (`git commit [opts] [--] <pathspec>...`).
    PathLimited {
        pathspecs: Vec<String>,
        include_index: bool,
    },
    /// Commit uses overrides or dynamic options that cannot be screened safely in-process.
    Unsupported(&'static str),
}

fn is_quoted_safe_metadata_long_flag(tok: &str) -> bool {
    matches!(tok, "--message" | "--author" | "--date" | "--trailer")
}

const COMMIT_LONG_VAL_FLAGS: &[&str] = &[
    "--message",
    "--file",
    "--reuse-message",
    "--reedit-message",
    "--fixup",
    "--squash",
    "--author",
    "--date",
    "--template",
    "--cleanup",
    "--trailer",
    "--unified",
    "--inter-hunk-context",
];

fn is_commit_long_val_flag(tok: &str) -> bool {
    COMMIT_LONG_VAL_FLAGS.contains(&tok)
}

fn is_commit_safe_long_flag(tok: &str) -> bool {
    let base = tok.split_once('=').map_or(tok, |(k, _)| k);
    if tok.contains('=') && is_commit_long_val_flag(base) {
        return true;
    }
    let stem = base
        .strip_prefix("--no-")
        .or_else(|| base.strip_prefix("--"))
        .unwrap_or("");
    let symmetric_bool = [
        "amend",
        "edit",
        "signoff",
        "verify",
        "quiet",
        "verbose",
        "dry-run",
        "short",
        "branch",
        "ahead-behind",
        "porcelain",
        "long",
        "null",
        "status",
        "allow-empty",
        "allow-empty-message",
        "reset-author",
        "post-rewrite",
        "gpg-sign",
        "untracked-files",
        "pathspec-file-nul",
    ]
    .contains(&stem);
    symmetric_bool
        || base.strip_prefix("--no-").is_some_and(|s| {
            matches!(s, "interactive" | "patch" | "pathspec-from-file")
                || is_commit_long_val_flag(&format!("--{s}"))
        })
}

#[derive(Default)]
struct CommitFlagState {
    commit_all: bool,
    include_index: bool,
    pathspecs: Vec<String>,
    unsupported: Option<&'static str>,
}

pub(crate) fn parse_commit_flags(
    args: &[String],
    dyn_flags: &[bool],
    unq_flags: &[bool],
) -> Option<GitCommitScope> {
    let mut st = CommitFlagState::default();
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        let tok_dyn = dyn_flags.get(i).copied().unwrap_or(false);
        let tok_unq = unq_flags.get(i).copied().unwrap_or(false);
        if tok == "--" && !tok_dyn {
            if dyn_flags[i + 1..].iter().any(|&d| d) {
                st.unsupported.get_or_insert(ERR_UNSUPPORTED_DYNAMIC_ARG);
            }
            st.pathspecs.extend(args[i + 1..].iter().cloned());
            break;
        }
        if (tok == "-h" || tok == "--help") && !tok_dyn {
            return None;
        }
        i += parse_commit_token(
            tok,
            tok_dyn,
            tok_unq,
            dyn_flags.get(i + 1).copied().unwrap_or(false),
            unq_flags.get(i + 1).copied().unwrap_or(false),
            &mut st,
        )?;
    }
    if let Some(reason) = st.unsupported {
        return Some(GitCommitScope::Unsupported(reason));
    }
    if !st.pathspecs.is_empty() {
        return Some(GitCommitScope::PathLimited {
            pathspecs: st.pathspecs,
            include_index: st.include_index || st.commit_all,
        });
    }
    Some(if st.commit_all {
        GitCommitScope::WorktreeAll
    } else {
        GitCommitScope::Index
    })
}

fn parse_commit_token(
    tok: &str,
    tok_dyn: bool,
    tok_unq: bool,
    next_dyn: bool,
    next_unq: bool,
    st: &mut CommitFlagState,
) -> Option<usize> {
    if tok_dyn {
        return parse_dynamic_commit_token(tok, tok_unq, st);
    }
    match tok {
        "--all" => {
            st.commit_all = true;
            Some(1)
        }
        "--no-all" => {
            st.commit_all = false;
            Some(1)
        }
        "--include" => {
            st.include_index = true;
            Some(1)
        }
        "--only" | "--no-include" | "--no-only" => {
            st.include_index = false;
            Some(1)
        }
        "--pathspec-from-file" => {
            st.unsupported.get_or_insert(ERR_UNSUPPORTED_PATHSPEC_FILE);
            Some(2)
        }
        t if t.starts_with("--pathspec-from-file=") => {
            st.unsupported.get_or_insert(ERR_UNSUPPORTED_PATHSPEC_FILE);
            Some(1)
        }
        "--interactive" | "--patch" => {
            st.unsupported.get_or_insert(ERR_UNSUPPORTED_INTERACTIVE);
            Some(1)
        }
        t if is_commit_long_val_flag(t) => {
            if next_unq || (next_dyn && !is_quoted_safe_metadata_long_flag(t)) {
                st.unsupported.get_or_insert(ERR_UNSUPPORTED_DYNAMIC_ARG);
            }
            Some(2)
        }
        t if t.starts_with("--") => {
            if !is_commit_safe_long_flag(t) {
                st.unsupported.get_or_insert(ERR_UNSUPPORTED_COMMIT_OPT);
            }
            Some(1)
        }
        t if t.starts_with('-') && t.len() > 1 => {
            apply_short_cluster(&t[1..], next_dyn, next_unq, st)
        }
        _ => {
            st.pathspecs.push(tok.to_owned());
            Some(1)
        }
    }
}

fn parse_dynamic_commit_token(tok: &str, tok_unq: bool, st: &mut CommitFlagState) -> Option<usize> {
    let ok_eq_meta = !tok_unq
        && tok
            .split_once('=')
            .is_some_and(|(k, _)| is_quoted_safe_metadata_long_flag(k));
    if ok_eq_meta {
        return Some(1);
    }
    let ok_short_m = !tok_unq
        && tok
            .strip_prefix('-')
            .is_some_and(|s| !s.starts_with('-') && s.contains('m'));
    if ok_short_m {
        return apply_short_cluster(&tok[1..], false, false, st);
    }
    st.unsupported.get_or_insert(ERR_UNSUPPORTED_DYNAMIC_ARG);
    Some(1)
}

fn apply_short_cluster(
    short: &str,
    next_dyn: bool,
    next_unq: bool,
    st: &mut CommitFlagState,
) -> Option<usize> {
    let mut consumes_next = false;
    let bytes = short.as_bytes();
    for (idx, &ch) in bytes.iter().enumerate() {
        match ch {
            b'h' => return None,
            b'a' => st.commit_all = true,
            b'i' => st.include_index = true,
            b'o' => st.include_index = false,
            b'p' => {
                st.unsupported.get_or_insert(ERR_UNSUPPORTED_INTERACTIVE);
            }
            b'q' | b'v' | b's' | b'e' | b'n' | b'z' => {}
            _ if COMMIT_SHORT_VAL_FLAGS.contains(&ch) => {
                consumes_next = idx + 1 == bytes.len();
                if consumes_next && (next_unq || (next_dyn && ch != b'm')) {
                    st.unsupported.get_or_insert(ERR_UNSUPPORTED_DYNAMIC_ARG);
                }
                break;
            }
            _ if COMMIT_SHORT_OPT_ATTACHED_FLAGS.contains(&ch) => break,
            _ => {
                st.unsupported.get_or_insert(ERR_UNSUPPORTED_COMMIT_OPT);
            }
        }
    }
    Some(usize::from(consumes_next) + 1)
}

pub(crate) fn is_safe_commit_config_override(kv: &str) -> bool {
    let Some((key, _val)) = kv.split_once('=') else {
        return false;
    };
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "user.name"
            | "user.email"
            | "user.useconfigonly"
            | "commit.gpgsign"
            | "commit.cleanup"
            | "commit.verbose"
            | "commit.status"
            | "advice.statushints"
    )
}

pub(crate) fn is_alias_config_kv(kv: &str) -> bool {
    kv.split_once('=')
        .map_or(kv, |(k, _)| k)
        .trim()
        .to_ascii_lowercase()
        .starts_with("alias.")
}

pub(crate) fn is_unsupported_git_separate_val_flag(tok: &str) -> bool {
    matches!(
        tok,
        "--git-dir"
            | "--work-tree"
            | "--namespace"
            | "--super-prefix"
            | "--config-env"
            | "--attr-source"
    )
}

pub(crate) fn is_known_noarg_unsupported_global_flag(tok: &str) -> bool {
    let bare = tok.strip_prefix("--no-").or_else(|| tok.strip_prefix("--"));
    tok.contains('=')
        || matches!(
            tok,
            "--bare"
                | "--no-replace-objects"
                | "--no-lazy-fetch"
                | "--html-path"
                | "--man-path"
                | "--info-path"
                | "--exec-path"
        )
        || matches!(
            bare,
            Some("literal-pathspecs" | "glob-pathspecs" | "noglob-pathspecs" | "icase-pathspecs")
        )
}

struct LiveGitBuiltins {
    git_exe: Option<PathBuf>,
    builtins: Option<HashSet<String>>,
}

static LIVE_GIT_BUILTINS: OnceLock<LiveGitBuiltins> = OnceLock::new();
static LIVE_GIT_HAS_SUBMODULE: OnceLock<bool> = OnceLock::new();

fn resolve_path_git() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            return None;
        }
        let cand = dir.join("git");
        let Ok(meta) = std::fs::metadata(&cand) else {
            continue;
        };
        #[cfg(unix)]
        let exec_ok = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let exec_ok = true;
        if meta.is_file() && exec_ok {
            return Some(std::fs::canonicalize(&cand).unwrap_or(cand));
        }
    }
    None
}

fn matches_live_git_exe(git_argv0: &str, live_exe: Option<&Path>, path_override: bool) -> bool {
    if git_argv0 == "git" {
        !path_override && live_exe.is_some()
    } else {
        Path::new(git_argv0).is_absolute()
            && live_exe
                .is_some_and(|live| std::fs::canonicalize(git_argv0).ok().as_deref() == Some(live))
    }
}

fn run_git_list_cmds(kind: &str) -> Option<HashSet<String>> {
    let mut cmd = Command::new("git");
    cmd.env_remove("GIT_DIR").env_remove("GIT_WORK_TREE");
    for key in SCRUB_GIT_ENV.iter().copied().chain([
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
    ]) {
        cmd.env_remove(key);
    }
    let out = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg(format!("--list-cmds={kind}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| {
            std::str::from_utf8(&out.stdout)
                .ok()
                .and_then(parse_git_builtin_list)
        })
        .flatten()
}

pub(crate) fn parse_git_builtin_list(text: &str) -> Option<HashSet<String>> {
    let set: HashSet<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !matches!(*l, "commit" | "for-each-repo")
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .map(str::to_owned)
        .collect();
    (!set.is_empty()).then_some(set)
}

fn live_git_builtins() -> &'static LiveGitBuiltins {
    LIVE_GIT_BUILTINS.get_or_init(|| LiveGitBuiltins {
        git_exe: resolve_path_git(),
        builtins: run_git_list_cmds("builtins"),
    })
}

pub(crate) fn is_known_non_commit_git_builtin(
    git_argv0: &str,
    sub: &str,
    path_override: bool,
) -> bool {
    if matches!(sub, "commit" | "for-each-repo") {
        return false;
    }
    let info = live_git_builtins();
    matches_live_git_exe(git_argv0, info.git_exe.as_deref(), path_override)
        && info.builtins.as_ref().is_some_and(|set| set.contains(sub))
}

pub(crate) fn is_live_git_submodule_main(git_argv0: &str, path_override: bool) -> bool {
    let info = live_git_builtins();
    matches_live_git_exe(git_argv0, info.git_exe.as_deref(), path_override)
        && *LIVE_GIT_HAS_SUBMODULE
            .get_or_init(|| run_git_list_cmds("main").is_some_and(|s| s.contains("submodule")))
}
