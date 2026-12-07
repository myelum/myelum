//! AW9b: `handoff save --auto`: a tier-auto checkpoint of the dirty worktree, or a
//! `{skipped:"clean"}` ok envelope (no write) when the tree is clean.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;

use crate::app::{AppDispatcher, Capabilities, DispatchResult, SystemClock};
use crate::contract::{
    DomainError, EnvelopeOk, ErrorCode, HandoffArgs, HandoffResolveArgs, HandoffSaveArgs,
    HandoffTier, MAX_HANDOFF_FILES, OperationV1, RequestBudget, RequestV1, WIRE_VERSION,
    encode_envelope_with_lf, limits, validate_request, validate_text,
};
use crate::source::dirty::DirtyState;
use crate::store::ProjectPaths;
use crate::transport::cli_args::Command;
use crate::transport::cli_ops::{
    emit_domain_error, new_uuid_v4, parse_cli_handoff_checks, read_bounded_notes_file,
    read_bounded_notes_stdin, read_handoff_save_stdin, resolve_bound_paths, write_stdout,
};
use crate::transport::cli_values::CliHandoffSaveArgs;

/// Maps `handoff`, `handoff-save`, and `handoff-resolve` subcommands into `OperationV1`.
pub(super) fn map_handoff_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Handoff {
            id,
            story,
            include_resolved,
            limit,
            cursor,
        } => Ok(OperationV1::Handoff(HandoffArgs {
            id,
            story,
            include_resolved,
            limit,
            cursor,
        })),
        Command::HandoffSave(args) => {
            if args.stdin {
                return Ok(OperationV1::HandoffSave(Box::new(
                    read_handoff_save_stdin()?
                )));
            }
            let resolved_notes = if args.notes_stdin {
                Some(read_bounded_notes_stdin()?)
            } else {
                match args.notes_file {
                    Some(path) => Some(read_bounded_notes_file(&path)?),
                    None => args.notes,
                }
            };
            let checks = parse_cli_handoff_checks(&args.check, args.checks_json.as_deref())?;
            Ok(OperationV1::HandoffSave(Box::new(HandoffSaveArgs {
                request_id: args.request_id.unwrap_or_else(new_uuid_v4),
                story: args.story,
                branch: args.branch,
                session: args.session,
                harness: args.harness,
                model: args.model,
                token_count: args.token_count,
                summary: args.summary.unwrap_or_default(),
                completed: args.completed,
                next_steps: args.next_step,
                touched_files: args.file,
                open_questions: args.open_question,
                verification: args.verification,
                notes: resolved_notes,
                git_head: None,
                tracked_files: Vec::new(),
                checks,
                supersedes_id: args.supersedes_id,
                supersede_latest: args.supersede_latest,
                continues_session: args.continues_session,
                tier: None,
            })))
        }
        Command::HandoffResolve { id, request_id } => {
            Ok(OperationV1::HandoffResolve(HandoffResolveArgs {
                request_id: request_id.unwrap_or_else(new_uuid_v4),
                id,
            }))
        }
        _ => Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command variant",
        )),
    }
}

/// Runs `handoff save --auto`: probes the dirty tree, then saves a tier-auto checkpoint or skips.
pub(super) fn cmd_handoff_save_auto(
    root: Option<&Path>,
    budget: RequestBudget,
    args: CliHandoffSaveArgs,
) -> ExitCode {
    let input = AutoSaveInput {
        story: args.story,
        session: args.session,
        request_id: args.request_id,
    };
    match resolve_bound_paths(root).and_then(|paths| run_auto_save(paths, budget, input, None)) {
        Ok(res) => {
            if write_stdout(&res.json_with_lf).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(res.exit_code)
        }
        Err(err) => emit_domain_error(&err),
    }
}

/// What a caller of an auto checkpoint may choose; the rest is derived from the worktree.
struct AutoSaveInput {
    story: Option<String>,
    session: Option<String>,
    request_id: Option<String>,
}

/// Library entry for an auto checkpoint (the native hook calls it): the same behaviour as
/// `engram --root <root> handoff save --auto [--story S] [--session ID]` with the default budget
/// and a fresh request id. A clean tree answers the `{skipped:"clean"}` ok envelope and writes
/// nothing; `session` falls back to `ENGRAM_SESSION` only when it is `None`.
pub fn auto_checkpoint(
    root: &Path,
    story: Option<String>,
    session: Option<String>,
) -> Result<DispatchResult, DomainError> {
    auto_checkpoint_at(resolve_bound_paths(Some(root))?, story, session, None)
}

/// Deadline-bounded variant of [`auto_checkpoint`] for hook lifecycle events (e.g. `SessionEnd`).
pub fn auto_checkpoint_until(
    root: &Path,
    story: Option<String>,
    session: Option<String>,
    deadline: Instant,
) -> Result<DispatchResult, DomainError> {
    auto_checkpoint_at(
        resolve_bound_paths(Some(root))?,
        story,
        session,
        Some(deadline),
    )
}

/// [`auto_checkpoint`] for already resolved project paths.
fn auto_checkpoint_at(
    paths: ProjectPaths,
    story: Option<String>,
    session: Option<String>,
    deadline: Option<Instant>,
) -> Result<DispatchResult, DomainError> {
    let input = AutoSaveInput {
        story,
        session,
        request_id: None,
    };
    run_auto_save(paths, RequestBudget::default(), input, deadline)
}

fn run_auto_save(
    paths: ProjectPaths,
    budget: RequestBudget,
    input: AutoSaveInput,
    deadline: Option<Instant>,
) -> Result<DispatchResult, DomainError> {
    let mut dispatcher = match deadline {
        Some(limit) => {
            AppDispatcher::open_until(paths, Capabilities::full(), Arc::new(SystemClock), limit)?
        }
        None => AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?,
    };
    let session = input.session.clone().or_else(env_session);
    // A retry answers from its receipt: the worktree may have changed or become clean since.
    if let Some(request_id) = input.request_id.as_deref()
        && let Some(json_with_lf) = dispatcher.auto_save_replay(
            request_id,
            input.story.as_deref(),
            session.as_deref(),
            &budget,
        )?
    {
        return Ok(DispatchResult {
            json_with_lf,
            ok: true,
            exit_code: 0,
        });
    }
    let dirty = dispatcher.dirty_state()?;
    if dirty.is_clean() {
        return Ok(clean_skip_result());
    }
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::HandoffSave(Box::new(build_auto_args(&input, session, &dirty))),
        budget,
    })?;
    Ok(dispatcher.dispatch(req))
}

/// The clean-tree ok envelope; tiny enough to fit any admissible budget.
fn clean_skip_result() -> DispatchResult {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data: json!({ "skipped": "clean" }),
        truncated: false,
    };
    let json_with_lf = encode_envelope_with_lf(&env)
        .map(|(encoded, _)| encoded)
        .unwrap_or_else(|_| {
            "{\"v\":1,\"ok\":true,\"data\":{\"skipped\":\"clean\"},\"truncated\":false}\n"
                .to_owned()
        });
    DispatchResult {
        json_with_lf,
        ok: true,
        exit_code: 0,
    }
}

/// Builds the tier-auto save from the dirty state; only `--story`, `--session` (or its resolved
/// fallback) and `--request-id` come from the caller, the rest is derived from the worktree.
fn build_auto_args(
    input: &AutoSaveInput,
    session: Option<String>,
    dirty: &DirtyState,
) -> HandoffSaveArgs {
    let branch_label = dirty.branch.as_deref().unwrap_or("unknown branch");
    // A truncated probe only knows lower bounds, so no count is stated as exact.
    let plus = if dirty.truncated { "+" } else { "" };
    let summary = format!(
        "Auto checkpoint on {branch_label}: {}{plus} modified, {}{plus} deleted, {}{plus} untracked",
        dirty.modified.len(),
        dirty.deleted.len(),
        dirty.untracked.len()
    );
    HandoffSaveArgs {
        request_id: input.request_id.clone().unwrap_or_else(new_uuid_v4),
        story: input.story.clone(),
        branch: dirty.branch.clone(),
        session,
        harness: None,
        model: None,
        token_count: None,
        summary,
        completed: Vec::new(),
        next_steps: Vec::new(),
        touched_files: dirty.touched_files(MAX_HANDOFF_FILES),
        open_questions: Vec::new(),
        verification: None,
        notes: None,
        git_head: dirty.head.clone(),
        tracked_files: Vec::new(),
        checks: Vec::new(),
        supersedes_id: None,
        supersede_latest: false,
        continues_session: None,
        tier: Some(HandoffTier::Auto),
    }
}

/// `ENGRAM_SESSION` fallback, kept only when it passes the handoff session field rules.
fn env_session() -> Option<String> {
    let value = std::env::var("ENGRAM_SESSION").ok()?;
    validate_text(
        &value,
        "handoff.session",
        limits::SESSION_FIELD,
        false,
        true,
    )
    .ok()?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use serde_json::Value;

    use super::*;
    use crate::store::ledger::LedgerStore;
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};

    fn git(repo: &Path, home: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", home)
            .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
            .args(args)
            .current_dir(repo)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "git {args:?} failed");
    }

    /// A registered Git worktree on branch `hook-branch` with one committed file.
    fn clean_repo() -> (tempfile::TempDir, ProjectPaths) {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        git(
            &root,
            tmp.path(),
            &["-c", "init.defaultBranch=hook-branch", "init", "-q"],
        );
        fs::write(root.join("src/a.rs"), "pub fn a() {}\n").unwrap();
        git(&root, tmp.path(), &["add", "src/a.rs"]);
        git(&root, tmp.path(), &["commit", "-q", "-m", "seed"]);
        let root = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &root),
            compute_root_id(&root),
            root,
        );
        LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        (tmp, paths)
    }

    fn envelope(res: &DispatchResult) -> Value {
        assert!(res.json_with_lf.ends_with('\n'), "envelope must end in LF");
        serde_json::from_str(&res.json_with_lf).unwrap()
    }

    fn saved_handoffs(paths: &ProjectPaths) -> Vec<Value> {
        let mut reader = AppDispatcher::open(
            paths.clone(),
            Capabilities::read_only(),
            Arc::new(SystemClock),
        )
        .unwrap();
        let req = validate_request(RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Handoff(HandoffArgs {
                id: None,
                story: None,
                include_resolved: false,
                limit: None,
                cursor: None,
            }),
            budget: RequestBudget::default(),
        })
        .unwrap();
        let resp: Value = serde_json::from_str(&reader.dispatch(req).json_with_lf).unwrap();
        assert_eq!(resp["ok"], true, "{resp}");
        resp["data"]["items"].as_array().unwrap().clone()
    }

    #[test]
    fn auto_checkpoint_skips_a_clean_tree_without_writing() {
        let (_tmp, paths) = clean_repo();

        let res =
            auto_checkpoint_at(paths.clone(), None, Some("sess-hook".to_owned()), None).unwrap();

        assert!(res.ok && res.exit_code == 0, "{}", res.json_with_lf);
        let env = envelope(&res);
        assert_eq!(env["ok"], true, "{env}");
        assert_eq!(env["data"]["skipped"], "clean", "{env}");
        assert!(
            saved_handoffs(&paths).is_empty(),
            "a clean skip must not write a handoff"
        );
    }

    #[test]
    fn auto_checkpoint_saves_a_dirty_tree_as_a_tier_auto_handoff() {
        let (_tmp, paths) = clean_repo();
        fs::write(
            paths.root_path.join("src/a.rs"),
            "pub fn a() { /* changed */ }\n",
        )
        .unwrap();
        fs::write(paths.root_path.join("notes.txt"), "untracked\n").unwrap();

        let res =
            auto_checkpoint_at(paths.clone(), None, Some("sess-hook".to_owned()), None).unwrap();

        assert!(res.ok && res.exit_code == 0, "{}", res.json_with_lf);
        let env = envelope(&res);
        assert!(env["data"].get("skipped").is_none(), "{env}");
        let id = env["data"]["handoffId"].as_str().unwrap().to_owned();
        let items = saved_handoffs(&paths);
        assert_eq!(items.len(), 1, "{items:?}");
        let item = &items[0];
        assert_eq!(item["handoffId"], id.as_str(), "{item}");
        assert_eq!(item["tier"], "auto", "{item}");
        assert_eq!(item["session"], "sess-hook", "{item}");
        assert_eq!(item["branch"], "hook-branch", "{item}");
        assert_eq!(
            item["summary"],
            "Auto checkpoint on hook-branch: 1 modified, 0 deleted, 1 untracked"
        );

        // A second checkpoint of the identical dirty tree returns skipped="unchanged".
        let unchanged =
            auto_checkpoint_at(paths.clone(), None, Some("sess-hook".to_owned()), None).unwrap();
        assert!(unchanged.ok, "{}", unchanged.json_with_lf);
        let unchanged_env = envelope(&unchanged);
        assert_eq!(
            unchanged_env["data"]["skipped"], "unchanged",
            "{unchanged_env}"
        );
        assert_eq!(unchanged_env["data"]["handoffId"], id.as_str());

        // Touching a new file produces a fresh checkpoint superseding the first.
        fs::write(paths.root_path.join("extra.txt"), "more\n").unwrap();
        let again =
            auto_checkpoint_at(paths.clone(), None, Some("sess-hook".to_owned()), None).unwrap();
        assert!(again.ok, "{}", again.json_with_lf);
        assert_ne!(envelope(&again)["data"]["handoffId"], id.as_str());
    }
}
