//! AW9b: `handoff save --auto` — a tier-auto checkpoint of the dirty worktree, or a
//! `{skipped:"clean"}` ok envelope (no write) when the tree is clean.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::json;

use crate::app::{AppDispatcher, Capabilities, DispatchResult, SystemClock};
use crate::contract::{
    DomainError, EnvelopeOk, ErrorCode, HandoffArgs, HandoffResolveArgs, HandoffSaveArgs,
    HandoffTier, MAX_HANDOFF_FILES, OperationV1, RequestBudget, RequestV1, WIRE_VERSION,
    encode_envelope_with_lf, limits, validate_request, validate_text,
};
use crate::source::dirty::DirtyState;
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
    match run_auto_save(root, budget, args) {
        Ok(res) => {
            if write_stdout(&res.json_with_lf).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(res.exit_code)
        }
        Err(err) => emit_domain_error(&err),
    }
}

fn run_auto_save(
    root: Option<&Path>,
    budget: RequestBudget,
    args: CliHandoffSaveArgs,
) -> Result<DispatchResult, DomainError> {
    let paths = resolve_bound_paths(root)?;
    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?;
    let session = args.session.clone().or_else(env_session);
    // A retry answers from its receipt: the worktree may have changed or become clean since.
    if let Some(request_id) = args.request_id.as_deref()
        && let Some(json_with_lf) = dispatcher.auto_save_replay(
            request_id,
            args.story.as_deref(),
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
        op: OperationV1::HandoffSave(Box::new(build_auto_args(&args, session, &dirty))),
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
    args: &CliHandoffSaveArgs,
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
        request_id: args.request_id.clone().unwrap_or_else(new_uuid_v4),
        story: args.story.clone(),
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
