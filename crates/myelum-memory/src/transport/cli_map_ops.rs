//! History, diff, inspect, and commit subcommand mappers for `cli_map`.

use crate::contract::{
    CommitArgs, DiffArgs, DomainError, HistoryArgs, InspectArgs, InspectKind, OperationV1,
};
use crate::transport::cli_args::{CliInspectKind, Command};
use crate::transport::cli_handoff::map_handoff_cmd;
use crate::transport::cli_ops::read_commit_changes_stdin;

pub(super) fn map_history_and_inspect_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::History {
            snapshot,
            limit,
            cursor,
        } => Ok(OperationV1::History(HistoryArgs {
            snapshot,
            limit,
            cursor,
        })),
        Command::Diff {
            from,
            to,
            limit,
            cursor,
        } => Ok(OperationV1::Diff(DiffArgs {
            from,
            to,
            limit,
            cursor,
        })),
        Command::Inspect {
            kind,
            id_pos,
            id_flag,
            snapshot,
            verify_evidence,
        } => {
            let resolved_kind = match kind.unwrap_or(CliInspectKind::Memory) {
                CliInspectKind::Memory => InspectKind::Memory,
            };
            Ok(OperationV1::Inspect(InspectArgs {
                snapshot,
                kind: resolved_kind,
                id: id_pos.or(id_flag).unwrap_or_default(),
                verify_evidence,
            }))
        }
        other => map_handoff_cmd(other),
    }
}

pub(super) fn build_commit_op(
    message: String,
    expect_head: String,
    request_id: String,
    actor: Option<String>,
    flags: (bool, bool),
) -> Result<OperationV1, DomainError> {
    let (empty, dry_run) = flags;
    let changes = read_commit_changes_stdin(empty)?;
    Ok(OperationV1::Commit(CommitArgs {
        expect_head,
        request_id,
        message,
        actor,
        changes,
        dry_run,
    }))
}
