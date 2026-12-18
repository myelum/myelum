//! Maps parsed `engram` subcommands and their stdin payloads into `OperationV1`.

use crate::contract::{
    BootArgs, CommitArgs, DecayArgs, DiffArgs, DomainError, ErrorCode, HistoryArgs, ImpactArgs,
    IndexArgs, InspectArgs, InspectKind, MatchArgs, MemorySearchArgs, MemorySetStatus, OperationV1,
    OutlineArgs, RollbackArgs,
};
use crate::transport::cli_args::{CliInspectKind, CliMemStatus, Command};
use crate::transport::cli_handoff::map_handoff_cmd;
use crate::transport::cli_ops::{new_uuid_v4, read_commit_changes_stdin};

/// Converts one non-operator subcommand into its wire operation (reads stdin where flagged).
pub(super) fn command_to_operation(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Boot { .. } | Command::MemorySearch(_) | Command::Decay(_) => {
            map_ledger_read_cmd(command)
        }
        Command::Sync {
            since,
            cursor,
            limit,
            exclude_session,
            session,
            ..
        } => Ok(OperationV1::Sync(crate::contract::SyncArgs {
            since,
            cursor,
            limit,
            exclude_session: session.or(exclude_session),
        })),
        Command::Match { path, exclude } => Ok(OperationV1::Match(MatchArgs { path, exclude })),
        Command::Impact(a) => Ok(OperationV1::Impact(ImpactArgs {
            paths: a.paths,
            blast: a.blast,
            reverse: a.reverse,
            error_symbols: a.error_symbols,
        })),
        Command::Outline { .. } | Command::Index(_) | Command::Commit(_) | Command::Rollback(_) => {
            map_source_and_write_cmd(command)
        }
        _ => map_history_and_inspect_cmd(command),
    }
}

fn map_ledger_read_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Boot {
            snapshot,
            as_of,
            focus,
            tags,
        } => Ok(OperationV1::Boot(BootArgs {
            snapshot,
            as_of,
            focus,
            tags,
        })),
        Command::MemorySearch(a) => Ok(OperationV1::MemorySearch(MemorySearchArgs {
            query: a.query_pos.or(a.query_flag).unwrap_or_default(),
            snapshot: a.snapshot,
            kind: a.kind.map(Into::into),
            story: a.story,
            path: a.path,
            status: match a.status {
                CliMemStatus::Active => MemorySetStatus::Active,
                CliMemStatus::Archived => MemorySetStatus::Archived,
                CliMemStatus::All => MemorySetStatus::All,
            },
            limit: a.limit,
            cursor: a.cursor,
        })),
        Command::Decay(a) => Ok(OperationV1::Decay(DecayArgs {
            snapshot: a.snapshot,
            as_of: a.as_of,
            kind: a.kind.map(Into::into),
            limit: a.limit,
            cursor: a.cursor,
        })),
        _ => Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command",
        )),
    }
}

fn map_source_and_write_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Outline {
            path_pos,
            path_flag,
            include_calls,
            limit,
            cursor,
        } => Ok(OperationV1::Outline(OutlineArgs {
            path: path_pos.or(path_flag).unwrap_or_default(),
            include_calls,
            limit,
            cursor,
        })),
        Command::Index(a) => Ok(OperationV1::Index(IndexArgs {
            path: a.path_pos.or(a.path_flag),
            cursor: a.cursor,
            all: a.all,
        })),
        Command::Commit(a) => {
            let a = *a;
            build_commit_op(
                a.message,
                a.expect_head,
                match a.request_id {
                    Some(id) => id,
                    None if a.dry_run => String::new(),
                    None => new_uuid_v4(),
                },
                a.actor,
                (a.empty, a.dry_run),
            )
        }
        Command::Rollback(a) => Ok(OperationV1::Rollback(RollbackArgs {
            expect_head: a.expect_head,
            request_id: a.request_id,
            target: a.target,
            actor: a.actor,
        })),
        _ => Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command",
        )),
    }
}

fn map_history_and_inspect_cmd(command: Command) -> Result<OperationV1, DomainError> {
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

fn build_commit_op(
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
