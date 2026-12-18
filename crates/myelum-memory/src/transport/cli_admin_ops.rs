//! Hidden `engram admin` operator commands: pin, promote, reject. Confirmed writes require a TTY
//! speed bump (D4) before the operator channel; every command builds a standard `RequestV1` and
//! goes through the one app dispatcher.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Subcommand;

use crate::app::{AppDispatcher, Capabilities, DispatchResult, SystemClock};
use crate::contract::{
    ChangeOp, CommitArgs, DomainError, ErrorCode, OperationV1, RequestBudget, RequestV1,
    WIRE_VERSION, validate_request,
};
use crate::store::ledger::LedgerStore;
use crate::store::roots::gc_root_registry;
use crate::store::{ProjectPaths, resolve_data_dir};
use crate::transport::cli_ops::{
    emit_domain_error, emit_ok_json, new_uuid_v4, resolve_bound_paths, write_stdout,
};

/// Hidden operator subcommands flattened into the top-level `Command` (reachable only via
/// `engram admin`; the prefix gate lives in `run_admin_ops`).
#[derive(Debug, Subcommand)]
pub(super) enum AdminCommand {
    /// Pin one memory into the boot prefix, or unpin with `--off` (confirms on a terminal).
    #[command(hide = true)]
    Pin {
        /// Memory ID to pin or unpin.
        id: String,
        /// Unpin instead of pin.
        #[arg(long)]
        off: bool,
    },
    /// Promote draft memories to full rows (confirms on a terminal).
    #[command(hide = true)]
    Promote {
        /// Memory IDs to promote.
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Reject memories by archiving them (confirms on a terminal).
    #[command(hide = true)]
    Reject {
        /// Memory IDs to archive.
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Prune nonexistent directory entries from `roots.json` atomically.
    #[command(name = "gc-roots", hide = true)]
    GcRoots {
        /// Report stale entries without modifying `roots.json`.
        #[arg(long)]
        dry_run: bool,
    },
}

/// Launch context shared by all admin operator commands.
pub(super) struct AdminCtx<'a> {
    pub root: Option<&'a Path>,
    pub budget: RequestBudget,
    pub read_only: bool,
    pub via_admin: bool,
}

/// Runs one hidden `engram admin` operator command and emits its wire envelope.
pub(super) fn cmd_admin_ops(ctx: AdminCtx<'_>, cmd: AdminCommand) -> ExitCode {
    match run_admin_ops(&ctx, cmd) {
        Ok(code) => code,
        Err(err) => emit_domain_error(&err),
    }
}

fn run_admin_ops(ctx: &AdminCtx<'_>, cmd: AdminCommand) -> Result<ExitCode, DomainError> {
    if !ctx.via_admin {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "use engram admin <cmd>",
        ));
    }
    if let AdminCommand::GcRoots { dry_run } = cmd {
        if ctx.read_only && !dry_run {
            return Err(DomainError::new(
                ErrorCode::PermissionDenied,
                "mutating operator command is disabled under --read-only",
            ));
        }
        let data_dir = resolve_data_dir()?;
        let res = gc_root_registry(&data_dir, dry_run)?;
        return Ok(emit_ok_json(serde_json::json!({
            "dryRun": dry_run,
            "kept": res.kept,
            "prunedCount": res.pruned.len(),
            "pruned": res.pruned,
        })));
    }
    run_confirmed(ctx, classify(cmd))
}

/// A confirmed operator commit built against live HEAD.
#[derive(Debug)]
struct ConfirmedCommit {
    message: String,
    changes: Vec<ChangeOp>,
}

/// Builds the commit payload for one admin command.
fn classify(cmd: AdminCommand) -> ConfirmedCommit {
    match cmd {
        AdminCommand::Pin { id, off } => ConfirmedCommit {
            message: format!("{} {id}", if off { "unpin" } else { "pin" }),
            changes: vec![ChangeOp::MemoryPin { id, pinned: !off }],
        },
        AdminCommand::Promote { ids } => ConfirmedCommit {
            message: format!("promote {}", ids.join(" ")),
            changes: ids
                .into_iter()
                .map(|id| ChangeOp::MemoryPromote { id })
                .collect(),
        },
        AdminCommand::Reject { ids } => ConfirmedCommit {
            message: format!("reject {}", ids.join(" ")),
            changes: ids
                .into_iter()
                .map(|id| ChangeOp::MemoryArchive { id })
                .collect(),
        },
        AdminCommand::GcRoots { .. } => unreachable!("gc-roots handled before classify"),
    }
}

/// Confirms on a terminal, then runs the write with `Capabilities::operator()` (D4).
fn run_confirmed(ctx: &AdminCtx<'_>, op: ConfirmedCommit) -> Result<ExitCode, DomainError> {
    if ctx.read_only {
        return Err(DomainError::new(
            ErrorCode::PermissionDenied,
            "mutating operator command is disabled under --read-only",
        ));
    }
    let paths = resolve_bound_paths(ctx.root)?;
    run_confirmed_at(paths, ctx.budget.clone(), op, confirm_operator)
}

/// Confirms the shown project id via `confirm`, reopens the ledger, proves it is still the
/// confirmed project, and dispatches the write.
fn run_confirmed_at(
    paths: ProjectPaths,
    budget: RequestBudget,
    op: ConfirmedCommit,
    confirm: impl FnOnce(&str) -> Result<(), DomainError>,
) -> Result<ExitCode, DomainError> {
    let project_id = LedgerStore::open_with_mode(paths.clone(), true)?
        .project_id()
        .to_owned();
    confirm(&project_id)?;
    let mut dispatcher =
        AppDispatcher::open(paths, Capabilities::operator(), Arc::new(SystemClock))?;
    // The path may resolve elsewhere after confirmation (e.g. a repointed data-dir symlink):
    // prove the reopened ledger is the confirmed project before any write (P1).
    if dispatcher.ledger()?.project_id() != project_id {
        return Err(DomainError::new(
            ErrorCode::PermissionDenied,
            "project changed after confirmation; refusing the operator write",
        ));
    }
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Commit(CommitArgs {
            expect_head: dispatcher.head_hash()?,
            request_id: new_uuid_v4(),
            message: op.message,
            actor: None,
            changes: op.changes,
            dry_run: false,
        }),
        budget,
    })?;
    Ok(dispatch_exit(dispatcher.dispatch(req)))
}

/// D4 speed bump: stdin and stderr must both be terminals and the typed line must equal the
/// first 8 characters of the project id. `request`, MCP, `admin commit` and `admin rollback`
/// never call this and never get the operator channel.
fn confirm_operator(project_id: &str) -> Result<(), DomainError> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(DomainError::new(
            ErrorCode::PermissionDenied,
            "operator confirmation requires a terminal on stdin and stderr",
        ));
    }
    let mut err = io::stderr().lock();
    write!(
        err,
        "Type the first 8 characters of project {project_id} to confirm: "
    )
    .and_then(|()| err.flush())
    .map_err(|_| DomainError::new(ErrorCode::IoError, "cannot write confirmation prompt"))?;
    let line = read_confirmation_line(&mut io::stdin().lock())?;
    let expected = project_id.get(..8).unwrap_or(project_id);
    if line.trim_end_matches(['\r', '\n']) != expected {
        return Err(DomainError::new(
            ErrorCode::PermissionDenied,
            "operator confirmation did not match the project id",
        ));
    }
    Ok(())
}

/// Reads exactly one bounded confirmation line from `reader` (never waits for EOF).
fn read_confirmation_line(reader: &mut impl BufRead) -> Result<String, DomainError> {
    let mut line = String::new();
    reader
        .by_ref()
        .take(1024)
        .read_line(&mut line)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "cannot read confirmation line"))?;
    Ok(line)
}

/// Writes the dispatched envelope to stdout and maps it to the stable exit code.
fn dispatch_exit(res: DispatchResult) -> ExitCode {
    if write_stdout(&res.json_with_lf).is_err() {
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    ExitCode::from(res.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_maps_to_memory_pin_commit() {
        let pin = classify(AdminCommand::Pin {
            id: "F1".to_owned(),
            off: false,
        });
        assert_eq!(pin.message, "pin F1");
        assert_eq!(
            pin.changes,
            vec![ChangeOp::MemoryPin {
                id: "F1".to_owned(),
                pinned: true
            }]
        );
        let unpin = classify(AdminCommand::Pin {
            id: "F1".to_owned(),
            off: true,
        });
        assert_eq!(unpin.message, "unpin F1");
        assert_eq!(
            unpin.changes,
            vec![ChangeOp::MemoryPin {
                id: "F1".to_owned(),
                pinned: false
            }]
        );
    }

    #[test]
    fn promote_and_reject_map_every_id() {
        let ids = vec!["F1".to_owned(), "F2".to_owned()];
        let promoted = classify(AdminCommand::Promote { ids: ids.clone() });
        assert_eq!(promoted.message, "promote F1 F2");
        assert_eq!(
            promoted.changes,
            vec![
                ChangeOp::MemoryPromote {
                    id: "F1".to_owned()
                },
                ChangeOp::MemoryPromote {
                    id: "F2".to_owned()
                }
            ]
        );
        let rejected = classify(AdminCommand::Reject { ids });
        assert_eq!(rejected.message, "reject F1 F2");
        assert_eq!(
            rejected.changes,
            vec![
                ChangeOp::MemoryArchive {
                    id: "F1".to_owned()
                },
                ChangeOp::MemoryArchive {
                    id: "F2".to_owned()
                }
            ]
        );
    }

    #[test]
    fn confirmation_reads_exactly_one_line() {
        let mut input = io::Cursor::new(b"abcd1234\nsecond line\n".to_vec());
        let line = read_confirmation_line(&mut input).unwrap();
        assert_eq!(line, "abcd1234\n");
        // The rest of the stream must stay unread: no wait for EOF (Ctrl-D).
        let mut rest = String::new();
        input.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "second line\n");
    }

    #[cfg(unix)]
    fn seed_unpinned_f1(paths: &ProjectPaths, head: String) {
        use crate::contract::{MemoryKind, VerificationStatus};
        let mut app =
            AppDispatcher::open(paths.clone(), Capabilities::full(), Arc::new(SystemClock))
                .unwrap();
        let req = validate_request(RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Commit(CommitArgs {
                expect_head: head,
                request_id: new_uuid_v4(),
                message: "seed F1".to_owned(),
                actor: None,
                changes: vec![ChangeOp::MemoryPut {
                    id: "F1".to_owned(),
                    kind: MemoryKind::Finding,
                    text: "unpinned in B".to_owned(),
                    pinned: false,
                    story: None,
                    origin: "agent".to_owned(),
                    verification_status: VerificationStatus::default(),
                    evidence: None,
                    supersedes: Vec::new(),
                    contradicts: Vec::new(),
                    scope_paths: Vec::new(),
                    title: None,
                    extra_evidence: Vec::new(),
                    draft: false,
                    expires_at: None,
                    session: None,
                }],
                dry_run: false,
            }),
            budget: RequestBudget::default(),
        })
        .unwrap();
        assert!(app.dispatch(req).ok);
    }

    /// P1 repro: the data dir is a symlink; while the prompt waits it is repointed at a
    /// second project registered for the same root. The write must be refused, B untouched.
    #[cfg(unix)]
    #[test]
    fn operator_write_refuses_project_swap_after_confirmation() {
        use std::os::unix::fs::symlink;

        use crate::contract::{InspectArgs, InspectKind};
        use crate::store::{build_project_paths, compute_project_key, compute_root_id};

        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        let canonical = std::fs::canonicalize(&root).unwrap();
        let pkey = compute_project_key(None, &canonical);
        let rid = compute_root_id(&canonical);
        let data_a = tmp.path().join("dataA");
        let data_b = tmp.path().join("dataB");
        let paths_a =
            build_project_paths(data_a.clone(), pkey.clone(), rid.clone(), canonical.clone());
        let paths_b =
            build_project_paths(data_b.clone(), pkey.clone(), rid.clone(), canonical.clone());
        let (id_a, _, _) = LedgerStore::init_or_register_root(&paths_a, 1_795_700_000).unwrap();
        let (id_b, head_b, _) =
            LedgerStore::init_or_register_root(&paths_b, 1_795_700_000).unwrap();
        assert_ne!(id_a, id_b);
        seed_unpinned_f1(&paths_b, head_b);

        let link = tmp.path().join("link");
        symlink(&data_a, &link).unwrap();
        let via_link = build_project_paths(link.clone(), pkey, rid, canonical);
        let swap = |shown: &str| {
            assert_eq!(shown, id_a, "prompt must show project A");
            std::fs::remove_file(&link).unwrap();
            symlink(&data_b, &link).unwrap();
            Ok(())
        };
        let op = classify(AdminCommand::Pin {
            id: "F1".to_owned(),
            off: false,
        });
        let err = run_confirmed_at(via_link, RequestBudget::default(), op, swap).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        // Project B must remain untouched: F1 is still unpinned.
        let mut check =
            AppDispatcher::open(paths_b, Capabilities::read_only(), Arc::new(SystemClock)).unwrap();
        let req = validate_request(RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Inspect(InspectArgs {
                snapshot: None,
                kind: InspectKind::Memory,
                id: "F1".to_owned(),
                verify_evidence: false,
            }),
            budget: RequestBudget::default(),
        })
        .unwrap();
        let res = check.dispatch(req);
        let val: serde_json::Value = serde_json::from_str(&res.json_with_lf).unwrap();
        assert_eq!(val["data"]["item"]["pinned"], false, "{val}");
    }
}
