//! Hidden `engram admin` operator commands (v1.6 W3/S3): policy, pin, review, promote, reject,
//! capture, quirk. Confirmed writes require a TTY speed bump (D4) before the operator channel;
//! every command here builds a standard `RequestV1` and goes through the one app dispatcher.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Subcommand, ValueEnum};

use crate::app::{AppDispatcher, Capabilities, DispatchResult, SystemClock};
use crate::contract::{
    CaptureArgs, CaptureTestArgs, CaptureTestOutcome, ChangeOp, CommitArgs, DomainError, ErrorCode,
    OperationV1, QuirkAddArgs, QuirkListArgs, QuirkRemoveArgs, RequestBudget, RequestV1,
    ReviewArgs, SettingKey, SettingsArgs, SettingsSetArgs, WIRE_VERSION, validate_request,
};
use crate::store::ProjectPaths;
use crate::store::ledger::LedgerStore;
use crate::transport::cli_ops::{
    emit_domain_error, new_uuid_v4, open_dispatcher, resolve_bound_paths, write_stdout,
};

/// Hidden operator subcommands flattened into the top-level `Command` (reachable only via
/// `engram admin`; the prefix gate lives in `run_admin_ops`).
#[derive(Debug, Subcommand)]
pub(super) enum AdminCommand {
    /// Show or set project policy settings (`set` confirms on a terminal).
    #[command(hide = true)]
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Pin one memory into the boot prefix, or unpin with `--off` (confirms on a terminal).
    #[command(hide = true)]
    Pin {
        /// Memory ID to pin or unpin.
        id: String,
        /// Unpin instead of pin.
        #[arg(long)]
        off: bool,
    },
    /// Operator triage listing of drafts, nominations, and conflicts.
    #[command(hide = true)]
    Review {
        /// Maximum items per section (1..=200, default 50).
        #[arg(long)]
        limit: Option<usize>,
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
    /// Capture recent git commits or one test outcome into draft findings.
    #[command(hide = true)]
    Capture {
        /// Number of recent git commits to import (1..=20).
        #[arg(long)]
        commits: Option<usize>,
        /// Test name (together with --test-outcome and --test-path).
        #[arg(long, requires_all = ["test_outcome", "test_path"])]
        test_name: Option<String>,
        /// Test outcome (together with --test-name and --test-path).
        #[arg(long, requires_all = ["test_name", "test_path"])]
        test_outcome: Option<CliCaptureOutcome>,
        /// Root-relative test file path (together with --test-name and --test-outcome).
        #[arg(long, requires_all = ["test_name", "test_outcome"])]
        test_path: Option<String>,
    },
    /// List, add, or remove owner-maintained machine quirks.
    #[command(hide = true)]
    Quirk {
        #[command(subcommand)]
        action: QuirkAction,
    },
}

/// `engram admin policy` actions.
#[derive(Debug, Subcommand)]
pub(super) enum PolicyAction {
    /// Show effective project policy settings.
    Show,
    /// Set one policy value (operator, TTY-confirmed).
    Set {
        /// Setting key (e.g. `agentWrites`, `pinPolicy`, `draftTtlDays`).
        key: String,
        /// New value for the key.
        value: String,
    },
}

/// `engram admin quirk` actions.
#[derive(Debug, Subcommand)]
pub(super) enum QuirkAction {
    /// List machine quirks oldest-first.
    List,
    /// Add one machine quirk (operator, TTY-confirmed).
    Add {
        /// Quirk text (1..=300 bytes).
        text: String,
        /// Optional lowercase tag (repeatable, max 4).
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// Remove one machine quirk by ID (operator, TTY-confirmed).
    Remove {
        /// Quirk ID (`Q-<8 hex>`).
        id: String,
    },
}

/// CLI spelling of the `capture` test outcome.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliCaptureOutcome {
    Pass,
    Fail,
}

impl From<CliCaptureOutcome> for CaptureTestOutcome {
    fn from(v: CliCaptureOutcome) -> Self {
        match v {
            CliCaptureOutcome::Pass => Self::Pass,
            CliCaptureOutcome::Fail => Self::Fail,
        }
    }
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
    match classify(cmd)? {
        AdminOp::Plain(op) => run_plain(ctx, op),
        AdminOp::Confirmed(op) => run_confirmed(ctx, op),
    }
}

/// One classified admin command: how it reaches the dispatcher.
#[derive(Debug)]
enum AdminOp {
    /// Reads and `capture`: standard CLI capabilities, no confirmation.
    Plain(OperationV1),
    /// TTY-confirmed operator write.
    Confirmed(ConfirmedOp),
}

/// A confirmed operator write: a plain request or a commit built against live HEAD.
#[derive(Debug)]
enum ConfirmedOp {
    Request(OperationV1),
    Commit {
        message: String,
        changes: Vec<ChangeOp>,
    },
}

/// Builds the wire operation for one admin command (generates request ids, parses keys).
fn classify(cmd: AdminCommand) -> Result<AdminOp, DomainError> {
    Ok(match cmd {
        AdminCommand::Policy { action } => match action {
            PolicyAction::Show => AdminOp::Plain(OperationV1::Settings(SettingsArgs {})),
            PolicyAction::Set { key, value } => AdminOp::Confirmed(ConfirmedOp::Request(
                OperationV1::SettingsSet(SettingsSetArgs {
                    request_id: new_uuid_v4(),
                    key: SettingKey::parse_str(&key)?,
                    value,
                }),
            )),
        },
        AdminCommand::Pin { id, off } => AdminOp::Confirmed(ConfirmedOp::Commit {
            message: format!("{} {id}", if off { "unpin" } else { "pin" }),
            changes: vec![ChangeOp::MemoryPin { id, pinned: !off }],
        }),
        AdminCommand::Review { limit } => AdminOp::Plain(OperationV1::Review(ReviewArgs { limit })),
        AdminCommand::Promote { ids } => AdminOp::Confirmed(ConfirmedOp::Commit {
            message: format!("promote {}", ids.join(" ")),
            changes: ids
                .into_iter()
                .map(|id| ChangeOp::MemoryPromote { id })
                .collect(),
        }),
        AdminCommand::Reject { ids } => AdminOp::Confirmed(ConfirmedOp::Commit {
            message: format!("reject {}", ids.join(" ")),
            changes: ids
                .into_iter()
                .map(|id| ChangeOp::MemoryArchive { id })
                .collect(),
        }),
        AdminCommand::Capture {
            commits,
            test_name,
            test_outcome,
            test_path,
        } => AdminOp::Plain(OperationV1::Capture(capture_args(
            commits,
            test_name,
            test_outcome,
            test_path,
        ))),
        AdminCommand::Quirk { action } => match action {
            QuirkAction::List => AdminOp::Plain(OperationV1::QuirkList(QuirkListArgs {})),
            QuirkAction::Add { text, tags } => {
                AdminOp::Confirmed(ConfirmedOp::Request(OperationV1::QuirkAdd(QuirkAddArgs {
                    request_id: new_uuid_v4(),
                    text,
                    tags,
                })))
            }
            QuirkAction::Remove { id } => AdminOp::Confirmed(ConfirmedOp::Request(
                OperationV1::QuirkRemove(QuirkRemoveArgs {
                    request_id: new_uuid_v4(),
                    id,
                }),
            )),
        },
    })
}

/// Assembles `capture` arguments; clap's `requires_all` keeps the test flags all-or-none.
fn capture_args(
    commits: Option<usize>,
    name: Option<String>,
    outcome: Option<CliCaptureOutcome>,
    path: Option<String>,
) -> CaptureArgs {
    let test = match (name, outcome, path) {
        (Some(name), Some(outcome), Some(path)) => Some(CaptureTestArgs {
            name,
            outcome: outcome.into(),
            path,
        }),
        _ => None,
    };
    CaptureArgs {
        request_id: new_uuid_v4(),
        commits,
        test,
    }
}

/// Runs an unconfirmed admin request with standard CLI capabilities (reads, `capture`).
fn run_plain(ctx: &AdminCtx<'_>, op: OperationV1) -> Result<ExitCode, DomainError> {
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget: ctx.budget.clone(),
    })?;
    let paths = resolve_bound_paths(ctx.root)?;
    let mut dispatcher = open_dispatcher(paths, ctx.read_only, &req.op)?;
    Ok(dispatch_exit(dispatcher.dispatch(req)))
}

/// Confirms on a terminal, then runs the write with `Capabilities::operator()` (D4).
fn run_confirmed(ctx: &AdminCtx<'_>, op: ConfirmedOp) -> Result<ExitCode, DomainError> {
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
    op: ConfirmedOp,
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
    let op = match op {
        ConfirmedOp::Request(op) => op,
        ConfirmedOp::Commit { message, changes } => OperationV1::Commit(CommitArgs {
            expect_head: dispatcher.head_hash()?,
            request_id: new_uuid_v4(),
            message,
            actor: None,
            changes,
            release_claim: None,
            dry_run: false,
        }),
    };
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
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

    fn confirmed_commit(op: AdminOp) -> (String, Vec<ChangeOp>) {
        match op {
            AdminOp::Confirmed(ConfirmedOp::Commit { message, changes }) => (message, changes),
            _ => panic!("expected a confirmed commit"),
        }
    }

    #[test]
    fn pin_maps_to_memory_pin_commit() {
        let (msg, changes) = confirmed_commit(
            classify(AdminCommand::Pin {
                id: "F1".to_owned(),
                off: false,
            })
            .unwrap(),
        );
        assert_eq!(msg, "pin F1");
        assert_eq!(
            changes,
            vec![ChangeOp::MemoryPin {
                id: "F1".to_owned(),
                pinned: true
            }]
        );
        let (msg, changes) = confirmed_commit(
            classify(AdminCommand::Pin {
                id: "F1".to_owned(),
                off: true,
            })
            .unwrap(),
        );
        assert_eq!(msg, "unpin F1");
        assert_eq!(
            changes,
            vec![ChangeOp::MemoryPin {
                id: "F1".to_owned(),
                pinned: false
            }]
        );
    }

    #[test]
    fn promote_and_reject_map_every_id() {
        let ids = vec!["F1".to_owned(), "F2".to_owned()];
        let (msg, changes) =
            confirmed_commit(classify(AdminCommand::Promote { ids: ids.clone() }).unwrap());
        assert_eq!(msg, "promote F1 F2");
        assert_eq!(
            changes,
            vec![
                ChangeOp::MemoryPromote {
                    id: "F1".to_owned()
                },
                ChangeOp::MemoryPromote {
                    id: "F2".to_owned()
                }
            ]
        );
        let (msg, changes) = confirmed_commit(classify(AdminCommand::Reject { ids }).unwrap());
        assert_eq!(msg, "reject F1 F2");
        assert_eq!(
            changes,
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
    fn policy_set_and_quirk_writes_are_confirmed_requests() {
        let op = classify(AdminCommand::Policy {
            action: PolicyAction::Set {
                key: "pinPolicy".to_owned(),
                value: "owner".to_owned(),
            },
        })
        .unwrap();
        assert!(matches!(
            op,
            AdminOp::Confirmed(ConfirmedOp::Request(OperationV1::SettingsSet(_)))
        ));
        let err = classify(AdminCommand::Policy {
            action: PolicyAction::Set {
                key: "bogus".to_owned(),
                value: "x".to_owned(),
            },
        })
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(matches!(
            classify(AdminCommand::Quirk {
                action: QuirkAction::Add {
                    text: "t".to_owned(),
                    tags: vec![]
                }
            })
            .unwrap(),
            AdminOp::Confirmed(ConfirmedOp::Request(OperationV1::QuirkAdd(_)))
        ));
        assert!(matches!(
            classify(AdminCommand::Quirk {
                action: QuirkAction::Remove {
                    id: "Q-01234567".to_owned()
                }
            })
            .unwrap(),
            AdminOp::Confirmed(ConfirmedOp::Request(OperationV1::QuirkRemove(_)))
        ));
    }

    #[test]
    fn reads_and_capture_are_plain() {
        assert!(matches!(
            classify(AdminCommand::Policy {
                action: PolicyAction::Show
            })
            .unwrap(),
            AdminOp::Plain(OperationV1::Settings(_))
        ));
        assert!(matches!(
            classify(AdminCommand::Review { limit: Some(5) }).unwrap(),
            AdminOp::Plain(OperationV1::Review(ReviewArgs { limit: Some(5) }))
        ));
        assert!(matches!(
            classify(AdminCommand::Quirk {
                action: QuirkAction::List
            })
            .unwrap(),
            AdminOp::Plain(OperationV1::QuirkList(_))
        ));
        let op = classify(AdminCommand::Capture {
            commits: Some(3),
            test_name: Some("t".to_owned()),
            test_outcome: Some(CliCaptureOutcome::Fail),
            test_path: Some("src/x.rs".to_owned()),
        })
        .unwrap();
        let AdminOp::Plain(OperationV1::Capture(args)) = op else {
            panic!("capture must be a plain request");
        };
        assert_eq!(args.commits, Some(3));
        let test = args.test.unwrap();
        assert_eq!(test.name, "t");
        assert_eq!(test.outcome, CaptureTestOutcome::Fail);
        assert_eq!(test.path, "src/x.rs");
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

    /// P1 repro: the data dir is a symlink; while the prompt waits it is repointed at a
    /// second project registered for the same root. The write must be refused, B untouched.
    #[cfg(unix)]
    #[test]
    fn operator_write_refuses_project_swap_after_confirmation() {
        use std::os::unix::fs::symlink;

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
        let (id_b, _, _) = LedgerStore::init_or_register_root(&paths_b, 1_795_700_000).unwrap();
        assert_ne!(id_a, id_b);

        let link = tmp.path().join("link");
        symlink(&data_a, &link).unwrap();
        let via_link = build_project_paths(link.clone(), pkey, rid, canonical);
        let swap = |shown: &str| {
            assert_eq!(shown, id_a, "prompt must show project A");
            std::fs::remove_file(&link).unwrap();
            symlink(&data_b, &link).unwrap();
            Ok(())
        };
        let op = ConfirmedOp::Request(OperationV1::SettingsSet(SettingsSetArgs {
            request_id: new_uuid_v4(),
            key: SettingKey::PinPolicy,
            value: "owner".to_owned(),
        }));
        let err = run_confirmed_at(via_link, RequestBudget::default(), op, swap).unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        // Project B must keep its default policy: nothing was written.
        let mut check =
            AppDispatcher::open(paths_b, Capabilities::read_only(), Arc::new(SystemClock)).unwrap();
        let req = validate_request(RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Settings(SettingsArgs {}),
            budget: RequestBudget::default(),
        })
        .unwrap();
        let res = check.dispatch(req);
        let val: serde_json::Value = serde_json::from_str(&res.json_with_lf).unwrap();
        assert_eq!(val["data"]["settings"]["pinPolicy"], "open", "{val}");
    }
}
