//! Command-line interface (`engram`): machine JSON `request`, named shorthands, `mcp`,
//! and operator commands (`ARCHITECTURE.md:25, 59, 73`).

use std::process::ExitCode;

use clap::Parser;
use clap::error::ErrorKind;

use crate::contract::{
    DomainError, ErrorCode, OperationV1, RequestBudget, RequestV1, WIRE_VERSION,
    decode_and_validate_request, resolve_budget, validate_request,
};
use crate::transport::cli_admin::{admin_help, is_bare, rewrite_argv};
use crate::transport::cli_admin_ops::{AdminCtx, cmd_admin_ops};
use crate::transport::cli_args::{Cli, Command};
use crate::transport::cli_handoff::cmd_handoff_save_auto;
use crate::transport::cli_hints;
use crate::transport::cli_init::cmd_init_auto;
use crate::transport::cli_map::command_to_operation;
use crate::transport::cli_ops::{
    cmd_backup, cmd_check, cmd_init, cmd_mcp, cmd_migrate, cmd_restore, cmd_status,
    emit_domain_error, open_dispatcher, read_bounded_stdin, resolve_bound_paths, write_stdout,
};
use crate::transport::cli_remember::{cmd_remember, cmd_unpin};

/// Runs the `engram` CLI using `std::env::args_os()` and returns the stable process exit code
/// (`0, 2, 3, 4, 5`).
pub fn run() -> ExitCode {
    run_cli_from_args(std::env::args_os())
}

/// Runs the `engram` CLI from an explicit argument iterator (including `argv[0]`) and returns
/// the stable process exit code (`0, 2, 3, 4, 5`).
pub fn run_cli_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let raw_argv: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let (argv, via_admin) = rewrite_argv(raw_argv);
    let lists_admin = via_admin && is_bare(&argv);
    match Cli::try_parse_from(argv.iter().cloned()) {
        Ok(cli) => run_command(cli, via_admin),
        // Parsing first keeps bad global values an error for `engram admin` too.
        Err(err) if lists_admin && only_lacks_command(err.kind()) => print_admin_help(),
        Err(err) => report_parse_outcome(&err, &argv),
    }
}

/// Parse failures that mean nothing is wrong except that no command was named.
fn only_lacks_command(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::DisplayHelp
            | ErrorKind::MissingSubcommand
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    )
}

fn print_admin_help() -> ExitCode {
    if write_stdout(&admin_help()).is_err() {
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    ExitCode::SUCCESS
}

/// Prints `--help` / `--version` as clap renders them; every other failure is `invalid_input`.
fn report_parse_outcome(err: &clap::Error, argv: &[std::ffi::OsString]) -> ExitCode {
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let _ = err.print();
        return ExitCode::SUCCESS;
    }
    cli_hints::emit_parse_error(
        format_cli_parse_error(err),
        cli_hints::missing_arg_hint(err),
        argv,
    )
}

/// Runs an `engram outline` CLI invocation and captures stdout on success so callers can
/// enforce an aggregate stdout size limit before emitting output.
pub fn run_outline_cli_captured<I, T>(args: I) -> (ExitCode, Option<String>)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let argv: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    match Cli::try_parse_from(argv.iter().cloned()) {
        Ok(cli) if matches!(cli.command, Command::Outline { .. }) => {
            let mut captured = None;
            let code = run_v1_request_command(
                cli.root.as_deref(),
                cli.budget,
                cli.budget_bytes,
                cli.read_only,
                cli.command,
                Some(&mut captured),
            );
            (code, captured)
        }
        Ok(cli) => (run_command(cli, false), None),
        Err(err) => (report_parse_outcome(&err, &argv), None),
    }
}

/// Runs one parsed command; `via_admin` gates the hidden operator commands (AW2b).
fn run_command(cli: Cli, via_admin: bool) -> ExitCode {
    match cli.command {
        // Only `admin admin` gets this far: the first `admin` is removed before parsing.
        Command::Admin => emit_domain_error(&DomainError::new(
            ErrorCode::InvalidInput,
            "admin does not nest; run `engram admin` to list operator commands",
        )),
        Command::Init { auto: false } => reject_ro_or(cli.read_only, || cmd_init(cli.root)),
        Command::Init { auto: true } => reject_ro_or(cli.read_only, || cmd_init_auto(cli.root)),
        Command::Status => cmd_status(cli.root.as_deref(), cli.read_only),
        Command::Check => cmd_check(cli.root.as_deref(), cli.read_only),
        Command::Backup { out } => cmd_backup(cli.root.as_deref(), &out, cli.read_only),
        Command::Restore { from, dest_dir } => {
            reject_ro_or(cli.read_only, || cmd_restore(&from, &dest_dir))
        }
        Command::Migrate { backup_dir } => reject_ro_or(cli.read_only, || {
            cmd_migrate(cli.root.as_deref(), &backup_dir)
        }),
        Command::Mcp {
            allow_cache_refresh,
            allow_write,
        } => {
            if cli.read_only && (allow_cache_refresh || allow_write) {
                return emit_domain_error(&DomainError::new(
                    ErrorCode::InvalidInput,
                    "--read-only conflicts with --allow-cache-refresh / --allow-write",
                ));
            }
            cmd_mcp(cli.root.as_deref(), allow_cache_refresh, allow_write)
        }
        other => run_args_command(
            AdminCtx {
                root: cli.root.as_deref(),
                budget: RequestBudget {
                    tokens: cli.budget,
                    bytes: cli.budget_bytes,
                },
                read_only: cli.read_only,
                via_admin,
            },
            other,
        ),
    }
}

/// Runs the commands that take the global flags with their arguments; the rest are v1 requests.
fn run_args_command(ctx: AdminCtx<'_>, command: Command) -> ExitCode {
    match command {
        Command::Remember(args) => {
            reject_ro_or(ctx.read_only, || cmd_remember(ctx.root, ctx.budget, *args))
        }
        Command::Unpin {
            id_pos,
            id_flag,
            message,
            expect_head,
            request_id,
        } => reject_ro_or(ctx.read_only, || {
            cmd_unpin(
                ctx.root,
                ctx.budget,
                id_pos.or(id_flag).unwrap_or_default(),
                message,
                expect_head,
                request_id,
            )
        }),
        Command::Ops(args) => cmd_admin_ops(ctx, args),
        Command::HandoffSave(args) if args.auto => reject_ro_or(ctx.read_only, || {
            cmd_handoff_save_auto(ctx.root, ctx.budget, *args)
        }),
        other => run_v1_request_command(
            ctx.root,
            ctx.budget.tokens,
            ctx.budget.bytes,
            ctx.read_only,
            other,
            None,
        ),
    }
}

/// Keeps the whole clap text, sanitized and capped (v1.6 FR1); secrets fall back to a fixed line.
fn format_cli_parse_error(err: &clap::Error) -> String {
    cli_hints::shape_parse_text(&err.to_string())
}

fn reject_ro_or<F: FnOnce() -> ExitCode>(read_only: bool, f: F) -> ExitCode {
    if read_only {
        return emit_domain_error(&DomainError::new(
            ErrorCode::PermissionDenied,
            "mutating operator command is disabled under --read-only",
        ));
    }
    f()
}

fn run_v1_request_command(
    root: Option<&std::path::Path>,
    budget_tokens: Option<usize>,
    budget_bytes: Option<usize>,
    read_only: bool,
    command: Command,
    capture_ok: Option<&mut Option<String>>,
) -> ExitCode {
    // Hints decorate named CLI verbs only; `request` stays a byte-exact wire passthrough.
    let named = !matches!(command, Command::Request);
    let delivery = match &command {
        Command::Sync {
            session: Some(_),
            ack_stdin,
            ..
        } => Some(*ack_stdin),
        _ => None,
    };
    let req = match build_request_v1(command, budget_tokens, budget_bytes) {
        Ok(r) => r,
        Err(err) => return emit_domain_error(&err),
    };
    let budget = resolve_budget(budget_tokens, budget_bytes, req.op.budget_profile()).ok();
    let outline = named && matches!(req.op, OperationV1::Outline(_));
    let paths = match resolve_bound_paths(root) {
        Ok(p) => p,
        Err(err) => return emit_domain_error(&err),
    };
    let data_dir = paths.data_dir.clone();
    let mut dispatcher = match open_dispatcher(paths, read_only, &req.op) {
        Ok(d) => d,
        Err(err) => return emit_domain_error(&err),
    };
    if let Some(wait_for_ack) = delivery {
        return super::cli_sync::poll(&mut dispatcher, req, &data_dir, wait_for_ack);
    }
    let mut res = dispatcher.dispatch(req);
    if outline && !res.ok {
        res.json_with_lf = cli_hints::outline_path_hint(res.json_with_lf, budget);
    }
    if res.ok
        && let Some(slot) = capture_ok
    {
        *slot = Some(res.json_with_lf);
        return ExitCode::SUCCESS;
    }
    if write_stdout(&res.json_with_lf).is_err() {
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    ExitCode::from(res.exit_code)
}

fn build_request_v1(
    command: Command,
    budget_tokens: Option<usize>,
    budget_bytes: Option<usize>,
) -> Result<RequestV1, DomainError> {
    if matches!(command, Command::Request) {
        if budget_tokens.is_some() || budget_bytes.is_some() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "engram request reads budget from stdin JSON; omit --budget / --budget-bytes",
            ));
        }
        let bytes = read_bounded_stdin()?;
        return decode_and_validate_request(&bytes);
    }
    let op = command_to_operation(command)?;
    validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget: RequestBudget {
            tokens: budget_tokens,
            bytes: budget_bytes,
        },
    })
}
