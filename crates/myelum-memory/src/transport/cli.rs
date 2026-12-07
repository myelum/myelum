//! Command-line interface (`engram`): machine JSON `request`, named shorthands, `mcp`,
//! and operator commands (`ARCHITECTURE.md:25, 59, 73`).

use std::process::ExitCode;

use clap::Parser;
use clap::error::ErrorKind;
use serde_json::Value;

use crate::contract::{
    BriefData, DomainError, ErrorCode, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, OperationV1,
    RequestBudget, RequestV1, WIRE_VERSION, decode_and_validate_request, resolve_budget,
    validate_request,
};
use crate::core::brief::{render_brief_markdown, render_brief_omitted_notice};
use crate::core::task_brief::{render_dirty_brief_markdown, render_task_brief_markdown};
use crate::transport::cli_admin::{admin_help, is_bare, rewrite_argv};
use crate::transport::cli_admin_ops::{AdminCtx, cmd_admin_ops};
use crate::transport::cli_args::{Cli, CliBriefFormat, CliInspectView, Command};
use crate::transport::cli_handoff::cmd_handoff_save_auto;
use crate::transport::cli_init::cmd_init_auto;
use crate::transport::cli_map::command_to_operation;
use crate::transport::cli_ops::{
    cmd_backup, cmd_check, cmd_init, cmd_mcp, cmd_migrate, cmd_restore, cmd_revoke, cmd_status,
    emit_domain_error, open_dispatcher, read_bounded_stdin, resolve_bound_paths, write_stderr_code,
    write_stdout,
};
use crate::transport::cli_preflight::cmd_preflight_diff;
use crate::transport::cli_remember::{cmd_remember, cmd_unpin};
use crate::transport::cli_telemetry::cmd_telemetry;
use crate::transport::cli_ticket::{TicketCommand, TicketRead, cmd_ticket_read, cmd_ticket_write};
use crate::transport::{cli_hints, cmdlog};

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
    let code = match Cli::try_parse_from(argv.iter().cloned()) {
        Ok(cli) => {
            if !suppresses_cmdlog(&cli) {
                cmdlog::start_parsed(&argv, cli.root.as_deref());
            }
            run_command(cli, via_admin)
        }
        // Parsing first keeps bad global values an error for `engram admin` too.
        Err(err) if lists_admin && only_lacks_command(err.kind()) => {
            if !argv_suppresses_cmdlog(&argv) {
                cmdlog::start("admin", &argv);
            }
            print_admin_help()
        }
        Err(err) => report_parse_outcome(&err, &argv),
    };
    cmdlog::finish();
    code
}

/// Strict zero-write invocations (`--read-only`, `impact --blast`, read-only `preflight-diff`)
/// never create or append logs.
fn suppresses_cmdlog(cli: &Cli) -> bool {
    cli.read_only
        || matches!(&cli.command, Command::Impact(args) if args.blast)
        || matches!(&cli.command, Command::PreflightDiff(args) if args.rule_add_code.is_none())
}

/// True when raw args before `--` request `--read-only`, `impact --blast`, or read-only
/// `preflight-diff` so even CLI parse failures never create or append a command log.
fn argv_suppresses_cmdlog(argv: &[std::ffi::OsString]) -> bool {
    let mut saw_impact = false;
    let mut saw_blast = false;
    let mut saw_preflight_diff = false;
    let mut saw_rule_add = false;
    for arg in argv.iter().skip(1).take_while(|arg| *arg != "--") {
        if *arg == "--read-only" {
            return true;
        }
        if *arg == "impact" {
            saw_impact = true;
        } else if *arg == "--blast" {
            saw_blast = true;
        } else if *arg == "preflight-diff" || *arg == "preflight_diff" {
            saw_preflight_diff = true;
        } else if arg
            .to_str()
            .is_some_and(|s| s == "--rule-add-code" || s.starts_with("--rule-add-code="))
        {
            saw_rule_add = true;
        }
    }
    (saw_impact && saw_blast) || (saw_preflight_diff && !saw_rule_add)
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
    if !argv_suppresses_cmdlog(argv) {
        cmdlog::start("cli_parse", argv);
    }
    cli_hints::emit_parse_error(
        format_cli_parse_error(err),
        cli_hints::missing_arg_hint(err),
        argv,
    )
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
        Command::Revoke {
            story,
            expect_claim,
            confirm,
        } => reject_ro_or(cli.read_only, || {
            cmd_revoke(cli.root.as_deref(), &story, &expect_claim, confirm)
        }),
        Command::Telemetry(args) => cmd_telemetry(cli.root.as_deref(), cli.read_only, args),
        Command::PreflightDiff(args) => {
            cmd_preflight_diff(cli.root.as_deref(), cli.read_only, args)
        }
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
        Command::Ticket(args) => match (args.command, args.story) {
            (Some(TicketCommand::Read(read)), None) => {
                cmd_ticket_read(ctx.root, ctx.budget, ctx.read_only, read)
            }
            (Some(TicketCommand::Write(write)), None) => reject_ro_or(ctx.read_only, || {
                cmd_ticket_write(ctx.root, ctx.budget, write)
            }),
            (None, Some(id)) => {
                cmd_ticket_read(ctx.root, ctx.budget, ctx.read_only, TicketRead::Show { id })
            }
            _ => emit_domain_error(&DomainError::new(
                ErrorCode::InvalidInput,
                "ticket requires a subcommand (ready, show, new, set, link, unlink)",
            )),
        },
        Command::HandoffSave(args) if args.auto => reject_ro_or(ctx.read_only, || {
            cmd_handoff_save_auto(ctx.root, ctx.budget, *args)
        }),
        other => run_v1_request_command(
            ctx.root,
            ctx.budget.tokens,
            ctx.budget.bytes,
            ctx.read_only,
            other,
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
) -> ExitCode {
    // Hints decorate named CLI verbs only; `request` stays a byte-exact wire passthrough.
    let named = !matches!(command, Command::Request);
    // Kind-less inspect falls back memory→ticket only when the first attempt is memory;
    // a ticket-only view goes straight to the ticket attempt (mapped in cli_map).
    let inspect_auto = named
        && matches!(
            command,
            Command::Inspect {
                kind: None,
                view: None | Some(CliInspectView::Default),
                ..
            }
        );
    let markdown_only = matches!(
        command,
        Command::Brief {
            format: CliBriefFormat::Md,
            ..
        }
    );
    let req = match build_request_v1(command, budget_tokens, budget_bytes) {
        Ok(r) => r,
        Err(err) => return emit_domain_error(&err),
    };
    if matches!(&req.op, OperationV1::Impact(args) if args.blast) {
        cmdlog::discard();
    }
    let budget = resolve_budget(budget_tokens, budget_bytes, req.op.budget_profile()).ok();
    let outline = named && matches!(req.op, OperationV1::Outline(_));
    let inspect_retry = inspect_auto.then(|| cli_hints::ticket_retry(&req));
    let paths = match resolve_bound_paths(root) {
        Ok(p) => p,
        Err(err) => return emit_domain_error(&err),
    };
    let mut dispatcher = match open_dispatcher(paths, read_only, &req.op) {
        Ok(d) => d,
        Err(err) => return emit_domain_error(&err),
    };
    let mut res = dispatcher.dispatch(req);
    if let Some(retry) = inspect_retry
        && cli_hints::is_memory_not_found(&res.json_with_lf)
    {
        res = dispatcher.dispatch(retry);
        if cli_hints::is_ticket_not_found(&res.json_with_lf) {
            res.json_with_lf = cli_hints::with_hint(
                res.json_with_lf,
                cli_hints::NO_MEMORY_OR_TICKET_HINT,
                budget,
            );
        }
    }
    if outline && !res.ok {
        res.json_with_lf = cli_hints::outline_path_hint(res.json_with_lf, budget);
    }
    if markdown_only {
        // Print only the view of the page this one dispatch accepted. A page that dropped its
        // carried Markdown is rendered here from its own fields; an error is never retried.
        if res.ok {
            return print_brief_markdown(&res.json_with_lf);
        }
    }
    if write_stdout(&res.json_with_lf).is_err() {
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    ExitCode::from(res.exit_code)
}

/// `brief --format md`: prints only the Markdown of a successful answer. A story brief carries it
/// in `data.markdown`; when the packer dropped that field, the accepted page is rendered compactly
/// from its own fields. A task brief and a dirty-tree brief are rendered here from their page.
fn print_brief_markdown(envelope: &str) -> ExitCode {
    let Ok(page) = serde_json::from_str::<Value>(envelope) else {
        return emit_domain_error(&DomainError::new(
            ErrorCode::InternalError,
            "brief page decode failed",
        ));
    };
    let render: Option<fn(&Value) -> String> = if page["data"]["task"].is_string() {
        Some(render_task_brief_markdown)
    } else if page["data"]["clean"].is_boolean() {
        Some(render_dirty_brief_markdown)
    } else {
        None
    };
    let markdown = match (render, page["data"]["markdown"].as_str()) {
        (Some(render), _) => render(&page),
        (None, Some(carried)) => carried.to_owned(),
        (None, None) if page["data"]["story"].is_object() => {
            let Ok(data) = serde_json::from_value::<BriefData>(page["data"].clone()) else {
                return emit_domain_error(&DomainError::new(
                    ErrorCode::InternalError,
                    "brief page decode failed",
                ));
            };
            let mut markdown = render_brief_markdown(&data);
            if page["truncated"] == true {
                markdown.push_str(&render_brief_omitted_notice(&data));
            }
            markdown
        }
        // No known view can be derived from this successful page.
        (None, None) => {
            return emit_domain_error(&DomainError::new(
                ErrorCode::BudgetTooSmall,
                format!(
                    "brief Markdown does not fit within the maximum budget ({MAX_BUDGET_TOKENS} tokens / {MAX_BUDGET_BYTES} bytes)"
                ),
            ));
        }
    };
    // Stored and source text can carry terminal escapes: of the control characters, only
    // newline and tab reach stdout.
    let markdown: String = markdown
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    if write_stdout(&markdown).is_err() {
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    cmdlog::note_response(envelope);
    if render.is_none() && page["truncated"] == true {
        write_stderr_code(
            "truncated",
            "brief trimmed to the budget; --format json lists what was left out",
        );
    }
    ExitCode::SUCCESS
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
