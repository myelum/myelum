//! Unified `myelum` top-level flag parsing and subcommand dispatch.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use myelum_core::{LoadedConfig, MyelumConfig, scrub_home_paths};
use serde_json::json;

use crate::{doctor, preflight};

/// Effective runtime options after merging `myelum.toml`, environment, sentinel, and CLI flags.
#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub loaded: LoadedConfig,
    pub cli_offline: bool,
    pub cli_no_reflex: bool,
    pub cli_enable_visual: bool,
}

impl RuntimeContext {
    /// True when zero-egress offline mode is active from any source.
    #[must_use]
    pub fn effective_offline(&self) -> bool {
        self.loaded.config.offline || self.cli_offline
    }

    /// True when reflex is both compiled in and enabled at runtime.
    #[must_use]
    pub fn effective_reflex_enabled(&self) -> bool {
        cfg!(feature = "reflex") && self.loaded.config.reflex_enabled && !self.cli_no_reflex
    }

    /// True when closed-world multimodal `visual-check` is explicitly enabled.
    #[must_use]
    pub fn effective_visual_enabled(&self) -> bool {
        self.loaded.config.visual_enabled || self.cli_enable_visual
    }
}

#[derive(Debug, Default)]
struct TopFlags {
    config: Option<PathBuf>,
    offline: bool,
    no_reflex: bool,
    enable_visual: bool,
    help: bool,
    version: bool,
}

/// Entrypoint for unified `myelum` invocation (after `argv[0]` multi-call check).
pub fn run(args: Vec<OsString>) -> ExitCode {
    let (flags, rest) = match parse_top_flags(&args[1..]) {
        Ok(parsed) => parsed,
        Err(msg) => return emit_cli_error(&msg),
    };

    if flags.version {
        let _ = writeln!(io::stdout(), "myelum {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if flags.help || rest.is_empty() {
        let _ = io::stdout().write_all(HELP_TEXT.as_bytes());
        return ExitCode::SUCCESS;
    }

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return emit_cli_error(&format!("failed to read current working directory: {err}"));
        }
    };
    let loaded = match MyelumConfig::load(flags.config.as_deref(), &cwd) {
        Ok(cfg) => cfg,
        Err(err) => return emit_cli_error(&err),
    };
    let ctx = RuntimeContext {
        loaded,
        cli_offline: flags.offline,
        cli_no_reflex: flags.no_reflex,
        cli_enable_visual: flags.enable_visual,
    };

    let Some(subcmd) = rest[0].to_str() else {
        return emit_cli_error("subcommand must be valid UTF-8");
    };
    dispatch_subcommand(subcmd, &rest[1..], &ctx)
}

fn dispatch_subcommand(subcmd: &str, subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    match subcmd {
        // Unified commands
        "preflight" => preflight::run(subargs, ctx),
        "config" => doctor::run_config(subargs, ctx),
        "doctor" => doctor::run_doctor(subargs, ctx),

        // Direct memory commands -> myelum-memory (`engram`)
        "memory" => run_memory_subcommand(subargs),
        "boot" | "brief" | "remember" | "recall" | "outline" | "impact" | "handoff"
        | "handoff-save" | "ticket" | "activity" | "preflight-diff" | "telemetry" | "admin"
        | "mcp" => run_memory_direct(subcmd, subargs),

        // Direct lens commands -> myelum-lens (`engram-lens`)
        "lens" => run_lens_subcommand(subargs),
        "pack" | "ci-slice" => run_lens_direct(subcmd, subargs),

        // Direct reflex commands -> myelum-reflex (`decide`)
        "decide" => run_reflex_subcommand(subargs, ctx),
        "route" | "rerank" | "rerank-engram" | "extract" | "batch-preflight" | "visual-check" => {
            run_reflex_direct(subcmd, subargs, ctx)
        }

        other => emit_cli_error(&format!(
            "unknown myelum subcommand '{other}'; run `myelum --help` for usage"
        )),
    }
}

fn run_memory_subcommand(subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("engram"));
    argv.extend(subargs.iter().cloned());
    engram::transport::cli::run_cli_from_args(argv)
}

fn run_memory_direct(subcmd: &str, subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram"));
    argv.push(OsString::from(subcmd));
    argv.extend(subargs.iter().cloned());
    engram::transport::cli::run_cli_from_args(argv)
}

fn run_lens_subcommand(subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("engram-lens"));
    if let Some((first, tail)) = subargs.split_first() {
        let mapped = match first.to_str() {
            Some("log") => "ci-slice",
            Some("http") => "http-probe",
            Some("pdf") => "pdf-text",
            Some("cargo") => "run-check",
            Some("fs") => "files",
            _ => "",
        };
        if mapped.is_empty() {
            argv.push(first.clone());
        } else {
            argv.push(OsString::from(mapped));
        }
        argv.extend(tail.iter().cloned());
    }
    engram_lens::run_cli_from_args(argv)
}

fn run_lens_direct(subcmd: &str, subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram-lens"));
    argv.push(OsString::from(subcmd));
    argv.extend(subargs.iter().cloned());
    engram_lens::run_cli_from_args(argv)
}

fn run_reflex_direct(subcmd: &str, subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let mapped = if subcmd == "rerank" {
        "rerank-engram"
    } else {
        subcmd
    };
    let mut combined = Vec::with_capacity(subargs.len() + 1);
    combined.push(OsString::from(mapped));
    combined.extend(subargs.iter().cloned());
    run_reflex_subcommand(&combined, ctx)
}

fn run_reflex_subcommand(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    if !cfg!(feature = "reflex") {
        return emit_cli_error(
            "reflex feature is disabled in this air-gapped myelum build; rebuild with --features reflex",
        );
    }
    if !ctx.effective_reflex_enabled() {
        return emit_cli_error(
            "reflex is disabled (--no-reflex, MYELUM_NO_REFLEX, or reflex.enabled = false in myelum.toml)",
        );
    }
    if requests_visual_command(subargs) && !ctx.effective_visual_enabled() {
        return emit_cli_error(
            "visual-check is strictly opt-in; pass --enable-visual or set visual.enabled = true in myelum.toml",
        );
    }

    #[cfg(feature = "reflex")]
    {
        let mut argv = Vec::with_capacity(subargs.len() + 2);
        argv.push(OsString::from("decide"));
        if ctx.effective_offline() && !subargs.iter().any(|arg| arg == "--offline") {
            argv.push(OsString::from("--offline"));
        }
        argv.extend(subargs.iter().cloned());
        engram_reflex::run_cli_from_args(argv)
    }

    #[cfg(not(feature = "reflex"))]
    {
        let _ = subargs;
        emit_cli_error("reflex feature is disabled in this air-gapped myelum build")
    }
}

fn requests_visual_command(subargs: &[OsString]) -> bool {
    for arg in subargs {
        if let Some(s) = arg.to_str() {
            if s.starts_with('-') {
                continue;
            }
            return matches!(s, "visual-check" | "check-ui");
        }
    }
    false
}

fn parse_top_flags(raw: &[OsString]) -> Result<(TopFlags, Vec<OsString>), String> {
    let mut flags = TopFlags::default();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(token) = raw[i].to_str() else {
            return Ok((flags, raw[i..].to_vec()));
        };
        match token {
            "--" => return Ok((flags, raw[i + 1..].to_vec())),
            "-h" | "--help" => {
                flags.help = true;
                i += 1;
            }
            "-V" | "--version" => {
                flags.version = true;
                i += 1;
            }
            "--offline" => {
                flags.offline = true;
                i += 1;
            }
            "--no-reflex" => {
                flags.no_reflex = true;
                i += 1;
            }
            "--enable-visual" => {
                flags.enable_visual = true;
                i += 1;
            }
            "--config" => {
                let Some(val) = raw.get(i + 1) else {
                    return Err("--config requires a path argument".to_owned());
                };
                flags.config = Some(PathBuf::from(val));
                i += 2;
            }
            other if other.starts_with("--config=") => {
                let path_part = other.trim_start_matches("--config=");
                if path_part.is_empty() {
                    return Err("--config requires a non-empty path".to_owned());
                }
                flags.config = Some(PathBuf::from(path_part));
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown top-level flag '{other}'; pass flags after the subcommand or run `myelum --help`"
                ));
            }
            _ => return Ok((flags, raw[i..].to_vec())),
        }
    }
    Ok((flags, Vec::new()))
}

/// Emit a scrubbed structured JSON error on stderr and return exit code 2.
pub fn emit_cli_error(message: &str) -> ExitCode {
    let scrubbed = scrub_home_paths(message);
    let payload = json!({ "ok": false, "error": scrubbed });
    let _ = writeln!(io::stderr(), "{payload}");
    ExitCode::from(2)
}

const HELP_TEXT: &str = "\
myelum — Unified local project memory, AST context packer, and optional System-1 reflex CLI

USAGE:
  myelum [TOP-LEVEL FLAGS] <COMMAND> [ARGS...]

TOP-LEVEL FLAGS:
  --config <PATH>     Load configuration from explicit myelum.toml path
  --offline           Enforce zero-egress offline mode (no outbound HTTP)
  --no-reflex         Disable System-1 reflex commands (fail closed)
  --enable-visual     Explicitly opt into closed-world visual-check
  -V, --version       Print version
  -h, --help          Print this help message

UNIFIED COMMANDS:
  preflight           Concurrent in-process boot + impact --blast + batch-preflight
  config <show|init>  Inspect effective config or write starter myelum.toml
  doctor              Verify compiled features, config, .engram/no-egress, and SQLite

MEMORY COMMANDS (myelum-memory / engram):
  boot, brief, remember, recall, outline, impact, handoff, handoff-save,
  ticket, activity, preflight-diff, telemetry, admin, mcp, memory <...>

LENS COMMANDS (myelum-lens / engram-lens):
  pack, ci-slice, lens <read|log|http|pdf|cargo|fs|pack|ci-slice|...>

REFLEX COMMANDS (myelum-reflex / decide; optional 'reflex' feature):
  route, rerank, extract, batch-preflight, visual-check, decide <...>

MULTI-CALL COMPATIBILITY:
  Symlinking `engram`, `engram-lens`, or `decide` to `myelum` dispatches directly.
";
