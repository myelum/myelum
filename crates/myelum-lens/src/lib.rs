#![forbid(unsafe_code)]
//! engram-lens: bounded file reads, deterministic CI log slicing, and AST context packing.

mod ci_slice;
mod cli;
pub mod pack;
mod read;

pub use pack::{
    CallSiteLines, DEFAULT_BUDGET_TOKENS, PackArgs, PackFormat, PackReport, ReadPage,
    SectionCompleteness, SectionReport, TargetSpec, estimate_tokens,
};

use clap::Parser;
use cli::{Action, Cli};
use read::{Capture, Limits};
use std::{
    ffi::OsString,
    fmt::Write as _,
    io::{self, IsTerminal, Write},
    process::ExitCode,
    time::{Duration, Instant},
};

/// Run `engram-lens pack` directly in-process without spawning a child binary.
pub fn pack_in_process(args: &PackArgs, deadline: Instant) -> io::Result<String> {
    pack::run(args, deadline)
}

/// Run `engram-lens pack` in-process and return the structured report: per-section completeness,
/// omitted lines, expand hints and the packed text. `args.format` does not affect the report;
/// `PackReport::text` is always the `--format text` output.
pub fn pack_in_process_detailed(args: &PackArgs, deadline: Instant) -> io::Result<PackReport> {
    pack::run_report(args, deadline)
}

/// Run `engram-lens ci-slice --format ir` directly on in-memory bytes without spawning a child.
pub fn ci_slice_bytes_in_process(
    input: &[u8],
    max_lines: usize,
    max_bytes: usize,
    deadline: Instant,
) -> io::Result<String> {
    ci_slice::run_bytes_ir(input, max_lines, max_bytes, deadline)
}

/// Run the `engram-lens` CLI from an explicit argument iterator (including `argv[0]`).
pub fn run_cli_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            write_stderr_line(format_args!("engram-lens: {error}"));
            ExitCode::from(if error.kind() == io::ErrorKind::TimedOut {
                124
            } else {
                2
            })
        }
    }
}

fn run(cli: Cli) -> io::Result<ExitCode> {
    let slicing = matches!(cli.action, Action::CiSlice(_));
    let max_bytes = cli.max_bytes.map_or(
        if slicing {
            ci_slice::DEFAULT_SLICE_BYTES
        } else {
            12_000
        },
        |v| v as usize,
    );
    let max_lines = cli.max_lines.map_or(
        if slicing {
            ci_slice::DEFAULT_SLICE_LINES
        } else {
            100
        },
        |v| v as usize,
    );
    let limits = Limits {
        bytes: max_bytes,
        lines: max_lines,
    };
    let timeout = Duration::from_millis(cli.timeout_ms.unwrap_or(10_000));
    let deadline = Instant::now() + timeout;
    match &cli.action {
        Action::Read(args) => {
            let output = read::run(args, limits, deadline)?;
            emit_stdout(&output)?;
            Ok(ExitCode::SUCCESS)
        }
        Action::CiSlice(args) => {
            if args.reads_stdin() && io::stdin().is_terminal() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "interactive terminal stdin is not supported; pipe input or pass a file path",
                ));
            }
            let output = ci_slice::run(args, limits, deadline)?;
            ci_slice::write_stdout_with_deadline(output.into_bytes(), deadline)?;
            Ok(ExitCode::SUCCESS)
        }
        Action::Pack(args) => {
            let output = pack::run(args, deadline)?;
            ci_slice::write_stdout_with_deadline(output.into_bytes(), deadline)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn write_stderr_line(args: std::fmt::Arguments<'_>) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{args}");
}

fn write_all_stdout(data: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(data).and_then(|()| stdout.flush()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
        _ => Ok(()),
    }
}

fn emit_stdout(capture: &Capture) -> io::Result<()> {
    write_all_stdout(&capture.data)?;
    if capture.truncated {
        write_stderr_line(format_args!(
            "engram-lens: stdout truncated; kept {} bytes",
            capture.data.len()
        ));
    }
    Ok(())
}

/// Encode a UTF-8 string as an RFC 8259 JSON string literal.
pub(crate) fn json_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::json_str;

    #[test]
    fn json_str_escapes_special_and_control_chars() {
        assert_eq!(
            json_str("a\"b\\c\nd\te\u{07}"),
            "\"a\\\"b\\\\c\\nd\\te\\u0007\""
        );
    }
}
