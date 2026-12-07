#![forbid(unsafe_code)]
//! Thin binary entrypoint for `engram-lens`.

use std::process::ExitCode;

fn main() -> ExitCode {
    engram_lens::run_cli_from_args(std::env::args_os())
}
