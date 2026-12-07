#![forbid(unsafe_code)]
//! Binary entrypoint for the System-1 Decision CLI (`decide`).

use std::process::ExitCode;

fn main() -> ExitCode {
    engram_reflex::run_cli_from_args(std::env::args_os())
}
