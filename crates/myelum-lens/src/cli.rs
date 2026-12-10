//! Typed CLI arguments for bounded reads, CI log slicing, and deterministic AST packing.

use crate::{ci_slice::CiSliceArgs, pack::PackArgs, read::ReadArgs};
use clap::{Parser, Subcommand, value_parser};

#[derive(Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    /// Maximum bytes retained (default: 12000 for read, 24000 for ci-slice).
    #[arg(long, global = true, value_parser = value_parser!(u32).range(1..=1_048_576))]
    pub max_bytes: Option<u32>,
    /// Maximum lines retained (default: 100 for read, 250 for ci-slice, max 250).
    #[arg(long, global = true, value_parser = value_parser!(u32).range(1..=10_000))]
    pub max_lines: Option<u32>,
    /// Deadline in milliseconds (default: 10000).
    #[arg(long, global = true, value_parser = value_parser!(u64).range(1..=1_800_000))]
    pub timeout_ms: Option<u64>,
    #[command(subcommand)]
    pub action: Action,
}

/// Supported inspection operations.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Slice a CI, compiler, or test log into a bounded failure window (`ir.v1`).
    CiSlice(CiSliceArgs),
    /// Pack full target symbols and AST-folded caller signatures within a token budget.
    Pack(PackArgs),
    /// Read numbered line ranges from one or more regular files.
    Read(ReadArgs),
}
