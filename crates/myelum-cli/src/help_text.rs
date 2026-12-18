//! Compact 4-verb help text, full `--help-all` reference, and per-verb canonical mode footers.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use crate::dispatch::emit_cli_error;

/// Handle `myelum help [--all]`.
pub(crate) fn run_help_subcommand(subargs: &[OsString]) -> ExitCode {
    match subargs {
        [] => write_help(HELP_TEXT),
        [arg] if matches!(arg.to_str(), Some("-h" | "--help")) => write_help(HELP_TEXT),
        [arg] if matches!(arg.to_str(), Some("--all")) => write_help(HELP_ALL_TEXT),
        _ => emit_cli_error("unknown arguments for `myelum help`; use `myelum help [--all]`"),
    }
}

pub(crate) fn write_help(text: &str) -> ExitCode {
    let _ = io::stdout().write_all(text.as_bytes());
    ExitCode::SUCCESS
}

pub(crate) const HELP_TEXT: &str = "\
myelum - Local project memory, code reader & verifier
Usage: myelum [FLAGS] <COMMAND> [ARGS...]

Flags: --config PATH, --tokenizer NAME, --offline, --no-reflex, --reflex MODE, -V/--version, -h/--help, --help-all

Commands:
  brief   Orient: symbol/dep context (--engine, --resume, --pack, --rerank, --map, --cards)
  gather  Read: bounded spans + receipts (--batch, --outline, --log, --count)
  verify  Check: diff risk, tests & evals (--run, --antibodies, --risk/--triage, --loop-check, --blast, --eval[-init|-release])
  memory  Persist: ledger (init [--ensure], sync, remember, handoff, status, admin)

More: myelum --help-all for setup/diagnostics (init, doctor, config, trust, consent, meter) and legacy aliases.
";

pub(crate) const HELP_ALL_TEXT: &str = "\
myelum - Unified local project memory, bounded code reader, and offline safety verifier

USAGE:
  myelum [TOP-LEVEL FLAGS] <COMMAND> [ARGS...]
  myelum help [--all]

TOP-LEVEL FLAGS:
  --config <PATH>     Load configuration from explicit myelum.toml path
  --tokenizer <NAME>  Read budgets in o200k_base, cl100k_base or gemma4 (before command)
  --offline           Enforce zero-egress offline mode (no outbound HTTP)
  --no-reflex         Disable System-1 reflex commands (fail closed)
  --reflex=<MODE>     Per-invocation reflex consent: off, local (127.0.0.1), or remote
  -V, --version       Print version
  -h, --help          Print compact 4-verb help message
  --help-all          Print this full reference (ops, plumbing, and legacy aliases)

CANONICAL 4-VERB COMMANDS:
  brief [SYMBOL...]   Orient: definitions, deps, and usage within a token cap
                      --engine       Join live memory, handoff, source, NOCI and test hints
                      --resume       Recall latest handoff, pins and live file status (resume)
                      --pack         AST-packed target + blast callers + memory (context / pack)
                      --rerank       Rerank boot candidates via reflex engine (rerank-engram)
                      --map          Offline 3D repository map (--html) (map)
                      --cards        Shift-left Evalkit invariant cards [--budget N]
  gather PATH:QUERY.. Read: bounded file/symbol spans with session dedup receipts
                      --batch        Keep resolvable queries on lookup misses
                      --outline      Verified symbol outline for one or more files (outline)
                      --log          Slice noisy CI/test logs into failure windows (ci-slice)
                      --count        Count literal UTF-8 tokens offline (tokens)
  verify [--run]      Check: tracked diff NOCI risk and impacted local test shortlist
                      --antibodies   Screen diffs/trees for safety-invariant regressions (guard)
                      --risk         Score diff defect risk offline with Noci (noci / guard risk)
                      --triage       Fast exact BnB ODT diff triage (noci --triage)
                      --loop-check   Detect edit doom loops from trajectory JSON (guard loop-check)
                      --blast        Blast-radius callers for changed paths (impact --blast)
                      --eval         Run Evalkit check and verify report_sha256
                      --eval-init    Scaffold eval.toml from repo structure (--force, --dry-run)
                      --eval-release Run Evalkit release gate (--record to persist verdict)
  memory <SUBCMD>     Persist: project ledger (init [--ensure], sync, remember, handoff, status, admin)

SETUP, DIAGNOSTICS & PLUMBING:
  init                Initialize project ledger and build the initial L2 code index
  ensure [PATH]       Register the enclosing eligible project locally
  doctor              Verify features, config, consent, no-egress sentinels, and SQLite
  config <show|init>  Inspect effective config or write starter myelum.toml
  trust               Pin, inspect (--status), or revoke (--revoke) project myelum.toml trust
  consent [set|revoke] Inspect or set explicit reflex consent (separate from config.toml)
  meter               Account for measured tokens, cached input and priced A/B comparisons
  hook <event>        Native in-process Claude Code / Antigravity / Codex hook handler
  preflight           Concurrent in-process boot + impact --blast + reflex rerank [--pack]
  tokens --worker     Persistent length-prefixed offline token counter worker
  mcp                 Run stdio MCP (2025-06-18) server bound to one registered root

MEMORY COMMANDS (myelum memory <...>):
  sync [--session ID] Get only changed project decisions
  init, status, boot, remember, outline, impact, handoff [save|resolve], handoff-save, admin, mcp

LENS COMMANDS (myelum lens <...>):
  pack, ci-slice, read, lens <read|log|pack|ci-slice>

REFLEX COMMANDS (myelum decide <...>; optional 'reflex' feature):
  rerank, rerank-engram, decide <rerank-engram>

LEGACY ALIASES (all preserved for 100% compatibility):
  resume -> brief --resume          context / pack -> brief --pack
  rerank -> brief --rerank          map -> brief --map
  outline -> gather --outline       ci-slice / lens log -> gather --log
  tokens -> gather --count          focus -> gather PATH:QUERY
  guard antibodies -> verify --antibodies
  noci / guard risk -> verify --risk [--triage]
  guard loop-check -> verify --loop-check
  impact --blast -> verify --blast
  ensure -> memory init --ensure
";

pub(crate) const MEMORY_HELP_TEXT: &str = "\
myelum memory - Persist and query the local project ledger

USAGE:
  myelum memory [OPTIONS] <SUBCOMMAND> [ARGS...]

SUBCOMMANDS:
  init [--ensure]    Initialize ledger (`--ensure` registers eligible project like `myelum ensure`)
  sync               Poll for decision changes or establish the starting snapshot
  remember           Persist one verified memory entry via an atomic commit
  handoff            Read open handoffs; `handoff save` / `handoff resolve <ID>` to write/close
  status             Show sizes, HEAD, counts, and registered roots
  admin              Operator commands (`myelum memory admin` to list all)

GLOBAL OPTIONS:
  --root <ROOT>                  Explicit bound worktree root directory
  --budget <BUDGET>              Response budget (alias `--max-tokens`)
  --budget-bytes <BUDGET_BYTES>  UTF-8 byte response budget (alias `--max-bytes`)
  --read-only                    Strict read-only mode (disables writes and cache refresh)
  -h, --help                     Print this help
";

pub(crate) const BRIEF_CANONICAL_MODES: &str = "\
Canonical modes (delegate remaining args):
  --resume   Recall latest handoff, pins and live file status (`myelum resume`)
  --pack     AST-packed target + blast callers + memory (`myelum context` / `pack`)
  --rerank   Rerank boot candidates via reflex engine (`myelum rerank-engram`)
  --map      Offline 3D repository map (`myelum map`)
  --cards    Shift-left Evalkit invariant cards (`myelum brief --cards [PACK]`)";

pub(crate) const GATHER_CANONICAL_MODES: &str = "\
Canonical modes (delegate remaining args):
  --outline        Verified symbol outline for one or more files (`myelum outline`)
                   --compact (AG default), --json (full JSON), --session ID delta cache (`= unchanged`; --fresh to re-emit, --no-cache)
  --log/--ci-slice Slice noisy CI/test logs into failure windows (`myelum ci-slice`)
  --count          Count literal UTF-8 tokens offline (`myelum tokens`)";

pub(crate) const VERIFY_CANONICAL_MODES: &str = "\
Canonical modes (delegate remaining args):
  --antibodies  Screen diffs or repo trees for safety invariants (`myelum guard antibodies`)
  --risk        Score diff defect risk offline with Noci (`myelum noci`)
  --triage      Fast exact BnB ODT diff triage (`myelum noci --triage`)
  --loop-check  Detect edit doom loops from trajectory JSON (`myelum guard loop-check`)
  --blast       Blast-radius callers for changed paths (`myelum impact --blast`)
  --eval        Run Evalkit check and verify report_sha256 (`evalkit check`)
  --eval-init   Synthesize strict eval.toml from live repo signals (`--force`, `--dry-run`)
  --eval-release Run Evalkit release gate with sabotage verification (`--record`)";
