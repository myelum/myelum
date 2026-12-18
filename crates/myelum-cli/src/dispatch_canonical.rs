//! Thin canonical 4-verb flag routing (`brief`, `gather`, `verify`, `memory`).
//!
//! Resolves mode flags before `--` while skipping values of value-taking flags so
//! flag values are never misclassified as routing flags. Delegates directly to the
//! existing handlers with zero code duplication.

use std::ffi::OsString;
use std::process::ExitCode;

use crate::cli_args::{TopFlags, extract_anchor_root};
use crate::dispatch::{
    RuntimeContext, emit_cli_error, load_runtime_context, run_lens_direct, run_memory_direct,
    run_reflex_direct,
};
use crate::help_text::{MEMORY_HELP_TEXT, write_help};
use crate::{commands, context, guard, guard_risk, map};

const BRIEF_VAL_FLAGS: &str = "--file --budget --max-tokens --session --policy --cache-window \
 --root --path --skeleton --since --target --targets --caller --callers --symbol --call-site-lines \
 --budget-tokens --format --max-bytes --max-lines --timeout-ms --boot-json --task --repo --config \
 --provider --model --top-k --min-score --min-candidates --focus --tokenizer --out --max-files --max-edges";

const GATHER_VAL_FLAGS: &str = "--session --context --budget --max-tokens --budget-bytes \
 --max-bytes --tokenizer --root --path --file --limit --cursor --max-lines --timeout-ms \
 --compile-vocab --out";

const VERIFY_VAL_FLAGS: &str = "--file --root --model --warn-threshold --budget --max-tokens \
 --budget-bytes --max-bytes --path --limit --cursor";

const OUTLINE_VAL_FLAGS: &str =
    "--root --budget --max-tokens --budget-bytes --max-bytes --limit --cursor";

const TOKENIZER_ERR: &str = "--tokenizer applies to tokens, focus, gather, brief, resume, pack, \
 lens, context, memory, sync, boot, outline, impact, handoff or mcp";

fn flag_in(table: &str, tok: &str) -> bool {
    table.split_ascii_whitespace().any(|f| f == tok)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteKind {
    Resume,
    Tokens,
    Ensure,
    MemoryHelp,
    Map,
    GuardAntibodies,
    GuardLoopCheck,
    GuardRisk,
    Context,
    LensPack,
    LensCiSlice,
    Rerank,
    Outline,
    ImpactBlast,
}

/// Resolved canonical sub-mode and forwarded arguments for `brief`, `gather`, `verify`, or `memory`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CanonicalRoute {
    pub(crate) kind: RouteKind,
    pub(crate) args: Vec<OsString>,
}

impl CanonicalRoute {
    fn new(kind: RouteKind, args: Vec<OsString>) -> Self {
        Self { kind, args }
    }

    pub(crate) fn supports_top_tokenizer(&self) -> bool {
        matches!(
            self.kind,
            RouteKind::Resume
                | RouteKind::Tokens
                | RouteKind::MemoryHelp
                | RouteKind::Context
                | RouteKind::LensPack
                | RouteKind::LensCiSlice
                | RouteKind::Outline
                | RouteKind::ImpactBlast
        )
    }

    pub(crate) fn activity_name(&self) -> Option<&'static str> {
        match self.kind {
            RouteKind::Resume => Some("resume"),
            RouteKind::Context => Some("context"),
            RouteKind::LensPack => Some("pack"),
            RouteKind::Outline => Some("outline"),
            RouteKind::LensCiSlice => Some("ci-slice"),
            RouteKind::ImpactBlast => Some("impact"),
            RouteKind::GuardAntibodies | RouteKind::GuardLoopCheck | RouteKind::GuardRisk => {
                Some("verify")
            }
            RouteKind::Tokens
            | RouteKind::Ensure
            | RouteKind::MemoryHelp
            | RouteKind::Map
            | RouteKind::Rerank => None,
        }
    }
}

/// Inspect `(subcmd, subargs)` and resolve a canonical mode flag if present.
pub(crate) fn resolve(
    subcmd: &str,
    subargs: &[OsString],
) -> Result<Option<CanonicalRoute>, String> {
    match subcmd {
        "brief" => resolve_brief(subargs),
        "gather" => resolve_gather(subargs),
        "verify" => resolve_verify(subargs),
        "memory" => resolve_memory(subargs),
        _ => Ok(None),
    }
}

/// Execute a resolved canonical route with full tokenizer, config, and trust handling.
pub(crate) fn execute(route: CanonicalRoute, flags: TopFlags) -> ExitCode {
    if flags.tokenizer.is_some() && !route.supports_top_tokenizer() {
        return emit_cli_error(TOKENIZER_ERR);
    }
    let scope = flags.tokenizer.unwrap_or_default();
    match route.kind {
        RouteKind::MemoryHelp => write_help(MEMORY_HELP_TEXT),
        RouteKind::Resume => {
            crate::compute::enable(flags.offline);
            scope.scope(|| crate::resume::run(&route.args, flags.tokenizer))
        }
        RouteKind::Tokens => {
            crate::compute::enable(flags.offline);
            scope.scope(|| crate::focus::run("tokens", &route.args, flags.tokenizer))
        }
        RouteKind::Ensure => commands::ensure::run(&route.args, true),
        RouteKind::Map => map::run(&route.args),
        RouteKind::GuardAntibodies => guard::run(&prepend("antibodies", &route.args)),
        RouteKind::GuardLoopCheck => guard::run(&prepend("loop-check", &route.args)),
        RouteKind::GuardRisk => guard_risk::run_noci(&route.args),
        _ => run_configured(route, flags, scope),
    }
}

fn run_configured(
    route: CanonicalRoute,
    flags: TopFlags,
    tokenizer: myelum_core::tokens::Tokenizer,
) -> ExitCode {
    let allow_repo = route.kind == RouteKind::Rerank;
    let anchor = extract_anchor_root(&route.args, allow_repo);
    let ctx = match load_runtime_context(flags, anchor.as_deref(), false) {
        Ok(c) => c,
        Err(msg) => return emit_cli_error(&msg),
    };
    tokenizer.scope(|| dispatch_configured(route, &ctx))
}

fn dispatch_configured(route: CanonicalRoute, ctx: &RuntimeContext) -> ExitCode {
    match route.kind {
        RouteKind::Context => context::run(&route.args, ctx),
        RouteKind::LensPack => run_lens_direct("pack", &route.args),
        RouteKind::LensCiSlice => run_lens_direct("ci-slice", &route.args),
        RouteKind::Rerank => run_reflex_direct("rerank-engram", &route.args, ctx),
        RouteKind::Outline => run_gather_outline(&route.args),
        RouteKind::ImpactBlast => run_memory_direct("impact", &route.args),
        _ => emit_cli_error("internal error: unexpected canonical route"),
    }
}

fn prepend(head: &str, tail: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(tail.len() + 1);
    out.push(OsString::from(head));
    out.extend(tail.iter().cloned());
    out
}

fn resolve_brief(subargs: &[OsString]) -> Result<Option<CanonicalRoute>, String> {
    let modes = ["--resume", "--pack", "--rerank", "--map"];
    let Some((found, rest)) = extract_mode_flag(subargs, &modes, BRIEF_VAL_FLAGS)? else {
        return Ok(None);
    };
    let kind = match found {
        "--resume" => RouteKind::Resume,
        "--pack" if uses_lens_pack_flags(&rest) => RouteKind::LensPack,
        "--pack" => RouteKind::Context,
        "--rerank" => RouteKind::Rerank,
        "--map" => RouteKind::Map,
        _ => return Ok(None),
    };
    Ok(Some(CanonicalRoute::new(kind, rest)))
}

fn resolve_gather(subargs: &[OsString]) -> Result<Option<CanonicalRoute>, String> {
    let modes = ["--outline", "--log", "--ci-slice", "--count"];
    let Some((found, rest)) = extract_mode_flag(subargs, &modes, GATHER_VAL_FLAGS)? else {
        return Ok(None);
    };
    let kind = match found {
        "--outline" => RouteKind::Outline,
        "--log" | "--ci-slice" => RouteKind::LensCiSlice,
        "--count" => RouteKind::Tokens,
        _ => return Ok(None),
    };
    Ok(Some(CanonicalRoute::new(kind, rest)))
}

fn resolve_verify(subargs: &[OsString]) -> Result<Option<CanonicalRoute>, String> {
    let mut kind: Option<RouteKind> = None;
    let mut strip = Vec::new();
    let mut i = 0usize;
    while i < subargs.len() {
        let Some(tok) = subargs[i].to_str() else {
            i += 1;
            continue;
        };
        if tok == "--" {
            break;
        }
        let step = match tok {
            "--antibodies" => Some((RouteKind::GuardAntibodies, true)),
            "--loop-check" => Some((RouteKind::GuardLoopCheck, true)),
            "--risk" => Some((RouteKind::GuardRisk, true)),
            "--triage" => Some((RouteKind::GuardRisk, false)),
            "--blast" => Some((RouteKind::ImpactBlast, false)),
            _ => None,
        };
        if let Some((next, remove)) = step {
            if let Some(prev) = kind
                && prev != next
            {
                return Err(format!(
                    "conflicting verify mode flags: cannot combine '{prev:?}' and '{next:?}'"
                ));
            }
            kind = Some(next);
            if remove {
                strip.push(i);
            }
            i += 1;
        } else {
            i += if flag_in(VERIFY_VAL_FLAGS, tok) { 2 } else { 1 };
        }
    }
    Ok(kind.map(|k| CanonicalRoute::new(k, omit_indices(subargs, &strip))))
}

fn resolve_memory(subargs: &[OsString]) -> Result<Option<CanonicalRoute>, String> {
    if subargs.len() == 1 && matches!(subargs[0].to_str(), Some("-h" | "--help")) {
        return Ok(Some(CanonicalRoute::new(RouteKind::MemoryHelp, Vec::new())));
    }
    if subargs.first().and_then(|s| s.to_str()) != Some("init") {
        return Ok(None);
    }
    let tail = &subargs[1..];
    let mut strip = Vec::new();
    let mut i = 0usize;
    while i < tail.len() {
        let Some(tok) = tail[i].to_str() else {
            i += 1;
            continue;
        };
        if tok == "--" {
            break;
        }
        if tok == "--ensure" {
            strip.push(i);
            i += 1;
        } else {
            i += if matches!(tok, "--root" | "--budget" | "--budget-bytes") {
                2
            } else {
                1
            };
        }
    }
    if strip.is_empty() {
        return Ok(None);
    }
    Ok(Some(CanonicalRoute::new(
        RouteKind::Ensure,
        omit_indices(tail, &strip),
    )))
}

fn extract_mode_flag(
    subargs: &[OsString],
    modes: &[&'static str],
    value_flags: &str,
) -> Result<Option<(&'static str, Vec<OsString>)>, String> {
    let mut found: Option<&'static str> = None;
    let mut strip = Vec::new();
    let mut i = 0usize;
    while i < subargs.len() {
        let Some(tok) = subargs[i].to_str() else {
            i += 1;
            continue;
        };
        if tok == "--" {
            break;
        }
        if let Some(&matched) = modes.iter().find(|&&m| m == tok) {
            let same = |a: &str, b: &str| {
                a == b || matches!((a, b), ("--log", "--ci-slice") | ("--ci-slice", "--log"))
            };
            if let Some(prev) = found
                && !same(prev, matched)
            {
                return Err(format!(
                    "conflicting mode flags: cannot combine '{prev}' and '{matched}'"
                ));
            }
            found = Some(matched);
            strip.push(i);
            i += 1;
            continue;
        }
        i += if flag_in(value_flags, tok) { 2 } else { 1 };
    }
    Ok(found.map(|chosen| (chosen, omit_indices(subargs, &strip))))
}

fn omit_indices(args: &[OsString], strip: &[usize]) -> Vec<OsString> {
    args.iter()
        .enumerate()
        .filter(|(idx, _)| !strip.contains(idx))
        .map(|(_, arg)| arg.clone())
        .collect()
}

fn uses_lens_pack_flags(args: &[OsString]) -> bool {
    let (mut has_lens, mut has_path, mut i) = (false, false, 0usize);
    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            i += 1;
            continue;
        };
        if tok == "--" {
            break;
        }
        let flag = tok.split('=').next().unwrap_or(tok);
        if flag == "--path" {
            has_path = true;
        } else if matches!(
            flag,
            "--target"
                | "--targets"
                | "--caller"
                | "--callers"
                | "--call-site-lines"
                | "--budget-tokens"
                | "--format"
        ) {
            has_lens = true;
        }
        i += if !tok.contains('=') && flag_in(BRIEF_VAL_FLAGS, tok) {
            2
        } else {
            1
        };
    }
    has_lens && !has_path
}

/// Dispatch `myelum gather --outline` to `engram outline` (single-path parity + multi-path NDJSON).
fn run_gather_outline(args: &[OsString]) -> ExitCode {
    let (mut shared, mut cleaned, mut targets) = (Vec::new(), Vec::new(), Vec::new());
    let (mut has_cursor, mut after_dd, mut i) = (false, false, 0usize);

    while i < args.len() {
        let arg = &args[i];
        let tok = (!after_dd).then(|| arg.to_str()).flatten();
        match tok {
            Some("--") => {
                after_dd = true;
                cleaned.push(arg.clone());
                i += 1;
            }
            Some("--json") => {
                i += 1;
            }
            Some("--path" | "--file") => {
                cleaned.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    cleaned.push(val.clone());
                    targets.push(val.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(t) if t.starts_with("--path=") || t.starts_with("--file=") => {
                let val = t.split_once('=').map_or("", |(_, v)| v);
                cleaned.push(arg.clone());
                targets.push(OsString::from(val));
                i += 1;
            }
            Some(t) if flag_in(OUTLINE_VAL_FLAGS, t) => {
                has_cursor |= t == "--cursor";
                cleaned.push(arg.clone());
                shared.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    cleaned.push(val.clone());
                    shared.push(val.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(t) if t.starts_with('-') => {
                has_cursor |= t.starts_with("--cursor=");
                cleaned.push(arg.clone());
                shared.push(arg.clone());
                i += 1;
            }
            _ => {
                cleaned.push(arg.clone());
                targets.push(arg.clone());
                i += 1;
            }
        }
    }

    if targets.len() <= 1 {
        return run_memory_direct("outline", &cleaned);
    }
    if has_cursor {
        return emit_cli_error(
            "--cursor cannot be combined with multiple paths in `myelum gather --outline`",
        );
    }
    for target in targets {
        let mut per_file = shared.clone();
        per_file.push(OsString::from("--"));
        per_file.push(target);
        let code = run_memory_direct("outline", &per_file);
        if code != ExitCode::SUCCESS {
            return code;
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn brief_routes_modes_and_skips_flag_values() {
        assert_eq!(
            resolve("brief", &os(&["--resume", "--risk"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::Resume,
                os(&["--risk"])
            )))
        );
        assert_eq!(
            resolve("brief", &os(&["--pack", "--path", "src/lib.rs"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::Context,
                os(&["--path", "src/lib.rs"])
            )))
        );
        assert_eq!(
            resolve("brief", &os(&["--pack", "--target", "src/lib.rs:foo"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::LensPack,
                os(&["--target", "src/lib.rs:foo"])
            )))
        );
        assert_eq!(
            resolve("brief", &os(&["--rerank", "--offline", "--task", "x"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::Rerank,
                os(&["--offline", "--task", "x"])
            )))
        );
        assert_eq!(
            resolve("brief", &os(&["--map", "--html"])),
            Ok(Some(CanonicalRoute::new(RouteKind::Map, os(&["--html"]))))
        );
        assert_eq!(
            resolve("brief", &os(&["--session", "--map", "MySymbol"])),
            Ok(None)
        );
        assert_eq!(resolve("brief", &os(&["--", "--resume"])), Ok(None));
        assert!(resolve("brief", &os(&["--resume", "--map"])).is_err());
    }

    #[test]
    fn gather_verify_and_memory_routes() {
        assert_eq!(
            resolve("gather", &os(&["--outline", "src/a.rs", "src/b.rs"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::Outline,
                os(&["src/a.rs", "src/b.rs"])
            )))
        );
        assert_eq!(
            resolve("gather", &os(&["--log", "ci.log"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::LensCiSlice,
                os(&["ci.log"])
            )))
        );
        assert_eq!(
            resolve("gather", &os(&["--count", "--json", "-"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::Tokens,
                os(&["--json", "-"])
            )))
        );
        assert!(resolve("gather", &os(&["--outline", "--count"])).is_err());

        assert_eq!(
            resolve("verify", &os(&["--antibodies", "--root", "."])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::GuardAntibodies,
                os(&["--root", "."])
            )))
        );
        assert_eq!(
            resolve("verify", &os(&["--risk", "--triage", "--stdin"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::GuardRisk,
                os(&["--triage", "--stdin"])
            )))
        );
        assert_eq!(
            resolve("verify", &os(&["--triage", "--stdin"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::GuardRisk,
                os(&["--triage", "--stdin"])
            )))
        );
        assert_eq!(
            resolve("verify", &os(&["--blast", "src/lib.rs"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::ImpactBlast,
                os(&["--blast", "src/lib.rs"])
            )))
        );
        assert!(resolve("verify", &os(&["--antibodies", "--blast"])).is_err());

        assert_eq!(
            resolve("memory", &os(&["--help"])),
            Ok(Some(CanonicalRoute::new(RouteKind::MemoryHelp, Vec::new())))
        );
        assert_eq!(
            resolve("memory", &os(&["init", "--ensure", "--quiet", "/tmp/r"])),
            Ok(Some(CanonicalRoute::new(
                RouteKind::Ensure,
                os(&["--quiet", "/tmp/r"])
            )))
        );
        assert_eq!(
            resolve("memory", &os(&["init", "--root", "/tmp/r"])),
            Ok(None)
        );
    }
}
