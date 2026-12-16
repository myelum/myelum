//! Unified `myelum context` command and the read-only memory access shared with `preflight`.
//!
//! Reads `myelum-memory` (`boot` + `impact --blast`) over ONE shared strict read-only
//! ledger open and hands both to `context_build` under a single unified token budget.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use engram::app::{AppDispatcher, SystemClock};
use engram::contract::fields::validate_relative_path;
use engram::contract::{
    BootArgs, OperationV1, RequestBudget, RequestV1, WIRE_VERSION, validate_request,
};
use engram::transport::cli_ops::resolve_bound_paths;
use engram_lens::TargetSpec;
use myelum_core::scrub_home_paths;
use serde_json::{Value, json};

use crate::context_build::{build_context_from_memory, validate_context_inputs};
use crate::context_format::confine_existing_file;
use crate::context_impact::dispatch_impact_batched;
use crate::dispatch::{RuntimeContext, emit_cli_error};

#[derive(Debug, Parser)]
#[command(
    name = "myelum context",
    about = "Unified in-process memory + blast callers + AST-packed context under one token budget"
)]
struct ContextArgs {
    /// Explicit registered project root (defaults to current working directory)
    #[arg(long)]
    root: Option<PathBuf>,
    /// Target file (`path`) or symbol (`path:symbol`); repeatable
    #[arg(long = "path", required = true)]
    paths: Vec<String>,
    /// Non-target companion file shown signature-only in the stable prelude; repeatable
    #[arg(long = "skeleton", value_name = "PATH")]
    skeletons: Vec<String>,
    /// Unified token budget across prelude, packed code, memories, and blast radius
    #[arg(long)]
    budget: Option<usize>,
    /// Keep modified functions full relative to this Git revision while folding unchanged ones
    #[arg(long, value_name = "REV")]
    since: Option<String>,
    /// Emit structured JSON (`myelum.context.v1`) instead of plain prompt text
    #[arg(long)]
    json: bool,
    /// Emit compact single-line JSON (implies `--json`)
    #[arg(long)]
    compact: bool,
    /// Prefix packed source lines with their 1-based line number (`N: `); skeletons stay bare
    #[arg(long = "line-numbers")]
    line_numbers: bool,
}

/// Inputs for building a unified context packet from already-fetched memory JSON.
pub struct ContextBuildParams<'a> {
    pub root: &'a Path,
    /// Caller-supplied `--root` path when explicitly provided on the CLI.
    pub explicit_root: Option<&'a Path>,
    pub paths: &'a [String],
    /// Opt-in non-target companion files for the prelude's `## Code Skeletons`.
    pub skeletons: &'a [String],
    pub budget_tokens: usize,
    pub since: Option<&'a str>,
    /// Number packed target and caller source lines.
    pub line_numbers: bool,
    pub boot: &'a Value,
    pub impact: Option<&'a Value>,
    pub elapsed_ms: u64,
}

/// Run `myelum context` in-process using one shared strict read-only ledger open.
pub fn run(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let started = Instant::now();
    let argv = std::iter::once(OsString::from("myelum context")).chain(subargs.iter().cloned());
    let args = match ContextArgs::try_parse_from(argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    let target_root = match resolve_root_dir(args.root.as_deref()) {
        Ok(dir) => dir,
        Err(err) => return emit_cli_error(&err),
    };
    let budget_tokens = args
        .budget
        .unwrap_or(ctx.loaded.config.default_budget_tokens);
    if let Err(err) = validate_context_inputs(
        &target_root,
        &args.paths,
        &args.skeletons,
        budget_tokens,
        args.since.as_deref(),
    ) {
        return emit_cli_error(&err);
    }
    let impact_paths = impact_paths_for(&target_root, &args.paths);

    let focus = derive_boot_focus("", &args.paths);
    let (boot_value, impact_value) =
        run_boot_and_impact_single_open(args.root.as_deref(), &impact_paths, budget_tokens, focus);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let params = ContextBuildParams {
        root: &target_root,
        explicit_root: args.root.as_deref(),
        paths: &args.paths,
        skeletons: &args.skeletons,
        budget_tokens,
        since: args.since.as_deref(),
        line_numbers: args.line_numbers,
        boot: &boot_value,
        impact: impact_value.as_ref(),
        elapsed_ms,
    };
    let mut payload = match build_context_from_memory(&params) {
        Ok(v) => v,
        Err(err) => return emit_cli_error(&err),
    };
    let tokenizer = myelum_core::tokens::Tokenizer::current();
    if tokenizer != myelum_core::tokens::Tokenizer::Reference {
        payload["token_estimator"] = Value::String(tokenizer.name().into());
    }
    emit_context_output(&payload, args.json || args.compact, args.compact)
}

fn emit_context_output(payload: &Value, as_json: bool, compact: bool) -> ExitCode {
    if !as_json {
        let text = payload["text"].as_str().unwrap_or("");
        let _ = io::stdout().write_all(text.as_bytes());
        return ExitCode::SUCCESS;
    }
    let rendered = if compact {
        serde_json::to_string(payload)
    } else {
        serde_json::to_string_pretty(payload)
    };
    match rendered {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(err) => emit_cli_error(&format!("failed to serialize context JSON: {err}")),
    }
}

/// File paths for `impact`: resolved and root-confined with the same literal-filename
/// precedence packing uses, so `./src/lib.rs` and absolute in-root paths normalize to
/// `src/lib.rs` and an existing `a:foo` is never misattributed to `a`. Paths outside the root
/// or unrepresentable by memory's contract (such as colon filenames) are left out; duplicates
/// are removed and request order is preserved.
pub fn impact_paths_for(root: &Path, raw_paths: &[String]) -> Vec<String> {
    let Ok(canon_root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    raw_paths
        .iter()
        .filter_map(|raw| {
            let spec = TargetSpec::from_str(raw)
                .ok()?
                .with_literal_precedence(&canon_root);
            confine_existing_file(&spec.path, &canon_root)
        })
        .filter(|path| validate_relative_path(path, "paths").is_ok())
        .filter(|path| seen.insert(path.clone()))
        .collect()
}

/// Open ONE gated strict read-only `AppDispatcher` (skips `quick_check` when change stamp matches).
pub fn open_gated_ro_dispatcher(root: Option<&Path>) -> Result<AppDispatcher, Value> {
    let paths = resolve_bound_paths(root).map_err(|err| memory_error_json(&err))?;
    AppDispatcher::open_strict_read_only_gated(paths, Arc::new(SystemClock))
        .map_err(|err| memory_error_json(&err))
}

/// Dispatch one read-only memory operation against an already-open dispatcher.
pub fn dispatch_on(
    dispatcher: &mut AppDispatcher,
    op: OperationV1,
    budget: RequestBudget,
) -> Value {
    let req = match validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget,
    }) {
        Ok(r) => r,
        Err(err) => return memory_error_json(&err),
    };
    let resp = dispatcher.dispatch(req);
    serde_json::from_str(&resp.json_with_lf).unwrap_or_else(|err| {
        json!({
            "v": WIRE_VERSION,
            "ok": false,
            "error": { "code": "internal_error", "message": format!("decode failed: {err}") }
        })
    })
}

const MAX_PATH_FOCUS_BYTES: usize = 192;

/// Builds a sanitized single-line `BootArgs.focus` string bounded to `limits::QUERY` (512 bytes)
/// from target paths and an optional primary prompt/brief, or `None` when both are empty.
///
/// Target paths are appended before `primary` (capped at 192 bytes when `primary` is non-empty,
/// or up to `limits::QUERY` otherwise) so long prompts never truncate file path signals while
/// long path lists still leave room for prompt terms.
pub(crate) fn derive_boot_focus(primary: &str, paths: &[String]) -> Option<String> {
    let max_bytes = engram::contract::limits::QUERY;
    let path_budget = if primary.trim().is_empty() {
        max_bytes
    } else {
        MAX_PATH_FOCUS_BYTES.min(max_bytes)
    };
    let mut out = String::new();
    for path in paths.iter().take(8) {
        append_focus_fragment(&mut out, path, path_budget);
    }
    append_focus_fragment(&mut out, primary, max_bytes);
    let trimmed = out.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn append_focus_fragment(out: &mut String, fragment: &str, max_bytes: usize) {
    let mut pending_space = !out.is_empty();
    for ch in fragment.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        let extra = usize::from(pending_space) + ch.len_utf8();
        if out.len().saturating_add(extra) > max_bytes {
            break;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
}

/// Run `boot` and `impact --blast` over ONE shared strict read-only ledger open.
pub fn run_boot_and_impact_single_open(
    root: Option<&Path>,
    impact_paths: &[String],
    boot_budget: usize,
    focus: Option<String>,
) -> (Value, Option<Value>) {
    let mut dispatcher = match open_gated_ro_dispatcher(root) {
        Ok(d) => d,
        Err(err_val) => return (err_val.clone(), Some(err_val)),
    };
    let boot = dispatch_on(
        &mut dispatcher,
        OperationV1::Boot(BootArgs {
            focus,
            ..BootArgs::default()
        }),
        RequestBudget {
            tokens: Some(boot_budget),
            bytes: None,
        },
    );
    let impact = if impact_paths.is_empty() {
        None
    } else {
        Some(dispatch_impact_batched(&mut dispatcher, impact_paths))
    };
    (boot, impact)
}

fn resolve_root_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    match explicit {
        Some(path) => Ok(path.to_path_buf()),
        None => std::env::current_dir()
            .map_err(|err| format!("failed to read current working directory: {err}")),
    }
}

fn memory_error_json(err: &engram::contract::DomainError) -> Value {
    json!({
        "v": WIRE_VERSION,
        "ok": false,
        "error": { "code": err.code, "message": scrub_home_paths(&err.message) }
    })
}

#[cfg(test)]
mod tests {
    use engram::contract::MAX_IMPACT_PATHS;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn impact_paths_resolve_colon_filenames_like_the_packer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("a"), "fn foo() {}\n").expect("write a");
        let specs = ["a:foo".to_owned(), "a".to_owned()];
        assert_eq!(impact_paths_for(root, &specs), ["a"]);
        std::fs::write(root.join("a:foo"), "literal\n").expect("write a:foo");
        // The literal file is never misattributed to `a`; memory cannot index it, so it is
        // left out while `a` (requested on its own) keeps its blast radius.
        assert_eq!(impact_paths_for(root, &specs[..1]), Vec::<String>::new());
        assert_eq!(impact_paths_for(root, &specs), ["a"]);
        let missing = ["a:bar".to_owned()];
        assert_eq!(impact_paths_for(root, &missing), ["a"]);
    }

    #[test]
    fn impact_paths_normalize_dot_slash_and_absolute_in_root_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).expect("mkdir src");
        let lib_file = root.join("src/lib.rs");
        std::fs::write(&lib_file, "pub fn hi() {}\n").expect("write lib.rs");
        let abs = lib_file.canonicalize().expect("canon lib");
        let specs = [
            "./src/lib.rs".to_owned(),
            abs.to_string_lossy().into_owned(),
            format!("{}:hi", abs.to_string_lossy()),
        ];
        assert_eq!(impact_paths_for(root, &specs), ["src/lib.rs"]);
        // Paths outside the root are confined out.
        let outside = tempfile::tempdir().expect("outside tempdir");
        let esc_file = outside.path().join("secret.rs");
        std::fs::write(&esc_file, "fn no() {}\n").expect("write secret");
        assert_eq!(
            impact_paths_for(root, &[esc_file.to_string_lossy().into_owned()]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn impact_paths_preserve_all_valid_targets_beyond_32_for_batching() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let mut specs = Vec::new();
        for idx in 0..(MAX_IMPACT_PATHS + 5) {
            let name = format!("f{idx:02}.rs");
            std::fs::write(root.join(&name), "pub fn f() {}\n").expect("write file");
            specs.push(name);
        }
        let resolved = impact_paths_for(root, &specs);
        assert_eq!(resolved.len(), MAX_IMPACT_PATHS + 5);
        assert_eq!(resolved.first().map(String::as_str), Some("f00.rs"));
        assert_eq!(resolved.last().map(String::as_str), Some("f36.rs"));
    }

    #[test]
    fn derive_boot_focus_preserves_target_path_ahead_of_long_prompt() {
        let long_prompt = format!("investigate {}", "x".repeat(600));
        let paths = vec!["crates/spinor-cpu/src/tile.rs".to_owned()];
        let focus = derive_boot_focus(&long_prompt, &paths).expect("non-empty focus");
        assert!(
            focus.len() <= engram::contract::limits::QUERY,
            "focus exceeded QUERY limit: {} bytes",
            focus.len()
        );
        assert!(
            focus.starts_with("crates/spinor-cpu/src/tile.rs "),
            "target path must precede and survive a 600-char prompt: {focus}"
        );
        assert!(
            focus.contains("investigate"),
            "prompt prefix should still be appended within remaining budget: {focus}"
        );
    }
}
