//! Unified `myelum context` command and the read-only memory access shared with `preflight`.
//!
//! Reads `myelum-memory` (`boot` + `impact --blast`) over ONE shared strict read-only
//! ledger open and hands both to `context_build` under a single unified token budget.

use std::collections::{BTreeSet, VecDeque};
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
use engram::contract::secrets::detect_secret;
use engram::contract::{
    BootArgs, ImpactArgs, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, MAX_IMPACT_PATHS, OperationV1,
    RequestBudget, RequestV1, WIRE_VERSION, validate_request,
};
use engram::transport::cli_ops::resolve_bound_paths;
use engram_lens::TargetSpec;
use myelum_core::scrub_home_paths;
use serde_json::{Value, json};

use crate::context_build::{build_context_from_memory, validate_context_inputs};
use crate::context_format::confine_existing_file;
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

    let (boot_value, impact_value) =
        run_boot_and_impact_single_open(args.root.as_deref(), &impact_paths, budget_tokens);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let params = ContextBuildParams {
        root: &target_root,
        explicit_root: args.root.as_deref(),
        paths: &args.paths,
        skeletons: &args.skeletons,
        budget_tokens,
        since: args.since.as_deref(),
        boot: &boot_value,
        impact: impact_value.as_ref(),
        elapsed_ms,
    };
    let payload = match build_context_from_memory(&params) {
        Ok(v) => v,
        Err(err) => return emit_cli_error(&err),
    };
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

/// Dispatch `impact --blast` in batches of at most `MAX_IMPACT_PATHS` on one already-open
/// dispatcher using the server ceiling budget. Multi-path batches that return `truncated: true`,
/// `budget_too_small`, or `invalid_input` are split in half and retried so valid sibling paths
/// keep full blast coverage while unrecoverable paths are isolated in `data.failed`.
pub fn dispatch_impact_batched(dispatcher: &mut AppDispatcher, impact_paths: &[String]) -> Value {
    let budget = RequestBudget {
        tokens: Some(MAX_BUDGET_TOKENS),
        bytes: Some(MAX_BUDGET_BYTES),
    };
    dispatch_impact_with_budget(dispatcher, impact_paths, budget)
}

#[derive(Default)]
struct ImpactMerge {
    first_ok: Option<Value>,
    first_err: Option<Value>,
    items: Vec<Value>,
    unknown: Vec<Value>,
    seen_unknown: BTreeSet<String>,
    failed: Vec<Value>,
    seen_failed: BTreeSet<String>,
    truncated: bool,
}

impl ImpactMerge {
    fn absorb_ok(&mut self, resp: Value, resp_truncated: bool) {
        self.truncated |= resp_truncated;
        if let Some(items) = resp.pointer("/data/items").and_then(Value::as_array) {
            self.items.extend(items.iter().cloned());
        }
        extend_unique_unknowns(&resp, &mut self.seen_unknown, &mut self.unknown);
        if self.first_ok.is_none() {
            self.first_ok = Some(resp);
        }
    }

    fn absorb_failure(&mut self, chunk: &[String], resp: Value) {
        record_failed_chunk(chunk, &resp, &mut self.seen_failed, &mut self.failed);
        self.truncated = true;
        if self.first_err.is_none() {
            self.first_err = Some(resp);
        }
    }

    fn finish(self) -> Value {
        let Some(mut merged) = self.first_ok else {
            let mut err = self.first_err.unwrap_or_else(|| {
                json!({
                    "v": WIRE_VERSION,
                    "ok": false,
                    "error": { "code": "internal_error", "message": "impact dispatch produced no result" }
                })
            });
            attach_failed_details(&mut err, self.failed);
            return err;
        };
        if let Some(data) = merged.get_mut("data").and_then(Value::as_object_mut) {
            data.insert("items".to_owned(), Value::Array(self.items));
            if self.unknown.is_empty() {
                data.remove("unknown");
            } else {
                data.insert("unknown".to_owned(), Value::Array(self.unknown));
            }
            if self.failed.is_empty() {
                data.remove("failed");
            } else {
                data.insert("failed".to_owned(), Value::Array(self.failed));
            }
        }
        if let Some(obj) = merged.as_object_mut() {
            obj.insert(
                "truncated".to_owned(),
                Value::Bool(self.truncated || !self.seen_failed.is_empty()),
            );
        }
        merged
    }
}

fn dispatch_impact_with_budget(
    dispatcher: &mut AppDispatcher,
    impact_paths: &[String],
    budget: RequestBudget,
) -> Value {
    if impact_paths.is_empty() {
        return dispatch_on(
            dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: Vec::new(),
                blast: true,
            }),
            budget,
        );
    }
    let mut queue: VecDeque<&[String]> = impact_paths.chunks(MAX_IMPACT_PATHS).collect();
    let mut merge = ImpactMerge::default();

    while let Some(chunk) = queue.pop_front() {
        let resp = dispatch_on(
            dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: chunk.to_vec(),
                blast: true,
            }),
            budget.clone(),
        );
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let resp_truncated = resp
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if resp_truncated && split_chunk(chunk, &mut queue) {
                continue;
            }
            merge.absorb_ok(resp, resp_truncated);
            continue;
        }
        let err_code = resp.pointer("/error/code").and_then(Value::as_str);
        if matches!(
            err_code,
            Some("budget_too_small" | "invalid_input" | "secret_blocked")
        ) && split_chunk(chunk, &mut queue)
        {
            continue;
        }
        merge.absorb_failure(chunk, resp);
    }

    merge.finish()
}

fn attach_failed_details(err: &mut Value, failed: Vec<Value>) {
    if failed.is_empty() {
        return;
    }
    let Some(err_obj) = err.get_mut("error").and_then(Value::as_object_mut) else {
        return;
    };
    let details = err_obj
        .entry("details".to_owned())
        .or_insert_with(|| json!({}));
    if let Some(details_obj) = details.as_object_mut() {
        details_obj.insert("failed".to_owned(), Value::Array(failed));
    }
}

fn split_chunk<'a>(chunk: &'a [String], queue: &mut VecDeque<&'a [String]>) -> bool {
    if chunk.len() <= 1 {
        return false;
    }
    let mid = chunk.len() / 2;
    queue.push_front(&chunk[mid..]);
    queue.push_front(&chunk[..mid]);
    true
}

fn record_failed_chunk(
    chunk: &[String],
    resp: &Value,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<Value>,
) {
    let code = resp
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("internal_error");
    let raw_msg = resp
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("impact request failed");
    let message = if detect_secret(raw_msg).is_some() {
        "path rejected by secret screening".to_owned()
    } else {
        scrub_home_paths(raw_msg)
    };
    for path in chunk {
        let is_secret = code == "secret_blocked" || detect_secret(path).is_some();
        if is_secret {
            out.push(json!({
                "path": "<redacted:secret_blocked>",
                "code": code,
                "message": message,
            }));
            continue;
        }
        let safe_path = scrub_home_paths(path);
        if seen.insert(safe_path.clone()) {
            out.push(json!({
                "path": safe_path,
                "code": code,
                "message": message,
            }));
        }
    }
}

fn extend_unique_unknowns(resp: &Value, seen: &mut BTreeSet<String>, out: &mut Vec<Value>) {
    let Some(unknowns) = resp.pointer("/data/unknown").and_then(Value::as_array) else {
        return;
    };
    for entry in unknowns {
        if entry.as_str().is_none_or(|s| seen.insert(s.to_owned())) {
            out.push(entry.clone());
        }
    }
}

/// Run `boot` and `impact --blast` over ONE shared strict read-only ledger open.
pub fn run_boot_and_impact_single_open(
    root: Option<&Path>,
    impact_paths: &[String],
    boot_budget: usize,
) -> (Value, Option<Value>) {
    let mut dispatcher = match open_gated_ro_dispatcher(root) {
        Ok(d) => d,
        Err(err_val) => return (err_val.clone(), Some(err_val)),
    };
    let boot = dispatch_on(
        &mut dispatcher,
        OperationV1::Boot(BootArgs::default()),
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
    fn batched_impact_splits_budget_failures_and_merges_later_unknowns() {
        use engram::app::Capabilities;
        use engram::store::ledger::LedgerStore;
        use engram::store::{build_project_paths, compute_project_key, compute_root_id};

        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 data_dir");
        }
        let long_seg = "long_module_segment_".repeat(5);
        std::fs::create_dir_all(repo.join("src").join(&long_seg)).expect("mkdir long");

        let mut paths = Vec::new();
        for idx in 0..34 {
            let rel = format!("src/{long_seg}/file_{idx:02}.rs");
            std::fs::write(
                repo.join(&rel),
                format!("pub fn f_{idx}() -> usize {{ {idx} }}\n"),
            )
            .expect("write long file");
            paths.push(rel);
        }
        // Entry #35 (in batch 2) is a live outward-pointing symlink (`data.unknown` in memory).
        #[cfg(unix)]
        let _outside = {
            let outside = tempfile::tempdir().expect("outside tempdir");
            let ext = outside.path().join("outside.rs");
            std::fs::write(&ext, "pub fn ext() {}\n").expect("write outside");
            std::os::unix::fs::symlink(&ext, repo.join("src/escape_batch_two.rs"))
                .expect("symlink outside");
            paths.push("src/escape_batch_two.rs".to_owned());
            outside
        };

        let canon_repo = repo.canonicalize().expect("canon repo");
        let key = compute_project_key(None, &canon_repo);
        let root_id = compute_root_id(&canon_repo);
        let project_paths = build_project_paths(data_dir, key, root_id, canon_repo);
        LedgerStore::init_or_register_root(&project_paths, 1_795_700_000).expect("init ledger");
        let mut dispatcher = AppDispatcher::open(
            project_paths,
            Capabilities::read_only(),
            Arc::new(SystemClock),
        )
        .expect("open dispatcher");

        // Tight budget forces `budget_too_small` on full 32-path first batch AND later batch;
        // halving recovers every valid item and preserves `data.unknown` from batch 2.
        let tight_budget = RequestBudget {
            tokens: Some(400),
            bytes: Some(2_400),
        };
        let resp = dispatch_impact_with_budget(&mut dispatcher, &paths, tight_budget);
        assert_eq!(resp["ok"], true, "{resp}");
        let items = resp
            .pointer("/data/items")
            .and_then(Value::as_array)
            .expect("items array");
        assert_eq!(items.len(), 34, "{resp}");
        #[cfg(unix)]
        {
            let unknowns: Vec<&str> = resp
                .pointer("/data/unknown")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            assert_eq!(unknowns, ["src/escape_batch_two.rs"], "{resp}");
        }
    }

    fn open_caller_fixture() -> (tempfile::TempDir, AppDispatcher) {
        use engram::app::Capabilities;
        use engram::store::ledger::LedgerStore;
        use engram::store::{build_project_paths, compute_project_key, compute_root_id};

        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 data_dir");
        }
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(repo.join("src/a.rs"), "pub fn alpha_fn() -> u32 { 1 }\n").expect("a.rs");
        std::fs::write(repo.join("src/b.rs"), "pub fn beta_fn() -> u32 { 2 }\n").expect("b.rs");
        for idx in 0..8 {
            std::fs::write(
                repo.join(format!("src/call_a_{idx}.rs")),
                format!("pub fn ca_{idx}() -> u32 {{ crate::a::alpha_fn() }}\n"),
            )
            .expect("call_a");
            std::fs::write(
                repo.join(format!("src/call_b_{idx}.rs")),
                format!("pub fn cb_{idx}() -> u32 {{ crate::b::beta_fn() }}\n"),
            )
            .expect("call_b");
        }
        let canon_repo = repo.canonicalize().expect("canon repo");
        let key = compute_project_key(None, &canon_repo);
        let root_id = compute_root_id(&canon_repo);
        let project_paths = build_project_paths(data_dir, key, root_id, canon_repo);
        LedgerStore::init_or_register_root(&project_paths, 1_795_700_000).expect("init ledger");
        let mut rw = AppDispatcher::open(
            project_paths.clone(),
            Capabilities::full(),
            Arc::new(SystemClock),
        )
        .expect("open rw dispatcher");
        let indexed = dispatch_on(
            &mut rw,
            OperationV1::Index(engram::contract::IndexArgs {
                path: None,
                cursor: None,
                all: true,
            }),
            RequestBudget {
                tokens: Some(MAX_BUDGET_TOKENS),
                bytes: Some(MAX_BUDGET_BYTES),
            },
        );
        assert_eq!(indexed["ok"], true, "{indexed}");
        drop(rw);
        let dispatcher = AppDispatcher::open(
            project_paths,
            Capabilities::read_only(),
            Arc::new(SystemClock),
        )
        .expect("open dispatcher");
        (dir, dispatcher)
    }

    #[test]
    fn batched_impact_splits_truncated_multi_path_responses_and_recovers_callers() {
        let (_dir, mut dispatcher) = open_caller_fixture();
        let pair = vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()];
        let full_pair = dispatch_on(
            &mut dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: pair.clone(),
                blast: true,
            }),
            RequestBudget {
                tokens: Some(MAX_BUDGET_TOKENS),
                bytes: Some(MAX_BUDGET_BYTES),
            },
        );
        assert_eq!(full_pair["ok"], true, "{full_pair}");
        assert_eq!(full_pair["truncated"], false, "{full_pair}");
        let full_bytes = serde_json::to_string(&full_pair).expect("ser").len();
        // Slightly below full 2-item size forces `pack_impact_envelope` to trim callers and
        // return `ok: true, truncated: true` while leaving ample room for each 1-path split.
        let trunc_budget = RequestBudget {
            tokens: Some(MAX_BUDGET_TOKENS),
            bytes: Some(full_bytes - 200),
        };
        let raw_combined = dispatch_on(
            &mut dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: pair.clone(),
                blast: true,
            }),
            trunc_budget.clone(),
        );
        assert_eq!(raw_combined["ok"], true, "{raw_combined}");
        assert_eq!(
            raw_combined["truncated"], true,
            "combined request must truncate to exercise retry split: {raw_combined}"
        );

        let recovered = dispatch_impact_with_budget(&mut dispatcher, &pair, trunc_budget);
        assert_eq!(recovered["ok"], true, "{recovered}");
        assert_eq!(recovered["truncated"], false, "{recovered}");
        let items = recovered["data"]["items"].as_array().expect("items");
        assert_eq!(items.len(), 2, "{recovered}");
        for item in items {
            assert_eq!(
                item["callers"].as_array().map(Vec::len),
                Some(8),
                "{recovered}"
            );
        }
    }

    #[test]
    fn batched_impact_isolates_invalid_paths_into_data_failed() {
        let (_dir, mut dispatcher) = open_caller_fixture();
        let mixed = vec![
            "src/bad:path".to_owned(),
            "src/a.rs".to_owned(),
            "src/b.rs".to_owned(),
        ];
        let partial = dispatch_impact_batched(&mut dispatcher, &mixed);
        assert_eq!(partial["ok"], true, "{partial}");
        assert_eq!(partial["truncated"], true, "{partial}");
        let ok_paths: Vec<&str> = partial["data"]["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert_eq!(ok_paths, ["src/a.rs", "src/b.rs"], "{partial}");
        let failed = partial["data"]["failed"].as_array().expect("failed");
        assert_eq!(failed.len(), 1, "{partial}");
        assert_eq!(failed[0]["path"], "src/bad:path");
        assert_eq!(failed[0]["code"], "invalid_input");
    }

    #[test]
    fn batched_impact_isolates_secret_paths_redacts_them_and_keeps_all_failed_diagnostics() {
        let (_dir, mut dispatcher) = open_caller_fixture();
        let secret = "ghp_0123456789abcdef0123456789abcdef0123";
        let secret_path = format!("src/{secret}.rs");

        // Mixed secret + valid siblings: valid siblings succeed and secret is never echoed.
        let mixed = vec![
            secret_path.clone(),
            "src/a.rs".to_owned(),
            "src/b.rs".to_owned(),
        ];
        let partial = dispatch_impact_batched(&mut dispatcher, &mixed);
        assert_eq!(partial["ok"], true, "{partial}");
        assert_eq!(partial["truncated"], true, "{partial}");
        assert!(!partial.to_string().contains(secret), "{partial}");
        let ok_paths: Vec<&str> = partial["data"]["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert_eq!(ok_paths, ["src/a.rs", "src/b.rs"], "{partial}");
        let failed = partial["data"]["failed"].as_array().expect("failed");
        assert_eq!(failed.len(), 1, "{partial}");
        assert_eq!(failed[0]["path"], "<redacted:secret_blocked>");
        assert_eq!(failed[0]["code"], "secret_blocked");

        // All-failed batch preserves per-path diagnostics under `error.details.failed` and
        // redacts secret-bearing paths.
        let all_bad = vec!["src/bad:1".to_owned(), secret_path, "src/bad:2".to_owned()];
        let err = dispatch_impact_batched(&mut dispatcher, &all_bad);
        assert_eq!(err["ok"], false, "{err}");
        assert!(!err.to_string().contains(secret), "{err}");
        let details_failed = err
            .pointer("/error/details/failed")
            .and_then(Value::as_array)
            .expect("error.details.failed");
        assert_eq!(details_failed.len(), 3, "{err}");
        assert_eq!(details_failed[0]["path"], "src/bad:1");
        assert_eq!(details_failed[0]["code"], "invalid_input");
        assert_eq!(details_failed[1]["path"], "<redacted:secret_blocked>");
        assert_eq!(details_failed[1]["code"], "secret_blocked");
        assert_eq!(details_failed[2]["path"], "src/bad:2");
        assert_eq!(details_failed[2]["code"], "invalid_input");
    }
}
