//! Native Antigravity `SessionStart` hook (`myelum --offline hook antigravity session-start`).
//!
//! Zero subprocesses on the hot path: in-process `ensure` -> in-process `engram boot`
//! scoped with `Tokenizer::Gemma4.resolve_or_fallback()` -> local BM25+struct rerank
//! (with UTF-8 zero-savings guard) -> in-process `brief --engine --boot-supplied` ONLY on real
//! prompt or typed drift (works under `.engram/no-egress`) -> atomic `0600` `<safe_id>.boot.json`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use engram::contract::{BootArgs, OperationV1, RequestBudget};
use engram::transport::cli_ops::status_value;
use myelum_core::sha256_hex;
use myelum_core::tokens::Tokenizer;
use serde_json::{Value, json};

use crate::commands::ensure::ensure_path;
use crate::context::{dispatch_on, open_gated_ro_dispatcher};
use crate::hooks::ag_rerank::{
    RerankInput, RerankMeta, build_boot_focus, git_dirty_context, hot_ids, maybe_local_rerank,
    needs_rerank_dirty_context, pack_boot_json_to_budget, rerank_enabled,
};
use crate::hooks::ag_session_start_brief::build_source_brief;
use crate::hooks::common::{
    atomic_write_private, autopilot_state_dir, emit_ag_messages, emit_empty_obj, sanitize_id,
};

const DEFAULT_BOOT_MAX_TOKENS: usize = 4096;
const WIDE_POOL_MAX_TOKENS: usize = 16_384;
const WIDE_POOL_MAX_BYTES: usize = 131_072;

const ENSURE_INELIGIBLE: &[&str] = &[
    "disabled",
    "excluded",
    "ambiguous",
    "no_project",
    "not_git",
    "opted_out",
    "temp",
    "home",
    "scratch",
    "skipped",
];

/// Execute Antigravity `SessionStart` hook and emit valid JSON on stdout.
pub(crate) fn run(payload: &Value) {
    match build_session_start_message(payload) {
        Some(msg) => {
            let _ = emit_ag_messages(&[msg]);
        }
        None => emit_empty_obj(),
    }
}

pub(crate) fn build_session_start_message(payload: &Value) -> Option<String> {
    if env::var("ENGRAM_AUTOPILOT_DISABLE").as_deref() == Ok("1") {
        return None;
    }
    let candidates = collect_candidates(payload);
    let (root, status_data) = resolve_or_ensure_root(&candidates)?;
    let budget = env::var("ENGRAM_BOOT_MAX_TOKENS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_BOOT_MAX_TOKENS);

    let codec = Tokenizer::Gemma4.resolve_or_fallback();
    let mut dispatcher = open_gated_ro_dispatcher(Some(&root)).ok()?;
    let focus_sensitive = dispatcher.has_focus_sensitive_memories().unwrap_or(true);
    let dirty = focus_sensitive.then(|| git_dirty_context(&root));
    let boot_args = BootArgs {
        focus: build_boot_focus(payload, dirty.as_ref().map_or(&[], |(f, _)| f.as_slice())),
        ..BootArgs::default()
    };

    let fetch_ctx = BootFetchCtx {
        root: &root,
        boot_args: &boot_args,
        payload,
        dirty: dirty.as_ref().map(|(f, n)| (f.as_slice(), *n)),
        budget,
        codec,
    };
    let (boot_stdout, boot_tokens, raw_boot_tokens, rr_meta) =
        fetch_and_rerank_boot(&mut dispatcher, &fetch_ctx)?;

    let conv_id = payload
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let ctx = BootRenderCtx {
        root: &root,
        payload,
        conv_id,
        budget,
        codec,
        rr_meta: &rr_meta,
    };
    record_boot_state(&ctx, &status_data, boot_tokens, raw_boot_tokens);
    Some(format_session_start_packet(&ctx, &boot_stdout))
}

struct BootFetchCtx<'a> {
    root: &'a Path,
    boot_args: &'a BootArgs,
    payload: &'a Value,
    dirty: Option<(&'a [String], usize)>,
    budget: usize,
    codec: Tokenizer,
}

struct BootRenderCtx<'a> {
    root: &'a Path,
    payload: &'a Value,
    conv_id: &'a str,
    budget: usize,
    codec: Tokenizer,
    rr_meta: &'a RerankMeta,
}

fn fetch_and_rerank_boot(
    dispatcher: &mut engram::app::AppDispatcher,
    ctx: &BootFetchCtx<'_>,
) -> Option<(String, usize, usize, RerankMeta)> {
    if rerank_enabled()
        && let Some(res) = try_wide_pool_rerank(dispatcher, ctx)
    {
        return Some(res);
    }

    let boot_val = ctx.codec.scope(|| {
        dispatch_on(
            dispatcher,
            OperationV1::Boot(ctx.boot_args.clone()),
            RequestBudget {
                tokens: Some(ctx.budget),
                bytes: None,
            },
        )
    });
    if boot_val.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let raw_stdout = serde_json::to_string(&boot_val).ok()?;
    let raw_tokens = ctx.codec.count(&raw_stdout);
    let kept = hot_ids(&boot_val).len();
    Some((
        raw_stdout,
        raw_tokens,
        raw_tokens,
        RerankMeta {
            reranked: false,
            rerank_ms: 0,
            hot_kept: kept,
            hot_total: kept,
        },
    ))
}

fn try_wide_pool_rerank(
    dispatcher: &mut engram::app::AppDispatcher,
    ctx: &BootFetchCtx<'_>,
) -> Option<(String, usize, usize, RerankMeta)> {
    let pool_val = Tokenizer::Reference.scope(|| {
        dispatch_on(
            dispatcher,
            OperationV1::Boot(ctx.boot_args.clone()),
            RequestBudget {
                tokens: Some(WIDE_POOL_MAX_TOKENS.max(ctx.budget)),
                bytes: Some(WIDE_POOL_MAX_BYTES),
            },
        )
    });
    if pool_val.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let pool_json = serde_json::to_string(&pool_val).ok()?;
    let pool_tokens = ctx.codec.count(&pool_json);
    let pool_hot_total = pool_val
        .pointer("/data/hot")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let (baseline_stdout, baseline_tokens, baseline_ids) =
        pack_boot_json_to_budget(&pool_val, ctx.budget, ctx.codec)?;
    let pool_exceeded = pool_tokens > ctx.budget;
    let lazy_dirty = if ctx.dirty.is_none()
        && needs_rerank_dirty_context(pool_exceeded, pool_hot_total, pool_tokens)
    {
        Some(git_dirty_context(ctx.root))
    } else {
        None
    };
    let (changed_files, changed_lines) = ctx
        .dirty
        .or_else(|| lazy_dirty.as_ref().map(|(f, n)| (f.as_slice(), *n)))
        .unwrap_or((&[], 0));
    let (boot_stdout, boot_tokens, rr_meta) = maybe_local_rerank(&RerankInput {
        payload: ctx.payload,
        pool_val: &pool_val,
        pool_tokens,
        pool_hot_total,
        baseline_stdout: &baseline_stdout,
        baseline_tokens,
        baseline_ids: &baseline_ids,
        pool_exceeded_budget: pool_exceeded,
        changed_files,
        changed_lines,
        budget: ctx.budget,
        codec: ctx.codec,
    });
    Some((boot_stdout, boot_tokens, baseline_tokens, rr_meta))
}

fn record_boot_state(
    ctx: &BootRenderCtx<'_>,
    status_data: &Value,
    boot_tokens: usize,
    raw_boot_tokens: usize,
) {
    let safe_id = sanitize_id(ctx.conv_id);
    if safe_id.is_empty() {
        return;
    }
    let repo_name = ctx
        .root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let head_short: String = status_data
        .get("head")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(8)
        .collect();
    write_boot_state(
        &safe_id,
        &json!({
            "myelum_version": env!("CARGO_PKG_VERSION"),
            "repo": repo_name,
            "boot_tokens": boot_tokens,
            "tokenizer": ctx.codec.name(),
            "tokenizer_rev": ctx.codec.revision_id(),
            "raw_boot_tokens": raw_boot_tokens,
            "reranked": ctx.rr_meta.reranked,
            "rerank_ms": ctx.rr_meta.rerank_ms,
            "hot_kept": ctx.rr_meta.hot_kept,
            "hot_total": ctx.rr_meta.hot_total,
            "head": head_short,
        }),
    );
}

fn format_session_start_packet(ctx: &BootRenderCtx<'_>, boot_stdout: &str) -> String {
    let root_str = ctx.root.to_string_lossy();
    let mode_note = if ctx.rr_meta.reranked {
        format!(
            "offline-bm25-struct: {}/{} hot {}ms",
            ctx.rr_meta.hot_kept, ctx.rr_meta.hot_total, ctx.rr_meta.rerank_ms
        )
    } else {
        format!("max {} tok", ctx.budget)
    };
    let scope = if ctx.conv_id.is_empty() {
        String::new()
    } else {
        sha256_hex(ctx.conv_id.as_bytes())[..16].to_owned()
    };
    let session_flag = if scope.is_empty() {
        String::new()
    } else {
        format!(" --session {scope}")
    };
    let reuse = if session_flag.is_empty() {
        " --no-cache"
    } else {
        session_flag.as_str()
    };
    let extra = build_source_brief(ctx.root, ctx.payload, &scope, ctx.codec);

    format!(
        "Engram Autopilot SessionStart boot packet for `{root_str}` ({mode_note}). Verification rule: verify paths/lines/symbols/tests in source before citing; never reuse generic memory test commands.\n\
         MCP `engram_gather`/`engram_brief` or `myelum --offline`: `gather{reuse} --batch PATH:sym :a-b` (`<=180L/call`; `--outline`/`--log`; parallel calls, never `&&`-chain), `brief --policy auto{session_flag}` (`--resume`), `verify`, `memory` (sync/remember/handoff). `= unchanged`, retry `!` misses, `--fresh` after compaction.\n\
         {boot_stdout}{extra}"
    )
}

fn collect_candidates(payload: &Value) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(cwd) = payload.get("cwd").and_then(Value::as_str)
        && !cwd.is_empty()
    {
        out.push(myelum_core::expand_tilde_path(Path::new(cwd)));
    }
    if let Some(arr) = payload.get("workspacePaths").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str()
                && !s.is_empty()
            {
                out.push(myelum_core::expand_tilde_path(Path::new(s)));
            }
        }
    }
    out
}

fn find_registered_root_one(cand: &Path) -> Option<(PathBuf, Value)> {
    if !cand.is_dir() {
        return None;
    }
    let data = status_value(Some(cand), true).ok()?;
    if let Some(roots) = data.get("roots").and_then(Value::as_object)
        && let Some(root_id) = data.get("rootId").and_then(Value::as_str)
        && let Some(bound) = roots.get(root_id).and_then(Value::as_str)
    {
        let bound_p = Path::new(bound);
        if bound_p.is_absolute()
            && let (Ok(res_cand), Ok(res_bound)) =
                (fs::canonicalize(cand), fs::canonicalize(bound_p))
            && res_bound.is_dir()
            && res_cand.starts_with(&res_bound)
        {
            return Some((res_bound, data));
        }
        return None;
    }
    let resolved = fs::canonicalize(cand).unwrap_or_else(|_| cand.to_path_buf());
    Some((resolved, data))
}

fn resolve_or_ensure_root(candidates: &[PathBuf]) -> Option<(PathBuf, Value)> {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let auto_init_off = env::var("ENGRAM_AUTO_INIT").as_deref() == Ok("off")
        || env::var("MYELUM_AUTO_INIT").as_deref() == Ok("off");
    for cand in candidates {
        if !seen.insert(cand.clone()) {
            continue;
        }
        if let Some(found) = find_registered_root_one(cand) {
            return Some(found);
        }
        if !cand.is_dir() || auto_init_off {
            continue;
        }
        let status = ensure_path(cand, false);
        if ENSURE_INELIGIBLE.contains(&status) {
            continue;
        }
        if matches!(status, "initialized" | "registered" | "ok") {
            return find_registered_root_one(cand);
        }
        return None;
    }
    None
}

fn write_boot_state(safe_id: &str, record: &Value) {
    let sdir = autopilot_state_dir();
    if let Ok(bytes) = serde_json::to_vec(record) {
        let _ = atomic_write_private(&sdir, &format!("{safe_id}.boot.json"), &bytes);
        let _ = myelum_core::state_prune::prune_opportunistic(&sdir);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn session_start_header_is_compact_and_preserves_required_tokens() {
        let root = Path::new("/tmp/sample-repo");
        let payload = json!({});
        let rr_meta = RerankMeta {
            reranked: false,
            rerank_ms: 0,
            hot_kept: 2,
            hot_total: 2,
        };
        let conv_id = "abc-123";
        let scope = sha256_hex(conv_id.as_bytes())[..16].to_owned();
        let ctx = BootRenderCtx {
            root,
            payload: &payload,
            conv_id,
            budget: 4096,
            codec: Tokenizer::Reference,
            rr_meta: &rr_meta,
        };
        let packet = format_session_start_packet(&ctx, r#"{"ok":true}"#);
        let header = packet.split("{\"ok\":true}").next().expect("header");
        let old_header = format!(
            "Engram Autopilot SessionStart boot packet for `/tmp/sample-repo` \
             (generated via `myelum memory --root /tmp/sample-repo --read-only boot --max-tokens 4096`).\n\
             Verification rule: memories are leads, not live truth - verify exact file paths, line numbers, \
             symbols, and specific test names in source (`myelum gather --outline`/`rg`) before citing; never \
             substitute a generic test command from a memory when specific tests are needed.\n\
             CLI verbs: `myelum --offline gather --session {scope} --batch PATH:symbol :10-24 OTHER:name` (--outline, --log for noisy logs), \
             `myelum --offline brief --policy auto --session {scope} Owner.method Symbol` (--resume, --pack), \
             `myelum --offline verify` (--run, --antibodies, --risk), `myelum --offline memory` (sync, remember, handoff).\n\
             Retry only ! misses. Pair related edits with their check in one tool call when practical. \
             = means verified unchanged. Use --fresh after compaction. Avoid repeating grep output.\n"
        );
        let old_tok = Tokenizer::Reference.count(&old_header);
        let new_tok = Tokenizer::Reference.count(header);
        assert!(
            old_tok >= new_tok + 90,
            "expected >=90 token savings: old={old_tok} new={new_tok}\n{header}"
        );
        for req in [
            "Verification rule",
            &format!("gather --session {scope} --batch"),
            "parallel calls, never `&&`-chain",
            "brief --policy auto",
            "verify",
            "memory",
            "--fresh",
            "= unchanged",
        ] {
            assert!(header.contains(req), "missing {req:?} in header: {header}");
        }
        let prior_header = header.replace("; parallel calls, never `&&`-chain", "");
        let added_tok = new_tok - Tokenizer::Reference.count(&prior_header);
        assert!(
            added_tok <= 15,
            "anti-&& warning must add <=15 tokens, added={added_tok}"
        );
    }

    #[test]
    fn session_start_packet_preserves_pulse_and_widget_contract() {
        let root = Path::new("/tmp/sample-repo");
        let payload = json!({});
        let rr_meta = RerankMeta {
            reranked: true,
            rerank_ms: 12,
            hot_kept: 3,
            hot_total: 8,
        };
        let ctx = BootRenderCtx {
            root,
            payload: &payload,
            conv_id: "abc-123",
            budget: 4096,
            codec: Tokenizer::Reference,
            rr_meta: &rr_meta,
        };
        let packet = format_session_start_packet(&ctx, r#"{"ok":true}"#);
        let exact_marker = "Engram Autopilot SessionStart boot packet for `";
        let expected_prefix = format!("{exact_marker}{}`", root.display());
        assert!(
            packet.starts_with(&expected_prefix),
            "packet must start with exact Pulse/widget boot prefix: {packet}"
        );
        let pfx = &packet[..packet.floor_char_boundary(512)];
        for marker in [
            "Engram Autopilot SessionStart boot packet",
            "SessionStart boot packet",
            exact_marker,
        ] {
            assert!(
                pfx.contains(marker),
                "missing parser marker {marker:?} in first 512 bytes: {pfx}"
            );
        }
        let root_start = pfx.find(exact_marker).expect("boot marker") + exact_marker.len();
        let root_end = pfx[root_start..].find('`').expect("closing backtick");
        assert_eq!(&pfx[root_start..root_start + root_end], "/tmp/sample-repo");
        let after_marker = &packet[packet
            .find("Engram Autopilot SessionStart boot packet")
            .expect("boot marker")..];
        let json_rel = after_marker
            .find("\n{")
            .expect("newline immediately before outer boot JSON");
        assert_eq!(
            &after_marker[json_rel + 1..],
            r#"{"ok":true}"#,
            "header must not contain stray '\\n{{' before outer boot JSON"
        );
        assert!(packet.contains("offline-bm25-struct: 3/8 hot 12ms"));
    }
}
