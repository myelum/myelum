//! MCP runtime metadata (`serverInfo.version`, stale-binary detection, hot-reload status)
//! and the read-only `engram_status` MCP tool handler.

use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::app::{Clock, SystemClock};
use crate::contract::{
    BudgetProfile, CanonicalValue, DomainError, EnvelopeOk, ErrorCode, PIN_ADMISSION_MAX_TOKENS,
    WIRE_VERSION, encode_envelope_with_lf, fixed_budget_floor_error, format_error_envelope,
    resolve_budget,
};
use crate::source::git::{compute_worktree_baseline, inspect_git_worktree};
use crate::store::ledger::LedgerStore;
use crate::transport::mcp::rpc_error;
use crate::transport::mcp_protocol::tool_result;
use crate::transport::mcp_roots::{McpRouter, RouteError};

static HOST_VERSION: OnceLock<&'static str> = OnceLock::new();

/// Sets the host CLI package version (e.g. `myelum-cli`'s `"3.0.0"`) advertised in
/// MCP `serverInfo.version` and `engram_status.myelumVersion`.
pub fn set_host_version(version: &'static str) {
    let _ = HOST_VERSION.set(version);
}

/// Returns the advertised MCP server version (host CLI version if registered, else `myelum-memory`).
#[must_use]
pub fn server_version() -> &'static str {
    HOST_VERSION
        .get()
        .copied()
        .unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// Returns true on Linux when `/proc/self/exe` points to a replaced/unlinked executable (`" (deleted)"`).
#[cfg(target_os = "linux")]
#[must_use]
pub fn is_stale_binary() -> bool {
    std::fs::read_link("/proc/self/exe")
        .ok()
        .is_some_and(|p| p.as_os_str().as_encoded_bytes().ends_with(b" (deleted)"))
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn is_stale_binary() -> bool {
    false
}

/// Returns true when Linux MCP transparent hot-reload is active (watcher initialized or worker).
#[cfg(target_os = "linux")]
#[must_use]
pub fn is_hot_reload_active() -> bool {
    crate::transport::mcp_reload::is_watcher_active()
        || crate::transport::mcp_reload::is_worker_mode()
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn is_hot_reload_active() -> bool {
    false
}

/// Strips and validates optional read-only `budget.tokenizer` from MCP tool arguments.
pub(crate) fn extract_read_tokenizer(
    op_name: &str,
    arguments: &mut CanonicalValue,
) -> Result<myelum_core::tokens::Tokenizer, String> {
    use myelum_core::tokens::Tokenizer;
    let read = !matches!(op_name, "commit" | "rollback" | "handoff_save" | "index");
    if !read {
        return Ok(Tokenizer::Reference);
    }
    if let CanonicalValue::Object(map) = arguments
        && let Some(CanonicalValue::Object(budget)) = map.get_mut("budget")
        && let Some(value) = budget.remove("tokenizer")
    {
        let CanonicalValue::String(name) = value else {
            return Err("expected a tokenizer name".to_owned());
        };
        let choice = name.parse::<Tokenizer>().map_err(str::to_owned)?;
        choice.ensure_available().map_err(|e| e.to_string())?;
        return Ok(choice);
    }
    Ok(Tokenizer::current())
}

/// Handles a read-only `engram_status` MCP tool call, returning ledger health and runtime status.
pub(crate) fn handle_status_tool_call(
    router: &mut McpRouter,
    id: Value,
    explicit_root: Option<&str>,
    mut arguments: CanonicalValue,
) -> Value {
    let tokenizer = match extract_read_tokenizer("status", &mut arguments) {
        Ok(t) => t,
        Err(msg) => return rpc_error(id, -32602, &msg),
    };
    let budget = match validate_status_args(&mut arguments) {
        Ok(b) => b,
        Err(StatusArgErr::InvalidParams(msg)) => return rpc_error(id, -32602, msg),
        Err(StatusArgErr::BudgetFloor) => {
            let floor = fixed_budget_floor_error();
            return tool_result(id, floor.trim_end_matches('\n'), true);
        }
    };
    let paths = match router.resolve_project_paths(explicit_root, None) {
        Ok(p) => p,
        Err(RouteError::InvalidParams(msg)) => return rpc_error(id, -32602, &msg),
        Err(RouteError::Domain(err)) => {
            return tool_result(
                id,
                format_error_envelope(&err, None).trim_end_matches('\n'),
                true,
            );
        }
    };
    tokenizer.scope(|| match build_status_envelope(paths, budget) {
        Ok(encoded) => tool_result(id, encoded.trim_end_matches('\n'), false),
        Err(err) => tool_result(
            id,
            format_error_envelope(&err, Some(budget)).trim_end_matches('\n'),
            true,
        ),
    })
}

fn build_status_envelope(
    paths: crate::store::ProjectPaths,
    budget: crate::contract::EffectiveBudget,
) -> Result<String, DomainError> {
    let git = inspect_git_worktree(&paths.root_path);
    let live_baseline = compute_worktree_baseline(&paths.root_path, &git);
    let store = LedgerStore::open_with_mode(paths, true)?;
    let st = store.status_with_baseline(SystemClock.now_utc_secs(), Some(&live_baseline))?;
    let payload = json!({
        "projectId": st.project_id,
        "rootId": st.root_id,
        "head": st.head,
        "activeMemories": st.active_memories,
        "archivedMemories": st.archived_memories,
        "pinnedCount": st.health.pinned_count,
        "pinnedTokens": st.health.pinned_tokens,
        "pinLimitTokens": PIN_ADMISSION_MAX_TOKENS as u64,
        "bootBudgetTokens": st.health.boot_budget_tokens,
        "openHandoffs": st.open_handoffs,
        "indexedFiles": st.indexed_files,
        "cacheStale": st.cache_stale,
        "cacheWalBytes": st.cache_wal_bytes,
        "ledgerBytes": st.ledger_bytes,
        "ledgerWalBytes": st.ledger_wal_bytes,
        "hints": st.health.hints,
        "myelumVersion": server_version(),
        "hotReloadActive": is_hot_reload_active(),
        "staleBinary": is_stale_binary(),
    });
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data: payload,
        truncated: false,
    };
    let (json_lf, meas) = encode_envelope_with_lf(&env)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "status serialize failed"))?;
    if meas.tokens <= budget.tokens && meas.bytes <= budget.bytes {
        Ok(json_lf)
    } else {
        Err(DomainError::new(
            ErrorCode::BudgetTooSmall,
            "status exceeds budget",
        ))
    }
}

enum StatusArgErr {
    InvalidParams(&'static str),
    BudgetFloor,
}

fn validate_status_args(
    arguments: &mut CanonicalValue,
) -> Result<crate::contract::EffectiveBudget, StatusArgErr> {
    let CanonicalValue::Object(map) = arguments else {
        return Err(StatusArgErr::InvalidParams(
            "tools/call arguments must be an object",
        ));
    };
    if let Some(args) = map.remove("args") {
        let CanonicalValue::Object(args_map) = args else {
            return Err(StatusArgErr::InvalidParams("status args must be an object"));
        };
        if !args_map.is_empty() {
            return Err(StatusArgErr::InvalidParams(
                "invalid or unknown fields in status args",
            ));
        }
    }
    let (mut req_tok, mut req_bytes) = (None, None);
    if let Some(budget_val) = map.remove("budget") {
        let CanonicalValue::Object(mut bmap) = budget_val else {
            return Err(StatusArgErr::InvalidParams("budget must be an object"));
        };
        if let Some(t) = bmap.remove("tokens") {
            let CanonicalValue::Int(n) = t else {
                return Err(StatusArgErr::InvalidParams(
                    "budget.tokens must be a positive integer",
                ));
            };
            req_tok =
                Some(usize::try_from(n).map_err(|_| {
                    StatusArgErr::InvalidParams("budget.tokens must be non-negative")
                })?);
        }
        if let Some(b) = bmap.remove("bytes") {
            let CanonicalValue::Int(n) = b else {
                return Err(StatusArgErr::InvalidParams(
                    "budget.bytes must be a positive integer",
                ));
            };
            req_bytes =
                Some(usize::try_from(n).map_err(|_| {
                    StatusArgErr::InvalidParams("budget.bytes must be non-negative")
                })?);
        }
        if !bmap.is_empty() {
            return Err(StatusArgErr::InvalidParams("unknown field in budget"));
        }
    }
    resolve_budget(req_tok, req_bytes, BudgetProfile::Standard)
        .map_err(|_| StatusArgErr::BudgetFloor)
}
