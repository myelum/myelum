//! Optional host-registered read-only MCP tools (`engram_gather`, `engram_brief`).
//!
//! The standalone `engram` binary leaves this registry empty so its tool surface and conformance
//! contracts stay unchanged. Host binaries such as `myelum` register in-process handlers before
//! launching the stdio MCP loop.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use myelum_core::MyelumConfig;
use myelum_core::tokens::Tokenizer;
use serde_json::Value;

use crate::contract::{
    CanonicalValue, OperationV1, OutlineArgs, RequestBudget, RequestV1, WIRE_VERSION,
    format_error_envelope,
};
use crate::source::policy::is_excluded_relative_path;
use crate::transport::mcp::rpc_error;
use crate::transport::mcp_host_args::{
    MAX_GATHER_TARGETS, build_host_tool_specs, extract_string_list, is_true, precheck_host_args,
};
use crate::transport::mcp_protocol::tool_result;
use crate::transport::mcp_roots::{McpRouter, RouteError, relativize_confined_abs_path};
use crate::transport::mcp_schemas::McpToolSpec;
use crate::transport::mcp_status::extract_read_tokenizer;

const MIN_BUDGET_TOKENS: usize = 32;
const MAX_BUDGET_TOKENS: usize = 16_384;
const MIN_BUDGET_BYTES: usize = 128;
const DEFAULT_BUDGET_BYTES: usize = 65_536;
const MAX_BUDGET_BYTES: usize = 1_048_576;

/// Validated invocation payload passed to a host-registered read-only MCP tool handler.
#[derive(Debug, Clone)]
pub struct HostToolCall {
    pub root_path: PathBuf,
    pub args: BTreeMap<String, CanonicalValue>,
    pub budget_tokens: usize,
    pub budget_bytes: usize,
    pub tokenizer: Tokenizer,
}

/// Result returned by a host-registered read-only MCP tool handler.
#[derive(Debug, Clone)]
pub enum HostToolOutcome {
    Ok(String),
    ToolError(String),
    InvalidParams(String),
}

/// Function pointer implementing a host-registered read-only MCP tool.
pub type HostToolHandler = fn(HostToolCall) -> HostToolOutcome;

/// Host-registered read-only handlers exposed by `myelum mcp`.
#[derive(Clone, Copy)]
pub struct HostTools {
    pub gather: HostToolHandler,
    pub brief: HostToolHandler,
}

static HOST_TOOLS: OnceLock<HostTools> = OnceLock::new();

/// Registers host-provided `engram_gather` and `engram_brief` MCP tool handlers once per process.
pub fn register_host_tools(tools: HostTools) {
    let _ = HOST_TOOLS.set(tools);
}

#[must_use]
pub(crate) fn host_tools_registered() -> bool {
    HOST_TOOLS.get().is_some()
}

#[must_use]
pub(crate) fn resolve_host_tool_op(tool_name: &str) -> Option<&'static str> {
    if !host_tools_registered() {
        return None;
    }
    match tool_name {
        "engram_gather" => Some("gather"),
        "engram_brief" => Some("brief"),
        _ => None,
    }
}

#[must_use]
pub(crate) fn host_tool_specs() -> Vec<McpToolSpec> {
    if !host_tools_registered() {
        return Vec::new();
    }
    build_host_tool_specs()
}

/// Dispatches `engram_gather` or `engram_brief` with strict root confinement and bounded budgets.
pub(crate) fn handle_host_tool_call(
    router: &mut McpRouter,
    id: Value,
    op_name: &str,
    explicit_root: Option<&str>,
    mut arguments: CanonicalValue,
) -> Value {
    let Some(tools) = HOST_TOOLS.get().copied() else {
        return rpc_error(id, -32601, "Unknown or disabled tool");
    };
    let tokenizer = match extract_read_tokenizer(op_name, &mut arguments) {
        Ok(t) => t,
        Err(msg) => return rpc_error(id, -32602, &msg),
    };
    let UnpackedArgs {
        args: args_map,
        tokens: req_tokens,
        bytes: req_bytes,
    } = match unpack_args_and_budget(&mut arguments) {
        Ok(v) => v,
        Err(msg) => return rpc_error(id, -32602, &msg),
    };
    let (default_tok, abs_hint) = match precheck_host_args(op_name, &args_map) {
        Ok(pair) => pair,
        Err(msg) => return rpc_error(id, -32602, &msg),
    };
    let (budget_tokens, budget_bytes) = match resolve_limits(default_tok, req_tokens, req_bytes) {
        Ok(limits) => limits,
        Err(msg) => return rpc_error(id, -32602, msg),
    };
    let paths = match router.resolve_project_paths(explicit_root, abs_hint.as_deref()) {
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
    if let Err(msg) = MyelumConfig::load_for_root(None, &paths.root_path, Some(&paths.root_path)) {
        return tool_result(id, &format!("project policy rejected root: {msg}"), true);
    }

    let call = HostToolCall {
        root_path: paths.root_path.clone(),
        args: args_map,
        budget_tokens,
        budget_bytes,
        tokenizer,
    };
    if op_name == "gather" && is_true(&call.args, "outline") {
        return run_gather_outline(router, id, paths, &call);
    }
    let outcome = match op_name {
        "gather" => (tools.gather)(call),
        "brief" => (tools.brief)(call),
        _ => HostToolOutcome::InvalidParams("unknown host tool".to_owned()),
    };
    match outcome {
        HostToolOutcome::Ok(text) => tool_result(id, text.trim_end_matches('\n'), false),
        HostToolOutcome::ToolError(msg) => tool_result(id, msg.trim_end_matches('\n'), true),
        HostToolOutcome::InvalidParams(msg) => rpc_error(id, -32602, &msg),
    }
}

struct UnpackedArgs {
    args: BTreeMap<String, CanonicalValue>,
    tokens: Option<usize>,
    bytes: Option<usize>,
}

fn unpack_args_and_budget(arguments: &mut CanonicalValue) -> Result<UnpackedArgs, String> {
    let CanonicalValue::Object(map) = arguments else {
        return Err("tools/call arguments must be an object".to_owned());
    };
    let args = match map.remove("args") {
        None => BTreeMap::new(),
        Some(CanonicalValue::Object(m)) => m,
        Some(_) => return Err("tools/call arguments.args must be an object".to_owned()),
    };
    let (mut tokens, mut bytes) = (None, None);
    if let Some(budget_val) = map.remove("budget") {
        let CanonicalValue::Object(mut bmap) = budget_val else {
            return Err("budget must be an object".to_owned());
        };
        if let Some(v) = bmap.remove("tokens") {
            tokens = Some(parse_nonneg_usize(v, "budget.tokens")?);
        }
        if let Some(v) = bmap.remove("bytes") {
            bytes = Some(parse_nonneg_usize(v, "budget.bytes")?);
        }
        if !bmap.is_empty() {
            return Err("unknown field in budget".to_owned());
        }
    }
    Ok(UnpackedArgs {
        args,
        tokens,
        bytes,
    })
}

fn parse_nonneg_usize(val: CanonicalValue, field: &str) -> Result<usize, String> {
    match val {
        CanonicalValue::Int(n) => {
            usize::try_from(n).map_err(|_| format!("{field} must be a non-negative integer"))
        }
        _ => Err(format!("{field} must be an integer")),
    }
}

fn resolve_limits(
    default_tok: usize,
    req_tok: Option<usize>,
    req_bytes: Option<usize>,
) -> Result<(usize, usize), &'static str> {
    let tokens = req_tok.unwrap_or(default_tok);
    if !(MIN_BUDGET_TOKENS..=MAX_BUDGET_TOKENS).contains(&tokens) {
        return Err("budget.tokens must be between 32 and 16384");
    }
    let bytes = req_bytes.unwrap_or(DEFAULT_BUDGET_BYTES);
    if !(MIN_BUDGET_BYTES..=MAX_BUDGET_BYTES).contains(&bytes) {
        return Err("budget.bytes must be between 128 and 1048576");
    }
    Ok((tokens, bytes))
}

fn run_gather_outline(
    router: &mut McpRouter,
    id: Value,
    paths: crate::store::ProjectPaths,
    call: &HostToolCall,
) -> Value {
    let targets =
        match extract_string_list(call.args.get("targets"), "targets", 1, MAX_GATHER_TARGETS) {
            Ok(t) => t,
            Err(msg) => return rpc_error(id, -32602, &msg),
        };
    let mut rel_targets = Vec::with_capacity(targets.len());
    for raw in &targets {
        match normalize_outline_target(&paths.root_path, raw) {
            Ok(rel) => rel_targets.push(rel),
            Err(OutlineTargetErr::InvalidParams(msg)) => return rpc_error(id, -32602, msg),
            Err(OutlineTargetErr::Denied(msg)) => return tool_result(id, msg, true),
        }
    }
    let dispatcher = match router.open_resolved_dispatcher(paths) {
        Ok(d) => d,
        Err(RouteError::InvalidParams(msg)) => return rpc_error(id, -32602, &msg),
        Err(RouteError::Domain(err)) => {
            return tool_result(
                id,
                format_error_envelope(&err, None).trim_end_matches('\n'),
                true,
            );
        }
    };
    let mut lines = Vec::with_capacity(rel_targets.len());
    let mut total_bytes = 0usize;
    let mut ok_count = 0usize;
    let mut any_failed = false;
    for rel in rel_targets {
        let req = RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Outline(OutlineArgs {
                path: rel,
                include_calls: false,
                limit: None,
                cursor: None,
            }),
            budget: RequestBudget {
                tokens: Some(call.budget_tokens),
                bytes: Some(call.budget_bytes),
            },
        };
        let dispatched = call.tokenizer.scope(|| dispatcher.dispatch(req));
        let line = dispatched.json_with_lf.trim_end_matches('\n').to_owned();
        if dispatched.ok {
            ok_count += 1;
        } else {
            any_failed = true;
        }
        total_bytes = total_bytes
            .saturating_add(line.len())
            .saturating_add(usize::from(!lines.is_empty()));
        if total_bytes > call.budget_bytes {
            return tool_result(
                id,
                "outline output exceeds budget.bytes; request fewer targets",
                true,
            );
        }
        lines.push(line);
    }
    let is_error = if lines.len() == 1 {
        any_failed
    } else {
        ok_count == 0
    };
    tool_result(id, &lines.join("\n"), is_error)
}

enum OutlineTargetErr {
    InvalidParams(&'static str),
    Denied(&'static str),
}

fn normalize_outline_target(root: &Path, raw: &str) -> Result<String, OutlineTargetErr> {
    if Path::new(raw).is_absolute() {
        return relativize_confined_abs_path(root, raw).map_err(OutlineTargetErr::InvalidParams);
    }
    let rel = raw.strip_prefix("./").unwrap_or(raw);
    if rel.is_empty()
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.split('/').any(|seg| matches!(seg, "" | "." | ".."))
        || is_excluded_relative_path(rel)
    {
        return Err(OutlineTargetErr::Denied(
            "invalid or excluded path in outline target",
        ));
    }
    Ok(rel.to_owned())
}
