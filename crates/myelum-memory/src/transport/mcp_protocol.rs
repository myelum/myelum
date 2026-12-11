//! MCP method handlers (`initialize`, `ping`, `tools/list`, `tools/call`) behind the stdio framing.
//!
//! Client `_meta` in params is ignored; optional top-level `root` is extracted on `tools/call`
//! before strict `RequestV1` decoding. Every other params field, `arguments` and `args` stay strict.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::app::Capabilities;
use crate::contract::{
    CanonicalValue, ErrorCode, decode_mcp_tool_call, fixed_budget_floor_error,
    format_error_envelope,
};
use crate::transport::mcp::{
    MCP_PROTOCOL_VERSION, McpRouter, McpSessionPhase, McpSessionState, parse_file_uri, rpc_error,
};
use crate::transport::mcp_roots::{MAX_MCP_CLIENT_ROOTS, RouteError};
use crate::transport::mcp_schemas::{
    bound_instructions, enabled_tool_specs, pinned_unbound_instructions, resolve_enabled_tool_op,
    unbound_instructions,
};

/// Optional request metadata key clients may attach to any params object.
const META_KEY: &str = "_meta";

/// Routes one validated JSON-RPC request to its handler and returns the reply frame.
pub(crate) fn dispatch_mcp_method(
    router: &mut McpRouter,
    session: &mut McpSessionState,
    id: Value,
    method: &str,
    params: Option<CanonicalValue>,
) -> Value {
    match method {
        "initialize" => handle_initialize(router, session, id, params),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => {
            if session.phase != McpSessionPhase::Ready {
                return rpc_error(id, -32002, "Server not initialized");
            }
            let start_offset = match parse_tools_cursor(params) {
                Ok(off) => off,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            handle_tools_list(router.capabilities(), id, start_offset)
        }
        "tools/call" => {
            if session.phase != McpSessionPhase::Ready {
                return rpc_error(id, -32002, "Server not initialized");
            }
            let (name, arguments) = match parse_tools_call_params(params) {
                Ok(parsed) => parsed,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            handle_tools_call(router, id, &name, arguments)
        }
        _ => rpc_error(id, -32601, "Method not found"),
    }
}

/// Validates the fields engram needs and ignores unknown ones, since clients add new keys freely.
fn handle_initialize(
    router: &mut McpRouter,
    session: &mut McpSessionState,
    id: Value,
    params: Option<CanonicalValue>,
) -> Value {
    if session.phase != McpSessionPhase::PreInit {
        return rpc_error(id, -32600, "Session already initialized");
    }
    let Some(CanonicalValue::Object(mut map)) = params else {
        return rpc_error(id, -32602, "initialize params must be an object");
    };
    let Some(CanonicalValue::String(proto)) = map.remove("protocolVersion") else {
        return rpc_error(id, -32602, "initialize requires string protocolVersion");
    };
    if proto.is_empty() || proto.len() > 64 {
        return rpc_error(id, -32602, "invalid protocolVersion");
    }
    let Some(CanonicalValue::Object(caps_map)) = map.remove("capabilities") else {
        return rpc_error(id, -32602, "initialize requires object capabilities");
    };
    let Some(CanonicalValue::Object(info_map)) = map.remove("clientInfo") else {
        return rpc_error(id, -32602, "initialize requires object clientInfo");
    };
    let name_ok = matches!(info_map.get("name"), Some(CanonicalValue::String(s)) if !s.is_empty() && s.len() <= 128);
    if !name_ok {
        return rpc_error(
            id,
            -32602,
            "initialize clientInfo.name must be non-empty string",
        );
    }
    if router.is_dynamic() {
        let init_roots = extract_init_roots(&mut map);
        if !init_roots.is_empty() {
            router.set_init_roots(init_roots);
        }
    }
    let instructions = if router.has_bound_startup()
        || (router.is_dynamic() && router.has_resolved_client_root())
    {
        bound_instructions(router.capabilities())
    } else if router.is_dynamic() {
        unbound_instructions(Path::new(""))
    } else {
        pinned_unbound_instructions()
    };
    session.client_supports_roots =
        matches!(caps_map.get("roots"), Some(CanonicalValue::Object(_)));
    session.phase = McpSessionPhase::AwaitingInitialized;
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "engram",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": instructions
        }
    })
}

/// Extracts `file://` workspace roots from optional `initialize` `workspaceFolders` and `rootUri`.
fn extract_init_roots(map: &mut BTreeMap<String, CanonicalValue>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(CanonicalValue::Array(folders)) = map.remove("workspaceFolders") {
        for folder in folders {
            if roots.len() >= MAX_MCP_CLIENT_ROOTS {
                break;
            }
            if let Some(uri) = folder_uri(folder) {
                push_file_uri(&uri, &mut roots);
            }
        }
    }
    if roots.len() < MAX_MCP_CLIENT_ROOTS
        && let Some(CanonicalValue::String(uri)) = map.remove("rootUri")
    {
        push_file_uri(&uri, &mut roots);
    }
    roots
}

fn folder_uri(folder: CanonicalValue) -> Option<String> {
    match folder {
        CanonicalValue::Object(mut obj) => match obj.remove("uri") {
            Some(CanonicalValue::String(uri)) => Some(uri),
            _ => None,
        },
        CanonicalValue::String(uri) => Some(uri),
        _ => None,
    }
}

fn push_file_uri(uri: &str, roots: &mut Vec<PathBuf>) {
    if roots.len() < MAX_MCP_CLIENT_ROOTS
        && let Some(path) = parse_file_uri(uri)
        && !roots.contains(&path)
    {
        roots.push(path);
    }
}

/// Returns every enabled tool from the cursor offset in one page (no `nextCursor`).
fn handle_tools_list(caps: Capabilities, id: Value, start_offset: usize) -> Value {
    let all = enabled_tool_specs(caps);
    let Some(page) = all.get(start_offset..) else {
        return rpc_error(id, -32602, "Invalid tools/list cursor");
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "tools": page }
    })
}

fn parse_tools_call_params(
    params: Option<CanonicalValue>,
) -> Result<(String, CanonicalValue), &'static str> {
    let Some(CanonicalValue::Object(mut pmap)) = params else {
        return Err("tools/call params must be an object");
    };
    let Some(CanonicalValue::String(name)) = pmap.remove("name") else {
        return Err("tools/call requires string 'name'");
    };
    let arguments = match pmap.remove("arguments") {
        None => CanonicalValue::Object(BTreeMap::new()),
        Some(obj @ CanonicalValue::Object(_)) => obj,
        Some(_) => return Err("tools/call arguments must be an object"),
    };
    pmap.remove(META_KEY);
    if !pmap.is_empty() {
        return Err("unknown tools/call params field");
    }
    Ok((name, arguments))
}

fn extract_root_arg(
    arguments: &mut CanonicalValue,
) -> Result<(Option<String>, Option<String>), &'static str> {
    let CanonicalValue::Object(map) = arguments else {
        return Err("tools/call arguments must be an object");
    };
    let explicit_root = match map.remove("root") {
        None => None,
        Some(CanonicalValue::String(s)) if !s.is_empty() && !s.chars().any(char::is_control) => {
            Some(s)
        }
        Some(_) => return Err("tools/call arguments.root must be a non-empty string"),
    };
    let abs_path_hint = map.get("args").and_then(|v| {
        let CanonicalValue::Object(args_map) = v else {
            return None;
        };
        let CanonicalValue::String(p) = args_map.get("path")? else {
            return None;
        };
        Path::new(p).is_absolute().then(|| p.clone())
    });
    Ok((explicit_root, abs_path_hint))
}

fn handle_tools_call(
    router: &mut McpRouter,
    id: Value,
    name: &str,
    mut arguments: CanonicalValue,
) -> Value {
    let Some(op_name) = resolve_enabled_tool_op(name, router.capabilities()) else {
        return rpc_error(id, -32601, "Unknown or disabled tool");
    };
    let (explicit_root, abs_path_hint) = match extract_root_arg(&mut arguments) {
        Ok(pair) => pair,
        Err(msg) => return rpc_error(id, -32602, msg),
    };

    let req = match decode_mcp_tool_call(op_name, arguments) {
        Ok(r) => r,
        Err(err) => {
            return match err.code {
                ErrorCode::InvalidInput | ErrorCode::UnsupportedVersion => {
                    rpc_error(id, -32602, &err.message)
                }
                ErrorCode::BudgetTooSmall => {
                    let floor = fixed_budget_floor_error();
                    tool_result(id, floor.trim_end_matches('\n'), true)
                }
                _ => {
                    let env = format_error_envelope(&err, None);
                    tool_result(id, env.trim_end_matches('\n'), true)
                }
            };
        }
    };

    let dispatcher =
        match router.resolve_dispatcher(explicit_root.as_deref(), abs_path_hint.as_deref()) {
            Ok(d) => d,
            Err(RouteError::InvalidParams(msg)) => return rpc_error(id, -32602, &msg),
            Err(RouteError::Domain(err)) => {
                let env = format_error_envelope(&err, None);
                return tool_result(id, env.trim_end_matches('\n'), true);
            }
        };

    let dispatched = dispatcher.dispatch(req);
    let text_no_lf = dispatched.json_with_lf.trim_end_matches('\n');
    tool_result(id, text_no_lf, !dispatched.ok)
}

fn tool_result(id: Value, text_no_lf: &str, is_error: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text_no_lf }],
            "isError": is_error
        }
    })
}

/// Reads the optional numeric offset cursor kept for clients that paged before v1.5.
fn parse_tools_cursor(params: Option<CanonicalValue>) -> Result<usize, &'static str> {
    let Some(val) = params else {
        return Ok(0);
    };
    let CanonicalValue::Object(mut map) = val else {
        return Err("tools/list params must be an object");
    };
    let cursor = map.remove("cursor");
    map.remove(META_KEY);
    if !map.is_empty() {
        return Err("unknown field in tools/list params");
    }
    match cursor {
        None => Ok(0),
        Some(CanonicalValue::String(s)) => {
            s.parse::<usize>().map_err(|_| "invalid tools/list cursor")
        }
        _ => Err("tools/list cursor must be a string"),
    }
}
