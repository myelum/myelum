//! MCP method handlers (`initialize`, `ping`, `tools/list`, `tools/call`) behind the stdio framing.
//!
//! Client `_meta` in params is ignored; optional top-level `root` is extracted on `tools/call`
//! before strict `RequestV1` decoding. Every other params field, `arguments` and `args` stay strict.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};

use crate::app::Capabilities;
use crate::contract::{
    CanonicalValue, ErrorCode, decode_mcp_tool_call, fixed_budget_floor_error,
    format_error_envelope,
};
use crate::transport::mcp::{
    MCP_PROTOCOL_VERSION, McpRouter, McpSessionPhase, McpSessionState, parse_file_uri, rpc_error,
};
use crate::transport::mcp_roots::{
    AdvertisedRoots, MAX_MCP_CLIENT_ROOTS, RouteError, relativize_confined_abs_path,
};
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
        if !init_roots.is_absent() {
            router.set_init_advertised_roots(init_roots);
        }
    }
    let instructions = if router.is_bound_for_instructions() {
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

/// Extracts `file://` workspace roots from optional `initialize` `workspaceFolders` and `rootUri`,
/// preserving invalid/unresolvable declarations so startup-directory fallback stays forbidden.
fn extract_init_roots(map: &mut BTreeMap<String, CanonicalValue>) -> AdvertisedRoots {
    let mut advertised = AdvertisedRoots::default();
    match map.remove("workspaceFolders") {
        None | Some(CanonicalValue::Null) => {}
        Some(CanonicalValue::Array(folders)) => {
            for folder in folders.into_iter().take(MAX_MCP_CLIENT_ROOTS) {
                push_workspace_folder(folder, &mut advertised);
            }
        }
        Some(_) => advertised.unresolved = advertised.unresolved.saturating_add(1),
    }
    match map.remove("rootUri") {
        None | Some(CanonicalValue::Null) => {}
        Some(CanonicalValue::String(uri)) => push_file_uri(&uri, &mut advertised),
        Some(_) => advertised.unresolved = advertised.unresolved.saturating_add(1),
    }
    advertised
}

fn push_workspace_folder(folder: CanonicalValue, advertised: &mut AdvertisedRoots) {
    match folder_uri(folder) {
        Some(uri) => push_file_uri(&uri, advertised),
        None => advertised.unresolved = advertised.unresolved.saturating_add(1),
    }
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

fn push_file_uri(uri: &str, advertised: &mut AdvertisedRoots) {
    if let Some(path) = parse_file_uri(uri) {
        if advertised.paths.len() < MAX_MCP_CLIENT_ROOTS && !advertised.paths.contains(&path) {
            advertised.paths.push(path);
        }
    } else {
        advertised.unresolved = advertised.unresolved.saturating_add(1);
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
    op_name: &str,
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
    if map.keys().any(|k| k != "args" && k != "budget") {
        return Err("unknown field in MCP tool arguments (expected only args and optional budget)");
    }
    let abs_path_hint = extract_first_abs_path_hint(op_name, map.get("args"));
    Ok((explicit_root, abs_path_hint))
}

fn extract_first_abs_path_hint(op_name: &str, args_val: Option<&CanonicalValue>) -> Option<String> {
    let CanonicalValue::Object(args_map) = args_val? else {
        return None;
    };
    if let Some(CanonicalValue::String(p)) = args_map.get("path")
        && Path::new(p).is_absolute()
    {
        return Some(p.clone());
    }
    if op_name != "impact" {
        return None;
    }
    let Some(CanonicalValue::Array(items)) = args_map.get("paths") else {
        return None;
    };
    let allow_sym = allows_impact_symbol_suffix(args_map);
    items.iter().find_map(|item| {
        let CanonicalValue::String(raw) = item else {
            return None;
        };
        let (path_part, _) = split_optional_symbol(raw, allow_sym);
        Path::new(path_part)
            .is_absolute()
            .then(|| path_part.to_owned())
    })
}

fn allows_impact_symbol_suffix(args_map: &BTreeMap<String, CanonicalValue>) -> bool {
    let blast = matches!(args_map.get("blast"), Some(CanonicalValue::Bool(true)));
    let reverse = matches!(args_map.get("reverse"), Some(CanonicalValue::Bool(true)));
    blast && !reverse
}

fn split_optional_symbol(raw: &str, allow_sym: bool) -> (&str, Option<&str>) {
    if !allow_sym {
        return (raw, None);
    }
    let search_from = raw.rfind(['/', '\\']).map_or(0, |idx| idx + 1);
    let bytes = &raw.as_bytes()[search_from..];
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] != b':' {
            continue;
        }
        let prev = i > 0 && bytes[i - 1] == b':';
        let next = i + 1 < bytes.len() && bytes[i + 1] == b':';
        if !prev && !next {
            let colon = search_from + i;
            return (&raw[..colon], Some(&raw[colon + 1..]));
        }
    }
    (raw, None)
}

fn relativize_abs_args(
    op_name: &str,
    root: &Path,
    arguments: &mut CanonicalValue,
) -> Result<(), &'static str> {
    let CanonicalValue::Object(map) = arguments else {
        return Ok(());
    };
    let Some(CanonicalValue::Object(args_map)) = map.get_mut("args") else {
        return Ok(());
    };
    if let Some(CanonicalValue::String(p)) = args_map.get_mut("path")
        && Path::new(p.as_str()).is_absolute()
    {
        *p = relativize_one_abs_path(root, p, false)?;
    }
    if op_name != "impact" {
        return Ok(());
    }
    let allow_sym = allows_impact_symbol_suffix(args_map);
    let Some(CanonicalValue::Array(items)) = args_map.get_mut("paths") else {
        return Ok(());
    };
    for item in items {
        let CanonicalValue::String(raw) = item else {
            continue;
        };
        let (path_part, _) = split_optional_symbol(raw, allow_sym);
        if Path::new(path_part).is_absolute() {
            *raw = relativize_one_abs_path(root, raw, allow_sym)?;
        }
    }
    Ok(())
}

fn relativize_one_abs_path(
    root: &Path,
    raw: &str,
    allow_sym: bool,
) -> Result<String, &'static str> {
    let (path_part, sym_part) = split_optional_symbol(raw, allow_sym);
    let rel_str = relativize_confined_abs_path(root, path_part)?;
    Ok(match sym_part {
        Some(sym) => format!("{rel_str}:{sym}"),
        None => rel_str,
    })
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
    let (explicit_root, abs_path_hint) = match extract_root_arg(op_name, &mut arguments) {
        Ok(pair) => pair,
        Err(msg) => return rpc_error(id, -32602, msg),
    };

    let resolved_paths = if abs_path_hint.is_some() {
        match router.resolve_project_paths(explicit_root.as_deref(), abs_path_hint.as_deref()) {
            Ok(paths) => {
                if let Err(msg) = relativize_abs_args(op_name, &paths.root_path, &mut arguments) {
                    return rpc_error(id, -32602, msg);
                }
                Some(paths)
            }
            Err(RouteError::InvalidParams(msg)) => return rpc_error(id, -32602, &msg),
            Err(RouteError::Domain(err)) => {
                let env = format_error_envelope(&err, None);
                return tool_result(id, env.trim_end_matches('\n'), true);
            }
        }
    } else {
        None
    };

    // A read-only MCP option, stripped before decoding the persisted v1 contract.
    use myelum_core::tokens::Tokenizer;
    let read = !matches!(op_name, "commit" | "rollback" | "handoff_save" | "index");
    let mut tokenizer = if read {
        Tokenizer::current()
    } else {
        Tokenizer::Reference
    };
    if read
        && let CanonicalValue::Object(map) = &mut arguments
        && let Some(CanonicalValue::Object(budget)) = map.get_mut("budget")
        && let Some(value) = budget.remove("tokenizer")
    {
        let CanonicalValue::String(name) = value else {
            return rpc_error(id, -32602, "expected a tokenizer name");
        };
        tokenizer = match name.parse() {
            Ok(choice) => choice,
            Err(msg) => return rpc_error(id, -32602, msg),
        };
    }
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

    let dispatcher_res = match resolved_paths {
        Some(paths) => router.open_resolved_dispatcher(paths),
        None => router.resolve_dispatcher(explicit_root.as_deref(), None),
    };
    let dispatcher = match dispatcher_res {
        Ok(d) => d,
        Err(RouteError::InvalidParams(msg)) => return rpc_error(id, -32602, &msg),
        Err(RouteError::Domain(err)) => {
            let env = format_error_envelope(&err, None);
            return tool_result(id, env.trim_end_matches('\n'), true);
        }
    };

    let dispatched = tokenizer.scope(|| dispatcher.dispatch(req));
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
