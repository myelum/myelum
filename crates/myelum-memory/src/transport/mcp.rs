//! Stdio MCP `2025-06-18` server bound to one registered root (`ARCHITECTURE.md:61, 67`).
//!
//! Enforces 2 MiB frame cap (including trailing LF), strict newline framing, 64-byte non-null RPC
//! ID cap, duplicate-key rejection, session initialization handshake and one in-flight call.
//! A strictly rejected frame still answers its recoverable `id`; methods live in `mcp_protocol`.

use std::fmt;
use std::io::{BufRead, Write};

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Value, json};

use crate::contract::json::{MAX_SAFE_INT, MIN_SAFE_INT};
use crate::contract::{CanonicalValue, MAX_INPUT_BYTES, parse_strict_json};
pub use crate::transport::mcp_host::{
    HostToolCall, HostToolOutcome, HostTools, register_host_tools,
};
use crate::transport::mcp_protocol::dispatch_mcp_method;
pub use crate::transport::mcp_roots::{
    AdvertisedRoots, MAX_MCP_CLIENT_ROOTS, McpRouter, parse_file_uri,
};
pub use crate::transport::mcp_status::{
    is_hot_reload_active, is_stale_binary, server_version, set_host_version,
};

/// MCP protocol version negotiated with clients.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Maximum serialized stdio JSON-RPC frame size including trailing LF (2 MiB).
pub const MAX_MCP_FRAME_BYTES: usize = 2_097_152;

/// Maximum serialized JSON-RPC `id` length (64 bytes).
pub const MAX_RPC_ID_BYTES: usize = 64;

/// Per-connection MCP lifecycle handshake phase.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum McpSessionPhase {
    #[default]
    PreInit,
    AwaitingInitialized,
    Ready,
}

/// Per-connection MCP lifecycle handshake and `roots/list` negotiation state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct McpSessionState {
    pub phase: McpSessionPhase,
    pub client_supports_roots: bool,
    pub pending_roots_req_id: Option<String>,
    pub next_server_req_seq: u64,
}

impl McpSessionState {
    fn next_roots_request(&mut self) -> Value {
        self.next_server_req_seq = self.next_server_req_seq.saturating_add(1);
        let req_id = format!("engram-roots-{}", self.next_server_req_seq);
        self.pending_roots_req_id = Some(req_id.clone());
        json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "roots/list",
            "params": {}
        })
    }
}

/// Runs the synchronous single-flight stdio MCP loop until EOF or framing loss.
pub fn run_stdio_loop<R: BufRead, W: Write>(
    router: &mut McpRouter,
    reader: R,
    writer: W,
) -> Result<(), std::io::Error> {
    let mut session = McpSessionState::default();
    serve_frames_multi(reader, writer, |line| {
        handle_mcp_frame_with_state(router, &mut session, line)
            .into_iter()
            .collect()
    })
}

pub(super) fn serve_frames_multi(
    mut reader: impl BufRead,
    mut writer: impl Write,
    mut handle: impl FnMut(&[u8]) -> Vec<Value>,
) -> std::io::Result<()> {
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
    loop {
        line_buf.clear();
        let n = read_bounded_line(&mut reader, &mut line_buf, MAX_MCP_FRAME_BYTES + 1)?;
        if n == 0 {
            break;
        }
        // Count the newline before stripping it: the cap is on the transport frame.
        if n > MAX_MCP_FRAME_BYTES {
            write_rpc_frame(
                &mut writer,
                &rpc_error(Value::Null, -32600, "Frame exceeds 2 MiB limit"),
            )?;
            break;
        }
        if !line_buf.ends_with(b"\n") {
            break;
        }
        line_buf.pop();
        if line_buf.ends_with(b"\r") {
            line_buf.pop();
        }
        if line_buf.is_empty() {
            continue;
        }

        for frame in handle(&line_buf) {
            write_rpc_frame(&mut writer, &frame)?;
        }
    }
    Ok(())
}

/// Processes one raw UTF-8 JSON-RPC line with explicit session state; returns `None` for notifications
/// or consumed client responses.
pub fn handle_mcp_frame_with_state(
    router: &mut McpRouter,
    session: &mut McpSessionState,
    raw: &[u8],
) -> Option<Value> {
    if raw.len() > MAX_INPUT_BYTES {
        return Some(rpc_error(Value::Null, -32600, "Frame exceeds 2 MiB limit"));
    }
    let ast = match parse_strict_json(raw) {
        Ok(v) => v,
        Err(_) => {
            return Some(match recover_rpc_id(raw) {
                Some(id) => rpc_error(id, -32600, "Frame failed strict JSON validation"),
                None => rpc_error(Value::Null, -32700, "Malformed or invalid JSON frame"),
            });
        }
    };
    let CanonicalValue::Object(mut obj) = ast else {
        return Some(rpc_error(
            Value::Null,
            -32600,
            "JSON-RPC message must be an object",
        ));
    };

    let jsonrpc_ok = matches!(obj.remove("jsonrpc"), Some(CanonicalValue::String(s)) if s == "2.0");
    let id_val = obj.remove("id");
    let rpc_id = match validate_rpc_id(id_val.as_ref()) {
        Ok(id) => id,
        Err(msg) => return Some(rpc_error(Value::Null, -32600, msg)),
    };
    if !jsonrpc_ok {
        return rpc_id.map(|id| rpc_error(id, -32600, "jsonrpc must be '2.0'"));
    }

    if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error")) {
        consume_client_roots_response(router, session, rpc_id.as_ref(), &mut obj);
        return None;
    }

    let Some(CanonicalValue::String(method)) = obj.remove("method") else {
        return rpc_id.map(|id| rpc_error(id, -32600, "missing string method"));
    };
    let params = obj.remove("params");
    if !obj.is_empty() {
        return rpc_id.map(|id| rpc_error(id, -32600, "unknown JSON-RPC envelope field"));
    }

    let Some(id) = rpc_id else {
        return handle_notification(router, session, &method);
    };
    Some(dispatch_mcp_method(router, session, id, &method, params))
}

fn handle_notification(
    router: &mut McpRouter,
    session: &mut McpSessionState,
    method: &str,
) -> Option<Value> {
    if method == "notifications/initialized"
        && session.phase == McpSessionPhase::AwaitingInitialized
    {
        session.phase = McpSessionPhase::Ready;
        if session.client_supports_roots && router.is_dynamic() {
            router.set_client_advertised_roots(AdvertisedRoots {
                paths: Vec::new(),
                unresolved: 1,
            });
            return Some(session.next_roots_request());
        }
    } else if method == "notifications/roots/list_changed"
        && session.phase == McpSessionPhase::Ready
        && session.client_supports_roots
        && router.is_dynamic()
    {
        router.set_client_advertised_roots(AdvertisedRoots {
            paths: Vec::new(),
            unresolved: 1,
        });
        return Some(session.next_roots_request());
    }
    None
}

fn consume_client_roots_response(
    router: &mut McpRouter,
    session: &mut McpSessionState,
    rpc_id: Option<&Value>,
    obj: &mut std::collections::BTreeMap<String, CanonicalValue>,
) {
    let matches_pending = session
        .pending_roots_req_id
        .as_deref()
        .zip(rpc_id.and_then(Value::as_str))
        .is_some_and(|(pending, got)| pending == got);
    if !matches_pending {
        return;
    }
    session.pending_roots_req_id = None;
    let Some(CanonicalValue::Object(mut result)) = obj.remove("result") else {
        router.set_client_advertised_roots(AdvertisedRoots {
            paths: Vec::new(),
            unresolved: 1,
        });
        return;
    };
    let Some(CanonicalValue::Array(items)) = result.remove("roots") else {
        router.set_client_advertised_roots(AdvertisedRoots {
            paths: Vec::new(),
            unresolved: 1,
        });
        return;
    };
    let mut parsed = Vec::new();
    let mut unresolved = 0usize;
    for item in items.into_iter().take(MAX_MCP_CLIENT_ROOTS) {
        if let CanonicalValue::Object(mut m) = item
            && let Some(CanonicalValue::String(uri)) = m.remove("uri")
            && let Some(path) = parse_file_uri(&uri)
        {
            if !parsed.contains(&path) {
                parsed.push(path);
            }
        } else {
            unresolved = unresolved.saturating_add(1);
        }
    }
    router.set_client_advertised_roots(AdvertisedRoots {
        paths: parsed,
        unresolved,
    });
}

fn validate_rpc_id(id: Option<&CanonicalValue>) -> Result<Option<Value>, &'static str> {
    let Some(val) = id else {
        return Ok(None);
    };
    let json_id = match val {
        CanonicalValue::Int(n) => {
            if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(n) {
                return Err("JSON-RPC id integer exceeds IEEE-754 safe range");
            }
            Value::Number(serde_json::Number::from(*n))
        }
        CanonicalValue::String(s) => Value::String(s.clone()),
        _ => return Err("JSON-RPC id must be a non-null string or integer"),
    };
    let encoded = serde_json::to_string(&json_id).unwrap_or_default();
    if encoded.len() > MAX_RPC_ID_BYTES {
        return Err("JSON-RPC id exceeds 64 byte limit");
    }
    Ok(Some(json_id))
}

/// Recovers the request `id` from a frame the strict parser rejected, using a tolerant parse.
/// Returns `None` when the frame is not JSON or the `id` is absent, repeated or invalid.
fn recover_rpc_id(raw: &[u8]) -> Option<Value> {
    let IdProbe { ids } = serde_json::from_slice(raw).ok()?;
    let [id] = ids.as_slice() else {
        return None;
    };
    let canonical = match id {
        Value::String(s) => CanonicalValue::String(s.clone()),
        Value::Number(n) => CanonicalValue::Int(n.as_i64()?),
        _ => return None,
    };
    validate_rpc_id(Some(&canonical)).ok().flatten()
}

/// Every top-level `id` value of a JSON object, so a repeated `id` is never guessed.
struct IdProbe {
    ids: Vec<Value>,
}

impl<'de> Deserialize<'de> for IdProbe {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(IdProbeVisitor)
    }
}

struct IdProbeVisitor;

impl<'de> Visitor<'de> for IdProbeVisitor {
    type Value = IdProbe;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON-RPC object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<IdProbe, A::Error> {
        let mut ids = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if key == "id" {
                ids.push(map.next_value::<Value>()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(IdProbe { ids })
    }
}

/// Extracts the JSON-RPC `id` for an error reply when a hot-reload worker dies mid-request.
/// Returns `None` for notifications or client responses (which must never receive an error reply).
#[cfg(target_os = "linux")]
pub(crate) fn request_id_for_worker_failure(raw: &[u8]) -> Option<Value> {
    if raw.len() > MAX_INPUT_BYTES {
        return Some(Value::Null);
    }
    if let Ok(CanonicalValue::Object(obj)) = parse_strict_json(raw) {
        if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error"))
        {
            return None;
        }
        return match validate_rpc_id(obj.get("id")) {
            Ok(id) => id,
            Err(_) => Some(Value::Null),
        };
    }
    recover_rpc_id(raw)
}

/// Builds a JSON-RPC error reply frame.
pub(crate) fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn write_rpc_frame<W: Write>(writer: &mut W, payload: &Value) -> Result<(), std::io::Error> {
    let mut bytes = serde_json::to_vec(payload).unwrap_or_else(|_| {
        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Serialization failed\"}}".to_vec()
    });
    bytes.push(b'\n');
    if bytes.len() > MAX_MCP_FRAME_BYTES {
        let fallback = b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Response frame exceeds 2 MiB cap\"}}\n";
        writer.write_all(fallback)?;
        return writer.flush();
    }
    writer.write_all(&bytes)?;
    writer.flush()
}

pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, std::io::Error> {
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            let copy = take.min(max_bytes.saturating_sub(out.len()));
            out.extend_from_slice(&buf[..copy]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = buf.len();
        let copy = len.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&buf[..copy]);
        reader.consume(len);
        total += len;
        if total >= max_bytes {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use crate::app::Capabilities;

    use super::{
        MAX_MCP_FRAME_BYTES, McpRouter, McpSessionPhase, McpSessionState,
        handle_mcp_frame_with_state, run_stdio_loop,
    };

    fn ping_frame_reply(frame_size: usize) -> Value {
        let mut router = McpRouter::dynamic(PathBuf::from("."), Capabilities::read_only(), None);
        let mut frame = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec();
        frame.resize(frame_size - 1, b' ');
        frame.push(b'\n');
        let mut out = Vec::new();
        run_stdio_loop(&mut router, Cursor::new(frame), &mut out).unwrap();
        assert_eq!(out.last(), Some(&b'\n'));
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn frame_over_the_cap_is_rejected_before_parse() {
        let reply = ping_frame_reply(MAX_MCP_FRAME_BYTES + 1);
        assert_eq!(reply["id"], Value::Null, "{reply}");
        assert_eq!(reply["error"]["code"], -32600, "{reply}");
        assert_eq!(reply["error"]["message"], "Frame exceeds 2 MiB limit");
    }

    #[test]
    fn frame_at_the_cap_is_accepted() {
        assert_eq!(
            ping_frame_reply(MAX_MCP_FRAME_BYTES),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}})
        );
    }

    #[test]
    fn notification_without_id_updates_lifecycle_and_emits_nothing() {
        let mut router = McpRouter::dynamic(PathBuf::from("."), Capabilities::read_only(), None);
        let mut session = McpSessionState {
            phase: McpSessionPhase::AwaitingInitialized,
            ..McpSessionState::default()
        };
        let raw = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_mcp_frame_with_state(&mut router, &mut session, raw).is_none());
        assert_eq!(session.phase, McpSessionPhase::Ready);
    }

    #[test]
    fn rt5_recover_rpc_id_rejects_ieee754_unsafe_integers() {
        let mut router = McpRouter::dynamic(PathBuf::from("."), Capabilities::read_only(), None);
        let mut session = McpSessionState::default();
        let raw = br#"{"jsonrpc":"2.0","id":9007199254740992,"method":"ping","x":1,"x":2}"#;
        let reply = handle_mcp_frame_with_state(&mut router, &mut session, raw).expect("reply");
        assert_eq!(reply["id"], Value::Null, "{reply}");
        assert_eq!(reply["error"]["code"], -32700, "{reply}");

        let safe = br#"{"jsonrpc":"2.0","id":9007199254740991,"method":"ping","x":1,"x":2}"#;
        let reply_safe =
            handle_mcp_frame_with_state(&mut router, &mut session, safe).expect("safe reply");
        assert_eq!(reply_safe["id"], json!(9_007_199_254_740_991_i64));
        assert_eq!(reply_safe["error"]["code"], -32600);
    }
}
