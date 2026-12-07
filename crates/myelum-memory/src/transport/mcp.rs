//! Stdio MCP `2025-06-18` server bound to one registered root (`ARCHITECTURE.md:61, 67`).
//!
//! Enforces 2 MiB frame cap (including trailing LF), strict newline framing, 64-byte non-null RPC
//! ID cap, duplicate-key rejection, session initialization handshake and one in-flight call.
//! A strictly rejected frame still answers its recoverable `id`; methods live in `mcp_protocol`.

use std::fmt;
use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Value, json};

use crate::app::AppDispatcher;
use crate::contract::{CanonicalValue, MAX_INPUT_BYTES, parse_strict_json};
use crate::transport::mcp_protocol::dispatch_mcp_method;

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

/// Per-connection MCP lifecycle handshake state.
#[derive(Debug, Default, Clone, Copy)]
pub struct McpSessionState {
    pub phase: McpSessionPhase,
}

/// What one `engram mcp` process serves for its lifetime.
pub enum McpBinding {
    /// Bound to a registered root: tool calls reach the application dispatcher.
    Bound(Box<AppDispatcher>),
    /// Launched outside any registered root: lists no tools and explains `engram init`.
    Unbound { cwd: PathBuf },
}

/// Runs the synchronous single-flight stdio MCP loop until EOF or framing loss.
pub fn run_stdio_loop<R: BufRead, W: Write>(
    binding: &mut McpBinding,
    mut reader: R,
    mut writer: W,
) -> Result<(), std::io::Error> {
    let mut session = McpSessionState::default();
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

        let Some(reply) = handle_mcp_frame_with_state(binding, &mut session, &line_buf) else {
            continue;
        };
        write_rpc_frame(&mut writer, &reply)?;
    }
    Ok(())
}

/// Processes one raw UTF-8 JSON-RPC line with explicit session state; returns `None` for notifications.
pub fn handle_mcp_frame_with_state(
    binding: &mut McpBinding,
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

    let Some(CanonicalValue::String(method)) = obj.remove("method") else {
        return rpc_id.map(|id| rpc_error(id, -32600, "missing string method"));
    };
    let params = obj.remove("params");
    if !obj.is_empty() {
        return rpc_id.map(|id| rpc_error(id, -32600, "unknown JSON-RPC envelope field"));
    }

    let Some(id) = rpc_id else {
        if method == "notifications/initialized"
            && session.phase == McpSessionPhase::AwaitingInitialized
        {
            session.phase = McpSessionPhase::Ready;
        }
        return None;
    };
    Some(dispatch_mcp_method(binding, session, id, &method, params))
}

fn validate_rpc_id(id: Option<&CanonicalValue>) -> Result<Option<Value>, &'static str> {
    let Some(val) = id else {
        return Ok(None);
    };
    let json_id = match val {
        CanonicalValue::Int(n) => Value::Number(serde_json::Number::from(*n)),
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

fn read_bounded_line<R: BufRead>(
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

    use super::{
        MAX_MCP_FRAME_BYTES, McpBinding, McpSessionPhase, McpSessionState,
        handle_mcp_frame_with_state, run_stdio_loop,
    };

    fn ping_frame_reply(frame_size: usize) -> Value {
        let mut binding = McpBinding::Unbound {
            cwd: PathBuf::from("."),
        };
        let mut frame = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec();
        frame.resize(frame_size - 1, b' ');
        frame.push(b'\n');
        let mut out = Vec::new();
        run_stdio_loop(&mut binding, Cursor::new(frame), &mut out).unwrap();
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
        let mut binding = McpBinding::Unbound {
            cwd: PathBuf::from("."),
        };
        let mut session = McpSessionState {
            phase: McpSessionPhase::AwaitingInitialized,
        };
        let raw = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_mcp_frame_with_state(&mut binding, &mut session, raw).is_none());
        assert_eq!(session.phase, McpSessionPhase::Ready);
    }
}
