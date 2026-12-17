//! Internal framed stdio protocol and session snapshot for Linux MCP hot reload.
//!
//! Uses bounded newline-delimited JSON with an explicit private wire version marker
//! (`myelumHotReload: 1`) so incompatible or legacy binaries are rejected immediately
//! without hanging, and transfers only negotiated session/root state (never databases or
//! prior tool calls).

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use myelum_core::tokens::Tokenizer;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::transport::mcp::{
    MCP_PROTOCOL_VERSION, McpSessionPhase, McpSessionState, read_bounded_line,
};
use crate::transport::mcp_roots::{AdvertisedRoots, MAX_MCP_CLIENT_ROOTS, McpRouter};

/// Private wire version for parent-worker hot-reload framing.
pub(crate) const HOT_RELOAD_WIRE_VERSION: u32 = 1;

/// Maximum serialized internal protocol line including trailing LF (8 MiB: two 2 MiB sets of base64 roots plus a 2 MiB reply).
pub(crate) const MAX_INTERNAL_FRAME_BYTES: usize = 8_388_608;

/// Lossless base64 encoding of a Unix filesystem path (supports arbitrary non-UTF-8 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct WirePath(String);

impl WirePath {
    #[must_use]
    pub(crate) fn from_path(path: &Path) -> Self {
        Self(B64.encode(path.as_os_str().as_bytes()))
    }

    pub(crate) fn to_path_buf(&self) -> Result<PathBuf, String> {
        let bytes = B64
            .decode(self.0.as_bytes())
            .map_err(|_| "invalid base64 path in hot-reload snapshot".to_owned())?;
        Ok(PathBuf::from(OsString::from_vec(bytes)))
    }
}

/// Wire representation of `McpSessionPhase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum WireSessionPhase {
    PreInit,
    AwaitingInitialized,
    Ready,
}

impl From<McpSessionPhase> for WireSessionPhase {
    fn from(value: McpSessionPhase) -> Self {
        match value {
            McpSessionPhase::PreInit => Self::PreInit,
            McpSessionPhase::AwaitingInitialized => Self::AwaitingInitialized,
            McpSessionPhase::Ready => Self::Ready,
        }
    }
}

impl From<WireSessionPhase> for McpSessionPhase {
    fn from(value: WireSessionPhase) -> Self {
        match value {
            WireSessionPhase::PreInit => Self::PreInit,
            WireSessionPhase::AwaitingInitialized => Self::AwaitingInitialized,
            WireSessionPhase::Ready => Self::Ready,
        }
    }
}

/// Wire representation of `AdvertisedRoots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireAdvertisedRoots {
    pub paths: Vec<WirePath>,
    pub unresolved: usize,
}

impl WireAdvertisedRoots {
    #[must_use]
    pub(crate) fn from_roots(roots: &AdvertisedRoots) -> Self {
        Self {
            paths: roots
                .paths
                .iter()
                .take(MAX_MCP_CLIENT_ROOTS)
                .map(|p| WirePath::from_path(p))
                .collect(),
            unresolved: roots.unresolved,
        }
    }

    pub(crate) fn to_roots(&self) -> Result<AdvertisedRoots, String> {
        let mut paths = Vec::with_capacity(self.paths.len().min(MAX_MCP_CLIENT_ROOTS));
        for wp in self.paths.iter().take(MAX_MCP_CLIENT_ROOTS) {
            paths.push(wp.to_path_buf()?);
        }
        Ok(AdvertisedRoots {
            paths,
            unresolved: self.unresolved,
        })
    }
}

/// Launch-time routing, capability, protocol, and tokenizer compatibility fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RouterFingerprint {
    pub mcp_protocol_version: String,
    pub allow_cache_refresh: bool,
    pub allow_write: bool,
    pub operator: bool,
    pub tokenizer: String,
    pub pinned_root: Option<WirePath>,
}

impl RouterFingerprint {
    #[must_use]
    pub(crate) fn from_router(router: &McpRouter) -> Self {
        let caps = router.capabilities();
        Self {
            mcp_protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            allow_cache_refresh: caps.allow_cache_refresh,
            allow_write: caps.allow_write,
            operator: caps.operator,
            tokenizer: Tokenizer::current().name().to_owned(),
            pinned_root: router.pinned_root().map(WirePath::from_path),
        }
    }
}

/// Negotiated MCP session and root state transferred to a replacement worker on adoption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionSnapshot {
    pub phase: WireSessionPhase,
    pub client_supports_roots: bool,
    pub pending_roots_req_id: Option<String>,
    pub next_server_req_seq: u64,
    pub startup_cwd: WirePath,
    pub init_roots: WireAdvertisedRoots,
    pub client_roots: WireAdvertisedRoots,
}

impl SessionSnapshot {
    #[must_use]
    pub(crate) fn capture(router: &McpRouter, session: &McpSessionState) -> Self {
        Self {
            phase: session.phase.into(),
            client_supports_roots: session.client_supports_roots,
            pending_roots_req_id: session.pending_roots_req_id.clone(),
            next_server_req_seq: session.next_server_req_seq,
            startup_cwd: WirePath::from_path(router.startup_cwd()),
            init_roots: WireAdvertisedRoots::from_roots(router.init_advertised_roots()),
            client_roots: WireAdvertisedRoots::from_roots(router.client_advertised_roots()),
        }
    }

    pub(crate) fn apply(
        &self,
        router: &mut McpRouter,
        session: &mut McpSessionState,
    ) -> Result<(), String> {
        let startup_cwd = self.startup_cwd.to_path_buf()?;
        let init_roots = self.init_roots.to_roots()?;
        let client_roots = self.client_roots.to_roots()?;

        router.set_startup_cwd(startup_cwd);
        router.set_init_advertised_roots(init_roots);
        router.set_client_advertised_roots(client_roots);

        session.phase = self.phase.into();
        session.client_supports_roots = self.client_supports_roots;
        session.pending_roots_req_id = self.pending_roots_req_id.clone();
        session.next_server_req_seq = self.next_server_req_seq;
        Ok(())
    }
}

/// Messages sent from the stable parent supervisor to an internal worker over worker stdin.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(crate) enum ParentMsg {
    Probe {
        id: u8,
        #[serde(rename = "myelumHotReload")]
        version: u32,
    },
    Init {
        #[serde(rename = "myelumHotReload")]
        version: u32,
        expected: RouterFingerprint,
        snapshot: SessionSnapshot,
    },
    Frame {
        #[serde(rename = "myelumHotReload")]
        version: u32,
        raw_b64: String,
    },
    Shutdown {
        #[serde(rename = "myelumHotReload")]
        version: u32,
    },
}

/// Messages sent from an internal worker back to the parent supervisor over worker stdout.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(crate) enum WorkerMsg {
    Banner {
        #[serde(rename = "myelumHotReload")]
        version: u32,
        actual: RouterFingerprint,
    },
    Ready {
        #[serde(rename = "myelumHotReload")]
        version: u32,
    },
    FrameAck {
        #[serde(rename = "myelumHotReload")]
        version: u32,
        reply: Option<Value>,
        snapshot: Option<SessionSnapshot>,
    },
}

pub(crate) fn encode_raw_frame(raw: &[u8]) -> String {
    B64.encode(raw)
}

pub(crate) fn decode_raw_frame(b64: &str) -> Result<Vec<u8>, String> {
    B64.decode(b64.as_bytes())
        .map_err(|_| "invalid base64 payload in worker frame".to_owned())
}

pub(crate) fn write_internal_msg<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> io::Result<()> {
    let mut bytes =
        serde_json::to_vec(msg).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_INTERNAL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "internal hot-reload frame exceeds 8 MiB cap",
        ));
    }
    writer.write_all(&bytes)?;
    writer.flush()
}

pub(crate) fn read_internal_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> io::Result<Option<()>> {
    buf.clear();
    let n = read_bounded_line(reader, buf, MAX_INTERNAL_FRAME_BYTES + 1)?;
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_INTERNAL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "internal hot-reload frame exceeds 8 MiB cap",
        ));
    }
    if !buf.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated internal hot-reload frame",
        ));
    }
    buf.pop();
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    Ok(Some(()))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for hot-reload wire protocol"
)]
mod tests {
    use std::io::Cursor;

    use crate::app::Capabilities;

    use super::*;

    #[test]
    fn snapshot_round_trips_all_negotiated_session_and_root_state() {
        let mut src_router = McpRouter::dynamic(
            PathBuf::from("/tmp/cwd"),
            Capabilities {
                allow_cache_refresh: true,
                allow_write: false,
                operator: false,
            },
            None,
        );
        src_router.set_init_advertised_roots(AdvertisedRoots {
            paths: vec![PathBuf::from("/tmp/init_a")],
            unresolved: 1,
        });
        src_router.set_client_advertised_roots(AdvertisedRoots {
            paths: vec![PathBuf::from("/tmp/client_b")],
            unresolved: 0,
        });
        let src_session = McpSessionState {
            phase: McpSessionPhase::Ready,
            client_supports_roots: true,
            pending_roots_req_id: Some("engram-roots-7".to_owned()),
            next_server_req_seq: 7,
        };

        let snap = SessionSnapshot::capture(&src_router, &src_session);
        let wire = serde_json::to_vec(&snap).unwrap();
        let decoded: SessionSnapshot = serde_json::from_slice(&wire).unwrap();

        let mut dst_router = McpRouter::dynamic(
            PathBuf::from("/other"),
            Capabilities {
                allow_cache_refresh: true,
                allow_write: false,
                operator: false,
            },
            None,
        );
        let mut dst_session = McpSessionState::default();
        decoded.apply(&mut dst_router, &mut dst_session).unwrap();

        assert_eq!(dst_session, src_session);
        assert_eq!(dst_router.startup_cwd(), Path::new("/tmp/cwd"));
        assert_eq!(
            dst_router.init_advertised_roots(),
            src_router.init_advertised_roots()
        );
        assert_eq!(
            dst_router.client_advertised_roots(),
            src_router.client_advertised_roots()
        );
    }

    #[test]
    fn internal_frame_codec_preserves_raw_bytes_and_rejects_oversize() {
        let raw = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"a\":1,\"a\":2}\xff";
        let msg = ParentMsg::Frame {
            version: HOT_RELOAD_WIRE_VERSION,
            raw_b64: encode_raw_frame(raw),
        };
        let mut wire = Vec::new();
        write_internal_msg(&mut wire, &msg).unwrap();

        let mut buf = Vec::new();
        let mut cur = Cursor::new(wire);
        assert!(read_internal_line(&mut cur, &mut buf).unwrap().is_some());
        let parsed: ParentMsg = serde_json::from_slice(&buf).unwrap();
        let ParentMsg::Frame { version, raw_b64 } = parsed else {
            unreachable!("expected Frame");
        };
        assert_eq!(version, HOT_RELOAD_WIRE_VERSION);
        assert_eq!(decode_raw_frame(&raw_b64).unwrap(), raw);

        let mut huge = vec![b'x'; MAX_INTERNAL_FRAME_BYTES + 2];
        huge.push(b'\n');
        let mut huge_cur = Cursor::new(huge);
        assert!(read_internal_line(&mut huge_cur, &mut buf).is_err());
    }
}
