//! Safe transparent Linux hot reload supervisor and internal worker loop for stdio MCP.
//!
//! Runs the standard in-process MCP loop until the original canonical executable path changes
//! `(dev, ino)` via atomic rename. Replacement is checked only between complete client frames
//! (zero idle polling), validated against symlink/owner/permission rules, verified over a
//! timeout-bounded private stdio protocol before adoption, and preserves negotiated session
//! and root state across multiple upgrades without ever replaying client calls.

use super::mcp::{
    McpSessionState, handle_mcp_frame_with_state, request_id_for_worker_failure, rpc_error,
    serve_frames,
};
use super::mcp_reload_child::WorkerProcess;
use super::mcp_reload_guard::{CheckOutcome, ExeWatch};
pub(crate) use crate::transport::mcp_reload_guard::{is_hot_reload_enabled, is_worker_mode};
use crate::transport::mcp_reload_proto::{
    HOT_RELOAD_WIRE_VERSION, ParentMsg, RouterFingerprint, SessionSnapshot, WorkerMsg,
    decode_raw_frame, read_internal_line, write_internal_msg,
};
use crate::transport::mcp_roots::McpRouter;
use serde_json::Value;
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::time::Duration;

/// Bounded deadline for spawning and completing the `Probe -> Banner -> Init -> Ready` handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs the hot-reload-capable stdio MCP loop on Linux when `MYELUM_MCP_HOT_RELOAD=1` is set.
pub fn run_hot_reload_stdio_loop<R: BufRead, W: Write>(
    router: &mut McpRouter,
    reader: R,
    writer: W,
) -> io::Result<()> {
    let watch = match ExeWatch::capture_current_exe() {
        Ok(w) => Some(w),
        Err(reason) => {
            tracing::warn!("mcp hot-reload disabled: {reason}");
            None
        }
    };
    let launch_args: Vec<OsString> = std::env::args_os().collect();
    run_supervisor_loop(
        router,
        reader,
        writer,
        watch,
        launch_args,
        HANDSHAKE_TIMEOUT,
    )
}

/// Runs the internal framed worker loop when `MYELUM_MCP_HOT_RELOAD_WORKER=1` is set.
pub fn run_worker_loop<R: BufRead, W: Write>(
    router: &mut McpRouter,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let (mut session, mut last_snapshot) = negotiate(router, &mut reader, &mut writer, &mut buf)?;
    while let Some(msg) = read_parent_msg(&mut reader, &mut buf)? {
        match msg {
            ParentMsg::Frame { version, raw_b64 } if version == HOT_RELOAD_WIRE_VERSION => {
                let raw = decode_raw_frame(&raw_b64)
                    .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
                let reply = handle_mcp_frame_with_state(router, &mut session, &raw);
                let current_snap = SessionSnapshot::capture(router, &session);
                let changed = if current_snap != last_snapshot {
                    last_snapshot = current_snap.clone();
                    Some(current_snap)
                } else {
                    None
                };
                write_internal_msg(
                    &mut writer,
                    &WorkerMsg::FrameAck {
                        version: HOT_RELOAD_WIRE_VERSION,
                        reply,
                        snapshot: changed,
                    },
                )?;
            }
            ParentMsg::Shutdown { version } if version == HOT_RELOAD_WIRE_VERSION => break,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected internal worker message",
                ));
            }
        }
    }
    Ok(())
}

fn negotiate(
    router: &mut McpRouter,
    mut reader: impl BufRead,
    mut writer: impl Write,
    buf: &mut Vec<u8>,
) -> io::Result<(McpSessionState, SessionSnapshot)> {
    let actual = RouterFingerprint::from_router(router);

    let probe = read_parent_msg(&mut reader, buf)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing worker probe"))?;
    match probe {
        ParentMsg::Probe { version, .. } if version == HOT_RELOAD_WIRE_VERSION => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or incompatible hot-reload probe",
            ));
        }
    }
    write_internal_msg(
        &mut writer,
        &WorkerMsg::Banner {
            version: HOT_RELOAD_WIRE_VERSION,
            actual: actual.clone(),
        },
    )?;

    let init = read_parent_msg(&mut reader, buf)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing worker init"))?;
    let (expected, snapshot) = match init {
        ParentMsg::Init {
            version,
            expected,
            snapshot,
        } if version == HOT_RELOAD_WIRE_VERSION => (expected, snapshot),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or incompatible hot-reload init",
            ));
        }
    };
    if expected != actual {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hot-reload worker router fingerprint mismatch",
        ));
    }

    let mut session = McpSessionState::default();
    snapshot
        .apply(router, &mut session)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    write_internal_msg(
        &mut writer,
        &WorkerMsg::Ready {
            version: HOT_RELOAD_WIRE_VERSION,
        },
    )?;

    Ok((session, snapshot))
}

fn read_parent_msg<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<Option<ParentMsg>> {
    let Some(()) = read_internal_line(reader, buf)? else {
        return Ok(None);
    };
    serde_json::from_slice(buf)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

struct Supervisor<'a> {
    router: &'a mut McpRouter,
    session: McpSessionState,
    snapshot: SessionSnapshot,
    fingerprint: RouterFingerprint,
    watch: Option<ExeWatch>,
    launch_args: Vec<OsString>,
    worker: Option<WorkerProcess>,
    handshake_timeout: Duration,
}

impl<'a> Supervisor<'a> {
    fn new(
        router: &'a mut McpRouter,
        watch: Option<ExeWatch>,
        launch_args: Vec<OsString>,
        handshake_timeout: Duration,
    ) -> Self {
        let session = McpSessionState::default();
        let snapshot = SessionSnapshot::capture(router, &session);
        let fingerprint = RouterFingerprint::from_router(router);
        Self {
            router,
            session,
            snapshot,
            fingerprint,
            watch,
            launch_args,
            worker: None,
            handshake_timeout,
        }
    }

    fn maybe_upgrade(&mut self) {
        let Some(watch) = &mut self.watch else {
            return;
        };
        let stamp = match watch.check_replacement() {
            CheckOutcome::Unchanged => return,
            CheckOutcome::Rejected { stamp, reason } => {
                tracing::warn!("mcp hot-reload skipped: {reason}");
                if let Some(s) = stamp {
                    watch.mark_rejected(s);
                }
                return;
            }
            CheckOutcome::Ready(stamp) => stamp,
        };

        let exe_path = watch.exe_path().to_path_buf();
        match WorkerProcess::spawn_and_handshake(
            &exe_path,
            &self.launch_args,
            &self.fingerprint,
            &self.snapshot,
            stamp,
            self.handshake_timeout,
        ) {
            Ok(candidate) => {
                if let Some(mut old) = self.worker.take() {
                    old.shutdown_graceful();
                } else {
                    self.router.clear_dispatchers();
                }
                self.worker = Some(candidate);
                watch.mark_adopted(stamp);
                tracing::debug!("mcp hot-reload adopted new worker");
            }
            Err(reason) => {
                tracing::warn!("mcp hot-reload candidate rejected: {reason}");
                watch.mark_rejected(stamp);
            }
        }
    }

    fn handle_frame(&mut self, raw: &[u8]) -> Option<Value> {
        let Some(worker) = &mut self.worker else {
            let reply = handle_mcp_frame_with_state(self.router, &mut self.session, raw);
            self.snapshot = SessionSnapshot::capture(self.router, &self.session);
            return reply;
        };
        match worker.dispatch_frame(raw) {
            Ok((reply, maybe_snap)) => {
                if let Some(snap) = maybe_snap {
                    self.snapshot = snap;
                }
                reply
            }
            Err(reason) => {
                tracing::warn!("mcp hot-reload worker failed during request: {reason}");
                self.recover_after_worker_death();
                request_id_for_worker_failure(raw).map(|id| {
                    rpc_error(
                        id,
                        -32603,
                        "MCP hot-reload worker terminated during request",
                    )
                })
            }
        }
    }

    fn recover_after_worker_death(&mut self) {
        if let Some(dead) = self.worker.take() {
            let bad_stamp = dead.stamp;
            drop(dead);
            if let Some(watch) = &mut self.watch {
                watch.mark_rejected(bad_stamp);
            }
        }
        if let Err(err) = self.snapshot.apply(self.router, &mut self.session) {
            tracing::warn!("mcp hot-reload fallback snapshot restore failed: {err}");
        }
    }

    fn shutdown(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            worker.shutdown_graceful();
        }
    }
}

fn run_supervisor_loop<R: BufRead, W: Write>(
    router: &mut McpRouter,
    reader: R,
    writer: W,
    watch: Option<ExeWatch>,
    launch_args: Vec<OsString>,
    handshake_timeout: Duration,
) -> io::Result<()> {
    let mut sup = Supervisor::new(router, watch, launch_args, handshake_timeout);
    let result = serve_frames(reader, writer, |frame| {
        sup.maybe_upgrade();
        sup.handle_frame(frame)
    });
    sup.shutdown();
    result
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for hot-reload worker loop and supervisor boundaries"
)]
mod tests {
    use super::super::mcp_reload_proto::encode_raw_frame;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use serde_json::json;
    use tempfile::TempDir;

    use crate::app::Capabilities;
    use crate::transport::mcp::McpSessionPhase;
    use crate::transport::mcp_reload_guard::{current_euid, validate_executable_path};
    use crate::transport::mcp_roots::AdvertisedRoots;

    use super::*;

    fn write_script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn worker_loop_handshakes_applies_snapshot_and_acks_notifications() {
        let mut router =
            McpRouter::dynamic(PathBuf::from("/tmp/init"), Capabilities::read_only(), None);
        let fp = RouterFingerprint::from_router(&router);
        let mut seed_router =
            McpRouter::dynamic(PathBuf::from("/tmp/cwd"), Capabilities::read_only(), None);
        seed_router.set_init_advertised_roots(AdvertisedRoots {
            paths: vec![PathBuf::from("/tmp/repo")],
            unresolved: 0,
        });
        let seed_session = McpSessionState {
            phase: McpSessionPhase::AwaitingInitialized,
            client_supports_roots: true,
            pending_roots_req_id: None,
            next_server_req_seq: 3,
        };
        let snap = SessionSnapshot::capture(&seed_router, &seed_session);

        let mut input = Vec::new();
        let version = HOT_RELOAD_WIRE_VERSION;
        for msg in [
            ParentMsg::Probe {version, id:0},
            ParentMsg::Init {version,expected:fp,snapshot:snap},
            ParentMsg::Frame {version,raw_b64:encode_raw_frame(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)},
            ParentMsg::Frame {version,raw_b64:encode_raw_frame(br#"{"jsonrpc":"2.0","id":"engram-roots-4","result":{"roots":[{"uri":"file:///tmp/repo2"}]}}"#)},
            ParentMsg::Shutdown {version},
        ] { write_internal_msg(&mut input, &msg).unwrap(); }

        let mut out = Vec::new();
        run_worker_loop(&mut router, Cursor::new(input), &mut out).unwrap();

        let lines: Vec<WorkerMsg> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        assert!(matches!(lines[0], WorkerMsg::Banner { .. }));
        assert!(matches!(lines[1], WorkerMsg::Ready { .. }));

        let WorkerMsg::FrameAck {
            reply: Some(req),
            snapshot: Some(after_init),
            ..
        } = &lines[2]
        else {
            unreachable!("expected roots/list request and updated snapshot");
        };
        assert_eq!(req["id"], json!("engram-roots-4"));
        assert_eq!(req["method"], json!("roots/list"));
        assert_eq!(after_init.next_server_req_seq, 4);
        assert_eq!(
            after_init.pending_roots_req_id.as_deref(),
            Some("engram-roots-4")
        );

        let WorkerMsg::FrameAck {
            reply: None,
            snapshot: Some(after_roots),
            ..
        } = &lines[3]
        else {
            unreachable!("expected explicit ack with None reply for client roots response");
        };
        assert_eq!(after_roots.pending_roots_req_id, None);
        assert_eq!(
            router.client_advertised_roots().paths,
            vec![PathBuf::from("/tmp/repo2")]
        );
    }

    #[test]
    fn bad_or_hung_candidate_keeps_local_serving_without_replaying() {
        let tmp = TempDir::new().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap().join("bin");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let exe = dir.join("myelum");
        write_script(&exe, "#!/bin/sh\nexit 0\n");
        let initial = validate_executable_path(&exe, current_euid()).unwrap();
        let watch = ExeWatch::from_parts(exe.clone(), initial.id);

        // Replace atomically with a hung candidate that ignores stdin and sleeps.
        let hung = dir.join("hung");
        write_script(&hung, "#!/bin/sh\nexec sleep 30\n");
        fs::rename(&hung, &exe).unwrap();

        let mut router = McpRouter::dynamic(PathBuf::from("."), Capabilities::read_only(), None);
        let input = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let mut out = Vec::new();
        run_supervisor_loop(
            &mut router,
            Cursor::new(input.as_slice()),
            &mut out,
            Some(watch),
            vec![OsString::from("engram"), OsString::from("mcp")],
            Duration::from_millis(150),
        )
        .unwrap();

        let reply: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(reply, json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
    }

    #[test]
    fn candidate_death_after_adoption_fails_current_call_without_retry() {
        let tmp = TempDir::new().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap().join("bin");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let exe = dir.join("myelum");
        write_script(&exe, "#!/bin/sh\nexit 0\n");
        let initial = validate_executable_path(&exe, current_euid()).unwrap();
        let watch = ExeWatch::from_parts(exe.clone(), initial.id);

        let mut router = McpRouter::dynamic(PathBuf::from("."), Capabilities::read_only(), None);
        let fp_json = serde_json::to_string(&RouterFingerprint::from_router(&router)).unwrap();

        // Candidate completes Probe/Banner and Init/Ready, then dies immediately on first Frame.
        let crashing = dir.join("crasher");
        let script = format!(
            "#!/bin/sh\n\
             read -r _probe || exit 1\n\
             printf '{{\"myelumHotReload\":1,\"kind\":\"banner\",\"actual\":{fp_json}}}\\n'\n\
             read -r _init || exit 1\n\
             printf '{{\"myelumHotReload\":1,\"kind\":\"ready\"}}\\n'\n\
             read -r _frame || exit 1\n\
             exit 42\n"
        );
        write_script(&crashing, &script);
        fs::rename(&crashing, &exe).unwrap();

        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\"}\n"
        );
        let mut out = Vec::new();
        run_supervisor_loop(
            &mut router,
            Cursor::new(input.as_bytes()),
            &mut out,
            Some(watch),
            vec![OsString::from("engram"), OsString::from("mcp")],
            Duration::from_secs(2),
        )
        .unwrap();

        let replies: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        // Request 10 fails with -32603 without retry.
        assert_eq!(replies[0]["id"], json!(10));
        assert_eq!(replies[0]["error"]["code"], json!(-32603));
        // Request 11 continues cleanly on local fallback (bad candidate is marked rejected).
        assert_eq!(
            replies[1],
            json!({"jsonrpc": "2.0", "id": 11, "result": {}})
        );
    }
}
