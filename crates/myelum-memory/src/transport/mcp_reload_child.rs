//! Own the child independently of its pipes. Bound both reads and writes during
//! negotiation, even if a failed candidate never reads the session snapshot.

use std::ffi::OsString;
use std::io::{self, BufReader};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::mcp_reload_guard::{
    CandidateStamp, ENV_HOT_RELOAD, ENV_HOT_RELOAD_WORKER, current_euid, validate_executable_path,
};
use super::mcp_reload_proto::{
    HOT_RELOAD_WIRE_VERSION as VERSION, ParentMsg, RouterFingerprint, SessionSnapshot, WorkerMsg,
    encode_raw_frame, read_internal_line, write_internal_msg,
};

struct Pipes {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    buf: Vec<u8>,
}

impl Pipes {
    fn exchange(&mut self, message: &ParentMsg) -> io::Result<WorkerMsg> {
        write_internal_msg(&mut self.input, message)?;
        if read_internal_line(&mut self.output, &mut self.buf)?.is_none() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(serde_json::from_slice(&self.buf)?)
    }

    fn negotiate(
        mut self,
        expected: RouterFingerprint,
        snapshot: SessionSnapshot,
    ) -> Result<Self, String> {
        // An id makes older JSON-RPC binaries reject the probe immediately instead
        // of silently discarding an unknown notification and waiting for input.
        let banner = self
            .exchange(&ParentMsg::Probe {
                version: VERSION,
                id: 0,
            })
            .map_err(|_| "incompatible worker")?;
        if !matches!(banner, WorkerMsg::Banner {version: VERSION, actual} if actual == expected) {
            return Err("worker protocol or routing mismatch".into());
        }
        let ready = self
            .exchange(&ParentMsg::Init {
                version: VERSION,
                expected,
                snapshot,
            })
            .map_err(|_| "worker rejected initial state")?;
        if !matches!(ready, WorkerMsg::Ready { version: VERSION }) {
            return Err("worker failed to confirm initial state".into());
        }
        Ok(self)
    }
}

fn run_worker_io_thread(
    mut pipes: Pipes,
    req_rx: mpsc::Receiver<ParentMsg>,
    resp_tx: mpsc::SyncSender<io::Result<WorkerMsg>>,
) {
    while let Ok(msg) = req_rx.recv() {
        let res = pipes.exchange(&msg);
        let failed = res.is_err();
        if resp_tx.send(res).is_err() || failed {
            break;
        }
    }
}

pub(super) struct WorkerProcess {
    child: Child,
    req_tx: Option<mpsc::SyncSender<ParentMsg>>,
    resp_rx: Option<mpsc::Receiver<io::Result<WorkerMsg>>>,
    pub(super) stamp: CandidateStamp,
}

impl WorkerProcess {
    pub(super) fn spawn_and_handshake(
        exe_path: &Path,
        launch_args: &[OsString],
        expected: &RouterFingerprint,
        snapshot: &SessionSnapshot,
        stamp: CandidateStamp,
        timeout: Duration,
    ) -> Result<Self, String> {
        let Some((name, args)) = launch_args.split_first() else {
            return Err("missing launch arguments".into());
        };
        let child = Command::new(exe_path)
            .arg0(name)
            .args(args)
            .env_remove(ENV_HOT_RELOAD)
            .env(ENV_HOT_RELOAD_WORKER, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "cannot launch worker")?;
        let mut worker = Self {
            child,
            req_tx: None,
            resp_rx: None,
            stamp,
        };
        let io = Pipes {
            input: worker.child.stdin.take().ok_or("missing worker stdin")?,
            output: BufReader::new(worker.child.stdout.take().ok_or("missing worker stdout")?),
            buf: Vec::new(),
        };
        let expected = expected.clone();
        let snapshot = snapshot.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("mcp-upgrade".into())
            .spawn(move || {
                let _ = tx.send(io.negotiate(expected, snapshot));
            })
            .map_err(|_| "cannot start upgrade check")?;
        let pipes = rx
            .recv_timeout(timeout)
            .map_err(|_| "worker startup timed out")??;
        if validate_executable_path(exe_path, current_euid())? != stamp {
            return Err("executable changed during upgrade".into());
        }
        let (req_tx, req_rx) = mpsc::sync_channel::<ParentMsg>(1);
        let (resp_tx, resp_rx) = mpsc::sync_channel::<io::Result<WorkerMsg>>(1);
        thread::Builder::new()
            .name("mcp-worker-io".into())
            .spawn(move || run_worker_io_thread(pipes, req_rx, resp_tx))
            .map_err(|_| "cannot start worker I/O thread")?;
        worker.req_tx = Some(req_tx);
        worker.resp_rx = Some(resp_rx);
        Ok(worker)
    }

    pub(super) fn dispatch_frame(
        &mut self,
        raw: &[u8],
        timeout: Duration,
    ) -> Result<(Option<Value>, Option<SessionSnapshot>), String> {
        let req_tx = self.req_tx.as_ref().ok_or("worker stdin is closed")?;
        let resp_rx = self.resp_rx.as_ref().ok_or("worker stdout is closed")?;
        req_tx
            .send(ParentMsg::Frame {
                version: VERSION,
                raw_b64: encode_raw_frame(raw),
            })
            .map_err(|_| "worker stopped accepting requests")?;
        let response = match resp_rx.recv_timeout(timeout) {
            Ok(Ok(msg)) => msg,
            Ok(Err(_)) => return Err("worker stopped responding".into()),
            Err(mpsc::RecvTimeoutError::Timeout) => return Err("worker call timed out".into()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("worker I/O channel disconnected".into());
            }
        };
        match response {
            WorkerMsg::FrameAck {
                version: VERSION,
                reply,
                snapshot,
            } => Ok((reply, snapshot)),
            _ => Err("invalid worker acknowledgement".into()),
        }
    }

    pub(super) fn shutdown_graceful(&mut self) {
        // Dropping req_tx terminates the worker I/O thread, closing child stdin (EOF).
        self.req_tx.take();
        self.resp_rx.take();
        let deadline = Instant::now() + Duration::from_millis(300);
        while let Ok(None) = self.child.try_wait() {
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
