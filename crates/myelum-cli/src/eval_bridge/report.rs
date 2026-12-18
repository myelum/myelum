//! Safe `evalkit` subprocess execution and cryptographic `eval_report.v1` SHA-256 verification.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use engram::contract::{CanonicalValue, parse_strict_json};

const MAX_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const POST_EXIT_PIPE_GRACE: Duration = Duration::from_millis(500);
const POST_KILL_PIPE_GRACE: Duration = Duration::from_millis(250);

/// Captured bounded output from an `evalkit` subprocess call.
pub(crate) struct EvalkitOutput {
    pub(crate) exit_code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: String,
}

/// Cryptographically verified `eval_report.v1` digest and verdict metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedReport {
    pub(crate) project: String,
    pub(crate) git_sha: String,
    pub(crate) diff_sha256: String,
    pub(crate) verdict: String,
    pub(crate) sabotage_verified: bool,
    pub(crate) unfalsifiable_count: i64,
    pub(crate) report_sha256: String,
    pub(crate) pretty_json: String,
}

/// Resolve the `evalkit` executable without scanning untrusted relative directories.
pub(crate) fn locate_evalkit() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("EVALKIT_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
        return None;
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("evalkit");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let cand = PathBuf::from(home).join(".local/bin/evalkit");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Run `evalkit` with scrubbed `GIT_*` env, offline guards, bounded 2 MiB pipes, and timeout.
pub(crate) fn run_evalkit(
    args: &[String],
    cwd: &Path,
    offline: bool,
) -> Result<EvalkitOutput, String> {
    let bin = locate_evalkit().ok_or_else(|| "evalkit executable not found on PATH".to_owned())?;
    run_evalkit_bin(
        &bin,
        args,
        cwd,
        offline,
        DEFAULT_TIMEOUT,
        POST_EXIT_PIPE_GRACE,
    )
}

fn run_evalkit_bin(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    offline: bool,
    timeout: Duration,
    post_exit_grace: Duration,
) -> Result<EvalkitOutput, String> {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    cmd.env("DECIDE_OFFLINE", "1")
        .env("DECIDE_NO_PAID_FALLBACK", "1")
        .env("MYELUM_OFFLINE", "1");
    if offline {
        cmd.env("MYELUM_NO_REFLEX", "1");
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to spawn evalkit: {err}"))?;
    let child_pid = child.id();
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture evalkit stdout".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture evalkit stderr".to_owned())?;

    let mut out_reader = PipeReader::spawn(stdout_pipe, MAX_OUTPUT_BYTES);
    let mut err_reader = PipeReader::spawn(stderr_pipe, MAX_OUTPUT_BYTES);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                terminate_process_tree(child_pid, Some(&mut child));
                drain_after_kill(&mut out_reader, &mut err_reader);
                return Err(format!("evalkit timed out after {}s", timeout.as_secs()));
            }
            Err(err) => {
                terminate_process_tree(child_pid, Some(&mut child));
                drain_after_kill(&mut out_reader, &mut err_reader);
                return Err(format!("failed waiting on evalkit: {err}"));
            }
        }
    };

    let (stdout, stderr_bytes) = collect_pipes_bounded(
        child_pid,
        &mut out_reader,
        &mut err_reader,
        (Instant::now() + post_exit_grace).min(deadline),
    )?;
    Ok(EvalkitOutput {
        exit_code: status.code(),
        stdout,
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

struct PipeReader {
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    handle: Option<thread::JoinHandle<()>>,
    done: Option<Result<Vec<u8>, String>>,
}

impl PipeReader {
    fn spawn(pipe: impl Read + Send + 'static, limit: u64) -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            let _ = tx.send(read_bounded_bytes(pipe, limit));
        });
        Self {
            rx,
            handle: Some(handle),
            done: None,
        }
    }

    fn poll_until(&mut self, deadline: Instant) -> bool {
        if self.done.is_some() {
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(rem) {
            Ok(res) => {
                self.done = Some(res);
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                true
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.done = Some(Err("evalkit pipe reader panicked".to_owned()));
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                true
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
        }
    }

    fn take_result(&mut self, label: &str) -> Result<Vec<u8>, String> {
        self.done.take().unwrap_or_else(|| {
            Err(format!(
                "evalkit {label} pipe did not close after child exit"
            ))
        })
    }
}

fn terminate_process_tree(child_pid: u32, child: Option<&mut Child>) {
    #[cfg(unix)]
    {
        if let Ok(raw) = i32::try_from(child_pid)
            && let Some(pgid) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    let _ = child_pid;
    if let Some(c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
}

fn drain_after_kill(out: &mut PipeReader, err: &mut PipeReader) {
    let grace = Instant::now() + POST_KILL_PIPE_GRACE;
    let _ = out.poll_until(grace);
    let _ = err.poll_until(grace);
}

fn collect_pipes_bounded(
    child_pid: u32,
    out: &mut PipeReader,
    err: &mut PipeReader,
    drain_deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut out_ready = out.poll_until(drain_deadline);
    let mut err_ready = err.poll_until(drain_deadline);
    if !out_ready || !err_ready {
        terminate_process_tree(child_pid, None);
        let post_kill = Instant::now() + POST_KILL_PIPE_GRACE;
        if !out_ready {
            out_ready = out.poll_until(post_kill);
        }
        if !err_ready {
            err_ready = err.poll_until(post_kill);
        }
        if !out_ready || !err_ready {
            return Err("evalkit output pipe did not close after child exit".to_owned());
        }
    }
    Ok((out.take_result("stdout")?, err.take_result("stderr")?))
}

fn read_bounded_bytes(pipe: impl Read, limit: u64) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    pipe.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading evalkit pipe: {err}"))?;
    if (buf.len() as u64) > limit {
        return Err(format!("evalkit output exceeded {limit} byte limit"));
    }
    Ok(buf)
}

/// Strictly parse `eval_report.v1` JSON and cryptographically verify `report_sha256`.
pub(crate) fn verify_eval_report(raw: &[u8]) -> Result<VerifiedReport, String> {
    let parsed = parse_strict_json(raw).map_err(|err| format!("strict JSON error: {err}"))?;
    let CanonicalValue::Object(map) = parsed else {
        return Err("eval_report.v1 root must be a JSON object".to_owned());
    };
    let schema = get_str(&map, "schema_version")?;
    if schema != "eval_report.v1" {
        return Err(format!("unexpected schema_version: {schema}"));
    }
    let offline_mode = match map.get("offline_mode") {
        Some(CanonicalValue::Bool(b)) => *b,
        _ => return Err("eval_report.v1 missing boolean offline_mode".to_owned()),
    };
    if !offline_mode {
        return Err("eval_report.v1 offline_mode must be true (fail-closed)".to_owned());
    }
    let expected = get_str(&map, "report_sha256")?.to_owned();
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("eval_report.v1 report_sha256 must be 64 lowercase hex chars".to_owned());
    }

    let mut body = map.clone();
    body.remove("report_sha256");
    let canonical = python_canonical_json(&CanonicalValue::Object(body));
    let actual = myelum_core::sha256_hex(canonical.as_bytes());
    if actual != expected {
        return Err(format!(
            "eval_report.v1 report_sha256 mismatch: expected {expected}, computed {actual}"
        ));
    }

    let project = get_str(&map, "project")?.to_owned();
    let git_sha = get_str(&map, "git_sha")?.to_owned();
    let diff_sha256 = get_str(&map, "diff_sha256")?.to_owned();
    let verdict = get_str(&map, "verdict")?.to_owned();
    let sabotage_verified = match map.get("sabotage_verified") {
        Some(CanonicalValue::Bool(b)) => *b,
        _ => return Err("eval_report.v1 missing boolean sabotage_verified".to_owned()),
    };
    let unfalsifiable_count = match map.get("summary") {
        Some(CanonicalValue::Object(sum)) => match sum.get("unfalsifiable") {
            Some(CanonicalValue::Int(n)) => *n,
            _ => return Err("eval_report.v1 summary missing integer unfalsifiable".to_owned()),
        },
        _ => return Err("eval_report.v1 missing summary object".to_owned()),
    };

    let serde_val = engram::contract::canonical_to_serde_value(&CanonicalValue::Object(map));
    let pretty_json = serde_json::to_string_pretty(&serde_val)
        .map_err(|err| format!("failed to format verified report: {err}"))?;

    Ok(VerifiedReport {
        project,
        git_sha,
        diff_sha256,
        verdict,
        sabotage_verified,
        unfalsifiable_count,
        report_sha256: expected,
        pretty_json,
    })
}

fn get_str<'a>(map: &'a BTreeMap<String, CanonicalValue>, key: &str) -> Result<&'a str, String> {
    match map.get(key) {
        Some(CanonicalValue::String(s)) => Ok(s.as_str()),
        _ => Err(format!("eval_report.v1 missing string field '{key}'")),
    }
}

/// Serialize matching Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
fn python_canonical_json(val: &CanonicalValue) -> String {
    let mut out = String::new();
    write_py_json(val, &mut out);
    out
}

fn write_py_json(val: &CanonicalValue, out: &mut String) {
    match val {
        CanonicalValue::Null => out.push_str("null"),
        CanonicalValue::Bool(true) => out.push_str("true"),
        CanonicalValue::Bool(false) => out.push_str("false"),
        CanonicalValue::Int(n) => out.push_str(&n.to_string()),
        CanonicalValue::String(s) => write_py_str(s, out),
        CanonicalValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_py_json(item, out);
            }
            out.push(']');
        }
        CanonicalValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_py_str(k, out);
                out.push(':');
                write_py_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_py_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if c.is_ascii() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "unit tests verify subprocess tree termination and bounded pipe draining"
)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[cfg(unix)]
    fn write_exec(dir: &Path, name: &str, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        fs::write(&p, script).expect("write script");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
        p
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_process_group_and_grandchild_holding_stdout() {
        let tmp = TempDir::new().expect("tempdir");
        let pid_file = tmp.path().join("gc.pid");
        let bin = write_exec(
            tmp.path(),
            "slow-tree.sh",
            &format!(
                "#!/bin/sh\nsleep 30 &\necho $! > \"{}\"\nsleep 30\n",
                pid_file.display()
            ),
        );

        let start = Instant::now();
        let err = run_evalkit_bin(
            &bin,
            &[],
            tmp.path(),
            true,
            Duration::from_millis(300),
            Duration::from_millis(200),
        )
        .err()
        .expect("timed-out subprocess must return Err");
        assert!(err.contains("timed out"), "err={err}");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timeout must not hang on grandchild: {:?}",
            start.elapsed()
        );

        assert_pid_exited(&pid_file);
    }

    #[cfg(unix)]
    fn assert_pid_exited(pid_file: &Path) {
        let Some(pid) = fs::read_to_string(pid_file)
            .ok()
            .and_then(|raw| raw.trim().parse::<i32>().ok())
            .and_then(rustix::process::Pid::from_raw)
        else {
            return;
        };
        for _ in 0..20 {
            if rustix::process::test_kill_process(pid).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("grandchild pid {pid:?} survived process-group kill");
    }

    #[cfg(unix)]
    #[test]
    fn detached_grandchild_holding_stdout_still_returns_within_deadline() {
        let tmp = TempDir::new().expect("tempdir");
        let pid_file = tmp.path().join("detached.pid");
        // Spawn a grandchild in a new session (`os.setsid()`) holding stdout open for 3s, while
        // the direct child exits immediately. Pipe drain must still fail closed within grace.
        let bin = write_exec(
            tmp.path(),
            "detached.sh",
            &format!(
                "#!/bin/sh\npython3 -c 'import os, subprocess, sys; p = subprocess.Popen([\"sleep\", \"3\"], start_new_session=True, close_fds=False); open(sys.argv[1], \"w\").write(str(p.pid))' \"{}\"\necho ok\nexit 0\n",
                pid_file.display()
            ),
        );

        let start = Instant::now();
        let err = run_evalkit_bin(
            &bin,
            &[],
            tmp.path(),
            true,
            Duration::from_secs(5),
            Duration::from_millis(200),
        )
        .err()
        .expect("leaked detached stdout FD must fail closed instead of hanging");
        assert!(err.contains("pipe did not close"), "err={err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "detached grandchild must not hang pipe drain: {:?}",
            start.elapsed()
        );

        // Clean up the detached test sleeper so no test background process lingers.
        if let Ok(raw) = fs::read_to_string(&pid_file)
            && let Ok(pid_num) = raw.trim().parse::<i32>()
            && let Some(pid) = rustix::process::Pid::from_raw(pid_num)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
}
