//! Safe `evalkit` subprocess execution and cryptographic `eval_report.v1` SHA-256 verification.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use engram::contract::{CanonicalValue, parse_strict_json};

const MAX_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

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
    let mut cmd = Command::new(&bin);
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture evalkit stdout".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture evalkit stderr".to_owned())?;

    let out_h = thread::spawn(move || read_bounded_bytes(stdout_pipe, MAX_OUTPUT_BYTES));
    let err_h = thread::spawn(move || read_bounded_bytes(stderr_pipe, MAX_OUTPUT_BYTES));

    let deadline = Instant::now() + DEFAULT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err("evalkit timed out after 120s".to_owned());
            }
            Err(err) => {
                let _ = child.kill();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err(format!("failed waiting on evalkit: {err}"));
            }
        }
    };

    let stdout = out_h
        .join()
        .map_err(|_| "evalkit stdout reader panicked".to_owned())??;
    let stderr_bytes = err_h
        .join()
        .map_err(|_| "evalkit stderr reader panicked".to_owned())??;
    Ok(EvalkitOutput {
        exit_code: status.code(),
        stdout,
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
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
