//! Boot packet loading, JSON formatting, and bounded-timeout subprocess runner for `decide`.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::secret::expand_tilde;

const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);
const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_SUBPROCESS_ERR_CHARS: usize = 300;
const MAX_BOOT_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Callback allowing host binaries (like `myelum`) to load a memory boot packet in-process
/// instead of spawning a subprocess.
pub type BootLoader<'a> = dyn Fn(&Path, usize) -> Result<String, String> + 'a;

/// Load an Engram boot packet, preferring `boot_loader` for in-process `--root` reads.
pub fn load_boot_packet_with_loader(
    root: Option<&str>,
    boot_json: Option<&str>,
    max_tokens: usize,
    boot_loader: Option<&BootLoader<'_>>,
) -> Result<Value, String> {
    let raw = if let Some(boot_spec) = boot_json {
        if boot_spec == "-" {
            read_bounded_reader(io::stdin().lock(), MAX_BOOT_JSON_BYTES, "boot JSON")?
        } else {
            let path = expand_tilde(boot_spec);
            read_bounded_file(&path, MAX_BOOT_JSON_BYTES, "boot JSON")?
        }
    } else if let Some(root_spec) = root {
        let root_path = expand_tilde(root_spec);
        if let Some(loader) = boot_loader {
            let loaded = loader(&root_path, max_tokens)?;
            if loaded.len() > MAX_BOOT_JSON_BYTES {
                return Err(format!(
                    "boot JSON exceeds maximum input limit of {MAX_BOOT_JSON_BYTES} bytes"
                ));
            }
            loaded
        } else {
            let root_str = root_path.to_string_lossy().into_owned();
            let max_tok_str = max_tokens.to_string();
            run_memory_boot(&root_str, &max_tok_str)?
        }
    } else {
        return Err("rerank-engram requires --root or --boot-json".to_owned());
    };

    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse engram boot JSON: {err}"))?;
    if !parsed.is_object() {
        return Err("engram boot JSON must be an object".to_owned());
    }
    Ok(parsed)
}

/// Format a JSON value as either compact or pretty-printed output.
pub fn format_json(value: &Value, compact: bool) -> String {
    if compact {
        serde_json::to_string(value).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    } else {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    }
}

fn read_bounded_reader<R: io::Read>(
    reader: R,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read {label}: {err}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum input limit of {max_bytes} bytes"
        ));
    }
    String::from_utf8(buf).map_err(|err| format!("{label} is not valid UTF-8: {err}"))
}

fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!("{label} file not found: {}", path.display()));
    }
    let file = fs::File::open(path)
        .map_err(|err| format!("failed to open {label} {}: {err}", path.display()))?;
    read_bounded_reader(file, max_bytes, label)
}

enum SubprocessErr {
    NotFound(String),
    Other(String),
}

fn is_unified_myelum_exe(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| {
            s.strip_suffix(".exe")
                .or_else(|| s.strip_suffix(".EXE"))
                .unwrap_or(s)
        })
        .is_some_and(|stem| {
            stem.eq_ignore_ascii_case("myelum") || stem.eq_ignore_ascii_case("myelum-offline")
        })
}

fn run_memory_boot(root_str: &str, max_tok_str: &str) -> Result<String, String> {
    let mem_args = [
        "memory",
        "--root",
        root_str,
        "--read-only",
        "boot",
        "--max-tokens",
        max_tok_str,
    ];
    let legacy_args = [
        "--root",
        root_str,
        "--read-only",
        "boot",
        "--max-tokens",
        max_tok_str,
    ];

    if let Ok(exe) = std::env::current_exe()
        && is_unified_myelum_exe(&exe)
    {
        return Err(
            "refusing to self-fork myelum for memory boot; host must supply an in-process BootLoader"
                .to_owned(),
        );
    }

    match run_subprocess(OsStr::new("myelum"), &mem_args, "myelum memory boot") {
        Ok(out) => Ok(out),
        Err(SubprocessErr::NotFound(_)) => {
            run_subprocess(OsStr::new("engram"), &legacy_args, "engram boot")
                .map_err(|err| err.into_message())
        }
        Err(SubprocessErr::Other(err)) => Err(err),
    }
}

impl SubprocessErr {
    fn into_message(self) -> String {
        match self {
            Self::NotFound(msg) | Self::Other(msg) => msg,
        }
    }
}

fn run_subprocess(program: &OsStr, args: &[&str], label: &str) -> Result<String, SubprocessErr> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                SubprocessErr::NotFound(format!(
                    "{label} binary not found: {}",
                    Path::new(program).display()
                ))
            } else {
                SubprocessErr::Other(format!("{label} failed to spawn: {err}"))
            }
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || read_pipe(stdout_pipe));
    let stderr_handle = thread::spawn(move || read_pipe(stderr_pipe));

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= SUBPROCESS_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SubprocessErr::Other(format!(
                        "{label} timed out after {}s",
                        SUBPROCESS_TIMEOUT.as_secs()
                    )));
                }
                thread::sleep(SUBPROCESS_POLL_INTERVAL);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SubprocessErr::Other(format!("{label} wait error: {err}")));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let raw_detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        let snippet: String = raw_detail.chars().take(MAX_SUBPROCESS_ERR_CHARS).collect();
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_owned());
        return Err(SubprocessErr::Other(format!(
            "{label} failed (exit {code}): {snippet}"
        )));
    }
    Ok(stdout)
}

pub(crate) fn collect_rerank_paths(
    root: Option<&str>,
    boot_json: Option<&str>,
) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Some(r) = root {
        paths.push(expand_tilde(r));
    }
    if let Some(b) = boot_json
        && b != "-"
    {
        paths.push(expand_tilde(b));
    }
    paths
}

fn read_pipe<R: io::Read>(pipe: Option<R>) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn load_boot_packet_uses_in_process_loader_and_enforces_cap() {
        let called = Cell::new(false);
        let expected_json = r#"{"v":1,"ok":true,"data":{"hot":[]},"truncated":false}"#;
        let loader = |root: &Path, max_tokens: usize| -> Result<String, String> {
            called.set(true);
            assert!(root.is_absolute() || root == Path::new("repo"));
            assert_eq!(max_tokens, 2048);
            Ok(expected_json.to_owned())
        };
        let parsed = load_boot_packet_with_loader(Some("repo"), None, 2048, Some(&loader))
            .expect("in-process boot packet");
        assert!(called.get(), "BootLoader must be called in-process");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["hot"], serde_json::json!([]));

        let huge_loader = |_root: &Path, _max: usize| -> Result<String, String> {
            Ok(" ".repeat(MAX_BOOT_JSON_BYTES + 1))
        };
        let err = load_boot_packet_with_loader(Some("repo"), None, 2048, Some(&huge_loader))
            .expect_err("oversized boot JSON must fail closed");
        assert!(err.contains("maximum input limit"), "err={err}");

        let fail_loader = |_root: &Path, _max: usize| -> Result<String, String> {
            Err("myelum memory boot failed (exit 3): boom".to_owned())
        };
        let err2 = load_boot_packet_with_loader(Some("repo"), None, 2048, Some(&fail_loader))
            .expect_err("loader error must propagate");
        assert!(err2.contains("boom"), "err={err2}");
    }
}
