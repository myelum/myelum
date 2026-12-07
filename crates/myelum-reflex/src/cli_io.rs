//! File/stdin input readers and bounded-timeout subprocess runners for the `decide` CLI.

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
const DEFAULT_TEXT_ARG_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Stream UTF-8 text from `reader` with a hard byte cap, rejecting overflow before full buffering.
pub fn read_bounded_reader<R: io::Read>(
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

/// Stream UTF-8 text from a file path with a hard byte cap.
pub fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!("{label} file not found: {}", path.display()));
    }
    let file = fs::File::open(path)
        .map_err(|err| format!("failed to open {label} {}: {err}", path.display()))?;
    read_bounded_reader(file, max_bytes, label)
}

/// Resolve inline text, `@path` file contents, or `-` stdin with an explicit byte cap.
pub fn read_text_arg_bounded(
    value: Option<&str>,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let Some(raw) = value else {
        return Ok(String::new());
    };
    if raw == "-" {
        return read_bounded_reader(io::stdin().lock(), max_bytes, label);
    }
    if let Some(file_spec) = raw.strip_prefix('@')
        && !file_spec.is_empty()
    {
        let path = expand_tilde(file_spec);
        return read_bounded_file(&path, max_bytes, label);
    }
    if raw.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum input limit of {max_bytes} bytes"
        ));
    }
    Ok(raw.to_owned())
}

/// Resolve inline text, `@path` file contents, or `-` stdin.
pub fn read_text_arg(value: Option<&str>) -> Result<String, String> {
    read_text_arg_bounded(value, DEFAULT_TEXT_ARG_MAX_BYTES, "input")
}

/// Load an Engram boot packet from `--boot-json` (path or `-`) or `engram --read-only boot`.
pub fn load_boot_packet(
    root: Option<&str>,
    boot_json: Option<&str>,
    max_tokens: usize,
) -> Result<Value, String> {
    let raw = if let Some(boot_spec) = boot_json {
        if boot_spec == "-" {
            read_text_arg(Some("-"))?
        } else {
            let path = expand_tilde(boot_spec);
            fs::read_to_string(&path)
                .map_err(|err| format!("failed to read boot JSON {}: {err}", path.display()))?
        }
    } else if let Some(root_spec) = root {
        let root_path = expand_tilde(root_spec);
        let root_str = root_path.to_string_lossy().into_owned();
        let max_tok_str = max_tokens.to_string();
        run_subprocess(
            "engram",
            &[
                "--root",
                &root_str,
                "--read-only",
                "boot",
                "--max-tokens",
                &max_tok_str,
            ],
            "engram boot",
        )?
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

/// Load diff text from `--input` or `git -C <repo> diff <base>`.
pub fn load_diff_input(
    input: Option<&str>,
    repo: Option<&str>,
    base: &str,
) -> Result<String, String> {
    if let Some(raw_input) = input {
        return read_text_arg(Some(raw_input));
    }
    let Some(repo_spec) = repo else {
        return Err("review-risk requires --input or --repo".to_owned());
    };
    let trimmed_base = base.trim();
    if trimmed_base.is_empty()
        || base.starts_with('-')
        || trimmed_base.starts_with('-')
        || trimmed_base.chars().any(char::is_control)
    {
        return Err(
            "invalid --base ref: must be a non-empty git revision not starting with '-'".to_owned(),
        );
    }
    let repo_path = expand_tilde(repo_spec);
    let repo_str = repo_path.to_string_lossy().into_owned();
    let diff = run_subprocess(
        "git",
        &["-C", &repo_str, "diff", trimmed_base, "--"],
        "git diff",
    )?;
    if diff.trim().is_empty() {
        return Err(format!(
            "no diff found in {} against {trimmed_base}",
            repo_path.display()
        ));
    }
    Ok(diff)
}

/// Format a JSON value as either compact or pretty-printed output.
pub fn format_json(value: &Value, compact: bool) -> String {
    if compact {
        serde_json::to_string(value).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    } else {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    }
}

fn run_subprocess(program: &str, args: &[&str], label: &str) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                format!("{label} binary not found: {program}")
            } else {
                format!("{label} failed to spawn: {err}")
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
                    return Err(format!(
                        "{label} timed out after {}s",
                        SUBPROCESS_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(SUBPROCESS_POLL_INTERVAL);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} wait error: {err}"));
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
        return Err(format!("{label} failed (exit {code}): {snippet}"));
    }
    Ok(stdout)
}

fn read_pipe<R: io::Read>(pipe: Option<R>) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Parse `id=value` CLI specifications.
pub fn parse_kv_flag(spec: &str, flag_name: &str) -> Result<(String, String), String> {
    let Some((raw_id, raw_rest)) = spec.split_once('=') else {
        return Err(format!("{flag_name} expects 'id=question', got {spec:?}"));
    };
    let qid = raw_id.trim();
    let rest = raw_rest.trim();
    if qid.is_empty() || rest.is_empty() {
        return Err(format!(
            "{flag_name} expects non-empty 'id=question', got {spec:?}"
        ));
    }
    Ok((qid.to_owned(), rest.to_owned()))
}

/// Parse `id=item1,item2:question` for `--choice` and `--score`.
pub fn parse_list_question(
    spec: &str,
    flag_name: &str,
) -> Result<(String, Vec<String>, String), String> {
    let (qid, rest) = parse_kv_flag(spec, flag_name)?;
    let Some((raw_items, raw_prompt)) = rest.split_once(':') else {
        return Err(format!(
            "{flag_name} expects 'id=a,b:question', got {spec:?}"
        ));
    };
    let items: Vec<String> = raw_items
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    let prompt = raw_prompt.trim();
    if items.len() < 2 || prompt.is_empty() {
        return Err(format!(
            "{flag_name} requires at least 2 items and a question, got {spec:?}"
        ));
    }
    Ok((qid, items, prompt.to_owned()))
}

/// Assemble validated `ask` questions from `--questions-json`, `--noul`, `--choice`, and `--score`.
pub fn build_ask_questions(
    questions_json: Option<&str>,
    noul: &[String],
    choice: &[String],
    score: &[String],
) -> Result<std::collections::BTreeMap<String, crate::Question>, String> {
    let mut questions = std::collections::BTreeMap::new();
    if let Some(raw_spec) = questions_json {
        let raw_json = read_text_arg(Some(raw_spec))?;
        let parsed: std::collections::BTreeMap<String, crate::Question> =
            serde_json::from_str(&raw_json)
                .map_err(|err| format!("invalid --questions-json: {err}"))?;
        questions.extend(parsed);
    }
    for spec in noul {
        let (qid, prompt) = parse_kv_flag(spec, "--noul")?;
        questions.insert(qid, crate::Question::noul(prompt));
    }
    for spec in choice {
        let (qid, options, prompt) = parse_list_question(spec, "--choice")?;
        questions.insert(qid, crate::Question::choice_options(prompt, options));
    }
    for spec in score {
        let (qid, levels, prompt) = parse_list_question(spec, "--score")?;
        questions.insert(qid, crate::Question::score(prompt, levels));
    }
    if questions.is_empty() {
        return Err(
            "at least one question is required (--noul, --choice, --score, or --questions-json)"
                .to_owned(),
        );
    }
    Ok(questions)
}
