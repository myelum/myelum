//! Check-command output parser for live `guard-loop` failure counts and signatures.

use serde_json::Value;

const MAX_ERR_SIG: usize = 200;

/// Extracts `(failure_count, error_signature)` from an Antigravity `PostToolUse` check payload.
/// Returns `None` when the check command succeeded cleanly.
pub(super) fn extract_check_failure(payload: &Value, err: &str) -> Option<(u32, String)> {
    let (mut text, mut nonzero_exit) = (String::new(), false);
    for key in ["output", "result", "response"] {
        if let Some(val) = payload.get(key) {
            push_text_field(val, &mut text, &mut nonzero_exit);
        }
    }
    if !err.trim().is_empty() && !text.contains(err) {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(err);
    }

    let (mut summary_sum, mut compile_errs) = (0u32, 0u32);
    for line in text.lines().map(str::trim) {
        if let Some(n) = num_adjacent(line, " failed", true) {
            summary_sum = summary_sum.saturating_add(n);
        } else if line.starts_with("FAILED (") {
            let f = num_adjacent(line, "failures=", false).unwrap_or(0);
            let e = num_adjacent(line, "errors=", false).unwrap_or(0);
            summary_sum = summary_sum.saturating_add(f.saturating_add(e));
        }
        if line.contains("error[E") || line.starts_with("error: ") {
            compile_errs = compile_errs.saturating_add(1);
        }
    }

    let parsed = if summary_sum > 0 {
        summary_sum
    } else {
        compile_errs
    };
    let failed = parsed > 0
        || nonzero_exit
        || !err.trim().is_empty()
        || text.contains("test result: FAILED")
        || text.lines().any(|l| l.trim_start().starts_with("FAILED"));
    if !failed {
        return None;
    }

    let chosen = text
        .lines()
        .map(str::trim)
        .find(|t| {
            t.contains("error[E")
                || t.starts_with("error:")
                || t.contains("FAILED")
                || t.contains("panicked at")
                || t.contains("AssertionError")
        })
        .or_else(|| text.lines().map(str::trim).find(|t| !t.is_empty()))
        .unwrap_or("");
    let sig: String = chosen
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_ERR_SIG)
        .collect();
    Some((parsed.max(1), sig))
}

fn push_text_field(val: &Value, out: &mut String, nonzero_exit: &mut bool) {
    match val {
        Value::String(s) if !s.trim().is_empty() && !out.contains(s.as_str()) => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Object(map) => {
            *nonzero_exit |= ["exitCode", "exit_code", "returncode", "status"]
                .iter()
                .any(|k| map.get(*k).and_then(Value::as_i64).is_some_and(|c| c != 0));
            for k in ["error", "stderr", "output", "stdout", "message"] {
                if let Some(sub) = map.get(k) {
                    push_text_field(sub, out, nonzero_exit);
                }
            }
        }
        _ => {}
    }
}

fn num_adjacent(line: &str, needle: &str, before: bool) -> Option<u32> {
    let pos = line.find(needle)?;
    if before {
        let rev: String = line[..pos]
            .trim_end()
            .chars()
            .rev()
            .take_while(char::is_ascii_digit)
            .collect();
        rev.chars().rev().collect::<String>().parse::<u32>().ok()
    } else {
        line[pos + needle.len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    }
}
