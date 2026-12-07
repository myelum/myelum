//! Compare two CLI runs. Identical bytes are the fast path. Otherwise the exit code, stderr,
//! and JSON must match after `data.observedAt` and `data.asOf` are removed. Non-JSON stdout
//! (help text, parse errors) still has to be byte-identical.

use serde_json::Value;

/// One captured CLI process.
pub struct CliOutput<'a> {
    pub code: Option<i32>,
    pub stdout: &'a str,
    pub stderr: &'a str,
}

/// Asserts `left` and `right` are the same command result.
#[allow(clippy::panic, reason = "assertion helper for alias conformance tests")]
pub fn assert_equivalent(left: CliOutput<'_>, right: CliOutput<'_>, context: &str) {
    if left.code == right.code && left.stdout == right.stdout && left.stderr == right.stderr {
        return;
    }
    assert_eq!(left.code, right.code, "{context}");
    assert_eq!(left.stderr, right.stderr, "{context}");
    match (without_clock(left.stdout), without_clock(right.stdout)) {
        (Ok(left_json), Ok(right_json)) => {
            assert_eq!(
                left_json, right_json,
                "{context}\nleft stdout: {}\nright stdout: {}",
                left.stdout, right.stdout
            );
        }
        _ => assert_eq!(
            left.stdout, right.stdout,
            "{context}\nleft stderr: {}\nright stderr: {}",
            left.stderr, right.stderr
        ),
    }
}

/// JSON without wall-clock stamps. `observedAt` and `asOf` are removed at every object,
/// including `data` (as in `conformance_readonly_data::ledger_data`) and nested
/// `liveClaim.observedAt`.
fn without_clock(stdout: &str) -> Result<Value, serde_json::Error> {
    let mut value: Value = serde_json::from_str(stdout.trim())?;
    strip_clock(&mut value);
    Ok(value)
}

fn strip_clock(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("observedAt");
            map.remove("asOf");
            for child in map.values_mut() {
                strip_clock(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_clock(item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}
