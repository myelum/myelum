//! Antigravity `run_command` stdout-truncation guard for CLI `gather` and `gather --outline`.
//!
//! `run_command` truncates stdout above ~9,898 bytes, silently hiding middle lines while
//! `gather` would otherwise exit 0 and record receipts for unseen ranges. Failing closed
//! above `AG_RUN_COMMAND_MAX_BYTES` (when no explicit budget flag is supplied) prevents
//! receipt poisoning without affecting MCP callers or explicit `--budget` overrides.

use std::env;
use std::ffi::OsString;

pub(crate) const AG_RUN_COMMAND_MAX_BYTES: usize = 9_200;

/// Returns true when the implicit Antigravity `run_command` stdout cap applies.
pub(crate) fn ag_cap_active(explicit_budget: bool) -> bool {
    !explicit_budget
        && env::var_os("ANTIGRAVITY_CONVERSATION_ID").is_some_and(|val| !val.is_empty())
}

/// Scans `args` before `--` for any explicit budget flag (`--flag` or `--flag=...`),
/// skipping values of `value_flags` so flag values are never mistaken for flags.
pub(crate) fn has_explicit_budget_flag(
    args: &[OsString],
    budget_flags: &[&str],
    value_flags: &[&str],
) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            i += 1;
            continue;
        };
        if tok == "--" {
            return false;
        }
        if budget_flags.contains(&tok) {
            return true;
        }
        if let Some((flag, _)) = tok.split_once('=')
            && budget_flags.contains(&flag)
        {
            return true;
        }
        i += if value_flags.contains(&tok) { 2 } else { 1 };
    }
    false
}

/// Rejects oversized CLI `gather` slice output before printing or saving receipts.
pub(crate) fn check_ag_slice_cap(text: &str, explicit_budget: bool) -> Result<(), String> {
    if ag_cap_active(explicit_budget) && text.len() > AG_RUN_COMMAND_MAX_BYTES {
        return Err(format!(
            "output is {} bytes (> {}B run_command limit); split into PATH:sym or <=~180 lines per call (or pass explicit --budget)",
            text.len(),
            AG_RUN_COMMAND_MAX_BYTES
        ));
    }
    Ok(())
}

/// Rejects oversized CLI `gather --outline` output before printing.
pub(crate) fn check_ag_outline_cap(text: &str, explicit_budget: bool) -> Result<(), String> {
    if ag_cap_active(explicit_budget) && text.len() > AG_RUN_COMMAND_MAX_BYTES {
        return Err(format!(
            "outline output is {} bytes (> {}B run_command limit); query fewer files per call or pass --budget-bytes",
            text.len(),
            AG_RUN_COMMAND_MAX_BYTES
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn explicit_budget_flag_respects_values_and_double_dash() {
        let bf = ["--budget"];
        let vf = ["--session", "--context", "--tokenizer"];
        assert!(has_explicit_budget_flag(
            &os(&["a.rs:1-2", "--budget", "8000"]),
            &bf,
            &vf
        ));
        assert!(has_explicit_budget_flag(
            &os(&["--budget=4096", "a.rs:1-2"]),
            &bf,
            &vf
        ));
        assert!(!has_explicit_budget_flag(
            &os(&["--session", "--budget", "a.rs:1-2"]),
            &bf,
            &vf
        ));
        assert!(!has_explicit_budget_flag(
            &os(&["--", "--budget", "8000"]),
            &bf,
            &vf
        ));
    }

    #[test]
    fn cap_error_reports_size_and_split_hint() {
        let big = "a".repeat(AG_RUN_COMMAND_MAX_BYTES + 1);
        let msg = check_ag_slice_cap(&big, false);
        if env::var_os("ANTIGRAVITY_CONVERSATION_ID").is_some_and(|v| !v.is_empty()) {
            let err = msg.err().unwrap_or_default();
            assert!(err.contains("9201 bytes"), "{err}");
            assert!(err.contains("<=~180 lines"), "{err}");
            assert!(check_ag_slice_cap(&big, true).is_ok());
        } else {
            assert!(msg.is_ok());
        }
    }
}
