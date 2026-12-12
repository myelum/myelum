//! Pure deterministic path-to-gate recipes for D923 `engram impact --blast`.
//!
//! Zero SQL, filesystem, git subprocess, harness names, or system clock access.

use crate::contract::{ImpactGate, ImpactGateSeverity, ImpactLineBudget, LineBudgetStatus};
pub use crate::core::impact_lines::{
    HARD_LINE_LIMIT, SOFT_LINE_LIMIT, SPLIT_THRESHOLD, compute_line_budget,
};

/// Pure input signals for deterministic path-to-gate recipe calculation.
#[derive(Debug, Clone, Copy)]
pub struct GateContext<'a> {
    pub path: &'a str,
    pub ecosystem: Option<&'a str>,
    pub commands: &'a [String],
    pub line_budget: Option<&'a ImpactLineBudget>,
    pub has_no_egress_sentinel: bool,
    pub wincheck_script: Option<&'a str>,
}

/// Computes deterministic pre-flight verification gates purely from path, ecosystem, line budget,
/// and repo sentinel flags.
#[must_use]
pub fn compute_gates(ctx: &GateContext<'_>) -> Vec<ImpactGate> {
    let mut gates = Vec::new();
    let lower = ctx.path.to_ascii_lowercase();

    push_line_budget_gate(&mut gates, ctx.line_budget);

    for cmd in ctx.commands {
        gates.push(req_gate("tests", "Run targeted package/file tests", cmd));
    }

    let is_rust = ctx.ecosystem == Some("cargo")
        || lower.ends_with(".rs")
        || lower.ends_with("cargo.toml")
        || lower.ends_with("cargo.lock");
    if is_rust {
        push_rust_gates(&mut gates);
    } else if lower.ends_with("deny.toml") {
        gates.push(cargo_deny_gate());
    }

    if is_windows_platform_path(&lower) {
        let cmd = ctx.wincheck_script.unwrap_or("wincheck.sh");
        gates.push(req_gate(
            "wincheck",
            "Windows/platform-specific path modified; run Windows verification gate",
            cmd,
        ));
    }

    if is_github_workflow_path(&lower) {
        gates.push(req_gate(
            "workflow-40-sha",
            "GitHub workflow/action modified; verify all external uses: are pinned to 40-char SHAs",
            "rg -n 'uses:' .github/workflows/",
        ));
    }

    if ctx.has_no_egress_sentinel {
        gates.push(req_gate(
            "no-egress",
            ".engram/no-egress or .myelum/no-egress sentinel present; enforce zero outbound HTTP/LLM/telemetry",
            "DECIDE_OFFLINE=1",
        ));
    }

    if !is_rust
        && (ctx.ecosystem == Some("python") || lower.ends_with(".py"))
        && ctx.commands.is_empty()
    {
        gates.push(req_gate(
            "python-test",
            "Run Python unit tests",
            "python3 -m unittest",
        ));
    }

    if lower.ends_with(".sh") && is_safe_shell_operand(ctx.path) {
        gates.push(req_gate(
            "shell-syntax",
            "Check POSIX/bash script syntax",
            &format!("bash -n {}", ctx.path),
        ));
    }

    gates
}

fn push_line_budget_gate(gates: &mut Vec<ImpactGate>, line_budget: Option<&ImpactLineBudget>) {
    let Some(budget) = line_budget else {
        return;
    };
    match budget.status {
        LineBudgetStatus::SplitRequired => gates.push(ImpactGate {
            id: "file-size-split".to_owned(),
            severity: ImpactGateSeverity::Blocker,
            reason: format!(
                "SPLIT_REQUIRED: {} product lines ({} total) >= {} threshold (hard cap {})",
                budget.product_lines, budget.total_lines, SPLIT_THRESHOLD, HARD_LINE_LIMIT
            ),
            command: None,
        }),
        LineBudgetStatus::Watch => gates.push(ImpactGate {
            id: "file-size-watch".to_owned(),
            severity: ImpactGateSeverity::Warning,
            reason: format!(
                "WATCH: {} product lines ({} total) >= {} soft limit ({} headroom to {})",
                budget.product_lines,
                budget.total_lines,
                SOFT_LINE_LIMIT,
                budget.headroom_to_hard,
                HARD_LINE_LIMIT
            ),
            command: None,
        }),
        LineBudgetStatus::Ok => {}
    }
}

fn req_gate(id: &str, reason: &str, command: &str) -> ImpactGate {
    ImpactGate {
        id: id.to_owned(),
        severity: ImpactGateSeverity::Required,
        reason: reason.to_owned(),
        command: Some(command.to_owned()),
    }
}

fn push_rust_gates(gates: &mut Vec<ImpactGate>) {
    gates.push(req_gate(
        "cargo-fmt",
        "Check Rust formatting",
        "cargo fmt --all -- --check",
    ));
    gates.push(req_gate(
        "cargo-clippy",
        "Lint all Rust targets with warnings denied",
        "cargo clippy --all-targets -- -D warnings",
    ));
    gates.push(req_gate(
        "cargo-nextest",
        "Run full Rust test suite",
        "cargo nextest run",
    ));
    gates.push(cargo_deny_gate());
}

fn cargo_deny_gate() -> ImpactGate {
    req_gate(
        "cargo-deny",
        "Verify dependency advisories, licenses, and bans",
        "cargo deny check",
    )
}

fn is_windows_platform_path(lower: &str) -> bool {
    if myelum_core::cfg_platform::infer_path_platform(lower) == Some("windows") {
        return true;
    }
    lower.contains("windows")
        || lower.contains("win32")
        || lower.contains("wincheck")
        || lower.contains("ntfs")
        || lower.contains("/win_")
        || lower.starts_with("win_")
        || lower.contains("_win.")
        || lower.contains("os_compat")
        || lower
            .split('/')
            .any(|seg| seg == "win" || seg == "platform" || seg == "wsl")
}

fn is_github_workflow_path(lower: &str) -> bool {
    (lower.starts_with(".github/workflows/")
        && (lower.ends_with(".yml") || lower.ends_with(".yaml")))
        || lower.starts_with(".github/actions/")
}

fn is_safe_shell_operand(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('-')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_platform_path_detects_win_dir_and_win_rs() {
        for p in [
            "crates/navo-shell/src/shell_menu/win/mod.rs",
            "src/win.rs",
            "src/win_helpers.rs",
            "src/menu_win.rs",
            "win/bridge.rs",
        ] {
            let gates = compute_gates(&GateContext {
                path: p,
                ecosystem: Some("cargo"),
                commands: &[],
                line_budget: None,
                has_no_egress_sentinel: false,
                wincheck_script: Some("./wincheck.sh"),
            });
            assert!(
                gates.iter().any(|g| g.id == "wincheck"),
                "expected wincheck gate for {p}: {gates:?}"
            );
        }
        let portable = compute_gates(&GateContext {
            path: "crates/navo-core/src/window_state.rs",
            ecosystem: Some("cargo"),
            commands: &[],
            line_budget: None,
            has_no_egress_sentinel: false,
            wincheck_script: Some("./wincheck.sh"),
        });
        assert!(
            !portable.iter().any(|g| g.id == "wincheck"),
            "window_state.rs must not false-trigger wincheck: {portable:?}"
        );
    }
}
