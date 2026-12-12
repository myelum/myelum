//! Severity-aware evaluation for `myelum guard antibodies`.
//!
//! Distinguishes repository-wide HEAD audits (`--root`) from newly introduced diff changes
//! (`--stdin`) and explicit `--strict` enforcement so clean external repositories are never
//! falsely blocked by pre-existing hygiene findings while newly introduced security regressions
//! (including unpinned GitHub Actions) remain strictly blocking.

use myelum_core::FindingSeverity;
use serde::Serialize;

use crate::guard_antibodies::AntibodyHit;

/// Scanning scope for deterministic antibody severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// Repository-wide HEAD audit (`myelum guard antibodies --root <PATH>`).
    RepoRoot,
    /// Newly introduced unified diff (`myelum guard antibodies --stdin`).
    Diff,
}

/// One antibody hit enriched with its resolved [`FindingSeverity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoredAntibodyHit {
    pub rule: &'static str,
    pub path: String,
    pub line: usize,
    pub severity: FindingSeverity,
    pub detail: &'static str,
}

/// Aggregated severity evaluation emitted by `myelum guard antibodies`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntibodyEvaluation {
    pub blocked: bool,
    pub blocker_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub hits: Vec<ScoredAntibodyHit>,
}

/// Classifies one built-in antibody rule given scan scope and `--strict` mode.
///
/// - High-confidence universal security defects are always `Blocker`.
/// - Introduced security/boundary regressions (`gha_unpinned_action`, `wildcard_bind`,
///   `sqlite_attach_database`, `sqlite_unsafe_pragma`) are `Blocker` on new diffs (`--stdin`)
///   and advisory `Warning` on pre-existing repo-wide HEAD audits (`--root`).
/// - Newly introduced `forbid_unsafe` in a diff is `Error` (blocking, asking confirmation in
///   non-strict hooks) and `Warning` on pre-existing repo-wide HEAD audits.
/// - House-style / project-policy rules (`store_unwrap`, `ureq_firewall_breach`, etc.) are
///   advisory `Warning` by default and promoted to `Blocker` under `--strict`.
#[must_use]
pub fn classify_rule_severity(rule: &str, mode: ScanMode, strict: bool) -> FindingSeverity {
    let base = match rule {
        "hardcoded_secret"
        | "curl_pipe_shell"
        | "no_egress_bypass"
        | "frozen_migration_edit"
        | "removed_cli_adapter"
        | "tls_verify_disabled"
        | "sql_format_injection"
        | "symlink_follow_escape"
        | "shell_command_injection" => FindingSeverity::Blocker,

        "gha_unpinned_action"
        | "wildcard_bind"
        | "sqlite_attach_database"
        | "sqlite_unsafe_pragma" => match mode {
            ScanMode::Diff => FindingSeverity::Blocker,
            ScanMode::RepoRoot => FindingSeverity::Warning,
        },

        "forbid_unsafe" => match mode {
            ScanMode::Diff => FindingSeverity::Error,
            ScanMode::RepoRoot => FindingSeverity::Warning,
        },

        "store_unwrap"
        | "git_env_leak"
        | "unconfined_fs_read"
        | "unbounded_read_to_end"
        | "ureq_firewall_breach"
        | "core_purity_breach" => FindingSeverity::Warning,

        _ => FindingSeverity::Warning,
    };

    if strict && matches!(base, FindingSeverity::Warning | FindingSeverity::Error) {
        FindingSeverity::Blocker
    } else {
        base
    }
}

/// Evaluates raw antibody hits into severity-scored findings and structured blocking counts.
#[must_use]
pub fn evaluate_hits(hits: &[AntibodyHit], mode: ScanMode, strict: bool) -> AntibodyEvaluation {
    let mut blocker_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
    let mut scored = Vec::with_capacity(hits.len());

    for hit in hits {
        let severity = classify_rule_severity(hit.rule, mode, strict);
        match severity {
            FindingSeverity::Blocker | FindingSeverity::Error => blocker_count += 1,
            FindingSeverity::Warning => warning_count += 1,
            FindingSeverity::Info => info_count += 1,
        }
        scored.push(ScoredAntibodyHit {
            rule: hit.rule,
            path: hit.path.clone(),
            line: hit.line,
            severity,
            detail: hit.detail,
        });
    }

    AntibodyEvaluation {
        blocked: blocker_count > 0,
        blocker_count,
        warning_count,
        info_count,
        hits: scored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(rule: &'static str, path: &str, line: usize) -> AntibodyHit {
        AntibodyHit {
            rule,
            path: path.to_owned(),
            line,
            detail: "test detail",
        }
    }

    #[test]
    fn gha_unpinned_action_is_warning_on_repo_root_and_blocker_on_diff() {
        let repo_hits: Vec<AntibodyHit> = (1..=17)
            .map(|line| hit("gha_unpinned_action", ".github/workflows/ci.yml", line))
            .collect();

        let root_eval = evaluate_hits(&repo_hits, ScanMode::RepoRoot, false);
        assert!(!root_eval.blocked);
        assert_eq!(root_eval.blocker_count, 0);
        assert_eq!(root_eval.warning_count, 17);
        assert_eq!(root_eval.info_count, 0);
        assert!(
            root_eval
                .hits
                .iter()
                .all(|h| h.severity == FindingSeverity::Warning)
        );

        let root_strict = evaluate_hits(&repo_hits, ScanMode::RepoRoot, true);
        assert!(root_strict.blocked);
        assert_eq!(root_strict.blocker_count, 17);
        assert_eq!(root_strict.warning_count, 0);

        let diff_eval = evaluate_hits(&repo_hits[..1], ScanMode::Diff, false);
        assert!(diff_eval.blocked);
        assert_eq!(diff_eval.blocker_count, 1);
        assert_eq!(diff_eval.warning_count, 0);
        assert_eq!(diff_eval.hits[0].severity, FindingSeverity::Blocker);
    }

    #[test]
    fn universal_security_rules_always_block_in_both_modes() {
        for rule in [
            "hardcoded_secret",
            "curl_pipe_shell",
            "no_egress_bypass",
            "frozen_migration_edit",
            "removed_cli_adapter",
            "tls_verify_disabled",
            "sql_format_injection",
            "symlink_follow_escape",
            "shell_command_injection",
        ] {
            assert_eq!(
                classify_rule_severity(rule, ScanMode::RepoRoot, false),
                FindingSeverity::Blocker,
                "rule {rule} must block on RepoRoot"
            );
            assert_eq!(
                classify_rule_severity(rule, ScanMode::Diff, false),
                FindingSeverity::Blocker,
                "rule {rule} must block on Diff"
            );
        }
    }

    #[test]
    fn house_style_rules_warn_by_default_and_block_under_strict() {
        let style_hits = vec![
            hit("store_unwrap", "src/lib.rs", 10),
            hit("ureq_firewall_breach", "Cargo.toml", 4),
            hit("git_env_leak", "src/git.rs", 22),
            hit("unconfined_fs_read", "src/fs.rs", 31),
            hit("unbounded_read_to_end", "src/io.rs", 45),
            hit("core_purity_breach", "src/core/x.rs", 8),
        ];

        for mode in [ScanMode::RepoRoot, ScanMode::Diff] {
            let advisory = evaluate_hits(&style_hits, mode, false);
            assert!(!advisory.blocked);
            assert_eq!(advisory.blocker_count, 0);
            assert_eq!(advisory.warning_count, style_hits.len());

            let strict = evaluate_hits(&style_hits, mode, true);
            assert!(strict.blocked);
            assert_eq!(strict.blocker_count, style_hits.len());
            assert_eq!(strict.warning_count, 0);
        }
    }

    #[test]
    fn forbid_unsafe_warns_on_repo_head_errors_on_diff_and_blocks_under_strict() {
        assert_eq!(
            classify_rule_severity("forbid_unsafe", ScanMode::RepoRoot, false),
            FindingSeverity::Warning
        );
        assert_eq!(
            classify_rule_severity("forbid_unsafe", ScanMode::Diff, false),
            FindingSeverity::Error
        );
        assert_eq!(
            classify_rule_severity("forbid_unsafe", ScanMode::Diff, true),
            FindingSeverity::Blocker
        );

        let mixed = vec![
            hit("store_unwrap", "src/a.rs", 5),
            hit("gha_unpinned_action", ".github/workflows/ci.yml", 12),
        ];
        let diff_mixed = evaluate_hits(&mixed, ScanMode::Diff, false);
        assert!(diff_mixed.blocked);
        assert_eq!(diff_mixed.blocker_count, 1);
        assert_eq!(diff_mixed.warning_count, 1);
    }
}
