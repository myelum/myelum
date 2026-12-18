//! Risk factor formatting, grounding, secret scrubbing, and `verify_cmd` synthesis.

use std::collections::BTreeSet;
use std::path::Path;

use myelum_core::{REDACTED_SECRET_LABEL, sanitize_urls_in_text, scrub_home_paths};
use myelum_noci::{FeatureGroup, NociAttribution};

use crate::guard_antibodies::AntibodyHit;
use crate::guard_platform::{PlatformAdvisory, confined_file_exists};
use crate::guard_risk_explain::RiskFactor;
use crate::guard_risk_facts::{DiffFacts, has_any_secret};

pub(super) const MAX_FACTORS: usize = 3;
pub(super) const HIGH_BLAST_CALLER_THRESHOLD: usize = 8;

#[must_use]
pub(super) fn is_high_blast_untested(facts: &DiffFacts, callers: Option<usize>) -> bool {
    callers.unwrap_or(0) >= HIGH_BLAST_CALLER_THRESHOLD
        && facts.test_lines == 0
        && facts.prod_files > 0
}

pub(super) fn build_factors(
    facts: &DiffFacts,
    attr: &NociAttribution,
    untested: &[PlatformAdvisory],
    ab_hits: &[AntibodyHit],
    crates: &[String],
    callers: Option<usize>,
) -> Vec<RiskFactor> {
    let mut out = Vec::new();
    if let Some(a) = untested.first() {
        out.push(mk_factor(
            "untested_platform",
            None,
            &format!(
                "{}:{} inside {} edited on {} (0 lines compiled by host tests)",
                safe_path(&a.path),
                a.line,
                a.gate,
                a.host_os
            ),
        ));
    }
    if let Some(h) = ab_hits.first()
        && out.len() < MAX_FACTORS
    {
        out.push(mk_factor(
            "antibody_hit",
            None,
            &format!(
                "{} safety antibody hit(s): {} at {}:{}",
                ab_hits.len(),
                h.rule,
                safe_path(&h.path),
                h.line
            ),
        ));
    }
    if is_high_blast_untested(facts, callers) && out.len() < MAX_FACTORS {
        out.push(mk_factor(
            "high_blast_untested",
            None,
            &format!(
                "{} caller(s) across {} prod file(s) with 0 test lines updated{}",
                callers.unwrap_or(0),
                facts.prod_files,
                format_locus(facts)
            ),
        ));
    }
    if facts.unsafe_or_ffi > 0 && out.len() < MAX_FACTORS {
        out.push(mk_factor(
            "unsafe_or_ffi",
            None,
            &format!(
                "+{} unsafe/FFI/pointer construct(s){}",
                facts.unsafe_or_ffi,
                format_locus(facts)
            ),
        ));
    }
    for c in attr.top_positive(6) {
        if out.len() >= MAX_FACTORS {
            break;
        }
        let f = ground_group(c.group, c.delta_logit_q16, facts, crates, callers);
        if !out.iter().any(|x| x.id == f.id) {
            out.push(f);
        }
    }
    if out.is_empty() {
        out.push(fallback_factor(facts));
    }
    out
}

fn mk_factor(id: &str, delta: Option<i32>, raw: &str) -> RiskFactor {
    RiskFactor {
        id: id.to_owned(),
        delta_logit_q16: delta,
        summary: sanitize_summary(raw),
    }
}

pub(super) fn ground_group(
    group: FeatureGroup,
    delta: i32,
    facts: &DiffFacts,
    crates: &[String],
    callers: Option<usize>,
) -> RiskFactor {
    let locus = format_locus(facts);
    let cr = if crates.is_empty() {
        String::new()
    } else {
        format!(" in {}", crates.join(", "))
    };
    let (id, raw) = match group {
        FeatureGroup::ChurnSpread => (
            if facts.test_lines == 0 && facts.prod_files > 0 {
                "churn_no_tests"
            } else {
                "churn_spread"
            },
            format!(
                "+{}/-{} lines across {} prod file(s){cr} ({} test lines updated)",
                facts.total_add, facts.total_del, facts.prod_files, facts.test_lines
            ),
        ),
        FeatureGroup::ControlFlowGuards => (
            "control_flow_guards",
            format!(
                "+{}/-{} branch/guard ops{}{locus}",
                facts.branch_ops.0,
                facts.branch_ops.1,
                hazard_suffix(facts)
            ),
        ),
        FeatureGroup::TestCoherenceGap => (
            "test_coherence_gap",
            format!(
                "prod edits (+{}/-{}) with {} test line(s) updated{locus}",
                facts.total_add, facts.total_del, facts.test_lines
            ),
        ),
        FeatureGroup::StructuralNovelty => {
            let cn = callers
                .filter(|&c| c > 0)
                .map_or_else(String::new, |c| format!(", {c} callers"));
            (
                "structural_novelty",
                format!(
                    "structural novelty across {} hunk(s){locus}{cn}",
                    facts.hunks.max(1)
                ),
            )
        }
        FeatureGroup::CrossFileArity => (
            "cross_file_arity",
            format!(
                "cross-file/signature changes across {} file(s){locus}",
                facts.files.len().max(1)
            ),
        ),
        FeatureGroup::RiskySubwords => (
            "risky_subwords",
            format!("high-risk code token pattern{locus}"),
        ),
    };
    mk_factor(id, Some(delta), &raw)
}

fn hazard_suffix(facts: &DiffFacts) -> String {
    match (facts.unwrap_or_panic, facts.concurrency_ops) {
        (0, 0) => String::new(),
        (u, 0) => format!(" & +{u} unwrap/panic"),
        (0, c) => format!(" & +{c} lock/atomic"),
        (u, c) => format!(" & +{u} unwrap/panic, +{c} lock/atomic"),
    }
}

fn format_locus(facts: &DiffFacts) -> String {
    let top = facts.top_prod_file().map(safe_path);
    match (facts.symbols.is_empty(), top) {
        (false, Some(file)) => format!(" in {} ({file})", facts.symbols.join(", ")),
        (false, None) => format!(" in {}", facts.symbols.join(", ")),
        (true, Some(file)) => format!(" ({file})"),
        (true, None) => String::new(),
    }
}

fn fallback_factor(facts: &DiffFacts) -> RiskFactor {
    if facts.files.is_empty() {
        return mk_factor("empty_diff", None, "empty diff (0 files changed)");
    }
    let (id, label) = if facts.docs_only {
        ("docs_or_trivial", "docs-only change")
    } else {
        ("low_churn", "localized change")
    };
    mk_factor(
        id,
        None,
        &format!(
            "{label} ({} file(s), +{}/-{} lines)",
            facts.files.len(),
            facts.total_add,
            facts.total_del
        ),
    )
}

// Only emit bounded, safe relative paths for projects below the checkout root.
fn nested_checks(root: &Path, facts: &DiffFacts) -> Option<String> {
    if facts.langs[0] > 0 && confined_file_exists(root, "Cargo.toml") {
        return None;
    }
    let mut commands = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for file in facts.files.iter().take(128) {
        let path = Path::new(&file.path);
        let marker = match path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
        {
            "rs" => "Cargo.toml",
            "kt" | "java" | "kts" => "gradlew",
            _ => continue,
        };
        if !crate::verify_plan::safe(&file.path) {
            continue;
        }
        for dir in path.ancestors().skip(1).take(16) {
            let Some(name) = dir.join(marker).to_str().map(|s| s.replace('\\', "/")) else {
                continue;
            };
            if !seen.insert(name.clone()) {
                break;
            }
            if !confined_file_exists(root, &name) {
                continue;
            }
            if name == marker || !crate::verify_plan::safe(&name) {
                break;
            }
            commands.insert(if marker == "Cargo.toml" {
                format!("cargo clippy --manifest-path {name} --all-targets -- -D warnings && cargo test --manifest-path {name}")
            } else {
                format!(
                    "./{name} --offline -p {} test",
                    name.trim_end_matches("/gradlew")
                )
            });
            break;
        }
        if commands.len() > 4 {
            return Some("myelum --offline verify --json".into());
        }
    }
    (!commands.is_empty()).then(|| commands.into_iter().collect::<Vec<_>>().join(" && "))
}

pub(super) fn synthesize_verify_cmd(
    canon_root: Option<&Path>,
    untested: &[PlatformAdvisory],
    facts: &DiffFacts,
    crates: &[String],
) -> String {
    let nextest = canon_root.is_some_and(|r| confined_file_exists(r, ".config/nextest.toml"));
    let runner = if nextest {
        "cargo nextest run"
    } else {
        "cargo test"
    };
    if let Some(adv) = untested.first() {
        let pkg = adv
            .crate_name
            .as_deref()
            .or_else(|| crates.first().map(String::as_str))
            .map_or_else(String::new, |p| format!(" -p {p}"));
        return format!("{} && {runner}{pkg}", adv.verify_cmd);
    }
    if let Some(root) = canon_root
        && let Some(commands) = nested_checks(root, facts)
    {
        return commands;
    }
    if facts.langs[0] > 0 {
        let scope = if (1..=2).contains(&crates.len()) {
            crates
                .iter()
                .map(|c| format!("-p {c}"))
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            "--workspace".to_owned()
        };
        return format!("cargo clippy {scope} --all-targets -- -D warnings && {runner} {scope}");
    }
    if facts.langs[1] > 0 {
        return if canon_root.is_some_and(|r| confined_file_exists(r, "bun.lock")) {
            "bun test".to_owned()
        } else {
            "npm test".to_owned()
        };
    }
    if facts.langs[2] > 0 {
        return if canon_root.is_some_and(|r| confined_file_exists(r, "uv.lock")) {
            "uv run pytest".to_owned()
        } else {
            "python3 -m pytest".to_owned()
        };
    }
    "myelum guard antibodies --stdin".to_owned()
}

fn safe_path(raw: &str) -> String {
    if has_any_secret(raw) {
        REDACTED_SECRET_LABEL.to_owned()
    } else {
        scrub_home_paths(raw)
    }
}

fn sanitize_summary(raw: &str) -> String {
    let clean = scrub_home_paths(&sanitize_urls_in_text(raw));
    if !has_any_secret(raw) && !has_any_secret(&clean) {
        return clean;
    }
    let joined = clean
        .split_whitespace()
        .map(|t| {
            if has_any_secret(t) {
                REDACTED_SECRET_LABEL
            } else {
                t
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    if has_any_secret(&joined) {
        REDACTED_SECRET_LABEL.to_owned()
    } else {
        joined
    }
}
