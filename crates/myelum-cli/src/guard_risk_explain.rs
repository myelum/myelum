//! Sub-millisecond concrete diff grounding and action synthesis for `myelum guard risk` and `myelum noci`.
//!
//! Combines Noci pure-integer group attribution with single-pass diff telemetry,
//! cross-platform `UNTESTED_PLATFORM` advisories, safety antibody hits, optional
//! micro-deadline blast caller counts, and 1 concrete `verify_cmd`.

use std::path::Path;

use myelum_core::{HostTarget, REDACTED_SECRET_LABEL, sanitize_urls_in_text, scrub_home_paths};
use myelum_noci::{FeatureGroup, NociAttribution, RiskBand, RiskReport};
use serde::Serialize;

use crate::guard_antibodies::{AntibodyHit, parse_unified_diff, scan_units};
use crate::guard_platform::{
    PlatformAdvisory, confined_file_exists, scan_diff_platform_advisories,
};
use crate::guard_risk_facts::{
    DiffFacts, collect_crates, fast_caller_count, has_any_secret, scan_diff_facts,
};

const MAX_FACTORS: usize = 3;

/// One concrete, secret-scrubbed risk driver surfaced in `myelum.guard.risk.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskFactor {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_logit_q16: Option<i32>,
    pub summary: String,
}

/// Actionable explanation bundle merged into `myelum guard risk` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskExplanation {
    pub effective_band: &'static str,
    pub needs_attention: bool,
    pub factors: Vec<RiskFactor>,
    pub untested_platforms: Vec<PlatformAdvisory>,
    pub verify_cmd: String,
}

/// Builds a sub-millisecond concrete explanation from raw diff bytes, Noci report, and attribution.
#[must_use]
pub(crate) fn explain_risk(
    raw_diff: &[u8],
    report: &RiskReport,
    attribution: &NociAttribution,
    explicit_root: Option<&Path>,
    host: HostTarget,
) -> RiskExplanation {
    let text = String::from_utf8_lossy(raw_diff);
    let text = crate::guard::normalize_mnemonic_diff_headers(&text);
    let canon_root = explicit_root.and_then(|p| p.canonicalize().ok().filter(|d| d.is_dir()));
    let facts = scan_diff_facts(&text);
    let units = parse_unified_diff(&text);
    let ab_hits = scan_units(&units, canon_root.as_deref());
    let untested = scan_diff_platform_advisories(&units, canon_root.as_deref(), host);
    let callers = canon_root
        .as_deref()
        .and_then(|r| facts.top_prod_file().and_then(|f| fast_caller_count(r, f)));

    let effective_band = compute_effective_band(report.band, &untested, &facts);
    let crates = collect_crates(canon_root.as_deref(), &facts);
    let verify_cmd = synthesize_verify_cmd(canon_root.as_deref(), &untested, &facts, &crates);
    let factors = build_factors(&facts, attribution, &untested, &ab_hits, &crates, callers);

    RiskExplanation {
        effective_band,
        needs_attention: effective_band != "low",
        factors,
        untested_platforms: untested,
        verify_cmd,
    }
}

/// Same projection as explain_risk with no explicit root. Platform advisories
/// can only raise a band. Facts only affect a nonempty advisory list.
pub(crate) fn advisory_band(diff: &[u8], raw: RiskBand, host: HostTarget) -> &'static str {
    if raw == RiskBand::High {
        return raw.as_str();
    }
    let text = String::from_utf8_lossy(diff);
    let untested = scan_diff_platform_advisories(&parse_unified_diff(&text), None, host);
    if untested.is_empty() {
        return raw.as_str();
    }
    compute_effective_band(raw, &untested, &scan_diff_facts(&text))
}

fn compute_effective_band(
    raw: RiskBand,
    untested: &[PlatformAdvisory],
    facts: &DiffFacts,
) -> &'static str {
    if untested.is_empty() {
        return raw.as_str();
    }
    let has_unsafe = untested
        .iter()
        .any(|a| facts.unsafe_files.contains(&a.path));
    if has_unsafe || raw == RiskBand::High {
        "high"
    } else {
        "uncertain"
    }
}

fn build_factors(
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

fn ground_group(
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
    // A root Cargo project already has package selection, workspace-wide
    // escalation and nextest detection. Never replace those with a subset.
    if facts.langs[0] > 0 && confined_file_exists(root, "Cargo.toml") {
        return None;
    }
    let mut commands = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeSet::new();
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
                format!("./{name} --offline -p {} test",name.trim_end_matches("/gradlew"))
            });
            break;
        }
        if commands.len() > 4 {
            return Some("myelum --offline verify --json".into());
        }
    }
    (!commands.is_empty()).then(|| commands.into_iter().collect::<Vec<_>>().join(" && "))
}

fn synthesize_verify_cmd(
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use myelum_noci::{DEFAULT_WARN_THRESHOLD_BPS, NociProfile, score_and_explain_diff};

    #[test]
    fn guard_risk_explain_surfaces_factors_verify_cmd_and_scrubs_secrets() {
        let secret = "ghp_0123456789abcdef0123456789abcdef0123";
        let diff = format!(
            "diff --git a/crates/demo/src/win/mod.rs b/crates/demo/src/win/mod.rs\n\
--- a/crates/demo/src/win/mod.rs\n\
+++ b/crates/demo/src/win/mod.rs\n\
@@ -10,4 +10,12 @@ pub fn invoke_{secret}() {{\n\
+    unsafe {{\n\
+        if ptr.is_null() {{ return Err(E); }}\n\
+        let tok = \"{secret}\";\n\
+        std::ptr::read(ptr);\n\
+    }}\n\
+}}\n"
        );
        let (report, attr) = score_and_explain_diff(
            diff.as_bytes(),
            NociProfile::Small,
            DEFAULT_WARN_THRESHOLD_BPS,
        )
        .expect("score");
        let exp = explain_risk(diff.as_bytes(), &report, &attr, None, HostTarget::linux());
        assert_eq!(exp.effective_band, "high");
        assert!(exp.needs_attention);
        assert!(!exp.factors.is_empty() && exp.factors.len() <= 3);
        assert_eq!(exp.factors[0].id, "untested_platform");
        assert!(!exp.verify_cmd.is_empty());
        for f in &exp.factors {
            assert!(!f.summary.contains(secret), "secret leaked: {}", f.summary);
        }
    }

    #[test]
    fn docs_only_diff_emits_bounded_factors() {
        let diff = b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,2 +1,4 @@\n # Title\n+\n+New line.\n";
        let (report, attr) =
            score_and_explain_diff(diff, NociProfile::Small, DEFAULT_WARN_THRESHOLD_BPS)
                .expect("score");
        let exp = explain_risk(diff, &report, &attr, None, HostTarget::linux());
        assert!(!exp.factors.is_empty() && exp.factors.len() <= 3);
        if report.band == RiskBand::Low {
            assert!(!exp.needs_attention);
        }
    }

    #[test]
    fn polyglot_test_files_emit_churn_spread_not_churn_no_tests() {
        let cases = [
            (
                "m42_code/train_m4_alora.py",
                "m42_code/test_phase1_family_cpu.py",
            ),
            ("pkg/service.py", "pkg/conftest.py"),
            ("pkg/router.go", "pkg/router_test.go"),
            ("src/app.ts", "src/__tests__/foo.ts"),
            ("src/main/java/Foo.java", "src/main/java/FooTest.java"),
        ];
        for (prod_path, test_path) in cases {
            let diff = format!(
                "diff --git a/{test_path} b/{test_path}\n\
--- a/{test_path}\n\
+++ b/{test_path}\n\
@@ -1,1 +1,5 @@\n\
+def test_case_one():\n\
+    pass\n\
+def test_case_two():\n\
+    pass\n\
diff --git a/{prod_path} b/{prod_path}\n\
--- a/{prod_path}\n\
+++ b/{prod_path}\n\
@@ -1,1 +1,3 @@\n\
+def prod_entry():\n\
+    return 1\n"
            );
            let facts = scan_diff_facts(&diff);
            let factor = ground_group(FeatureGroup::ChurnSpread, 50_000, &facts, &[], None);
            assert_eq!(factor.id, "churn_spread", "failed for {test_path}");
            assert!(
                factor.summary.contains("1 prod file(s)")
                    && factor.summary.contains("(4 test lines updated)"),
                "unexpected summary for {test_path}: {}",
                factor.summary
            );
            let novelty = ground_group(FeatureGroup::StructuralNovelty, 40_000, &facts, &[], None);
            assert!(
                novelty.summary.contains(prod_path) && !novelty.summary.contains(test_path),
                "expected prod locus for {prod_path}, got: {}",
                novelty.summary
            );
        }
    }

    #[test]
    fn prod_only_or_prod_plus_test_readme_emits_churn_no_tests() {
        let diff = "\
diff --git a/m42_code/train_m4_alora.py b/m42_code/train_m4_alora.py
--- a/m42_code/train_m4_alora.py
+++ b/m42_code/train_m4_alora.py
@@ -1,1 +1,3 @@
+def train_step():
+    return 42
diff --git a/tests/README.md b/tests/README.md
--- a/tests/README.md
+++ b/tests/README.md
@@ -1,1 +1,2 @@
+Documented test plan.
";
        let facts = scan_diff_facts(diff);
        let factor = ground_group(FeatureGroup::ChurnSpread, 50_000, &facts, &[], None);
        assert_eq!(factor.id, "churn_no_tests");
        assert!(
            factor.summary.contains("1 prod file(s)")
                && factor.summary.contains("(0 test lines updated)"),
            "unexpected summary: {}",
            factor.summary
        );
    }
}
