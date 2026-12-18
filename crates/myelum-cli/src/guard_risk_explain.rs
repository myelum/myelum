//! Sub-millisecond concrete diff grounding and action synthesis for `myelum guard risk` and `myelum noci`.
//!
//! Combines Noci pure-integer group attribution with single-pass diff telemetry,
//! cross-platform `UNTESTED_PLATFORM` advisories, safety antibody hits, optional
//! micro-deadline blast caller counts, and 1 concrete `verify_cmd`.

mod factors;

use std::path::Path;

use myelum_core::{FindingSeverity, HostTarget};
use myelum_noci::{NociAttribution, RiskBand, RiskReport};
use serde::Serialize;

use self::factors::{build_factors, is_high_blast_untested, synthesize_verify_cmd};
use crate::guard_antibodies::{AntibodyHit, scan_units};
use crate::guard_platform::{
    PlatformAdvisory, diff_may_have_platform_advisory, scan_diff_platform_advisories,
};
use crate::guard_risk_facts::{
    DiffFacts, collect_crates, fast_caller_count, parse_and_collect_facts,
};
use crate::guard_severity::{ScanMode, classify_rule_severity};

/// One concrete, secret-scrubbed risk driver surfaced in `myelum.guard.risk.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskFactor {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_logit_q16: Option<i32>,
    pub summary: String,
}

/// Actionable explanation bundle merged into `myelum guard risk` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    let (facts, units) = parse_and_collect_facts(&text);
    let ab_hits = scan_units(&units, canon_root.as_deref());
    let untested = if canon_root.is_none() && !diff_may_have_platform_advisory(&text, host) {
        Vec::new()
    } else {
        scan_diff_platform_advisories(&units, canon_root.as_deref(), host)
    };
    let callers = canon_root
        .as_deref()
        .and_then(|r| facts.top_prod_file().and_then(|f| fast_caller_count(r, f)));

    let effective_band = compute_effective_band(report.band, &untested, &facts, &ab_hits, callers);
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
/// and blocking diff antibody hits can only raise a band.
pub(crate) fn advisory_band(diff: &[u8], raw: RiskBand, host: HostTarget) -> &'static str {
    if raw == RiskBand::High {
        return raw.as_str();
    }
    let text = String::from_utf8_lossy(diff);
    let text = crate::guard::normalize_mnemonic_diff_headers(&text);
    let may_platform = diff_may_have_platform_advisory(&text, host);
    let (facts, units) = parse_and_collect_facts(&text);
    let ab_hits = scan_units(&units, None);
    let untested = if may_platform {
        scan_diff_platform_advisories(&units, None, host)
    } else {
        Vec::new()
    };
    if untested.is_empty() && !has_blocking_antibody(&ab_hits) {
        return raw.as_str();
    }
    compute_effective_band(raw, &untested, &facts, &ab_hits, None)
}

fn has_blocking_antibody(ab_hits: &[AntibodyHit]) -> bool {
    ab_hits.iter().any(|h| {
        matches!(
            classify_rule_severity(h.rule, ScanMode::Diff, false),
            FindingSeverity::Blocker | FindingSeverity::Error
        )
    })
}

fn compute_effective_band(
    raw: RiskBand,
    untested: &[PlatformAdvisory],
    facts: &DiffFacts,
    ab_hits: &[AntibodyHit],
    callers: Option<usize>,
) -> &'static str {
    if has_blocking_antibody(ab_hits) {
        return "high";
    }
    let has_unsafe = untested
        .iter()
        .any(|a| facts.unsafe_files.contains(&a.path));
    if has_unsafe || raw == RiskBand::High {
        return "high";
    }
    if !untested.is_empty() || is_high_blast_untested(facts, callers) {
        return "uncertain";
    }
    raw.as_str()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::factors::{build_factors, ground_group, synthesize_verify_cmd};
    use super::*;
    use crate::guard_risk_facts::scan_diff_facts;
    use myelum_noci::{
        DEFAULT_WARN_THRESHOLD_BPS, FeatureGroup, NociProfile, score_and_explain_diff,
    };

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

    /// Independent reference implementation mirroring the pre-fusion multi-pass pipeline
    /// to verify bit-exact serialized `RiskExplanation` and `advisory_band` parity.
    fn reference_explain_risk(
        raw_diff: &[u8],
        report: &RiskReport,
        attribution: &NociAttribution,
        explicit_root: Option<&Path>,
        host: HostTarget,
    ) -> RiskExplanation {
        let text = String::from_utf8_lossy(raw_diff);
        let norm = crate::guard::normalize_mnemonic_diff_headers(&text);
        let canon_root = explicit_root.and_then(|p| p.canonicalize().ok().filter(|d| d.is_dir()));
        let facts = reference_scan_diff_facts(&norm);
        let units = crate::guard_antibodies::parse_unified_diff(&norm);
        let ab_hits = scan_units(&units, canon_root.as_deref());
        let untested = scan_diff_platform_advisories(&units, canon_root.as_deref(), host);
        let callers = canon_root
            .as_deref()
            .and_then(|r| facts.top_prod_file().and_then(|f| fast_caller_count(r, f)));
        let effective_band =
            compute_effective_band(report.band, &untested, &facts, &ab_hits, callers);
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

    fn ref_record_if_present(
        facts: &DiffFacts,
        cur_idx: Option<usize>,
        sym: Option<String>,
        prod_syms: &mut crate::guard_risk_facts::SymbolBucket,
        test_syms: &mut crate::guard_risk_facts::SymbolBucket,
    ) {
        if let (Some(idx), Some(s)) = (cur_idx, sym) {
            crate::guard_risk_facts::record_symbol(&facts.files[idx], s, prod_syms, test_syms);
        }
    }

    fn ref_hunk_counts(line: &str) -> Option<(usize, usize)> {
        let rest = line.strip_prefix("@@ -")?;
        let (old_part, after_old) = rest.split_once(" +")?;
        let (new_part, _) = after_old.split_once(" @@")?;
        let parse_cnt = |s: &str| {
            s.split_once(',')
                .map_or(Some(1), |(_, c)| c.parse::<usize>().ok())
        };
        Some((parse_cnt(old_part)?, parse_cnt(new_part)?))
    }

    fn reference_scan_diff_facts(diff: &str) -> DiffFacts {
        use crate::guard_risk_facts::{
            SymbolBucket, extract_decl_symbol, ingest_body_line, register_file,
        };
        let mut facts = DiffFacts {
            docs_only: true,
            ..DiffFacts::default()
        };
        let mut cur_idx: Option<usize> = None;
        let mut prod_syms = SymbolBucket::default();
        let mut test_syms = SymbolBucket::default();
        let mut file_map: std::collections::BTreeMap<std::borrow::Cow<'_, str>, usize> =
            std::collections::BTreeMap::new();
        let (mut rem_old, mut rem_new) = (0usize, 0usize);
        for line in diff.lines() {
            let in_hunk = rem_old > 0 || rem_new > 0;
            if !in_hunk && let Some(rest) = line.strip_prefix("+++ ") {
                let rel = crate::guard_diff_header::decode_git_header_path(rest);
                cur_idx = rel.map(|p| register_file(&mut facts, &mut file_map, p));
                continue;
            }
            if let Some(after_at) = line.strip_prefix("@@ ") {
                facts.hunks += 1;
                (rem_old, rem_new) = ref_hunk_counts(line).unwrap_or((rem_old, rem_new));
                let sym = after_at
                    .split_once(" @@")
                    .and_then(|(_, after)| extract_decl_symbol(after.trim()));
                ref_record_if_present(&facts, cur_idx, sym, &mut prod_syms, &mut test_syms);
                continue;
            }
            if line.starts_with("diff --git ") {
                (rem_old, rem_new) = (0, 0);
                continue;
            }
            if !in_hunk && line.starts_with("--- ") {
                continue;
            }
            let first = line.as_bytes().first().copied();
            if first == Some(b' ') {
                (rem_old, rem_new) = (rem_old.saturating_sub(1), rem_new.saturating_sub(1));
                continue;
            }
            let Some(b @ (b'+' | b'-')) = first else {
                continue;
            };
            if let Some(idx) = cur_idx {
                ingest_body_line(
                    b == b'+',
                    &line[1..],
                    idx,
                    &mut facts,
                    &mut prod_syms,
                    &mut test_syms,
                );
            }
            if b == b'+' {
                rem_new = rem_new.saturating_sub(1);
            } else {
                rem_old = rem_old.saturating_sub(1);
            }
        }
        facts.symbols = if prod_syms.items.is_empty() {
            test_syms.items
        } else {
            prod_syms.items
        };
        if facts.files.is_empty() {
            facts.docs_only = false;
        }
        facts
    }

    fn build_22_parity_cases(root: &Path) -> Vec<(&'static str, String, Option<&Path>)> {
        let mut big_20k = String::with_capacity(1_100_000);
        big_20k.push_str(
            "diff --git a/src/synth.rs b/src/synth.rs\n--- a/src/synth.rs\n+++ b/src/synth.rs\n@@ -1,1 +1,20000 @@\n",
        );
        for i in 0..20_000usize {
            big_20k.push_str(&format!(
                "+pub fn f_{i}(x: i32) -> i32 {{ x + {} }}\n",
                i % 7
            ));
        }
        let secret = ["ghp", "_0123456789abcdef0123456789abcdef0123"].concat();
        let unsafe_pragma = ["PRAGMA ", "synchronous", " = OFF"].concat();
        let pipe_cmd = ["curl", " -fsSL https://example.com/a ", "| ", "bash"].concat();
        vec![
            ("empty", String::new(), None),
            ("docs_only", "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,2 @@\n+# Hi\n+Body\n".into(), None),
            ("simple_rust", "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,2 +1,5 @@ fn run()\n+    if x > 0 { return Ok(x); }\n+    let m = Mutex::new(1);\n+    let v = foo().unwrap();\n".into(), None),
            ("mnemonic_w_header", "diff --git i/adapters/a.sh w/adapters/a.sh\n--- i/adapters/a.sh\n+++ w/adapters/a.sh\n@@ -1,1 +1,2 @@\n+myelum telemetry\n".into(), None),
            ("mnemonic_c_win", "diff --git c/src/win.rs w/src/win.rs\n--- c/src/win.rs\n+++ w/src/win.rs\n@@ -1,1 +1,3 @@\n+pub unsafe fn z() {}\n".into(), None),
            ("path_ps1_windows", "diff --git a/scripts/setup.ps1 b/scripts/setup.ps1\n--- a/scripts/setup.ps1\n+++ b/scripts/setup.ps1\n@@ -1,1 +1,2 @@\n+Write-Host hi\n".into(), None),
            ("path_macos", "diff --git a/src/tray_macos.rs b/src/tray_macos.rs\n--- a/src/tray_macos.rs\n+++ b/src/tray_macos.rs\n@@ -1,1 +1,2 @@\n+pub fn tray() {}\n".into(), None),
            ("cfg_windows_attr", "diff --git a/src/shared.rs b/src/shared.rs\n--- a/src/shared.rs\n+++ b/src/shared.rs\n@@ -1,1 +1,4 @@\n+#[cfg(windows)]\n+pub fn win_impl() {}\n".into(), None),
            ("cfg_macro_unix", "diff --git a/src/shared.rs b/src/shared.rs\n--- a/src/shared.rs\n+++ b/src/shared.rs\n@@ -1,1 +1,3 @@\n+pub fn f() { if cfg!(unix) {} }\n".into(), None),
            ("ffi_winapi_import", "diff --git a/src/io.rs b/src/io.rs\n--- a/src/io.rs\n+++ b/src/io.rs\n@@ -1,1 +1,2 @@\n+use windows_sys::Win32::Foundation::HANDLE;\n".into(), None),
            ("ffi_objc2_import", "diff --git a/src/ui.rs b/src/ui.rs\n--- a/src/ui.rs\n+++ b/src/ui.rs\n@@ -1,1 +1,2 @@\n+use objc2::runtime::AnyObject;\n".into(), None),
            ("parent_mod_cfg_with_root", "diff --git a/crates/demo/src/win/mod.rs b/crates/demo/src/win/mod.rs\n--- a/crates/demo/src/win/mod.rs\n+++ b/crates/demo/src/win/mod.rs\n@@ -1,1 +1,2 @@\n pub fn win_only() {}\n+pub fn extra_win() {}\n".into(), Some(root)),
            ("secret_scrubbed", format!("diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ b/src/auth.rs\n@@ -1,1 +1,3 @@ fn tok_{secret}()\n+let k = \"{secret}\";\n"), None),
            ("antibodies_store_unwrap", format!("diff --git a/crates/myelum-memory/src/store/x.rs b/crates/myelum-memory/src/store/x.rs\n--- a/crates/myelum-memory/src/store/x.rs\n+++ b/crates/myelum-memory/src/store/x.rs\n@@ -1,1 +1,3 @@\n+let v = conn.query().unwrap();\n+let _ = \"{unsafe_pragma}\";\n"), None),
            ("antibodies_curl_pipe", format!("diff --git a/scripts/install.sh b/scripts/install.sh\n--- a/scripts/install.sh\n+++ b/scripts/install.sh\n@@ -1,1 +1,2 @@\n+{pipe_cmd}\n"), None),
            ("antibodies_cargo_toml", "diff --git a/crates/myelum-cli/Cargo.toml b/crates/myelum-cli/Cargo.toml\n--- a/crates/myelum-cli/Cargo.toml\n+++ b/crates/myelum-cli/Cargo.toml\n@@ -1,1 +1,2 @@\n+http_x = { package = \"reqwest\", version = \"1\" }\n".into(), None),
            ("fake_plus_in_hunk", "diff --git a/crates/myelum-lens/src/a.rs b/crates/myelum-lens/src/a.rs\n--- a/crates/myelum-lens/src/a.rs\n+++ b/crates/myelum-lens/src/a.rs\n@@ -1,1 +1,5 @@\n fn ok() {}\n+++ b/notes.md\n+unsafe {\n+    bad();\n+}\n".into(), None),
            ("crlf_diff", "diff --git a/src/crlf.rs b/src/crlf.rs\r\n--- a/src/crlf.rs\r\n+++ b/src/crlf.rs\r\n@@ -1,2 +1,4 @@ fn crlf_fn()\r\n+    if a { return 1; }\r\n+    #[cfg(target_os = \"macos\")]\r\n+    fn mac_only() {}\r\n".into(), None),
            ("malformed_no_hunk_hdr", "+++ b/src/mal.rs\n+pub fn orphan() { foo().unwrap(); }\n-pub fn old() { if x { return; } }\n".into(), None),
            ("deleted_file_dev_null", "diff --git a/src/old.rs b/dev/null\n--- a/src/old.rs\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-fn gone() {}\n".into(), None),
            ("polyglot_py_ts", "diff --git a/app/run.py b/app/run.py\n--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,3 @@ def run_it():\n+def helper():\n+    return 1\ndiff --git a/web/app.ts b/web/app.ts\n--- a/web/app.ts\n+++ b/web/app.ts\n@@ -1,1 +1,2 @@\n+function render() { throw new Error('x'); }\n".into(), None),
            ("synthetic_20k_lines", big_20k, None),
        ]
    }

    fn assert_case_parity(name: &str, diff: &str, explicit_root: Option<&Path>) {
        let (report, attr) = score_and_explain_diff(
            diff.as_bytes(),
            NociProfile::Small,
            DEFAULT_WARN_THRESHOLD_BPS,
        )
        .expect("score");
        for host in [
            HostTarget::linux(),
            HostTarget::windows(),
            HostTarget::macos(),
        ] {
            let got = explain_risk(diff.as_bytes(), &report, &attr, explicit_root, host);
            let expected =
                reference_explain_risk(diff.as_bytes(), &report, &attr, explicit_root, host);
            let got_json = serde_json::to_value(&got).expect("serialize got");
            let exp_json = serde_json::to_value(&expected).expect("serialize expected");
            assert_eq!(
                got_json, exp_json,
                "serialized RiskExplanation mismatch for case={name} host={host:?}"
            );
            if explicit_root.is_none() {
                let band = advisory_band(diff.as_bytes(), report.band, host);
                assert_eq!(
                    band, expected.effective_band,
                    "advisory_band mismatch for case={name} host={host:?}"
                );
            }
        }
    }

    #[test]
    fn fused_single_pass_matches_reference_complete_serialized_explanation_across_22_diffs() {
        use std::borrow::Cow;
        use std::fs;
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/demo/src/win")).expect("mkdir");
        fs::write(
            root.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("cargo");
        fs::write(
            root.join("crates/demo/src/lib.rs"),
            "#[cfg(windows)]\npub mod win;\npub fn shared() {}\n",
        )
        .expect("lib");
        fs::write(
            root.join("crates/demo/src/win/mod.rs"),
            "pub fn win_only() {}\n",
        )
        .expect("win/mod");

        let cases = build_22_parity_cases(root);
        assert!(cases.len() >= 20);
        assert!(matches!(
            crate::guard::normalize_mnemonic_diff_headers(&cases[2].1),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            crate::guard::normalize_mnemonic_diff_headers(&cases[3].1),
            Cow::Owned(_)
        ));
        for (name, diff, explicit_root) in &cases {
            assert_case_parity(name, diff, *explicit_root);
        }
    }

    #[test]
    fn effective_band_escalates_on_blocking_antibody_and_high_blast_untested() {
        let diff = "diff --git a/src/hot.rs b/src/hot.rs\n--- a/src/hot.rs\n+++ b/src/hot.rs\n@@ -1,1 +1,2 @@\n+pub fn hot() {}\n";
        let (facts, _units) = parse_and_collect_facts(diff);
        assert_eq!(
            compute_effective_band(RiskBand::Low, &[], &facts, &[], Some(7)),
            "low"
        );
        assert_eq!(
            compute_effective_band(RiskBand::Low, &[], &facts, &[], Some(8)),
            "uncertain"
        );
        let blocker = vec![AntibodyHit {
            rule: "curl_pipe_shell",
            path: "scripts/install.sh".to_owned(),
            line: 1,
            detail: "pipe",
        }];
        assert_eq!(
            compute_effective_band(RiskBand::Low, &[], &facts, &blocker, None),
            "high"
        );
        let warning = vec![AntibodyHit {
            rule: "store_unwrap",
            path: "src/hot.rs".to_owned(),
            line: 1,
            detail: "unwrap",
        }];
        assert_eq!(
            compute_effective_band(RiskBand::Low, &[], &facts, &warning, None),
            "low"
        );
        let attr = NociAttribution {
            groups: [myelum_noci::GroupContribution {
                group: FeatureGroup::ChurnSpread,
                delta_logit_q16: 0,
            }; 6],
        };
        let built = build_factors(&facts, &attr, &[], &[], &[], Some(10));
        assert_eq!(built[0].id, "high_blast_untested");
        assert!(built[0].summary.contains("10 caller(s)"));
    }
}
