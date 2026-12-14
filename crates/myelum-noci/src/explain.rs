//! Sub-millisecond pure-integer feature-group attribution for Noci (Valence v2 engine).
//!
//! Zero dependencies, zero floats, zero `unsafe`. Computes exact causal `delta_logit_q16`
//! per semantic feature group via 5 neutral-mean ablations over `score_prestd_with_calib`
//! plus the exact closed-form vocabulary fusion contribution (`t_voc`), reusing a single
//! zero-steady-state-allocation [`Workspace`] extraction pass.

use crate::compat::{self, VALENCE_FULL_DIM};
use crate::diff;
use crate::infer::{prob_q16_to_bps, score_prestd_with_calib, standardize_q10_to_q8};
use crate::intern::Workspace;
use crate::model::CalibMode;
use crate::weights::embedded_model;
use crate::{NociError, NociProfile, RiskBand, RiskReport, classify_band};

/// Semantic feature group for deterministic Noci logit attribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureGroup {
    ChurnSpread,
    ControlFlowGuards,
    TestCoherenceGap,
    StructuralNovelty,
    CrossFileArity,
    RiskySubwords,
}

impl FeatureGroup {
    /// Stable wire identifier emitted in `myelum.guard.risk.v1` factors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChurnSpread => "churn_spread",
            Self::ControlFlowGuards => "control_flow_guards",
            Self::TestCoherenceGap => "test_coherence_gap",
            Self::StructuralNovelty => "structural_novelty",
            Self::CrossFileArity => "cross_file_arity",
            Self::RiskySubwords => "risky_subwords",
        }
    }
}

/// Causal logit delta (`base_logit_q16 - ablated_logit_q16`) for one feature group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupContribution {
    pub group: FeatureGroup,
    pub delta_logit_q16: i32,
}

/// Pure-integer group attribution vector returned alongside [`RiskReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NociAttribution {
    pub groups: [GroupContribution; 6],
}

impl NociAttribution {
    /// Returns up to `cap` positive-contributing groups ordered by descending `delta_logit_q16`.
    #[must_use]
    pub fn top_positive(&self, cap: usize) -> Vec<GroupContribution> {
        let mut positive: Vec<GroupContribution> = self
            .groups
            .iter()
            .copied()
            .filter(|g| g.delta_logit_q16 > 0)
            .collect();
        positive.sort_by_key(|g| std::cmp::Reverse(g.delta_logit_q16));
        positive.truncate(cap);
        positive
    }
}

const ABLATION_SPECS: [(FeatureGroup, &[(usize, usize)]); 5] = [
    (FeatureGroup::ChurnSpread, &[(0, 28), (76, 80), (122, 127)]),
    (FeatureGroup::ControlFlowGuards, &[(80, 88), (100, 116)]),
    (FeatureGroup::TestCoherenceGap, &[(24, 28), (52, 56)]),
    (
        FeatureGroup::StructuralNovelty,
        &[(116, 122), (127, 152), (168, 184)],
    ),
    (
        FeatureGroup::CrossFileArity,
        &[(28, 52), (88, 100), (152, 168)],
    ),
];

/// Scores a unified diff with bit-exact [`RiskReport`] parity and computes pure-integer
/// causal feature-group attribution in a single thread-local [`Workspace`] extraction pass.
pub fn score_and_explain_diff(
    diff: &[u8],
    profile: NociProfile,
    high_threshold_bps: u16,
) -> Result<(RiskReport, NociAttribution), NociError> {
    compat::with_tls_workspace(|ws| {
        score_and_explain_with(ws, diff, profile, high_threshold_bps, CalibMode::Step)
    })
}

/// Scores and explains a unified diff reusing caller-owned [`Workspace`] buffers.
pub fn score_and_explain_with(
    ws: &mut Workspace,
    diff: &[u8],
    profile: NociProfile,
    high_threshold_bps: u16,
    calib: CalibMode,
) -> Result<(RiskReport, NociAttribution), NociError> {
    let model = embedded_model(profile)?;
    let (text, input_trunc) = diff::bounded_diff_text(diff);
    let need_vocab = model.vocab().is_some();
    let (feats, ext_t, files_seen, hunks_seen) =
        compat::extract_full184_into(ws, text.as_ref(), model.feature_set(), need_vocab);
    let voc = if need_vocab {
        ws.novel.code_subwords_sorted()
    } else {
        Vec::new()
    };

    let mut x_std = [0i16; VALENCE_FULL_DIM];
    let mu_q10: &[i16] = if let Some(mlp) = model.mlp() {
        standardize_q10_to_q8(&feats, mlp.mu_q10(), mlp.inv_sd_q16(), &mut x_std)?;
        mlp.mu_q10()
    } else {
        &[]
    };

    let base = score_prestd_with_calib(model, &feats, &x_std, &voc, calib)?;
    let prob_bps = prob_q16_to_bps(base.prob_u16);
    let band = classify_band(prob_bps, high_threshold_bps);
    let report = RiskReport {
        profile,
        calib_mode: calib,
        logit_q16: base.total_q16,
        mlp_q16: base.mlp_q16,
        odt_q16: base.odt_q16,
        prob_q16: base.prob_u16,
        prob_bps,
        band,
        recommend_escalate: band == RiskBand::Uncertain,
        tail_saturated: base.tail_saturated,
        truncation_flags: u32::from(ext_t | input_trunc),
        files_seen,
        hunks_seen,
    };

    let mut groups = [GroupContribution {
        group: FeatureGroup::ChurnSpread,
        delta_logit_q16: 0,
    }; 6];
    let mut ablated_q10 = [0i16; VALENCE_FULL_DIM];
    let mut ablated_std = [0i16; VALENCE_FULL_DIM];

    for (idx, &(group, ranges)) in ABLATION_SPECS.iter().enumerate() {
        ablated_q10.copy_from_slice(&feats);
        ablated_std.copy_from_slice(&x_std);
        clamp_group_neutral(ranges, mu_q10, &mut ablated_q10, &mut ablated_std);
        let ablated = score_prestd_with_calib(model, &ablated_q10, &ablated_std, &voc, calib)?;
        groups[idx] = GroupContribution {
            group,
            delta_logit_q16: base.total_q16.saturating_sub(ablated.total_q16),
        };
    }

    let f = model.fusion();
    let t_voc = ((i64::from(base.vocab_q16) - i64::from(f.voc_mu_q16))
        .saturating_mul(i64::from(f.voc_w_q16))
        >> 16)
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    groups[5] = GroupContribution {
        group: FeatureGroup::RiskySubwords,
        delta_logit_q16: t_voc,
    };

    Ok((report, NociAttribution { groups }))
}

fn clamp_group_neutral(
    ranges: &[(usize, usize)],
    mu_q10: &[i16],
    q10: &mut [i16; VALENCE_FULL_DIM],
    std_q8: &mut [i16; VALENCE_FULL_DIM],
) {
    for &(start, end) in ranges {
        let hi = end.min(VALENCE_FULL_DIM);
        for i in start..hi {
            q10[i] = mu_q10.get(i).copied().unwrap_or(0);
            std_q8[i] = 0;
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{DEFAULT_WARN_THRESHOLD_BPS, score_unified_diff_with_threshold};

    #[test]
    fn score_and_explain_is_bit_exact_with_score_unified_diff_for_all_4_profiles() {
        let diff = b"diff --git a/crates/core/src/auth.rs b/crates/core/src/auth.rs\n\
--- a/crates/core/src/auth.rs\n\
+++ b/crates/core/src/auth.rs\n\
@@ -22,14 +22,8 @@ pub fn authorize(tok: &Token, path: &Path) -> Result<bool, Error> {\n\
-    if tok.is_expired() || !tok.verify_hmac() {\n\
-        return Err(Error::Unauthorized);\n\
-    }\n\
-    if path.components().any(|c| matches!(c, Component::ParentDir)) {\n\
-        return Err(Error::Traversal);\n\
-    }\n\
+    let _ = tok;\n\
+    let _ = path;\n\
     Ok(true)\n\
 }\n";
        for profile in [
            NociProfile::Small,
            NociProfile::Nano,
            NociProfile::V11Small,
            NociProfile::V11Nano,
        ] {
            let direct =
                score_unified_diff_with_threshold(diff, profile, DEFAULT_WARN_THRESHOLD_BPS)
                    .expect("direct score");
            let (explained, attr) =
                score_and_explain_diff(diff, profile, DEFAULT_WARN_THRESHOLD_BPS)
                    .expect("explained score");
            assert_eq!(explained, direct, "bit-exact parity broken for {profile:?}");
            assert_eq!(attr.groups.len(), 6);
            assert!(
                attr.groups.iter().any(|g| g.delta_logit_q16 != 0),
                "expected non-zero attribution for non-trivial diff ({profile:?}): {attr:?}"
            );
        }
    }
}
