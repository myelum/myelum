//! Deterministic oracle checks for the advisory projection used by the CLI.
#![allow(clippy::expect_used)]

use myelum_noci::*;

#[test]
fn band_intervals_enclose_full_inference_at_threshold_boundaries() {
    let mut ws = Workspace::new();
    for index in 0..32 {
        let path = ["lib.rs", "tests/test_a.py", "XTest.kt", "index.js"][index % 4];
        let body = format!("+let result_{index} = value + {index}; // λ\n").repeat(index);
        let text = format!("--- a/{path}\n+++ b/{path}\n@@ -1 +1,{index} @@\n-old\n{body}");
        for profile in [
            NociProfile::Small,
            NociProfile::Nano,
            NociProfile::V11Small,
            NociProfile::V11Nano,
        ] {
            let model = embedded_model(profile).expect("frozen weights");
            let (x, ..) = extract_full184_q10_with(&mut ws, &text, profile.feature_set());
            for calib in [CalibMode::Step, CalibMode::Interp] {
                let full = score_features_q10_with_calib(model, &x, &[], calib).expect("score");
                let p = prob_q16_to_bps(full.prob_u16);
                for high in [0, 1500, 5000, 5001, 6500, 10000, p, p + 1, 10000 - p] {
                    let t = triage_features_q10(model, &x, &[], calib, TriageMode::Band(high))
                        .expect("triage");
                    assert!((t.prob_lo_u16..=t.prob_hi_u16).contains(&full.prob_u16));
                    assert!((t.logit_lo_q16..=t.logit_hi_q16).contains(&full.total_q16));
                    assert_eq!(t.band.as_str(), classify_band(p, high).as_str());
                    assert!(t.trees_evaluated <= t.trees_total);
                    assert_eq!(t.exact_full, t.trees_evaluated == t.trees_total);
                    if let Some(buggy) = t.buggy_decision {
                        assert_eq!(buggy, full.buggy_decision);
                    }
                }
            }
        }
    }
}
