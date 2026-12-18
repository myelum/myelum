#![allow(clippy::expect_used, clippy::unwrap_used)]

use myelum_noci::{
    ActMode, CalibLut256, CalibMode, DEFAULT_WARN_THRESHOLD_BPS, FusionQ16, MAX_GUARD_STDIN_BYTES,
    MlpI8, MlpLayerI8, NociProfile, OdtForestI8, OdtTreeI8, TriageMode, ValenceError, ValenceModel,
    VocabI8, Workspace, decode_model, embedded_model, embedded_weight_bytes, encode_model,
    extract_full184_q10_with, score_features_q10_with_calib, triage_features_q10,
};
use proptest::prelude::*;

const ALL_PROFILES: [NociProfile; 4] = [
    NociProfile::Small,
    NociProfile::Nano,
    NociProfile::V11Small,
    NociProfile::V11Nano,
];

#[test]
fn static_models_match_dynamic_decode_and_roundtrip_bit_exact_for_all_4_profiles() {
    for profile in ALL_PROFILES {
        let raw = embedded_weight_bytes(profile);
        let static_m = embedded_model(profile).expect("static model");
        let dynamic_m = decode_model(raw).expect("dynamic decode");

        assert_eq!(static_m, &dynamic_m, "model mismatch for {profile:?}");
        if let (Some(so), Some(do_)) = (static_m.odt(), dynamic_m.odt()) {
            assert_eq!(
                so.bounds(),
                do_.bounds(),
                "OdtBounds mismatch for {profile:?}"
            );
        }
        let reencoded_static = encode_model(static_m);
        let reencoded_dynamic = encode_model(&dynamic_m);
        assert_eq!(
            reencoded_static.as_slice(),
            raw,
            "static encode_model round-trip mismatch for {profile:?}"
        );
        assert_eq!(
            reencoded_dynamic.as_slice(),
            raw,
            "dynamic encode_model round-trip mismatch for {profile:?}"
        );
    }
}

#[test]
fn external_custom_model_with_vocab_roundtrips_bit_exact() {
    let layer = MlpLayerI8::try_new(
        4,
        2,
        ActMode::Relu2,
        8,
        123,
        vec![1, -2, 3, -4, 5, -6, 7, -8],
        vec![10, -20],
    )
    .expect("layer");
    let mlp = MlpI8::try_new(
        4,
        vec![100, -50, 25, 0],
        vec![65_536, 32_768, 16_384, 8_192],
        vec![layer],
        vec![12, -9],
        42,
        1_024,
        10,
    )
    .expect("mlp");
    let odt = OdtForestI8::try_new(
        2,
        -1_000,
        256,
        4,
        vec![
            OdtTreeI8::try_new(vec![0, 3], vec![100, -100], vec![-40, 10, 20, 60]).expect("t0"),
            OdtTreeI8::try_new(vec![1, 2], vec![0, 50], vec![5, -5, 15, -15]).expect("t1"),
        ],
    )
    .expect("odt");
    let vocab = VocabI8::try_new(32_768, vec![3, -7, 11, -13, 17, -19, 23, -29]).expect("vocab");
    let model = ValenceModel::try_new(
        4,
        FusionQ16 {
            bias_q16: 1234,
            mlp_mu_q16: -500,
            mlp_w_q16: 40_000,
            odt_mu_q16: 250,
            odt_w_q16: 25_000,
            voc_mu_q16: 100,
            voc_w_q16: 10_000,
        },
        Some(mlp),
        Some(odt),
        Some(vocab),
        CalibLut256::linear_default(),
    )
    .expect("model");

    let encoded = encode_model(&model);
    let decoded = decode_model(&encoded).expect("decode external");
    assert_eq!(decoded, model);
    assert_eq!(encode_model(&decoded), encoded);
}

#[test]
fn malformed_valence1_inputs_fail_with_exact_errors() {
    let small = embedded_weight_bytes(NociProfile::Small);

    assert_eq!(decode_model(b"BADMAGIC"), Err(ValenceError::InvalidMagic));

    let mut bad_ver = small.to_vec();
    bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        decode_model(&bad_ver),
        Err(ValenceError::UnsupportedVersion(99))
    );

    let mut bad_flags = small.to_vec();
    bad_flags[12..16].copy_from_slice(&0x80u32.to_le_bytes());
    assert_eq!(
        decode_model(&bad_flags),
        Err(ValenceError::UnknownFlags(0x80))
    );

    let mut bad_res = small.to_vec();
    bad_res[18..20].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        decode_model(&bad_res),
        Err(ValenceError::InvalidDimension("non-zero reserved"))
    );

    let mut bad_span = small.to_vec();
    bad_span[52..56].copy_from_slice(&0i32.to_le_bytes());
    assert_eq!(decode_model(&bad_span), Err(ValenceError::InvalidSpan(0)));

    let mut non_mono = small.to_vec();
    non_mono[56..58].copy_from_slice(&100u16.to_le_bytes());
    non_mono[58..60].copy_from_slice(&50u16.to_le_bytes());
    assert_eq!(
        decode_model(&non_mono),
        Err(ValenceError::NonMonotoneCalibLut {
            idx: 1,
            prev: 100,
            next: 50,
        })
    );

    let mut trailing = small.to_vec();
    trailing.extend_from_slice(&[0u8; 3]);
    assert_eq!(decode_model(&trailing), Err(ValenceError::TrailingBytes(3)));

    assert!(matches!(
        decode_model(&small[..small.len() - 1]),
        Err(ValenceError::Truncated { .. })
    ));

    let static_small = embedded_model(NociProfile::Small).expect("small");
    assert_eq!(
        score_features_q10_with_calib(static_small, &[0i16; 4], &[], CalibMode::Step),
        Err(ValenceError::FeatureDimMismatch {
            expected: usize::from(static_small.n_features()),
            got: 4,
        })
    );
}

#[test]
fn static_vs_dynamic_parity_on_2mib_truncation_and_malformed_utf8_and_crlf() {
    let mut huge = Vec::with_capacity(MAX_GUARD_STDIN_BYTES + 4096);
    huge.extend_from_slice(
        b"diff --git a/crates/core/src/lib.rs b/crates/core/src/lib.rs\r\n\
--- a/crates/core/src/lib.rs\r\n\
+++ b/crates/core/src/lib.rs\r\n\
@@ -1,2 +1,40000 @@\r\n",
    );
    let chunk = b"+pub fn step(x: i32) -> i32 { if x > 0 { x + 1 } else { 0 } }\r\n";
    while huge.len() < MAX_GUARD_STDIN_BYTES + 2048 {
        huge.extend_from_slice(chunk);
    }
    // Inject invalid UTF-8 right across the 2 MiB boundary and mid-diff.
    huge[1024] = 0xFF;
    huge[1025] = 0xFE;
    huge[MAX_GUARD_STDIN_BYTES - 1] = 0xE2;
    huge[MAX_GUARD_STDIN_BYTES] = 0x82;

    let mut ws = Workspace::new();
    for profile in ALL_PROFILES {
        let static_m = embedded_model(profile).expect("static");
        let dynamic_m = decode_model(embedded_weight_bytes(profile)).expect("dynamic");
        let text = String::from_utf8_lossy(&huge[..MAX_GUARD_STDIN_BYTES]);
        let (feats, _, _, _) =
            extract_full184_q10_with(&mut ws, text.as_ref(), profile.feature_set());
        for calib in [CalibMode::Step, CalibMode::Interp] {
            let s_score =
                score_features_q10_with_calib(static_m, &feats, &[], calib).expect("static score");
            let d_score =
                score_features_q10_with_calib(&dynamic_m, &feats, &[], calib).expect("dyn score");
            assert_eq!(s_score, d_score, "score mismatch for {profile:?} {calib:?}");
            for mode in [
                TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
                TriageMode::FailOnHigh(DEFAULT_WARN_THRESHOLD_BPS),
                TriageMode::Buggy50,
            ] {
                let s_tri =
                    triage_features_q10(static_m, &feats, &[], calib, mode).expect("static tri");
                let d_tri =
                    triage_features_q10(&dynamic_m, &feats, &[], calib, mode).expect("dyn tri");
                assert_eq!(s_tri, d_tri);
                assert!(
                    s_tri.prob_lo_u16 <= s_score.prob_u16 && s_score.prob_u16 <= s_tri.prob_hi_u16,
                    "triage interval [{}, {}] did not enclose {} for {profile:?}",
                    s_tri.prob_lo_u16,
                    s_tri.prob_hi_u16,
                    s_score.prob_u16
                );
            }
        }
    }
}

fn diff_bytes_strategy() -> impl Strategy<Value = Vec<u8>> {
    let line_strat = prop_oneof![
        Just(b"diff --git a/src/lib.rs b/src/lib.rs".to_vec()),
        Just(b"--- a/src/lib.rs".to_vec()),
        Just(b"+++ b/src/lib.rs".to_vec()),
        Just(b"+++ b/tests/unit.rs".to_vec()),
        Just(b"+++ b/pkg/app.py".to_vec()),
        Just(b"@@ -1,3 +1,5 @@ fn run()".to_vec()),
        Just(b"+    if cond { return Err(e); }".to_vec()),
        Just(b"+    unsafe { ptr::read(p) }".to_vec()),
        Just(b"-    old_call().unwrap();".to_vec()),
        Just(b"     context_line();".to_vec()),
        Just(b"+// comment with invalid utf8 \xff\xfe bytes".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..64),
    ];
    (proptest::collection::vec(line_strat, 0..24), any::<bool>()).prop_map(|(lines, use_crlf)| {
        let sep: &[u8] = if use_crlf { b"\r\n" } else { b"\n" };
        let mut buf = Vec::new();
        for l in lines {
            buf.extend_from_slice(&l);
            buf.extend_from_slice(sep);
        }
        buf
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 520, .. ProptestConfig::default() })]

    #[test]
    fn proptest_static_equals_dynamic_and_triage_bounds_enclose_exact_prob(raw in diff_bytes_strategy()) {
        let mut ws = Workspace::new();
        let text = String::from_utf8_lossy(&raw);
        for profile in ALL_PROFILES {
            let static_m = embedded_model(profile).expect("static");
            let dynamic_m = decode_model(embedded_weight_bytes(profile)).expect("dynamic");
            let (feats, _, _, _) = extract_full184_q10_with(&mut ws, text.as_ref(), profile.feature_set());
            for calib in [CalibMode::Step, CalibMode::Interp] {
                let s_score = score_features_q10_with_calib(static_m, &feats, &[], calib).expect("s");
                let d_score = score_features_q10_with_calib(&dynamic_m, &feats, &[], calib).expect("d");
                prop_assert_eq!(s_score, d_score);
                for mode in [
                    TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
                    TriageMode::FailOnHigh(DEFAULT_WARN_THRESHOLD_BPS),
                    TriageMode::Buggy50,
                ] {
                    let s_tri = triage_features_q10(static_m, &feats, &[], calib, mode).expect("st");
                    let d_tri = triage_features_q10(&dynamic_m, &feats, &[], calib, mode).expect("dt");
                    prop_assert_eq!(s_tri, d_tri);
                    prop_assert!(s_tri.prob_lo_u16 <= s_score.prob_u16);
                    prop_assert!(s_score.prob_u16 <= s_tri.prob_hi_u16);
                }
            }
        }
    }
}
