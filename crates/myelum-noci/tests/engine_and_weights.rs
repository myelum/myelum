#![allow(clippy::expect_used)]

use myelum_noci::*;

fn sample_tiny_model(act_mode: ActMode) -> NociModel {
    let layer = MlpLayerI8::try_new(
        4,
        2,
        act_mode,
        16,
        1024,
        vec![
            10, -5, 4, 2, // hidden 0
            -8, 12, 6, -3, // hidden 1
        ],
        vec![128, -64],
    )
    .expect("valid layer");
    let mlp = MlpI8::try_new(
        4,
        vec![0, 512, -512, 1024],
        vec![65_536, 65_536, 65_536, 32_768],
        vec![layer],
        vec![20, -15],
        50,
        65_536,
        8,
    )
    .expect("valid mlp");
    let odt = OdtForestI8::try_new(
        2,
        -16_384,
        64,
        0,
        vec![
            OdtTreeI8::try_new(vec![0, 2], vec![500, 0], vec![-20, 10, 30, 80]).expect("tree 0"),
            OdtTreeI8::try_new(vec![1, 3], vec![1000, 1000], vec![5, -10, 15, -25])
                .expect("tree 1"),
        ],
    )
    .expect("valid odt");
    let vocab = VocabI8::try_new(65_536, vec![12, -8, 24, -16, 4, -4, 30, -30]).expect("vocab");
    NociModel::try_new(
        4,
        FusionQ16 {
            bias_q16: 4096,
            mlp_mu_q16: 0,
            mlp_w_q16: 32_768,
            odt_mu_q16: 0,
            odt_w_q16: 32_768,
            voc_mu_q16: 0,
            voc_w_q16: 16_384,
        },
        Some(mlp),
        Some(odt),
        Some(vocab),
        CalibLut256::linear_default(),
    )
    .expect("valid model")
}

#[test]
fn atoms_periodic_table_and_pack_unpack_roundtrip() {
    assert_eq!(keyword_atom("if"), Some(1));
    assert_eq!(keyword_atom("Long"), Some(64));
    assert_eq!(keyword_atom("notAKeyword"), None);
    assert_eq!(op_atom("=="), 65);
    assert_eq!(op_atom("->"), 71);
    assert_eq!(op_atom("@"), 105);
    assert_eq!(op_atom("???"), 106);
    assert_eq!(verb_atom("lock"), Some(113));
    assert_eq!(verb_atom("write"), Some(120));
    assert_eq!(verb_atom("flush"), Some(131));
    assert_eq!(verb_atom("start"), Some(149));
    assert_eq!(verb_atom("end"), Some(149));
    assert_eq!(verb_atom("err"), Some(159));
    assert_eq!(verb_atom("stack"), Some(159));
    assert_eq!(number_atom("0"), 249);
    assert_eq!(number_atom("1"), 250);
    assert_eq!(number_atom("3.14"), 251);
    assert_eq!(number_atom("42"), 252);
    assert_eq!(number_atom("1024"), 253);
    assert!(is_guard_word("ReentrantLock"));
    assert!(!is_guard_word("recordCount"));

    let mut parts = Vec::new();
    split_camel_lower("HTTPResponse200_bufSize", &mut parts);
    assert_eq!(parts, vec!["http", "response", "200", "buf", "size"]);

    let const_id = ident_to_atom("FOO_BAR", false, false, &mut parts);
    assert!((161..=168).contains(&const_id));
    let type_id = ident_to_atom("ZebraWidget", false, false, &mut parts);
    assert!((169..=184).contains(&type_id));
    let dot_call = ident_to_atom("quux", true, true, &mut parts);
    assert!((185..=200).contains(&dot_call));
    let bare_call = ident_to_atom("quux", false, true, &mut parts);
    assert!((201..=216).contains(&bare_call));
    let field_id = ident_to_atom("quux", true, false, &mut parts);
    assert!((217..=232).contains(&field_id));
    let local_id = ident_to_atom("quux", false, false, &mut parts);
    assert!((233..=248).contains(&local_id));

    let tok = AtomToken::pack(
        149,
        AtomPolarity::Added,
        AtomMeta {
            d_ind: 9,
            d_ctrl: 13,
            role: 5,
            has_guard: true,
            next_eq: false,
            next_lparen: true,
        },
    );
    assert_eq!(tok.atom_id(), 149);
    assert_eq!(tok.polarity(), AtomPolarity::Added as u8);
    assert_eq!(tok.shell_byte(), (9u8) | (13u8 << 4));
    assert_eq!(tok.flags(), 5 | 8 | 32);
}

#[test]
fn codec_roundtrip_and_fail_closed_validation() {
    let model = sample_tiny_model(ActMode::Relu2);
    let bytes = encode_model(&model);
    let decoded = decode_model(&bytes).expect("valid VALENCE1 payload");
    assert_eq!(decoded, model);

    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_model(&bad_magic), Err(NociError::InvalidMagic));

    let mut bad_ver = bytes.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        decode_model(&bad_ver),
        Err(NociError::UnsupportedVersion(99))
    );

    let mut bad_flags = bytes.clone();
    bad_flags[12..16].copy_from_slice(&0x80u32.to_le_bytes());
    assert_eq!(decode_model(&bad_flags), Err(NociError::UnknownFlags(0x80)));

    let mut bad_res = bytes.clone();
    bad_res[18..20].copy_from_slice(&1u16.to_le_bytes());
    assert!(matches!(
        decode_model(&bad_res),
        Err(NociError::InvalidDimension(_))
    ));

    assert!(matches!(
        decode_model(&bytes[..bytes.len() - 1]),
        Err(NociError::Truncated { .. })
    ));

    let mut trailing = bytes.clone();
    trailing.push(0xAA);
    assert_eq!(decode_model(&trailing), Err(NociError::TrailingBytes(1)));

    let bad_tree =
        OdtTreeI8::try_new(vec![4, 2], vec![500, 0], vec![1, 2, 3, 4]).expect("bad tree");
    let bad_odt = OdtForestI8::try_new(2, 0, 1, 0, vec![bad_tree]).expect("bad odt");
    assert_eq!(
        NociModel::try_new(
            4,
            FusionQ16::default(),
            None,
            Some(bad_odt),
            None,
            CalibLut256::linear_default(),
        ),
        Err(NociError::InvalidFeatureIndex {
            fcol: 4,
            n_features: 4
        })
    );

    assert!(MlpLayerI8::try_new(4, 2, ActMode::Relu, 16, 1, vec![0; 3], vec![0; 2]).is_err());
    assert!(MlpLayerI8::try_new(4, 2, ActMode::Relu, 32, 1, vec![0; 8], vec![0; 2]).is_err());
    assert!(OdtTreeI8::try_new(vec![0, 1], vec![0], vec![0; 4]).is_err());
    assert!(OdtTreeI8::try_new(vec![0, 1], vec![0, 0], vec![0; 3]).is_err());
    assert!(VocabI8::try_new(65_536, vec![1, 2, 3]).is_err());
    assert_eq!(
        CalibLut256::try_new(0, 0, [0; 256]),
        Err(NociError::InvalidSpan(0))
    );

    let mut bad_span = bytes.clone();
    bad_span[52..56].copy_from_slice(&0i32.to_le_bytes());
    assert_eq!(decode_model(&bad_span), Err(NociError::InvalidSpan(0)));
}

#[test]
fn inference_exact_arithmetic_relu_relu2_odt_vocab_and_extremes() {
    let m_relu = sample_tiny_model(ActMode::Relu);
    let m_relu2 = sample_tiny_model(ActMode::Relu2);
    let x_q10 = [1024i16, 1536, -512, 3072];
    let mlp = m_relu.mlp().expect("mlp");
    let mut x_std = [0i16; 4];
    standardize_q10_to_q8(&x_q10, mlp.mu_q10(), mlp.inv_sd_q16(), &mut x_std).expect("standardize");
    assert_eq!(x_std, [256, 256, 0, 256]);

    let (raw_r, q16_r) = eval_mlp_prestd(&x_std, mlp).expect("eval relu");
    assert_eq!(raw_r, 605);
    assert_eq!(q16_r, 154_880);

    let (raw_r2, q16_r2) = eval_mlp_prestd(&x_std, m_relu2.mlp().expect("mlp2")).expect("relu2");
    assert_eq!(raw_r2, 110);
    assert_eq!(q16_r2, (110 * 65_536 + 128) >> 8);

    let (odt_raw, odt_q16) = eval_odt_forest(&x_q10, m_relu.odt().expect("odt")).expect("eval odt");
    assert_eq!(odt_raw, 5);
    assert_eq!(odt_q16, -16_064);

    assert_eq!(
        standardize_q10_to_q8(&[0; 3], mlp.mu_q10(), mlp.inv_sd_q16(), &mut x_std),
        Err(NociError::FeatureDimMismatch {
            expected: 4,
            got: 3
        })
    );
    assert_eq!(
        eval_mlp_prestd(&[], mlp),
        Err(NociError::FeatureDimMismatch {
            expected: 4,
            got: 0
        })
    );
    assert_eq!(
        eval_mlp_prestd(&[0; 5], mlp),
        Err(NociError::FeatureDimMismatch {
            expected: 4,
            got: 5
        })
    );
    assert!(eval_odt_forest(&[], m_relu.odt().expect("odt")).is_err());
    assert_eq!(
        score_features_q10(&m_relu, &[], &[]),
        Err(NociError::FeatureDimMismatch {
            expected: 4,
            got: 0
        })
    );
    assert_eq!(
        score_features_q10(&m_relu, &[0; 5], &[]),
        Err(NociError::FeatureDimMismatch {
            expected: 4,
            got: 5
        })
    );
    assert_eq!(
        score_prestd(&m_relu, &x_q10, &[0; 3], &[]),
        Err(NociError::FeatureDimMismatch {
            expected: 4,
            got: 3
        })
    );

    let extreme = [i16::MIN, -16_384, 16_384, i16::MAX];
    let sc_ext = score_prestd(&m_relu, &extreme, &extreme, &[]).expect("extreme score");
    assert!(sc_ext.mlp_raw_i32 != 0 || sc_ext.odt_raw_i32 != 0);

    let voc = m_relu.vocab().expect("vocab");
    assert_eq!(eval_vocab_i8(&[(2u64, 3u16)], voc), 24 * 65_536);
    assert_eq!(
        eval_vocab_i8(&[(2u64 | (1u64 << 63), 3u16)], voc),
        -24 * 65_536
    );

    let sc = score_features_q10(&m_relu, &x_q10, &[(2u64, 3u16)]).expect("score features");
    assert_eq!(sc.mlp_raw_i32, 605);
    assert_eq!(sc.odt_raw_i32, 5);
    assert!(sc.prob_u16 >= 32_768 && sc.buggy_decision);

    assert_eq!(isqrt_u128(0), 0);
    assert_eq!(isqrt_u128(1), 1);
    assert_eq!(isqrt_u128(1_000_000_000_000), 1_000_000);
}

#[test]
fn extract_valence_bonds_atom_entropy_and_sequence() {
    let diff = "\
diff --git a/src/org/apache/demo/LedgerWriter.java b/src/org/apache/demo/LedgerWriter.java
@@ -10,6 +10,8 @@ public class LedgerWriter {
     public void flushBatch(int mode) {
-        staleCursor = openCursor(batchId);
-        commitSegment(staleCursor, mode);
+        int unusedLocal = 42;
+        commitSegment(activeCursor, mode, true);
+        if (activeCursor == null) {
+            throw new IllegalStateException();
+        }
         logCursor(staleCursor);
     }
diff --git a/src/org/apache/demo/LedgerReader.java b/src/org/apache/demo/LedgerReader.java
@@ -20,3 +20,3 @@ public class LedgerReader {
     public void readBatch() {
         inspect(staleCursor);
     }
";
    let ext = extract_valence_diff(diff);
    assert_eq!(ext.files_seen, 2);
    assert_eq!(ext.hunks_seen, 2);
    assert!(ext.tot_atom_add > 10);
    assert!(ext.tot_atom_del > 5);
    assert!(ext.tot_atom_ctx > 5);
    assert_eq!(ext.atom_seq[0].atom_id(), ATOM_FILE_BOUNDARY);
    assert_eq!(ext.atom_seq[1].atom_id(), ATOM_HUNK_BOUNDARY);
    assert!(ext.novel_q10[0] > 0, "orphan_del_ctx > 0");
    assert!(ext.novel_q10[2] > 0, "orphan_xfile > 0");
    assert!(ext.novel_q10[4] > 0, "orphan_lhs_del > 0");
    assert!(ext.novel_q10[5] > 0, "unused_add_def > 0");
    assert!(ext.novel_q10[7] > 0, "arity_break_sum > 0");
    assert_eq!(ext.novel_q10[9], 1024, "arity_max_jump == 1.0 in Q10");
    assert!(ext.novel_q10[15] > 0, "ret_throw_delta > 0");
    assert!(ext.novel_q10[16] > 0, "h1_add > 0");
    assert!(ext.novel_q10[19] > 0, "h2_add > 0");
    assert!(ext.novel_q10[22] > 0, "jsd_add_del > 0");
    assert!(ext.novel_q10[24] > 0, "l1_add_del > 0");
    assert!(ext.novel_q10[26] > 0, "lz_a > 0");
    assert!(ext.novel_q10[31] > 0, "line_ent > 0");

    let empty = extract_valence_diff("");
    assert_eq!(empty.novel_q10, [0i16; VALENCE_NOVEL_DIM]);
    assert!(empty.atom_seq.is_empty());
}

#[test]
fn extract_utf8_multibyte_triple_plus_minus_and_dos_caps() {
    let utf8_diff = "\
diff --git a/src/Demo.java b/src/Demo.java
@@ -1,2 +1,3 @@
+é
+int café = 1; // naïve λ
-int oldVal = 2;
";
    let ext = extract_valence_diff(utf8_diff);
    assert_eq!(ext.files_seen, 1);
    assert_eq!(ext.hunks_seen, 1);
    assert!(ext.tot_atom_add > 0);
    assert!(ext.tot_atom_del > 0);

    let triple_diff = "\
diff --git a/src/Counter.java b/src/Counter.java
@@ -5,2 +5,2 @@
--- counter;
+++ counter;
";
    let ext2 = extract_valence_diff(triple_diff);
    assert!(ext2.tot_atom_add > 0, "added `++ counter;` preserved");
    assert!(ext2.tot_atom_del > 0, "deleted `-- counter;` preserved");

    let mut nested = String::from("diff --git a/src/Nest.java b/src/Nest.java\n@@ -1,1 +1,1 @@\n+");
    for _ in 0..400 {
        nested.push_str("foo(");
    }
    nested.push_str("bar");
    for _ in 0..400 {
        nested.push_str(", x)");
    }
    nested.push('\n');
    let ext_nest = extract_valence_diff(&nested);
    assert!(ext_nest.tot_atom_add > 0);
    assert!(!ext_nest.is_feature_truncated());

    let mut over_line = String::from("diff --git a/src/A.java b/src/A.java\n@@ -0,0 +1 @@\n+");
    over_line.push_str(&" ".repeat(MAX_LINE_BYTES));
    over_line.push_str("return x;\n");
    let ext_ol = extract_valence_diff(&over_line);
    assert_ne!(ext_ol.truncated_flags & TRUNC_LINE_BYTES, 0);
    assert!(ext_ol.is_feature_truncated());

    let mut over_chg = String::from("diff --git a/src/A.java b/src/A.java\n@@ -0,0 +1,4005 @@\n");
    for _ in 0..4005 {
        over_chg.push_str("+int x = 1;\n");
    }
    let ext_oc = extract_valence_diff(&over_chg);
    assert_ne!(ext_oc.truncated_flags & TRUNC_CHANGED_LINES, 0);
    assert_ne!(ext_oc.truncated_flags & TRUNC_ATOM_SEQ, 0);
    assert!(ext_oc.is_feature_truncated());

    let mut over_tot = String::from("diff --git a/src/A.java b/src/A.java\n@@ -1,1 +1,1 @@\n");
    for _ in 0..(MAX_TOTAL_SCAN_LINES + 500) {
        over_tot.push_str(" ctx\n");
    }
    let ext_ot = extract_valence_diff(&over_tot);
    assert_ne!(ext_ot.truncated_flags & TRUNC_TOTAL_LINES, 0);
    assert!(ext_ot.is_feature_truncated());

    let base_diff = "\
diff --git a/src/A.java b/src/A.java
@@ -1 +1 @@
-oldValue = 1;
+newValue = 2;
";
    let with_footer = format!("{base_diff}-- \n2.39.0\n");
    assert_eq!(
        extract_valence_diff(base_diff),
        extract_valence_diff(&with_footer),
        "format-patch footer after exhausted hunk must not alter extraction"
    );
}

#[test]
fn embedded_weights_match_magic_sha256_and_decode_cleanly_for_all_4_profiles() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    for (profile, expected_len, expect_odt, expect_fs) in [
        (NociProfile::Small, 52_810usize, true, FeatureSet::V10),
        (NociProfile::Nano, 7_742usize, false, FeatureSet::V10),
        (NociProfile::V11Small, 52_810usize, true, FeatureSet::V11),
        (NociProfile::V11Nano, 7_742usize, false, FeatureSet::V11),
    ] {
        let raw = embedded_weight_bytes(profile);
        assert_eq!(
            raw.len(),
            expected_len,
            "byte size mismatch for {profile:?}"
        );
        assert_eq!(
            &raw[0..8],
            &VALENCE1_MAGIC,
            "magic mismatch for {profile:?}"
        );
        let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        assert_eq!(version, VALENCE1_VERSION);
        assert_eq!(
            sha256_hex(raw),
            expected_weight_sha256(profile),
            "SHA-256 mismatch for {profile:?}"
        );

        let model = embedded_model(profile).expect("embedded model decodes");
        assert_eq!(usize::from(model.n_features()), VALENCE_FULL_DIM);
        assert!(model.mlp().is_some());
        assert_eq!(model.odt().is_some(), expect_odt);
        assert!(model.vocab().is_none());
        assert_eq!(model.feature_set(), expect_fs);
        assert_eq!(profile.feature_set(), expect_fs);
        assert_eq!(NociProfile::parse_cli(profile.cli_name()), Some(profile));
        assert_eq!(NociProfile::parse_cli(profile.wire_name()), Some(profile));
    }
    assert_eq!(
        NociProfile::parse_cli("small-v11"),
        Some(NociProfile::V11Small)
    );
    assert_eq!(
        NociProfile::parse_cli("nano-v11"),
        Some(NociProfile::V11Nano)
    );
}

#[test]
fn corrupt_weight_blobs_fail_closed_without_panicking() {
    assert!(decode_model(&[]).is_err());
    assert!(decode_model(b"NOTVALENCE").is_err());

    let small = embedded_weight_bytes(NociProfile::Small);
    for len in 0..256 {
        assert!(
            decode_model(&small[..len]).is_err(),
            "truncated prefix len={len} should fail"
        );
    }
    assert!(decode_model(&small[..small.len() - 1]).is_err());

    let mut trailing = small.to_vec();
    trailing.push(0x42);
    assert!(decode_model(&trailing).is_err());

    let mut bad_ver = small.to_vec();
    bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert!(decode_model(&bad_ver).is_err());

    let mut bad_dim = small.to_vec();
    bad_dim[16..18].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(decode_model(&bad_dim).is_err());

    let mut bad_span = small.to_vec();
    bad_span[52..56].copy_from_slice(&0i32.to_le_bytes());
    assert!(decode_model(&bad_span).is_err());

    let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    for trial in 0..64usize {
        let len = (trial * 37) % 1024;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 56) as u8;
        }
        if buf.len() >= 12 {
            buf[0..8].copy_from_slice(&VALENCE1_MAGIC);
            buf[8..12].copy_from_slice(&VALENCE1_VERSION.to_le_bytes());
        }
        let _ = decode_model(&buf);
    }
}

#[test]
fn threshold_parsing_band_classification_triage_and_workspace_reuse() {
    assert_eq!(parse_threshold_bps("0"), Ok(0));
    assert_eq!(parse_threshold_bps("0.0"), Ok(0));
    assert_eq!(parse_threshold_bps("0.65"), Ok(6_500));
    assert_eq!(parse_threshold_bps("0.6500"), Ok(6_500));
    assert_eq!(parse_threshold_bps(".5"), Ok(5_000));
    assert_eq!(parse_threshold_bps("1"), Ok(10_000));
    assert_eq!(parse_threshold_bps("1.0000"), Ok(10_000));
    assert_eq!(parse_threshold_bps("0.12345"), Ok(1_235));
    for bad in [
        "", "-", "-0.1", "+0.5", "1.0001", "1.00001", "2", "NaN", "0.1.2", "abc",
    ] {
        assert!(
            parse_threshold_bps(bad).is_err(),
            "expected err for {bad:?}"
        );
    }

    assert_eq!(prob_q16_to_bps(0), 0);
    assert_eq!(prob_q16_to_bps(32_768), 5_000);
    assert_eq!(prob_q16_to_bps(65_535), 10_000);

    assert_eq!(classify_band(3_499, 6_500), RiskBand::Low);
    assert_eq!(classify_band(3_500, 6_500), RiskBand::Uncertain);
    assert_eq!(classify_band(6_499, 6_500), RiskBand::Uncertain);
    assert_eq!(classify_band(6_500, 6_500), RiskBand::High);

    let sample_diff = b"diff --git a/crates/core/src/auth.rs b/crates/core/src/auth.rs\n\
--- a/crates/core/src/auth.rs\n\
+++ b/crates/core/src/auth.rs\n\
@@ -10,6 +10,9 @@ pub fn authorize(tok: &str) -> bool {\n\
-    if tok.is_empty() { return false; }\n\
+    let _ = tok;\n\
+    true\n\
 }\n";

    let mut ws = Workspace::new();
    for profile in [
        NociProfile::Small,
        NociProfile::Nano,
        NociProfile::V11Small,
        NociProfile::V11Nano,
    ] {
        let full = score_unified_diff(sample_diff, profile).expect("full score");
        let via_ws = score_with(
            &mut ws,
            sample_diff,
            profile,
            DEFAULT_WARN_THRESHOLD_BPS,
            CalibMode::Step,
        )
        .expect("ws score");
        assert_eq!(full, via_ws);

        let tr_band = triage_unified_diff(
            sample_diff,
            profile,
            TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
        )
        .expect("triage band");
        assert_eq!(tr_band.score.band.as_str(), full.band.as_str());
        assert_eq!(tr_band.score.is_high, full.band == RiskBand::High);

        let tr_hi = triage_unified_diff(
            sample_diff,
            profile,
            TriageMode::FailOnHigh(DEFAULT_WARN_THRESHOLD_BPS),
        )
        .expect("triage fail-on-high");
        assert_eq!(tr_hi.score.is_high, full.band == RiskBand::High);
    }

    let r_empty_1 = score_unified_diff(b"", NociProfile::Small).expect("empty diff");
    let r_empty_2 = score_unified_diff(b"", NociProfile::Small).expect("empty diff repeat");
    assert_eq!(r_empty_1, r_empty_2);
    assert_eq!(r_empty_1.truncation_flags, 0);

    let bin_marker = b"diff --git a/a.png b/a.png\nindex 111..222 100644\nBinary files a/a.png and b/a.png differ\n";
    let r_bin = score_unified_diff(bin_marker, NociProfile::Nano).expect("binary marker");
    assert_eq!(r_bin.truncation_flags, 0);

    let raw_non_utf8 = b"diff --git a/raw.bin b/raw.bin\n+\xff\xfe\x00\x80\xc0\n";
    let _ = score_unified_diff(raw_non_utf8, NociProfile::V11Small).expect("raw non-utf8");

    let mut huge = Vec::with_capacity(MAX_GUARD_STDIN_BYTES + 4096);
    huge.extend_from_slice(b"diff --git a/big.rs b/big.rs\n@@ -1,1 +1,20000 @@\n");
    while huge.len() < MAX_GUARD_STDIN_BYTES + 2048 {
        huge.extend_from_slice(b"+let x = compute_value(a, b, c);\n");
    }
    let r_huge = score_unified_diff(&huge, NociProfile::Small).expect("truncated huge diff");
    assert_ne!(r_huge.truncation_flags & u32::from(TRUNC_DIFF_BYTES), 0);
}

#[test]
fn batch_scoring_and_triage_use_deterministic_default_threads_and_match_single_threaded() {
    assert_eq!(default_thread_count(), DEFAULT_BATCH_THREADS);
    assert_eq!(default_thread_count(), 4);

    let d1: &[u8] = b"diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ a/src/auth.rs\n@@ -1,3 +1,2 @@\n-if !ok { return Err(E); }\n+return Ok(());\n";
    let d2: &[u8] = b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ a/README.md\n@@ -1 +1,2 @@\n # Hi\n+Docs.\n";
    let d3: &[u8] = b"";
    let diffs: [&[u8]; 3] = [d1, d2, d3];

    for profile in [
        NociProfile::Small,
        NociProfile::Nano,
        NociProfile::V11Small,
        NociProfile::V11Nano,
    ] {
        let single: Vec<RiskReport> = diffs
            .iter()
            .map(|d| score_unified_diff(d, profile).expect("single"))
            .collect();
        for threads in [0usize, 1, 2] {
            let batched =
                score_batch(&diffs, profile, CalibMode::Step, threads).expect("score_batch");
            assert_eq!(
                batched, single,
                "score_batch mismatch ({profile:?}, threads={threads})"
            );
            let raw = score_batch_raw(&diffs, profile, CalibMode::Step, threads)
                .expect("score_batch_raw");
            for (r, s) in raw.iter().zip(single.iter()) {
                assert_eq!(r.total_q16, s.logit_q16);
                assert_eq!(r.prob_u16, s.prob_q16);
            }
            let tri = triage_batch(
                &diffs,
                profile,
                CalibMode::Step,
                TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
                threads,
            )
            .expect("triage_batch");
            for (t, s) in tri.iter().zip(single.iter()) {
                assert_eq!(t.score.band.as_str(), s.band.as_str());
                assert_eq!(t.score.is_high, s.band == RiskBand::High);
            }
        }
    }
}

#[test]
fn select_auto_profile_routes_java_to_v10_and_polyglot_or_mixed_to_v11() {
    let java_only = b"diff --git a/src/Main.java b/src/Main.java\n--- a/src/Main.java\n+++ b/src/Main.java\n@@ -1,1 +1,2 @@\n+class Main {}\n";
    let java_fake_hunk = b"diff --git a/src/Main.java b/src/Main.java\n--- a/src/Main.java\n+++ b/src/Main.java\n@@ -1,1 +1,2 @@\n class Main {}\n+++ b/fake.rs\n";
    let java_mnemonic = b"diff --git i/src/Main.java w/src/Main.java\n--- i/src/Main.java\n+++ w/src/Main.java\n@@ -1,1 +1,2 @@\n+class Main {}\n";
    let java_quoted = b"diff --git \"a/src/My File.java\" \"b/src/My File.java\"\n--- \"a/src/My File.java\"\n+++ \"b/src/My File.java\"\n@@ -1,1 +1,2 @@\n+class A {}\n";
    let java_deleted = b"diff --git a/src/Old.java b/dev/null\n--- a/src/Old.java\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-class Old {}\n";
    for diff in [
        java_only.as_slice(),
        java_fake_hunk.as_slice(),
        java_mnemonic.as_slice(),
        java_quoted.as_slice(),
        java_deleted.as_slice(),
    ] {
        assert_eq!(select_auto_profile(diff), NociProfile::Small);
    }

    let mixed = b"diff --git a/src/Main.java b/src/Main.java\n+++ b/src/Main.java\n@@ -1 +1 @@\n+class M {}\ndiff --git a/src/lib.rs b/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n+fn f() {}\n";
    for diff in [
        b"".as_slice(),
        b"diff --git a/README.md b/README.md\n+++ b/README.md\n@@ -1 +1 @@\n+hi\n".as_slice(),
        b"diff --git a/tests/smoke.rs b/tests/smoke.rs\n+++ b/tests/smoke.rs\n@@ -1 +1 @@\n+#[test] fn ok() {}\n".as_slice(),
        b"diff --git a/app/run.py b/app/run.py\n+++ b/app/run.py\n@@ -1 +1 @@\n+def f(): pass\n".as_slice(),
        b"diff --git a/pkg/a.go b/pkg/a.go\n+++ b/pkg/a.go\n@@ -1 +1 @@\n+func F() {}\n".as_slice(),
        b"diff --git a/web/a.tsx b/web/a.tsx\n+++ b/web/a.tsx\n@@ -1 +1 @@\n+export const x = 1;\n".as_slice(),
        b"diff --git a/native/a.cpp b/native/a.cpp\n+++ b/native/a.cpp\n@@ -1 +1 @@\n+int f() { return 0; }\n".as_slice(),
        mixed.as_slice(),
    ] {
        assert_eq!(select_auto_profile(diff), NociProfile::V11Small);
    }
}

#[test]
fn custom_vocab_model_with_model_apis_enclose_score_and_match_raw() {
    let mut weights = vec![0i8; 256];
    for (idx, w) in weights.iter_mut().enumerate() {
        *w = if idx % 2 == 0 { 40 } else { -28 };
    }
    let odt = OdtForestI8::try_new(
        2,
        0,
        32,
        0,
        vec![OdtTreeI8::try_new(vec![0, 1], vec![0, 0], vec![-12, 8, 16, 32]).expect("tree")],
    )
    .expect("odt");
    let model = NociModel::try_new(
        VALENCE_FULL_DIM as u16,
        FusionQ16 {
            bias_q16: 0,
            mlp_mu_q16: 0,
            mlp_w_q16: 0,
            odt_mu_q16: 0,
            odt_w_q16: 32_768,
            voc_mu_q16: 0,
            voc_w_q16: 65_536,
        },
        None,
        Some(odt),
        Some(VocabI8::try_new(65_536, weights).expect("vocab")),
        CalibLut256::linear_default(),
    )
    .expect("model");
    let diff = b"diff --git a/src/crypto.rs b/src/crypto.rs\n+++ b/src/crypto.rs\n@@ -1 +1,2 @@\n+pub fn verify_digest_signature(buf: &[u8]) -> bool { !buf.is_empty() }\n";
    let mut ws = Workspace::new();
    let rep = score_with_model(
        &mut ws,
        diff,
        &model,
        NociProfile::V11Small,
        DEFAULT_WARN_THRESHOLD_BPS,
        CalibMode::Step,
    )
    .expect("score");
    let raw = score_raw_with_model(&mut ws, diff, &model, CalibMode::Step).expect("raw");
    let tri = triage_with_model(
        &mut ws,
        diff,
        &model,
        NociProfile::V11Small,
        CalibMode::Step,
        TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
    )
    .expect("triage");
    assert_eq!(rep.logit_q16, raw.total_q16);
    assert_eq!(rep.prob_q16, raw.prob_u16);
    assert_ne!(raw.vocab_q16, 0);
    assert!(tri.score.prob_lo_u16 <= rep.prob_q16 && rep.prob_q16 <= tri.score.prob_hi_u16);
    assert_eq!(tri.score.band.as_str(), rep.band.as_str());
}
