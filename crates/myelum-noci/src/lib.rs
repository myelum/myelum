#![forbid(unsafe_code)]

//! Pure-integer zero-dependency Noci diff defect-risk scoring engine (Valence v2 core).
//!
//! Strictly `#![forbid(unsafe_code)]`, zero external dependencies, zero floating-point math,
//! zero process-environment reads, and bounded `2 MiB` UTF-8-safe diff truncation.

mod auto_route;
pub mod batch;
pub mod codec;
pub mod compat;
pub mod diff;
pub mod explain;
pub mod infer;
pub mod intern;
pub mod math;
pub mod mlp;
pub mod model;
pub mod novel;
pub mod odt;
pub mod s4;
mod simd_x86;
pub mod tables;
pub mod triage;
pub mod v05;
pub mod weights;

pub use auto_route::select_auto_profile;
pub use batch::{
    DEFAULT_BATCH_THREADS, default_thread_count, score_batch, score_batch_raw, triage_batch,
};

pub use compat::{
    Full184Extraction, VALENCE_FULL_DIM, extract_full184_diff,
    extract_full184_diff_with_featureset, extract_valence_diff,
    extract_valence_diff_with_featureset, ident_to_atom, ident_to_atom_for_lang, scan,
    split_camel_lower,
};
pub use diff::{MAX_GUARD_STDIN_BYTES, classify_file};
pub use explain::{
    FeatureGroup, GroupContribution, NociAttribution, score_and_explain_diff,
    score_and_explain_with,
};
pub use infer::{
    LOW_BAND_MAX_BPS, PROB_SCALE, TriageBand, TriageMode, TriageScore, ValenceScore,
    eval_mlp_prestd, eval_odt_forest, eval_vocab_i8, low_band_threshold_bps, prob_q16_to_bps,
    score_features_q10, score_features_q10_with_calib, score_prestd, score_prestd_with_calib,
    standardize_q10_to_q8, triage_features_q10,
};
pub use intern::Workspace;
pub use math::{
    CHANNELS, COS_LUT, FNV_OFFSET_BASIS, LN2_Q16, Q12, SCALE_UNIT, clamp_i16, cos_u8,
    entropy_h1_h2_q10, fnv64_finish, fnv64_mix, fnv64_pair, fnv64_step, isqrt_u128, jsd_l1_q10,
    ln_u64_q12, log1p_count_q10, log1p_count_q12, log1p_q10, log1p_q12, log2_count_q12, ratio_q10,
    shannon_entropy_q12, sin_u8, slog1p_i64_q10, slog1p_u64_q10, splitmix64,
};
pub use model::{
    ActMode, CalibLut256, CalibMode, FLAG_FEATSET_V11, FLAG_HAS_MLP, FLAG_HAS_ODT, FLAG_HAS_VOCAB,
    FusionQ16, MAX_FEATURES, MAX_MLP_HIDDEN, MAX_MLP_LAYERS, MAX_ODT_DEPTH, MAX_ODT_TREES,
    MAX_VOCAB_SLOTS, MlpI8, MlpLayerI8, OdtBounds, OdtForestI8, OdtTreeI8, VALENCE1_MAGIC,
    VALENCE1_VERSION, ValenceError, ValenceModel, VocabI8, decode_model, encode_model,
};
pub use novel::{
    ATOM_FILE_BOUNDARY, ATOM_HUNK_BOUNDARY, AtomMeta, AtomPolarity, AtomToken, MAX_DIFF_SCAN_BYTES,
    MAX_DISTINCT_KEYS, MAX_LINE_BYTES, MAX_PROD_FILES_TRACKED, MAX_SEQ_TOKENS,
    MAX_TOTAL_SCAN_LINES, MAX_VALENCE_DIFF_LINES, TRUNC_ATOM_SEQ, TRUNC_CHANGED_LINES,
    TRUNC_DIFF_BYTES, TRUNC_DISTINCT_KEYS, TRUNC_LINE_BYTES, TRUNC_PROD_FILES, TRUNC_TOTAL_LINES,
    VALENCE_ATOMC_DIM, VALENCE_BONDS_DIM, VALENCE_NOVEL_DIM, ValenceExtraction,
};
pub use tables::{
    FeatureSet, FileInfo, FileRole, JAVA_KEYWORDS, LangId, char_literal_end, is_comment_line,
    is_guard_word, is_import_line, is_lang_guard, is_lang_keyword, keyword_atom,
    keyword_atom_for_lang, line_is_sig, number_atom, op_atom, verb_atom,
};
pub use v05::{Wave64, Wave64Sum};
pub use weights::{
    NANO_WEIGHTS_BYTES, NANO_WEIGHTS_SHA256, SMALL_WEIGHTS_BYTES, SMALL_WEIGHTS_SHA256,
    V11_NANO_WEIGHTS_BYTES, V11_NANO_WEIGHTS_SHA256, V11_SMALL_WEIGHTS_BYTES,
    V11_SMALL_WEIGHTS_SHA256, embedded_model, embedded_weight_bytes, expected_weight_sha256,
    sha256_hex,
};

/// Canonical Noci error alias over the pure-integer model codec and inference error type.
pub type NociError = ValenceError;
/// Canonical Noci model alias.
pub type NociModel = ValenceModel;
/// Canonical Noci raw score alias.
pub type NociScore = ValenceScore;
/// Canonical Noci novel extraction alias.
pub type NociExtraction = ValenceExtraction;

/// Default high-risk warning threshold in integer basis points (`6500` = `0.6500`).
pub const DEFAULT_WARN_THRESHOLD_BPS: u16 = 6_500;
/// Stable JSON schema identifier for `myelum noci --triage --json`.
pub const SCHEMA_NOCI_TRIAGE_V1: &str = "myelum.noci.triage.v1";

/// Embedded SHA-256-verified Noci diff defect-risk weight profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NociProfile {
    /// Frozen v1.0 51.6 KiB MLP + 512x6 ODT model (`small_52kb`).
    #[default]
    Small,
    /// Frozen v1.0 7.6 KiB MLP-only model (`nano_8kb`).
    Nano,
    /// Frozen v1.1 polyglot 51.6 KiB MLP + 512x6 ODT model (`v11_small_52kb`).
    V11Small,
    /// Frozen v1.1 polyglot 7.6 KiB MLP-only model (`v11_nano_8kb`).
    V11Nano,
}

impl NociProfile {
    /// Stable wire identifier emitted in JSON outputs.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Small => "small_52kb",
            Self::Nano => "nano_8kb",
            Self::V11Small => "v11_small_52kb",
            Self::V11Nano => "v11_nano_8kb",
        }
    }

    /// Canonical CLI flag value for `--model`.
    #[must_use]
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Nano => "nano",
            Self::V11Small => "v11-small",
            Self::V11Nano => "v11-nano",
        }
    }

    /// Feature-set grammar version bound to this embedded weight profile.
    #[must_use]
    pub const fn feature_set(self) -> FeatureSet {
        match self {
            Self::Small | Self::Nano => FeatureSet::V10,
            Self::V11Small | Self::V11Nano => FeatureSet::V11,
        }
    }

    /// Parses CLI `--model` flag (`small`, `nano`, `v11-small`, `v11-nano`, and wire aliases).
    #[must_use]
    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw {
            "small" | "small_52kb" => Some(Self::Small),
            "nano" | "nano_8kb" => Some(Self::Nano),
            "v11-small" | "v11_small" | "v11_small_52kb" | "small-v11" | "small_v11"
            | "small_v11_52kb" => Some(Self::V11Small),
            "v11-nano" | "v11_nano" | "v11_nano_8kb" | "nano-v11" | "nano_v11" | "nano_v11_8kb" => {
                Some(Self::V11Nano)
            }
            _ => None,
        }
    }
}

/// Three-way Stage-0 risk triage band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskBand {
    Low,
    Uncertain,
    High,
}

impl RiskBand {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Uncertain => "uncertain",
            Self::High => "high",
        }
    }
}

/// Complete pure-integer risk report returned by [`score_unified_diff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskReport {
    pub profile: NociProfile,
    pub calib_mode: CalibMode,
    pub logit_q16: i32,
    pub mlp_q16: i32,
    pub odt_q16: i32,
    pub prob_q16: u16,
    pub prob_bps: u16,
    pub band: RiskBand,
    pub recommend_escalate: bool,
    pub tail_saturated: bool,
    pub truncation_flags: u32,
    pub files_seen: u32,
    pub hunks_seen: u32,
}

impl RiskReport {
    /// Tie-free ranking key `(logit_q16, prob_q16)` preserving strict ordering on saturated tails.
    #[inline]
    #[must_use]
    pub const fn ranking_key(&self) -> (i32, u16) {
        (self.logit_q16, self.prob_q16)
    }
}

/// Exact spread-sorted ODT Branch-and-Bound triage report returned by [`triage_unified_diff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TriageReport {
    pub profile: NociProfile,
    pub calib_mode: CalibMode,
    pub mode: TriageMode,
    pub score: TriageScore,
    pub truncation_flags: u32,
    pub files_seen: u32,
    pub hunks_seen: u32,
}

/// Classifies `prob_bps` (`0..=10000`) into [`RiskBand`] using `high_threshold_bps` (`0..=10000`).
#[inline]
#[must_use]
pub const fn classify_band(prob_bps: u16, high_threshold_bps: u16) -> RiskBand {
    let high = if high_threshold_bps > 10_000 {
        10_000
    } else {
        high_threshold_bps
    };
    if prob_bps >= high {
        RiskBand::High
    } else if prob_bps < low_band_threshold_bps(high) {
        RiskBand::Low
    } else {
        RiskBand::Uncertain
    }
}

/// Parses a decimal threshold string in `[0, 1]` into integer basis points (`0..=10000`) with zero floats.
pub fn parse_threshold_bps(raw: &str) -> Result<u16, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(format!(
            "invalid threshold '{raw}': expected decimal in [0.0, 1.0]"
        ));
    }
    let (ip, fp) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if (ip.is_empty() && fp.is_empty())
        || !ip.bytes().all(|b| b.is_ascii_digit())
        || !fp.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!(
            "invalid threshold '{raw}': expected ASCII decimal digits in [0.0, 1.0]"
        ));
    }
    let whole: u32 = if ip.is_empty() {
        0
    } else {
        ip.parse()
            .map_err(|_| format!("invalid threshold '{raw}'"))?
    };
    if whole > 1 || (whole == 1 && fp.bytes().any(|b| b != b'0')) {
        return Err(format!("threshold '{raw}' out of range [0.0, 1.0]"));
    }
    let mut frac: u32 = 0;
    for (idx, b) in fp.bytes().take(4).enumerate() {
        frac += u32::from(b - b'0') * [1_000, 100, 10, 1][idx];
    }
    if fp.as_bytes().get(4).is_some_and(|&b| b >= b'5') {
        frac += 1;
    }
    let bps = whole.saturating_mul(10_000).saturating_add(frac);
    if bps > 10_000 {
        return Err(format!("threshold '{raw}' out of range [0.0, 1.0]"));
    }
    Ok(bps as u16)
}

/// Extracts all 184 Q10 diff features reusing a caller-owned [`Workspace`].
pub fn extract_full184_q10_with(
    ws: &mut Workspace,
    diff: &str,
    fs: FeatureSet,
) -> ([i16; VALENCE_FULL_DIM], u8, u32, u32) {
    compat::extract_full184_into(ws, diff, fs, false)
}

/// Scores a raw unified diff byte slice at default thresholds (`0.65`, `CalibMode::Step`).
pub fn score_unified_diff(diff: &[u8], profile: NociProfile) -> Result<RiskReport, NociError> {
    score_unified_diff_with_threshold(diff, profile, DEFAULT_WARN_THRESHOLD_BPS)
}

/// Scores a raw unified diff byte slice with an explicit high-risk threshold in basis points.
pub fn score_unified_diff_with_threshold(
    diff: &[u8],
    profile: NociProfile,
    high_threshold_bps: u16,
) -> Result<RiskReport, NociError> {
    score_unified_diff_with_options(diff, profile, high_threshold_bps, CalibMode::Step)
}

/// Scores a raw unified diff byte slice with explicit threshold and calibration mode.
pub fn score_unified_diff_with_options(
    diff: &[u8],
    profile: NociProfile,
    high_bps: u16,
    calib: CalibMode,
) -> Result<RiskReport, NociError> {
    compat::with_tls_workspace(|ws| score_with(ws, diff, profile, high_bps, calib))
}

/// Performs exact spread-sorted ODT Branch-and-Bound triage over a unified diff (`CalibMode::Step`).
pub fn triage_unified_diff(
    diff: &[u8],
    profile: NociProfile,
    mode: TriageMode,
) -> Result<TriageReport, NociError> {
    triage_unified_diff_with_calib(diff, profile, CalibMode::Step, mode)
}

/// Performs exact spread-sorted ODT Branch-and-Bound triage with explicit calibration mode.
pub fn triage_unified_diff_with_calib(
    diff: &[u8],
    profile: NociProfile,
    calib: CalibMode,
    mode: TriageMode,
) -> Result<TriageReport, NociError> {
    compat::with_tls_workspace(|ws| triage_with(ws, diff, profile, calib, mode))
}

fn extract_for_model(
    ws: &mut Workspace,
    diff: &[u8],
    model: &ValenceModel,
) -> ([i16; VALENCE_FULL_DIM], Vec<(u64, u16)>, u8, u32, u32) {
    let (text, in_t) = diff::bounded_diff_text(diff);
    let need_vocab = model.vocab().is_some();
    let (feats, ext_t, files_seen, hunks_seen) =
        compat::extract_full184_into(ws, text.as_ref(), model.feature_set(), need_vocab);
    let voc = if need_vocab {
        ws.novel.code_subwords_sorted()
    } else {
        Vec::new()
    };
    (feats, voc, ext_t | in_t, files_seen, hunks_seen)
}

/// Scores a raw unified diff reusing caller-owned [`Workspace`] buffers (zero steady-state allocs).
pub fn score_with(
    ws: &mut Workspace,
    diff: &[u8],
    profile: NociProfile,
    high_bps: u16,
    calib: CalibMode,
) -> Result<RiskReport, NociError> {
    score_with_model(ws, diff, embedded_model(profile)?, profile, high_bps, calib)
}

/// Scores a raw unified diff against an explicit [`ValenceModel`] with vocab-exact parity.
pub fn score_with_model(
    ws: &mut Workspace,
    diff: &[u8],
    model: &ValenceModel,
    profile: NociProfile,
    high_bps: u16,
    calib: CalibMode,
) -> Result<RiskReport, NociError> {
    let (feats, voc, trunc, files_seen, hunks_seen) = extract_for_model(ws, diff, model);
    let sc = score_features_q10_with_calib(model, &feats, &voc, calib)?;
    let prob_bps = prob_q16_to_bps(sc.prob_u16);
    let band = classify_band(prob_bps, high_bps);
    Ok(RiskReport {
        profile,
        calib_mode: calib,
        logit_q16: sc.total_q16,
        mlp_q16: sc.mlp_q16,
        odt_q16: sc.odt_q16,
        prob_q16: sc.prob_u16,
        prob_bps,
        band,
        recommend_escalate: band == RiskBand::Uncertain,
        tail_saturated: sc.tail_saturated,
        truncation_flags: u32::from(trunc),
        files_seen,
        hunks_seen,
    })
}

/// Scores a raw unified diff into raw [`NociScore`] reusing caller-owned [`Workspace`] buffers.
pub fn score_raw_with(
    ws: &mut Workspace,
    diff: &[u8],
    profile: NociProfile,
    calib: CalibMode,
) -> Result<NociScore, NociError> {
    score_raw_with_model(ws, diff, embedded_model(profile)?, calib)
}

/// Scores a raw unified diff into raw [`NociScore`] against an explicit [`ValenceModel`].
pub fn score_raw_with_model(
    ws: &mut Workspace,
    diff: &[u8],
    model: &ValenceModel,
    calib: CalibMode,
) -> Result<NociScore, NociError> {
    let (feats, voc, _, _, _) = extract_for_model(ws, diff, model);
    score_features_q10_with_calib(model, &feats, &voc, calib)
}

/// Performs exact BnB triage reusing caller-owned [`Workspace`] buffers.
pub fn triage_with(
    ws: &mut Workspace,
    diff: &[u8],
    profile: NociProfile,
    calib: CalibMode,
    mode: TriageMode,
) -> Result<TriageReport, NociError> {
    triage_with_model(ws, diff, embedded_model(profile)?, profile, calib, mode)
}

/// Performs exact BnB triage against an explicit [`ValenceModel`] with vocab-exact parity.
pub fn triage_with_model(
    ws: &mut Workspace,
    diff: &[u8],
    model: &ValenceModel,
    profile: NociProfile,
    calib: CalibMode,
    mode: TriageMode,
) -> Result<TriageReport, NociError> {
    let (feats, voc, trunc, files_seen, hunks_seen) = extract_for_model(ws, diff, model);
    let score = triage_features_q10(model, &feats, &voc, calib, mode)?;
    Ok(TriageReport {
        profile,
        calib_mode: calib,
        mode,
        score,
        truncation_flags: u32::from(trunc),
        files_seen,
        hunks_seen,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn vocab_model() -> ValenceModel {
        let mut weights = vec![0i8; 256];
        for (idx, w) in weights.iter_mut().enumerate() {
            *w = if idx % 2 == 0 { 42 } else { -36 };
        }
        let odt = OdtForestI8::try_new(
            2,
            -8_192,
            32,
            0,
            vec![
                OdtTreeI8::try_new(vec![0, 1], vec![0, 0], vec![-10, 12, 20, 40]).expect("t0"),
                OdtTreeI8::try_new(vec![2, 3], vec![0, 0], vec![5, -15, 25, -35]).expect("t1"),
            ],
        )
        .expect("odt");
        let vocab = VocabI8::try_new(65_536, weights).expect("vocab");
        ValenceModel::try_new(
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
            Some(vocab),
            CalibLut256::linear_default(),
        )
        .expect("model")
    }

    #[test]
    fn vocab_enabled_score_raw_and_triage_match_explain_extraction_path() {
        let diff = b"diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ b/src/auth.rs\n@@ -1,2 +1,4 @@\n+pub fn validate_session_token(tok: &str) -> bool {\n+    !tok.is_empty() && verify_hmac_signature(tok)\n+}\n";
        let model = vocab_model();
        let no_vocab = ValenceModel::try_new(
            model.n_features(),
            model.fusion(),
            None,
            model.odt().cloned(),
            None,
            model.calib().clone(),
        )
        .expect("no_vocab");
        let mut ws = Workspace::new();
        let report = score_with_model(
            &mut ws,
            diff,
            &model,
            NociProfile::V11Small,
            DEFAULT_WARN_THRESHOLD_BPS,
            CalibMode::Step,
        )
        .expect("score_with_model");
        let raw = score_raw_with_model(&mut ws, diff, &model, CalibMode::Step)
            .expect("score_raw_with_model");
        let without_voc = score_with_model(
            &mut ws,
            diff,
            &no_vocab,
            NociProfile::V11Small,
            DEFAULT_WARN_THRESHOLD_BPS,
            CalibMode::Step,
        )
        .expect("without_voc");
        let (text, _) = diff::bounded_diff_text(diff);
        let (feats, _, _, _) =
            compat::extract_full184_into(&mut ws, text.as_ref(), model.feature_set(), true);
        let voc = ws.novel.code_subwords_sorted();
        assert!(!voc.is_empty(), "expected non-empty code subwords");
        let x_std = [0i16; VALENCE_FULL_DIM];
        let exp = infer::score_prestd_with_calib(&model, &feats, &x_std, &voc, CalibMode::Step)
            .expect("explain path");
        assert_eq!(report.logit_q16, exp.total_q16);
        assert_eq!(report.prob_q16, exp.prob_u16);
        assert_eq!(raw.total_q16, exp.total_q16);
        assert_eq!(raw.vocab_q16, exp.vocab_q16);
        assert_ne!(exp.vocab_q16, 0, "expected non-zero vocab contribution");
        assert_ne!(
            report.logit_q16, without_voc.logit_q16,
            "vocab model must diverge from vocab-less model"
        );
        let tri = triage_with_model(
            &mut ws,
            diff,
            &model,
            NociProfile::V11Small,
            CalibMode::Step,
            TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
        )
        .expect("triage_with_model");
        assert!(
            tri.score.prob_lo_u16 <= report.prob_q16 && report.prob_q16 <= tri.score.prob_hi_u16
        );
        assert_eq!(tri.score.band.as_str(), report.band.as_str());
    }
}
