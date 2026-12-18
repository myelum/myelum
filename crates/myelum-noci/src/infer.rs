//! Pure-integer MLP/ODT/Vocab inference, calibration, and fusion.

use crate::math::{isqrt_u128, log1p_count_q12};
use crate::model::{
    CalibMode, MAX_FEATURES, MAX_MLP_HIDDEN, MlpI8, OdtForestI8, ValenceError, ValenceModel,
    VocabI8,
};
use crate::simd_x86::{eval_mlp_layer, eval_odt_depth6_slice};
pub use crate::triage::{
    LOW_BAND_MAX_BPS, TriageBand, TriageMode, TriageScore, low_band_threshold_bps,
    triage_features_q10,
};

pub const PROB_SCALE: u32 = 65_535;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValenceScore {
    pub mlp_raw_i32: i32,
    pub mlp_q16: i32,
    pub odt_raw_i32: i32,
    pub odt_q16: i32,
    pub vocab_q16: i32,
    pub total_q16: i32,
    pub prob_u16: u16,
    pub buggy_decision: bool,
    pub tail_saturated: bool,
}

impl ValenceScore {
    #[inline]
    #[must_use]
    pub const fn logit_q16(&self) -> i32 {
        self.total_q16
    }
}

#[inline]
#[must_use]
pub const fn prob_q16_to_bps(prob_q16: u16) -> u16 {
    (((prob_q16 as u32) * 10_000 + (PROB_SCALE / 2)) / PROB_SCALE) as u16
}

#[inline]
fn scale_arith_i64(val: i32, mul: i32, shift: u8) -> i64 {
    let sh = shift.min(62);
    let half = if sh > 0 { 1i64 << (sh - 1) } else { 0 };
    i64::from(val)
        .saturating_mul(i64::from(mul))
        .saturating_add(half)
        >> sh
}

#[inline]
fn scale_arith_q16(val: i32, mul: i32, shift: u8) -> i32 {
    scale_arith_i64(val, mul, shift).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

#[inline]
pub(crate) fn scale_odt_q16(base_q16: i32, raw: i32, mul: i32, shift: u8) -> i32 {
    i64::from(base_q16)
        .saturating_add(scale_arith_i64(raw, mul, shift))
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

#[inline]
pub fn standardize_q10_to_q8(
    x_q10: &[i16],
    mu_q10: &[i16],
    inv_sd_q16: &[i32],
    out: &mut [i16],
) -> Result<(), ValenceError> {
    let n = mu_q10.len();
    if inv_sd_q16.len() != n || out.len() != n {
        return Err(ValenceError::InvalidDimension(
            "standardize slice length mismatch",
        ));
    }
    if x_q10.len() != n {
        return Err(ValenceError::FeatureDimMismatch {
            expected: n,
            got: x_q10.len(),
        });
    }
    for i in 0..n {
        let p =
            (i64::from(x_q10[i]) - i64::from(mu_q10[i])).saturating_mul(i64::from(inv_sd_q16[i]));
        out[i] = (p.saturating_add(1i64 << 17) >> 18).clamp(-2048, 2047) as i16;
    }
    Ok(())
}

pub fn eval_mlp_prestd(x_std: &[i16], mlp: &MlpI8) -> Result<(i32, i32), ValenceError> {
    let exp = usize::from(mlp.in_dim);
    if x_std.len() != exp {
        return Err(ValenceError::FeatureDimMismatch {
            expected: exp,
            got: x_std.len(),
        });
    }
    let Some((first, rest)) = mlp.layers.split_first() else {
        return Err(ValenceError::InvalidDimension("mlp has no layers"));
    };
    let (mut ba, mut bb) = ([0i16; MAX_MLP_HIDDEN], [0i16; MAX_MLP_HIDDEN]);
    let mut len = usize::from(first.out_dim);
    eval_mlp_layer(
        x_std,
        &first.w_i8,
        &first.b_i32,
        first.act_mode,
        first.req_mul,
        first.req_shift,
        &mut ba[..len],
    );
    for l in rest {
        let od = usize::from(l.out_dim);
        eval_mlp_layer(
            &ba[..len],
            &l.w_i8,
            &l.b_i32,
            l.act_mode,
            l.req_mul,
            l.req_shift,
            &mut bb[..od],
        );
        ba[..od].copy_from_slice(&bb[..od]);
        len = od;
    }
    let mut raw = mlp.out_b_i32;
    for (&a, &w) in ba[..len].iter().zip(mlp.out_w_i8.iter()) {
        raw = raw.wrapping_add(i32::from(a) * i32::from(w));
    }
    Ok((raw, scale_arith_q16(raw, mlp.out_mul, mlp.out_shift)))
}

#[inline]
pub(crate) fn eval_odt_slice(x: &[i16], odt: &OdtForestI8, s: usize, e: usize) -> i32 {
    let b = &odt.bounds;
    if odt.depth == 6 {
        return eval_odt_depth6_slice(
            x,
            &b.blk8_fcols,
            &b.blk8_thr,
            &b.fcols,
            &b.thr,
            &b.leaves,
            s,
            e,
        );
    }
    let (d, nl, mut raw) = (
        usize::from(odt.depth),
        1usize << usize::from(odt.depth),
        0i32,
    );
    for t in s..e {
        let mut idx = 0usize;
        for lv in 0..d {
            idx = (idx << 1) | usize::from(x[usize::from(b.fcols[t * d + lv])] > b.thr[t * d + lv]);
        }
        raw = raw.saturating_add(i32::from(b.leaves[t * nl + idx]));
    }
    raw
}

pub fn eval_odt_forest(x_q10: &[i16], odt: &OdtForestI8) -> Result<(i32, i32), ValenceError> {
    for &c in odt.bounds.fcols.iter() {
        if usize::from(c) >= x_q10.len() {
            return Err(ValenceError::InvalidFeatureIndex {
                fcol: c,
                n_features: x_q10.len().min(usize::from(u16::MAX)) as u16,
            });
        }
    }
    let raw = eval_odt_slice(x_q10, odt, 0, odt.trees.len());
    Ok((
        raw,
        scale_odt_q16(odt.base_q16, raw, odt.scale_mul, odt.scale_shift),
    ))
}

pub fn eval_vocab_i8(entries: &[(u64, u16)], vocab: &VocabI8) -> i32 {
    let len = vocab.weights_i8.len();
    if len == 0 || !len.is_power_of_two() || entries.is_empty() {
        return 0;
    }
    let (mask, mut dot, mut norm_sq) = ((len - 1) as u64, 0i128, 0u128);
    for &(h, cnt) in entries {
        let sgn: i128 = if (h >> 63) == 0 { 1 } else { -1 };
        let tf = i128::from(log1p_count_q12(u64::from(cnt)));
        dot = dot.saturating_add(i128::from(vocab.weights_i8[(h & mask) as usize]) * tf * sgn);
        norm_sq = norm_sq.saturating_add((tf as u128) * (tf as u128));
    }
    let norm = isqrt_u128(norm_sq);
    if norm == 0 {
        return 0;
    }
    ((dot.saturating_mul(i128::from(vocab.scale_q16))) / (norm as i128))
        .clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32
}

#[inline]
pub(crate) fn fuse_q16(m: &ValenceModel, mlp_q16: i32, odt_q16: i32, voc_q16: i32) -> i32 {
    let f = m.fusion;
    let tm = ((i64::from(mlp_q16) - i64::from(f.mlp_mu_q16))
        .saturating_mul(i64::from(f.mlp_w_q16)))
        >> 16;
    let to = ((i64::from(odt_q16) - i64::from(f.odt_mu_q16))
        .saturating_mul(i64::from(f.odt_w_q16)))
        >> 16;
    let tv = ((i64::from(voc_q16) - i64::from(f.voc_mu_q16))
        .saturating_mul(i64::from(f.voc_w_q16)))
        >> 16;
    i64::from(f.bias_q16)
        .saturating_add(tm)
        .saturating_add(to)
        .saturating_add(tv)
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

pub fn score_prestd_with_calib(
    m: &ValenceModel,
    x_q10: &[i16],
    x_std: &[i16],
    voc: &[(u64, u16)],
    calib: CalibMode,
) -> Result<ValenceScore, ValenceError> {
    let exp = usize::from(m.n_features);
    if x_q10.len() != exp || x_std.len() != exp {
        return Err(ValenceError::FeatureDimMismatch {
            expected: exp,
            got: if x_q10.len() != exp {
                x_q10.len()
            } else {
                x_std.len()
            },
        });
    }
    let (mlp_raw_i32, mlp_q16) = match &m.mlp {
        Some(mlp) => eval_mlp_prestd(x_std, mlp)?,
        None => (0, 0),
    };
    let (odt_raw_i32, odt_q16) = match &m.odt {
        Some(odt) => {
            let raw = eval_odt_slice(x_q10, odt, 0, odt.trees.len());
            (
                raw,
                scale_odt_q16(odt.base_q16, raw, odt.scale_mul, odt.scale_shift),
            )
        }
        None => (0, 0),
    };
    let vocab_q16 = m.vocab.as_ref().map_or(0, |v| eval_vocab_i8(voc, v));
    let total_q16 = fuse_q16(m, mlp_q16, odt_q16, vocab_q16);
    let prob_u16 = m.calib.lookup_mode(total_q16, calib);
    Ok(ValenceScore {
        mlp_raw_i32,
        mlp_q16,
        odt_raw_i32,
        odt_q16,
        vocab_q16,
        total_q16,
        prob_u16,
        buggy_decision: prob_u16 >= 32_768,
        tail_saturated: m.calib.is_tail_saturated(total_q16),
    })
}

pub fn score_prestd(
    m: &ValenceModel,
    x_q10: &[i16],
    x_std: &[i16],
    voc: &[(u64, u16)],
) -> Result<ValenceScore, ValenceError> {
    score_prestd_with_calib(m, x_q10, x_std, voc, CalibMode::Step)
}

pub fn score_features_q10_with_calib(
    m: &ValenceModel,
    x_q10: &[i16],
    voc: &[(u64, u16)],
    calib: CalibMode,
) -> Result<ValenceScore, ValenceError> {
    let exp = usize::from(m.n_features);
    if x_q10.len() != exp {
        return Err(ValenceError::FeatureDimMismatch {
            expected: exp,
            got: x_q10.len(),
        });
    }
    let mut x_std = [0i16; MAX_FEATURES];
    if let Some(mlp) = &m.mlp {
        standardize_q10_to_q8(x_q10, &mlp.mu_q10, &mlp.inv_sd_q16, &mut x_std[..exp])?;
    }
    score_prestd_with_calib(m, x_q10, &x_std[..exp], voc, calib)
}

pub fn score_features_q10(
    m: &ValenceModel,
    x_q10: &[i16],
    voc: &[(u64, u16)],
) -> Result<ValenceScore, ValenceError> {
    score_features_q10_with_calib(m, x_q10, voc, CalibMode::Step)
}
