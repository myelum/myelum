//! Exact MLP-first -> swing-sorted ODT Branch-and-Bound triage (0 false decisions guaranteed).

use crate::infer::{
    eval_mlp_prestd, eval_odt_slice, eval_vocab_i8, fuse_q16, prob_q16_to_bps, scale_odt_q16,
    standardize_q10_to_q8,
};
use crate::model::{CalibMode, MAX_FEATURES, ValenceError, ValenceModel};

pub const LOW_BAND_MAX_BPS: u16 = 3_500;
const TRIAGE_BLOCK: usize = 32;

/// Symmetric lower band boundary matching the VALENCE v1.0 contract.
#[inline]
#[must_use]
pub const fn low_band_threshold_bps(high_threshold_bps: u16) -> u16 {
    let high = if high_threshold_bps > 10_000 {
        10_000
    } else {
        high_threshold_bps
    };
    if high > 5_000 {
        10_000 - high
    } else {
        high.saturating_sub(1_500)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriageMode {
    Band(u16),
    FailOnHigh(u16),
    Buggy50,
}

impl TriageMode {
    #[must_use]
    pub const fn mode_name(self) -> &'static str {
        match self {
            Self::Band(_) => "band",
            Self::FailOnHigh(_) => "fail-on-high",
            Self::Buggy50 => "buggy50",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriageBand {
    Low = 0,
    Uncertain = 1,
    High = 2,
    NotHigh = 3,
}

impl TriageBand {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Uncertain => "uncertain",
            Self::High => "high",
            Self::NotHigh => "not_high",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TriageScore {
    pub band: TriageBand,
    pub is_high: bool,
    pub buggy_decision: Option<bool>,
    pub exact_full: bool,
    pub trees_evaluated: u16,
    pub trees_total: u16,
    pub mlp_q16: i32,
    pub logit_lo_q16: i32,
    pub logit_hi_q16: i32,
    pub prob_lo_u16: u16,
    pub prob_hi_u16: u16,
}

#[inline]
fn decide_triage(
    mode: TriageMode,
    p_lo: u16,
    p_hi: u16,
) -> Option<(TriageBand, bool, Option<bool>)> {
    let (lo_bps, hi_bps) = (prob_q16_to_bps(p_lo), prob_q16_to_bps(p_hi));
    let buggy = if p_lo >= 32_768 {
        Some(true)
    } else if p_hi < 32_768 {
        Some(false)
    } else {
        None
    };
    match mode {
        TriageMode::Band(h_raw) => {
            let h = h_raw.min(10_000);
            let low = low_band_threshold_bps(h);
            if lo_bps >= h {
                Some((TriageBand::High, true, buggy))
            } else if hi_bps < low {
                Some((TriageBand::Low, false, buggy))
            } else if lo_bps >= low && hi_bps < h {
                Some((TriageBand::Uncertain, false, buggy))
            } else {
                None
            }
        }
        TriageMode::FailOnHigh(h_raw) => {
            let h = h_raw.min(10_000);
            let low = low_band_threshold_bps(h);
            if lo_bps >= h {
                Some((TriageBand::High, true, buggy))
            } else if hi_bps < low {
                Some((TriageBand::Low, false, buggy))
            } else if hi_bps < h {
                Some((TriageBand::NotHigh, false, buggy))
            } else {
                None
            }
        }
        TriageMode::Buggy50 => {
            if p_lo >= 32_768 {
                Some((TriageBand::High, true, Some(true)))
            } else if p_hi < 32_768 {
                Some((TriageBand::Low, false, Some(false)))
            } else {
                None
            }
        }
    }
}

/// Exact MLP-first -> swing-sorted ODT Branch-and-Bound triage (0 false decisions guaranteed).
pub fn triage_features_q10(
    m: &ValenceModel,
    x_q10: &[i16],
    voc: &[(u64, u16)],
    calib: CalibMode,
    mode: TriageMode,
) -> Result<TriageScore, ValenceError> {
    let exp = usize::from(m.n_features);
    if x_q10.len() != exp {
        return Err(ValenceError::FeatureDimMismatch {
            expected: exp,
            got: x_q10.len(),
        });
    }
    let mut x_std = [0i16; MAX_FEATURES];
    let mlp_q16 = match &m.mlp {
        Some(mlp) => {
            standardize_q10_to_q8(x_q10, &mlp.mu_q10, &mlp.inv_sd_q16, &mut x_std[..exp])?;
            eval_mlp_prestd(&x_std[..exp], mlp)?.1
        }
        None => 0,
    };
    let voc_q16 = m.vocab.as_ref().map_or(0, |v| eval_vocab_i8(voc, v));
    let Some(odt) = &m.odt else {
        let z = fuse_q16(m, mlp_q16, 0, voc_q16);
        let p = m.calib.lookup_mode(z, calib);
        let (band, is_high, buggy) =
            decide_triage(mode, p, p).unwrap_or((TriageBand::Uncertain, false, Some(p >= 32_768)));
        return Ok(TriageScore {
            band,
            is_high,
            buggy_decision: buggy,
            exact_full: true,
            trees_evaluated: 0,
            trees_total: 0,
            mlp_q16,
            logit_lo_q16: z,
            logit_hi_q16: z,
            prob_lo_u16: p,
            prob_hi_u16: p,
        });
    };
    let nt = odt.trees.len();
    let (mut raw, mut done) = (0i32, 0usize);
    loop {
        let o_lo = scale_odt_q16(
            odt.base_q16,
            raw.saturating_add(odt.bounds.suf_lo[done]),
            odt.scale_mul,
            odt.scale_shift,
        );
        let o_hi = scale_odt_q16(
            odt.base_q16,
            raw.saturating_add(odt.bounds.suf_hi[done]),
            odt.scale_mul,
            odt.scale_shift,
        );
        let (t1, t2) = (
            fuse_q16(m, mlp_q16, o_lo, voc_q16),
            fuse_q16(m, mlp_q16, o_hi, voc_q16),
        );
        let (z_lo, z_hi) = (t1.min(t2), t1.max(t2));
        let (p_lo, p_hi) = (
            m.calib.lookup_mode(z_lo, calib),
            m.calib.lookup_mode(z_hi, calib),
        );
        if done == nt {
            let (band, is_high, buggy) = decide_triage(mode, p_lo, p_lo).unwrap_or((
                TriageBand::Uncertain,
                false,
                Some(p_lo >= 32_768),
            ));
            return Ok(TriageScore {
                band,
                is_high,
                buggy_decision: buggy,
                exact_full: true,
                trees_evaluated: nt as u16,
                trees_total: nt as u16,
                mlp_q16,
                logit_lo_q16: z_lo,
                logit_hi_q16: z_lo,
                prob_lo_u16: p_lo,
                prob_hi_u16: p_lo,
            });
        }
        if let Some((band, is_high, buggy)) = decide_triage(mode, p_lo, p_hi) {
            return Ok(TriageScore {
                band,
                is_high,
                buggy_decision: buggy,
                exact_full: false,
                trees_evaluated: done as u16,
                trees_total: nt as u16,
                mlp_q16,
                logit_lo_q16: z_lo,
                logit_hi_q16: z_hi,
                prob_lo_u16: p_lo,
                prob_hi_u16: p_hi,
            });
        }
        let next = (done + TRIAGE_BLOCK).min(nt);
        raw = raw.saturating_add(eval_odt_slice(x_q10, odt, done, next));
        done = next;
    }
}
