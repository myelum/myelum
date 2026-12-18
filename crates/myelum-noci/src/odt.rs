//! Pure-integer quantized Oblivious Decision Tree (ODT) forest and swing-sorted BnB bounds.

use std::borrow::Cow;

use crate::model::{MAX_ODT_DEPTH, MAX_ODT_TREES, ValenceError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OdtTreeI8 {
    pub(crate) fcols: Cow<'static, [u16]>,
    pub(crate) thr_q10: Cow<'static, [i16]>,
    pub(crate) leaves_i8: Cow<'static, [i8]>,
}

impl OdtTreeI8 {
    pub fn try_new(
        fcols: Vec<u16>,
        thr_q10: Vec<i16>,
        leaves_i8: Vec<i8>,
    ) -> Result<Self, ValenceError> {
        let d = fcols.len();
        if d == 0 || d > MAX_ODT_DEPTH || thr_q10.len() != d || leaves_i8.len() != (1usize << d) {
            return Err(ValenceError::InvalidDimension("odt tree"));
        }
        Ok(Self {
            fcols: Cow::Owned(fcols),
            thr_q10: Cow::Owned(thr_q10),
            leaves_i8: Cow::Owned(leaves_i8),
        })
    }

    pub fn fcols(&self) -> &[u16] {
        &self.fcols
    }

    pub fn thr_q10(&self) -> &[i16] {
        &self.thr_q10
    }

    pub fn leaves_i8(&self) -> &[i8] {
        &self.leaves_i8
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OdtBounds {
    pub(crate) fcols: Cow<'static, [u16]>,
    pub(crate) thr: Cow<'static, [i16]>,
    pub(crate) blk8_fcols: Cow<'static, [u16]>,
    pub(crate) blk8_thr: Cow<'static, [i16]>,
    pub(crate) leaves: Cow<'static, [i8]>,
    pub(crate) suf_lo: Cow<'static, [i32]>,
    pub(crate) suf_hi: Cow<'static, [i32]>,
}

/// Computes the deterministic descending-swing permutation of `trees` (ties broken by original index).
/// Shared identically by runtime decoding and compile-time `build.rs` code generation.
pub(crate) fn compute_swing_order(trees: &[OdtTreeI8]) -> Vec<u16> {
    let mut order: Vec<(u64, u16)> = trees
        .iter()
        .enumerate()
        .map(|(t, tr)| {
            let (mut lo, mut hi) = (i8::MAX, i8::MIN);
            for &v in tr.leaves_i8.iter() {
                lo = lo.min(v);
                hi = hi.max(v);
            }
            (
                ((u64::from(u16::MAX) - (i32::from(hi) - i32::from(lo)) as u64) << 16) | (t as u64),
                t as u16,
            )
        })
        .collect();
    // Every key has a distinct original tree index in its low 16 bits, so ascending order is unique.
    order.sort_unstable_by_key(|e| e.0);
    order.into_iter().map(|(_, ti)| ti).collect()
}

impl OdtBounds {
    #[cold]
    pub(crate) fn build(depth: usize, trees: &[OdtTreeI8]) -> Self {
        let (nt, nl) = (trees.len(), 1usize << depth);
        let order = compute_swing_order(trees);
        let (mut fcols, mut thr, mut leaves) = (
            Vec::with_capacity(nt * depth),
            Vec::with_capacity(nt * depth),
            Vec::with_capacity(nt * nl),
        );
        let (mut lo_a, mut hi_a) = (vec![0i32; nt], vec![0i32; nt]);
        for (i, &ti) in order.iter().enumerate() {
            let tr = &trees[usize::from(ti)];
            fcols.extend_from_slice(&tr.fcols);
            thr.extend_from_slice(&tr.thr_q10);
            leaves.extend_from_slice(&tr.leaves_i8);
            let (mut lo, mut hi) = (i8::MAX, i8::MIN);
            for &v in tr.leaves_i8.iter() {
                lo = lo.min(v);
                hi = hi.max(v);
            }
            (lo_a[i], hi_a[i]) = (i32::from(lo), i32::from(hi));
        }
        let (mut suf_lo, mut suf_hi) = (vec![0i32; nt + 1], vec![0i32; nt + 1]);
        for i in (0..nt).rev() {
            suf_lo[i] = suf_lo[i + 1].saturating_add(lo_a[i]);
            suf_hi[i] = suf_hi[i + 1].saturating_add(hi_a[i]);
        }
        let (mut blk8_fcols, mut blk8_thr) = (Vec::new(), Vec::new());
        if depth == 6 && nt >= 8 {
            let nb = nt / 8;
            blk8_fcols.reserve(nb * 48);
            blk8_thr.reserve(nb * 48);
            for b in 0..nb {
                for d in 0..6 {
                    for k in 0..8 {
                        let idx = (b * 8 + k) * 6 + d;
                        blk8_fcols.push(fcols[idx]);
                        blk8_thr.push(thr[idx]);
                    }
                }
            }
        }
        Self {
            fcols: Cow::Owned(fcols),
            thr: Cow::Owned(thr),
            blk8_fcols: Cow::Owned(blk8_fcols),
            blk8_thr: Cow::Owned(blk8_thr),
            leaves: Cow::Owned(leaves),
            suf_lo: Cow::Owned(suf_lo),
            suf_hi: Cow::Owned(suf_hi),
        }
    }
}

#[derive(Clone, Debug)]
pub struct OdtForestI8 {
    pub(crate) depth: u8,
    pub(crate) base_q16: i32,
    pub(crate) scale_mul: i32,
    pub(crate) scale_shift: u8,
    pub(crate) trees: Cow<'static, [OdtTreeI8]>,
    pub(crate) bounds: OdtBounds,
}

impl PartialEq for OdtForestI8 {
    fn eq(&self, o: &Self) -> bool {
        self.depth == o.depth
            && self.base_q16 == o.base_q16
            && self.scale_mul == o.scale_mul
            && self.scale_shift == o.scale_shift
            && self.trees == o.trees
    }
}

impl Eq for OdtForestI8 {}

impl OdtForestI8 {
    pub fn try_new(
        depth: u8,
        base_q16: i32,
        scale_mul: i32,
        scale_shift: u8,
        trees: Vec<OdtTreeI8>,
    ) -> Result<Self, ValenceError> {
        let d = usize::from(depth);
        if d == 0 || d > MAX_ODT_DEPTH || trees.is_empty() || trees.len() > MAX_ODT_TREES {
            return Err(ValenceError::InvalidDimension("odt"));
        }
        if scale_shift > 31 {
            return Err(ValenceError::InvalidShift(scale_shift));
        }
        if trees.iter().any(|t| t.fcols.len() != d) {
            return Err(ValenceError::InvalidDimension("odt tree depth"));
        }
        let bounds = OdtBounds::build(d, &trees);
        Ok(Self {
            depth,
            base_q16,
            scale_mul,
            scale_shift,
            trees: Cow::Owned(trees),
            bounds,
        })
    }

    pub const fn depth(&self) -> u8 {
        self.depth
    }

    pub const fn base_q16(&self) -> i32 {
        self.base_q16
    }

    pub const fn scale_mul(&self) -> i32 {
        self.scale_mul
    }

    pub const fn scale_shift(&self) -> u8 {
        self.scale_shift
    }

    pub fn trees(&self) -> &[OdtTreeI8] {
        &self.trees
    }

    pub const fn bounds(&self) -> &OdtBounds {
        &self.bounds
    }
}
