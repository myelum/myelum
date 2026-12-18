//! Validated pure-integer VALENCE1 model structures, calibration LUT, and top-level model container.

use std::borrow::Cow;
use std::fmt;

pub use crate::codec::{decode_model, encode_model};
pub use crate::mlp::{MlpI8, MlpLayerI8};
pub use crate::odt::{OdtBounds, OdtForestI8, OdtTreeI8};
use crate::tables::FeatureSet;

pub const VALENCE1_MAGIC: [u8; 8] = *b"VALENCE1";
pub const VALENCE1_VERSION: u32 = 1;
pub const FLAG_HAS_MLP: u32 = 1 << 0;
pub const FLAG_HAS_ODT: u32 = 1 << 1;
pub const FLAG_HAS_VOCAB: u32 = 1 << 2;
pub const FLAG_FEATSET_V11: u32 = 1 << 3;
pub(crate) const KNOWN_FLAGS_MASK: u32 =
    FLAG_HAS_MLP | FLAG_HAS_ODT | FLAG_HAS_VOCAB | FLAG_FEATSET_V11;

pub const MAX_FEATURES: usize = 1024;
pub const MAX_MLP_LAYERS: usize = 4;
pub const MAX_MLP_HIDDEN: usize = 512;
pub const MAX_ODT_TREES: usize = 8192;
pub const MAX_ODT_DEPTH: usize = 8;
pub const MAX_VOCAB_SLOTS: usize = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValenceError {
    InvalidMagic,
    UnsupportedVersion(u32),
    UnknownFlags(u32),
    Truncated { need: usize, remaining: usize },
    TrailingBytes(usize),
    InvalidDimension(&'static str),
    InvalidFeatureIndex { fcol: u16, n_features: u16 },
    InvalidShift(u8),
    InvalidActMode(u8),
    InvalidSpan(i32),
    NonMonotoneCalibLut { idx: usize, prev: u16, next: u16 },
    FeatureDimMismatch { expected: usize, got: usize },
}

impl fmt::Display for ValenceError {
    #[cold]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid VALENCE1 header magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported VALENCE1 version: {v}"),
            Self::UnknownFlags(fl) => write!(f, "unknown VALENCE1 flags: 0x{fl:08x}"),
            Self::Truncated { need, remaining } => write!(
                f,
                "truncated VALENCE1 payload: need {need}B, have {remaining}B"
            ),
            Self::TrailingBytes(n) => write!(f, "unexpected {n} trailing bytes in VALENCE1"),
            Self::InvalidDimension(msg) => write!(f, "invalid VALENCE1 dimension: {msg}"),
            Self::InvalidFeatureIndex { fcol, n_features } => write!(
                f,
                "ODT feature index {fcol} out of bounds for n_features={n_features}"
            ),
            Self::InvalidShift(s) => write!(f, "invalid fixed-point right shift: {s}"),
            Self::InvalidActMode(a) => write!(f, "invalid MLP activation mode: {a}"),
            Self::InvalidSpan(sp) => write!(f, "invalid calibration LUT span_q16: {sp}"),
            Self::NonMonotoneCalibLut { idx, prev, next } => write!(
                f,
                "non-monotone calibration LUT at index {idx}: {prev} > {next}"
            ),
            Self::FeatureDimMismatch { expected, got } => {
                write!(f, "feature length mismatch: expected {expected}, got {got}")
            }
        }
    }
}

impl std::error::Error for ValenceError {}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActMode {
    Relu = 0,
    Relu2 = 1,
}

impl ActMode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Relu),
            1 => Some(Self::Relu2),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CalibMode {
    #[default]
    Step = 0,
    Interp = 1,
}

impl CalibMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Step => "step",
            Self::Interp => "interp",
        }
    }

    #[must_use]
    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw {
            "step" => Some(Self::Step),
            "interp" => Some(Self::Interp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FusionQ16 {
    pub bias_q16: i32,
    pub mlp_mu_q16: i32,
    pub mlp_w_q16: i32,
    pub odt_mu_q16: i32,
    pub odt_w_q16: i32,
    pub voc_mu_q16: i32,
    pub voc_w_q16: i32,
}

impl Default for FusionQ16 {
    fn default() -> Self {
        Self {
            bias_q16: 0,
            mlp_mu_q16: 0,
            mlp_w_q16: 65_536,
            odt_mu_q16: 0,
            odt_w_q16: 0,
            voc_mu_q16: 0,
            voc_w_q16: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibLut256 {
    pub(crate) lo_q16: i32,
    pub(crate) span_q16: i32,
    pub(crate) lut_u16: [u16; 256],
}

impl CalibLut256 {
    pub fn try_new(lo_q16: i32, span_q16: i32, lut_u16: [u16; 256]) -> Result<Self, ValenceError> {
        if span_q16 <= 0 {
            return Err(ValenceError::InvalidSpan(span_q16));
        }
        for i in 1..256 {
            if lut_u16[i - 1] > lut_u16[i] {
                return Err(ValenceError::NonMonotoneCalibLut {
                    idx: i,
                    prev: lut_u16[i - 1],
                    next: lut_u16[i],
                });
            }
        }
        Ok(Self {
            lo_q16,
            span_q16,
            lut_u16,
        })
    }

    pub fn linear_default() -> Self {
        Self {
            lo_q16: -4 * 65_536,
            span_q16: 8 * 65_536,
            lut_u16: std::array::from_fn(|i| ((i as u32 * 65_535) / 255) as u16),
        }
    }

    #[inline]
    #[must_use]
    pub const fn knot_q16(&self, idx: u8) -> i64 {
        let span = if self.span_q16 > 0 {
            self.span_q16 as i64
        } else {
            0
        };
        (self.lo_q16 as i64) + ((idx as i64) * span + 254) / 255
    }

    #[inline]
    pub fn lookup(&self, score_q16: i32) -> u16 {
        if self.span_q16 <= 0 {
            return self.lut_u16[128];
        }
        let lo = i64::from(self.lo_q16);
        let span = i64::from(self.span_q16);
        let clamped = i64::from(score_q16).clamp(lo, lo + span);
        self.lut_u16[(((clamped - lo).saturating_mul(255) / span).clamp(0, 255)) as usize]
    }

    #[inline]
    pub fn lookup_interp(&self, score_q16: i32) -> u16 {
        if self.span_q16 <= 0 {
            return self.lut_u16[128];
        }
        let (lo, span, s) = (
            i64::from(self.lo_q16),
            i64::from(self.span_q16),
            i64::from(score_q16),
        );
        let (hi, first, last, k) = (
            lo + span,
            i64::from(self.lut_u16[0]),
            i64::from(self.lut_u16[255]),
            (span / 8).max(1),
        );
        if s >= hi {
            let d = s - hi;
            return (last + (((last + 65_535) / 2 - last) * d) / (d + k)) as u16;
        }
        if s <= lo {
            let d = lo - s;
            return (first - ((first - first / 2) * d) / (d + k)) as u16;
        }
        let idx = (((s - lo) * 255) / span) as usize;
        let x0 = lo + ((idx as i64) * span + 254) / 255;
        let x1 = lo + (((idx as i64) + 1) * span + 254) / 255;
        let dx = (x1 - x0).max(1);
        let ds = (s - x0).clamp(0, dx);
        let (a, b) = (
            i64::from(self.lut_u16[idx]),
            i64::from(self.lut_u16[idx + 1]),
        );
        (a + ((b - a) * ds + (dx >> 1)) / dx) as u16
    }

    #[inline]
    pub fn lookup_mode(&self, score_q16: i32, mode: CalibMode) -> u16 {
        match mode {
            CalibMode::Step => self.lookup(score_q16),
            CalibMode::Interp => self.lookup_interp(score_q16),
        }
    }

    #[inline]
    #[must_use]
    pub fn is_tail_saturated(&self, score_q16: i32) -> bool {
        if self.span_q16 <= 0 {
            return true;
        }
        let (lo, span, s) = (
            i64::from(self.lo_q16),
            i64::from(self.span_q16),
            i64::from(score_q16),
        );
        if s <= lo || s >= lo + span {
            return true;
        }
        let idx = (((s - lo) * 255) / span).clamp(0, 254) as usize;
        self.lut_u16[idx] == self.lut_u16[255] || self.lut_u16[idx + 1] == self.lut_u16[0]
    }

    pub const fn lo_q16(&self) -> i32 {
        self.lo_q16
    }

    pub const fn span_q16(&self) -> i32 {
        self.span_q16
    }

    pub const fn lut_u16(&self) -> &[u16; 256] {
        &self.lut_u16
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VocabI8 {
    pub(crate) scale_q16: i32,
    pub(crate) weights_i8: Cow<'static, [i8]>,
}

impl VocabI8 {
    pub fn try_new(scale_q16: i32, weights_i8: Vec<i8>) -> Result<Self, ValenceError> {
        if weights_i8.is_empty()
            || weights_i8.len() > MAX_VOCAB_SLOTS
            || !weights_i8.len().is_power_of_two()
        {
            return Err(ValenceError::InvalidDimension(
                "vocab len must be power of 2",
            ));
        }
        Ok(Self {
            scale_q16,
            weights_i8: Cow::Owned(weights_i8),
        })
    }

    pub const fn scale_q16(&self) -> i32 {
        self.scale_q16
    }

    pub fn weights_i8(&self) -> &[i8] {
        &self.weights_i8
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValenceModel {
    pub(crate) feature_set: FeatureSet,
    pub(crate) n_features: u16,
    pub(crate) fusion: FusionQ16,
    pub(crate) mlp: Option<MlpI8>,
    pub(crate) odt: Option<OdtForestI8>,
    pub(crate) vocab: Option<VocabI8>,
    pub(crate) calib: CalibLut256,
}

impl ValenceModel {
    pub fn try_new(
        n_features: u16,
        fusion: FusionQ16,
        mlp: Option<MlpI8>,
        odt: Option<OdtForestI8>,
        vocab: Option<VocabI8>,
        calib: CalibLut256,
    ) -> Result<Self, ValenceError> {
        Self::try_new_with_featureset(FeatureSet::V10, n_features, fusion, mlp, odt, vocab, calib)
    }

    pub fn try_new_with_featureset(
        feature_set: FeatureSet,
        n_features: u16,
        fusion: FusionQ16,
        mlp: Option<MlpI8>,
        odt: Option<OdtForestI8>,
        vocab: Option<VocabI8>,
        calib: CalibLut256,
    ) -> Result<Self, ValenceError> {
        if n_features == 0 || usize::from(n_features) > MAX_FEATURES {
            return Err(ValenceError::InvalidDimension("n_features"));
        }
        if let Some(m) = &mlp
            && m.in_dim != n_features
        {
            return Err(ValenceError::InvalidDimension("mlp in_dim != n_features"));
        }
        if let Some(o) = &odt {
            for tr in o.trees.iter() {
                for &fcol in tr.fcols.iter() {
                    if fcol >= n_features {
                        return Err(ValenceError::InvalidFeatureIndex { fcol, n_features });
                    }
                }
            }
        }
        Ok(Self {
            feature_set,
            n_features,
            fusion,
            mlp,
            odt,
            vocab,
            calib,
        })
    }

    pub const fn feature_set(&self) -> FeatureSet {
        self.feature_set
    }

    pub const fn n_features(&self) -> u16 {
        self.n_features
    }

    pub const fn fusion(&self) -> FusionQ16 {
        self.fusion
    }

    pub const fn mlp(&self) -> Option<&MlpI8> {
        self.mlp.as_ref()
    }

    pub const fn odt(&self) -> Option<&OdtForestI8> {
        self.odt.as_ref()
    }

    pub const fn vocab(&self) -> Option<&VocabI8> {
        self.vocab.as_ref()
    }

    pub const fn calib(&self) -> &CalibLut256 {
        &self.calib
    }

    pub const fn flags(&self) -> u32 {
        (if self.mlp.is_some() { FLAG_HAS_MLP } else { 0 })
            | (if self.odt.is_some() { FLAG_HAS_ODT } else { 0 })
            | (if self.vocab.is_some() {
                FLAG_HAS_VOCAB
            } else {
                0
            })
            | (if matches!(self.feature_set, FeatureSet::V11) {
                FLAG_FEATSET_V11
            } else {
                0
            })
    }
}
