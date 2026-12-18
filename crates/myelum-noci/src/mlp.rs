//! Pure-integer quantized MLP layer and network definitions (`VALENCE1`).

use std::borrow::Cow;

use crate::model::{ActMode, MAX_FEATURES, MAX_MLP_HIDDEN, MAX_MLP_LAYERS, ValenceError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlpLayerI8 {
    pub(crate) in_dim: u16,
    pub(crate) out_dim: u16,
    pub(crate) act_mode: ActMode,
    pub(crate) req_shift: u8,
    pub(crate) req_mul: i32,
    pub(crate) w_i8: Cow<'static, [i8]>,
    pub(crate) b_i32: Cow<'static, [i32]>,
}

impl MlpLayerI8 {
    pub fn try_new(
        in_dim: u16,
        out_dim: u16,
        act_mode: ActMode,
        req_shift: u8,
        req_mul: i32,
        w_i8: Vec<i8>,
        b_i32: Vec<i32>,
    ) -> Result<Self, ValenceError> {
        let (ind, outd) = (usize::from(in_dim), usize::from(out_dim));
        if ind == 0 || ind > MAX_FEATURES || outd == 0 || outd > MAX_MLP_HIDDEN {
            return Err(ValenceError::InvalidDimension(
                "mlp layer dims out of bounds",
            ));
        }
        if req_shift > 31 {
            return Err(ValenceError::InvalidShift(req_shift));
        }
        if w_i8.len() != ind * outd || b_i32.len() != outd {
            return Err(ValenceError::InvalidDimension(
                "mlp layer buffer length mismatch",
            ));
        }
        Ok(Self {
            in_dim,
            out_dim,
            act_mode,
            req_shift,
            req_mul,
            w_i8: Cow::Owned(w_i8),
            b_i32: Cow::Owned(b_i32),
        })
    }

    pub const fn in_dim(&self) -> u16 {
        self.in_dim
    }

    pub const fn out_dim(&self) -> u16 {
        self.out_dim
    }

    pub const fn act_mode(&self) -> ActMode {
        self.act_mode
    }

    pub const fn req_shift(&self) -> u8 {
        self.req_shift
    }

    pub const fn req_mul(&self) -> i32 {
        self.req_mul
    }

    pub fn w_i8(&self) -> &[i8] {
        &self.w_i8
    }

    pub fn b_i32(&self) -> &[i32] {
        &self.b_i32
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlpI8 {
    pub(crate) in_dim: u16,
    pub(crate) mu_q10: Cow<'static, [i16]>,
    pub(crate) inv_sd_q16: Cow<'static, [i32]>,
    pub(crate) layers: Cow<'static, [MlpLayerI8]>,
    pub(crate) out_w_i8: Cow<'static, [i8]>,
    pub(crate) out_b_i32: i32,
    pub(crate) out_mul: i32,
    pub(crate) out_shift: u8,
}

impl MlpI8 {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        in_dim: u16,
        mu_q10: Vec<i16>,
        inv_sd_q16: Vec<i32>,
        layers: Vec<MlpLayerI8>,
        out_w_i8: Vec<i8>,
        out_b_i32: i32,
        out_mul: i32,
        out_shift: u8,
    ) -> Result<Self, ValenceError> {
        let n = usize::from(in_dim);
        if n == 0
            || n > MAX_FEATURES
            || mu_q10.len() != n
            || inv_sd_q16.len() != n
            || layers.is_empty()
            || layers.len() > MAX_MLP_LAYERS
        {
            return Err(ValenceError::InvalidDimension("mlp dims"));
        }
        if out_shift > 31 {
            return Err(ValenceError::InvalidShift(out_shift));
        }
        let mut prev = in_dim;
        for l in &layers {
            if l.in_dim != prev {
                return Err(ValenceError::InvalidDimension("mlp chain"));
            }
            prev = l.out_dim;
        }
        if out_w_i8.len() != usize::from(prev) {
            return Err(ValenceError::InvalidDimension("mlp out_w"));
        }
        Ok(Self {
            in_dim,
            mu_q10: Cow::Owned(mu_q10),
            inv_sd_q16: Cow::Owned(inv_sd_q16),
            layers: Cow::Owned(layers),
            out_w_i8: Cow::Owned(out_w_i8),
            out_b_i32,
            out_mul,
            out_shift,
        })
    }

    pub const fn in_dim(&self) -> u16 {
        self.in_dim
    }

    pub fn mu_q10(&self) -> &[i16] {
        &self.mu_q10
    }

    pub fn inv_sd_q16(&self) -> &[i32] {
        &self.inv_sd_q16
    }

    pub fn layers(&self) -> &[MlpLayerI8] {
        &self.layers
    }

    pub fn out_w_i8(&self) -> &[i8] {
        &self.out_w_i8
    }

    pub const fn out_b_i32(&self) -> i32 {
        self.out_b_i32
    }

    pub const fn out_mul(&self) -> i32 {
        self.out_mul
    }

    pub const fn out_shift(&self) -> u8 {
        self.out_shift
    }
}
