//! Embedded frozen Noci / Valence v1.0 & v1.1 Polyglot weights, pre-baked zero-alloc static models, and SHA-256.

use crate::NociProfile;
pub use crate::codec::sha256_hex;
use crate::model::{ValenceError, ValenceModel};

pub const SMALL_WEIGHTS_BYTES: &[u8] =
    include_bytes!("../weights/valence_small_zv_fulldev9.valence1");
pub const NANO_WEIGHTS_BYTES: &[u8] =
    include_bytes!("../weights/valence_nano_7kb_fulldev9.valence1");
pub const V11_SMALL_WEIGHTS_BYTES: &[u8] =
    include_bytes!("../weights/valence_v11_polyglot_small.valence1");
pub const V11_NANO_WEIGHTS_BYTES: &[u8] =
    include_bytes!("../weights/valence_v11_polyglot_nano.valence1");

pub const SMALL_WEIGHTS_SHA256: &str =
    "12282c4da2e75a29b43f193c82ed93b0d188cd775ea90e5894ff1272af38424e";
pub const NANO_WEIGHTS_SHA256: &str =
    "caa302e6977ed28ee5bd32b121a38c83cefbba7f368c7e22516bca3bf4b1fd8f";
pub const V11_SMALL_WEIGHTS_SHA256: &str =
    "d7b6cfd596fed1733915f43ae9076ae6d7be9e3e8b86384cb0651b521373ed71";
pub const V11_NANO_WEIGHTS_SHA256: &str =
    "7a1077314ef8e21c3395b359ca16bfb34dd3cb1636384ef0c188e2dae2917c4d";

mod static_models {
    use std::borrow::Cow;

    #[allow(unused_imports)]
    use crate::model::{
        ActMode, CalibLut256, FusionQ16, MlpI8, MlpLayerI8, OdtBounds, OdtForestI8, OdtTreeI8,
        ValenceModel, VocabI8,
    };
    use crate::tables::FeatureSet;

    include!(concat!(env!("OUT_DIR"), "/static_models.rs"));
}

#[must_use]
pub const fn embedded_weight_bytes(profile: NociProfile) -> &'static [u8] {
    match profile {
        NociProfile::Small => SMALL_WEIGHTS_BYTES,
        NociProfile::Nano => NANO_WEIGHTS_BYTES,
        NociProfile::V11Small => V11_SMALL_WEIGHTS_BYTES,
        NociProfile::V11Nano => V11_NANO_WEIGHTS_BYTES,
    }
}

#[must_use]
pub const fn expected_weight_sha256(profile: NociProfile) -> &'static str {
    match profile {
        NociProfile::Small => SMALL_WEIGHTS_SHA256,
        NociProfile::Nano => NANO_WEIGHTS_SHA256,
        NociProfile::V11Small => V11_SMALL_WEIGHTS_SHA256,
        NociProfile::V11Nano => V11_NANO_WEIGHTS_SHA256,
    }
}

/// Returns the pre-baked `&'static` [`ValenceModel`] for `profile` with zero heap allocations.
pub fn embedded_model(profile: NociProfile) -> Result<&'static ValenceModel, ValenceError> {
    Ok(match profile {
        NociProfile::Small => &static_models::SMALL,
        NociProfile::Nano => &static_models::NANO,
        NociProfile::V11Small => &static_models::V11_SMALL,
        NociProfile::V11Nano => &static_models::V11_NANO,
    })
}
