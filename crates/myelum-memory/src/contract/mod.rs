//! Wire contract facade: request decoding, validation, canonical JSON, budgets, and cursors.

pub mod budget;
pub(crate) mod cl100k;
mod cl100k_bpe;
pub mod cursor;
pub mod fields;
pub mod json;
mod operations;
pub mod requests;
mod requests_session;
pub mod requests_v16;
pub mod responses;
mod responses_activity;
mod responses_impact;
mod responses_resume;
pub mod responses_v16;
pub mod secrets;
pub mod types;
pub mod types_v16;
pub mod validate;
mod validate_ops;
mod validate_v11;

pub use budget::{
    BudgetProfile, DEFAULT_BOOT_BYTES, DEFAULT_BOOT_TOKENS, DEFAULT_OP_BYTES, DEFAULT_OP_TOKENS,
    DEFAULT_OUTLINE_BYTES, DEFAULT_OUTLINE_TOKENS, EffectiveBudget, EnvelopeMeasurement,
    MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS,
    PIN_ADMISSION_MAX_BYTES, PIN_ADMISSION_MAX_TOKENS, check_pin_admission, count_tokens,
    encode_envelope_if_fits, encode_envelope_with_lf, fits, resolve_budget, retry_hint,
};
pub use cursor::{CursorPayload, decode_cursor, encode_cursor};
pub use json::{
    CanonicalValue, MAX_INPUT_BYTES, MAX_JSON_DEPTH, StrictJsonError, canonical_obj,
    canonical_to_serde_value, parse_strict_json, to_canonical_json,
};
pub use requests::*;
pub use requests_v16::*;
pub use responses::*;
pub use responses_impact::*;
pub use responses_v16::*;
pub use secrets::{SecretMatch, detect_secret};
pub use types::*;
pub use types_v16::*;
pub use validate::{decode_and_validate_request, decode_mcp_tool_call, validate_request};
pub(crate) use validate_ops::validate_stored_evidence;
pub use validate_v11::{MAX_HANDOFF_FILES, validate_handoff_readable_within_server_max};

/// Budget an error envelope must fit when the caller negotiated none.
const ERROR_FLOOR: EffectiveBudget = EffectiveBudget {
    tokens: MIN_BUDGET_TOKENS,
    bytes: MIN_BUDGET_BYTES,
};

/// True when `err` keeps its own message under the server floor, so callers adding variable text
/// can bound it instead of losing the whole message.
#[must_use]
pub fn error_fits_floor(err: &DomainError) -> bool {
    encode_envelope_with_lf(&err.to_envelope(false)).is_ok_and(|(_, meas)| fits(meas, ERROR_FLOOR))
}

/// Serializes an error envelope guaranteed to fit within a budget ceiling (or server floor),
/// dropping optional `details` and falling back to a short fixed message if needed.
#[must_use]
pub fn format_error_envelope(err: &DomainError, budget: Option<EffectiveBudget>) -> String {
    let target = budget.unwrap_or(ERROR_FLOOR);
    let with_details = err.to_envelope(true);
    if let Ok((encoded, meas)) = encode_envelope_with_lf(&with_details)
        && fits(meas, target)
    {
        return encoded;
    }
    let bare = err.to_envelope(false);
    if let Ok((encoded, meas)) = encode_envelope_with_lf(&bare)
        && fits(meas, target)
    {
        return encoded;
    }
    let short = DomainError::new(err.code, "Request failed.").to_envelope(false);
    match encode_envelope_with_lf(&short) {
        Ok((encoded, _)) => encoded,
        Err(_) => "{\"v\":1,\"ok\":false,\"error\":{\"code\":\"internal_error\",\"message\":\"Serialization failed.\",\"retryable\":false}}\n".to_owned(),
    }
}

/// Fixed short error envelope for malformed or sub-minimum budgets (`< 128` tokens or `< 512` bytes).
#[must_use]
pub fn fixed_budget_floor_error() -> String {
    "{\"v\":1,\"ok\":false,\"error\":{\"code\":\"budget_too_small\",\"message\":\"Minimum budget is 128 tokens and 512 bytes.\",\"retryable\":false}}\n".to_owned()
}
