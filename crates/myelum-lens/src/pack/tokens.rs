//! The single token estimator used for every `engram-lens pack` budget decision.
//!
//! Sizes are measured in additive "units" so that the size of a joined document is the sum of
//! its parts; one token is [`UNITS_PER_TOKEN`] units and a unit is one UTF-8 byte.

pub(crate) const TOKEN_ESTIMATOR: &str = "ceil_bytes_div_4";
pub(crate) const UNITS_PER_TOKEN: usize = 4;

/// Budget units of `text`.
pub(crate) fn units(text: &str) -> usize {
    text.len()
}

/// Whole tokens covering `units` budget units.
pub(crate) fn tokens_for(units: usize) -> usize {
    units.div_ceil(UNITS_PER_TOKEN)
}

/// Estimated tokens of `text`.
pub fn estimate_tokens(text: &str) -> usize {
    tokens_for(units(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_is_additive_and_rounds_up() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abc"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(units("ab") + units("cd"), units("abcd"));
    }
}
