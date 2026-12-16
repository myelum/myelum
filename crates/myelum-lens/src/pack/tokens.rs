//! Additive byte offsets for placement and the active tokenizer for final reports.
//!
//! Sizes are measured in additive "units" so that the size of a joined document is the sum of
//! its parts. Only the v1 reference uses a fixed number of bytes per token.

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
    myelum_core::tokens::Tokenizer::current().count(text)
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
