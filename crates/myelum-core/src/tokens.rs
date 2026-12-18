//! Offline token counts for literal UTF-8. No special tokens, model wrapper or network.
//! The default for v1 wire compatibility is unchanged. Read operations may opt in to BPE.

use std::cell::Cell;
use std::str::FromStr;
use std::sync::OnceLock;

use crate::bpe_loader;
use crate::bpe_table::{MbtError, MbtTable};

static O200K_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/o200k_base.mbt"));
static CL100K_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cl100k_base.mbt"));

fn o200k_table() -> Result<&'static MbtTable, MbtError> {
    static TABLE: OnceLock<Result<MbtTable, MbtError>> = OnceLock::new();
    TABLE
        .get_or_init(|| MbtTable::from_static_embedded(O200K_BYTES))
        .as_ref()
        .map_err(Clone::clone)
}

fn cl100k_table() -> Result<&'static MbtTable, MbtError> {
    static TABLE: OnceLock<Result<MbtTable, MbtError>> = OnceLock::new();
    TABLE
        .get_or_init(|| MbtTable::from_static_embedded(CL100K_BYTES))
        .as_ref()
        .map_err(Clone::clone)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tokenizer {
    #[default]
    Reference,
    O200kBase,
    Cl100kBase,
    Gemma4,
}

thread_local! {
    static ACTIVE: Cell<Tokenizer> = const { Cell::new(Tokenizer::Reference) };
}

impl FromStr for Tokenizer {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "o200k_base" => Ok(Self::O200kBase),
            "cl100k_base" => Ok(Self::Cl100kBase),
            "gemma4" | "gemini4" => Ok(Self::Gemma4),
            _ => Err("expected tokenizer o200k_base, cl100k_base or gemma4"),
        }
    }
}

impl Tokenizer {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::O200kBase => "o200k_base",
            Self::Cl100kBase => "cl100k_base",
            Self::Gemma4 => "gemma4",
            Self::Reference => "ceil_bytes_div_4",
        }
    }

    /// Verify that this tokenizer's backing table is available and validated (fail-closed for external tables).
    pub fn ensure_available(self) -> Result<(), MbtError> {
        match self {
            Self::Reference => Ok(()),
            Self::O200kBase => o200k_table().map(|_| ()),
            Self::Cl100kBase => cl100k_table().map(|_| ()),
            Self::Gemma4 => bpe_loader::load_gemma4().map(|_| ()),
        }
    }

    #[must_use]
    pub fn is_available(self) -> bool {
        self.ensure_available().is_ok()
    }

    #[must_use]
    pub fn resolve_or_fallback(self) -> Self {
        if self == Self::Gemma4 && !self.is_available() {
            Self::O200kBase
        } else {
            self
        }
    }

    #[must_use]
    pub fn revision_id(self) -> String {
        match self {
            Self::Reference | Self::O200kBase | Self::Cl100kBase => "v1".to_owned(),
            Self::Gemma4 => bpe_loader::load_gemma4()
                .map(|loaded| loaded.table_rev)
                .unwrap_or_else(|_| "unavailable".to_owned()),
        }
    }

    /// Mathematically validated maximum UTF-8 bytes per single token produced by this codec.
    #[must_use]
    pub fn max_bytes_per_token(self) -> usize {
        match self {
            Self::Reference => 4,
            Self::O200kBase => o200k_table().map_or(128, MbtTable::max_piece_len),
            Self::Cl100kBase => cl100k_table().map_or(128, MbtTable::max_piece_len),
            Self::Gemma4 => {
                bpe_loader::load_gemma4().map_or(128, |loaded| loaded.table.max_piece_len())
            }
        }
    }

    /// Count ordinary UTF-8 tokens, failing closed if an external table is missing, corrupt, or untrusted.
    pub fn try_count(self, text: &str) -> Result<usize, MbtError> {
        match self {
            Self::Reference => Ok(text.len().div_ceil(4)),
            Self::O200kBase => Ok(o200k_table()?.count_ordinary(text)),
            Self::Cl100kBase => Ok(cl100k_table()?.count_ordinary(text)),
            Self::Gemma4 => Ok(bpe_loader::load_gemma4()?.table.count_ordinary(text)),
        }
    }

    /// Encode ordinary UTF-8 text into exact token IDs.
    pub fn try_encode_ordinary(self, text: &str) -> Result<Vec<u32>, MbtError> {
        match self {
            Self::Reference => Err(MbtError::UnsupportedOperation(
                "reference tokenizer does not emit token IDs",
            )),
            Self::O200kBase => Ok(o200k_table()?.encode_ordinary(text)),
            Self::Cl100kBase => Ok(cl100k_table()?.encode_ordinary(text)),
            Self::Gemma4 => Ok(bpe_loader::load_gemma4()?.table.encode_ordinary(text)),
        }
    }

    /// Encode UTF-8 text with leftmost-longest `added_tokens` splitting (Mode 1) or ordinary (Mode 0).
    pub fn try_encode_with_special(self, text: &str) -> Result<Vec<u32>, MbtError> {
        match self {
            Self::Reference => Err(MbtError::UnsupportedOperation(
                "reference tokenizer does not emit token IDs",
            )),
            Self::O200kBase => Ok(o200k_table()?.encode_ordinary(text)),
            Self::Cl100kBase => Ok(cl100k_table()?.encode_ordinary(text)),
            Self::Gemma4 => Ok(bpe_loader::load_gemma4()?.table.encode_with_special(text)),
        }
    }

    #[must_use]
    pub fn count(self, text: &str) -> usize {
        match self.try_count(text) {
            Ok(n) => n,
            Err(_) => o200k_table()
                .map(|t| t.count_ordinary(text))
                .unwrap_or_else(|_| text.len().div_ceil(4)),
        }
    }

    #[must_use]
    pub fn current() -> Self {
        ACTIVE.get()
    }

    /// Synchronous request scope. Pass the tokenizer explicitly into worker threads.
    /// Restore the previous value also on unwinding and nested calls.
    pub fn scope<T>(self, f: impl FnOnce() -> T) -> T {
        struct Reset(Tokenizer);
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE.set(self.0);
            }
        }
        let _guard = Reset(ACTIVE.replace(self));
        f()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use Tokenizer::*;
    use proptest::prelude::*;

    #[test]
    fn embedded_tables_pass_full_cryptographic_and_reachability_validation() {
        let o = MbtTable::from_static(O200K_BYTES).expect("o200k_base.mbt full validate");
        let cl = MbtTable::from_static(CL100K_BYTES).expect("cl100k_base.mbt full validate");
        assert_eq!(o.max_piece_len(), 128);
        assert_eq!(cl.max_piece_len(), 128);
        assert_eq!(O200kBase.max_bytes_per_token(), 128);
        assert_eq!(Cl100kBase.max_bytes_per_token(), 128);
        assert_eq!(Reference.max_bytes_per_token(), 4);
    }

    #[test]
    fn embedded_vocabularies_count_ordinary_text() {
        for (text, o, cl) in [
            ("", 0, 0),
            ("hello world", 2, 2),
            ("お誕生日おめでとう", 8, 9),
            ("2 + 2 = 4", 7, 7),
            ("<|endoftext|>", 7, 7),
        ] {
            assert_eq!(O200kBase.count(text), o);
            assert_eq!(Cl100kBase.count(text), cl);
        }
    }

    #[test]
    fn parses_gemma4_aliases_and_preserves_scope() {
        assert_eq!("gemma4".parse::<Tokenizer>(), Ok(Gemma4));
        assert_eq!("gemini4".parse::<Tokenizer>(), Ok(Gemma4));
        assert_eq!(Gemma4.name(), "gemma4");
        O200kBase.scope(|| {
            Cl100kBase.scope(|| assert_eq!(Tokenizer::current(), Cl100kBase));
            assert_eq!(Tokenizer::current(), O200kBase);
        });
        assert_eq!(Tokenizer::current(), Reference);
    }

    #[test]
    fn adversarial_and_repeated_run_parity_against_tiktoken_rs() {
        let o_ref = tiktoken_rs::o200k_base_singleton();
        let cl_ref = tiktoken_rs::cl100k_base_singleton();
        let mut cases: Vec<String> = vec![
            "".into(),
            " ".into(),
            "  ".into(),
            "   \r\n  \n  ".into(),
            "  \n  ".into(),
            "\r\n\r\n/".into(),
            "!\n/".into(),
            "a's a'S a'\u{017F} 's 'S '\u{017F} don't DON'T won't've I'll'd a'sa".into(),
            "\u{0301}".into(),
            "\u{0301}a".into(),
            "\u{0301}A".into(),
            "\u{0301}\u{0302}A".into(),
            "A\u{0301}A".into(),
            "中A's 中a 中\u{0301}".into(),
            "\u{01C5}abc \u{02B0}def \u{00A0} \u{2003} \u{3000}12345".into(),
            "țară ☕ 🚀 \x0Ba \x0C\t\n".into(),
            "<|endoftext|><|endofprompt|>".into(),
        ];
        for len in [
            1, 2, 3, 7, 15, 16, 31, 32, 63, 64, 65, 127, 128, 129, 255, 513, 1025, 4096,
        ] {
            for ch in [' ', '\n', '\t', 'a', '0', '='] {
                let run: String = std::iter::repeat_n(ch, len).collect();
                cases.push(run.clone());
                cases.push(format!("{run}x"));
                cases.push(format!("a{run}x"));
            }
        }
        for text in &cases {
            let o_got = O200kBase.try_encode_ordinary(text).expect("o200k encode");
            let o_exp = o_ref.encode_ordinary(text);
            assert_eq!(o_got, o_exp, "o200k ID mismatch on {text:?}");
            assert_eq!(O200kBase.count(text), o_exp.len(), "o200k count mismatch");

            let cl_got = Cl100kBase.try_encode_ordinary(text).expect("cl100k encode");
            let cl_exp = cl_ref.encode_ordinary(text);
            assert_eq!(cl_got, cl_exp, "cl100k ID mismatch on {text:?}");
            assert_eq!(
                Cl100kBase.count(text),
                cl_exp.len(),
                "cl100k count mismatch"
            );
        }
    }

    #[test]
    fn half_million_spaces_plus_x_is_exact_and_fast() {
        let mut s = " ".repeat(500_000);
        s.push('x');
        let o_ref = tiktoken_rs::o200k_base_singleton();
        let cl_ref = tiktoken_rs::cl100k_base_singleton();
        let expected_o = o_ref.encode_ordinary(&s);
        let expected_cl = cl_ref.encode_ordinary(&s);

        let start = std::time::Instant::now();
        let got_o = O200kBase.try_encode_ordinary(&s).expect("o200k 500k");
        let elapsed_o = start.elapsed();
        assert_eq!(got_o, expected_o);
        assert_eq!(O200kBase.count(&s), expected_o.len());

        let start_cl = std::time::Instant::now();
        let got_cl = Cl100kBase.try_encode_ordinary(&s).expect("cl100k 500k");
        let elapsed_cl = start_cl.elapsed();
        assert_eq!(got_cl, expected_cl);
        assert_eq!(Cl100kBase.count(&s), expected_cl.len());

        // Enforce strict speed ceiling (<5ms in release; allow generous margin only in unoptimized debug)
        let cap_ms = if cfg!(debug_assertions) { 50 } else { 5 };
        assert!(
            elapsed_o.as_millis() < cap_ms,
            "o200k 500k spaces took {elapsed_o:?}"
        );
        assert!(
            elapsed_cl.as_millis() < cap_ms,
            "cl100k 500k spaces took {elapsed_cl:?}"
        );
    }

    fn adversarial_string_strategy() -> impl Strategy<Value = String> {
        let alphabet = prop_oneof![
            4 => "[a-zA-Z0-9 '\r\n\t/!@#%^&*()_+=\\[\\]{};:,.<>?-]{0,48}",
            3 => "[\u{0000}-\u{024F}\u{0300}-\u{036F}\u{017F}\u{01C5}\u{02B0}\u{00A0}\u{2000}-\u{202F}]{0,32}",
            2 => "[ăâîșțĂÂÎȘȚ日本語한글😀🚀☕\u{200d}\u{0301}'s't're've'm'll'd\r\n ]{0,32}",
            1 => prop::string::string_regex(".{0,40}").expect("regex"),
        ];
        prop::collection::vec(alphabet, 0..4).prop_map(|parts| parts.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2500))]
        #[test]
        fn proptest_exact_token_id_and_count_parity_vs_tiktoken_rs(s in adversarial_string_strategy()) {
            let o_ref = tiktoken_rs::o200k_base_singleton();
            let cl_ref = tiktoken_rs::cl100k_base_singleton();

            let o_got = O200kBase.try_encode_ordinary(&s).expect("o200k");
            let o_exp = o_ref.encode_ordinary(&s);
            prop_assert_eq!(&o_got, &o_exp);
            prop_assert_eq!(O200kBase.count(&s), o_exp.len());

            let cl_got = Cl100kBase.try_encode_ordinary(&s).expect("cl100k");
            let cl_exp = cl_ref.encode_ordinary(&s);
            prop_assert_eq!(&cl_got, &cl_exp);
            prop_assert_eq!(Cl100kBase.count(&s), cl_exp.len());
        }
    }
}
