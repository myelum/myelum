//! Offline token counts for literal UTF-8. No special tokens, model wrapper or network.
//! The default for v1 wire compatibility is unchanged. Read operations may opt in to BPE.

use std::{cell::Cell, str::FromStr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tokenizer {
    #[default]
    Reference,
    O200kBase,
    Cl100kBase,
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
            _ => Err("expected tokenizer o200k_base or cl100k_base"),
        }
    }
}

impl Tokenizer {
    pub fn name(self) -> &'static str {
        match self {
            Self::O200kBase => "o200k_base",
            Self::Cl100kBase => "cl100k_base",
            Self::Reference => "ceil_bytes_div_4",
        }
    }

    pub fn count(self, text: &str) -> usize {
        match self {
            Self::O200kBase => tiktoken_rs::o200k_base_singleton().count_ordinary(text),
            Self::Cl100kBase => tiktoken_rs::cl100k_base_singleton().count_ordinary(text),
            Self::Reference => text.len().div_ceil(4),
        }
    }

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
mod tests {
    use super::Tokenizer::*;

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
    fn selection_is_scoped() {
        O200kBase.scope(|| {
            Cl100kBase.scope(|| assert_eq!(Tokenizer::current(), Cl100kBase));
            assert_eq!(Tokenizer::current(), O200kBase);
        });
        assert_eq!(Tokenizer::current(), Reference);
    }
    use super::Tokenizer;
}
