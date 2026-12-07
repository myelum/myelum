//! RT3a: built-in predicate evaluation over injected facts.

use crate::contract::{Predicate, PredicateKind, PredicateStatus};

/// Live worktree facts needed to evaluate one built-in predicate. `None` means the fact
/// could not be verified (missing access, oversize input, busy cache), never a guess.
pub trait PredicateFacts {
    /// Whether a confined regular file exists at `path`.
    fn path_exists(&self, path: &str) -> Option<bool>;
    /// Whether the verified outline of `path` contains a symbol named `symbol`.
    fn symbol_exists(&self, path: &str, symbol: &str) -> Option<bool>;
    /// Whether the exact literal bytes occur in the text of `path`.
    fn literal_present(&self, path: &str, literal: &str) -> Option<bool>;
}

/// Evaluates one inert predicate against live facts; unverifiable facts and missing
/// variant fields yield `Unknown`. Stored text is never executed.
#[must_use]
pub fn evaluate(pred: &Predicate, facts: &dyn PredicateFacts) -> PredicateStatus {
    let observed = match pred.kind {
        PredicateKind::PathExists => facts.path_exists(&pred.path),
        PredicateKind::PathAbsent => facts.path_exists(&pred.path).map(|v| !v),
        PredicateKind::SymbolExists => pred
            .symbol
            .as_deref()
            .and_then(|sym| facts.symbol_exists(&pred.path, sym)),
        PredicateKind::SymbolAbsent => pred
            .symbol
            .as_deref()
            .and_then(|sym| facts.symbol_exists(&pred.path, sym))
            .map(|v| !v),
        PredicateKind::LiteralAbsent => pred
            .literal
            .as_deref()
            .and_then(|lit| facts.literal_present(&pred.path, lit))
            .map(|v| !v),
    };
    match observed {
        Some(true) => PredicateStatus::Holds,
        Some(false) => PredicateStatus::Violated,
        None => PredicateStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{PredicateFacts, evaluate};
    use crate::contract::{Predicate, PredicateKind, PredicateStatus};

    /// Canned tri-state answers; each field feeds exactly one trait method.
    struct FakeFacts {
        path: Option<bool>,
        symbol: Option<bool>,
        literal: Option<bool>,
    }

    impl PredicateFacts for FakeFacts {
        fn path_exists(&self, _path: &str) -> Option<bool> {
            self.path
        }
        fn symbol_exists(&self, _path: &str, _symbol: &str) -> Option<bool> {
            self.symbol
        }
        fn literal_present(&self, _path: &str, _literal: &str) -> Option<bool> {
            self.literal
        }
    }

    fn pred(kind: PredicateKind) -> Predicate {
        Predicate {
            kind,
            path: "src/p.rs".to_owned(),
            symbol: Some("guard".to_owned()),
            literal: Some("FORBIDDEN".to_owned()),
        }
    }

    fn facts(path: Option<bool>, symbol: Option<bool>, literal: Option<bool>) -> FakeFacts {
        FakeFacts {
            path,
            symbol,
            literal,
        }
    }

    #[test]
    fn positive_kinds_map_observed_to_verdict() {
        use PredicateKind as K;
        use PredicateStatus as S;
        for (kind, observed, expected) in [
            (K::PathExists, Some(true), S::Holds),
            (K::PathExists, Some(false), S::Violated),
            (K::PathExists, None, S::Unknown),
            (K::SymbolExists, Some(true), S::Holds),
            (K::SymbolExists, Some(false), S::Violated),
            (K::SymbolExists, None, S::Unknown),
        ] {
            let f = facts(observed, observed, observed);
            assert_eq!(evaluate(&pred(kind), &f), expected, "{kind:?} {observed:?}");
        }
    }

    #[test]
    fn absent_kinds_negate_observed() {
        use PredicateKind as K;
        use PredicateStatus as S;
        for (kind, observed, expected) in [
            (K::PathAbsent, Some(true), S::Violated),
            (K::PathAbsent, Some(false), S::Holds),
            (K::PathAbsent, None, S::Unknown),
            (K::SymbolAbsent, Some(true), S::Violated),
            (K::SymbolAbsent, Some(false), S::Holds),
            (K::SymbolAbsent, None, S::Unknown),
            (K::LiteralAbsent, Some(true), S::Violated),
            (K::LiteralAbsent, Some(false), S::Holds),
            (K::LiteralAbsent, None, S::Unknown),
        ] {
            let f = facts(observed, observed, observed);
            assert_eq!(evaluate(&pred(kind), &f), expected, "{kind:?} {observed:?}");
        }
    }

    #[test]
    fn missing_variant_field_is_unknown_not_a_guess() {
        let f = facts(Some(true), Some(true), Some(true));
        let mut no_symbol = pred(PredicateKind::SymbolExists);
        no_symbol.symbol = None;
        assert_eq!(evaluate(&no_symbol, &f), PredicateStatus::Unknown);
        let mut no_literal = pred(PredicateKind::LiteralAbsent);
        no_literal.literal = None;
        assert_eq!(evaluate(&no_literal, &f), PredicateStatus::Unknown);
    }

    #[test]
    fn each_kind_reads_only_its_own_fact() {
        // Path kinds must not consult symbol/literal facts and vice versa.
        let only_path = facts(Some(false), None, None);
        assert_eq!(
            evaluate(&pred(PredicateKind::PathExists), &only_path),
            PredicateStatus::Violated
        );
        let only_symbol = facts(None, Some(false), None);
        assert_eq!(
            evaluate(&pred(PredicateKind::SymbolAbsent), &only_symbol),
            PredicateStatus::Holds
        );
        let only_literal = facts(None, None, Some(true));
        assert_eq!(
            evaluate(&pred(PredicateKind::LiteralAbsent), &only_literal),
            PredicateStatus::Violated
        );
    }
}
