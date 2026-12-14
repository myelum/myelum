//! Shared strict SQL multi-word keyword operator state machine (`PendingKw`), postfix null-test
//! recognition (`ISNULL`/`NOTNULL`), and `LIMIT`/`OFFSET` clause validators.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::is_other;
use crate::source::sql_assign_kw::{is_interval_unit_kw, split_top_level_commas};
use crate::source::sql_assign_special::validate_special_paren;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{find_matching_rparen, read_object_name, validate_strict_expr_slice};

/// Multi-word keyword operator continuation state after an expression value.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum PendingKw {
    #[default]
    None,
    /// After `<expr> NOT`: must see `IN`, `BETWEEN`, `LIKE`, `ILIKE`, `SIMILAR`, `REGEXP`,
    /// `RLIKE`, `GLOB`, `MATCH`, `MEMBER`, or `SUBMULTISET` (plus DDL modifiers if non-strict).
    NotInfix,
    /// After `<expr> IS`: accepts `NOT`, `DISTINCT`, or any operand (SQLite `1 IS 2`, `IS NULL`).
    Is,
    /// After `<expr> IS NOT`: accepts `DISTINCT`, or any operand (`1 IS NOT 2`, `IS NOT NULL`).
    IsNot,
    /// After `IS [NOT] DISTINCT`: must see `FROM`.
    Distinct,
    /// After `[NOT] SIMILAR`: must see `TO`.
    Similar,
    /// After `SOUNDS`: must see `LIKE`.
    Sounds,
    /// After `AT`: must see `TIME` (for `AT TIME ZONE`) or `LOCAL` (complete value).
    At,
    /// After `AT TIME`: must see `ZONE`.
    AtTime,
    /// After `WITHIN`: must see `GROUP`.
    Within,
    /// After `FILTER` or `WITHIN GROUP`: must see `(`.
    ExpectLParen,
    /// After `OVER`: must see `(` or a window identifier (`Word` / `QuotedIdent`).
    Over,
    /// After `[NOT] BETWEEN`: optional `SYMMETRIC` / `ASYMMETRIC`, else normal operand.
    Between,
    /// After `[NOT] IN`: accepts SQLite empty `()` list or any normal operand/subquery.
    In,
    /// After `[NOT] MEMBER` / `SUBMULTISET`: optional `OF`, else normal operand.
    OptionalOf,
}

/// Outcome of stepping a `TokKind::Word` while `PendingKw != PendingKw::None`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum PendingWordAction {
    /// Consumed keyword; continue expecting an operand in the next `PendingKw` state.
    Open(PendingKw),
    /// Consumed keyword that completes the value expression (e.g. `AT LOCAL`, `OVER w`).
    CompleteValue,
    /// Optional pending state did not match; clear pending and process the word as a normal operand.
    FallthroughOperand,
}

impl PendingKw {
    /// Returns `true` when `(` is syntactically permitted in this pending state.
    pub(super) const fn allows_lparen(self) -> bool {
        matches!(
            self,
            Self::None
                | Self::Is
                | Self::IsNot
                | Self::Between
                | Self::In
                | Self::OptionalOf
                | Self::ExpectLParen
                | Self::Over
        )
    }

    /// Returns `true` when a `Number`, `StringLit`, or `QuotedIdent` token is permitted here.
    pub(super) const fn allows_atom(self, kind: TokKind) -> bool {
        match self {
            Self::None | Self::Is | Self::IsNot | Self::Between | Self::In | Self::OptionalOf => {
                true
            }
            Self::Over => matches!(kind, TokKind::QuotedIdent),
            _ => false,
        }
    }

    /// Returns `true` when an operator, `[`, or `CASE` expression can start in this pending state.
    pub(super) const fn allows_expr_start(self) -> bool {
        matches!(
            self,
            Self::None | Self::Is | Self::IsNot | Self::Between | Self::In | Self::OptionalOf
        )
    }
}

/// Classifies an infix expression keyword appearing immediately after a value, returning the
/// required `PendingKw` continuation state if recognized.
pub(super) fn classify_infix_kw(w: &str) -> Option<PendingKw> {
    if w.eq_ignore_ascii_case("NOT") {
        Some(PendingKw::NotInfix)
    } else if w.eq_ignore_ascii_case("IS") {
        Some(PendingKw::Is)
    } else if w.eq_ignore_ascii_case("BETWEEN") {
        Some(PendingKw::Between)
    } else if w.eq_ignore_ascii_case("IN") {
        Some(PendingKw::In)
    } else if w.eq_ignore_ascii_case("SIMILAR") {
        Some(PendingKw::Similar)
    } else if w.eq_ignore_ascii_case("SOUNDS") {
        Some(PendingKw::Sounds)
    } else if w.eq_ignore_ascii_case("AT") {
        Some(PendingKw::At)
    } else if w.eq_ignore_ascii_case("WITHIN") {
        Some(PendingKw::Within)
    } else if w.eq_ignore_ascii_case("FILTER") {
        Some(PendingKw::ExpectLParen)
    } else if w.eq_ignore_ascii_case("OVER") {
        Some(PendingKw::Over)
    } else if w.eq_ignore_ascii_case("MEMBER") || w.eq_ignore_ascii_case("SUBMULTISET") {
        Some(PendingKw::OptionalOf)
    } else if is_simple_infix_kw(w) {
        Some(PendingKw::None)
    } else {
        None
    }
}

fn is_simple_infix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const SIMPLE: &[&str] = &[
        "AND", "OR", "XOR", "LIKE", "ILIKE", "REGEXP", "RLIKE", "GLOB", "MATCH", "ESCAPE",
        "COLLATE", "DIV", "MOD",
    ];
    SIMPLE.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

/// Returns `true` when `FILTER`/`OVER` appears as an ordinary prefix function call
/// (`PendingKw::None`) rather than a postfix aggregate/window clause (`ExpectLParen`/`Over`).
pub(super) fn is_prefix_non_clause_call(pending: PendingKw, w: &str) -> bool {
    pending == PendingKw::None
        && (w.eq_ignore_ascii_case("FILTER") || w.eq_ignore_ascii_case("OVER"))
}

/// Returns `true` for SQLite/PostgreSQL postfix null-test keywords (`ISNULL`, `NOTNULL`).
pub(super) fn is_postfix_null_kw(w: &str) -> bool {
    w.eq_ignore_ascii_case("ISNULL") || w.eq_ignore_ascii_case("NOTNULL")
}

/// Returns `true` for genuine unary/subquery prefix keywords valid at operand start.
pub(super) fn is_strict_prefix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const PREFIX: &[&str] = &[
        "NOT", "EXISTS", "ANY", "ALL", "SOME", "UNIQUE", "BINARY", "NATIONAL", "NCHAR",
    ];
    PREFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

/// Returns `true` for reserved infix-only keywords forbidden at strict operand start.
pub(super) fn is_infix_only_reserved_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const RESERVED: &[&str] = &[
        "AND", "OR", "XOR", "IS", "IN", "BETWEEN", "LIKE", "ILIKE", "SIMILAR",
    ];
    RESERVED.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

/// Returns `true` for clause keywords allowed after a value only in non-strict clause/DDL slices
/// (e.g. `SELECT 1 AS a`, `CREATE TABLE ... PARTITION BY ...`) and forbidden in strict scalars.
pub(super) fn is_non_strict_dangling_kw(w: &str) -> bool {
    w.eq_ignore_ascii_case("AS")
        || w.eq_ignore_ascii_case("PARTITION")
        || w.eq_ignore_ascii_case("FROM")
}

/// Steps a `TokKind::Word` while `pending != PendingKw::None`.
pub(super) fn step_pending_word(
    pending: PendingKw,
    w: &str,
    strict_here: bool,
) -> Result<PendingWordAction, FileSkipReason> {
    match pending {
        PendingKw::None => Ok(PendingWordAction::FallthroughOperand),
        PendingKw::NotInfix => step_not_infix(w, strict_here),
        PendingKw::Is => {
            if w.eq_ignore_ascii_case("NOT") {
                Ok(PendingWordAction::Open(PendingKw::IsNot))
            } else if w.eq_ignore_ascii_case("DISTINCT") {
                Ok(PendingWordAction::Open(PendingKw::Distinct))
            } else {
                Ok(PendingWordAction::FallthroughOperand)
            }
        }
        PendingKw::IsNot => {
            if w.eq_ignore_ascii_case("DISTINCT") {
                Ok(PendingWordAction::Open(PendingKw::Distinct))
            } else {
                Ok(PendingWordAction::FallthroughOperand)
            }
        }
        PendingKw::Distinct => w
            .eq_ignore_ascii_case("FROM")
            .then_some(PendingWordAction::Open(PendingKw::None))
            .ok_or(FileSkipReason::ParseError),
        PendingKw::Similar => w
            .eq_ignore_ascii_case("TO")
            .then_some(PendingWordAction::Open(PendingKw::None))
            .ok_or(FileSkipReason::ParseError),
        PendingKw::Sounds => w
            .eq_ignore_ascii_case("LIKE")
            .then_some(PendingWordAction::Open(PendingKw::None))
            .ok_or(FileSkipReason::ParseError),
        PendingKw::At => {
            if w.eq_ignore_ascii_case("TIME") {
                Ok(PendingWordAction::Open(PendingKw::AtTime))
            } else if w.eq_ignore_ascii_case("LOCAL") {
                Ok(PendingWordAction::CompleteValue)
            } else {
                Err(FileSkipReason::ParseError)
            }
        }
        PendingKw::AtTime => w
            .eq_ignore_ascii_case("ZONE")
            .then_some(PendingWordAction::Open(PendingKw::None))
            .ok_or(FileSkipReason::ParseError),
        PendingKw::Within => w
            .eq_ignore_ascii_case("GROUP")
            .then_some(PendingWordAction::Open(PendingKw::ExpectLParen))
            .ok_or(FileSkipReason::ParseError),
        PendingKw::ExpectLParen => Err(FileSkipReason::ParseError),
        PendingKw::Over => (!is_infix_only_reserved_kw(w) && !w.eq_ignore_ascii_case("NOT"))
            .then_some(PendingWordAction::CompleteValue)
            .ok_or(FileSkipReason::ParseError),
        PendingKw::Between => {
            if w.eq_ignore_ascii_case("SYMMETRIC") || w.eq_ignore_ascii_case("ASYMMETRIC") {
                Ok(PendingWordAction::Open(PendingKw::None))
            } else {
                Ok(PendingWordAction::FallthroughOperand)
            }
        }
        PendingKw::In => Ok(PendingWordAction::FallthroughOperand),
        PendingKw::OptionalOf => {
            if w.eq_ignore_ascii_case("OF") {
                Ok(PendingWordAction::Open(PendingKw::None))
            } else {
                Ok(PendingWordAction::FallthroughOperand)
            }
        }
    }
}

fn step_not_infix(w: &str, strict_here: bool) -> Result<PendingWordAction, FileSkipReason> {
    #[rustfmt::skip]
    const SIMPLE_AFTER_NOT: &[&str] = &[
        "LIKE", "ILIKE", "REGEXP", "RLIKE", "GLOB", "MATCH",
    ];
    if SIMPLE_AFTER_NOT.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
        return Ok(PendingWordAction::Open(PendingKw::None));
    }
    if w.eq_ignore_ascii_case("IN") {
        return Ok(PendingWordAction::Open(PendingKw::In));
    }
    if w.eq_ignore_ascii_case("BETWEEN") {
        return Ok(PendingWordAction::Open(PendingKw::Between));
    }
    if w.eq_ignore_ascii_case("SIMILAR") {
        return Ok(PendingWordAction::Open(PendingKw::Similar));
    }
    if w.eq_ignore_ascii_case("MEMBER") || w.eq_ignore_ascii_case("SUBMULTISET") {
        return Ok(PendingWordAction::Open(PendingKw::OptionalOf));
    }
    if w.eq_ignore_ascii_case("NULL") {
        return Ok(PendingWordAction::CompleteValue);
    }
    if !strict_here {
        #[rustfmt::skip]
        const DDL_AFTER_NOT: &[&str] = &[
            "VALID", "ENFORCED", "DEFERRABLE", "DISTINCT", "DETERMINISTIC", "MATERIALIZED",
        ];
        if DDL_AFTER_NOT.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
            return Ok(PendingWordAction::CompleteValue);
        }
        if w.eq_ignore_ascii_case("EXISTS") {
            return Ok(PendingWordAction::Open(PendingKw::None));
        }
    }
    Err(FileSkipReason::ParseError)
}

/// Validates a SQL `OFFSET <expr> [ROW | ROWS]` clause body, rejecting bare `OFFSET ROW`/`ROWS`
/// and top-level comma lists.
pub(super) fn validate_offset_clause(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let last_is_row = body
        .last()
        .is_some_and(|t| is_word_ci(source, *t, "ROW") || is_word_ci(source, *t, "ROWS"));
    let expr = if last_is_row {
        &body[..body.len() - 1]
    } else {
        body
    };
    validate_strict_expr_slice(source, expr, deadline)
}

/// Validates a SQL `LIMIT <expr>` or MySQL/SQLite `LIMIT <offset>, <count>` clause body, rejecting
/// empty items, 3+ comma-separated items, or adjacent operands.
pub(super) fn validate_limit_clause(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if body.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let parts = split_top_level_commas(source, body, deadline)?;
    if parts.len() > 2 {
        return Err(FileSkipReason::ParseError);
    }
    for part in parts {
        validate_strict_expr_slice(source, part, deadline)?;
    }
    Ok(())
}

/// Returns `true` when `tok` can begin a SQL expression operand (word, literal, `(`, unary op).
pub(super) fn can_start_operand(source: &str, tok: Tok) -> bool {
    matches!(
        tok.kind,
        TokKind::Word
            | TokKind::QuotedIdent
            | TokKind::StringLit
            | TokKind::Number
            | TokKind::LParen
    ) || (tok.kind == TokKind::Other
        && matches!(
            &source[tok.start..tok.end],
            "+" | "-" | "~" | "!" | "[" | "$" | ":" | "@" | "#" | "?"
        ))
}

/// Returns `true` when `slice[i]` continues a compound `INTERVAL` expression (call/member/index).
pub(super) fn next_continues_interval(source: &str, slice: &[Tok], i: usize) -> bool {
    let tok = slice[i];
    if tok.kind == TokKind::Word
        && (is_word_ci(source, tok, "CASE") || is_word_ci(source, tok, "END"))
    {
        return false;
    }
    slice.get(i + 1).is_some_and(|n| {
        matches!(n.kind, TokKind::LParen | TokKind::Dot) || is_other(source, *n, "[")
    })
}

/// Returns `true` when the token immediately following `slice[i]` is a SQL `INTERVAL` unit.
pub(super) fn next_is_interval_unit(source: &str, slice: &[Tok], i: usize) -> bool {
    slice
        .get(i + 1)
        .is_some_and(|n| n.kind == TokKind::Word && is_interval_unit_kw(&source[n.start..n.end]))
}

/// Validates a `WINDOW w1 AS (...), w2 AS (...)` clause body.
pub(super) fn validate_window_clause(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if body.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let (mut i, mut steps) = (0usize, 0usize);
    loop {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let (_, name_end) =
            read_object_name(source, body, i, deadline)?.ok_or(FileSkipReason::ParseError)?;
        let as_ok = body
            .get(name_end + 1)
            .is_some_and(|t| is_word_ci(source, *t, "AS"));
        if !as_ok || body.get(name_end + 2).map(|t| t.kind) != Some(TokKind::LParen) {
            return Err(FileSkipReason::ParseError);
        }
        let close = find_matching_rparen(body, name_end + 2, deadline)?;
        validate_special_paren(source, "OVER", &body[name_end + 3..close], 1, deadline)?;
        i = close + 1;
        if i == body.len() {
            return Ok(());
        }
        if body[i].kind != TokKind::Comma || i + 1 >= body.len() {
            return Err(FileSkipReason::ParseError);
        }
        i += 1;
    }
}

/// Returns `true` when `tokens[i]` is an expression-embedded keyword (`IS [NOT] DISTINCT FROM`,
/// `WITHIN GROUP`, or non-upsert `ON`) that must not split an enclosing clause.
pub(super) fn is_non_boundary_expr_kw(
    source: &str,
    tokens: &[Tok],
    start: usize,
    i: usize,
    upsert_only_on: bool,
) -> bool {
    if is_word_ci(source, tokens[i], "FROM")
        && i >= start + 2
        && is_word_ci(source, tokens[i - 1], "DISTINCT")
        && (is_word_ci(source, tokens[i - 2], "IS")
            || (i >= start + 3
                && is_word_ci(source, tokens[i - 2], "NOT")
                && is_word_ci(source, tokens[i - 3], "IS")))
    {
        return true;
    }
    if is_word_ci(source, tokens[i], "GROUP")
        && i > start
        && is_word_ci(source, tokens[i - 1], "WITHIN")
    {
        return true;
    }
    upsert_only_on && is_word_ci(source, tokens[i], "ON") && !is_upsert_on(source, tokens, i)
}

/// Returns `true` when `ON` at `tokens[i]` begins `ON CONFLICT` or `ON DUPLICATE`.
pub(super) fn is_upsert_on(source: &str, tokens: &[Tok], i: usize) -> bool {
    tokens
        .get(i + 1)
        .is_some_and(|n| is_word_ci(source, *n, "CONFLICT") || is_word_ci(source, *n, "DUPLICATE"))
}

pub(super) fn is_clause_str_prefix(w: &str) -> bool {
    #[rustfmt::skip]
    const KWS: &[&str] = &[
        "DEFAULT", "COMMENT", "ESCAPE", "SEPARATOR", "FORMAT", "DELIMITER", "QUOTE", "NULL",
        "ENCODING", "LOCALE", "CHARSET", "COLLATE", "IDENTIFIED", "PASSWORD", "USING", "BY", "TO",
        "FOR", "AS", "ON", "WITH", "CHECK", "LIKE", "ILIKE", "REGEXP", "RLIKE", "GLOB", "MATCH",
        "IN", "FROM", "PLACING", "LEADING", "TRAILING", "BOTH", "VALUE", "KEY", "RETURNING",
        "ZONE",
    ];
    KWS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}
