//! Keyword lookup tables for strict SQL `SET` RHS scalar expression validation.

pub(super) fn is_rhs_infix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const INFIX: &[&str] = &[
        "AND", "OR", "XOR", "IS", "NOT", "IN", "BETWEEN", "LIKE", "ILIKE", "SIMILAR", "REGEXP",
        "RLIKE", "GLOB", "MATCH", "ESCAPE", "COLLATE", "AT", "DIV", "MOD", "SOUNDS", "OVER",
        "FILTER", "WITHIN", "MEMBER", "SUBMULTISET",
    ];
    INFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_rhs_prefix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const PREFIX: &[&str] = &[
        "NOT", "EXISTS", "ANY", "ALL", "SOME", "UNIQUE", "DISTINCT", "FROM", "TO", "GROUP",
        "SIMILAR", "LIKE", "ILIKE", "IN", "BETWEEN", "IS", "ESCAPE", "COLLATE", "AT", "SOUNDS",
        "REGEXP", "RLIKE", "GLOB", "MATCH", "OPERATOR", "ONLY", "LATERAL", "ARRAY", "ROW",
        "STRUCT", "MAP", "BINARY", "NATIONAL", "NCHAR",
    ];
    PREFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_type_lit_prefix(w: &str) -> bool {
    #[rustfmt::skip]
    const TYPES: &[&str] = &[
        "DATE", "TIME", "TIMESTAMP", "INTERVAL", "NUMERIC", "DECIMAL", "JSON", "JSONB", "UUID",
        "INET", "CIDR", "BYTEA", "BIT", "VARBIT", "CHAR", "VARCHAR", "TEXT", "INT", "INTEGER",
        "BIGINT", "SMALLINT", "FLOAT", "REAL", "DOUBLE", "BOOLEAN", "BOOL", "CHARACTER",
    ];
    TYPES.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_type_lit_continuation(w: &str) -> bool {
    #[rustfmt::skip]
    const CONT: &[&str] = &["WITH", "WITHOUT", "TIME", "ZONE", "PRECISION", "VARYING", "LOCAL"];
    CONT.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_cast_type_continuation(w: &str) -> bool {
    #[rustfmt::skip]
    const CONT: &[&str] = &[
        "PRECISION", "VARYING", "WITH", "WITHOUT", "TIME", "ZONE", "UNSIGNED", "SIGNED",
        "CHARACTER", "SET", "INT", "INTEGER", "DOUBLE", "LOCAL",
    ];
    CONT.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_interval_unit_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const UNITS: &[&str] = &[
        "YEAR", "YEARS", "QUARTER", "QUARTERS", "MONTH", "MONTHS", "WEEK", "WEEKS", "DAY", "DAYS",
        "HOUR", "HOURS", "MINUTE", "MINUTES", "SECOND", "SECONDS", "MILLISECOND", "MILLISECONDS",
        "MICROSECOND", "MICROSECONDS", "SECOND_MICROSECOND", "MINUTE_MICROSECOND", "MINUTE_SECOND",
        "HOUR_MICROSECOND", "HOUR_SECOND", "HOUR_MINUTE", "DAY_MICROSECOND", "DAY_SECOND",
        "DAY_MINUTE", "DAY_HOUR", "YEAR_MONTH",
    ];
    UNITS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}
