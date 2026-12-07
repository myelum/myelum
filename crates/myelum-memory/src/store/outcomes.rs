//! Closed-loop outcome tracking (`telemetry_outcomes`) and anti-pattern rule storage
//! (`review_antipatterns`) in `<project_dir>/telemetry.db` (schema v2).
//!
//! Uses `SidecarConnection` + `telemetry.db.close.lock` fencing for all writable opens
//! (`INV-3e66e624`) and strictly read-only opens (v1-compatible) for reads.

use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::contract::{DomainError, ErrorCode};
use crate::core::preflight_diff::{
    AntipatternKind, AntipatternRule, AntipatternSeverity, builtin_antipattern_rules,
    validate_antipattern_rule,
};
use crate::core::telemetry::{
    TelemetryKind, TelemetryOutcomeInput, TelemetryOutcomeRow, validate_outcome_input,
};
use crate::store::telemetry::{
    TELEMETRY_SCHEMA_VERSION, open_telemetry_readonly, with_telemetry_writable_v2,
};
use crate::store::{map_sqlite_read_err, map_sqlite_stmt_err};

/// Seeds the 4 canonical Terra R16/R18 anti-pattern rules idempotently (`INSERT OR IGNORE`).
pub(super) fn seed_builtin_antipatterns_tx(
    tx: &Transaction<'_>,
    now_secs: i64,
) -> Result<(), DomainError> {
    let mut stmt = tx
        .prepare(
            "INSERT OR IGNORE INTO review_antipatterns
             (at, code, path_glob, tag, severity, pattern_kind, pattern, message, source_round)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .map_err(|e| map_sqlite_stmt_err(&e, "failed preparing antipattern seed query"))?;
    for rule in builtin_antipattern_rules() {
        stmt.execute(params![
            now_secs,
            rule.code,
            rule.path_glob,
            rule.tag,
            rule.severity.as_str(),
            rule.pattern_kind.as_str(),
            rule.pattern,
            rule.message,
            rule.source_round,
        ])
        .map_err(|e| map_sqlite_stmt_err(&e, "failed seeding builtin review antipattern"))?;
    }
    Ok(())
}

/// Records one validated closed-loop outcome row linked to `event_id` in `telemetry.db` (v2).
pub fn record_outcome(
    project_dir: &Path,
    input: &TelemetryOutcomeInput,
    now_secs: i64,
) -> Result<TelemetryOutcomeRow, DomainError> {
    validate_outcome_input(input)?;
    with_telemetry_writable_v2(project_dir, now_secs, |conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_stmt_err(&e, "failed starting outcome write transaction"))?;
        let passed_i64 = i64::from(input.passed_first_gate);
        let rounds_i64 = i64::from(input.terra_rounds);
        let failures_i64 = i64::from(input.ci_failures);
        tx.execute(
            "INSERT INTO telemetry_outcomes
             (at, event_id, atom_id, pr_ref, passed_first_gate, terra_rounds, ci_failures, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                now_secs,
                input.event_id,
                input.atom_id,
                input.pr_ref,
                passed_i64,
                rounds_i64,
                failures_i64,
                input.note,
            ],
        )
        .map_err(|e| map_sqlite_stmt_err(&e, "failed inserting telemetry outcome"))?;
        let id = tx.last_insert_rowid();
        let event_kind_raw: Option<String> = tx
            .query_row(
                "SELECT kind FROM elr_telemetry WHERE id = ?1",
                params![input.event_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed looking up telemetry event kind"))?;
        let event_kind = match event_kind_raw.as_deref() {
            Some(raw) => Some(
                TelemetryKind::parse(raw)
                    .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt event kind"))?,
            ),
            None => None,
        };
        tx.commit()
            .map_err(|e| map_sqlite_stmt_err(&e, "failed committing telemetry outcome"))?;
        Ok(TelemetryOutcomeRow {
            id,
            at: now_secs,
            event_id: input.event_id,
            event_kind,
            atom_id: input.atom_id.clone(),
            pr_ref: input.pr_ref.clone(),
            passed_first_gate: input.passed_first_gate,
            terra_rounds: input.terra_rounds,
            ci_failures: input.ci_failures,
            note: input.note.clone(),
        })
    })
}

/// Loads persisted outcome rows joined with `elr_telemetry.kind` using a read-only connection.
///
/// Returns an empty vector without creating any files if `telemetry.db` is missing or still v1.
pub fn load_outcomes(
    project_dir: &Path,
    kind_filter: Option<TelemetryKind>,
    since_secs: Option<i64>,
    read_only: bool,
) -> Result<Vec<TelemetryOutcomeRow>, DomainError> {
    let Some(handle) = open_telemetry_readonly(project_dir, read_only)? else {
        return Ok(Vec::new());
    };
    if handle.schema_version < TELEMETRY_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let kind_str = kind_filter.map(TelemetryKind::as_str);
    let mut stmt = handle
        .conn
        .prepare(
            "SELECT o.id, o.at, o.event_id, e.kind, o.atom_id, o.pr_ref,
                    o.passed_first_gate, o.terra_rounds, o.ci_failures, o.note
             FROM telemetry_outcomes o
             LEFT JOIN elr_telemetry e ON e.id = o.event_id
             WHERE (?1 IS NULL OR e.kind = ?1)
               AND (?2 IS NULL OR o.at >= ?2)
             ORDER BY o.at DESC, o.id DESC",
        )
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing telemetry outcomes query"))?;

    let mut out = Vec::new();
    let iter = stmt
        .query_map(params![kind_str, since_secs], decode_outcome_row)
        .map_err(|e| map_sqlite_read_err(&e, "failed querying telemetry outcomes"))?;
    for row in iter {
        let decoded = row.map_err(|e| map_sqlite_read_err(&e, "failed decoding outcome row"))??;
        out.push(decoded);
    }
    Ok(out)
}

/// Loads persisted `review_antipatterns` rules using a strictly read-only connection.
///
/// Returns an empty vector without creating any files if `telemetry.db` is missing or still v1.
pub fn load_review_antipatterns(
    project_dir: &Path,
    read_only: bool,
) -> Result<Vec<AntipatternRule>, DomainError> {
    let Some(handle) = open_telemetry_readonly(project_dir, read_only)? else {
        return Ok(Vec::new());
    };
    if handle.schema_version < TELEMETRY_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let mut stmt = handle
        .conn
        .prepare(
            "SELECT code, path_glob, tag, severity, pattern_kind, pattern, message, source_round
             FROM review_antipatterns
             ORDER BY code ASC",
        )
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing review_antipatterns query"))?;

    let mut out = Vec::new();
    let iter = stmt
        .query_map([], decode_antipattern_row)
        .map_err(|e| map_sqlite_read_err(&e, "failed querying review_antipatterns"))?;
    for row in iter {
        let decoded =
            row.map_err(|e| map_sqlite_read_err(&e, "failed decoding antipattern row"))??;
        out.push(decoded);
    }
    Ok(out)
}

/// Inserts or replaces a validated `review_antipatterns` rule in `telemetry.db` (v2).
pub fn upsert_review_antipattern(
    project_dir: &Path,
    rule: &AntipatternRule,
    now_secs: i64,
) -> Result<(), DomainError> {
    validate_antipattern_rule(rule)?;
    with_telemetry_writable_v2(project_dir, now_secs, |conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_stmt_err(&e, "failed starting antipattern write tx"))?;
        tx.execute(
            "INSERT INTO review_antipatterns
             (at, code, path_glob, tag, severity, pattern_kind, pattern, message, source_round)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(code) DO UPDATE SET
                at = excluded.at,
                path_glob = excluded.path_glob,
                tag = excluded.tag,
                severity = excluded.severity,
                pattern_kind = excluded.pattern_kind,
                pattern = excluded.pattern,
                message = excluded.message,
                source_round = excluded.source_round",
            params![
                now_secs,
                rule.code,
                rule.path_glob,
                rule.tag,
                rule.severity.as_str(),
                rule.pattern_kind.as_str(),
                rule.pattern,
                rule.message,
                rule.source_round,
            ],
        )
        .map_err(|e| map_sqlite_stmt_err(&e, "failed upserting review antipattern"))?;
        tx.commit()
            .map_err(|e| map_sqlite_stmt_err(&e, "failed committing review antipattern"))?;
        Ok(())
    })
}

fn decode_outcome_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<TelemetryOutcomeRow, DomainError>> {
    let id: i64 = r.get(0)?;
    let at: i64 = r.get(1)?;
    let event_id: i64 = r.get(2)?;
    let kind_raw: Option<String> = r.get(3)?;
    let atom_id: Option<String> = r.get(4)?;
    let pr_ref: Option<String> = r.get(5)?;
    let passed_i64: i64 = r.get(6)?;
    let rounds_i64: i64 = r.get(7)?;
    let failures_i64: i64 = r.get(8)?;
    let note: Option<String> = r.get(9)?;
    Ok((|| {
        let event_kind = match kind_raw.as_deref() {
            Some(raw) => Some(
                TelemetryKind::parse(raw)
                    .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt event kind"))?,
            ),
            None => None,
        };
        let passed_first_gate = match passed_i64 {
            0 => false,
            1 => true,
            _ => {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "corrupt passed_first_gate value",
                ));
            }
        };
        let terra_rounds = u32::try_from(rounds_i64)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt terra_rounds value"))?;
        let ci_failures = u32::try_from(failures_i64)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt ci_failures value"))?;
        Ok(TelemetryOutcomeRow {
            id,
            at,
            event_id,
            event_kind,
            atom_id,
            pr_ref,
            passed_first_gate,
            terra_rounds,
            ci_failures,
            note,
        })
    })())
}

fn decode_antipattern_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AntipatternRule, DomainError>> {
    let code: String = r.get(0)?;
    let path_glob: String = r.get(1)?;
    let tag: String = r.get(2)?;
    let sev_raw: String = r.get(3)?;
    let kind_raw: String = r.get(4)?;
    let pattern: String = r.get(5)?;
    let message: String = r.get(6)?;
    let source_round: String = r.get(7)?;
    Ok((|| {
        let severity = AntipatternSeverity::parse(&sev_raw)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt antipattern severity"))?;
        let pattern_kind = AntipatternKind::parse(&kind_raw)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt antipattern kind"))?;
        Ok(AntipatternRule {
            code,
            path_glob,
            tag,
            severity,
            pattern_kind,
            pattern,
            message,
            source_round,
        })
    })())
}
