//! RT2a: evidence anchoring — live span-relocation probes and outline-backed anchor resolution.

use std::time::{Duration, Instant};

use crate::contract::{
    DomainError, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef, SkippedCounts,
    validate_relative_path,
};
use crate::source::git::hash_working_blob;
use crate::source::parser;
use crate::source::paths::{
    FileSkipReason, SourceLanguage, VerifiedFileRead, language_for_path, read_confined_file,
};
use crate::source::span::span_hash;
use crate::source::{L2_SERVICE_DEADLINE, SourceEngine};
use crate::store::cache::CachedSymbolRow;

/// Budget of one anchor resolution. It serves a write a user runs once, often against a cold
/// cache, so it is far wider than the interactive `L2_SERVICE_DEADLINE`, yet still bounded.
const ANCHOR_WRITE_BUDGET: Duration = Duration::from_secs(2);

impl SourceEngine {
    /// Probes one stored evidence pointer against live working bytes: blob equality wins;
    /// a changed blob with `spanHash` relocates to the same-name declaration whose span hash
    /// still matches (FD10 rule). Without `spanHash` this is `verify_evidence` unchanged.
    #[must_use]
    pub fn probe_evidence(&self, ev: &EvidenceRef) -> EvidenceProbe {
        let base = self.verify_evidence(&ev.path, &ev.blob);
        match (base, ev.symbol.as_deref(), ev.span_hash.as_deref()) {
            (EvidenceFreshness::Changed, Some(symbol), Some(span)) => {
                self.probe_span_relocation(&ev.path, symbol, span)
            }
            _ => base.into(),
        }
    }

    /// Re-reads and parses the live file, matching same-name declaration spans by content hash.
    /// First equal span in source order wins; no same-name declaration is `missing`.
    fn probe_span_relocation(&self, path: &str, symbol: &str, span: &str) -> EvidenceProbe {
        let start = Instant::now();
        let policy = Some(self.git.common_dir.as_deref());
        let Ok(read) = read_confined_file(&self.root, path, true, policy) else {
            return EvidenceFreshness::Changed.into();
        };
        if start.elapsed() >= L2_SERVICE_DEADLINE {
            return EvidenceFreshness::Unknown.into();
        }
        let Some(lang) = language_for_path(&read.path_key) else {
            return EvidenceFreshness::Changed.into();
        };
        let Ok(text) = std::str::from_utf8(&read.bytes) else {
            return EvidenceFreshness::Changed.into();
        };
        let symbols = match parser::extract_symbols_with_deadline(
            lang,
            text,
            Some(start + L2_SERVICE_DEADLINE),
        ) {
            Ok(symbols) => symbols,
            Err(FileSkipReason::Raced) => return EvidenceFreshness::Unknown.into(),
            Err(_) => return EvidenceFreshness::Changed.into(),
        };
        let mut same_name = symbols
            .iter()
            .filter(|s| !s.is_call && s.name == symbol)
            .peekable();
        if same_name.peek().is_none() {
            return EvidenceFreshness::Missing.into();
        }
        for sym in same_name {
            if span_hash(&read.bytes, sym.first_line, sym.last_line).as_deref() == Some(span) {
                return EvidenceProbe {
                    freshness: EvidenceFreshness::Relocated,
                    relocated_to: Some((sym.first_line, sym.last_line)),
                };
            }
        }
        EvidenceFreshness::Changed.into()
    }

    /// Resolves `PATH#SYMBOL[@LINE]` anchor parts to verified span evidence from the outline
    /// (RM1): one exact match wins; several without `line` is `invalid_input` listing their
    /// first lines; none is `not_found`. `line` selects the span containing that 1-based line.
    /// A file that changed meanwhile and a resolution over `ANCHOR_WRITE_BUDGET` are both `busy`.
    pub fn span_for(
        &self,
        rel_path: &str,
        symbol: &str,
        line: Option<u32>,
        allow_cache_refresh: bool,
        now_secs: i64,
    ) -> Result<EvidenceRef, DomainError> {
        let lang = validate_anchor_parts(rel_path, symbol, line)?;
        let deadline = Instant::now() + ANCHOR_WRITE_BUDGET;
        let (read, pre_io_gen) = self
            .read_resolved_live_with_gen(rel_path, allow_cache_refresh)
            .map_err(|reason| match reason {
                FileSkipReason::Missing => {
                    DomainError::new(ErrorCode::NotFound, "anchor file not found")
                }
                other => super::map_evidence_skip_reason(other),
            })?;
        let live_blob = hash_working_blob(self.git.blob_alg, &read.bytes);
        let mut skipped = SkippedCounts::default();
        let symbols = self.resolve_verified_file_symbols(
            &read,
            &live_blob,
            lang,
            false,
            allow_cache_refresh,
            pre_io_gen,
            now_secs,
            Some(deadline),
            &mut skipped,
        )?;
        confirm_anchor_read(
            self.revalidate_live_blob(&read.path_key, &live_blob),
            deadline,
        )?;
        // A file that does not parse yields no symbols: say so, not "symbol not found".
        if skipped.parse_error > 0 {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("anchor file {} has a syntax error", read.path_key),
            ));
        }
        select_anchor_span(&read, symbol, line, &symbols, &live_blob)
    }
}

/// Refuses an anchor whose file no longer holds the bytes read, or whose resolution reached
/// `deadline`. Both are retryable `busy`; the message says which one happened.
fn confirm_anchor_read(is_still_live: bool, deadline: Instant) -> Result<(), DomainError> {
    let message = if !is_still_live {
        "source changed during anchor resolution; retry"
    } else if Instant::now() >= deadline {
        "anchor resolution timed out; retry"
    } else {
        return Ok(());
    };
    Err(DomainError::new(ErrorCode::Busy, message))
}

/// Validates anchor path, symbol and optional 1-based line, returning the source language.
fn validate_anchor_parts(
    rel_path: &str,
    symbol: &str,
    line: Option<u32>,
) -> Result<SourceLanguage, DomainError> {
    validate_relative_path(rel_path, "anchor.path")?;
    if symbol.is_empty() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "anchor symbol must not be empty",
        ));
    }
    if line == Some(0) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "anchor line must be 1-based",
        ));
    }
    language_for_path(rel_path).ok_or_else(|| {
        DomainError::new(
            ErrorCode::InvalidInput,
            "unsupported source language extension for anchor",
        )
    })
}

/// Picks the unique same-name declaration span (optionally containing `line`) and builds its
/// verified evidence pointer; ambiguity lists candidate first lines in source order.
fn select_anchor_span(
    read: &VerifiedFileRead,
    symbol: &str,
    line: Option<u32>,
    symbols: &[CachedSymbolRow],
    live_blob: &str,
) -> Result<EvidenceRef, DomainError> {
    let mut matches: Vec<&CachedSymbolRow> = symbols
        .iter()
        .filter(|s| !s.is_call && s.name == symbol)
        .collect();
    if let Some(l) = line {
        matches.retain(|s| s.first_line <= l && l <= s.last_line);
    }
    match matches.as_slice() {
        [] => Err(DomainError::new(
            ErrorCode::NotFound,
            format!("symbol '{symbol}' not found in {}", read.path_key),
        )),
        [one] => Ok(EvidenceRef {
            path: read.path_key.clone(),
            symbol: Some(symbol.to_owned()),
            blob: live_blob.to_owned(),
            first_line: Some(one.first_line),
            last_line: Some(one.last_line),
            span_hash: one
                .span_hash
                .clone()
                .or_else(|| span_hash(&read.bytes, one.first_line, one.last_line)),
        }),
        many => {
            let lines: Vec<String> = many.iter().map(|s| s.first_line.to_string()).collect();
            Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!(
                    "symbol '{symbol}' has {} matches in {} at lines {}; add @LINE to disambiguate",
                    many.len(),
                    read.path_key,
                    lines.join(", ")
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::confirm_anchor_read;
    use crate::contract::ErrorCode;

    #[test]
    fn a_timeout_and_a_changed_file_are_told_apart() {
        let open = Instant::now() + Duration::from_secs(3600);
        let expired = Instant::now();
        assert!(confirm_anchor_read(true, open).is_ok());

        for (is_still_live, deadline, says) in [
            (true, expired, "timed out"),
            (false, open, "source changed"),
            // A changed file is named as such even when the budget also ran out.
            (false, expired, "source changed"),
        ] {
            let err = confirm_anchor_read(is_still_live, deadline).unwrap_err();
            assert_eq!(err.code, ErrorCode::Busy);
            assert!(err.message.contains(says), "{says}: {}", err.message);
        }
    }
}
