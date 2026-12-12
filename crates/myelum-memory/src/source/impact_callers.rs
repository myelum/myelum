//! Bounded read-only cross-file caller validation for `impact --blast`.
//!
//! Separates observed caller staleness (`SiteValidation::StaleOrMissing`) from per-request file
//! validation budget exhaustion (`SiteValidation::VerificationLimit`) so hitting
//! `MAX_FILE_VALIDATIONS_PER_PAGE` never marks a fresh target file stale.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::core::freshness::SiteValidation;
use crate::core::impact_blast::RawCaller;
use crate::source::cursors::verify_live_blob;
use crate::source::impact_blast::LiveFileBlastInfo;
use crate::source::parser::PARSER_VERSION;
use crate::source::{MAX_FILE_VALIDATIONS_PER_PAGE, SourceEngine};
use crate::store::cache::{CachedSymbolRow, WorktreeCache};

/// Bounded cross-file call-site cap per queried symbol name (fetched as `+ 1` to detect truncation).
const CALLERS_PER_SYMBOL_FETCH: usize = 16;

/// Shared per-request call-site query cache and live-validation state for cross-file callers.
pub(super) struct CallerValidator {
    call_cache: BTreeMap<(String, String), Option<Vec<CachedSymbolRow>>>,
    live_blobs: BTreeMap<String, Option<String>>,
    validated_files: usize,
}

impl CallerValidator {
    pub(super) fn new(targets: &[(String, Option<&LiveFileBlastInfo>)]) -> Self {
        let live_blobs = targets
            .iter()
            .filter_map(|(_, info)| {
                info.map(|live| (live.path_key.clone(), Some(live.blob_id.clone())))
            })
            .collect();
        Self {
            call_cache: BTreeMap::new(),
            live_blobs,
            validated_files: 0,
        }
    }

    fn cached_sites(
        &mut self,
        cache: &WorktreeCache,
        sym_name: &str,
        exclude_path: &str,
    ) -> Option<&[CachedSymbolRow]> {
        let key = (sym_name.to_owned(), exclude_path.to_owned());
        let cap = CALLERS_PER_SYMBOL_FETCH + 1;
        self.call_cache
            .entry(key)
            .or_insert_with(|| {
                if exclude_path.is_empty() {
                    cache.graph_call_sites(sym_name, cap).ok()
                } else {
                    cache
                        .graph_call_sites_excluding(sym_name, exclude_path, cap)
                        .ok()
                }
            })
            .as_deref()
    }

    /// Validates `site` against `PARSER_VERSION` and the live working file's blob digest,
    /// returning [`SiteValidation::VerificationLimit`] instead of staleness once
    /// `MAX_FILE_VALIDATIONS_PER_PAGE` distinct non-target files have been verified.
    fn verify(&mut self, engine: &SourceEngine, site: &CachedSymbolRow) -> SiteValidation {
        if site.parser_version != PARSER_VERSION {
            return SiteValidation::StaleOrMissing;
        }
        if !self.live_blobs.contains_key(&site.path_key) {
            if self.validated_files >= MAX_FILE_VALIDATIONS_PER_PAGE {
                return SiteValidation::VerificationLimit;
            }
            self.validated_files += 1;
            let blob = verify_live_blob(&engine.root, &engine.git, &site.path_key).ok();
            self.live_blobs.insert(site.path_key.clone(), blob);
        }
        if self
            .live_blobs
            .get(&site.path_key)
            .and_then(Option::as_deref)
            == Some(site.blob_id.as_str())
        {
            SiteValidation::Verified
        } else {
            SiteValidation::StaleOrMissing
        }
    }
}

/// Structured outcome from scanning cross-file callers for one target's queried symbols.
pub(super) struct CallerFetchOutcome {
    pub(super) raw_callers: Vec<RawCaller>,
    pub(super) had_query_error: bool,
    pub(super) hit_deadline: bool,
    pub(super) hit_validation_limit: bool,
    pub(super) had_stale_caller: bool,
    pub(super) per_symbol_capped: bool,
}

impl CallerFetchOutcome {
    pub(super) const fn is_incomplete(&self) -> bool {
        self.had_query_error
            || self.hit_deadline
            || self.hit_validation_limit
            || self.had_stale_caller
            || self.per_symbol_capped
    }
}

impl SourceEngine {
    pub(super) fn fetch_verified_callers(
        &self,
        cache: &WorktreeCache,
        target_path_key: &str,
        query_names: &[String],
        validator: &mut CallerValidator,
        deadline: Instant,
    ) -> CallerFetchOutcome {
        let mut outcome = CallerFetchOutcome {
            raw_callers: Vec::new(),
            had_query_error: false,
            hit_deadline: false,
            hit_validation_limit: false,
            had_stale_caller: false,
            per_symbol_capped: false,
        };
        for sym_name in query_names {
            if Instant::now() >= deadline {
                outcome.hit_deadline = true;
                break;
            }
            let Some(sites) = validator
                .cached_sites(cache, sym_name, target_path_key)
                .map(<[CachedSymbolRow]>::to_vec)
            else {
                outcome.had_query_error = true;
                continue;
            };
            outcome.per_symbol_capped |= sites.len() > CALLERS_PER_SYMBOL_FETCH;
            let bounded = &sites[..sites.len().min(CALLERS_PER_SYMBOL_FETCH)];
            self.append_verified_sites(bounded, validator, deadline, &mut outcome);
            if outcome.hit_deadline {
                break;
            }
        }
        outcome
    }

    fn append_verified_sites(
        &self,
        sites: &[CachedSymbolRow],
        validator: &mut CallerValidator,
        deadline: Instant,
        outcome: &mut CallerFetchOutcome,
    ) {
        for site in sites {
            if Instant::now() >= deadline {
                outcome.hit_deadline = true;
                return;
            }
            match validator.verify(self, site) {
                SiteValidation::Verified => {
                    outcome.raw_callers.push(RawCaller {
                        path: site.path_key.clone(),
                        symbol: site.name.clone(),
                        enclosing_symbol: site.enclosing_symbol.clone(),
                        line: site.first_line,
                    });
                }
                SiteValidation::StaleOrMissing => {
                    outcome.had_stale_caller = true;
                }
                SiteValidation::VerificationLimit => {
                    outcome.hit_validation_limit = true;
                }
            }
        }
    }
}
