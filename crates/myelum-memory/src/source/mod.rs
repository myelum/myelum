//! L2 source verification engine: verified `outline`, `index`, and live evidence checks.

pub mod anchor;
mod cache_session;
mod cursors;
pub mod dirty;
pub mod discovery;
pub mod git;
pub mod git_fingerprint;
pub mod impact;
pub mod impact_blast;
mod impact_callers;
mod impact_git;
mod impact_graph_load;
mod impact_imports;
mod index_batch;
mod indexing;
pub mod parser;
pub mod paths;
pub mod policy;
mod policy_ignore;
mod refresh;
mod signature;
pub mod span;
mod sql_assign;
mod sql_assign_json;
mod sql_assign_kw;
mod sql_assign_rhs;
mod sql_assign_special;
mod sql_calls;
mod sql_clauses;
mod sql_dml;
mod sql_expr_kw;
mod sql_expr_rules;
mod sql_expr_state;
mod sql_lexer;
mod sql_lexer_num;
mod sql_parser;
mod sql_proc;
mod sql_proc_cf;
mod sql_stmt;
mod sql_validate;
mod walk;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::contract::{
    Coverage, DEFAULT_OUTLINE_LIMIT, DomainError, EffectiveBudget, ErrorCode, EvidenceFreshness,
    EvidenceRef, OutlineArgs, SkippedCounts, TrackedFileRef, validate_limit_with_default,
    validate_relative_path,
};
use crate::source::cache_session::{
    CacheLookupOutcome, count_text_lines, map_evidence_skip_reason,
};
use crate::source::cursors::{
    empty_partial_recall, pack_blob_paged_recall, read_live_with_retry, symbols_to_pairs,
    validate_blob_cursor, verify_live_blob,
};
use crate::source::git::{GitWorktreeInfo, hash_working_blob, inspect_git_worktree};
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::{
    FileSkipReason, RootHandle, SourceLanguage, VerifiedFileRead, language_for_path,
    read_confined_file,
};
use crate::store::cache::{CacheOpenResult, CachedSymbolRow, WorktreeCache};
use crate::store::ledger_read::digest_filter;

/// Target service deadline for interactive `outline` refreshes (`ARCHITECTURE.md:165`).
pub const L2_SERVICE_DEADLINE: Duration = Duration::from_millis(50);
/// Maximum distinct files verified against live bytes per bounded L2 query (`ARCHITECTURE.md:150`).
pub const MAX_FILE_VALIDATIONS_PER_PAGE: usize = 16;
/// Number of files processed per `index` discovery page.
pub const INDEX_PAGE_SIZE: usize = 64;
/// Command suggested on `outline` pages until a full `index --all` completes (FR4b).
const FULL_INDEX_HINT: &str = "engram admin index --all";

/// Verify a live receipt against this checkout without opening another checkout's cache.
#[must_use]
pub fn verify_worktree_evidence(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    rel_path: &str,
    expected_blob: &str,
) -> EvidenceFreshness {
    let start = Instant::now();
    let policy = Some(git.common_dir.as_deref());
    match read_confined_file(root, rel_path, false, policy) {
        Ok(read) => {
            if start.elapsed() >= L2_SERVICE_DEADLINE {
                return EvidenceFreshness::Unknown;
            }
            let alg = if expected_blob.starts_with("sha1:") {
                git::BlobHashAlg::Sha1
            } else if expected_blob.starts_with("sha256:") {
                git::BlobHashAlg::Sha256
            } else {
                git.blob_alg
            };
            if hash_working_blob(alg, &read.bytes) == expected_blob {
                EvidenceFreshness::Matching
            } else {
                EvidenceFreshness::Changed
            }
        }
        Err(FileSkipReason::Missing) => EvidenceFreshness::Missing,
        Err(_) => EvidenceFreshness::Unknown,
    }
}

/// L2 worktree source engine bound to one verified root directory handle and its isolated `cache.db`.
pub struct SourceEngine {
    pub(super) root: RootHandle,
    pub(super) cache_db_path: PathBuf,
    pub(super) project_id: String,
    pub(super) root_id: String,
    pub(super) git: GitWorktreeInfo,
    pub(super) strict_zero_write: bool,
    pub(super) warm_cache: std::cell::RefCell<Option<(bool, WorktreeCache)>>,
}

impl SourceEngine {
    /// Opens and authenticates the bound root handle against `expected_root_fs_id` and initializes an L2 engine.
    pub fn new(
        root_path: PathBuf,
        cache_db_path: PathBuf,
        project_id: String,
        root_id: String,
        expected_root_fs_id: String,
    ) -> Result<Self, DomainError> {
        let root = RootHandle::open(root_path, &expected_root_fs_id)?;
        let git = inspect_git_worktree(root.path());
        Ok(Self {
            root,
            cache_db_path,
            project_id,
            root_id,
            git,
            strict_zero_write: false,
            warm_cache: std::cell::RefCell::new(None),
        })
    }

    /// Enables strict zero-write coordinated `SQLITE_OPEN_READ_ONLY` + `.close.lock` opens
    /// for all read-only `cache.db` opens on this engine (`impact --blast`).
    pub fn set_strict_zero_write(&mut self, strict: bool) {
        self.strict_zero_write = strict;
    }

    /// Returns the current worktree Git HEAD commit hash as lowercase hex, if available.
    #[must_use]
    pub fn current_git_head(&self) -> Option<String> {
        git::read_git_head_hex(self.root.path())
    }

    /// Computes the live working-byte blob digest for a repo-relative file under confinement.
    /// Returns `None` if the path is missing, ignored, binary/oversize, or outside root.
    #[must_use]
    pub fn hash_rel_file(&self, rel_path: &str) -> Option<TrackedFileRef> {
        let policy = Some(self.git.common_dir.as_deref());
        let read = read_confined_file(&self.root, rel_path, false, policy).ok()?;
        let blob = hash_working_blob(self.git.blob_alg, &read.bytes);
        Some(TrackedFileRef {
            path: read.path_key,
            blob,
        })
    }

    /// Verifies historical memory evidence against the bound root handle's live working bytes
    /// under uniform ignore policy, root confinement, size, symlink, and 50 ms deadline guards
    /// (`ARCHITECTURE.md:159, 165`).
    #[must_use]
    pub fn verify_evidence(&self, rel_path: &str, expected_blob: &str) -> EvidenceFreshness {
        verify_worktree_evidence(&self.root, &self.git, rel_path, expected_blob)
    }

    /// Resolves and verifies a live source evidence reference (`rel_path`, 1-based inclusive
    /// `start_line..=end_line`) under root confinement and ignore policy, returning the exact
    /// OS path spelling, line-span symbol label, and live Git working blob hash.
    pub fn resolve_evidence(
        &self,
        rel_path: &str,
        start_line: u32,
        end_line: u32,
    ) -> Result<EvidenceRef, DomainError> {
        validate_relative_path(rel_path, "evidence.path")?;
        if start_line == 0 || end_line < start_line {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "evidence line range must be 1-based with start <= end",
            ));
        }
        let policy = Some(self.git.common_dir.as_deref());
        let read = read_confined_file(&self.root, rel_path, true, policy)
            .map_err(map_evidence_skip_reason)?;
        let total_lines = count_text_lines(&read.bytes);
        if total_lines == 0 || usize::try_from(end_line).unwrap_or(usize::MAX) > total_lines {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!(
                    "evidence line range {start_line}-{end_line} is out of bounds for {} ({total_lines} lines)",
                    read.path_key
                ),
            ));
        }
        let blob = hash_working_blob(self.git.blob_alg, &read.bytes);
        Ok(EvidenceRef {
            path: read.path_key,
            symbol: Some(format!("L{start_line}-L{end_line}")),
            blob,
            first_line: None,
            last_line: None,
            span_hash: None,
        })
    }

    /// Executes `outline`: verified symbol outline for one file in source order.
    pub fn outline(
        &self,
        args: &OutlineArgs,
        allow_cache_refresh: bool,
        now_secs: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit_with_default(args.limit, DEFAULT_OUTLINE_LIMIT)?;
        let mut skipped = SkippedCounts::default();
        let Some(lang) = language_for_path(&args.path) else {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "unsupported source language extension for outline",
            ));
        };

        let can_publish = allow_cache_refresh && args.cursor.is_none();
        self.prepare_cache(can_publish);
        let start = Instant::now();
        let (read, pre_io_gen) = match self.read_resolved_live_with_gen(&args.path, can_publish) {
            Ok(pair) => pair,
            Err(FileSkipReason::Missing) => {
                return Err(DomainError::new(
                    ErrorCode::NotFound,
                    "source file not found",
                ));
            }
            Err(reason) => {
                reason.record(&mut skipped);
                return empty_partial_recall(skipped, budget);
            }
        };

        let live_blob = hash_working_blob(self.git.blob_alg, &read.bytes);
        let filter_hash = digest_filter(&[
            &self.root_id,
            &PARSER_VERSION.to_string(),
            &read.path_key,
            if args.include_calls { "1" } else { "0" },
        ]);
        let after_idx =
            validate_blob_cursor(args.cursor.as_deref(), "outline", &filter_hash, &live_blob)?;

        let deadline = start + L2_SERVICE_DEADLINE;
        if Instant::now() >= deadline {
            skipped.discovery_limit += 1;
            return empty_partial_recall(skipped, budget);
        }

        let symbols = self.resolve_verified_file_symbols(
            &read,
            &live_blob,
            lang,
            args.include_calls,
            can_publish,
            pre_io_gen,
            now_secs,
            Some(deadline),
            &mut skipped,
        )?;
        // Revalidate interactive deadline and live path binding/blob before emitting spans.
        if Instant::now() >= deadline {
            skipped.busy += 1;
            return empty_partial_recall(skipped, budget);
        }
        if !self.revalidate_live_blob(&read.path_key, &live_blob) {
            skipped.busy += 1;
            return empty_partial_recall(skipped, budget);
        }

        let pairs = symbols_to_pairs(symbols, after_idx);
        let coverage = if skipped.any() {
            Coverage::Partial
        } else {
            Coverage::Verified
        };
        pack_blob_paged_recall(
            "outline",
            pairs,
            filter_hash,
            live_blob,
            coverage,
            skipped,
            self.full_index_hint(),
            limit,
            budget,
        )
    }

    /// Resolves exact OS `pathKey` before peeking `file_gen`, then reads live bytes with retry.
    pub(super) fn read_resolved_live_with_gen(
        &self,
        rel_path: &str,
        can_publish: bool,
    ) -> Result<(VerifiedFileRead, Option<u64>), FileSkipReason> {
        let policy = Some(self.git.common_dir.as_deref());
        let resolved_key =
            crate::source::paths::resolve_confined_spelling(&self.root, rel_path, policy)?;
        let pre_io_gen = self.peek_file_gen(&resolved_key, can_publish);
        let read = read_live_with_retry(&self.root, &self.git, &resolved_key)?;
        Ok((read, pre_io_gen))
    }

    pub(super) fn peek_file_gen(&self, rel_path: &str, writable: bool) -> Option<u64> {
        if !writable {
            return None;
        }
        let cache = match self.checkout_cache(true) {
            Ok(CacheOpenResult::Ready(c)) => c,
            _ => return None,
        };
        let fg = cache.get_file(rel_path).ok().flatten().map(|r| r.file_gen);
        self.return_cache(true, cache);
        fg
    }

    pub(super) fn revalidate_live_blob(&self, path_key: &str, expected_blob: &str) -> bool {
        verify_live_blob(&self.root, &self.git, path_key)
            .ok()
            .as_deref()
            == Some(expected_blob)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "resolves verified cached vs in-memory symbols using pre-IO file_gen fence"
    )]
    pub(super) fn resolve_verified_file_symbols(
        &self,
        read: &VerifiedFileRead,
        live_blob: &str,
        lang: SourceLanguage,
        include_calls: bool,
        can_publish: bool,
        pre_io_gen: Option<u64>,
        now_secs: i64,
        deadline: Option<Instant>,
        skipped: &mut SkippedCounts,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        match self.try_cache_file_symbols(
            read,
            live_blob,
            lang,
            include_calls,
            can_publish,
            pre_io_gen,
            now_secs,
            deadline,
            skipped,
        )? {
            CacheLookupOutcome::Hit(rows) => return Ok(rows),
            CacheLookupOutcome::TerminalSkip => return Ok(Vec::new()),
            CacheLookupOutcome::FallbackParse => {}
        }
        if self.strict_zero_write && deadline.is_some_and(|d| Instant::now() >= d) {
            if skipped.busy == 0 {
                skipped.busy += 1;
            }
            return Ok(Vec::new());
        }

        let text = std::str::from_utf8(&read.bytes)
            .map_err(|_| DomainError::new(ErrorCode::InvalidInput, "file is not valid UTF-8"))?;
        let extracted = match parser::extract_symbols_with_deadline(lang, text, deadline) {
            Ok(s) => s,
            Err(reason) => {
                reason.record(skipped);
                return Ok(Vec::new());
            }
        };
        Ok(extracted
            .into_iter()
            .filter(|s| include_calls || !s.is_call)
            .map(|s| CachedSymbolRow {
                rowid: 0,
                path_key: read.path_key.clone(),
                blob_id: live_blob.to_owned(),
                parser_version: PARSER_VERSION,
                kind: s.kind,
                is_call: s.is_call,
                name: s.name,
                enclosing_symbol: s.enclosing_symbol,
                signature: s.signature,
                first_line: s.first_line,
                last_line: s.last_line,
                ordinal: s.ordinal,
                span_hash: None,
            })
            .collect())
    }

    /// Suggests a full index while the cache records no completed `index --all` (FR4b).
    /// Missing or rebuilt caches qualify; busy or unreadable caches stay silent.
    fn full_index_hint(&self) -> Option<String> {
        let absent = match WorktreeCache::open_existing(
            &self.cache_db_path,
            &self.project_id,
            &self.root_id,
            true,
        ) {
            Ok(CacheOpenResult::Ready(c)) => matches!(c.read_full_index_at(), Ok(None)),
            Ok(CacheOpenResult::NeedsRebuild) => true,
            _ => false,
        };
        absent.then(|| FULL_INDEX_HINT.to_owned())
    }
}
