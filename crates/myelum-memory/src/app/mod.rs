//! Single application dispatcher shared by CLI and stdio MCP transports (`ARCHITECTURE.md:14`).

mod handoff_ops;
mod impact;
mod match_op;

use std::sync::Arc;
use std::time::Instant;

use jiff::Timestamp;

use crate::contract::{
    DomainError, EffectiveBudget, ErrorCode, EvidenceRef, OperationV1, RequestV1,
    fixed_budget_floor_error, format_error_envelope, resolve_budget,
};
use crate::core::ledger::{hash_commit_request, hash_handoff_save_request, hash_rollback_request};
use crate::source::SourceEngine;
use crate::store::ProjectPaths;
use crate::store::ledger::LedgerStore;
use crate::store::quick_check_stamp::discard_suspect_ledger;

/// Injectable UTC clock for deterministic tests and pure dispatch.
pub trait Clock: Send + Sync {
    /// Returns current UTC epoch seconds.
    fn now_utc_secs(&self) -> i64;
}

/// Real wall-clock UTC time source.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc_secs(&self) -> i64 {
        Timestamp::now().as_second()
    }
}

/// Launch-bound capability flags (never model arguments, `ARCHITECTURE.md:61`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub allow_cache_refresh: bool,
    pub allow_write: bool,
    /// Operator channel (`engram admin` after TTY confirmation, D4); request/MCP never set it.
    pub operator: bool,
}

impl Capabilities {
    /// Full local CLI permissions (ledger writes + cache refresh); never the operator channel.
    #[must_use]
    pub const fn full() -> Self {
        Self {
            allow_cache_refresh: true,
            allow_write: true,
            operator: false,
        }
    }

    /// Strict read-only mode (default for MCP); never the operator channel.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            allow_cache_refresh: false,
            allow_write: false,
            operator: false,
        }
    }

    /// Operator CLI (`engram admin`): full permissions plus policy writes. The caller must have
    /// completed the TTY confirmation first (D4); `engram request` and MCP never use this.
    #[must_use]
    pub const fn operator() -> Self {
        Self {
            allow_cache_refresh: true,
            allow_write: true,
            operator: true,
        }
    }
}

/// Dispatched application outcome: compact JSON envelope with trailing LF and CLI exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchResult {
    pub json_with_lf: String,
    pub ok: bool,
    pub exit_code: u8,
}

/// Single dispatcher owning the verified `engram.db` connection and bound worktree `SourceEngine`.
pub struct AppDispatcher {
    ledger: Option<LedgerStore>,
    source: SourceEngine,
    paths: ProjectPaths,
    caps: Capabilities,
    clock: Arc<dyn Clock>,
    deadline: Option<Instant>,
}

impl AppDispatcher {
    /// Opens the bound registered root and constructs the shared dispatcher.
    pub fn open(
        paths: ProjectPaths,
        caps: Capabilities,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DomainError> {
        Self::open_inner(paths, caps, clock, None)
    }

    /// Deadline-bounded variant of [`Self::open`] for latency-sensitive hooks.
    pub fn open_until(
        paths: ProjectPaths,
        caps: Capabilities,
        clock: Arc<dyn Clock>,
        deadline: Instant,
    ) -> Result<Self, DomainError> {
        Self::open_inner(paths, caps, clock, Some(deadline))
    }

    fn open_inner(
        paths: ProjectPaths,
        caps: Capabilities,
        clock: Arc<dyn Clock>,
        deadline: Option<Instant>,
    ) -> Result<Self, DomainError> {
        let ledger = match (caps.allow_write, deadline) {
            (true, Some(limit)) => LedgerStore::open_writable_until(paths.clone(), limit)?,
            (false, Some(limit)) => {
                LedgerStore::open_strict_read_only_gated_until(paths.clone(), Some(limit))?
            }
            (_, None) => LedgerStore::open_with_mode(paths.clone(), !caps.allow_write)?,
        };
        let source = SourceEngine::new(
            paths.root_path.clone(),
            paths.cache_db.clone(),
            ledger.project_id().to_owned(),
            paths.root_id.clone(),
            ledger.root_fs_identity().to_owned(),
        )?;
        Ok(Self {
            ledger: Some(ledger),
            source,
            paths,
            caps,
            clock,
            deadline,
        })
    }

    /// Returns the launch-bound capability flags.
    #[must_use]
    pub const fn capabilities(&self) -> Capabilities {
        self.caps
    }

    /// Mutable access to underlying `LedgerStore` for operator CLI commands only.
    pub fn ledger_mut(&mut self) -> Result<&mut LedgerStore, DomainError> {
        self.ledger.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger handle closed after integrity failure",
            )
        })
    }

    /// Shared access to underlying `LedgerStore` for operator CLI commands only.
    pub fn ledger(&self) -> Result<&LedgerStore, DomainError> {
        self.ledger.as_ref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger handle closed after integrity failure",
            )
        })
    }

    /// Shared access to the bound worktree `SourceEngine` for CLI source helpers.
    #[must_use]
    pub fn source(&self) -> &SourceEngine {
        &self.source
    }

    /// Resolves `remember --anchor PATH#SYMBOL[@LINE]` parts to verified span evidence (RM1).
    pub fn resolve_anchor(
        &self,
        path: &str,
        symbol: &str,
        line: Option<u32>,
    ) -> Result<EvidenceRef, DomainError> {
        self.source.span_for(
            path,
            symbol,
            line,
            self.caps.allow_cache_refresh,
            self.clock.now_utc_secs(),
        )
    }

    /// Reads the live HEAD snapshot lowercase SHA-256 hex digest from the ledger.
    pub fn head_hash(&self) -> Result<String, DomainError> {
        self.ledger()?.head_hash()
    }

    /// Dispatches one validated `RequestV1` through the single canonical execution path.
    pub fn dispatch(&mut self, req: RequestV1) -> DispatchResult {
        if req.op.requires_write() && !self.caps.allow_write {
            let err = DomainError::new(
                ErrorCode::PermissionDenied,
                "ledger/lease writes are disabled; launch with --allow-write",
            );
            return err_result(&err, None);
        }
        if req.op.requires_cache_refresh() && !self.caps.allow_cache_refresh {
            let err = DomainError::new(
                ErrorCode::PermissionDenied,
                "cache indexing is disabled; launch with --allow-cache-refresh",
            );
            return err_result(&err, None);
        }

        let Ok(budget) =
            resolve_budget(req.budget.tokens, req.budget.bytes, req.op.budget_profile())
        else {
            return DispatchResult {
                json_with_lf: fixed_budget_floor_error(),
                ok: false,
                exit_code: ErrorCode::BudgetTooSmall.exit_code(),
            };
        };

        let touches_ledger = !matches!(req.op, OperationV1::Outline(_) | OperationV1::Index(_));
        let receipt_probe = durable_mutation_probe(&req.op);
        let outcome = self.execute_op(req.op, budget);
        let outcome = match outcome {
            Err(err) if touches_ledger && err.code == ErrorCode::Corrupt => {
                discard_suspect_ledger(&mut self.ledger);
                Err(err)
            }
            Err(err) if touches_ledger && err.code == ErrorCode::IoError => {
                self.recover_after_ambiguous_io(err, receipt_probe, budget)
            }
            other => other,
        };

        match outcome {
            Ok(json_with_lf) => DispatchResult {
                json_with_lf,
                ok: true,
                exit_code: 0,
            },
            Err(err) => err_result(&err, Some(budget)),
        }
    }

    /// Returns `true` if any active unpinned live memory carries project tags sensitive to focus.
    pub fn has_focus_sensitive_memories(&mut self) -> Result<bool, DomainError> {
        let now = self.clock.now_utc_secs();
        let ledger = self.ledger.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger closed after integrity failure; restore from verified backup",
            )
        })?;
        ledger.has_focus_sensitive_memories(now)
    }

    fn execute_op(
        &mut self,
        op: OperationV1,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let clock = self.clock.clone();
        let now_fn = || clock.now_utc_secs();
        match op {
            OperationV1::Outline(a) => {
                return self
                    .source
                    .outline(&a, self.caps.allow_cache_refresh, now_fn(), budget);
            }
            OperationV1::Index(a) => return self.source.index(&a, now_fn(), budget),
            OperationV1::HandoffResolve(a) => return self.handoff_resolve_op(a, budget),
            OperationV1::Match(a) => return self.match_op(a, budget),
            OperationV1::Impact(a) => return self.impact_op(a, budget),
            _ => {}
        }
        self.execute_ledger_op(op, budget)
    }

    fn execute_ledger_op(
        &mut self,
        op: OperationV1,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let clock = self.clock.clone();
        let now_fn = || clock.now_utc_secs();
        let ledger = self.ledger.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger closed after integrity failure; restore from verified backup",
            )
        })?;
        match op {
            OperationV1::Boot(a) => ledger.boot(&a, now_fn(), budget),
            OperationV1::MemorySearch(a) => ledger.memory_search(&a, now_fn(), budget),
            OperationV1::Decay(a) => ledger.decay(&a, now_fn(), budget),
            OperationV1::Commit(a) => ledger.commit(&a, &now_fn, budget),
            OperationV1::Rollback(a) => ledger.rollback(&a, &now_fn, budget),
            OperationV1::History(a) => ledger.history(&a, budget),
            OperationV1::Diff(a) => ledger.diff(&a, budget),
            OperationV1::Sync(a) => ledger.sync(&a, now_fn(), budget),
            OperationV1::Inspect(a) => {
                let source = &self.source;
                ledger.inspect(&a, budget, |ev| source.probe_evidence(ev))
            }
            OperationV1::Handoff(a) => ledger.handoff(&a, budget),
            OperationV1::HandoffSave(a) => {
                let source = &self.source;
                ledger.handoff_save(&a, &now_fn, budget, |enriched| {
                    crate::store::handoff_store::auto_populate_handoff_baseline(
                        enriched,
                        || source.current_git_head(),
                        |p| source.hash_rel_file(p),
                    );
                })
            }
            OperationV1::Outline(_)
            | OperationV1::Index(_)
            | OperationV1::HandoffResolve(_)
            | OperationV1::Match(_)
            | OperationV1::Impact(_) => Err(DomainError::new(
                ErrorCode::InternalError,
                "unexpected pre-dispatched operation in ledger branch",
            )),
        }
    }

    /// On ambiguous `IoError`, closes the suspect connection FIRST, reopens/verifies `engram.db`,
    /// fails closed if verification fails, and probes any committed durable receipt (`ARCHITECTURE.md:172`).
    fn recover_after_ambiguous_io(
        &mut self,
        orig: DomainError,
        probe: Option<(String, [u8; 32])>,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        discard_suspect_ledger(&mut self.ledger);
        if let Some(limit) = self.deadline
            && Instant::now() >= limit
        {
            return Err(orig);
        }
        let reopened = match self.deadline {
            Some(limit) if self.caps.allow_write => {
                LedgerStore::open_writable_until(self.paths.clone(), limit)?
            }
            _ => LedgerStore::open_with_full_check(self.paths.clone(), !self.caps.allow_write)?,
        };
        self.ledger = Some(reopened);
        if let Some((req_id, digest)) = probe
            && let Some(ledger) = self.ledger.as_ref()
            && let Some(receipt) = ledger.probe_committed_receipt(&req_id, &digest, budget)?
        {
            return Ok(receipt);
        }
        Err(orig)
    }
}

fn durable_mutation_probe(op: &OperationV1) -> Option<(String, [u8; 32])> {
    match op {
        OperationV1::Commit(a) if !a.dry_run => {
            let actor = a.actor.as_deref().unwrap_or("agent");
            Some((a.request_id.clone(), hash_commit_request(a, actor)))
        }
        OperationV1::HandoffSave(a) => Some((a.request_id.clone(), hash_handoff_save_request(a))),
        OperationV1::Rollback(a) => {
            let actor = a.actor.as_deref().unwrap_or("agent");
            Some((a.request_id.clone(), hash_rollback_request(a, actor)))
        }
        _ => None,
    }
}

fn err_result(
    err: &DomainError,
    budget: Option<crate::contract::EffectiveBudget>,
) -> DispatchResult {
    DispatchResult {
        json_with_lf: format_error_envelope(err, budget),
        ok: false,
        exit_code: err.code.exit_code(),
    }
}
