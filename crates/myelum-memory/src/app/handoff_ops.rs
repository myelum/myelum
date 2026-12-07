//! Application dispatch for `handoff_resolve` and the `handoff save --auto` dirty probe (v1.6).

use crate::app::AppDispatcher;
use crate::contract::{
    BudgetProfile, DomainError, EffectiveBudget, HandoffResolveArgs, RequestBudget, resolve_budget,
};
use crate::source::dirty::DirtyState;

impl AppDispatcher {
    /// Handles `handoff_resolve`: closes one handoff by id, idempotent by value.
    pub(super) fn handoff_resolve_op(
        &mut self,
        args: HandoffResolveArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let clock = self.clock.clone();
        let ledger = self.ledger_mut()?;
        ledger.handoff_resolve(&args, &|| clock.now_utc_secs(), budget)
    }

    /// The receipt of a retried `handoff save --auto`, looked up before the worktree is probed.
    /// An inadmissible budget finds nothing, so the normal path reports it.
    pub fn auto_save_replay(
        &self,
        request_id: &str,
        story: Option<&str>,
        session: Option<&str>,
        budget: &RequestBudget,
    ) -> Result<Option<String>, DomainError> {
        let Ok(budget) = resolve_budget(budget.tokens, budget.bytes, BudgetProfile::Standard)
        else {
            return Ok(None);
        };
        self.ledger()?
            .auto_save_receipt(request_id, story, session, budget)
    }

    /// Reads the bound worktree's dirty state for `handoff save --auto` (AW9b).
    pub fn dirty_state(&self) -> Result<DirtyState, DomainError> {
        self.source().dirty_state()
    }
}
