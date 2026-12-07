//! Application handlers for machine quirks (v1.6 B5): `quirk_list` reads and operator-only
//! `quirk_add` / `quirk_remove`. They touch the data directory only, never the ledger.

use crate::app::AppDispatcher;
use crate::contract::{
    DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, QuirkAddArgs, QuirkItem,
    QuirkListArgs, QuirkListData, QuirkRemoveArgs, WIRE_VERSION, encode_envelope_with_lf, fits,
    format_utc_timestamp, retry_hint,
};
use crate::store::ledger::preflight_envelope;
use crate::store::quirks::{delete_quirk, insert_quirk, load_quirks, update_quirks};

impl AppDispatcher {
    /// Handles `quirk_list`: the machine-wide list, oldest first, without side effects.
    pub(super) fn quirk_list_op(
        &mut self,
        _args: QuirkListArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        pack_quirk_list(load_quirks(&self.paths.data_dir)?, budget)
    }

    /// Handles `quirk_add`: operator-only, idempotent by value with no receipt replay. The receipt
    /// is preflighted before the file is written.
    pub(super) fn quirk_add_op(
        &mut self,
        args: QuirkAddArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        self.require_operator("quirk_add", "add TEXT")?;
        let added_at = format_utc_timestamp(self.clock.now_utc_secs());
        update_quirks(&self.paths.data_dir, |items| {
            let item = insert_quirk(items, &args.text, &args.tags, added_at)?;
            preflight_envelope(&item, budget)
        })
    }

    /// Handles `quirk_remove`: operator-only. The receipt is the removed record, so its text can
    /// be added back.
    pub(super) fn quirk_remove_op(
        &mut self,
        args: QuirkRemoveArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        self.require_operator("quirk_remove", &format!("remove {}", args.id))?;
        update_quirks(&self.paths.data_dir, |items| {
            preflight_envelope(&delete_quirk(items, &args.id)?, budget)
        })
    }

    fn require_operator(&self, op: &str, admin_args: &str) -> Result<(), DomainError> {
        if self.caps.operator {
            return Ok(());
        }
        Err(DomainError::new(
            ErrorCode::PermissionDenied,
            format!(
                "{op} requires the operator channel; run engram admin quirk {admin_args} in a terminal"
            ),
        ))
    }
}

/// Drops the newest items until the envelope fits and marks it `truncated`. Fails when not even
/// the oldest item fits.
fn pack_quirk_list(
    mut items: Vec<QuirkItem>,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    let total = items.len();
    loop {
        let shown = items.len();
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: QuirkListData { items },
            truncated: shown < total,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "quirk_list encode failed"))?;
        if fits(meas, budget) {
            return Ok(encoded);
        }
        items = env.data.items;
        if shown <= 1 {
            let needed = retry_hint(meas);
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "quirk_list envelope exceeds budget",
            )
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }));
        }
        items.pop();
    }
}
