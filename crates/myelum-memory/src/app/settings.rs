//! Application handlers for `settings` reads and operator-only `settings_set` writes (v1.6 W3).

use crate::app::AppDispatcher;
use crate::contract::{
    DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, Settings, SettingsArgs, SettingsData,
    SettingsSetArgs, SettingsSetData, WIRE_VERSION, encode_envelope_with_lf, fits,
};
use crate::store::ledger::preflight_envelope;
use crate::store::settings_store::{load_settings_tx, set_setting_tx};

impl AppDispatcher {
    /// Handles `settings`: reads effective project policy without side effects.
    pub(super) fn settings_op(
        &mut self,
        _args: SettingsArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let settings = load_settings_tx(&self.ledger()?.conn)?;
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: SettingsData { settings },
            truncated: false,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "settings encode failed"))?;
        if !fits(meas, budget) {
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "settings envelope exceeds budget",
            ));
        }
        Ok(encoded)
    }

    /// Handles `settings_set`: operator-only policy write (`D4`), idempotent by value with no
    /// receipt replay. The envelope is preflighted inside the write transaction, so an
    /// over-budget receipt rolls the change back.
    pub(super) fn settings_set_op(
        &mut self,
        args: SettingsSetArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        if !self.caps.operator {
            return Err(DomainError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "settings_set requires the operator channel; run engram admin policy set {} {} in a terminal",
                    args.key.as_str(),
                    args.value
                ),
            ));
        }
        let value = Settings::parse_value(args.key, &args.value)?;
        let clock = self.clock.clone();
        let ledger_path = self.paths.ledger_db.clone();
        self.ledger_mut()?.run_write_tx(
            || clock.now_utc_secs(),
            |tx, now| {
                let changed =
                    set_setting_tx(tx, args.key, value, now, &args.request_id, &ledger_path)?;
                let data = SettingsSetData {
                    key: args.key,
                    value: args.value.clone(),
                    changed,
                };
                preflight_envelope(&data, budget)
            },
        )
    }
}
