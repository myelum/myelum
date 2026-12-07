//! Application handler for the operator `review` triage read (v1.6 W2/W6).

use crate::app::AppDispatcher;
use crate::contract::{
    DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, ReviewArgs, WIRE_VERSION,
    encode_envelope_with_lf, fits, retry_hint,
};

impl AppDispatcher {
    /// Handles `review`: lists drafts, nominations, expiring, expired, disputed and contradicted
    /// memories from the live HEAD. A read with no side effects; evidence is probed via the
    /// bound source engine for nomination.
    pub(super) fn review_op(
        &mut self,
        args: ReviewArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let now = self.clock.now_utc_secs();
        let ledger = self.ledger.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger handle closed after integrity failure",
            )
        })?;
        let source = &self.source;
        let data = ledger.review(now, args.effective_limit(), &mut |ev| {
            source.probe_evidence(ev).freshness
        })?;
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data,
            truncated: false,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "review encode failed"))?;
        if !fits(meas, budget) {
            let needed = retry_hint(meas);
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "review envelope exceeds budget",
            )
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }));
        }
        Ok(encoded)
    }
}
