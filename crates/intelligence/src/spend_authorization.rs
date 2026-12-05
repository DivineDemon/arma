//! Hard spend authorization immediately before dispatch.
//!
//! Rechecks current provider pricing and account entitlement at the supplied
//! clock. Subscription allowance (included, zero-priced) is distinct from
//! billed API spend. Zero-spend mode rejects unknown and nonzero payable
//! routes for primary work, fallbacks, probes, and research alike.

use arma_domain::{PriceQuote, SpendLimit, UtcTimestamp};

use crate::free_eligibility::{
    FreeDenial, FreeInputs, classify_free, entitlement_denial, promotion_denial,
};
use crate::identity::Annotated;

/// Why the coordinator is about to spend or claim allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DispatchPurpose {
    Primary,
    Fallback,
    Probe,
    Research,
}

/// Authorized channel after the price and entitlement recheck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendChannel {
    /// Zero-priced route covered by included subscription/allowance.
    SubscriptionAllowance,
    /// Billed or payable API capacity with a verified upper bound.
    ApiSpend { upper_bound_pico_usd: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendAuthorization {
    pub channel: SpendChannel,
    pub purpose: DispatchPurpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendAuthDenial {
    /// Free-only classification failed (unknown/nonzero price, entitlement, promotion).
    Classification(FreeDenial),
    /// Zero-spend mode forbids API spend for this purpose.
    ApiSpendInZeroSpend {
        cause: FreeDenial,
        purpose: DispatchPurpose,
    },
    /// Payable work needs a verified upper bound before dispatch.
    UnknownUpperBound { purpose: DispatchPurpose },
    /// The verified bound exceeds the remaining capped allowance.
    CapExceeded {
        required_pico_usd: u64,
        remaining_pico_usd: u64,
        purpose: DispatchPurpose,
    },
}

/// Authorize one dispatch against the current spend policy.
///
/// `remaining_pico_usd` is the strictest remaining capped allowance the
/// coordinator has already computed. It is unused under [`SpendLimit::FreeOnly`].
pub fn authorize_dispatch_spend(
    spend: SpendLimit,
    pricing: Option<&Annotated<Vec<PriceQuote>>>,
    inputs: Option<&FreeInputs>,
    upper_bound_pico_usd: Option<u64>,
    remaining_pico_usd: u64,
    purpose: DispatchPurpose,
    now: UtcTimestamp,
) -> Result<SpendAuthorization, SpendAuthDenial> {
    let classification = classify_free(pricing, inputs, now);
    match spend {
        SpendLimit::FreeOnly => {
            if let Some(cause) = classification.denial {
                return Err(
                    if matches!(
                        cause,
                        FreeDenial::PayablePrice
                            | FreeDenial::UnknownPrice
                            | FreeDenial::BilledUsage
                    ) {
                        SpendAuthDenial::ApiSpendInZeroSpend { cause, purpose }
                    } else {
                        SpendAuthDenial::Classification(cause)
                    },
                );
            }
            Ok(SpendAuthorization {
                channel: SpendChannel::SubscriptionAllowance,
                purpose,
            })
        }
        SpendLimit::Capped { .. } => {
            if classification.denial.is_none() {
                return Ok(SpendAuthorization {
                    channel: SpendChannel::SubscriptionAllowance,
                    purpose,
                });
            }
            let cause = classification.denial.unwrap();
            // Opting into capped spend still requires independent account evidence.
            // Unknown prices never become a known bound.
            match cause {
                FreeDenial::UnknownPrice
                | FreeDenial::MissingEntitlement
                | FreeDenial::UnknownEntitlement
                | FreeDenial::UnknownPromotion
                | FreeDenial::ExpiredPromotion => {
                    return Err(SpendAuthDenial::Classification(cause));
                }
                FreeDenial::PayablePrice | FreeDenial::BilledUsage => {}
            }
            let inputs = inputs.ok_or(SpendAuthDenial::Classification(
                FreeDenial::MissingEntitlement,
            ))?;
            if let Some(cause) = entitlement_denial(&inputs.entitlement, now)
                .filter(|cause| *cause != FreeDenial::BilledUsage)
                .or_else(|| promotion_denial(&inputs.promotion, now))
            {
                return Err(SpendAuthDenial::Classification(cause));
            }
            let upper =
                upper_bound_pico_usd.ok_or(SpendAuthDenial::UnknownUpperBound { purpose })?;
            if cause == FreeDenial::PayablePrice && upper == 0 {
                // A verified zero bound with a payable catalog quote is incoherent.
                return Err(SpendAuthDenial::Classification(FreeDenial::PayablePrice));
            }
            if upper > remaining_pico_usd {
                return Err(SpendAuthDenial::CapExceeded {
                    required_pico_usd: upper,
                    remaining_pico_usd,
                    purpose,
                });
            }
            Ok(SpendAuthorization {
                channel: SpendChannel::ApiSpend {
                    upper_bound_pico_usd: upper,
                },
                purpose,
            })
        }
    }
}
