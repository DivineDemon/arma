//! Multi-unit ledger quantities and the conversions this crate allows.
//!
//! A quantity changes unit only through an explicit [`ConversionRule`]. The
//! same unit stays as it is. A missing rate, an unknown amount, or an estimate
//! is not rewritten as a known amount. Pico-USD stays an exact integer. This
//! module does not round a quantity into decimal dollars.
//!
//! [`crate::BillingIdentity`] names who is billed. [`ResetWindowEvidence`]
//! names how a quota window resets. Neither type stores the other.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{EvidenceUnit, Measurement, PriceQuote, PriceUnit, Provenance, Quantity, UtcTimestamp};

/// How a quota window moves. The kind does not imply a reset time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetWindowKind {
    /// The boundary is a fixed schedule instant.
    Fixed,
    /// The window starts when activity occurs and ends a duration later.
    Sliding,
    /// The window is a trailing duration that moves with time.
    Rolling,
    /// The source did not establish which kind applies.
    Unknown,
}

/// Evidence about a quota window. This is not a [`crate::BillingIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetWindowEvidence {
    pub kind: ResetWindowKind,
    /// Absent when the next reset instant is unknown.
    pub resets_at: Option<UtcTimestamp>,
    pub provenance: Provenance,
}

/// A formula whose inputs are already known. There is no default rate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "formula", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConversionRule {
    /// Keep the amount when it is already expressed in `unit`.
    Identity { unit: EvidenceUnit },
    /// `amount * quote.pico_usd`, in pico-USD.
    /// The quote's unit must be the same dimension as the amount.
    Price { quote: PriceQuote },
    /// `millionths * whole / 1_000_000`, in `whole.unit`.
    /// `1_000_000` millionths is the whole amount. The division must be exact.
    FractionOf { whole: Quantity },
    /// `credits * pico_usd_per_credit`, in pico-USD.
    CreditRate { pico_usd_per_credit: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConversionError {
    #[error("amount is missing")]
    MissingAmount,
    #[error("amount is unknown")]
    UnknownAmount,
    #[error("estimated amount is not exact")]
    EstimatedAmount,
    #[error("no supported conversion relates these units")]
    Unsupported,
    #[error("conversion is not exact")]
    Inexact,
    #[error("conversion overflowed")]
    Overflow,
}

/// Convert `amount` with `rule`.
///
/// `None` is a missing amount. [`Measurement::Unknown`] stays unresolved.
/// An estimate is returned only for same-unit identity. Every other successful
/// result is exact. A rule that does not relate the units fails. It does not
/// yield zero.
pub fn convert(
    amount: Option<&Measurement<Quantity>>,
    rule: &ConversionRule,
) -> Result<Measurement<Quantity>, ConversionError> {
    let Some(amount) = amount else {
        return Err(ConversionError::MissingAmount);
    };
    match amount {
        Measurement::Unknown => Err(ConversionError::UnknownAmount),
        Measurement::Estimated { value, .. } => convert_estimated(amount, value, rule),
        Measurement::Exact { value } => {
            apply(value, rule).map(|value| Measurement::Exact { value })
        }
    }
}

fn convert_estimated(
    amount: &Measurement<Quantity>,
    value: &Quantity,
    rule: &ConversionRule,
) -> Result<Measurement<Quantity>, ConversionError> {
    if let ConversionRule::Identity { unit } = rule
        && &value.unit == unit
    {
        return Ok(amount.clone());
    }
    match apply(value, rule) {
        Err(ConversionError::Unsupported) => Err(ConversionError::Unsupported),
        _ => Err(ConversionError::EstimatedAmount),
    }
}

fn apply(quantity: &Quantity, rule: &ConversionRule) -> Result<Quantity, ConversionError> {
    match rule {
        ConversionRule::Identity { unit } => identity(quantity, unit),
        ConversionRule::Price { quote } => price(quantity, *quote),
        ConversionRule::FractionOf { whole } => fraction_of(quantity, whole),
        ConversionRule::CreditRate {
            pico_usd_per_credit,
        } => credit_rate(quantity, *pico_usd_per_credit),
    }
}

fn identity(quantity: &Quantity, unit: &EvidenceUnit) -> Result<Quantity, ConversionError> {
    if &quantity.unit == unit {
        Ok(quantity.clone())
    } else {
        Err(ConversionError::Unsupported)
    }
}

fn price(quantity: &Quantity, quote: PriceQuote) -> Result<Quantity, ConversionError> {
    let Some(unit) = priced_unit(quote.unit) else {
        return Err(ConversionError::Unsupported);
    };
    if quantity.unit != unit {
        return Err(ConversionError::Unsupported);
    }
    Ok(Quantity {
        amount: quantity
            .amount
            .checked_mul(quote.pico_usd)
            .ok_or(ConversionError::Overflow)?,
        unit: EvidenceUnit::PicoUsd,
    })
}

/// Evidence dimension billed by a price quote. An image quote has none.
fn priced_unit(unit: PriceUnit) -> Option<EvidenceUnit> {
    Some(match unit {
        PriceUnit::InputToken => EvidenceUnit::InputTokens,
        PriceUnit::OutputToken => EvidenceUnit::OutputTokens,
        PriceUnit::CacheReadToken => EvidenceUnit::CacheReadTokens,
        PriceUnit::CacheWriteToken => EvidenceUnit::CacheWriteTokens,
        PriceUnit::Request => EvidenceUnit::Requests,
        PriceUnit::Image => return None,
    })
}

fn fraction_of(quantity: &Quantity, whole: &Quantity) -> Result<Quantity, ConversionError> {
    if quantity.unit != EvidenceUnit::FractionMillionths || !fraction_target(&whole.unit) {
        return Err(ConversionError::Unsupported);
    }
    if quantity.amount > 1_000_000 {
        return Err(ConversionError::Inexact);
    }
    let quot = whole.amount / 1_000_000;
    let rem = whole.amount % 1_000_000;
    let scaled_rem = quantity
        .amount
        .checked_mul(rem)
        .ok_or(ConversionError::Overflow)?;
    if scaled_rem % 1_000_000 != 0 {
        return Err(ConversionError::Inexact);
    }
    let major = quantity
        .amount
        .checked_mul(quot)
        .ok_or(ConversionError::Overflow)?;
    Ok(Quantity {
        amount: major
            .checked_add(scaled_rem / 1_000_000)
            .ok_or(ConversionError::Overflow)?,
        unit: whole.unit.clone(),
    })
}

/// A percentage of a percentage is a different scale, so it is not a formula.
fn fraction_target(unit: &EvidenceUnit) -> bool {
    !matches!(unit, EvidenceUnit::FractionMillionths)
}

fn credit_rate(quantity: &Quantity, pico_usd_per_credit: u64) -> Result<Quantity, ConversionError> {
    if quantity.unit != EvidenceUnit::Credits {
        return Err(ConversionError::Unsupported);
    }
    Ok(Quantity {
        amount: quantity
            .amount
            .checked_mul(pico_usd_per_credit)
            .ok_or(ConversionError::Overflow)?,
        unit: EvidenceUnit::PicoUsd,
    })
}
