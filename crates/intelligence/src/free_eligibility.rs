//! Free-only eligibility from price and account entitlement evidence.
//!
//! A provider free label and a promotion name are not prices. An unknown
//! price, a missing entitlement, or an expired promotion fails closed.
//! Subscription allowance on one route does not authorize billed API usage
//! on another, including an alias that shares its billing identity.
//!
//! Catalog presence stays in [`CatalogHistory::admit_dispatch`](crate::CatalogHistory::admit_dispatch).
//! This module does not weaken that gate. A capability override is not
//! evidence for this decision.

use std::collections::HashMap;

use arma_domain::{
    EvidenceSource, ModelDescriptor, PriceQuote, PriceUnit, Provenance, UtcTimestamp,
};

use crate::catalog_history::{
    CatalogHistory, DispatchDenial, HistoryError, SnapshotPin, SnapshotVersion,
};
use crate::catalog_refresh::CatalogScope;
use crate::identity::{
    Annotated, CanonicalMetadata, Eligibility, IdentityRegistry, Ineligibility, RouteIdentity,
};

/// Account evidence for this route. Included allowance is not billed API usage
/// and does not extend to another route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountEntitlement {
    /// No account observation for this route.
    Missing,
    Observed {
        kind: EntitlementKind,
        provenance: Provenance,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitlementKind {
    /// The source could not separate included allowance from billed usage.
    Unknown,
    /// This route is inside an allowance that adds no spend.
    Included,
    /// This route would use billed API capacity.
    Billed,
}

/// Promotional window for this route. The name is not a price.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Promotion {
    /// The route is not offered through a promotion.
    None,
    /// A promotion name with no verified end.
    Unknown { name: String },
    /// Verified end. The window is over at `expires_at`.
    Until {
        name: String,
        expires_at: UtcTimestamp,
    },
}

/// Evidence that accompanies a route's merged price. The free label is kept
/// so a caller can show it, and it does not decide eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeInputs {
    pub entitlement: AccountEntitlement,
    pub promotion: Promotion,
    pub free_label: Option<String>,
}

/// Maximum age of provider-reported pricing evidence accepted by a decision.
///
/// Matches the default catalog refresh interval. Older price evidence is
/// treated as unknown and fails closed rather than authorizing spend or
/// allowance against a stale rate.
pub const PRICING_STALE_AFTER_MS: u64 = 15 * 60 * 1000;

/// Maximum age of provider-reported account entitlement evidence accepted by a
/// decision. Stale entitlements fail closed as unknown.
pub const ENTITLEMENT_STALE_AFTER_MS: u64 = PRICING_STALE_AFTER_MS;

/// Why free-only admission rejected the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeDenial {
    UnknownPrice,
    PayablePrice,
    MissingEntitlement,
    UnknownEntitlement,
    BilledUsage,
    UnknownPromotion,
    ExpiredPromotion,
}

/// Result of classifying one route. `free_label` is the supplied label and
/// is not an input to `eligibility`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct FreeClassification {
    pub eligibility: Eligibility,
    pub denial: Option<FreeDenial>,
    pub free_label: Option<String>,
}

impl FreeClassification {
    pub fn is_free(&self) -> bool {
        self.denial.is_none() && matches!(self.eligibility, Eligibility::Eligible)
    }
}

/// Free-only decision after the catalog presence gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum FreeOnlyDecision {
    Admit {
        version: SnapshotVersion,
    },
    Deny {
        version: Option<SnapshotVersion>,
        reason: FreeOnlyDenial,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeOnlyDenial {
    /// The latest snapshot already rejected the model.
    Catalog(DispatchDenial),
    Classification(FreeDenial),
    /// The route is outside this catalog scope.
    ScopeMismatch,
    /// The model is listed and this revision has no merged record.
    Unrecorded,
    /// The registry has admitted a newer revision of this route.
    Superseded,
}

/// Classify `pricing` for free-only use at `now`.
///
/// `inputs` may carry a free label. A label, including one that reads as
/// free, does not supply a price or an entitlement. Absent inputs fail closed.
/// Only a provider-reported price can be zero; a derived or measured zero is
/// unknown. Input and output quotes must both be present and zero. Any other
/// reported quote must be zero. A nonzero quote is payable.
pub fn classify_free(
    pricing: Option<&Annotated<Vec<PriceQuote>>>,
    inputs: Option<&FreeInputs>,
    now: UtcTimestamp,
) -> FreeClassification {
    let label = inputs.and_then(|inputs| inputs.free_label.as_deref());
    if let Some(denial) = price_denial(pricing, now) {
        return deny(Ineligibility::Price, denial, label);
    }
    let Some(inputs) = inputs else {
        return deny(
            Ineligibility::Entitlement,
            FreeDenial::MissingEntitlement,
            label,
        );
    };
    if let Some(denial) = entitlement_denial(&inputs.entitlement, now) {
        return deny(Ineligibility::Entitlement, denial, label);
    }
    if let Some(denial) = promotion_denial(&inputs.promotion, now) {
        return deny(Ineligibility::Policy, denial, label);
    }
    FreeClassification {
        eligibility: Eligibility::Eligible,
        denial: None,
        free_label: label.map(str::to_owned),
    }
}

/// Admit `route` under free-only policy.
///
/// The catalog gate runs first. A removed or unconfirmed model stays
/// ineligible. Classification then uses this route's own price and the
/// supplied entitlement. Another alias is not consulted.
pub fn admit_free_only(
    history: &CatalogHistory,
    scope: &CatalogScope,
    registry: &IdentityRegistry,
    route: &RouteIdentity,
    inputs: Option<&FreeInputs>,
    now: UtcTimestamp,
) -> Result<FreeOnlyDecision, HistoryError> {
    if route.provider_id != scope.provider_id || route.account_id != scope.account_id {
        return Ok(FreeOnlyDecision::Deny {
            version: None,
            reason: FreeOnlyDenial::ScopeMismatch,
        });
    }
    Ok(decision_at(
        &history.pin(scope)?,
        registry,
        route,
        inputs,
        now,
    ))
}

pub(crate) fn decision_at(
    pin: &SnapshotPin,
    registry: &IdentityRegistry,
    route: &RouteIdentity,
    inputs: Option<&FreeInputs>,
    now: UtcTimestamp,
) -> FreeOnlyDecision {
    let decision = admitted_price(pin, registry, route, now).and_then(|price| {
        classify_free(price, inputs, now)
            .denial
            .map_or(Ok(()), |denial| Err(FreeOnlyDenial::Classification(denial)))
    });
    let version = pin.version();
    match decision {
        Ok(()) => FreeOnlyDecision::Admit { version },
        Err(reason) => FreeOnlyDecision::Deny {
            version: Some(version),
            reason,
        },
    }
}

/// A route quote can be more specific than a provider's model list. A catalog
/// update that contradicts an older quote invalidates it until the route's
/// own pricing source confirms the price. Never donate prices across upstreams.
pub(crate) fn admitted_price<'a>(
    pin: &SnapshotPin,
    registry: &'a IdentityRegistry,
    route: &RouteIdentity,
    now: UtcTimestamp,
) -> Result<Option<&'a Annotated<Vec<PriceQuote>>>, FreeOnlyDenial> {
    if route.provider_id != pin.scope().provider_id || route.account_id != pin.scope().account_id {
        return Err(FreeOnlyDenial::ScopeMismatch);
    }
    let model = pin
        .listed_model(&route.model_id)
        .map_err(FreeOnlyDenial::Catalog)?;
    let metadata = registry.get(route).ok_or(FreeOnlyDenial::Unrecorded)?;
    if registry
        .current(&route.stem())
        .is_none_or(|current| &current.identity != route)
    {
        return Err(FreeOnlyDenial::Superseded);
    }
    Ok(metadata
        .pricing
        .as_ref()
        .filter(|price| catalog_agrees(model, price, now)))
}

fn catalog_agrees(
    model: &ModelDescriptor,
    price: &Annotated<Vec<PriceQuote>>,
    now: UtcTimestamp,
) -> bool {
    if let Some(observation) = &model.provenance {
        if observation.source != EvidenceSource::ProviderReported {
            return true;
        }
        if observation.observed_at > now || !valid_method(&observation.method) {
            return false;
        }
        if observation.observed_at < price.provenance.observed_at {
            return true;
        }
    } else if model.prices.is_none() {
        // This catalog only reports presence. Use the route's provider quote.
        return true;
    }
    match (&price.value, &model.prices) {
        (Some(route), Some(catalog)) => {
            let (Some(route_table), Some(catalog_table)) =
                (unique_price_table(route), unique_price_table(catalog))
            else {
                return false;
            };
            route_table == catalog_table
        }
        _ => false,
    }
}

/// Current billing aliases of `requested` that are independently free.
///
/// The requested route is not a fallback for itself. A free alias does not
/// add a paid alias, and a route with no billing identity has no fallbacks.
/// An alias omitted from `inputs` fails closed.
pub fn free_only_fallbacks<'a>(
    history: &CatalogHistory,
    scope: &CatalogScope,
    registry: &'a IdentityRegistry,
    requested: &RouteIdentity,
    inputs: &HashMap<RouteIdentity, FreeInputs>,
    now: UtcTimestamp,
) -> Result<Vec<&'a CanonicalMetadata>, HistoryError> {
    let Some(billing) = registry
        .get(requested)
        .and_then(|route| route.billing.clone())
    else {
        return Ok(Vec::new());
    };
    let pin = history.pin(scope)?;
    Ok(registry
        .billing_group(&billing)
        .into_iter()
        .filter(|route| &route.identity != requested)
        .filter(|route| {
            matches!(
                decision_at(
                    &pin,
                    registry,
                    &route.identity,
                    inputs.get(&route.identity),
                    now
                ),
                FreeOnlyDecision::Admit { .. }
            )
        })
        .collect())
}

fn deny(cause: Ineligibility, denial: FreeDenial, label: Option<&str>) -> FreeClassification {
    FreeClassification {
        eligibility: Eligibility::Ineligible { cause },
        denial: Some(denial),
        free_label: label.map(str::to_owned),
    }
}

fn price_denial(
    pricing: Option<&Annotated<Vec<PriceQuote>>>,
    now: UtcTimestamp,
) -> Option<FreeDenial> {
    let Some(pricing) = pricing else {
        return Some(FreeDenial::UnknownPrice);
    };
    if pricing.provenance.source != EvidenceSource::ProviderReported
        || !price_is_fresh(pricing.provenance.observed_at, now)
        || !valid_method(&pricing.provenance.method)
    {
        return Some(FreeDenial::UnknownPrice);
    }
    let Some(quotes) = pricing.value.as_deref() else {
        return Some(FreeDenial::UnknownPrice);
    };
    if quotes.is_empty() {
        return Some(FreeDenial::UnknownPrice);
    }
    let Some(by_unit) = unique_price_table(quotes) else {
        return Some(FreeDenial::UnknownPrice);
    };
    if by_unit.iter().flatten().any(|&pico_usd| pico_usd != 0) {
        return Some(FreeDenial::PayablePrice);
    }
    if !(by_unit[price_unit_slot(PriceUnit::InputToken)].is_some()
        && by_unit[price_unit_slot(PriceUnit::OutputToken)].is_some())
    {
        return Some(FreeDenial::UnknownPrice);
    }
    None
}

pub(crate) fn entitlement_denial(
    entitlement: &AccountEntitlement,
    now: UtcTimestamp,
) -> Option<FreeDenial> {
    match entitlement {
        AccountEntitlement::Missing => Some(FreeDenial::MissingEntitlement),
        AccountEntitlement::Observed { kind, provenance } => {
            if provenance.source != EvidenceSource::ProviderReported
                || !evidence_is_fresh(provenance.observed_at, now, ENTITLEMENT_STALE_AFTER_MS)
                || !valid_method(&provenance.method)
            {
                return Some(FreeDenial::UnknownEntitlement);
            }
            match kind {
                EntitlementKind::Unknown => Some(FreeDenial::UnknownEntitlement),
                EntitlementKind::Billed => Some(FreeDenial::BilledUsage),
                EntitlementKind::Included => None,
            }
        }
    }
}

pub(crate) fn promotion_denial(promotion: &Promotion, now: UtcTimestamp) -> Option<FreeDenial> {
    match promotion {
        Promotion::None => None,
        Promotion::Unknown { .. } => Some(FreeDenial::UnknownPromotion),
        Promotion::Until { name, expires_at } => {
            if !valid_method(name) {
                Some(FreeDenial::UnknownPromotion)
            } else if now >= *expires_at {
                Some(FreeDenial::ExpiredPromotion)
            } else {
                None
            }
        }
    }
}

fn valid_method(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn evidence_is_fresh(observed_at: UtcTimestamp, now: UtcTimestamp, stale_after_ms: u64) -> bool {
    if observed_at > now {
        return false;
    }
    let age = now.unix_millis().saturating_sub(observed_at.unix_millis());
    age <= i64::try_from(stale_after_ms).unwrap_or(i64::MAX)
}

pub(crate) fn price_is_fresh(observed_at: UtcTimestamp, now: UtcTimestamp) -> bool {
    evidence_is_fresh(observed_at, now, PRICING_STALE_AFTER_MS)
}

const fn price_unit_slot(unit: PriceUnit) -> usize {
    match unit {
        PriceUnit::InputToken => 0,
        PriceUnit::OutputToken => 1,
        PriceUnit::CacheReadToken => 2,
        PriceUnit::CacheWriteToken => 3,
        PriceUnit::Request => 4,
        PriceUnit::Image => 5,
    }
}

fn unique_price_table(quotes: &[PriceQuote]) -> Option<[Option<u64>; 6]> {
    let mut table = [None; 6];
    for quote in quotes {
        let slot = price_unit_slot(quote.unit);
        if table[slot].replace(quote.pico_usd).is_some() {
            return None;
        }
    }
    Some(table)
}

/// Derive a conservative pico-USD upper bound for a request envelope from
/// verified pricing quotes.
///
/// Input and output token quotes are both required and every [`PriceUnit`] may
/// appear at most once. Request charges are additive. Nonzero cache/image
/// quotes cannot be bounded from a token envelope and fail closed. Overflow
/// also fails closed.
pub(crate) fn quote_upper_bound(
    quotes: &[PriceQuote],
    input_tokens: u64,
    output_tokens: u64,
) -> Option<u64> {
    if quotes.is_empty() {
        return None;
    }
    let table = unique_price_table(quotes)?;
    let input = table[price_unit_slot(PriceUnit::InputToken)]?;
    let output = table[price_unit_slot(PriceUnit::OutputToken)]?;
    let request = table[price_unit_slot(PriceUnit::Request)].unwrap_or(0);
    for unmodeled in [
        PriceUnit::CacheReadToken,
        PriceUnit::CacheWriteToken,
        PriceUnit::Image,
    ] {
        if table[price_unit_slot(unmodeled)].is_some_and(|pico_usd| pico_usd != 0) {
            return None;
        }
    }
    let input_cost = input.checked_mul(input_tokens.max(1))?;
    let output_cost = output.checked_mul(output_tokens.max(1))?;
    input_cost.checked_add(output_cost)?.checked_add(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arma_domain::{ModelId, ModelRoute, ProviderAccountId, ProviderId};

    #[test]
    fn catalog_agrees_rejects_multiset_collision_in_both_directions() {
        let now = UtcTimestamp::from_unix_millis(1_000);
        let prov = Provenance {
            source: EvidenceSource::ProviderReported,
            method: "catalog".into(),
            observed_at: UtcTimestamp::from_unix_millis(100),
        };
        let dup_zero = vec![
            PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 0,
            },
            PriceQuote {
                unit: PriceUnit::OutputToken,
                pico_usd: 0,
            },
            PriceQuote {
                unit: PriceUnit::OutputToken,
                pico_usd: 0,
            },
        ];
        let payable = vec![
            PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 0,
            },
            PriceQuote {
                unit: PriceUnit::OutputToken,
                pico_usd: 0,
            },
            PriceQuote {
                unit: PriceUnit::Request,
                pico_usd: 500,
            },
        ];
        let make_model = |prices: Vec<PriceQuote>| ModelDescriptor {
            route: ModelRoute {
                provider_id: ProviderId("openrouter".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId("m".into()),
            },
            display_name: None,
            context_window_tokens: None,
            max_output_tokens: None,
            input_modalities: None,
            output_modalities: None,
            capabilities: None,
            reasoning: None,
            prices: Some(prices),
            availability: None,
            provenance: Some(prov.clone()),
        };

        let route_dup = Annotated {
            value: Some(dup_zero.clone()),
            provenance: prov.clone(),
        };
        let model_payable = make_model(payable.clone());
        assert!(!catalog_agrees(&model_payable, &route_dup, now));

        let route_payable = Annotated {
            value: Some(payable),
            provenance: prov.clone(),
        };
        let model_dup = make_model(dup_zero);
        assert!(!catalog_agrees(&model_dup, &route_payable, now));
    }
}
