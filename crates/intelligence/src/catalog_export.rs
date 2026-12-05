//! Text and JSON views of one catalog snapshot.
//!
//! Filters select by provider, account, model, and availability. The view is a
//! copy of the matching models. It does not change the stored snapshot. A
//! repeated price is rejected before filtering, so a filter cannot hide it.
//!
//! A quote of zero pico-USD stays zero, with its unit. A unit with no quote
//! stays unknown and is not rendered as zero. Observation age uses
//! [`ModelDescriptor::observation_age_ms`]: a missing or future timestamp is
//! unknown, not zero and not stale. An age older than the stale window is
//! stale. Stale does not rewrite the price. The default window is the health
//! recorder's stale window, and the comparison is the same strict greater-than.
//!
//! Reasoning efforts are copied from the model. They are not renamed onto a
//! harness scale.
//!
//! This module does not refresh a catalog, send a probe, or call a provider.

use std::str::FromStr;

use arma_domain::{
    CatalogSnapshot, EvidenceSource, ModelAvailability, ModelDescriptor, PriceUnit,
    ProviderAccountId, UtcTimestamp,
};
use serde::Serialize;
use thiserror::Error;

use crate::{HealthPolicy, SchedulerError, catalog_refresh::index_models};

/// Default observation age after which an export marks a timestamp stale.
///
/// This is [`HealthPolicy::DEFAULT_STALE_AFTER`]. An age equal to the window
/// is still current. Only an older age is stale.
pub fn default_catalog_stale_after_ms() -> u64 {
    u64::try_from(HealthPolicy::DEFAULT_STALE_AFTER.as_millis())
        .expect("the default health stale window fits in milliseconds")
}

/// Availability filter. `Unknown` matches a model with no availability evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvailabilityFilter {
    Listed,
    Unavailable,
    Unknown,
}

impl FromStr for AvailabilityFilter {
    type Err = CatalogExportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "listed" => Ok(Self::Listed),
            "unavailable" => Ok(Self::Unavailable),
            "unknown" => Ok(Self::Unknown),
            _ => Err(CatalogExportError::Availability),
        }
    }
}

/// Models to include. Empty fields are unset and do not narrow the view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogExportFilter {
    pub provider_id: Option<String>,
    pub account_id: Option<String>,
    pub model_id: Option<String>,
    pub availability: Option<AvailabilityFilter>,
}

/// Clock and filter for one export. The caller supplies the time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogExportRequest {
    pub now_unix_ms: i64,
    pub stale_after_ms: u64,
    pub filter: CatalogExportFilter,
}

#[derive(Debug, Error)]
pub enum CatalogExportError {
    #[error("catalog stale window must be a positive number of milliseconds")]
    StaleWindow,
    #[error("catalog {field} filter is empty")]
    EmptyFilter { field: &'static str },
    #[error("catalog account filter is not a UUID; pass the provider account id")]
    Account,
    #[error("catalog availability filter must be listed, unavailable, or unknown")]
    Availability,
    #[error(transparent)]
    InvalidSnapshot(#[from] SchedulerError),
    #[error("catalog snapshot JSON is invalid")]
    Snapshot(#[source] serde_json::Error),
    #[error("catalog model `{model}` repeats the {unit} price")]
    DuplicatePrice { model: String, unit: &'static str },
}

/// Rendered catalog view. The stored snapshot is not inside this value.
#[derive(Debug, Serialize)]
#[must_use]
pub struct CatalogExport {
    provider_id: String,
    account_id: String,
    now_unix_ms: i64,
    stale_after_ms: u64,
    models: Vec<ExportedModel>,
}

impl CatalogExport {
    pub fn to_human(&self) -> String {
        let mut lines = Vec::new();
        lines.push("catalog snapshot".to_owned());
        lines.push(format!("provider_id: {}", display_token(&self.provider_id)));
        lines.push(format!("account_id: {}", display_token(&self.account_id)));
        lines.push(format!("now_unix_ms: {}", self.now_unix_ms));
        lines.push(format!("stale_after_ms: {}", self.stale_after_ms));
        lines.push(format!("models: {}", self.models.len()));
        for model in &self.models {
            lines.push(String::new());
            model.write_human(&mut lines);
        }
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }

    pub fn to_json(&self) -> String {
        let mut text =
            serde_json::to_string_pretty(self).expect("catalog export is JSON-serializable");
        text.push('\n');
        text
    }
}

#[derive(Debug, Serialize)]
struct ExportedModel {
    provider_id: String,
    account_id: String,
    model_id: String,
    availability: &'static str,
    reasoning: ExportedReasoning,
    prices: Vec<PriceLine>,
    observation: ExportedObservation,
}

impl ExportedModel {
    fn write_human(&self, lines: &mut Vec<String>) {
        lines.push(format!("model {}", display_token(&self.model_id)));
        lines.push(format!(
            "  provider_id: {}",
            display_token(&self.provider_id)
        ));
        lines.push(format!("  account_id: {}", display_token(&self.account_id)));
        lines.push(format!("  availability: {}", self.availability));
        self.reasoning.write_human(lines);
        lines.push("  prices:".to_owned());
        for price in &self.prices {
            lines.push(format!("    {}", price.human()));
        }
        self.observation.write_human(lines);
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ExportedReasoning {
    Unknown,
    Known {
        offered: Vec<String>,
        default: Reported<String>,
    },
}

impl ExportedReasoning {
    fn write_human(&self, lines: &mut Vec<String>) {
        match self {
            Self::Unknown => lines.push("  reasoning: unknown".to_owned()),
            Self::Known { offered, default } => {
                lines.push("  reasoning:".to_owned());
                lines.push("    offered:".to_owned());
                if offered.is_empty() {
                    lines.push("      (none)".to_owned());
                } else {
                    for effort in offered {
                        lines.push(format!("      - {}", display_token(effort)));
                    }
                }
                lines.push(format!("    default: {}", reported_text(default)));
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct PriceLine {
    unit: PriceUnit,
    status: PriceStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pico_usd: Option<u64>,
}

impl PriceLine {
    fn human(&self) -> String {
        let unit = unit_name(self.unit);
        match (self.status, self.pico_usd) {
            (PriceStatus::Unknown, None) => format!("{unit}: unknown"),
            (PriceStatus::Zero, Some(pico_usd)) => format!("{unit}: {pico_usd} pico_usd (zero)"),
            (PriceStatus::Nonzero, Some(pico_usd)) => {
                format!("{unit}: {pico_usd} pico_usd (nonzero)")
            }
            (PriceStatus::Unknown, Some(_))
            | (PriceStatus::Zero, None)
            | (PriceStatus::Nonzero, None) => {
                unreachable!("price status and pico-USD amount disagree")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum PriceStatus {
    Unknown,
    Zero,
    Nonzero,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Reported<T> {
    Unknown,
    Known { value: T },
}

#[derive(Debug, Serialize)]
struct ExportedObservation {
    source: Reported<String>,
    method: Reported<String>,
    observed_at_unix_ms: Reported<i64>,
    age_ms: Reported<u64>,
    freshness: Freshness,
}

impl ExportedObservation {
    fn write_human(&self, lines: &mut Vec<String>) {
        lines.push("  observation:".to_owned());
        lines.push(format!("    source: {}", reported_text(&self.source)));
        lines.push(format!("    method: {}", reported_text(&self.method)));
        lines.push(format!(
            "    observed_at_unix_ms: {}",
            reported_text(&self.observed_at_unix_ms)
        ));
        lines.push(format!("    age_ms: {}", reported_text(&self.age_ms)));
        lines.push(format!("    freshness: {}", self.freshness.label()));
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Freshness {
    Unknown,
    Current,
    Stale,
}

impl Freshness {
    const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Current => "current",
            Self::Stale => "stale",
        }
    }
}

struct ParsedFilter {
    provider_id: Option<String>,
    account_id: Option<ProviderAccountId>,
    model_id: Option<String>,
    availability: Option<AvailabilityFilter>,
}

impl ParsedFilter {
    fn matches(&self, model: &ModelDescriptor) -> bool {
        if self
            .provider_id
            .as_ref()
            .is_some_and(|provider| provider != &model.route.provider_id.0)
        {
            return false;
        }
        if self
            .account_id
            .is_some_and(|account| account != model.route.account_id)
        {
            return false;
        }
        if self
            .model_id
            .as_ref()
            .is_some_and(|model_id| model_id != &model.route.model_id.0)
        {
            return false;
        }
        match self.availability {
            None => true,
            Some(AvailabilityFilter::Listed) => {
                model.availability == Some(ModelAvailability::Listed)
            }
            Some(AvailabilityFilter::Unavailable) => {
                model.availability == Some(ModelAvailability::Unavailable)
            }
            Some(AvailabilityFilter::Unknown) => model.availability.is_none(),
        }
    }
}

/// Read a catalog snapshot document. This does not open a network connection.
pub fn parse_catalog_snapshot(text: &str) -> Result<CatalogSnapshot, CatalogExportError> {
    serde_json::from_str(text).map_err(CatalogExportError::Snapshot)
}

/// Build a filtered view. `snapshot` is borrowed and left unchanged.
pub fn export_catalog_snapshot(
    snapshot: &CatalogSnapshot,
    request: &CatalogExportRequest,
) -> Result<CatalogExport, CatalogExportError> {
    if request.stale_after_ms == 0 {
        return Err(CatalogExportError::StaleWindow);
    }
    let filter = parse_filter(&request.filter)?;
    let now = UtcTimestamp::from_unix_millis(request.now_unix_ms);
    if snapshot.provider_id.0.is_empty() || snapshot.provider_id.0.chars().any(char::is_control) {
        return Err(SchedulerError::InvalidScope { field: "provider" }.into());
    }
    index_models(snapshot).map_err(SchedulerError::from)?;
    let mut models = Vec::new();
    for model in &snapshot.models {
        let prices = export_prices(model)?;
        if filter.matches(model) {
            models.push(export_model(model, prices, now, request.stale_after_ms));
        }
    }
    Ok(CatalogExport {
        provider_id: snapshot.provider_id.0.clone(),
        account_id: snapshot.account_id.to_string(),
        now_unix_ms: request.now_unix_ms,
        stale_after_ms: request.stale_after_ms,
        models,
    })
}

fn parse_filter(filter: &CatalogExportFilter) -> Result<ParsedFilter, CatalogExportError> {
    require_present(&filter.provider_id, "provider")?;
    require_present(&filter.model_id, "model")?;
    require_present(&filter.account_id, "account")?;
    let account_id = filter
        .account_id
        .as_deref()
        .map(str::parse::<ProviderAccountId>)
        .transpose()
        .map_err(|_| CatalogExportError::Account)?;
    Ok(ParsedFilter {
        provider_id: filter.provider_id.clone(),
        account_id,
        model_id: filter.model_id.clone(),
        availability: filter.availability,
    })
}

fn require_present(value: &Option<String>, field: &'static str) -> Result<(), CatalogExportError> {
    if value.as_ref().is_some_and(String::is_empty) {
        return Err(CatalogExportError::EmptyFilter { field });
    }
    Ok(())
}

fn export_model(
    model: &ModelDescriptor,
    prices: Vec<PriceLine>,
    now: UtcTimestamp,
    stale_after_ms: u64,
) -> ExportedModel {
    ExportedModel {
        provider_id: model.route.provider_id.0.clone(),
        account_id: model.route.account_id.to_string(),
        model_id: model.route.model_id.0.clone(),
        availability: availability_name(model.availability),
        reasoning: export_reasoning(model),
        prices,
        observation: export_observation(model, now, stale_after_ms),
    }
}

fn export_reasoning(model: &ModelDescriptor) -> ExportedReasoning {
    let Some(reasoning) = &model.reasoning else {
        return ExportedReasoning::Unknown;
    };
    ExportedReasoning::Known {
        offered: reasoning
            .offered
            .iter()
            .map(|effort| effort.0.clone())
            .collect(),
        default: match &reasoning.default {
            None => Reported::Unknown,
            Some(effort) => Reported::Known {
                value: effort.0.clone(),
            },
        },
    }
}

fn export_prices(model: &ModelDescriptor) -> Result<Vec<PriceLine>, CatalogExportError> {
    let mut slots = [None; PRICE_UNIT_COUNT];
    if let Some(prices) = &model.prices {
        for quote in prices {
            let index = unit_index(quote.unit);
            if slots[index].is_some() {
                return Err(CatalogExportError::DuplicatePrice {
                    model: model.route.model_id.0.clone(),
                    unit: unit_name(quote.unit),
                });
            }
            slots[index] = Some(quote.pico_usd);
        }
    }
    Ok(ordered_units()
        .into_iter()
        .map(|unit| {
            let (status, pico_usd) = match slots[unit_index(unit)] {
                None => (PriceStatus::Unknown, None),
                Some(0) => (PriceStatus::Zero, Some(0)),
                Some(pico_usd) => (PriceStatus::Nonzero, Some(pico_usd)),
            };
            PriceLine {
                unit,
                status,
                pico_usd,
            }
        })
        .collect())
}

fn export_observation(
    model: &ModelDescriptor,
    now: UtcTimestamp,
    stale_after_ms: u64,
) -> ExportedObservation {
    let Some(provenance) = &model.provenance else {
        return ExportedObservation {
            source: Reported::Unknown,
            method: Reported::Unknown,
            observed_at_unix_ms: Reported::Unknown,
            age_ms: Reported::Unknown,
            freshness: Freshness::Unknown,
        };
    };
    let age = model.observation_age_ms(now);
    let freshness = match age {
        None => Freshness::Unknown,
        Some(age_ms) if age_ms > stale_after_ms => Freshness::Stale,
        Some(_) => Freshness::Current,
    };
    ExportedObservation {
        source: Reported::Known {
            value: source_name(provenance.source).to_owned(),
        },
        method: Reported::Known {
            value: provenance.method.clone(),
        },
        observed_at_unix_ms: Reported::Known {
            value: provenance.observed_at.unix_millis(),
        },
        age_ms: match age {
            None => Reported::Unknown,
            Some(age_ms) => Reported::Known { value: age_ms },
        },
        freshness,
    }
}

fn availability_name(availability: Option<ModelAvailability>) -> &'static str {
    match availability {
        Some(ModelAvailability::Listed) => "listed",
        Some(ModelAvailability::Unavailable) => "unavailable",
        None => "unknown",
    }
}

fn source_name(source: EvidenceSource) -> &'static str {
    match source {
        EvidenceSource::ProviderReported => "provider_reported",
        EvidenceSource::LocallyMeasured => "locally_measured",
        EvidenceSource::LocallyDerived => "locally_derived",
    }
}

const PRICE_UNIT_COUNT: usize = 6;

fn ordered_units() -> [PriceUnit; PRICE_UNIT_COUNT] {
    [
        PriceUnit::InputToken,
        PriceUnit::OutputToken,
        PriceUnit::CacheReadToken,
        PriceUnit::CacheWriteToken,
        PriceUnit::Request,
        PriceUnit::Image,
    ]
}

fn unit_index(unit: PriceUnit) -> usize {
    match unit {
        PriceUnit::InputToken => 0,
        PriceUnit::OutputToken => 1,
        PriceUnit::CacheReadToken => 2,
        PriceUnit::CacheWriteToken => 3,
        PriceUnit::Request => 4,
        PriceUnit::Image => 5,
    }
}

fn unit_name(unit: PriceUnit) -> &'static str {
    match unit {
        PriceUnit::InputToken => "input_token",
        PriceUnit::OutputToken => "output_token",
        PriceUnit::CacheReadToken => "cache_read_token",
        PriceUnit::CacheWriteToken => "cache_write_token",
        PriceUnit::Request => "request",
        PriceUnit::Image => "image",
    }
}

fn reported_text<T: ToString>(value: &Reported<T>) -> String {
    match value {
        Reported::Unknown => "unknown".to_owned(),
        Reported::Known { value } => display_token(&value.to_string()),
    }
}

fn display_token(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            other if other.is_control() => {
                escaped.push_str(&format!("\\u{{{:x}}}", u32::from(other)));
            }
            other => escaped.push(other),
        }
    }
    if escaped.is_empty() || escaped.starts_with(' ') || escaped.ends_with(' ') {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

#[cfg(test)]
mod tests {
    use super::{ordered_units, unit_index, unit_name};

    #[test]
    fn price_unit_order_is_stable() {
        let names: Vec<_> = ordered_units().into_iter().map(unit_name).collect();
        assert_eq!(
            names,
            [
                "input_token",
                "output_token",
                "cache_read_token",
                "cache_write_token",
                "request",
                "image",
            ]
        );
        let mut seen = [false; super::PRICE_UNIT_COUNT];
        for unit in ordered_units() {
            let index = unit_index(unit);
            assert!(!seen[index], "{}", unit_name(unit));
            seen[index] = true;
        }
        assert_eq!(seen, [true; super::PRICE_UNIT_COUNT]);
    }
}
