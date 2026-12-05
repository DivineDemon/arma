//! Usage analytics over settled quota holds.
//!
//! Each reservation contributes once. Shared billing identities roll up without
//! inventing extra usage from route aliases. Exact provider reports stay exact;
//! retained hold amounts are estimated local derivations.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{
    BillingIdentity, Confidence, EvidenceSource, EvidenceUnit, Measurement, ModelId, ModelRoute,
    ProjectId, ProviderId, Quantity, QuotaCharge, QuotaSettlement, ReservationId, Role, TaskClass,
    UsageAttribution, UtcTimestamp, WorkUnitId,
};

use crate::{QuotaLedger, StoreError};

/// One measured or retained usage quantity with visible provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageAmount {
    pub unit: EvidenceUnit,
    pub measurement: Measurement<u64>,
    pub source: EvidenceSource,
    pub method: &'static str,
}

/// Per-reservation analytics row. The building block for every rollup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRecord {
    pub reservation: ReservationId,
    pub project: ProjectId,
    pub work_unit: Option<WorkUnitId>,
    pub role: Option<Role>,
    pub task_class: Option<TaskClass>,
    pub route: ModelRoute,
    pub billing: BillingIdentity,
    pub amounts: Vec<UsageAmount>,
    pub observed_at: Option<UtcTimestamp>,
}

/// Aggregated usage for one billing identity. Reservation IDs stay unique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingUsageRollup {
    pub billing: BillingIdentity,
    pub reservations: BTreeSet<ReservationId>,
    pub amounts: Vec<UsageAmount>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageSummary {
    pub records: Vec<UsageRecord>,
    pub by_billing: Vec<BillingUsageRollup>,
    pub as_of: UtcTimestamp,
}

impl UsageSummary {
    pub fn for_work_unit(&self, id: WorkUnitId) -> Vec<&UsageRecord> {
        self.records
            .iter()
            .filter(|record| record.work_unit == Some(id))
            .collect()
    }

    pub fn for_model(&self, model: &ModelId) -> Vec<&UsageRecord> {
        self.records
            .iter()
            .filter(|record| &record.route.model_id == model)
            .collect()
    }

    pub fn for_provider(&self, provider: &ProviderId) -> Vec<&UsageRecord> {
        self.records
            .iter()
            .filter(|record| &record.route.provider_id == provider)
            .collect()
    }

    pub fn for_role(&self, role: Role) -> Vec<&UsageRecord> {
        self.records
            .iter()
            .filter(|record| record.role == Some(role))
            .collect()
    }

    pub fn for_task_class(&self, class: TaskClass) -> Vec<&UsageRecord> {
        self.records
            .iter()
            .filter(|record| record.task_class == Some(class))
            .collect()
    }

    pub fn billing_rollup(&self, billing: &BillingIdentity) -> Option<&BillingUsageRollup> {
        self.by_billing
            .iter()
            .find(|rollup| &rollup.billing == billing)
    }
}

impl QuotaLedger {
    /// Project settled holds into usage analytics. Unsettled holds are omitted.
    pub fn summarize_usage(&mut self, as_of: UtcTimestamp) -> Result<UsageSummary, StoreError> {
        let records = load_records(&self.0.connection, as_of)?;
        let by_billing = rollup_billing(&records);
        Ok(UsageSummary {
            records,
            by_billing,
            as_of,
        })
    }
}

/// Exact provider-reported totals across records. Estimated and unknown amounts
/// are excluded so a reconciliation never invents precision.
pub fn exact_ledger_totals(
    records: &[UsageRecord],
) -> Result<Vec<(EvidenceUnit, u64)>, StoreError> {
    let mut keyed: BTreeMap<String, (EvidenceUnit, u64)> = BTreeMap::new();
    for record in records {
        for amount in &record.amounts {
            let Measurement::Exact { value } = amount.measurement else {
                continue;
            };
            if amount.source != EvidenceSource::ProviderReported {
                continue;
            }
            let key = serde_json::to_string(&amount.unit)?;
            let entry = keyed.entry(key).or_insert_with(|| (amount.unit.clone(), 0));
            entry.1 = entry
                .1
                .checked_add(value)
                .ok_or(StoreError::QuotaConflict)?;
        }
    }
    Ok(keyed.into_values().collect())
}

fn load_records(
    db: &rusqlite::Connection,
    as_of: UtcTimestamp,
) -> Result<Vec<UsageRecord>, StoreError> {
    let mut query = db.prepare(
        "SELECT h.id, h.request, s.settlement, s.recorded_at_ms
         FROM quota_holds h
         JOIN quota_settlements s ON s.reservation_id = h.id
         ORDER BY h.id",
    )?;
    let mut rows = query.query([])?;
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let reservation: ReservationId = id.parse().map_err(|_| StoreError::InvalidTurnScope)?;
        if !seen.insert(reservation) {
            return Err(StoreError::QuotaConflict);
        }
        let request: arma_domain::QuotaReservation =
            serde_json::from_str(&row.get::<_, String>(1)?)?;
        let settlement: QuotaSettlement = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let recorded: Option<i64> = row.get(3)?;
        let observed_at = recorded.map(UtcTimestamp::from_unix_millis);
        if observed_at.is_some_and(|at| at > as_of) {
            continue;
        }
        let amounts = match settlement {
            QuotaSettlement::NotExecuted => Vec::new(),
            QuotaSettlement::Reported(actuals) => amounts_for(&request.charges, &actuals),
        };
        let UsageAttribution {
            work_unit,
            role,
            task_class,
        } = request.attribution;
        records.push(UsageRecord {
            reservation,
            project: request.project,
            work_unit,
            role,
            task_class,
            route: request.route,
            billing: request.billing,
            amounts,
            observed_at,
        });
    }
    Ok(records)
}

fn amounts_for(charges: &[QuotaCharge], actuals: &[Quantity]) -> Vec<UsageAmount> {
    let mut amounts = Vec::with_capacity(charges.len());
    for charge in charges {
        if let Some(actual) = actuals
            .iter()
            .find(|actual| actual.unit == charge.quantity.unit)
        {
            amounts.push(UsageAmount {
                unit: actual.unit.clone(),
                measurement: Measurement::Exact {
                    value: actual.amount,
                },
                source: EvidenceSource::ProviderReported,
                method: "quota settlement report",
            });
        } else {
            // Missing dimensions retain the held debit as a local estimate.
            amounts.push(UsageAmount {
                unit: charge.quantity.unit.clone(),
                measurement: Measurement::Estimated {
                    value: charge.quantity.amount,
                    confidence: Confidence::Low,
                },
                source: EvidenceSource::LocallyDerived,
                method: "retained reservation debit",
            });
        }
    }
    for actual in actuals {
        if charges
            .iter()
            .any(|charge| charge.quantity.unit == actual.unit)
        {
            continue;
        }
        amounts.push(UsageAmount {
            unit: actual.unit.clone(),
            measurement: Measurement::Exact {
                value: actual.amount,
            },
            source: EvidenceSource::ProviderReported,
            method: "quota settlement report",
        });
    }
    amounts
}

fn rollup_billing(records: &[UsageRecord]) -> Vec<BillingUsageRollup> {
    let mut groups: BTreeMap<String, BillingUsageRollup> = BTreeMap::new();
    for record in records {
        let key = serde_json::to_string(&record.billing).unwrap_or_default();
        let entry = groups.entry(key).or_insert_with(|| BillingUsageRollup {
            billing: record.billing.clone(),
            reservations: BTreeSet::new(),
            amounts: Vec::new(),
        });
        if !entry.reservations.insert(record.reservation) {
            continue;
        }
        merge_amounts(&mut entry.amounts, &record.amounts);
    }
    groups.into_values().collect()
}

fn merge_amounts(dst: &mut Vec<UsageAmount>, src: &[UsageAmount]) {
    for incoming in src {
        if let Some(existing) = dst.iter_mut().find(|amount| {
            amount.unit == incoming.unit
                && amount.source == incoming.source
                && std::mem::discriminant(&amount.measurement)
                    == std::mem::discriminant(&incoming.measurement)
        }) {
            match (&mut existing.measurement, &incoming.measurement) {
                (Measurement::Exact { value }, Measurement::Exact { value: add })
                | (
                    Measurement::Estimated { value, .. },
                    Measurement::Estimated { value: add, .. },
                ) => {
                    *value = value.saturating_add(*add);
                }
                _ => dst.push(incoming.clone()),
            }
        } else {
            dst.push(incoming.clone());
        }
    }
}
