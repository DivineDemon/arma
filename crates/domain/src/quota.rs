//! Canonical quota bucket identities and reset status.

use serde::{Deserialize, Serialize};

use crate::{
    AttemptId, BillingIdentity, EvidenceSource, EvidenceUnit, ModelId, ModelRoute, Observation,
    ProjectId, ProviderId, Quantity, QuotaBucketKey, QuotaBudgetId, ReservationId,
    ResetWindowEvidence, ResetWindowKind, Role, RootTaskId, UtcTimestamp, WorkUnitId,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuotaScope {
    BillingAccount {
        billing: BillingIdentity,
    },
    Provider {
        provider: ProviderId,
    },
    Model {
        billing: BillingIdentity,
        model: ModelId,
    },
    /// Canonical upstream pool. Multiple adapter routes may resolve to this key.
    SharedPool {
        billing: BillingIdentity,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedQuotaBucketKey {
    pub scope: QuotaScope,
    pub bucket: String,
}

impl From<QuotaBucketKey> for ScopedQuotaBucketKey {
    fn from(key: QuotaBucketKey) -> Self {
        Self {
            scope: QuotaScope::SharedPool {
                billing: key.billing,
            },
            bucket: key.bucket,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaBucket {
    pub key: ScopedQuotaBucketKey,
    pub unit: EvidenceUnit,
    pub reset: Option<ResetWindowEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuotaResetStatus {
    Unknown,
    /// An inferred time may guide polling.
    Estimated {
        at: UtcTimestamp,
    },
    Upcoming {
        at: UtcTimestamp,
    },
    /// A known boundary was reached. Capacity still requires fresh evidence.
    BoundaryReached {
        at: UtcTimestamp,
    },
}

impl QuotaBucket {
    pub fn reset_status(&self, now: UtcTimestamp) -> QuotaResetStatus {
        let Some(reset) = self.reset.as_ref().filter(|reset| {
            reset.kind != ResetWindowKind::Unknown && reset.provenance.observed_at <= now
        }) else {
            return QuotaResetStatus::Unknown;
        };
        let Some(at) = reset.resets_at else {
            return QuotaResetStatus::Unknown;
        };
        if reset.provenance.source == EvidenceSource::LocallyDerived {
            if now < at {
                QuotaResetStatus::Estimated { at }
            } else {
                QuotaResetStatus::Unknown
            }
        } else if now < at {
            QuotaResetStatus::Upcoming { at }
        } else {
            QuotaResetStatus::BoundaryReached { at }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaCharge {
    pub bucket: ScopedQuotaBucketKey,
    pub quantity: Quantity,
}

/// Nested budget identity. Children must deepen this order when both ends declare a scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuotaBudgetScope {
    Account { billing: BillingIdentity },
    Project { project: ProjectId },
    Task { task: RootTaskId },
    Role { role: Role },
    Agent { attempt: AttemptId },
}

impl QuotaBudgetScope {
    pub const fn depth(&self) -> u8 {
        match self {
            Self::Account { .. } => 0,
            Self::Project { .. } => 1,
            Self::Task { .. } => 2,
            Self::Role { .. } => 3,
            Self::Agent { .. } => 4,
        }
    }
}

/// Whether a reservation may draw the protected premium floor of a bucket.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum QuotaAdmissionClass {
    /// Free or cheap ordinary work. Cannot enter the premium reserve.
    #[default]
    Ordinary,
    /// Designated high-risk execution or independent verification.
    Privileged,
}

impl QuotaAdmissionClass {
    pub const fn is_ordinary(self) -> bool {
        matches!(self, Self::Ordinary)
    }

    fn skip_ordinary(value: &Self) -> bool {
        value.is_ordinary()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaBudget {
    pub id: QuotaBudgetId,
    pub parent: Option<QuotaBudgetId>,
    /// Optional hierarchy label. Omitted legacy budgets stay compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<QuotaBudgetScope>,
    /// A child may declare fewer limits and inherits all ancestor limits.
    pub limits: Vec<QuotaCharge>,
}

/// Analytics class for usage rollups. Distinct from strategy kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskClass {
    Trivial,
    Standard,
    Complex,
    Verification,
    Research,
    Probe,
}

/// Optional dimensions recorded with a hold for usage analytics.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageAttribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_unit: Option<WorkUnitId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_class: Option<TaskClass>,
}

impl UsageAttribution {
    pub fn is_empty(&self) -> bool {
        self.work_unit.is_none() && self.role.is_none() && self.task_class.is_none()
    }
}

/// The trusted coordinator resolves the payer and supplies conservative bounds
/// for each charge. Include all applicable provider and budget buckets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaReservation {
    pub id: ReservationId,
    pub project: ProjectId,
    pub attempt: AttemptId,
    /// Zero for an adapter turn, one-based for direct tool-loop requests.
    pub round: u32,
    pub route: ModelRoute,
    pub billing: BillingIdentity,
    pub budget: QuotaBudgetId,
    pub charges: Vec<QuotaCharge>,
    /// Ordinary work is blocked from the premium reserve unless policy says otherwise.
    #[serde(default, skip_serializing_if = "QuotaAdmissionClass::skip_ordinary")]
    pub admission: QuotaAdmissionClass,
    #[serde(default, skip_serializing_if = "UsageAttribution::is_empty")]
    pub attribution: UsageAttribution,
}

/// Reconciled actuals for a single hold. Omitted dimensions retain their debit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "usage", rename_all = "snake_case")]
pub enum QuotaSettlement {
    NotExecuted,
    Reported(Vec<Quantity>),
}

/// Fields omitted by a provider retain their previous observation and timestamp.
/// A present observation can explicitly report an unknown value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaProviderUpdate {
    pub bucket: ScopedQuotaBucketKey,
    pub remaining: Option<Observation<Quantity>>,
    pub reset: Option<ResetWindowEvidence>,
}

/// Signed amounts use the registered bucket's unit. A negative local balance
/// represents commitments beyond available capacity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaRevision {
    pub version: u64,
    pub recorded_at: UtcTimestamp,
    pub remaining: Option<Observation<Quantity>>,
    pub reset: Option<ResetWindowEvidence>,
    /// The unexpired ledger balance before applying the remaining observation.
    pub local_before: Option<i128>,
    /// Exact report after deducting holds and usage that may be absent from it.
    pub reconciled_remaining: Option<i128>,
    /// Reconciled report minus local balance. A difference alone cannot
    /// distinguish external usage from a reset or delayed reporting.
    pub drift: Option<i128>,
}
