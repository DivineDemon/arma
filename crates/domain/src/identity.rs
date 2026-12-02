use std::{fmt, num::NonZeroU32, str::FromStr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! identifiers {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
            #[serde(transparent)]
            pub struct $name(Uuid);

            impl $name {
                /// Generates a random UUID v4.
                pub fn generate() -> Self {
                    Self(Uuid::new_v4())
                }
            }

            impl fmt::Display for $name {
                fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.0.fmt(formatter)
                }
            }

            impl FromStr for $name {
                type Err = uuid::Error;

                fn from_str(value: &str) -> Result<Self, Self::Err> {
                    value.parse().map(Self)
                }
            }
        )+
    };
}

identifiers!(
    ProjectId,
    RootTaskId,
    WorkUnitId,
    AttemptId,
    LeaseId,
    SessionId,
    CommandId,
    ToolCallId,
    EventId,
    CorrelationId,
    ProviderAccountId,
    BillingAccountId,
    ReservationId,
    CredentialRefId,
    IdempotencyKey,
    DecisionId,
    EvaluationCaseId,
    AcceptanceCriterionId,
    VerificationId,
);

/// UTC time encoded as signed Unix epoch milliseconds.
/// Negative values represent instants before 1970-01-01T00:00:00Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UtcTimestamp(i64);

impl UtcTimestamp {
    pub const fn from_unix_millis(value: i64) -> Self {
        Self(value)
    }

    pub const fn unix_millis(self) -> i64 {
        self.0
    }
}

/// Positive wire schema version. Readers decide which versions they support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaVersion(NonZeroU32);

impl SchemaVersion {
    pub const V1: Self = Self(NonZeroU32::MIN);

    pub const fn new(version: NonZeroU32) -> Self {
        Self(version)
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}
