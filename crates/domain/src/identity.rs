use std::{
    fmt,
    num::{NonZeroU32, NonZeroU64},
    str::FromStr,
};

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

                /// Build a stable identity from an application-defined digest prefix.
                pub fn from_digest_prefix(mut bytes: [u8; 16]) -> Self {
                    // Select the RFC 9562 application-defined version and variant.
                    bytes[6] = (bytes[6] & 0x0f) | 0x80;
                    bytes[8] = (bytes[8] & 0x3f) | 0x80;
                    Self(Uuid::from_bytes(bytes))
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
    AdjudicationId,
    AgentId,
    AgentMessageId,
    ClaimId,
    ClaimVersionId,
    ConflictId,
    SessionId,
    StrategyNodeId,
    CommandId,
    ToolCallId,
    EventId,
    CorrelationId,
    ProviderAccountId,
    BillingAccountId,
    ReservationId,
    QuotaBudgetId,
    CredentialRefId,
    IdempotencyKey,
    DecisionId,
    EvaluationCaseId,
    AcceptanceCriterionId,
    VerificationId,
    TranscriptEntryId,
    MemoryId,
    StakeId,
    AlternativeId,
    EvaluationCriterionId,
    DecisionEvidenceId,
    DissentId,
    ConflictOfInterestId,
    UncertaintyId,
    FalsifierId,
    ExaminedClaimId,
    ChallengeId,
    CounterevidenceId,
    UnresolvedRiskId,
    RouteId,
    ConfidenceClaimId,
    DebateClaimId,
    KnownIssueId,
    ResearchCitationId,
    ConveneLaterId,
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

/// Exact fixed-point USD amount in pico-USD (`10^-12` USD).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct PicoUsd(pub u64);

impl PicoUsd {
    pub const ZERO: Self = Self(0);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }
}

impl fmt::Display for PicoUsd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl From<u64> for PicoUsd {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<NonZeroU64> for PicoUsd {
    fn from(value: NonZeroU64) -> Self {
        Self(value.get())
    }
}

/// Shared token + pico-USD envelope across coordinator, race, and team budgets.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct TokenSpend {
    pub tokens: u64,
    pub spend_pico_usd: PicoUsd,
}
