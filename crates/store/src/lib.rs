//! Persistent journal, projections, migrations, and artifact storage.

mod account_projections;
mod artifacts;
mod audit_projections;
mod backup;
mod checkpoints;
mod completion;
mod convene_later;
mod decisions;
mod handoff;
mod journal;
mod leases;
mod locking;
mod memory;
mod migrations;
mod native_checkpoint;
mod orchestration;
mod outbox;
mod projections;
mod quota;
mod quota_admission;
mod quota_analytics;
mod quota_budget;
mod quota_estimate;
mod quota_rate;
mod quota_refresh;
mod recovery;
mod retention;
mod retrieval;
mod rollover;
pub use retrieval::{RetrievalAuthority, RetrievalHit, RetrievalMetadata, RetrievalQuery};
mod search;
mod semantic;
pub use semantic::{DistributionalEmbedder, LocalEmbedder};
mod smokes;
pub use search::{SearchDocument, SearchHit, SearchKind, SearchScope};
mod scheduler;
mod state;
mod task_plan;
mod team_messages;
mod team_run;
mod turns;
pub use task_plan::StoredTaskPlan;
pub use team_messages::{TeamAssignmentOrder, TeamMessageReceipt};
pub use team_run::{
    TeamEvidenceKind, TeamEvidenceView, TeamMemberView, TeamResumeAction, TeamRunReceipt,
    TeamRunView, TeamTaskStatus, TeamTaskView,
};
pub use turns::{TurnClaim, TurnUpdate};

pub use quota_admission::{HoldInspection, QuotaLedger, QuotaRoundBounds, TransferReconciliation};
pub use quota_analytics::{
    BillingUsageRollup, UsageAmount, UsageRecord, UsageSummary, exact_ledger_totals,
};
pub use quota_budget::PremiumReservePolicy;
pub use quota_estimate::{QuotaEstimate, QuotaEstimateWindow, QuotaRate, RemainingQuota};
pub use quota_rate::{BucketRatePolicy, QuotaDeferReason, QuotaDeferral, QuotaRetryAfter};
pub use quota_refresh::ProviderQuotaRead;
pub use retention::ArtifactTombstone;

pub use backup::{backup_state, dry_run_migrations, restore_state, verify_backup};
pub use checkpoints::{CheckpointArtifact, RestoredTask, TaskCheckpoint};
pub use completion::AcceptanceRevision;
pub use convene_later::{ConveneLaterAudit, ConveneLaterReceipt};
pub use decisions::{ArchitectureDecisionAudit, ArchitectureDecisionReceipt};
pub use leases::AgentLease;
pub use native_checkpoint::NativeCheckpoint;
pub use recovery::{
    FlightGate, FlightKind, FlightOpen, FlightRecord, FlightStatus, FlightVisible, RunningAttempt,
};
pub use rollover::NativeRolloverCheckpoint;
pub use scheduler::{
    LoopAttemptAdmission, ScheduleCancel, ScheduleGrantRecord, ScheduleGrantRequest,
    ScheduleNodeRecord, WorkerPoolBounds,
};
pub use state::{StateDirs, Store, StoreError};
