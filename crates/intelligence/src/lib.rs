//! Model registry, accounting, routing, context, memory, and skills.

mod capability_overlay;
mod capability_probe;
mod catalog_export;
mod catalog_history;
mod catalog_refresh;
mod free_eligibility;
mod health;
mod identity;
mod spend_authorization;
mod status_projection;

pub use capability_overlay::{
    CapabilityOverlay, CapabilityOwner, CapabilityStatement, CapabilitySupport, ImpossibleOverride,
    OverlayError, OverrideStatus, UserOverride,
};
pub use capability_probe::{
    BehaviorFinding, BehaviorResult, CacheUse, CapabilityProbes, CapabilitySampler, ProbeBehavior,
    ProbeCatalog, ProbeContext, ProbeDenial, ProbeError, ProbeFunds, ProbePolicy, ProbePolicyError,
    ProbeRecord, ProbeReport, SampleFault, SampleOutcome, SampleRequest,
};
pub use catalog_export::{
    AvailabilityFilter, CatalogExport, CatalogExportError, CatalogExportFilter,
    CatalogExportRequest, default_catalog_stale_after_ms, export_catalog_snapshot,
    parse_catalog_snapshot,
};
pub use catalog_history::{
    CatalogChange, CatalogDiff, CatalogHistory, DispatchDecision, DispatchDenial, HistoryError,
    PublishOutcome, SnapshotPin, SnapshotVersion,
};
pub use catalog_refresh::{
    Admission, CacheValidator, CatalogFetcher, CatalogRefreshScheduler, CatalogScope, FetchBody,
    FetchEffect, FetchFault, FetchRequest, HeldCatalog, RefreshPermit, RefreshPolicy,
    RefreshReport, RefreshTrigger, SchedulerError,
};
pub use free_eligibility::{
    AccountEntitlement, EntitlementKind, FreeClassification, FreeDenial, FreeInputs,
    FreeOnlyDecision, FreeOnlyDenial, Promotion, admit_free_only, classify_free,
    free_only_fallbacks,
};
pub use health::{
    CircuitState, HealthError, HealthFreshness, HealthPolicy, HealthPolicyError, HealthReport,
    HealthTelemetry, RouteOutcome, RoutePosture,
};
pub use identity::{
    Annotated, CanonicalMetadata, CatalogRevision, Eligibility, Fact, IdentityError,
    IdentityRegistry, Ineligibility, MergeEffect, RouteIdentity, RouteObservation, RouteStem,
    UpstreamId,
};
pub use spend_authorization::{
    DispatchPurpose, SpendAuthDenial, SpendAuthorization, SpendChannel, authorize_dispatch_spend,
};
pub use status_projection::{RouteStatus, StatusError, StatusNotification, StatusProjection};
