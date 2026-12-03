//! Model registry, accounting, routing, context, memory, and skills.

mod identity;

pub use identity::{
    Annotated, CanonicalMetadata, CatalogRevision, Eligibility, Fact, IdentityError,
    IdentityRegistry, Ineligibility, MergeEffect, RouteIdentity, RouteObservation, RouteStem,
    UpstreamId,
};
