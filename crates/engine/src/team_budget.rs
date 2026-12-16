//! Admit a team subteam or a swarm under one shared account envelope.
//!
//! Quotes are chosen inside the quota writer lock, so a concurrent sibling
//! cannot reserve a route against a stale remainder. A direct child of the
//! account debits the shared provider pool. A nested child spends only the
//! parent remainder, which was already charged to that pool.

use arma_domain::{
    OrchestrationAdmit, OrchestrationGrant, OrchestrationKind, ReservationId, SharedAccountOpen,
    UtcTimestamp,
};
use arma_store::{QuotaLedger, StoreError};

pub fn open_shared_account(
    ledger: &mut QuotaLedger,
    open: &SharedAccountOpen,
    now: UtcTimestamp,
) -> Result<(), StoreError> {
    ledger.open_shared_account(open, now)
}

pub fn admit_team(
    ledger: &mut QuotaLedger,
    mut request: OrchestrationAdmit,
    now: UtcTimestamp,
) -> Result<OrchestrationGrant, StoreError> {
    request.kind = OrchestrationKind::Team;
    ledger.admit_nested(&request, now)
}

pub fn admit_swarm(
    ledger: &mut QuotaLedger,
    mut request: OrchestrationAdmit,
    now: UtcTimestamp,
) -> Result<OrchestrationGrant, StoreError> {
    request.kind = OrchestrationKind::Swarm;
    ledger.admit_nested(&request, now)
}

pub fn release_orchestration(
    ledger: &mut QuotaLedger,
    id: ReservationId,
) -> Result<(), StoreError> {
    ledger.release_orchestration(id)
}
