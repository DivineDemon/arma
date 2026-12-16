//! Issue a durable assignment from the head of an allocated employee queue.

use std::collections::BTreeSet;

use arma_domain::{
    AgentId, AttemptId, IdempotencyKey, TeamMandate, TeamPlanError, UtcTimestamp, WorkUnitId,
};
use arma_intelligence::TeamAllocation;
use arma_store::{Store, StoreError, TeamAssignmentOrder, TeamMessageReceipt};
use thiserror::Error;

pub struct TeamQueueOrder<'a> {
    pub allocation: &'a TeamAllocation,
    pub mandate: &'a TeamMandate,
    pub manager: AgentId,
    pub engineer: AgentId,
    pub work: WorkUnitId,
    pub verified: &'a BTreeSet<WorkUnitId>,
    pub attempt: AttemptId,
    pub replaces: Option<AttemptId>,
    pub key: IdempotencyKey,
    pub now: UtcTimestamp,
    pub expires_at: UtcTimestamp,
}

#[derive(Debug, Error)]
pub enum TeamQueueError {
    #[error("work {0} is not ready at the head of the engineer queue")]
    NotReady(WorkUnitId),
    #[error(transparent)]
    Plan(#[from] TeamPlanError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub fn order_team_queue(
    store: &mut Store,
    order: TeamQueueOrder<'_>,
) -> Result<TeamMessageReceipt, TeamQueueError> {
    let plan = &order.allocation.plan;
    let hierarchy = plan.team().validate(order.mandate)?;
    let ready = order
        .allocation
        .next_ready(order.engineer, order.now, order.verified)
        .filter(|entry| entry.unit == order.work)
        .ok_or(TeamQueueError::NotReady(order.work))?;
    let unit = plan
        .units()
        .iter()
        .find(|unit| unit.work.id == order.work)
        .ok_or(TeamQueueError::NotReady(order.work))?;
    Ok(store.order_team_assignment(
        &hierarchy,
        TeamAssignmentOrder {
            work: &unit.work,
            manager: order.manager,
            engineer: order.engineer,
            route: &ready.route,
            effort: ready.effort.clone(),
            attempt: order.attempt,
            replaces: order.replaces,
            key: order.key,
            now: order.now,
            expires_at: order.expires_at,
        },
    )?)
}
