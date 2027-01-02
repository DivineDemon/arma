//! Swarm coordinator: role assignment, unique attempts, and admission.
//!
//! A [`SwarmCoordinator`] opens on a validated [`crate::SwarmPlan`]. It does
//! not edit the plan, the bus delivery log, or blackboard claim rules. Seats
//! expand into slot assignments of role, preferred model, reasoning effort,
//! and a token and spend budget.
//!
//! The coordinator's capability lease holds [`crate::AgentCapability::Act`] and
//! must not hold [`crate::AgentCapability::Send`], so the coordinator cannot
//! author findings it may later adjudicate. [`Self::spawn`] is the only path
//! that registers an agent attempt. It requires that coordinator lease. A
//! worker lease, including one that was granted Act, cannot spawn.
//!
//! Worker leases are send, receive, read, and act. Act lets a live slot owner
//! submit its collaborative merge partition; spawn and other coordinator-only
//! operations still require the coordinator's identity as well as Act. A slot
//! has at most one live attempt, and an attempt id cannot be reused.
//!
//! When the plan's private state includes [`crate::SwarmStateClass::Workspace`],
//! each attempt receives a distinct workspace key. Code changes for that
//! attempt stay under that key. Research plans do not allocate one.
//!
//! A [`crate::Blackboard`] is mounted only when shared state includes
//! [`crate::SwarmStateClass::Blackboard`]. [`SwarmCoordinator::agent_context`]
//! returns blackboard retrieval. It does not copy the bus delivery log.
//!
//! [`SwarmReservationLedger`] is the admission scheduler for those attempts.
//! A nested reservation draws from its parent hold. Releasing it returns the
//! unused portion. [`SwarmReservationLedger::schedule`] admits a greedy
//! subset that fits each parent's remaining hold and the live-attempt cap,
//! and defers the rest. This is not the strategy-node scheduler. That
//! scheduler still leases one attempt per strategy node for direct, loop, and
//! graph execution. Swarm agents are admitted here, inside one swarm node.
//!
//! Ownership and dependency edges are not built here. The partition planner
//! reads these slot assignments and the validated plan.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use thiserror::Error;

use crate::convergence::Convergence;
use crate::{
    AgentBus, AgentBusError, AgentCapability, AgentContext, AgentId, AgentIdentity, AttemptId,
    Blackboard, BlackboardError, CapabilityLease, ContestState, FindingsAggregate, FindingsError,
    ModelRoute, NodeRole, ProjectId, ReservationId, Role, RoleBudget, RolePolicy,
    SwarmConvergencePolicy, SwarmObservation, SwarmOutcome, SwarmPlan, SwarmPlanError,
    SwarmPlanKind, SwarmStateClass, SwarmStop, SwarmStopCondition, UtcTimestamp,
};
use crate::{
    BaselineSnapshot, CollaborativeMerge, IndependentEvaluator, MergeError, PartitionDraft,
    PartitionGraph, SessionId,
};

/// Token and spend quantities reserved for one hold or one agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentBudget {
    pub tokens: u64,
    pub spend_pico_usd: u64,
}

impl AgentBudget {
    fn exceeds(self, available: Self) -> Option<SwarmBudgetDimension> {
        if self.tokens > available.tokens {
            Some(SwarmBudgetDimension::Tokens)
        } else if self.spend_pico_usd > available.spend_pico_usd {
            Some(SwarmBudgetDimension::SpendPicoUsd)
        } else {
            None
        }
    }
}

impl From<AgentBudget> for crate::TokenSpend {
    fn from(value: AgentBudget) -> Self {
        Self {
            tokens: value.tokens,
            spend_pico_usd: crate::PicoUsd::new(value.spend_pico_usd),
        }
    }
}

impl From<crate::TokenSpend> for AgentBudget {
    fn from(value: crate::TokenSpend) -> Self {
        Self {
            tokens: value.tokens,
            spend_pico_usd: value.spend_pico_usd.get(),
        }
    }
}

/// Root ceilings for every swarm opened on one ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmGlobalCaps {
    pub tokens: u64,
    pub spend_pico_usd: u64,
    /// Maximum simultaneously live agent attempts.
    pub live_attempts: u64,
}

/// Which ceiling a reservation failed against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmBudgetDimension {
    Tokens,
    SpendPicoUsd,
    LiveAttempts,
}

impl fmt::Display for SwarmBudgetDimension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tokens => "tokens",
            Self::SpendPicoUsd => "spend",
            Self::LiveAttempts => "live attempts",
        })
    }
}

/// One role seat. Its token and spend envelope is reserved under the swarm
/// envelope at open. Slot budgets are carved from that envelope when agents
/// are admitted, and their sum may be larger than the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmSeat {
    pub assignment: NodeRole,
    pub tokens: u64,
    pub spend_pico_usd: u64,
    /// Explicit per-agent budgets. Empty means an even split of this seat.
    /// A non-empty list must have one entry per agent.
    pub slot_budgets: Vec<AgentBudget>,
}

/// Plan, seats, and the swarm envelope nested under the global caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmOpen {
    pub plan: SwarmPlan,
    pub seats: Vec<SwarmSeat>,
    /// Reserved from the global root when the coordinator opens.
    pub envelope: AgentBudget,
}

/// Resolved assignment for one agent slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAssignment {
    pub slot: u32,
    pub role: Role,
    pub model: ModelRoute,
    pub effort: Option<crate::ReasoningEffort>,
    pub budget: AgentBudget,
    /// Role hold this slot reserves under.
    pub parent_reservation: ReservationId,
}

/// Private workspace for one code-changing attempt.
///
/// The key is unique for the attempt. Two attempts do not share a key, and
/// one key is not a path prefix of another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedWorkspace {
    pub attempt_id: AttemptId,
    pub slot: u32,
    pub key: String,
}

/// Request to occupy one slot with a new attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnRequest {
    pub slot: u32,
    pub agent_id: AgentId,
    pub attempt_id: AttemptId,
    pub now: UtcTimestamp,
    pub expires_at: UtcTimestamp,
}

/// Agent registered by [`SwarmCoordinator::spawn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnedAgent {
    pub slot: u32,
    pub identity: AgentIdentity,
    pub lease: CapabilityLease,
    pub assignment: AgentAssignment,
    pub reservation_id: ReservationId,
    pub workspace: Option<IsolatedWorkspace>,
}

/// One candidate child reservation for [`SwarmReservationLedger::schedule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationRequest {
    pub parent: ReservationId,
    pub budget: AgentBudget,
    pub live: bool,
}

/// A request the scheduler did not admit, and the ceiling that blocked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationDeferral {
    pub index: usize,
    pub dimension: SwarmBudgetDimension,
}

/// Greedy admission against current parent remainders and the live cap.
///
/// The scheduler does not stop at the first deferral. A later request that
/// still fits is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationSchedule {
    pub admitted: Vec<usize>,
    pub deferred_global: Vec<ReservationDeferral>,
    pub deferred_nested: Vec<ReservationDeferral>,
}

/// A slot the swarm scheduler did not admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmDeferral {
    pub slot: u32,
    pub dimension: SwarmBudgetDimension,
}

/// Admission plan for the coordinator's idle slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmSchedule {
    pub admitted: Vec<u32>,
    pub deferred_global: Vec<SwarmDeferral>,
    pub deferred_nested: Vec<SwarmDeferral>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoordinatorError {
    #[error(transparent)]
    Bus(#[from] AgentBusError),
    #[error(transparent)]
    Plan(#[from] SwarmPlanError),
    #[error(transparent)]
    Blackboard(#[from] BlackboardError),
    #[error(transparent)]
    Findings(#[from] FindingsError),
    #[error("reservation exceeds the global {dimension} cap")]
    GlobalCap { dimension: SwarmBudgetDimension },
    #[error("reservation exceeds the nested {dimension} hold")]
    NestedReservation { dimension: SwarmBudgetDimension },
    #[error("unknown reservation {0}")]
    UnknownReservation(ReservationId),
    #[error("reservation {0} still has nested holds")]
    ReservationInUse(ReservationId),
    #[error("budget addition overflowed")]
    BudgetOverflow,
    #[error("swarm coordinator has no seats")]
    EmptySeats,
    #[error("seat agent count overflowed")]
    AgentCountOverflow,
    #[error("swarm plan assigns {declared} agents; seats assign {seats}")]
    AgentCountMismatch { declared: u32, seats: u32 },
    #[error("role {0:?} is assigned more than once")]
    DuplicateRole(Role),
    #[error("role {role:?} has no model route")]
    MissingModel { role: Role },
    #[error("role {role:?} spend {requested} exceeds its ceiling of {ceiling}")]
    RoleSpendOverCap {
        role: Role,
        requested: u64,
        ceiling: u64,
    },
    #[error("role {role:?} {dimension} hold exceeds the swarm envelope")]
    SeatOverSwarm {
        role: Role,
        dimension: SwarmBudgetDimension,
    },
    #[error("role holds together exceed the swarm {dimension} envelope")]
    SeatsOverSwarm { dimension: SwarmBudgetDimension },
    #[error("role {role:?} lists {actual} slot budgets for {expected} agents")]
    SlotBudgetCount {
        role: Role,
        expected: u32,
        actual: usize,
    },
    #[error("slot {slot} {dimension} reservation exceeds its role hold")]
    SlotOverSeat {
        slot: u32,
        dimension: SwarmBudgetDimension,
    },
    #[error("coordinator lease cannot author findings")]
    CoordinatorMustNotAuthor,
    #[error("coordinator lease is outside this swarm plan")]
    ScopeMismatch,
    #[error("spawn requires the coordinator lease")]
    CoordinatorLeaseRequired,
    #[error("coordinator cannot occupy an agent slot")]
    CoordinatorCannotSpawn,
    #[error("unknown agent slot {0}")]
    UnknownSlot(u32),
    #[error("agent slot {0} already has a live attempt")]
    SlotOccupied(u32),
    #[error("attempt {0} is already used")]
    AttemptReused(AttemptId),
    #[error("agent slot {0} has no live attempt")]
    NotLive(u32),
    #[error("swarm still has live agents")]
    AgentsStillLive,
    #[error("swarm coordinator is closed")]
    Closed,
    #[error("swarm stopping condition reached: {0}")]
    Stopped(SwarmStopCondition),
    #[error("swarm clock moved backward")]
    ClockMovedBackward,
    #[error("swarm attempt {0} is not live")]
    AttemptNotLive(AttemptId),
    #[error("cumulative usage for attempt {0} moved backward")]
    UsageMovedBackward(AttemptId),
    #[error("this swarm plan has no shared blackboard")]
    BlackboardNotMounted,
}

/// Capabilities for the coordinator lease: act, receive, and read.
///
/// Send is omitted so the coordinator cannot publish findings.
pub fn coordinator_capabilities() -> BTreeSet<AgentCapability> {
    BTreeSet::from([
        AgentCapability::Act,
        AgentCapability::Receive,
        AgentCapability::Read,
    ])
}

/// Capabilities for a spawned agent: send, receive, read, and act.
///
/// Act lets the live slot owner submit collaborative merge patches. It does
/// not make the worker a coordinator: coordinator operations also require the
/// coordinator's agent identity.
pub fn worker_capabilities() -> BTreeSet<AgentCapability> {
    BTreeSet::from([
        AgentCapability::Send,
        AgentCapability::Receive,
        AgentCapability::Read,
        AgentCapability::Act,
    ])
}

#[derive(Debug, PartialEq, Eq)]
struct Hold {
    parent: Option<ReservationId>,
    tokens_free: u64,
    spend_free: u64,
    live: bool,
    children: u64,
}

/// Nested reservation ledger and the swarm admission scheduler.
///
/// The global caps are the root. A child reservation decreases its parent
/// remainder only. Releasing a child refunds its unused budget to the parent.
#[derive(Debug, PartialEq, Eq)]
pub struct SwarmReservationLedger {
    global_live: u64,
    tokens_free: u64,
    spend_free: u64,
    live: u64,
    holds: BTreeMap<ReservationId, Hold>,
    next_reservation_seq: u64,
}

impl SwarmReservationLedger {
    pub fn new(global: SwarmGlobalCaps) -> Self {
        Self {
            global_live: global.live_attempts,
            tokens_free: global.tokens,
            spend_free: global.spend_pico_usd,
            live: 0,
            holds: BTreeMap::new(),
            next_reservation_seq: 0,
        }
    }

    /// Unallocated global remainder. Nested holds do not change this until a
    /// root reservation is taken or released.
    pub fn global_remaining(&self) -> AgentBudget {
        AgentBudget {
            tokens: self.tokens_free,
            spend_pico_usd: self.spend_free,
        }
    }

    pub fn live_count(&self) -> u64 {
        self.live
    }

    pub fn live_cap(&self) -> u64 {
        self.global_live
    }

    /// Unallocated remainder of one hold.
    pub fn remaining(&self, id: ReservationId) -> Result<AgentBudget, CoordinatorError> {
        let hold = self
            .holds
            .get(&id)
            .ok_or(CoordinatorError::UnknownReservation(id))?;
        Ok(AgentBudget {
            tokens: hold.tokens_free,
            spend_pico_usd: hold.spend_free,
        })
    }

    /// Reserve `budget` against the global root, or against `parent`.
    ///
    /// `live` counts toward the global live-attempt cap. A child does not
    /// debit the global token or spend remainder.
    pub fn reserve(
        &mut self,
        parent: Option<ReservationId>,
        budget: AgentBudget,
        live: bool,
    ) -> Result<ReservationId, CoordinatorError> {
        if live && self.live >= self.global_live {
            return Err(CoordinatorError::GlobalCap {
                dimension: SwarmBudgetDimension::LiveAttempts,
            });
        }
        match parent {
            None => {
                if budget.tokens > self.tokens_free {
                    return Err(CoordinatorError::GlobalCap {
                        dimension: SwarmBudgetDimension::Tokens,
                    });
                }
                if budget.spend_pico_usd > self.spend_free {
                    return Err(CoordinatorError::GlobalCap {
                        dimension: SwarmBudgetDimension::SpendPicoUsd,
                    });
                }
                self.tokens_free -= budget.tokens;
                self.spend_free -= budget.spend_pico_usd;
            }
            Some(parent_id) => {
                let hold = self
                    .holds
                    .get_mut(&parent_id)
                    .ok_or(CoordinatorError::UnknownReservation(parent_id))?;
                if budget.tokens > hold.tokens_free {
                    return Err(CoordinatorError::NestedReservation {
                        dimension: SwarmBudgetDimension::Tokens,
                    });
                }
                if budget.spend_pico_usd > hold.spend_free {
                    return Err(CoordinatorError::NestedReservation {
                        dimension: SwarmBudgetDimension::SpendPicoUsd,
                    });
                }
                hold.tokens_free -= budget.tokens;
                hold.spend_free -= budget.spend_pico_usd;
                hold.children += 1;
            }
        }
        if live {
            self.live += 1;
        }
        self.next_reservation_seq = self.next_reservation_seq.wrapping_add(1);
        let mut id_input = Vec::with_capacity(64);
        id_input.extend_from_slice(b"coordinator:reservation:");
        id_input.extend_from_slice(&self.next_reservation_seq.to_be_bytes());
        if let Some(p) = parent {
            id_input.extend_from_slice(p.to_string().as_bytes());
        }
        let id_digest = crate::canon::sha256_bytes(&id_input);
        let mut id_prefix = [0u8; 16];
        id_prefix.copy_from_slice(&id_digest.0[..16]);
        let id = ReservationId::from_digest_prefix(id_prefix);
        self.holds.insert(
            id,
            Hold {
                parent,
                tokens_free: budget.tokens,
                spend_free: budget.spend_pico_usd,
                live,
                children: 0,
            },
        );
        Ok(id)
    }

    /// Return unused budget to the parent. Fails while nested holds remain.
    pub fn release(&mut self, id: ReservationId) -> Result<(), CoordinatorError> {
        let Some(hold) = self.holds.get(&id) else {
            return Err(CoordinatorError::UnknownReservation(id));
        };
        if hold.children != 0 {
            return Err(CoordinatorError::ReservationInUse(id));
        }
        let hold = self.holds.remove(&id).expect("hold was present");
        if hold.live {
            self.live -= 1;
        }
        match hold.parent {
            None => {
                self.tokens_free += hold.tokens_free;
                self.spend_free += hold.spend_free;
            }
            Some(parent_id) => {
                let parent = self
                    .holds
                    .get_mut(&parent_id)
                    .expect("parent hold remains while a child is released");
                parent.tokens_free += hold.tokens_free;
                parent.spend_free += hold.spend_free;
                parent.children -= 1;
            }
        }
        Ok(())
    }

    fn charge(&mut self, id: ReservationId, usage: AgentBudget) -> Result<(), CoordinatorError> {
        if let Some(dimension) = usage.exceeds(self.remaining(id)?) {
            return Err(CoordinatorError::NestedReservation { dimension });
        }
        let hold = self.holds.get_mut(&id).expect("hold was present");
        hold.tokens_free -= usage.tokens;
        hold.spend_free -= usage.spend_pico_usd;
        Ok(())
    }

    /// Admit the requests that fit, without mutating the ledger.
    ///
    /// A live request is deferred on the global cap when no live slot remains,
    /// even if its parent hold could pay for it. A request whose parent cannot
    /// pay is deferred as a nested reservation. Later requests are still
    /// considered.
    pub fn schedule(
        &self,
        requests: &[ReservationRequest],
    ) -> Result<ReservationSchedule, CoordinatorError> {
        let mut free = BTreeMap::new();
        for request in requests {
            if !self.holds.contains_key(&request.parent) {
                return Err(CoordinatorError::UnknownReservation(request.parent));
            }
            free.entry(request.parent)
                .or_insert_with(|| self.remaining(request.parent).expect("parent exists"));
        }
        let mut live_remaining = self.global_live.saturating_sub(self.live);
        let mut admitted = Vec::new();
        let mut deferred_global = Vec::new();
        let mut deferred_nested = Vec::new();
        for (index, request) in requests.iter().enumerate() {
            if request.live && live_remaining == 0 {
                deferred_global.push(ReservationDeferral {
                    index,
                    dimension: SwarmBudgetDimension::LiveAttempts,
                });
                continue;
            }
            let parent_free = free.get_mut(&request.parent).expect("parent remainder");
            if request.budget.tokens > parent_free.tokens {
                deferred_nested.push(ReservationDeferral {
                    index,
                    dimension: SwarmBudgetDimension::Tokens,
                });
                continue;
            }
            if request.budget.spend_pico_usd > parent_free.spend_pico_usd {
                deferred_nested.push(ReservationDeferral {
                    index,
                    dimension: SwarmBudgetDimension::SpendPicoUsd,
                });
                continue;
            }
            parent_free.tokens -= request.budget.tokens;
            parent_free.spend_pico_usd -= request.budget.spend_pico_usd;
            if request.live {
                live_remaining -= 1;
            }
            admitted.push(index);
        }
        Ok(ReservationSchedule {
            admitted,
            deferred_global,
            deferred_nested,
        })
    }
}

struct PendingAssignment {
    slot: u32,
    role: Role,
    model: ModelRoute,
    effort: Option<crate::ReasoningEffort>,
    budget: AgentBudget,
    seat_index: usize,
}

struct PreparedOpen {
    assignments: Vec<PendingAssignment>,
    seat_budgets: Vec<AgentBudget>,
}

#[derive(Debug)]
struct LiveAgent {
    reservation_id: ReservationId,
    attempt_id: AttemptId,
    usage: AgentBudget,
}

/// Assigns swarm agents and admits them under the reservation ledger.
#[derive(Debug)]
pub struct SwarmCoordinator {
    plan: SwarmPlan,
    project_id: ProjectId,
    coordinator_id: AgentId,
    assignments: Vec<AgentAssignment>,
    seat_ids: Vec<ReservationId>,
    swarm_reservation: Option<ReservationId>,
    live: BTreeMap<u32, LiveAgent>,
    attempts: BTreeSet<AttemptId>,
    blackboard: Option<Blackboard>,
    convergence: Convergence,
    stop: Option<SwarmStop>,
    merge_session: Option<SessionId>,
    merged_verified: bool,
    closed: bool,
}

impl SwarmCoordinator {
    /// Reserve the swarm envelope and each role envelope, then record slots.
    ///
    /// Role envelopes are nested under the swarm envelope, which is nested
    /// under the ledger's global caps. Their sum must fit. Individual slot
    /// budgets must each fit in their role envelope; the scheduler defers a
    /// set of slots whose sum does not.
    pub fn open(
        bus: &AgentBus,
        ledger: &mut SwarmReservationLedger,
        lease: &CapabilityLease,
        request: SwarmOpen,
        now: UtcTimestamp,
    ) -> Result<Self, CoordinatorError> {
        let policy = SwarmConvergencePolicy::for_plan(&request.plan);
        Self::open_with_convergence(bus, ledger, lease, request, policy, now)
    }

    /// Open with explicit convergence limits in place of the plan defaults.
    pub fn open_with_convergence(
        bus: &AgentBus,
        ledger: &mut SwarmReservationLedger,
        lease: &CapabilityLease,
        request: SwarmOpen,
        policy: SwarmConvergencePolicy,
        now: UtcTimestamp,
    ) -> Result<Self, CoordinatorError> {
        let identity = authorize_open(bus, lease, &request.plan, now)?;
        let prepared = prepare(&request, ledger.global_remaining())?;
        let swarm_id = ledger.reserve(None, request.envelope, false)?;
        let mut seat_ids = Vec::with_capacity(prepared.seat_budgets.len());
        for budget in &prepared.seat_budgets {
            match ledger.reserve(Some(swarm_id), *budget, false) {
                Ok(id) => seat_ids.push(id),
                Err(error) => {
                    rollback(ledger, swarm_id, &seat_ids);
                    return Err(error);
                }
            }
        }
        let assignments = prepared
            .assignments
            .into_iter()
            .map(|pending| AgentAssignment {
                slot: pending.slot,
                role: pending.role,
                model: pending.model,
                effort: pending.effort,
                budget: pending.budget,
                parent_reservation: seat_ids[pending.seat_index],
            })
            .collect();
        let mut attempts = BTreeSet::new();
        attempts.insert(lease.attempt_id);
        let blackboard = request
            .plan
            .shared_state
            .contains(&SwarmStateClass::Blackboard)
            .then(Blackboard::new);
        Ok(Self {
            plan: request.plan,
            project_id: identity.project_id,
            coordinator_id: identity.id,
            assignments,
            seat_ids,
            swarm_reservation: Some(swarm_id),
            live: BTreeMap::new(),
            attempts,
            blackboard,
            convergence: Convergence::new(policy, now),
            stop: None,
            merge_session: None,
            merged_verified: false,
            closed: false,
        })
    }

    pub fn assignments(&self) -> &[AgentAssignment] {
        &self.assignments
    }

    /// Bind a cooperative partition and its final acceptance harness to this swarm.
    pub fn open_merge(
        &mut self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        draft: &PartitionDraft,
        baseline: &BaselineSnapshot,
        evaluator: IndependentEvaluator,
        now: UtcTimestamp,
    ) -> Result<CollaborativeMerge, MergeError> {
        self.ensure_running()?;
        self.authorize_coordinator(bus, lease, now)?;
        if self.plan.kind != SwarmPlanKind::CooperativeImplementation {
            return Err(MergeError::NotCooperative);
        }
        if draft.plan != self.plan
            || !draft
                .slots
                .iter()
                .copied()
                .eq(self.assignments.iter().map(|assignment| assignment.slot))
        {
            return Err(MergeError::ScopeMismatch);
        }
        let mut session_input = Vec::with_capacity(96);
        session_input.extend_from_slice(b"coordinator:merge_session:");
        session_input.extend_from_slice(self.plan.root_task_id.to_string().as_bytes());
        session_input.extend_from_slice(self.plan.node_id.to_string().as_bytes());
        session_input.extend_from_slice(lease.id.to_string().as_bytes());
        let session_digest = crate::canon::sha256_bytes(&session_input);
        let mut session_prefix = [0u8; 16];
        session_prefix.copy_from_slice(&session_digest.0[..16]);
        let session = SessionId::from_digest_prefix(session_prefix);
        let merge =
            CollaborativeMerge::open(session, PartitionGraph::plan(draft)?, baseline, evaluator)?;
        self.merge_session = Some(session);
        self.merged_verified = false;
        Ok(merge)
    }

    pub(crate) fn authorize_merge_session(&self, session: SessionId) -> Result<(), MergeError> {
        self.ensure_running()?;
        if self.merge_session != Some(session) {
            return Err(MergeError::ScopeMismatch);
        }
        Ok(())
    }

    pub(crate) fn holds_slot(&self, slot: u32, worker: AgentIdentity) -> bool {
        worker.project_id == self.project_id
            && worker.root_task_id == self.plan.root_task_id
            && worker.node_id == self.plan.node_id
            && self
                .live
                .get(&slot)
                .is_some_and(|live| live.attempt_id == worker.attempt_id)
    }

    pub(crate) fn record_verified_merge(&mut self) {
        self.merged_verified = true;
    }

    /// True when private state includes a workspace, so attempts receive
    /// isolated keys for code changes.
    pub fn isolates_code(&self) -> bool {
        self.plan
            .private_state
            .contains(&SwarmStateClass::Workspace)
    }

    pub fn blackboard(&self) -> Option<&Blackboard> {
        self.blackboard.as_ref()
    }

    pub fn blackboard_mut(&mut self) -> Option<&mut Blackboard> {
        self.blackboard.as_mut()
    }

    /// In-scope blackboard retrieval for `lease`.
    ///
    /// This does not call [`AgentBus::deliver`]. Messages that no claim cites
    /// stay on the bus.
    pub fn agent_context(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<AgentContext, CoordinatorError> {
        let Some(blackboard) = &self.blackboard else {
            return Err(CoordinatorError::BlackboardNotMounted);
        };
        Ok(blackboard.retrieve(bus, lease, now)?)
    }

    /// Evaluate a progress sample or timer tick and apply any terminal stop.
    /// Call after reporting usage and before scheduling more work. On a stop,
    /// worker leases are revoked and unused reservations are returned. If an
    /// outstanding nested hold blocks cleanup, release it and call again.
    /// Repeated calls after cleanup return the original decision.
    pub fn converge(
        &mut self,
        bus: &mut AgentBus,
        ledger: &mut SwarmReservationLedger,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        observation: SwarmObservation,
    ) -> Result<Option<SwarmStop>, CoordinatorError> {
        self.authorize_coordinator(bus, lease, now)?;
        if self.stop.is_none() {
            self.ensure_running()?;
            self.check_clock(now)?;
            let reason = self.stop_reason(bus, ledger, lease, now, observation)?;
            self.convergence.last_at = now;
            let Some(reason) = reason else {
                return Ok(None);
            };
            let cancelled_attempts: Vec<_> =
                self.live.values().map(|agent| agent.attempt_id).collect();
            for attempt in &cancelled_attempts {
                bus.retire_attempt(*attempt);
            }
            self.stop = Some(SwarmStop {
                reason,
                stopped_at: now,
                cancelled_attempts,
            });
        }
        if !self.closed {
            while let Some(slot) = self.live.keys().next().copied() {
                self.finish_agent(bus, ledger, slot)?;
            }
            self.close(ledger)?;
        }
        Ok(self.stop.clone())
    }

    /// Terminal decision, also available while reservation cleanup is pending.
    pub fn stop_decision(&self) -> Option<&SwarmStop> {
        self.stop.as_ref()
    }

    fn stop_reason(
        &mut self,
        bus: &AgentBus,
        ledger: &SwarmReservationLedger,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        observation: SwarmObservation,
    ) -> Result<Option<SwarmStopCondition>, CoordinatorError> {
        let research = self.plan.kind == SwarmPlanKind::CollaborativeResearch;
        match observation.outcome {
            SwarmOutcome::Cancelled => return Ok(Some(SwarmStopCondition::Cancel)),
            SwarmOutcome::Failed => return Ok(Some(SwarmStopCondition::Failure)),
            SwarmOutcome::Verified if !research => {
                if self.plan.kind != SwarmPlanKind::CooperativeImplementation
                    || self.merged_verified
                {
                    return Ok(Some(SwarmStopCondition::Success));
                }
            }
            SwarmOutcome::InProgress | SwarmOutcome::Verified => {}
        }
        if self.convergence.deadline_reached(now) {
            return Ok(Some(SwarmStopCondition::Deadline));
        }
        if observation.global_quota_exhausted {
            return Ok(Some(SwarmStopCondition::BudgetExhausted));
        }

        let progress = if research {
            let board = self
                .blackboard
                .as_ref()
                .ok_or(CoordinatorError::BlackboardNotMounted)?;
            let findings = FindingsAggregate::collect(bus, board, lease, now)?;
            let facts = findings
                .statements
                .iter()
                .filter(|statement| statement.is_fact())
                .count() as u64;
            let contested = findings
                .contradictions
                .iter()
                .any(|report| report.state == ContestState::Open);
            if facts >= self.convergence.policy.min_evidence_facts.get() && !contested {
                return Ok(Some(SwarmStopCondition::SufficientEvidence));
            }
            facts
        } else {
            observation.verified_progress
        };
        if self.live.is_empty() && self.attempts_remaining() == 0 {
            return Ok(Some(SwarmStopCondition::AttemptLimit));
        }
        if self.quota_exhausted(ledger)? {
            return Ok(Some(SwarmStopCondition::BudgetExhausted));
        }
        Ok(self.convergence.observe_progress(&self.plan, now, progress))
    }

    fn quota_exhausted(&self, ledger: &SwarmReservationLedger) -> Result<bool, CoordinatorError> {
        if ledger.live_cap() == 0 {
            return Ok(true);
        }
        if !self.live.is_empty() {
            return Ok(false);
        }
        // Existing allocations can still be used while the unallocated
        // global remainder is zero. Other swarms can free live capacity.
        for assignment in &self.assignments {
            let parent = assignment.parent_reservation;
            let remaining = ledger.remaining(parent)?;
            if ledger.holds[&parent].children > 0 || assignment.budget.exceeds(remaining).is_none()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Joint admission plan for idle slots. Call [`Self::converge`] first to
    /// apply time and progress limits. This preview does not reserve or spawn.
    pub fn schedule(
        &self,
        ledger: &SwarmReservationLedger,
    ) -> Result<SwarmSchedule, CoordinatorError> {
        self.ensure_running()?;
        let mut slots = Vec::new();
        let mut requests = Vec::new();
        for assignment in &self.assignments {
            if self.live.contains_key(&assignment.slot) {
                continue;
            }
            slots.push(assignment.slot);
            requests.push(ReservationRequest {
                parent: assignment.parent_reservation,
                budget: assignment.budget,
                live: true,
            });
        }
        let decision = ledger.schedule(&requests)?;
        Ok(SwarmSchedule {
            admitted: decision
                .admitted
                .into_iter()
                .take(usize::try_from(self.attempts_remaining()).unwrap_or(usize::MAX))
                .map(|index| slots[index])
                .collect(),
            deferred_global: decision
                .deferred_global
                .into_iter()
                .map(|deferral| SwarmDeferral {
                    slot: slots[deferral.index],
                    dimension: deferral.dimension,
                })
                .collect(),
            deferred_nested: decision
                .deferred_nested
                .into_iter()
                .map(|deferral| SwarmDeferral {
                    slot: slots[deferral.index],
                    dimension: deferral.dimension,
                })
                .collect(),
        })
    }

    /// Register one agent attempt under the coordinator lease.
    ///
    /// The worker lease cannot spawn. The attempt id is consumed for the life
    /// of this coordinator, including after [`Self::release_agent`].
    pub fn spawn(
        &mut self,
        bus: &mut AgentBus,
        ledger: &mut SwarmReservationLedger,
        lease: &CapabilityLease,
        request: SpawnRequest,
    ) -> Result<SpawnedAgent, CoordinatorError> {
        self.ensure_running()?;
        self.authorize_coordinator(bus, lease, request.now)?;
        self.check_clock(request.now)?;
        if self.convergence.deadline_reached(request.now) {
            return Err(CoordinatorError::Stopped(SwarmStopCondition::Deadline));
        }
        if self.attempts_remaining() == 0 {
            return Err(CoordinatorError::Stopped(SwarmStopCondition::AttemptLimit));
        }
        if request.expires_at <= request.now {
            return Err(AgentBusError::InvalidLeaseInterval.into());
        }
        let assignment = self
            .assignments
            .iter()
            .find(|assignment| assignment.slot == request.slot)
            .cloned()
            .ok_or(CoordinatorError::UnknownSlot(request.slot))?;
        if self.live.contains_key(&request.slot) {
            return Err(CoordinatorError::SlotOccupied(request.slot));
        }
        if request.agent_id == self.coordinator_id {
            return Err(CoordinatorError::CoordinatorCannotSpawn);
        }
        if self.attempts.contains(&request.attempt_id) {
            return Err(CoordinatorError::AttemptReused(request.attempt_id));
        }
        let reservation_id =
            ledger.reserve(Some(assignment.parent_reservation), assignment.budget, true)?;
        let identity = AgentIdentity {
            id: request.agent_id,
            project_id: self.project_id,
            root_task_id: self.plan.root_task_id,
            node_id: self.plan.node_id,
            attempt_id: request.attempt_id,
        };
        let registration = match self.plan.kind {
            SwarmPlanKind::CompetitiveCandidateRace => bus.register_candidate(identity),
            _ => bus.register(identity),
        };
        if let Err(error) = registration {
            let _ = ledger.release(reservation_id);
            return Err(error.into());
        }
        let worker_lease = match bus.grant_lease(
            identity.id,
            worker_capabilities(),
            request.now,
            request.expires_at,
        ) {
            Ok(worker_lease) => worker_lease,
            Err(error) => {
                bus.unregister(identity);
                let _ = ledger.release(reservation_id);
                return Err(error.into());
            }
        };
        let workspace = self.isolates_code().then(|| IsolatedWorkspace {
            attempt_id: request.attempt_id,
            slot: request.slot,
            key: format!(
                "workspaces/{}/{}/{}",
                self.plan.node_id, request.slot, request.attempt_id
            ),
        });
        self.attempts.insert(request.attempt_id);
        self.convergence.last_at = request.now;
        self.live.insert(
            request.slot,
            LiveAgent {
                reservation_id,
                attempt_id: request.attempt_id,
                usage: AgentBudget {
                    tokens: 0,
                    spend_pico_usd: 0,
                },
            },
        );
        Ok(SpawnedAgent {
            slot: request.slot,
            identity,
            lease: worker_lease,
            assignment,
            reservation_id,
            workspace,
        })
    }

    /// Record cumulative usage against a live attempt. Replaying the same
    /// totals is safe. Report usage before releasing or cancelling the attempt.
    pub fn record_agent_usage(
        &mut self,
        bus: &AgentBus,
        ledger: &mut SwarmReservationLedger,
        lease: &CapabilityLease,
        attempt: AttemptId,
        usage: AgentBudget,
        now: UtcTimestamp,
    ) -> Result<(), CoordinatorError> {
        self.authorize_coordinator(bus, lease, now)?;
        if self.closed {
            return Err(CoordinatorError::Closed);
        }
        self.check_clock(now)?;
        let agent = self
            .live
            .values_mut()
            .find(|agent| agent.attempt_id == attempt)
            .ok_or(CoordinatorError::AttemptNotLive(attempt))?;
        if agent.usage.exceeds(usage).is_some() {
            return Err(CoordinatorError::UsageMovedBackward(attempt));
        }
        ledger.charge(
            agent.reservation_id,
            AgentBudget {
                tokens: usage.tokens - agent.usage.tokens,
                spend_pico_usd: usage.spend_pico_usd - agent.usage.spend_pico_usd,
            },
        )?;
        agent.usage = usage;
        self.convergence.last_at = now;
        Ok(())
    }

    /// Release the slot's unused reservation and revoke its worker lease.
    ///
    /// The attempt id stays consumed. A later occupant of the slot needs a
    /// new attempt.
    pub fn release_agent(
        &mut self,
        bus: &mut AgentBus,
        ledger: &mut SwarmReservationLedger,
        lease: &CapabilityLease,
        slot: u32,
        now: UtcTimestamp,
    ) -> Result<(), CoordinatorError> {
        self.authorize_coordinator(bus, lease, now)?;
        if self.closed {
            return Err(CoordinatorError::Closed);
        }
        self.check_clock(now)?;
        if self
            .assignments
            .iter()
            .all(|assignment| assignment.slot != slot)
        {
            return Err(CoordinatorError::UnknownSlot(slot));
        }
        self.finish_agent(bus, ledger, slot)?;
        self.convergence.last_at = now;
        Ok(())
    }

    fn finish_agent(
        &mut self,
        bus: &mut AgentBus,
        ledger: &mut SwarmReservationLedger,
        slot: u32,
    ) -> Result<(), CoordinatorError> {
        let agent = self
            .live
            .get(&slot)
            .ok_or(CoordinatorError::NotLive(slot))?;
        ledger.release(agent.reservation_id)?;
        bus.retire_attempt(agent.attempt_id);
        self.live.remove(&slot);
        Ok(())
    }

    /// Release role holds and the swarm envelope after every agent is gone.
    pub fn close(&mut self, ledger: &mut SwarmReservationLedger) -> Result<(), CoordinatorError> {
        if self.closed {
            return Err(CoordinatorError::Closed);
        }
        if !self.live.is_empty() {
            return Err(CoordinatorError::AgentsStillLive);
        }
        while let Some(seat) = self.seat_ids.last().copied() {
            ledger.release(seat)?;
            self.seat_ids.pop();
        }
        if let Some(swarm) = self.swarm_reservation {
            ledger.release(swarm)?;
            self.swarm_reservation = None;
        }
        self.closed = true;
        Ok(())
    }

    pub(crate) fn authorize_coordinator(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<(), CoordinatorError> {
        if lease.agent_id != self.coordinator_id {
            return Err(CoordinatorError::CoordinatorLeaseRequired);
        }
        let identity = bus.authorize_act(lease, now)?;
        if identity.project_id != self.project_id
            || identity.root_task_id != self.plan.root_task_id
            || identity.node_id != self.plan.node_id
        {
            return Err(CoordinatorError::ScopeMismatch);
        }
        if lease.capabilities.contains(&AgentCapability::Send) {
            return Err(CoordinatorError::CoordinatorMustNotAuthor);
        }
        Ok(())
    }

    fn ensure_running(&self) -> Result<(), CoordinatorError> {
        if let Some(stop) = &self.stop {
            Err(CoordinatorError::Stopped(stop.reason))
        } else if self.closed {
            Err(CoordinatorError::Closed)
        } else {
            Ok(())
        }
    }

    fn check_clock(&self, now: UtcTimestamp) -> Result<(), CoordinatorError> {
        if now < self.convergence.last_at {
            return Err(CoordinatorError::ClockMovedBackward);
        }
        Ok(())
    }

    fn attempts_remaining(&self) -> u64 {
        // The set includes the coordinator's own attempt, which uses no slot.
        self.convergence.policy.max_attempts.get() - (self.attempts.len() - 1) as u64
    }
}

fn authorize_open(
    bus: &AgentBus,
    lease: &CapabilityLease,
    plan: &SwarmPlan,
    now: UtcTimestamp,
) -> Result<AgentIdentity, CoordinatorError> {
    let identity = bus.authorize_act(lease, now)?;
    if lease.capabilities.contains(&AgentCapability::Send) {
        return Err(CoordinatorError::CoordinatorMustNotAuthor);
    }
    if identity.root_task_id != plan.root_task_id || identity.node_id != plan.node_id {
        return Err(CoordinatorError::ScopeMismatch);
    }
    Ok(identity)
}

fn prepare(request: &SwarmOpen, remaining: AgentBudget) -> Result<PreparedOpen, CoordinatorError> {
    request.plan.validate()?;
    if request.seats.is_empty() {
        return Err(CoordinatorError::EmptySeats);
    }
    if request.envelope.tokens > remaining.tokens {
        return Err(CoordinatorError::GlobalCap {
            dimension: SwarmBudgetDimension::Tokens,
        });
    }
    if request.envelope.spend_pico_usd > remaining.spend_pico_usd {
        return Err(CoordinatorError::GlobalCap {
            dimension: SwarmBudgetDimension::SpendPicoUsd,
        });
    }

    let mut seen = BTreeSet::new();
    let mut seat_agents = 0u32;
    let mut seat_budgets = Vec::new();
    let mut assignments = Vec::new();
    let mut next_slot = 0u32;
    for seat in &request.seats {
        let role = seat.assignment.policy.role;
        if !seen.insert(role) {
            return Err(CoordinatorError::DuplicateRole(role));
        }
        let agents = seat.assignment.agents.get();
        seat_agents = seat_agents
            .checked_add(agents)
            .ok_or(CoordinatorError::AgentCountOverflow)?;
        let model = preferred_model(&seat.assignment.policy)?;
        let effort = seat.assignment.policy.reasoning_effort.clone();
        if let RoleBudget::Capped { pico_usd } = seat.assignment.policy.budget {
            let ceiling = pico_usd.get();
            if seat.spend_pico_usd > ceiling {
                return Err(CoordinatorError::RoleSpendOverCap {
                    role,
                    requested: seat.spend_pico_usd,
                    ceiling,
                });
            }
        }
        if seat.tokens > request.envelope.tokens {
            return Err(CoordinatorError::SeatOverSwarm {
                role,
                dimension: SwarmBudgetDimension::Tokens,
            });
        }
        if seat.spend_pico_usd > request.envelope.spend_pico_usd {
            return Err(CoordinatorError::SeatOverSwarm {
                role,
                dimension: SwarmBudgetDimension::SpendPicoUsd,
            });
        }
        let budgets = slot_budgets(seat)?;
        let seat_index = seat_budgets.len();
        seat_budgets.push(AgentBudget {
            tokens: seat.tokens,
            spend_pico_usd: seat.spend_pico_usd,
        });
        for budget in budgets {
            if let RoleBudget::Capped { pico_usd } = seat.assignment.policy.budget
                && budget.spend_pico_usd > pico_usd.get()
            {
                return Err(CoordinatorError::RoleSpendOverCap {
                    role,
                    requested: budget.spend_pico_usd,
                    ceiling: pico_usd.get(),
                });
            }
            if budget.tokens > seat.tokens {
                return Err(CoordinatorError::SlotOverSeat {
                    slot: next_slot,
                    dimension: SwarmBudgetDimension::Tokens,
                });
            }
            if budget.spend_pico_usd > seat.spend_pico_usd {
                return Err(CoordinatorError::SlotOverSeat {
                    slot: next_slot,
                    dimension: SwarmBudgetDimension::SpendPicoUsd,
                });
            }
            assignments.push(PendingAssignment {
                slot: next_slot,
                role,
                model: model.clone(),
                effort: effort.clone(),
                budget,
                seat_index,
            });
            next_slot = next_slot
                .checked_add(1)
                .ok_or(CoordinatorError::AgentCountOverflow)?;
        }
    }
    if seat_agents != request.plan.agent_count.get() {
        return Err(CoordinatorError::AgentCountMismatch {
            declared: request.plan.agent_count.get(),
            seats: seat_agents,
        });
    }
    let token_sum = checked_sum(seat_budgets.iter().map(|budget| budget.tokens))?;
    if token_sum > request.envelope.tokens {
        return Err(CoordinatorError::SeatsOverSwarm {
            dimension: SwarmBudgetDimension::Tokens,
        });
    }
    let spend_sum = checked_sum(seat_budgets.iter().map(|budget| budget.spend_pico_usd))?;
    if spend_sum > request.envelope.spend_pico_usd {
        return Err(CoordinatorError::SeatsOverSwarm {
            dimension: SwarmBudgetDimension::SpendPicoUsd,
        });
    }
    Ok(PreparedOpen {
        assignments,
        seat_budgets,
    })
}

fn preferred_model(policy: &RolePolicy) -> Result<ModelRoute, CoordinatorError> {
    let Some(model) = policy.preferred_route.clone() else {
        return Err(CoordinatorError::MissingModel { role: policy.role });
    };
    if model.provider_id.0.is_empty() || model.model_id.0.is_empty() {
        return Err(CoordinatorError::MissingModel { role: policy.role });
    }
    Ok(model)
}

fn slot_budgets(seat: &SwarmSeat) -> Result<Vec<AgentBudget>, CoordinatorError> {
    let agents = seat.assignment.agents.get();
    if seat.slot_budgets.is_empty() {
        let tokens = split_even(seat.tokens, agents);
        let spend = split_even(seat.spend_pico_usd, agents);
        return Ok(tokens
            .into_iter()
            .zip(spend)
            .map(|(tokens, spend_pico_usd)| AgentBudget {
                tokens,
                spend_pico_usd,
            })
            .collect());
    }
    let expected = usize::try_from(agents).map_err(|_| CoordinatorError::AgentCountOverflow)?;
    if seat.slot_budgets.len() != expected {
        return Err(CoordinatorError::SlotBudgetCount {
            role: seat.assignment.policy.role,
            expected: agents,
            actual: seat.slot_budgets.len(),
        });
    }
    Ok(seat.slot_budgets.clone())
}

fn split_even(total: u64, count: u32) -> Vec<u64> {
    let count = u64::from(count);
    let base = total / count;
    let extra = total % count;
    (0..count)
        .map(|index| base + u64::from(index < extra))
        .collect()
}

fn checked_sum(mut values: impl Iterator<Item = u64>) -> Result<u64, CoordinatorError> {
    values.try_fold(0u64, |total, value| {
        total
            .checked_add(value)
            .ok_or(CoordinatorError::BudgetOverflow)
    })
}

fn rollback(ledger: &mut SwarmReservationLedger, swarm: ReservationId, seats: &[ReservationId]) {
    for seat in seats.iter().rev() {
        let _ = ledger.release(*seat);
    }
    let _ = ledger.release(swarm);
}
