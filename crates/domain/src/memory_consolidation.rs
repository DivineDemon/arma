//! Memory consolidation (P19.08).
//!
//! [`consolidate_memory`] reduces a set of [`MemoryRecord`] revisions into one
//! consolidated set: it resolves conflicts, deduplicates identical replays,
//! checks freshness, applies supersession chains, and ranks protected user
//! preferences by their actual harness-attributed source instead of first-in or
//! arbitrary order.
//!
//! Consolidation is fail-closed. An unsupported schema, a duplicate record id,
//! a blank key or statement, invalid evidence bounds, invalid expiry, a
//! supersession that names an unknown record or a target outside the
//! superseder's project, scope, or key, a duplicate supersession target, a
//! supersession cycle, a clock that moves backward along a chain, a conflict
//! citation that names an unknown record or a record outside the conflict
//! record's project and scope, or a source attribution for an unknown record
//! rejects the whole request instead of guessing. Every input record
//! receives exactly one disposition in the report.
//!
//! Order of operations, all deterministic:
//!
//! 1. Validate the request and every record (fail closed).
//! 2. Freshness: drop records expired at `as_of` and records validated after
//!    `as_of`.
//! 3. Supersession: a record whose `supersedes` names another record replaces
//!    it once the superseder was validated at or before `as_of` and was not
//!    itself expired by `as_of`; the superseded record leaves the
//!    consolidated set unless a surviving conflict record still cites it.
//! 4. Protected user preferences: a `UserPreference` record whose actual source
//!    sits below the field's minimum authority never becomes confirmed user
//!    instruction and leaves the set.
//! 5. Deduplication: identical replays for the same key and scope collapse to
//!    one record. Identical means the same kind, statement, confidence, the
//!    full artifact (digest, byte length, media type, provenance), and the
//!    evidence bounds; any difference makes a replay non-identical.
//! 6. Conflict resolution: records for the same key and scope that disagree on
//!    the statement resolve to one winner ranked by actual source, then
//!    freshness, then authority, then confidence. Every record whose statement
//!    differs from the winner leaves the set as a conflict loser; agreeing
//!    records stay beside the winner.
//!
//! Input structs use `serde` with `deny_unknown_fields`; arithmetic is
//! checked; output order is deterministic.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Confidence, MemoryId, MemoryKind, MemoryRecord, MemoryScope, PreferenceAuthority, ProjectId,
    SchemaVersion, UtcTimestamp,
};

/// Harness-attributed source authority for one memory record.
///
/// The label is never taken from the record itself. An absent attribution
/// defaults to [`PreferenceAuthority::UntrustedOutput`], which confirms
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSource {
    pub id: MemoryId,
    pub authority: PreferenceAuthority,
}

/// Records to consolidate, the snapshot instant, and source attribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConsolidationRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub records: Vec<MemoryRecord>,
    pub sources: Vec<RecordSource>,
}

/// One resolved disagreement for a key and scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictResolution {
    pub project: ProjectId,
    pub scope: MemoryScope,
    pub key: String,
    pub winner: MemoryId,
    pub losers: Vec<MemoryId>,
}

/// Why a record left the consolidated set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DropReason {
    Expired,
    NotYetValidated,
    Superseded { by: MemoryId },
    Duplicate { of: MemoryId },
    ConflictLoser { winner: MemoryId },
    UnconfirmedPreference,
}

/// What consolidation decided for one input record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Disposition {
    Kept { confirmed: bool },
    Dropped { reason: DropReason },
}

/// Outcome for one input record id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordDisposition {
    pub id: MemoryId,
    pub outcome: Disposition,
}

/// Consolidated memory plus per-record dispositions and resolutions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConsolidationReport {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub consolidated: Vec<MemoryRecord>,
    pub dispositions: Vec<RecordDisposition>,
    pub resolutions: Vec<ConflictResolution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MemoryConsolidationError {
    #[error("unsupported memory consolidation schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("memory record {0} is duplicated")]
    DuplicateRecord(MemoryId),
    #[error("memory record {0} has a blank key")]
    BlankKey(MemoryId),
    #[error("memory record {0} has a blank statement")]
    BlankStatement(MemoryId),
    #[error("memory record {0} has invalid evidence bounds")]
    InvalidEvidence(MemoryId),
    #[error("memory record {0} expires at or before its validation")]
    InvalidExpiry(MemoryId),
    #[error("memory record {0} supersedes unknown record {1}")]
    UnknownSupersession(MemoryId, MemoryId),
    #[error("memory record {0} supersedes a record outside its key and scope")]
    SupersessionScopeMismatch(MemoryId),
    #[error("record {0} supersedes record {1} twice")]
    DuplicateSupersession(MemoryId, MemoryId),
    #[error("supersession chain through record {0} cycles")]
    SupersessionCycle(MemoryId),
    #[error("memory record {0} supersedes a newer record")]
    SupersessionClock(MemoryId),
    #[error("conflict record {0} cites unknown record {1}")]
    UnknownConflictRecord(MemoryId, MemoryId),
    #[error("conflict record {0} cites record {1} outside its project and scope")]
    ConflictScopeMismatch(MemoryId, MemoryId),
    #[error("conflict record {0} cites the same record twice")]
    ConflictRecordsIdentical(MemoryId),
    #[error("source attribution {0} is duplicated")]
    DuplicateSource(MemoryId),
    #[error("source attribution names unknown record {0}")]
    UnknownSource(MemoryId),
}

/// Consolidate `request.records` as of `request.as_of`.
pub fn consolidate_memory(
    request: &MemoryConsolidationRequest,
) -> Result<MemoryConsolidationReport, MemoryConsolidationError> {
    validate_request(request)?;
    let sources = source_map(request);
    let mut state = State {
        sources,
        kept: BTreeSet::new(),
        dropped: BTreeMap::new(),
        resolutions: Vec::new(),
    };
    let all: Vec<&MemoryRecord> = request.records.iter().collect();
    let fresh = freshness(request.as_of, &all, &mut state);
    let retired = retired_by(request.as_of, &all);
    let citations = conflict_citations(&fresh, &retired);
    let superseded = supersede(&fresh, &retired, &citations, &mut state);
    let eligible = drop_unconfirmed_preferences(&superseded, &mut state);
    let deduped = deduplicate(&eligible, &citations, &mut state);
    let resolved = resolve_conflicts(&deduped, &mut state);
    let consolidated = order(resolved);
    Ok(MemoryConsolidationReport {
        schema_version: request.schema_version,
        as_of: request.as_of,
        consolidated,
        dispositions: dispositions(request, &state),
        resolutions: state.resolutions.clone(),
    })
}

struct State {
    sources: BTreeMap<MemoryId, PreferenceAuthority>,
    kept: BTreeSet<MemoryId>,
    dropped: BTreeMap<MemoryId, DropReason>,
    resolutions: Vec<ConflictResolution>,
}

impl State {
    fn keep(&mut self, id: MemoryId) {
        self.kept.insert(id);
        self.dropped.remove(&id);
    }

    fn drop(&mut self, id: MemoryId, reason: DropReason) {
        self.kept.remove(&id);
        self.dropped.insert(id, reason);
    }
}

fn source_map(request: &MemoryConsolidationRequest) -> BTreeMap<MemoryId, PreferenceAuthority> {
    let mut sources = BTreeMap::new();
    for source in &request.sources {
        sources.insert(source.id, source.authority);
    }
    sources
}

fn authority_of(state: &State, id: MemoryId) -> PreferenceAuthority {
    state
        .sources
        .get(&id)
        .copied()
        .unwrap_or(PreferenceAuthority::UntrustedOutput)
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn scope_key(scope: &MemoryScope) -> String {
    match scope {
        MemoryScope::Project => String::new(),
        MemoryScope::Task { task } => task.to_string(),
    }
}

fn group_key(record: &MemoryRecord) -> (ProjectId, String, String) {
    (record.project, scope_key(&record.scope), record.key.clone())
}

fn confidence_rank(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::Low => 1,
        Confidence::Medium => 2,
        Confidence::High => 3,
    }
}

/// Confirmed user instruction outranks every other source, whatever the order
/// the records arrived in.
fn confirmed_tier(authority: PreferenceAuthority) -> u8 {
    if authority.confirms_user_instruction() {
        1
    } else {
        0
    }
}

fn validate_request(request: &MemoryConsolidationRequest) -> Result<(), MemoryConsolidationError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(MemoryConsolidationError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    let index: BTreeMap<MemoryId, &MemoryRecord> = request
        .records
        .iter()
        .map(|record| (record.id, record))
        .collect();
    let mut ids = BTreeSet::new();
    for record in &request.records {
        if !ids.insert(record.id) {
            return Err(MemoryConsolidationError::DuplicateRecord(record.id));
        }
        if blank(&record.key) {
            return Err(MemoryConsolidationError::BlankKey(record.id));
        }
        if blank(&record.statement) {
            return Err(MemoryConsolidationError::BlankStatement(record.id));
        }
        if record.evidence.start >= record.evidence.end
            || record.evidence.end > record.evidence.artifact.byte_length
        {
            return Err(MemoryConsolidationError::InvalidEvidence(record.id));
        }
        if record
            .expires_at
            .is_some_and(|expires| expires <= record.validated_at)
        {
            return Err(MemoryConsolidationError::InvalidExpiry(record.id));
        }
    }
    for record in &request.records {
        if let Some(target) = record.supersedes {
            let Some(target_record) = index.get(&target) else {
                return Err(MemoryConsolidationError::UnknownSupersession(
                    record.id, target,
                ));
            };
            if target_record.project != record.project
                || target_record.scope != record.scope
                || target_record.key != record.key
            {
                return Err(MemoryConsolidationError::SupersessionScopeMismatch(
                    record.id,
                ));
            }
            if target_record.validated_at > record.validated_at {
                return Err(MemoryConsolidationError::SupersessionClock(record.id));
            }
        }
        if let MemoryKind::Conflict { records: pair } = record.kind {
            if pair[0] == pair[1] {
                return Err(MemoryConsolidationError::ConflictRecordsIdentical(
                    record.id,
                ));
            }
            for cited in pair {
                if !ids.contains(&cited) {
                    return Err(MemoryConsolidationError::UnknownConflictRecord(
                        record.id, cited,
                    ));
                }
                let Some(cited_record) = index.get(&cited) else {
                    continue;
                };
                if cited_record.project != record.project || cited_record.scope != record.scope {
                    return Err(MemoryConsolidationError::ConflictScopeMismatch(
                        record.id, cited,
                    ));
                }
            }
        }
    }
    let mut superseders: BTreeMap<MemoryId, MemoryId> = BTreeMap::new();
    for record in &request.records {
        let Some(target) = record.supersedes else {
            continue;
        };
        if superseders.insert(target, record.id).is_some() {
            return Err(MemoryConsolidationError::DuplicateSupersession(
                record.id, target,
            ));
        }
    }
    check_supersession_cycles(request)?;
    let mut source_ids = BTreeSet::new();
    for source in &request.sources {
        if !source_ids.insert(source.id) {
            return Err(MemoryConsolidationError::DuplicateSource(source.id));
        }
        if !ids.contains(&source.id) {
            return Err(MemoryConsolidationError::UnknownSource(source.id));
        }
    }
    Ok(())
}

fn check_supersession_cycles(
    request: &MemoryConsolidationRequest,
) -> Result<(), MemoryConsolidationError> {
    let index: BTreeMap<MemoryId, &MemoryRecord> = request
        .records
        .iter()
        .map(|record| (record.id, record))
        .collect();
    let mut clean: BTreeSet<MemoryId> = BTreeSet::new();
    for record in &request.records {
        if clean.contains(&record.id) {
            continue;
        }
        let mut path: Vec<MemoryId> = Vec::new();
        let mut current = record.id;
        loop {
            if path.contains(&current) {
                return Err(MemoryConsolidationError::SupersessionCycle(current));
            }
            if clean.contains(&current) {
                break;
            }
            path.push(current);
            let Some(next_record) = index.get(&current) else {
                break;
            };
            match next_record.supersedes {
                Some(next) => current = next,
                None => break,
            }
        }
        for node in path {
            clean.insert(node);
        }
    }
    Ok(())
}

fn freshness<'a>(
    as_of: UtcTimestamp,
    records: &[&'a MemoryRecord],
    state: &mut State,
) -> Vec<&'a MemoryRecord> {
    let mut fresh = Vec::new();
    for record in records.iter().copied() {
        let expired = record.expires_at.is_some_and(|expires| expires <= as_of);
        if expired {
            state.drop(record.id, DropReason::Expired);
            continue;
        }
        if record.validated_at > as_of {
            state.drop(record.id, DropReason::NotYetValidated);
            continue;
        }
        fresh.push(record);
    }
    fresh
}

fn retired_by(as_of: UtcTimestamp, records: &[&MemoryRecord]) -> BTreeMap<MemoryId, MemoryId> {
    let mut retired = BTreeMap::new();
    for record in records.iter().copied() {
        if let Some(target) = record.supersedes
            && record.validated_at <= as_of
            && record.expires_at.is_none_or(|expires| expires > as_of)
        {
            retired.insert(target, record.id);
        }
    }
    retired
}

fn conflict_citations(
    fresh: &[&MemoryRecord],
    retired: &BTreeMap<MemoryId, MemoryId>,
) -> BTreeSet<MemoryId> {
    let mut citations = BTreeSet::new();
    for record in fresh {
        if retired.contains_key(&record.id) {
            continue;
        }
        if let MemoryKind::Conflict { records: pair } = record.kind {
            citations.insert(pair[0]);
            citations.insert(pair[1]);
        }
    }
    citations
}

fn supersede<'a>(
    fresh: &[&'a MemoryRecord],
    retired: &BTreeMap<MemoryId, MemoryId>,
    citations: &BTreeSet<MemoryId>,
    state: &mut State,
) -> Vec<&'a MemoryRecord> {
    let mut survivors = Vec::new();
    for record in fresh.iter().copied() {
        if let Some(superseder) = retired.get(&record.id).copied()
            && !citations.contains(&record.id)
        {
            state.drop(record.id, DropReason::Superseded { by: superseder });
            continue;
        }
        state.keep(record.id);
        survivors.push(record);
    }
    survivors
}

fn drop_unconfirmed_preferences<'a>(
    survivors: &[&'a MemoryRecord],
    state: &mut State,
) -> Vec<&'a MemoryRecord> {
    let mut eligible = Vec::new();
    for record in survivors.iter().copied() {
        if record.kind == MemoryKind::UserPreference {
            let authority = authority_of(state, record.id);
            if !authority.meets(PreferenceAuthority::UserCorrection) {
                state.drop(record.id, DropReason::UnconfirmedPreference);
                continue;
            }
        }
        eligible.push(record);
    }
    eligible
}

fn identical_replay(left: &MemoryRecord, right: &MemoryRecord) -> bool {
    left.kind == right.kind
        && left.statement == right.statement
        && left.confidence == right.confidence
        && left.evidence.artifact == right.evidence.artifact
        && left.evidence.start == right.evidence.start
        && left.evidence.end == right.evidence.end
}

fn deduplicate<'a>(
    eligible: &[&'a MemoryRecord],
    citations: &BTreeSet<MemoryId>,
    state: &mut State,
) -> Vec<&'a MemoryRecord> {
    let mut groups: BTreeMap<(ProjectId, String, String), Vec<&'a MemoryRecord>> = BTreeMap::new();
    for record in eligible.iter().copied() {
        groups.entry(group_key(record)).or_default().push(record);
    }
    let index: BTreeMap<MemoryId, &'a MemoryRecord> =
        eligible.iter().map(|record| (record.id, *record)).collect();
    let mut deduped = Vec::new();
    for records in groups.values() {
        let mut ordered: Vec<&'a MemoryRecord> = records.clone();
        ordered.sort_by_key(|record| (std::cmp::Reverse(record.validated_at), record.id));
        let mut kept: Vec<MemoryId> = Vec::new();
        for record in ordered {
            let winner = kept.iter().find_map(|id| {
                let other = index.get(id).expect("kept ids come from eligible records");
                identical_replay(record, other).then_some(*id)
            });
            if let Some(winner_id) = winner
                && !citations.contains(&record.id)
            {
                state.drop(record.id, DropReason::Duplicate { of: winner_id });
                continue;
            }
            kept.push(record.id);
            deduped.push(record);
        }
    }
    deduped
}

fn rank_key(state: &State, record: &MemoryRecord) -> RankKey {
    let authority = authority_of(state, record.id);
    (
        std::cmp::Reverse(confirmed_tier(authority)),
        std::cmp::Reverse(record.validated_at),
        std::cmp::Reverse(authority.rank()),
        std::cmp::Reverse(confidence_rank(record.confidence)),
        record.id,
    )
}

type RankKey = (
    std::cmp::Reverse<u8>,
    std::cmp::Reverse<UtcTimestamp>,
    std::cmp::Reverse<u8>,
    std::cmp::Reverse<u8>,
    MemoryId,
);

fn resolve_conflicts<'a>(deduped: &[&'a MemoryRecord], state: &mut State) -> Vec<&'a MemoryRecord> {
    let mut groups: BTreeMap<(ProjectId, String, String), Vec<&'a MemoryRecord>> = BTreeMap::new();
    for record in deduped.iter().copied() {
        groups.entry(group_key(record)).or_default().push(record);
    }
    let mut resolved: Vec<&'a MemoryRecord> = Vec::new();
    for records in groups.values() {
        let statements: BTreeSet<&str> = records
            .iter()
            .map(|record| record.statement.as_str())
            .collect();
        if statements.len() < 2 {
            resolved.extend(records.iter().copied());
            continue;
        }
        let mut ordered = records.clone();
        ordered.sort_by_key(|record| rank_key(state, record));
        let winner = ordered.first().expect("group is non-empty");
        let winner_statement = winner.statement.as_str();
        let mut losers = Vec::new();
        for record in records.iter().copied() {
            if record.statement.as_str() == winner_statement {
                continue;
            }
            state.drop(record.id, DropReason::ConflictLoser { winner: winner.id });
            losers.push(record.id);
        }
        losers.sort();
        if !losers.is_empty() {
            state.resolutions.push(ConflictResolution {
                project: winner.project,
                scope: winner.scope,
                key: winner.key.clone(),
                winner: winner.id,
                losers,
            });
        }
        resolved.extend(
            records
                .iter()
                .copied()
                .filter(|record| record.statement.as_str() == winner_statement),
        );
    }
    resolved
}

fn order(resolved: Vec<&MemoryRecord>) -> Vec<MemoryRecord> {
    let mut records: Vec<MemoryRecord> = resolved.iter().map(|record| (*record).clone()).collect();
    records.sort_by(|left, right| {
        (
            left.project,
            scope_key(&left.scope),
            left.key.clone(),
            left.id,
        )
            .cmp(&(
                right.project,
                scope_key(&right.scope),
                right.key.clone(),
                right.id,
            ))
    });
    records
}

fn dispositions(request: &MemoryConsolidationRequest, state: &State) -> Vec<RecordDisposition> {
    let mut dispositions: Vec<RecordDisposition> = request
        .records
        .iter()
        .map(|record| {
            let outcome = if state.kept.contains(&record.id) {
                let confirmed = authority_of(state, record.id).confirms_user_instruction();
                Disposition::Kept { confirmed }
            } else {
                let reason = state
                    .dropped
                    .get(&record.id)
                    .copied()
                    .unwrap_or(DropReason::Expired);
                Disposition::Dropped { reason }
            };
            RecordDisposition {
                id: record.id,
                outcome,
            }
        })
        .collect();
    dispositions.sort_by(|left, right| left.id.cmp(&right.id));
    dispositions
}
