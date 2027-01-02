//! Independent proposal round for one council decision.
//!
//! [`assess_proposal_round`] binds a shared question and criteria and a
//! versioned source allowlist. Each reviewer receives that same brief, the
//! allowlist, and the governing rules. The sealed prompt does not include
//! peer answers or author discussion. The host's recorded observation is
//! compared with that seal.
//!
//! An independent review is claimed only when isolation is verified: peers
//! were hidden before the first submission, author context was withheld,
//! retrieval stayed inside the allowlist, and the host attested the seal.
//! Unverifiable isolation is rerouted. A detected leak is blocked. Neither
//! disposition claims an independent review.
//!
//! This does not run a model. Cross-examination is
//! [`crate::assess_cross_examination`]. Grading is
//! [`crate::assess_evidence_grades`]. Material ADR persistence is
//! [`crate::ArchitectureDecision`]. The
//! record has no field for private reasoning.
//!
//! # Canonical versions
//!
//! Both versions are SHA-256 of compact JSON. Object keys follow struct field
//! order, which is alphabetical. [`BriefCanon`] covers the decision id,
//! question, and criterion id plus statement. [`AllowlistCanon`] covers each
//! locator, optional revision, and optional lowercase digest hex. Submission
//! text, peer answers, and author context are not in either document.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AgentId, DecisionId, EvaluationCriterion, EvaluationCriterionId, PicoUsd, SchemaVersion,
    Sha256Digest,
    canon::{CanonJsonHasher, hex_encode},
};

/// Criterion copied from a [`crate::DecisionRequest`]. The brief stores the id
/// and statement, not a score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedCriterion {
    pub id: EvaluationCriterionId,
    pub statement: String,
}

/// Fixed question and criteria. Every reviewer in the round receives this brief.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedBrief {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    /// SHA-256 of [`BriefCanon`] for this question and these criteria.
    pub version: Sha256Digest,
    pub question: String,
    pub criteria: Vec<SharedCriterion>,
}

/// One source a reviewer may retrieve. Revision and digest are pins when set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistedSource {
    pub locator: String,
    pub revision: Option<String>,
    pub digest: Option<Sha256Digest>,
}

/// Allowlist bound to [`VersionedAllowlist::version`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionedAllowlist {
    pub schema_version: SchemaVersion,
    /// SHA-256 of [`AllowlistCanon`] for these sources, in input order.
    pub version: Sha256Digest,
    pub sources: Vec<AllowlistedSource>,
}

/// Whether author discussion and prior conclusions must be absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorContextPolicy {
    /// The prompt must not inherit author discussion or prior conclusions.
    Withhold,
    /// The host cannot show that author context was withheld.
    Unverifiable,
}

/// What an ambient host injection is. The label is a public name, not a transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmbientInjectionKind {
    /// A governing rule already retained in the sealed prompt.
    Governing,
    /// Host material whose contents cannot be inspected.
    Unclassified,
    /// Author discussion, a prior conclusion, or other author context.
    AuthorContext,
    /// Another reviewer's answer.
    PeerAnswer,
}

/// Host material that arrived outside the sealed brief.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmbientInjection {
    pub label: String,
    pub kind: AmbientInjectionKind,
}

/// Whether the host can prove the reviewer saw the sealed prompt.
///
/// Empty `sealed` keeps unknown keys closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum IsolationAttestation {
    Sealed {},
    Unverifiable { limit: String },
}

/// Retry, cost, and visibility limits recorded for one reviewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationLimits {
    /// Submissions after the first. Zero allows only attempt 1.
    pub max_retries: u32,
    /// Attempts whose number must fall in `1..=max_attempts`. Zero is rejected.
    pub max_attempts: u32,
    /// Inclusive cap on the sum of attempt token counts.
    pub max_tokens: u64,
    /// Inclusive cap on the sum of attempt cost in pico-USD.
    pub max_cost_pico_usd: PicoUsd,
    /// Recorded host fact for the period before this reviewer's first submission.
    pub peers_visible_before_first_submission: bool,
    pub author_context: AuthorContextPolicy,
    pub ambient_injections: Vec<AmbientInjection>,
    pub attestation: IsolationAttestation,
}

/// A retrieval or citation checked against the allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRetrieval {
    pub locator: String,
    pub revision: Option<String>,
    pub digest: Option<Sha256Digest>,
}

/// What the host actually exposed, apart from the prescribed seal.
///
/// There is no field for private reasoning. Author snippets are detection
/// inputs. The sealed prompt does not retain them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextObservation {
    pub inherited_author_context: Vec<String>,
    pub retrievals: Vec<SourceRetrieval>,
}

/// A source named by a submission. It must match an allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalCitation {
    pub locator: String,
    pub revision: Option<String>,
    pub digest: Option<Sha256Digest>,
}

/// One submission from a reviewer. Attempt 1 is the first submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalSubmission {
    pub attempt: u32,
    pub tokens: u64,
    pub cost_pico_usd: PicoUsd,
    pub answer: String,
    pub citations: Vec<ProposalCitation>,
}

/// One reviewer's limits, host observation, and submissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerProposal {
    pub reviewer: AgentId,
    pub limits: IsolationLimits,
    pub observation: ContextObservation,
    pub submissions: Vec<ProposalSubmission>,
}

/// Input to an independent proposal round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalRound {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub question: String,
    pub criteria: Vec<SharedCriterion>,
    pub allowlist: Vec<AllowlistedSource>,
    pub governing_rules: Vec<String>,
    pub reviewers: Vec<ReviewerProposal>,
}

/// Another reviewer's answer. The independent seal leaves this list empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAnswer {
    pub reviewer: AgentId,
    pub answer: String,
}

/// Prompt prescribed for one reviewer before the first submission.
///
/// `peer_answers` and `author_context` are part of the record so a leak is
/// visible. [`assess_proposal_round`] leaves both empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedProposalContext {
    pub schema_version: SchemaVersion,
    pub reviewer: AgentId,
    pub brief: SharedBrief,
    pub allowlist: VersionedAllowlist,
    pub governing_rules: Vec<String>,
    pub peer_answers: Vec<PeerAnswer>,
    pub author_context: Vec<String>,
}

impl SealedProposalContext {
    /// True when this prompt shows another reviewer's answer.
    pub fn shows_peer_answers(&self) -> bool {
        !self.peer_answers.is_empty()
    }

    /// True when this prompt shows author discussion or a prior conclusion.
    pub fn shows_author_context(&self) -> bool {
        !self.author_context.is_empty()
    }
}

/// Limits copied onto the report for each reviewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedIsolationLimits {
    pub reviewer: AgentId,
    pub max_retries: u32,
    pub max_attempts: u32,
    pub max_tokens: u64,
    pub max_cost_pico_usd: PicoUsd,
    pub peers_visible_before_first_submission: bool,
    pub author_context: AuthorContextPolicy,
    pub ambient_injections: Vec<AmbientInjection>,
    pub attestation: IsolationAttestation,
}

/// A submission that stayed inside the retry, attempt, token, and cost caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedProposal {
    pub reviewer: AgentId,
    pub attempt: u32,
    pub tokens: u64,
    pub cost_pico_usd: PicoUsd,
    pub answer: String,
    pub citations: Vec<ProposalCitation>,
}

/// Why an independent review cannot be claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IsolationFinding {
    PeerAnswersVisible { reviewer: AgentId },
    InheritedAuthorContext { reviewer: AgentId },
    UnauthorizedRetrieval { reviewer: AgentId, locator: String },
    UnverifiableIsolation { reviewer: AgentId, limit: String },
}

/// Whether this round may be called an independent review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProposalRoundDisposition {
    /// Every reviewer's isolation was verified.
    Independent {},
    /// A leak or unauthorized retrieval was detected.
    Blocked { findings: Vec<IsolationFinding> },
    /// Independence was required and the host could not prove the seal.
    Reroute { findings: Vec<IsolationFinding> },
}

impl ProposalRoundDisposition {
    /// True only when isolation was verified for the whole round.
    pub fn claims_independent_review(&self) -> bool {
        matches!(self, Self::Independent {})
    }
}

/// Sealed prompts, recorded limits, and the independence disposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalRoundReport {
    pub schema_version: SchemaVersion,
    pub disposition: ProposalRoundDisposition,
    pub contexts: Vec<SealedProposalContext>,
    pub limits: Vec<RecordedIsolationLimits>,
    pub proposals: Vec<RecordedProposal>,
}

/// Canonical brief payload. JSON object order is this field order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefCanon {
    pub criteria: Vec<BriefCriterionCanon>,
    pub decision_id: String,
    pub question: String,
}

/// One criterion inside [`BriefCanon`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefCriterionCanon {
    pub id: String,
    pub statement: String,
}

/// Canonical allowlist payload. JSON object order is this field order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistCanon {
    pub sources: Vec<AllowlistSourceCanon>,
}

/// One source inside [`AllowlistCanon`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistSourceCanon {
    pub digest_hex: Option<String>,
    pub locator: String,
    pub revision: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ProposalRoundError {
    #[error("unsupported proposal round schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("proposal round question is blank")]
    BlankQuestion,
    #[error("proposal round has no criteria")]
    NoCriteria,
    #[error("criterion {0} has a blank statement")]
    BlankCriterion(usize),
    #[error("shared brief repeats criterion {0}")]
    DuplicateCriterion(EvaluationCriterionId),
    #[error("allowlist source {0} has a blank locator")]
    BlankAllowlistLocator(usize),
    #[error("allowlist source {0} has a blank revision")]
    BlankAllowlistRevision(usize),
    #[error("source allowlist repeats {locator}")]
    DuplicateSource { locator: String },
    #[error("proposal round has no governing rules")]
    NoGoverningRules,
    #[error("governing rule {0} is blank")]
    BlankGoverningRule(usize),
    #[error("proposal round has no reviewers")]
    NoReviewers,
    #[error("reviewer {0} is listed more than once")]
    DuplicateReviewer(AgentId),
    #[error("reviewer {reviewer} has max_attempts of zero")]
    InvalidMaxAttempts { reviewer: AgentId },
    #[error("ambient injection {index} for reviewer {reviewer} has a blank label")]
    BlankAmbientLabel { reviewer: AgentId, index: usize },
    #[error("reviewer {reviewer} has a blank unverifiable isolation limit")]
    BlankIsolationLimit { reviewer: AgentId },
    #[error("reviewer {reviewer} author-context snippet {index} is blank")]
    BlankAuthorContext { reviewer: AgentId, index: usize },
    #[error("reviewer {reviewer} retrieval {index} has a blank locator")]
    BlankRetrievalLocator { reviewer: AgentId, index: usize },
    #[error("reviewer {reviewer} retrieval {index} has a blank revision")]
    BlankRetrievalRevision { reviewer: AgentId, index: usize },
    #[error("reviewer {reviewer} submission attempt {attempt} is outside 1..={max_attempts}")]
    AttemptsExceeded {
        reviewer: AgentId,
        attempt: u32,
        max_attempts: u32,
    },
    #[error("reviewer {reviewer} repeats attempt {attempt}")]
    DuplicateAttempt { reviewer: AgentId, attempt: u32 },
    #[error("reviewer {reviewer} used {retries} retries but the limit is {max_retries}")]
    RetriesExceeded {
        reviewer: AgentId,
        retries: u32,
        max_retries: u32,
    },
    #[error("reviewer {reviewer} used {tokens} tokens but the limit is {max_tokens}")]
    TokensExceeded {
        reviewer: AgentId,
        tokens: u64,
        max_tokens: u64,
    },
    #[error(
        "reviewer {reviewer} spent {cost_pico_usd} pico-USD but the limit is {max_cost_pico_usd} pico-USD"
    )]
    CostExceeded {
        reviewer: AgentId,
        cost_pico_usd: PicoUsd,
        max_cost_pico_usd: PicoUsd,
    },
    #[error("reviewer {reviewer} attempt {attempt} has a blank answer")]
    BlankAnswer { reviewer: AgentId, attempt: u32 },
    #[error("reviewer {reviewer} attempt {attempt} citation {index} has a blank locator")]
    BlankCitationLocator {
        reviewer: AgentId,
        attempt: u32,
        index: usize,
    },
    #[error("reviewer {reviewer} attempt {attempt} citation {index} has a blank revision")]
    BlankCitationRevision {
        reviewer: AgentId,
        attempt: u32,
        index: usize,
    },
}

/// SHA-256 of the compact canonical JSON for `canon`.
pub fn hash_brief(canon: &BriefCanon) -> Sha256Digest {
    let mut h = CanonJsonHasher::new();
    h.write_object(|h, first| {
        h.write_key(first, "criteria");
        h.write_array(&canon.criteria, |h, c| {
            h.write_object(|h, first| {
                h.write_key(first, "id");
                h.write_str(&c.id);
                h.write_key(first, "statement");
                h.write_str(&c.statement);
            });
        });
        h.write_key(first, "decision_id");
        h.write_str(&canon.decision_id);
        h.write_key(first, "question");
        h.write_str(&canon.question);
    });
    h.finish()
}

/// SHA-256 of the compact canonical JSON for `canon`.
pub fn hash_allowlist(canon: &AllowlistCanon) -> Sha256Digest {
    let mut h = CanonJsonHasher::new();
    h.write_object(|h, first| {
        h.write_key(first, "sources");
        h.write_array(&canon.sources, |h, s| {
            h.write_object(|h, first| {
                h.write_key(first, "digest_hex");
                h.write_opt_str(s.digest_hex.as_deref());
                h.write_key(first, "locator");
                h.write_str(&s.locator);
                h.write_key(first, "revision");
                h.write_opt_str(s.revision.as_deref());
            });
        });
    });
    h.finish()
}

/// Copy criterion ids and trimmed statements from a decision request.
pub fn shared_criteria(
    criteria: &[EvaluationCriterion],
) -> Result<Vec<SharedCriterion>, ProposalRoundError> {
    let mut shared = Vec::with_capacity(criteria.len());
    for (index, criterion) in criteria.iter().enumerate() {
        let statement = criterion.statement.trim();
        if statement.is_empty() {
            return Err(ProposalRoundError::BlankCriterion(index));
        }
        shared.push(SharedCriterion {
            id: criterion.id,
            statement: statement.to_owned(),
        });
    }
    Ok(shared)
}

/// Validate the round, seal each prompt, and decide whether independence holds.
///
/// Retry, attempt, token, and cost overflows return an error. Isolation
/// failures stay on the report and do not use [`ProposalRoundDisposition::Independent`].
/// Submission answers are recorded on the report and are not copied into any
/// sealed context.
pub fn assess_proposal_round(
    round: &ProposalRound,
) -> Result<ProposalRoundReport, ProposalRoundError> {
    if round.schema_version != SchemaVersion::V1 {
        return Err(ProposalRoundError::UnsupportedSchema(round.schema_version));
    }
    let prepared = prepare(round)?;
    let brief = bind_brief(prepared.decision_id, &prepared.question, &prepared.criteria);
    let allowlist = bind_allowlist(&prepared.sources);
    let mut contexts = Vec::with_capacity(prepared.reviewers.len());
    let mut limits = Vec::with_capacity(prepared.reviewers.len());
    let mut proposals = Vec::new();
    let mut findings = Vec::new();

    for reviewer in &prepared.reviewers {
        contexts.push(SealedProposalContext {
            schema_version: SchemaVersion::V1,
            reviewer: reviewer.reviewer,
            brief: brief.clone(),
            allowlist: allowlist.clone(),
            governing_rules: prepared.governing_rules.clone(),
            peer_answers: Vec::new(),
            author_context: Vec::new(),
        });
        limits.push(reviewer.limits.clone());
        for submission in &reviewer.submissions {
            proposals.push(RecordedProposal {
                reviewer: reviewer.reviewer,
                attempt: submission.attempt,
                tokens: submission.tokens,
                cost_pico_usd: submission.cost_pico_usd,
                answer: submission.answer.clone(),
                citations: submission.citations.clone(),
            });
        }
        findings.extend(isolate_findings(reviewer, &allowlist.sources));
    }

    Ok(ProposalRoundReport {
        schema_version: SchemaVersion::V1,
        disposition: disposition_for(findings),
        contexts,
        limits,
        proposals,
    })
}

struct PreparedRound {
    decision_id: DecisionId,
    question: String,
    criteria: Vec<SharedCriterion>,
    sources: Vec<AllowlistedSource>,
    governing_rules: Vec<String>,
    reviewers: Vec<PreparedReviewer>,
}

struct PreparedReviewer {
    reviewer: AgentId,
    limits: RecordedIsolationLimits,
    inherited_author_context: Vec<String>,
    retrievals: Vec<SourceRetrieval>,
    submissions: Vec<ProposalSubmission>,
}

fn prepare(round: &ProposalRound) -> Result<PreparedRound, ProposalRoundError> {
    let question = round.question.trim();
    if question.is_empty() {
        return Err(ProposalRoundError::BlankQuestion);
    }
    if round.criteria.is_empty() {
        return Err(ProposalRoundError::NoCriteria);
    }
    let mut criteria = Vec::with_capacity(round.criteria.len());
    let mut criterion_ids = BTreeSet::new();
    for (index, criterion) in round.criteria.iter().enumerate() {
        let statement = criterion.statement.trim();
        if statement.is_empty() {
            return Err(ProposalRoundError::BlankCriterion(index));
        }
        if !criterion_ids.insert(criterion.id) {
            return Err(ProposalRoundError::DuplicateCriterion(criterion.id));
        }
        criteria.push(SharedCriterion {
            id: criterion.id,
            statement: statement.to_owned(),
        });
    }

    let mut sources = Vec::with_capacity(round.allowlist.len());
    let mut source_keys = BTreeSet::new();
    for (index, source) in round.allowlist.iter().enumerate() {
        let locator = source.locator.trim();
        if locator.is_empty() {
            return Err(ProposalRoundError::BlankAllowlistLocator(index));
        }
        let revision = trim_optional(source.revision.as_deref())
            .map_err(|_| ProposalRoundError::BlankAllowlistRevision(index))?;
        let bound = AllowlistedSource {
            locator: locator.to_owned(),
            revision: revision.clone(),
            digest: source.digest,
        };
        if !source_keys.insert(source_key(&bound)) {
            return Err(ProposalRoundError::DuplicateSource {
                locator: locator.to_owned(),
            });
        }
        sources.push(bound);
    }

    if round.governing_rules.is_empty() {
        return Err(ProposalRoundError::NoGoverningRules);
    }
    let mut governing_rules = Vec::with_capacity(round.governing_rules.len());
    for (index, rule) in round.governing_rules.iter().enumerate() {
        let rule = rule.trim();
        if rule.is_empty() {
            return Err(ProposalRoundError::BlankGoverningRule(index));
        }
        governing_rules.push(rule.to_owned());
    }

    if round.reviewers.is_empty() {
        return Err(ProposalRoundError::NoReviewers);
    }
    let mut reviewers = Vec::with_capacity(round.reviewers.len());
    let mut reviewer_ids = BTreeSet::new();
    for reviewer in &round.reviewers {
        if !reviewer_ids.insert(reviewer.reviewer) {
            return Err(ProposalRoundError::DuplicateReviewer(reviewer.reviewer));
        }
        reviewers.push(prepare_reviewer(reviewer)?);
    }

    Ok(PreparedRound {
        decision_id: round.decision_id,
        question: question.to_owned(),
        criteria,
        sources,
        governing_rules,
        reviewers,
    })
}

fn prepare_reviewer(reviewer: &ReviewerProposal) -> Result<PreparedReviewer, ProposalRoundError> {
    let limits = &reviewer.limits;
    if limits.max_attempts == 0 {
        return Err(ProposalRoundError::InvalidMaxAttempts {
            reviewer: reviewer.reviewer,
        });
    }
    let mut ambient = Vec::with_capacity(limits.ambient_injections.len());
    for (index, injection) in limits.ambient_injections.iter().enumerate() {
        let label = injection.label.trim();
        if label.is_empty() {
            return Err(ProposalRoundError::BlankAmbientLabel {
                reviewer: reviewer.reviewer,
                index,
            });
        }
        ambient.push(AmbientInjection {
            label: label.to_owned(),
            kind: injection.kind,
        });
    }
    let attestation = match &limits.attestation {
        IsolationAttestation::Sealed {} => IsolationAttestation::Sealed {},
        IsolationAttestation::Unverifiable { limit } => {
            let limit = limit.trim();
            if limit.is_empty() {
                return Err(ProposalRoundError::BlankIsolationLimit {
                    reviewer: reviewer.reviewer,
                });
            }
            IsolationAttestation::Unverifiable {
                limit: limit.to_owned(),
            }
        }
    };

    let mut inherited = Vec::with_capacity(reviewer.observation.inherited_author_context.len());
    for (index, snippet) in reviewer
        .observation
        .inherited_author_context
        .iter()
        .enumerate()
    {
        let snippet = snippet.trim();
        if snippet.is_empty() {
            return Err(ProposalRoundError::BlankAuthorContext {
                reviewer: reviewer.reviewer,
                index,
            });
        }
        inherited.push(snippet.to_owned());
    }

    let mut retrievals = Vec::with_capacity(reviewer.observation.retrievals.len());
    for (index, retrieval) in reviewer.observation.retrievals.iter().enumerate() {
        retrievals.push(normalize_retrieval(reviewer.reviewer, index, retrieval)?);
    }

    let submissions = normalize_submissions(reviewer.reviewer, limits, &reviewer.submissions)?;

    Ok(PreparedReviewer {
        reviewer: reviewer.reviewer,
        limits: RecordedIsolationLimits {
            reviewer: reviewer.reviewer,
            max_retries: limits.max_retries,
            max_attempts: limits.max_attempts,
            max_tokens: limits.max_tokens,
            max_cost_pico_usd: limits.max_cost_pico_usd,
            peers_visible_before_first_submission: limits.peers_visible_before_first_submission,
            author_context: limits.author_context,
            ambient_injections: ambient,
            attestation,
        },
        inherited_author_context: inherited,
        retrievals,
        submissions,
    })
}

fn normalize_retrieval(
    reviewer: AgentId,
    index: usize,
    retrieval: &SourceRetrieval,
) -> Result<SourceRetrieval, ProposalRoundError> {
    let locator = retrieval.locator.trim();
    if locator.is_empty() {
        return Err(ProposalRoundError::BlankRetrievalLocator { reviewer, index });
    }
    let revision = trim_optional(retrieval.revision.as_deref())
        .map_err(|_| ProposalRoundError::BlankRetrievalRevision { reviewer, index })?;
    Ok(SourceRetrieval {
        locator: locator.to_owned(),
        revision,
        digest: retrieval.digest,
    })
}

fn normalize_submissions(
    reviewer: AgentId,
    limits: &IsolationLimits,
    submissions: &[ProposalSubmission],
) -> Result<Vec<ProposalSubmission>, ProposalRoundError> {
    let mut prepared = Vec::with_capacity(submissions.len());
    let mut seen_attempts = BTreeSet::new();
    let mut retries = 0u32;
    let mut tokens = 0u64;
    let mut cost = 0u64;
    for submission in submissions {
        if submission.attempt == 0 || submission.attempt > limits.max_attempts {
            return Err(ProposalRoundError::AttemptsExceeded {
                reviewer,
                attempt: submission.attempt,
                max_attempts: limits.max_attempts,
            });
        }
        if !seen_attempts.insert(submission.attempt) {
            return Err(ProposalRoundError::DuplicateAttempt {
                reviewer,
                attempt: submission.attempt,
            });
        }
        if submission.attempt > 1 {
            retries = retries.saturating_add(1);
            if retries > limits.max_retries {
                return Err(ProposalRoundError::RetriesExceeded {
                    reviewer,
                    retries,
                    max_retries: limits.max_retries,
                });
            }
        }
        tokens = bounded_total(tokens, submission.tokens, limits.max_tokens).map_err(|_| {
            ProposalRoundError::TokensExceeded {
                reviewer,
                tokens: saturating_report(tokens, submission.tokens),
                max_tokens: limits.max_tokens,
            }
        })?;
        cost = bounded_total(
            cost,
            submission.cost_pico_usd.get(),
            limits.max_cost_pico_usd.get(),
        )
        .map_err(|_| ProposalRoundError::CostExceeded {
            reviewer,
            cost_pico_usd: PicoUsd::new(saturating_report(cost, submission.cost_pico_usd.get())),
            max_cost_pico_usd: limits.max_cost_pico_usd,
        })?;
        let answer = submission.answer.trim();
        if answer.is_empty() {
            return Err(ProposalRoundError::BlankAnswer {
                reviewer,
                attempt: submission.attempt,
            });
        }
        let mut citations = Vec::with_capacity(submission.citations.len());
        for (index, citation) in submission.citations.iter().enumerate() {
            let locator = citation.locator.trim();
            if locator.is_empty() {
                return Err(ProposalRoundError::BlankCitationLocator {
                    reviewer,
                    attempt: submission.attempt,
                    index,
                });
            }
            let revision = trim_optional(citation.revision.as_deref()).map_err(|_| {
                ProposalRoundError::BlankCitationRevision {
                    reviewer,
                    attempt: submission.attempt,
                    index,
                }
            })?;
            citations.push(ProposalCitation {
                locator: locator.to_owned(),
                revision,
                digest: citation.digest,
            });
        }
        prepared.push(ProposalSubmission {
            attempt: submission.attempt,
            tokens: submission.tokens,
            cost_pico_usd: submission.cost_pico_usd,
            answer: answer.to_owned(),
            citations,
        });
    }
    Ok(prepared)
}

fn isolate_findings(
    reviewer: &PreparedReviewer,
    allowlist: &[AllowlistedSource],
) -> Vec<IsolationFinding> {
    let mut findings = Vec::new();
    let peers_injected = reviewer
        .limits
        .ambient_injections
        .iter()
        .any(|injection| injection.kind == AmbientInjectionKind::PeerAnswer);
    if reviewer.limits.peers_visible_before_first_submission || peers_injected {
        findings.push(IsolationFinding::PeerAnswersVisible {
            reviewer: reviewer.reviewer,
        });
    }

    let author_injected = reviewer
        .limits
        .ambient_injections
        .iter()
        .any(|injection| injection.kind == AmbientInjectionKind::AuthorContext);
    if !reviewer.inherited_author_context.is_empty() || author_injected {
        findings.push(IsolationFinding::InheritedAuthorContext {
            reviewer: reviewer.reviewer,
        });
    }

    let mut reported = BTreeSet::new();
    for retrieval in &reviewer.retrievals {
        if !source_authorized(
            allowlist,
            &retrieval.locator,
            retrieval.revision.as_deref(),
            retrieval.digest.as_ref(),
        ) && reported.insert(retrieval.locator.clone())
        {
            findings.push(IsolationFinding::UnauthorizedRetrieval {
                reviewer: reviewer.reviewer,
                locator: retrieval.locator.clone(),
            });
        }
    }
    for submission in &reviewer.submissions {
        for citation in &submission.citations {
            if !source_authorized(
                allowlist,
                &citation.locator,
                citation.revision.as_deref(),
                citation.digest.as_ref(),
            ) && reported.insert(citation.locator.clone())
            {
                findings.push(IsolationFinding::UnauthorizedRetrieval {
                    reviewer: reviewer.reviewer,
                    locator: citation.locator.clone(),
                });
            }
        }
    }

    if reviewer.limits.author_context == AuthorContextPolicy::Unverifiable {
        findings.push(IsolationFinding::UnverifiableIsolation {
            reviewer: reviewer.reviewer,
            limit: "author_context_unverifiable".to_owned(),
        });
    }
    if let IsolationAttestation::Unverifiable { limit } = &reviewer.limits.attestation {
        findings.push(IsolationFinding::UnverifiableIsolation {
            reviewer: reviewer.reviewer,
            limit: limit.clone(),
        });
    }
    for injection in &reviewer.limits.ambient_injections {
        if injection.kind == AmbientInjectionKind::Unclassified {
            findings.push(IsolationFinding::UnverifiableIsolation {
                reviewer: reviewer.reviewer,
                limit: injection.label.clone(),
            });
        }
    }
    findings
}

fn disposition_for(findings: Vec<IsolationFinding>) -> ProposalRoundDisposition {
    if findings.is_empty() {
        return ProposalRoundDisposition::Independent {};
    }
    let concrete = findings
        .iter()
        .any(|finding| !matches!(finding, IsolationFinding::UnverifiableIsolation { .. }));
    if concrete {
        ProposalRoundDisposition::Blocked { findings }
    } else {
        ProposalRoundDisposition::Reroute { findings }
    }
}

fn bind_brief(
    decision_id: DecisionId,
    question: &str,
    criteria: &[SharedCriterion],
) -> SharedBrief {
    let canon = BriefCanon {
        criteria: criteria
            .iter()
            .map(|criterion| BriefCriterionCanon {
                id: criterion.id.to_string(),
                statement: criterion.statement.clone(),
            })
            .collect(),
        decision_id: decision_id.to_string(),
        question: question.to_owned(),
    };
    SharedBrief {
        schema_version: SchemaVersion::V1,
        decision_id,
        version: hash_brief(&canon),
        question: question.to_owned(),
        criteria: criteria.to_vec(),
    }
}

fn bind_allowlist(sources: &[AllowlistedSource]) -> VersionedAllowlist {
    let canon = AllowlistCanon {
        sources: sources
            .iter()
            .map(|source| AllowlistSourceCanon {
                digest_hex: source.digest.map(|digest| hex_encode(&digest.0)),
                locator: source.locator.clone(),
                revision: source.revision.clone(),
            })
            .collect(),
    };
    VersionedAllowlist {
        schema_version: SchemaVersion::V1,
        version: hash_allowlist(&canon),
        sources: sources.to_vec(),
    }
}

fn source_authorized(
    allowlist: &[AllowlistedSource],
    locator: &str,
    revision: Option<&str>,
    digest: Option<&Sha256Digest>,
) -> bool {
    allowlist.iter().any(|entry| {
        if entry.locator != locator {
            return false;
        }
        match (&entry.revision, revision) {
            (Some(pinned), Some(given)) if pinned == given => {}
            (Some(_), _) => return false,
            (None, _) => {}
        }
        match (&entry.digest, digest) {
            (Some(pinned), Some(given)) if pinned == given => true,
            (Some(_), _) => false,
            (None, _) => true,
        }
    })
}

fn source_key(source: &AllowlistedSource) -> (String, Option<String>, Option<[u8; 32]>) {
    (
        source.locator.clone(),
        source.revision.clone(),
        source.digest.map(|digest| digest.0),
    )
}

/// `None` stays unset. A blank string is an error.
fn trim_optional(value: Option<&str>) -> Result<Option<String>, ()> {
    match value {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Err(())
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
    }
}

fn bounded_total(total: u64, add: u64, max: u64) -> Result<u64, ()> {
    let next = total.checked_add(add).ok_or(())?;
    if next > max { Err(()) } else { Ok(next) }
}

fn saturating_report(total: u64, add: u64) -> u64 {
    total.saturating_add(add)
}
