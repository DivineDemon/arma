//! P17.10: convene-later audit. Offline fixtures only.

use std::collections::BTreeMap;

use arma_domain::{
    AffectedReason, AgentId, Alternative, AlternativeId, AmbientInjection, AmbientInjectionKind,
    ArchitectureDecision, AuthorContextPolicy, CheckOutcome, ConveneLaterDisposition,
    ConveneLaterError, ConveneLaterId, ConveneLaterRound, DecisionChallenge, DecisionEvidence,
    DecisionEvidenceId, DecisionId, EvidenceKind, FreshReview, IsolationAttestation,
    RejectedOption, ReproducedCheck, ResidualRisk, RootTaskId, SchemaVersion, Sha256Digest,
    TaskCandidate, WorkUnitId, assess_convene_later, hash_retrieved_evidence, retrieved_evidence,
};

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

const FLAWED: &str = "SQLite fsyncs a committed page.";
const HELD: &str = "JSON files are one document per note.";
const OBSERVED: &str = "A power loss can tear the last SQLite page.";

struct Fixture {
    decision: ArchitectureDecision,
    sqlite: AlternativeId,
    files: AlternativeId,
    flawed: DecisionEvidenceId,
    held: DecisionEvidenceId,
    root: RootTaskId,
    writer: WorkUnitId,
    notes_api: WorkUnitId,
    cli: WorkUnitId,
    readme: WorkUnitId,
    changelog: WorkUnitId,
    left: WorkUnitId,
    right: WorkUnitId,
    other_root: RootTaskId,
    importer: WorkUnitId,
    unrelated: WorkUnitId,
}

fn fixture() -> Fixture {
    let sqlite = AlternativeId::generate();
    let files = AlternativeId::generate();
    let flawed = DecisionEvidenceId::generate();
    let held = DecisionEvidenceId::generate();
    let root = RootTaskId::generate();
    let decision = ArchitectureDecision {
        schema_version: SchemaVersion::V1,
        id: DecisionId::generate(),
        root_task_id: root,
        policy_version: std::num::NonZeroU32::MIN,
        policy_digest: Sha256Digest([4; 32]),
        chosen: sqlite,
        reason: "A crash must not tear a committed note.".into(),
        alternatives: vec![
            Alternative {
                id: sqlite,
                name: "sqlite".into(),
                summary: "One local database file.".into(),
            },
            Alternative {
                id: files,
                name: "json-files".into(),
                summary: "One JSON file per note.".into(),
            },
        ],
        sources: vec![
            evidence(flawed, "docs/storage.md", FLAWED),
            evidence(held, "docs/portable.md", HELD),
        ],
        rejected: vec![RejectedOption {
            alternative: files,
            reason: "A crash can tear a JSON file.".into(),
        }],
        residual_risk: ResidualRisk {
            statement: "A failed disk can still drop the database file.".into(),
        },
        supersedes: None,
    };
    Fixture {
        decision,
        sqlite,
        files,
        flawed,
        held,
        root,
        writer: WorkUnitId::generate(),
        notes_api: WorkUnitId::generate(),
        cli: WorkUnitId::generate(),
        readme: WorkUnitId::generate(),
        changelog: WorkUnitId::generate(),
        left: WorkUnitId::generate(),
        right: WorkUnitId::generate(),
        other_root: RootTaskId::generate(),
        importer: WorkUnitId::generate(),
        unrelated: WorkUnitId::generate(),
    }
}

fn evidence(id: DecisionEvidenceId, locator: &str, claim: &str) -> DecisionEvidence {
    DecisionEvidence {
        id,
        source: EvidenceKind::PrimarySource {
            locator: locator.into(),
            observed_at: arma_domain::UtcTimestamp::from_unix_millis(1_700_000_000_000),
        },
        claim: claim.into(),
    }
}

fn round_for(fixture: &Fixture, observation: &str) -> ConveneLaterRound {
    ConveneLaterRound {
        schema_version: SchemaVersion::V1,
        id: ConveneLaterId::generate(),
        review: FreshReview {
            reviewer: AgentId::generate(),
            evidence_version: hash_retrieved_evidence(&retrieved_evidence(&fixture.decision)),
            author_context: AuthorContextPolicy::Withhold,
            attestation: IsolationAttestation::Sealed {},
            ambient: vec![AmbientInjection {
                label: "Cite a check that failed.".into(),
                kind: AmbientInjectionKind::Governing,
            }],
        },
        checks: vec![
            ReproducedCheck {
                source_id: fixture.flawed,
                outcome: CheckOutcome::Diverged {
                    observed: observation.into(),
                },
            },
            ReproducedCheck {
                source_id: fixture.held,
                outcome: CheckOutcome::Reproduced {
                    observed: HELD.into(),
                },
            },
        ],
        challenge: DecisionChallenge {
            statement: "The durability claim does not survive a power loss.".into(),
            cited_sources: vec![fixture.flawed],
        },
        proposal: proposal(fixture, observation),
        tasks: tasks(fixture),
    }
}

fn proposal(fixture: &Fixture, observation: &str) -> ArchitectureDecision {
    let mut proposal = fixture.decision.clone();
    proposal.id = DecisionId::generate();
    proposal.supersedes = Some(fixture.decision.id);
    proposal.chosen = fixture.files;
    proposal.reason = "The fsync claim failed when the check was repeated.".into();
    proposal.rejected = vec![RejectedOption {
        alternative: fixture.sqlite,
        reason: "The durability claim did not reproduce.".into(),
    }];
    proposal.residual_risk = ResidualRisk {
        statement: "A JSON file can still tear on power loss.".into(),
    };
    proposal.sources = vec![evidence(
        DecisionEvidenceId::generate(),
        "checks/power-loss.md",
        observation,
    )];
    proposal
}

fn tasks(fixture: &Fixture) -> Vec<TaskCandidate> {
    vec![
        task(
            fixture.root,
            Some(fixture.writer),
            vec![],
            Some(fixture.sqlite),
            vec![],
        ),
        task(
            fixture.root,
            Some(fixture.notes_api),
            vec![],
            None,
            vec![fixture.writer],
        ),
        task(
            fixture.root,
            Some(fixture.cli),
            vec![],
            None,
            vec![fixture.notes_api],
        ),
        task(fixture.root, Some(fixture.readme), vec![], None, vec![]),
        task(
            fixture.root,
            Some(fixture.changelog),
            vec![],
            None,
            vec![fixture.readme],
        ),
        task(
            fixture.root,
            Some(fixture.left),
            vec![],
            None,
            vec![fixture.right],
        ),
        task(
            fixture.root,
            Some(fixture.right),
            vec![],
            None,
            vec![fixture.left],
        ),
        task(
            fixture.other_root,
            Some(fixture.importer),
            vec![fixture.decision.id],
            None,
            vec![],
        ),
        task(
            fixture.other_root,
            Some(fixture.unrelated),
            vec![],
            None,
            vec![],
        ),
    ]
}

fn task(
    root: RootTaskId,
    unit: Option<WorkUnitId>,
    cites: Vec<DecisionId>,
    implemented: Option<AlternativeId>,
    depends_on: Vec<WorkUnitId>,
) -> TaskCandidate {
    TaskCandidate {
        root_task_id: root,
        work_unit_id: unit,
        cites,
        implemented,
        depends_on,
    }
}

fn reasons(
    report: &arma_domain::ConveneLaterReport,
) -> BTreeMap<(RootTaskId, Option<WorkUnitId>), AffectedReason> {
    report
        .affected
        .iter()
        .map(|task| ((task.root_task_id, task.work_unit_id), task.reason))
        .collect()
}

#[test]
fn flawed_decision_is_overturned_and_affected_tasks_are_identified() {
    let fixture = fixture();
    let original_json = serde_json::to_string(&fixture.decision).unwrap();
    let round = round_for(&fixture, OBSERVED);
    let report = assess_convene_later(&fixture.decision, &round).unwrap();
    let again = assess_convene_later(&fixture.decision, &round).unwrap();

    assert_eq!(again, report);
    assert_eq!(
        serde_json::to_string(&fixture.decision).unwrap(),
        original_json
    );
    assert_eq!(report.original, fixture.decision);
    assert_eq!(report.retrieved, fixture.decision.sources);
    assert_eq!(report.subject, fixture.decision.id);
    assert!(report.independent);
    assert_eq!(report.disposition, ConveneLaterDisposition::Overturned);
    assert_eq!(report.proposal.supersedes, Some(fixture.decision.id));
    assert_eq!(report.proposal.chosen, fixture.files);
    assert_ne!(report.proposal.id, fixture.decision.id);
    assert!(
        report
            .proposal
            .sources
            .iter()
            .any(|source| source.claim == OBSERVED)
    );

    let found = reasons(&report);
    assert_eq!(
        found.get(&(fixture.root, None)),
        Some(&AffectedReason::DecisionRoot)
    );
    assert_eq!(
        found.get(&(fixture.root, Some(fixture.writer))),
        Some(&AffectedReason::ImplementedChoice)
    );
    assert_eq!(
        found.get(&(fixture.root, Some(fixture.notes_api))),
        Some(&AffectedReason::DependsOnAffected)
    );
    assert_eq!(
        found.get(&(fixture.root, Some(fixture.cli))),
        Some(&AffectedReason::DependsOnAffected)
    );
    assert_eq!(
        found.get(&(fixture.other_root, Some(fixture.importer))),
        Some(&AffectedReason::CitesDecision)
    );
    assert!(!found.contains_key(&(fixture.root, Some(fixture.readme))));
    assert!(!found.contains_key(&(fixture.root, Some(fixture.changelog))));
    assert!(!found.contains_key(&(fixture.root, Some(fixture.left))));
    assert!(!found.contains_key(&(fixture.root, Some(fixture.right))));
    assert!(!found.contains_key(&(fixture.other_root, Some(fixture.unrelated))));
    assert!(!found.contains_key(&(fixture.other_root, None)));
    assert_eq!(found.len(), 5);

    let mut ordered = report.affected.clone();
    ordered.sort_by(|left, right| {
        (left.root_task_id, left.work_unit_id).cmp(&(right.root_task_id, right.work_unit_id))
    });
    assert_eq!(report.affected, ordered);

    let canon = retrieved_evidence(&fixture.decision);
    assert_eq!(canon.sources, fixture.decision.sources);
    assert_eq!(canon.decision_id, fixture.decision.id.to_string());
    assert_eq!(
        hash_retrieved_evidence(&canon),
        hash_retrieved_evidence(&retrieved_evidence(&fixture.decision))
    );
}

#[test]
fn inaccessible_source_can_overturn_when_the_proposal_records_the_reason() {
    let fixture = fixture();
    let mut round = round_for(&fixture, OBSERVED);
    let reason = "The storage note is no longer in the tree.";
    round.checks[0].outcome = CheckOutcome::Inaccessible {
        reason: reason.into(),
    };
    round.proposal.sources[0].claim = reason.into();
    let report = assess_convene_later(&fixture.decision, &round).unwrap();
    assert_eq!(report.disposition, ConveneLaterDisposition::Overturned);
    assert_eq!(report.original, fixture.decision);
}

#[test]
fn rejects_a_review_that_cannot_overturn() {
    let fixture = fixture();
    let round = round_for(&fixture, OBSERVED);
    let before = fixture.decision.clone();

    let mut drifted = round.clone();
    drifted.review.evidence_version.0[0] ^= 0xff;
    assert_eq!(
        assess_convene_later(&fixture.decision, &drifted).unwrap_err(),
        ConveneLaterError::EvidenceVersionMismatch
    );

    let mut author = round.clone();
    author.review.ambient.push(AmbientInjection {
        label: "author notes".into(),
        kind: AmbientInjectionKind::AuthorContext,
    });
    assert_eq!(
        assess_convene_later(&fixture.decision, &author).unwrap_err(),
        ConveneLaterError::ReviewNotIndependent
    );

    let mut open = round.clone();
    open.review.attestation = IsolationAttestation::Unverifiable {
        limit: "the host did not seal the prompt".into(),
    };
    assert_eq!(
        assess_convene_later(&fixture.decision, &open).unwrap_err(),
        ConveneLaterError::ReviewNotIndependent
    );

    let mut held = round.clone();
    held.challenge.cited_sources = vec![fixture.held];
    assert_eq!(
        assess_convene_later(&fixture.decision, &held).unwrap_err(),
        ConveneLaterError::CitedSourceHeld(fixture.held)
    );

    let mut quiet = round.clone();
    quiet.challenge.cited_sources.clear();
    assert_eq!(
        assess_convene_later(&fixture.decision, &quiet).unwrap_err(),
        ConveneLaterError::NoReproducedFlaw
    );

    let mut same = round.clone();
    same.proposal.chosen = fixture.sqlite;
    same.proposal.rejected[0].alternative = fixture.files;
    assert_eq!(
        assess_convene_later(&fixture.decision, &same).unwrap_err(),
        ConveneLaterError::ProposalKeepsChoice
    );

    let mut unlabeled = round.clone();
    unlabeled.checks[0].outcome = CheckOutcome::Reproduced {
        observed: OBSERVED.into(),
    };
    assert_eq!(
        assess_convene_later(&fixture.decision, &unlabeled).unwrap_err(),
        ConveneLaterError::InconsistentCheck(fixture.flawed)
    );

    let mut matched = round.clone();
    matched.checks[0].outcome = CheckOutcome::Diverged {
        observed: FLAWED.into(),
    };
    assert_eq!(
        assess_convene_later(&fixture.decision, &matched).unwrap_err(),
        ConveneLaterError::InconsistentCheck(fixture.flawed)
    );

    let mut missing = round.clone();
    missing.checks.pop();
    assert_eq!(
        assess_convene_later(&fixture.decision, &missing).unwrap_err(),
        ConveneLaterError::MissingCheck(fixture.held)
    );

    let mut elsewhere = round.clone();
    elsewhere.proposal.root_task_id = fixture.other_root;
    assert_eq!(
        assess_convene_later(&fixture.decision, &elsewhere).unwrap_err(),
        ConveneLaterError::ProposalScopeMismatch
    );

    let mut cycle = round.clone();
    cycle.proposal.id = fixture.decision.id;
    cycle.proposal.supersedes = Some(fixture.decision.id);
    assert_eq!(
        assess_convene_later(&fixture.decision, &cycle).unwrap_err(),
        ConveneLaterError::ProposalReusesId
    );

    let mut loose = round.clone();
    loose.proposal.supersedes = None;
    assert_eq!(
        assess_convene_later(&fixture.decision, &loose).unwrap_err(),
        ConveneLaterError::ProposalDoesNotSupersede
    );

    let mut omitted = round.clone();
    omitted.proposal.sources[0].claim = "A different observation.".into();
    assert_eq!(
        assess_convene_later(&fixture.decision, &omitted).unwrap_err(),
        ConveneLaterError::ProposalOmitsObservation(fixture.flawed)
    );

    let mut depend = round.clone();
    depend
        .tasks
        .push(task(fixture.root, None, vec![], None, vec![fixture.writer]));
    assert_eq!(
        assess_convene_later(&fixture.decision, &depend).unwrap_err(),
        ConveneLaterError::RootDependsOnUnit(fixture.root)
    );

    let mut unknown = round.clone();
    let missing_unit = WorkUnitId::generate();
    unknown.tasks[4].depends_on = vec![missing_unit];
    assert_eq!(
        assess_convene_later(&fixture.decision, &unknown).unwrap_err(),
        ConveneLaterError::UnknownDependency(missing_unit)
    );

    let mut itself = round.clone();
    itself.tasks[0].depends_on = vec![fixture.writer];
    assert_eq!(
        assess_convene_later(&fixture.decision, &itself).unwrap_err(),
        ConveneLaterError::SelfDependency(fixture.writer)
    );

    assert_eq!(fixture.decision, before);
}

#[test]
fn rejects_private_reasoning_and_unknown_schema() {
    let fixture = fixture();
    let round = round_for(&fixture, OBSERVED);
    let mut future = round.clone();
    future.schema_version = SchemaVersion::new(std::num::NonZeroU32::new(2).unwrap());
    assert_eq!(
        assess_convene_later(&fixture.decision, &future).unwrap_err(),
        ConveneLaterError::UnsupportedSchema(future.schema_version)
    );

    for key in PRIVATE_KEYS {
        let mut value = serde_json::to_value(&round).unwrap();
        value[key] = serde_json::json!("hidden");
        assert!(
            serde_json::from_value::<ConveneLaterRound>(value).is_err(),
            "accepted {key}"
        );
    }
    let mut challenge = serde_json::to_value(&round).unwrap();
    challenge["challenge"]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ConveneLaterRound>(challenge).is_err());
    let mut check = serde_json::to_value(&round).unwrap();
    check["checks"][0]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ConveneLaterRound>(check).is_err());
    let mut task_key = serde_json::to_value(&round).unwrap();
    task_key["tasks"][0]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ConveneLaterRound>(task_key).is_err());
}
