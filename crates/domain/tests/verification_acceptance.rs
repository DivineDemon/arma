//! P18.04: acceptance criterion evaluator, verify skill, and manual outcome.

use std::num::NonZeroU32;

use arma_domain::*;
use serde::Serialize;
use serde_json::json;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

const REVISION: &str = "rev";

fn unsat(reason: UnsatisfiedReason) -> CriterionStatus {
    CriterionStatus::Unsatisfied { reason }
}

fn manual(reason: InaccessibilityReason) -> CriterionStatus {
    CriterionStatus::ManualRequired { reason }
}

fn assertion(id: &str, op: AssertionOp, expected: &str) -> MachineAssertion {
    MachineAssertion {
        id: id.into(),
        op,
        expected: expected.into(),
    }
}

fn quartet() -> Vec<MachineAssertion> {
    vec![
        assertion("exact", AssertionOp::Exact, "saved"),
        assertion("contains", AssertionOp::Contains, "note"),
        assertion("excludes", AssertionOp::Excludes, "error"),
        assertion("exit", AssertionOp::ExitZero, "0"),
    ]
}

fn spec(id: AcceptanceCriterionId, statement: &str, channel: CriterionChannel) -> CriterionSpec {
    CriterionSpec {
        criterion_id: id,
        statement: statement.into(),
        channel,
    }
}

fn machine_of(assertions: Vec<MachineAssertion>) -> CriterionChannel {
    CriterionChannel::Machine { assertions }
}

fn application_of(
    feature: &str,
    surface: BehaviorSurface,
    assertions: Vec<MachineAssertion>,
) -> CriterionChannel {
    CriterionChannel::Application {
        feature_id: feature.into(),
        surface,
        assertions,
    }
}

fn inaccessible(reason: InaccessibilityReason) -> CriterionChannel {
    CriterionChannel::Inaccessible { reason }
}

fn all_sections() -> Vec<VerifySection> {
    vec![
        VerifySection::Launch,
        VerifySection::Doctor,
        VerifySection::Drive,
        VerifySection::Evidence,
        VerifySection::Cleanup,
        VerifySection::Helpers,
    ]
}

fn pinned(id: &str, surface: BehaviorSurface) -> PinnedFeature {
    PinnedFeature {
        id: id.into(),
        surface,
    }
}

fn skill(
    promoted: bool,
    sections: Vec<VerifySection>,
    features: Vec<PinnedFeature>,
) -> VerifySkillPin {
    VerifySkillPin {
        name: "verify-notes".into(),
        promoted,
        sections,
        features,
        digest: content_sha256(b"verify-notes"),
    }
}

fn notes_skill(features: Vec<PinnedFeature>) -> VerifySkillPin {
    skill(true, all_sections(), features)
}

fn request(
    skill_pin: Option<VerifySkillPin>,
    criteria: Vec<CriterionSpec>,
) -> AcceptanceEvaluationRequest {
    AcceptanceEvaluationRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: REVISION.into(),
        skill: skill_pin,
        criteria,
    }
}

fn submission(
    sample: &AcceptanceEvaluationRequest,
    proofs: Vec<CriterionProof>,
) -> AcceptanceProof {
    AcceptanceProof {
        schema_version: SchemaVersion::V1,
        root_task_id: sample.root_task_id,
        revision: sample.revision.clone(),
        proofs,
    }
}

fn judge(
    sample: &AcceptanceEvaluationRequest,
    proofs: Vec<CriterionProof>,
) -> AcceptanceEvaluationReport {
    judge_acceptance(sample, &submission(sample, proofs)).unwrap()
}

fn proved(id: AcceptanceCriterionId, body: ProofBody) -> CriterionProof {
    CriterionProof {
        criterion_id: id,
        body,
    }
}

fn observe(
    criterion: AcceptanceCriterionId,
    item: &MachineAssertion,
    observed: &str,
    exit_code: Option<i32>,
) -> AssertionResult {
    let evidence = bind_assertion_evidence(&AssertionBind {
        revision: REVISION.into(),
        criterion_id: criterion,
        assertion_id: item.id.clone(),
        op: item.op,
        expected: item.expected.clone(),
        observed: observed.into(),
        exit_code,
    })
    .unwrap();
    AssertionResult {
        assertion_id: item.id.clone(),
        observed: observed.into(),
        exit_code,
        observed_revision: REVISION.into(),
        claimed_observed_sha256: content_sha256(observed.as_bytes()),
        evidence,
    }
}

fn passing_rows(
    criterion: AcceptanceCriterionId,
    assertions: &[MachineAssertion],
) -> Vec<AssertionResult> {
    let observed = [
        ("saved", None),
        ("note created", None),
        ("note created", None),
        ("finished", Some(0)),
    ];
    assertions
        .iter()
        .zip(observed)
        .map(|(item, (text, exit_code))| observe(criterion, item, text, exit_code))
        .collect()
}

fn drive_phase(phase: VerifyPhase, exit_code: i32, passed: bool) -> DrivePhase {
    DrivePhase {
        phase,
        exit_code,
        passed,
    }
}

fn passing_phases() -> Vec<DrivePhase> {
    [
        VerifyPhase::Launch,
        VerifyPhase::Doctor,
        VerifyPhase::Drive,
        VerifyPhase::Evidence,
        VerifyPhase::Cleanup,
    ]
    .into_iter()
    .map(|phase| drive_phase(phase, 0, true))
    .collect()
}

fn proof_text(feature: &str) -> String {
    format!("{feature} PASS\n")
}

fn skill_drive(
    criterion: AcceptanceCriterionId,
    digest: Sha256Digest,
    feature: &str,
    phases: Vec<DrivePhase>,
    bytes: &str,
    survived: bool,
) -> SkillDrive {
    let path = format!("evidence/{feature}/proof.txt");
    let evidence = bind_skill_drive(&DriveBind {
        revision: REVISION.into(),
        criterion_id: criterion,
        skill_digest: digest,
        feature_id: feature.into(),
        phases: phases.clone(),
        evidence_path: path.clone(),
        evidence_bytes: bytes.into(),
        evidence_survived_cleanup: survived,
    })
    .unwrap();
    SkillDrive {
        skill_digest: digest,
        feature_id: feature.into(),
        observed_revision: REVISION.into(),
        phases,
        evidence_path: path,
        evidence_bytes: bytes.into(),
        claimed_evidence_sha256: content_sha256(bytes.as_bytes()),
        evidence_survived_cleanup: survived,
        evidence,
    }
}

fn passing_drive(
    criterion: AcceptanceCriterionId,
    pin: &VerifySkillPin,
    feature: &str,
) -> SkillDrive {
    skill_drive(
        criterion,
        pin.digest,
        feature,
        passing_phases(),
        &proof_text(feature),
        true,
    )
}

fn bare_drive(phases: Vec<DrivePhase>) -> SkillDrive {
    SkillDrive {
        skill_digest: content_sha256(b"x"),
        feature_id: "create-note".into(),
        observed_revision: REVISION.into(),
        phases,
        evidence_path: "evidence/create-note/proof.txt".into(),
        evidence_bytes: "create-note PASS\n".into(),
        claimed_evidence_sha256: content_sha256(b""),
        evidence_survived_cleanup: true,
        evidence: content_sha256(b""),
    }
}

fn status(report: &AcceptanceEvaluationReport, id: AcceptanceCriterionId) -> CriterionStatus {
    report
        .criteria
        .iter()
        .find(|row| row.criterion_id == id)
        .unwrap()
        .status
}

fn flip(digest: &mut Sha256Digest) {
    digest.0[0] ^= 0xff;
}

fn wire(value: &impl Serialize) -> String {
    serde_json::to_string(value).unwrap()
}

#[test]
fn missing_proof_is_unsatisfied_and_never_passed() {
    let id = AcceptanceCriterionId::generate();
    let sample = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(quartet()),
        )],
    );
    let note = "I looked and it seemed fine";
    let bodies = [
        None,
        Some(ProofBody::ModelClaim {}),
        Some(ProofBody::UncheckedPass {}),
        Some(ProofBody::ManualNote { note: note.into() }),
    ];
    let reasons = [
        UnsatisfiedReason::MissingProof,
        UnsatisfiedReason::ModelClaim,
        UnsatisfiedReason::UncheckedPass,
        UnsatisfiedReason::ManualNote,
    ];
    for (body, reason) in bodies.into_iter().zip(reasons) {
        let proofs = body.into_iter().map(|body| proved(id, body)).collect();
        let report = judge(&sample, proofs);
        assert_eq!(status(&report, id), unsat(reason));
        assert!(!status(&report, id).is_satisfied());
        assert_eq!(report.completion, AcceptanceCompletion::Blocked);
        assert!(!report.completion.is_accepted());
        assert!(!wire(&report).contains(note));
    }
}

#[test]
fn machine_assertions_pass_only_when_every_observation_matches() {
    let id = AcceptanceCriterionId::generate();
    let assertions = quartet();
    let sample = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(assertions.clone()),
        )],
    );
    let rows = passing_rows(id, &assertions);
    let report = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Machine {
                results: rows.clone(),
            },
        )],
    );
    assert_eq!(status(&report, id), CriterionStatus::Satisfied {});
    assert!(report.completion.is_accepted());

    let mut spaced = sample.clone();
    spaced.revision = " rev ".into();
    let mut submitted = submission(
        &spaced,
        vec![proved(id, ProofBody::Machine { results: rows })],
    );
    submitted.revision = "rev".into();
    assert_eq!(judge_acceptance(&spaced, &submitted).unwrap(), report);

    let mismatches = [
        (0, "saved\n", None),
        (1, "absent", None),
        (2, "error: boom", None),
        (3, "finished", Some(1)),
    ];
    for (index, text, exit_code) in mismatches {
        let mut results = passing_rows(id, &assertions);
        results[index] = observe(id, &assertions[index], text, exit_code);
        let failed = judge(&sample, vec![proved(id, ProofBody::Machine { results })]);
        assert_eq!(
            status(&failed, id),
            unsat(UnsatisfiedReason::AssertionMismatch)
        );
        assert!(!failed.completion.is_accepted());
    }

    let mut dropped = passing_rows(id, &assertions);
    dropped.pop();
    let missing = judge(
        &sample,
        vec![proved(id, ProofBody::Machine { results: dropped })],
    );
    assert_eq!(
        status(&missing, id),
        unsat(UnsatisfiedReason::AssertionMissing)
    );

    let empty = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Machine {
                results: Vec::new(),
            },
        )],
    );
    assert_eq!(
        status(&empty, id),
        unsat(UnsatisfiedReason::AssertionMissing)
    );
}

#[test]
fn application_behavior_passes_only_through_the_project_verify_skill() {
    let id = AcceptanceCriterionId::generate();
    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let sample = request(
        Some(pin.clone()),
        vec![spec(
            id,
            "Creating a note shows it in the list.",
            application_of("create-note", BehaviorSurface::Cli, Vec::new()),
        )],
    );
    let drive = passing_drive(id, &pin, "create-note");
    let report = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(drive),
            },
        )],
    );
    assert_eq!(status(&report, id), CriterionStatus::Satisfied {});
    assert!(report.completion.is_accepted());
    let pinned_report = report.skill.as_ref().unwrap();
    assert_eq!(pinned_report.name, "verify-notes");
    assert!(pinned_report.usable());
    assert_eq!(
        pinned_report.features,
        vec![pinned("create-note", BehaviorSurface::Cli)]
    );
    assert!(!wire(&report).contains("PASS"));

    let missing = judge(&sample, Vec::new());
    assert_eq!(status(&missing, id), unsat(UnsatisfiedReason::MissingProof));

    let claimed = judge(&sample, vec![proved(id, ProofBody::ModelClaim {})]);
    assert_eq!(status(&claimed, id), unsat(UnsatisfiedReason::ModelClaim));

    let unit = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Machine {
                results: Vec::new(),
            },
        )],
    );
    assert_eq!(
        status(&unit, id),
        unsat(UnsatisfiedReason::BehaviorNotChecked)
    );

    let other = passing_drive(id, &pin, "list-note");
    let wrong = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(other),
            },
        )],
    );
    assert_eq!(status(&wrong, id), unsat(UnsatisfiedReason::WrongFeature));

    let unpinned = request(
        None,
        vec![spec(
            id,
            "Creating a note shows it in the list.",
            application_of("create-note", BehaviorSurface::Cli, Vec::new()),
        )],
    );
    let no_skill = judge(
        &unpinned,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(passing_drive(id, &pin, "create-note")),
            },
        )],
    );
    assert_eq!(
        status(&no_skill, id),
        unsat(UnsatisfiedReason::SkillUnavailable)
    );
    assert!(no_skill.skill.is_none());
}

#[test]
fn assertions_and_a_skill_drive_do_not_replace_each_other() {
    let id = AcceptanceCriterionId::generate();
    let item = assertion("exact", AssertionOp::Exact, "saved");
    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let sample = request(
        Some(pin.clone()),
        vec![spec(
            id,
            "Creating a note stores the text saved.",
            application_of("create-note", BehaviorSurface::Cli, vec![item.clone()]),
        )],
    );
    let good = observe(id, &item, "saved", None);
    let bad = observe(id, &item, "missing", None);
    let drive = passing_drive(id, &pin, "create-note");

    let only_assertion = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![good.clone()],
            },
        )],
    );
    assert_eq!(
        status(&only_assertion, id),
        unsat(UnsatisfiedReason::BehaviorNotChecked)
    );

    let only_behavior = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Application {
                results: vec![bad],
                drive: Box::new(drive.clone()),
            },
        )],
    );
    assert_eq!(
        status(&only_behavior, id),
        unsat(UnsatisfiedReason::AssertionMismatch)
    );

    let both = judge(
        &sample,
        vec![proved(
            id,
            ProofBody::Application {
                results: vec![good.clone()],
                drive: Box::new(drive.clone()),
            },
        )],
    );
    assert_eq!(status(&both, id), CriterionStatus::Satisfied {});
    assert!(both.completion.is_accepted());

    let machine_only = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    let drive_instead = judge(
        &machine_only,
        vec![proved(
            id,
            ProofBody::Application {
                results: vec![good],
                drive: Box::new(drive),
            },
        )],
    );
    assert_eq!(
        status(&drive_instead, id),
        unsat(UnsatisfiedReason::WrongProof)
    );
    assert!(!drive_instead.completion.is_accepted());
}

#[test]
fn inaccessible_criteria_are_manual_required_and_not_passed() {
    let id = AcceptanceCriterionId::generate();
    let sample = request(
        None,
        vec![spec(
            id,
            "The layout feels finished.",
            inaccessible(InaccessibilityReason::HumanJudgment),
        )],
    );
    let note = "I looked and it seemed fine";
    let bodies = [
        None,
        Some(ProofBody::ModelClaim {}),
        Some(ProofBody::UncheckedPass {}),
        Some(ProofBody::ManualNote { note: note.into() }),
        Some(ProofBody::Machine {
            results: Vec::new(),
        }),
    ];
    for body in bodies {
        let proofs = body.into_iter().map(|body| proved(id, body)).collect();
        let report = judge(&sample, proofs);
        assert_eq!(
            status(&report, id),
            manual(InaccessibilityReason::HumanJudgment)
        );
        assert!(!status(&report, id).is_satisfied());
        assert_eq!(report.completion, AcceptanceCompletion::ManualRequired);
        assert!(!report.completion.is_accepted());
        assert!(!wire(&report).contains(note));
    }

    let outside = request(
        None,
        vec![spec(
            id,
            "The layout feels finished.",
            inaccessible(InaccessibilityReason::OutsideProcess),
        )],
    );
    let report = judge(&outside, Vec::new());
    assert_eq!(
        status(&report, id),
        manual(InaccessibilityReason::OutsideProcess)
    );
    assert!(!report.completion.is_accepted());
}

#[test]
fn a_measured_or_covered_outcome_cannot_be_marked_inaccessible() {
    let id = AcceptanceCriterionId::generate();
    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let rejected = [
        "The note reads \"saved\".",
        "Finish under 200 ms.",
        "Please run create-note later.",
    ];
    for statement in rejected {
        let sample = request(
            Some(pin.clone()),
            vec![spec(
                id,
                statement,
                inaccessible(InaccessibilityReason::HumanJudgment),
            )],
        );
        assert_eq!(
            judge_acceptance(&sample, &submission(&sample, Vec::new())).unwrap_err(),
            AcceptanceError::FalselyInaccessible(id)
        );
    }

    let external = request(
        Some(pin.clone()),
        vec![spec(
            id,
            "A person checks the paper receipt.",
            application_of("create-note", BehaviorSurface::External, Vec::new()),
        )],
    );
    assert_eq!(
        judge_acceptance(&external, &submission(&external, Vec::new())).unwrap_err(),
        AcceptanceError::FalselyInaccessible(id)
    );

    let adjacent = [
        "create-notes feels finished",
        "pre-create-note feels finished",
    ];
    for statement in adjacent {
        let sample = request(
            Some(pin.clone()),
            vec![spec(
                id,
                statement,
                inaccessible(InaccessibilityReason::HumanJudgment),
            )],
        );
        let report = judge(&sample, Vec::new());
        assert_eq!(
            status(&report, id),
            manual(InaccessibilityReason::HumanJudgment)
        );
        assert!(!report.completion.is_accepted());
    }
}

#[test]
fn external_behavior_stays_manual_when_machine_proof_passes() {
    let id = AcceptanceCriterionId::generate();
    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let bare = request(
        Some(pin.clone()),
        vec![spec(
            id,
            "A person checks the paper receipt.",
            application_of("paper-receipt", BehaviorSurface::External, Vec::new()),
        )],
    );
    let untouched = judge(&bare, Vec::new());
    assert_eq!(
        status(&untouched, id),
        manual(InaccessibilityReason::OutsideProcess)
    );
    assert!(!untouched.completion.is_accepted());

    let driven = judge(
        &bare,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(passing_drive(id, &pin, "create-note")),
            },
        )],
    );
    assert_eq!(
        status(&driven, id),
        manual(InaccessibilityReason::OutsideProcess)
    );
    assert_eq!(driven.completion, AcceptanceCompletion::ManualRequired);

    let item = assertion("ready", AssertionOp::Exact, "ready");
    let measured = request(
        Some(pin),
        vec![spec(
            id,
            "A person checks the paper receipt.",
            application_of(
                "paper-receipt",
                BehaviorSurface::External,
                vec![item.clone()],
            ),
        )],
    );
    let passed = judge(
        &measured,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![observe(id, &item, "ready", None)],
            },
        )],
    );
    assert_eq!(
        status(&passed, id),
        manual(InaccessibilityReason::OutsideProcess)
    );
    assert!(!passed.completion.is_accepted());

    let failed = judge(
        &measured,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![observe(id, &item, "missing", None)],
            },
        )],
    );
    assert_eq!(
        status(&failed, id),
        unsat(UnsatisfiedReason::AssertionMismatch)
    );
    assert_eq!(failed.completion, AcceptanceCompletion::Blocked);

    let claimed = judge(&measured, vec![proved(id, ProofBody::ModelClaim {})]);
    assert_eq!(status(&claimed, id), unsat(UnsatisfiedReason::ModelClaim));

    let absent = judge(&measured, Vec::new());
    assert_eq!(status(&absent, id), unsat(UnsatisfiedReason::MissingProof));
}

#[test]
fn tampered_stale_and_unbound_evidence_do_not_pass() {
    let id = AcceptanceCriterionId::generate();
    let item = assertion("exact", AssertionOp::Exact, "saved");
    let machine_request = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    let honest = observe(id, &item, "saved", None);

    let mut tampered = honest.clone();
    flip(&mut tampered.claimed_observed_sha256);
    let report = judge(
        &machine_request,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![tampered],
            },
        )],
    );
    assert_eq!(status(&report, id), unsat(UnsatisfiedReason::Tampered));

    let mut unbound = honest.clone();
    flip(&mut unbound.evidence);
    let report = judge(
        &machine_request,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![unbound],
            },
        )],
    );
    assert_eq!(
        status(&report, id),
        unsat(UnsatisfiedReason::UnboundEvidence)
    );

    let mut stale = honest.clone();
    stale.observed_revision = "old".into();
    let report = judge(
        &machine_request,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![stale],
            },
        )],
    );
    assert_eq!(status(&report, id), unsat(UnsatisfiedReason::StaleRevision));

    let mut moved = honest.clone();
    moved.evidence = bind_assertion_evidence(&AssertionBind {
        revision: REVISION.into(),
        criterion_id: AcceptanceCriterionId::generate(),
        assertion_id: item.id.clone(),
        op: item.op,
        expected: item.expected.clone(),
        observed: honest.observed.clone(),
        exit_code: honest.exit_code,
    })
    .unwrap();
    let report = judge(
        &machine_request,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![moved],
            },
        )],
    );
    assert_eq!(
        status(&report, id),
        unsat(UnsatisfiedReason::UnboundEvidence)
    );

    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let behavior = request(
        Some(pin.clone()),
        vec![spec(
            id,
            "Creating a note shows it in the list.",
            application_of("create-note", BehaviorSurface::Cli, Vec::new()),
        )],
    );
    let drive = passing_drive(id, &pin, "create-note");

    let mut tampered = drive.clone();
    flip(&mut tampered.claimed_evidence_sha256);
    let report = judge(
        &behavior,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(tampered),
            },
        )],
    );
    assert_eq!(status(&report, id), unsat(UnsatisfiedReason::Tampered));

    let mut unbound = drive.clone();
    flip(&mut unbound.evidence);
    let report = judge(
        &behavior,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(unbound),
            },
        )],
    );
    assert_eq!(
        status(&report, id),
        unsat(UnsatisfiedReason::UnboundEvidence)
    );

    let mut stale = drive.clone();
    stale.observed_revision = "old".into();
    let report = judge(
        &behavior,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(stale),
            },
        )],
    );
    assert_eq!(status(&report, id), unsat(UnsatisfiedReason::StaleRevision));

    let mut moved = drive.clone();
    moved.evidence = bind_skill_drive(&DriveBind {
        revision: REVISION.into(),
        criterion_id: AcceptanceCriterionId::generate(),
        skill_digest: drive.skill_digest,
        feature_id: drive.feature_id.clone(),
        phases: drive.phases.clone(),
        evidence_path: drive.evidence_path.clone(),
        evidence_bytes: drive.evidence_bytes.clone(),
        evidence_survived_cleanup: drive.evidence_survived_cleanup,
    })
    .unwrap();
    let report = judge(
        &behavior,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(moved),
            },
        )],
    );
    assert_eq!(
        status(&report, id),
        unsat(UnsatisfiedReason::UnboundEvidence)
    );
}

#[test]
fn an_unpromoted_or_incomplete_skill_cannot_discharge() {
    let id = AcceptanceCriterionId::generate();
    let feature = pinned("create-note", BehaviorSurface::Cli);
    let channel = application_of("create-note", BehaviorSurface::Cli, Vec::new());
    let statement = "Creating a note shows it in the list.";

    let staged = skill(false, all_sections(), vec![feature.clone()]);
    let staged_request = request(
        Some(staged.clone()),
        vec![spec(id, statement, channel.clone())],
    );
    let staged_report = judge(
        &staged_request,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(passing_drive(id, &staged, "create-note")),
            },
        )],
    );
    assert_eq!(
        status(&staged_report, id),
        unsat(UnsatisfiedReason::SkillUnavailable)
    );
    let staged_pin = staged_report.skill.unwrap();
    assert!(!staged_pin.promoted);
    assert!(staged_pin.sections_complete);
    assert!(!staged_pin.usable());

    let mut sections = all_sections();
    sections.pop();
    let incomplete = skill(true, sections, vec![feature.clone()]);
    let incomplete_request = request(
        Some(incomplete.clone()),
        vec![spec(id, statement, channel.clone())],
    );
    let incomplete_report = judge(
        &incomplete_request,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(passing_drive(id, &incomplete, "create-note")),
            },
        )],
    );
    assert_eq!(
        status(&incomplete_report, id),
        unsat(UnsatisfiedReason::SkillUnavailable)
    );
    let incomplete_pin = incomplete_report.skill.unwrap();
    assert!(incomplete_pin.promoted);
    assert!(!incomplete_pin.sections_complete);

    let web = notes_skill(vec![pinned("create-note", BehaviorSurface::Web)]);
    let web_request = request(
        Some(web.clone()),
        vec![spec(id, statement, channel.clone())],
    );
    let web_report = judge(
        &web_request,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(passing_drive(id, &web, "create-note")),
            },
        )],
    );
    assert_eq!(
        status(&web_report, id),
        unsat(UnsatisfiedReason::FeatureNotCovered)
    );

    let other = notes_skill(vec![pinned("list-note", BehaviorSurface::Cli)]);
    let other_request = request(
        Some(other.clone()),
        vec![spec(id, statement, channel.clone())],
    );
    let other_report = judge(
        &other_request,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(passing_drive(id, &other, "list-note")),
            },
        )],
    );
    assert_eq!(
        status(&other_report, id),
        unsat(UnsatisfiedReason::FeatureNotCovered)
    );

    let pin = notes_skill(vec![feature]);
    let covered = request(Some(pin.clone()), vec![spec(id, statement, channel)]);
    let wrong_skill = skill_drive(
        id,
        content_sha256(b"other-body"),
        "create-note",
        passing_phases(),
        &proof_text("create-note"),
        true,
    );
    let digest_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(wrong_skill),
            },
        )],
    );
    assert_eq!(
        status(&digest_report, id),
        unsat(UnsatisfiedReason::WrongSkill)
    );

    let doctor = {
        let mut phases = passing_phases();
        phases[1] = drive_phase(VerifyPhase::Doctor, 1, true);
        phases
    };
    let incomplete_drive = skill_drive(
        id,
        pin.digest,
        "create-note",
        doctor,
        &proof_text("create-note"),
        true,
    );
    let doctor_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(incomplete_drive),
            },
        )],
    );
    assert_eq!(
        status(&doctor_report, id),
        unsat(UnsatisfiedReason::DriveIncomplete)
    );

    let swapped = vec![
        drive_phase(VerifyPhase::Launch, 0, true),
        drive_phase(VerifyPhase::Drive, 0, true),
        drive_phase(VerifyPhase::Doctor, 0, true),
        drive_phase(VerifyPhase::Evidence, 0, true),
        drive_phase(VerifyPhase::Cleanup, 0, true),
    ];
    let swapped_drive = skill_drive(
        id,
        pin.digest,
        "create-note",
        swapped,
        &proof_text("create-note"),
        true,
    );
    let swapped_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(swapped_drive),
            },
        )],
    );
    assert_eq!(
        status(&swapped_report, id),
        unsat(UnsatisfiedReason::DriveIncomplete)
    );

    let skipped: Vec<_> = passing_phases()
        .into_iter()
        .filter(|phase| phase.phase != VerifyPhase::Evidence)
        .collect();
    let skipped_drive = skill_drive(
        id,
        pin.digest,
        "create-note",
        skipped,
        &proof_text("create-note"),
        true,
    );
    let skipped_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(skipped_drive),
            },
        )],
    );
    assert_eq!(
        status(&skipped_report, id),
        unsat(UnsatisfiedReason::DriveIncomplete)
    );

    let cleaned = skill_drive(
        id,
        pin.digest,
        "create-note",
        passing_phases(),
        &proof_text("create-note"),
        false,
    );
    let cleaned_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(cleaned),
            },
        )],
    );
    assert_eq!(
        status(&cleaned_report, id),
        unsat(UnsatisfiedReason::BehaviorUnobserved)
    );

    let lowercase = skill_drive(
        id,
        pin.digest,
        "create-note",
        passing_phases(),
        "create-note pass\n",
        true,
    );
    let lowercase_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(lowercase),
            },
        )],
    );
    assert_eq!(
        status(&lowercase_report, id),
        unsat(UnsatisfiedReason::BehaviorUnobserved)
    );

    let nameless = skill_drive(
        id,
        pin.digest,
        "create-note",
        passing_phases(),
        "PASS\n",
        true,
    );
    let nameless_report = judge(
        &covered,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(nameless),
            },
        )],
    );
    assert_eq!(
        status(&nameless_report, id),
        unsat(UnsatisfiedReason::BehaviorUnobserved)
    );
}

#[test]
fn one_gap_blocks_acceptance_and_manual_is_not_acceptance() {
    let machine_id = AcceptanceCriterionId::generate();
    let behavior_id = AcceptanceCriterionId::generate();
    let manual_id = AcceptanceCriterionId::generate();
    let item = assertion("exact", AssertionOp::Exact, "saved");
    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let criteria = vec![
        spec(
            machine_id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        ),
        spec(
            behavior_id,
            "Creating a note shows it in the list.",
            application_of("create-note", BehaviorSurface::Cli, Vec::new()),
        ),
        spec(
            manual_id,
            "The layout feels finished.",
            inaccessible(InaccessibilityReason::HumanJudgment),
        ),
    ];
    let sample = request(Some(pin.clone()), criteria);
    let machine_proof = proved(
        machine_id,
        ProofBody::Machine {
            results: vec![observe(machine_id, &item, "saved", None)],
        },
    );
    let behavior_proof = proved(
        behavior_id,
        ProofBody::Application {
            results: Vec::new(),
            drive: Box::new(passing_drive(behavior_id, &pin, "create-note")),
        },
    );

    let blocked = judge(&sample, vec![machine_proof.clone()]);
    assert_eq!(status(&blocked, machine_id), CriterionStatus::Satisfied {});
    assert_eq!(
        status(&blocked, behavior_id),
        unsat(UnsatisfiedReason::MissingProof)
    );
    assert_eq!(
        status(&blocked, manual_id),
        manual(InaccessibilityReason::HumanJudgment)
    );
    assert_eq!(blocked.completion, AcceptanceCompletion::Blocked);
    assert_eq!(
        blocked
            .criteria
            .iter()
            .map(|row| row.criterion_id)
            .collect::<Vec<_>>(),
        vec![machine_id, behavior_id, manual_id]
    );

    let pending = judge(&sample, vec![machine_proof.clone(), behavior_proof]);
    assert!(status(&pending, machine_id).is_satisfied());
    assert!(status(&pending, behavior_id).is_satisfied());
    assert!(!status(&pending, manual_id).is_satisfied());
    assert_eq!(pending.completion, AcceptanceCompletion::ManualRequired);
    assert!(!pending.completion.is_accepted());

    let alone = request(
        None,
        vec![spec(
            machine_id,
            "The saved note text is exact.",
            machine_of(vec![item]),
        )],
    );
    let accepted = judge(&alone, vec![machine_proof]);
    assert!(accepted.completion.is_accepted());
    assert!(
        accepted
            .criteria
            .iter()
            .all(|row| row.status.is_satisfied())
    );
}

#[test]
fn records_reject_private_reasoning_and_round_trip() {
    let id = AcceptanceCriterionId::generate();
    let item = assertion("exact", AssertionOp::Exact, "saved");
    let sample = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    let proofs = vec![proved(
        id,
        ProofBody::Machine {
            results: vec![observe(id, &item, "saved", None)],
        },
    )];
    let submitted = submission(&sample, proofs);
    let report = judge_acceptance(&sample, &submitted).unwrap();
    assert_eq!(judge_acceptance(&sample, &submitted).unwrap(), report);
    let restored: AcceptanceEvaluationReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let request_wire = serde_json::to_value(&sample).unwrap();
    let proof_wire = serde_json::to_value(&submitted).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    let pin = notes_skill(vec![pinned("create-note", BehaviorSurface::Cli)]);
    let pin_wire = serde_json::to_value(&pin).unwrap();
    for key in PRIVATE_KEYS {
        reject::<AcceptanceEvaluationRequest>(&request_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<AcceptanceEvaluationRequest>(&request_wire, |value| {
            value["criteria"][0][key] = json!("hidden");
        });
        reject::<AcceptanceEvaluationRequest>(&request_wire, |value| {
            value["criteria"][0]["channel"][key] = json!("hidden");
        });
        reject::<AcceptanceEvaluationRequest>(&request_wire, |value| {
            value["criteria"][0]["channel"]["assertions"][0][key] = json!("hidden");
        });
        reject::<AcceptanceProof>(&proof_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<AcceptanceProof>(&proof_wire, |value| {
            value["proofs"][0][key] = json!("hidden");
        });
        reject::<AcceptanceProof>(&proof_wire, |value| {
            value["proofs"][0]["body"][key] = json!("hidden");
        });
        reject::<AcceptanceEvaluationReport>(&report_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<AcceptanceEvaluationReport>(&report_wire, |value| {
            value["criteria"][0][key] = json!("hidden");
        });
        reject::<VerifySkillPin>(&pin_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<VerifySkillPin>(&pin_wire, |value| {
            value["features"][0][key] = json!("hidden");
        });
    }
    assert!(serde_json::from_str::<CriterionStatus>(r#"{"kind":"passed"}"#).is_err());
    assert!(serde_json::from_str::<CriterionStatus>(r#"{"kind":"manual"}"#).is_err());
    assert!(serde_json::from_str::<ProofBody>(r#"{"kind":"guess"}"#).is_err());
    assert!(serde_json::from_str::<AssertionOp>(r#""regex""#).is_err());
    assert!(serde_json::from_str::<BehaviorSurface>(r#""tty""#).is_err());
    assert!(serde_json::from_str::<InaccessibilityReason>(r#""skip""#).is_err());

    let mut bad_schema = sample.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_acceptance(&bad_schema, &submitted).unwrap_err(),
        AcceptanceError::UnsupportedSchema(_)
    ));
}

#[test]
fn malformed_requests_and_proofs_are_rejected() {
    let id = AcceptanceCriterionId::generate();
    let item = assertion("exact", AssertionOp::Exact, "saved");
    let sample = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    let submitted = submission(
        &sample,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![observe(id, &item, "saved", None)],
            },
        )],
    );

    let mut bad_schema = submitted.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_acceptance(&sample, &bad_schema).unwrap_err(),
        AcceptanceError::UnsupportedSchema(_)
    ));

    let mut blank = sample.clone();
    blank.revision = "  ".into();
    assert_eq!(
        judge_acceptance(&blank, &submitted).unwrap_err(),
        AcceptanceError::BlankRevision
    );

    let mut blank_proof = submitted.clone();
    blank_proof.revision = "   ".into();
    assert_eq!(
        judge_acceptance(&sample, &blank_proof).unwrap_err(),
        AcceptanceError::BlankRevision
    );

    let mut other_root = submitted.clone();
    other_root.root_task_id = RootTaskId::generate();
    assert_eq!(
        judge_acceptance(&sample, &other_root).unwrap_err(),
        AcceptanceError::RootMismatch {
            request: sample.root_task_id,
            submission: other_root.root_task_id,
        }
    );

    let mut other_revision = submitted.clone();
    other_revision.revision = "other".into();
    assert_eq!(
        judge_acceptance(&sample, &other_revision).unwrap_err(),
        AcceptanceError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );

    let empty = request(None, Vec::new());
    assert_eq!(
        judge_acceptance(&empty, &submission(&empty, Vec::new())).unwrap_err(),
        AcceptanceError::EmptyCriteria
    );

    let duplicated = request(
        None,
        vec![
            spec(
                id,
                "The saved note text is exact.",
                machine_of(vec![item.clone()]),
            ),
            spec(
                id,
                "The saved note text is exact.",
                machine_of(vec![item.clone()]),
            ),
        ],
    );
    assert_eq!(
        judge_acceptance(&duplicated, &submission(&duplicated, Vec::new())).unwrap_err(),
        AcceptanceError::DuplicateCriterion(id)
    );

    let blank_statement = request(None, vec![spec(id, "  ", machine_of(vec![item.clone()]))]);
    assert_eq!(
        judge_acceptance(&blank_statement, &submission(&blank_statement, Vec::new())).unwrap_err(),
        AcceptanceError::BlankStatement(id)
    );

    let no_assertions = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(Vec::new()),
        )],
    );
    assert_eq!(
        judge_acceptance(&no_assertions, &submission(&no_assertions, Vec::new())).unwrap_err(),
        AcceptanceError::EmptyAssertions(id)
    );

    let spaced_id = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![assertion("has space", AssertionOp::Exact, "saved")]),
        )],
    );
    assert_eq!(
        judge_acceptance(&spaced_id, &submission(&spaced_id, Vec::new())).unwrap_err(),
        AcceptanceError::InvalidAssertionId(id)
    );

    let repeated = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone(), item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(&repeated, &submission(&repeated, Vec::new())).unwrap_err(),
        AcceptanceError::DuplicateAssertion {
            criterion: id,
            assertion: "exact".into(),
        }
    );

    let empty_expected = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![assertion("body", AssertionOp::Contains, "")]),
        )],
    );
    assert_eq!(
        judge_acceptance(&empty_expected, &submission(&empty_expected, Vec::new())).unwrap_err(),
        AcceptanceError::InvalidExpected {
            criterion: id,
            assertion: "body".into(),
        }
    );

    let bad_exit = request(
        None,
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![assertion("exit", AssertionOp::ExitZero, "1")]),
        )],
    );
    assert_eq!(
        judge_acceptance(&bad_exit, &submission(&bad_exit, Vec::new())).unwrap_err(),
        AcceptanceError::InvalidExpected {
            criterion: id,
            assertion: "exit".into(),
        }
    );

    let bad_feature = request(
        None,
        vec![spec(
            id,
            "Creating a note shows it in the list.",
            application_of("create note", BehaviorSurface::Cli, Vec::new()),
        )],
    );
    assert_eq!(
        judge_acceptance(&bad_feature, &submission(&bad_feature, Vec::new())).unwrap_err(),
        AcceptanceError::InvalidFeatureId("create note".into())
    );

    let blank_name = request(
        Some(VerifySkillPin {
            name: "  ".into(),
            promoted: true,
            sections: all_sections(),
            features: Vec::new(),
            digest: content_sha256(b"verify-notes"),
        }),
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(&blank_name, &submission(&blank_name, Vec::new())).unwrap_err(),
        AcceptanceError::BlankSkillName
    );

    let mut other_skill = notes_skill(Vec::new());
    other_skill.name = "other-skill".into();
    let other = request(
        Some(other_skill),
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(&other, &submission(&other, Vec::new())).unwrap_err(),
        AcceptanceError::NotVerifySkill("other-skill".into())
    );

    let mut stub = notes_skill(Vec::new());
    stub.name = "verify-".into();
    let stubbed = request(
        Some(stub),
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(&stubbed, &submission(&stubbed, Vec::new())).unwrap_err(),
        AcceptanceError::NotVerifySkill("verify-".into())
    );

    let mut sections = all_sections();
    sections.push(VerifySection::Launch);
    let duplicate_section = request(
        Some(skill(true, sections, Vec::new())),
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(
            &duplicate_section,
            &submission(&duplicate_section, Vec::new())
        )
        .unwrap_err(),
        AcceptanceError::DuplicateSection(VerifySection::Launch)
    );

    let duplicate_feature = request(
        Some(notes_skill(vec![
            pinned("create-note", BehaviorSurface::Cli),
            pinned("create-note", BehaviorSurface::Web),
        ])),
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(
            &duplicate_feature,
            &submission(&duplicate_feature, Vec::new())
        )
        .unwrap_err(),
        AcceptanceError::DuplicateFeature("create-note".into())
    );

    let external_feature = request(
        Some(notes_skill(vec![pinned(
            "hands",
            BehaviorSurface::External,
        )])),
        vec![spec(
            id,
            "The saved note text is exact.",
            machine_of(vec![item.clone()]),
        )],
    );
    assert_eq!(
        judge_acceptance(
            &external_feature,
            &submission(&external_feature, Vec::new())
        )
        .unwrap_err(),
        AcceptanceError::ExternalSkillFeature("hands".into())
    );

    let unknown = AcceptanceCriterionId::generate();
    let unknown_proof = submission(&sample, vec![proved(unknown, ProofBody::ModelClaim {})]);
    assert_eq!(
        judge_acceptance(&sample, &unknown_proof).unwrap_err(),
        AcceptanceError::UnknownCriterion(unknown)
    );

    let duplicate_proof = submission(
        &sample,
        vec![
            proved(id, ProofBody::ModelClaim {}),
            proved(id, ProofBody::ModelClaim {}),
        ],
    );
    assert_eq!(
        judge_acceptance(&sample, &duplicate_proof).unwrap_err(),
        AcceptanceError::DuplicateProof(id)
    );

    let unknown_assertion = submission(
        &sample,
        vec![proved(
            id,
            ProofBody::Machine {
                results: vec![AssertionResult {
                    assertion_id: "nope".into(),
                    observed: String::new(),
                    exit_code: None,
                    observed_revision: REVISION.into(),
                    claimed_observed_sha256: content_sha256(b""),
                    evidence: content_sha256(b""),
                }],
            },
        )],
    );
    assert_eq!(
        judge_acceptance(&sample, &unknown_assertion).unwrap_err(),
        AcceptanceError::UnknownAssertion {
            criterion: id,
            assertion: "nope".into(),
        }
    );

    let mut blank_path = bare_drive(passing_phases());
    blank_path.evidence_path = "  ".into();
    let blank_path_proof = submission(
        &sample,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(blank_path),
            },
        )],
    );
    assert_eq!(
        judge_acceptance(&sample, &blank_path_proof).unwrap_err(),
        AcceptanceError::BlankEvidencePath("create-note".into())
    );

    let repeated_phase = bare_drive(vec![
        drive_phase(VerifyPhase::Launch, 0, true),
        drive_phase(VerifyPhase::Launch, 0, true),
    ]);
    let repeated_phase_proof = submission(
        &sample,
        vec![proved(
            id,
            ProofBody::Application {
                results: Vec::new(),
                drive: Box::new(repeated_phase),
            },
        )],
    );
    assert_eq!(
        judge_acceptance(&sample, &repeated_phase_proof).unwrap_err(),
        AcceptanceError::DuplicatePhase(VerifyPhase::Launch)
    );
}

fn reject<T: serde::de::DeserializeOwned>(
    value: &serde_json::Value,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut edited = value.clone();
    edit(&mut edited);
    assert!(serde_json::from_value::<T>(edited).is_err());
}
