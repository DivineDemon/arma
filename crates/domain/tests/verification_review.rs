//! P18.06: risk-triggered brief review, scoped source review, and final review.

use std::num::NonZeroU32;

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

const STORED_VERDICTS: &[&str] = &["status", "completion", "verdict", "covered", "costly_work"];

const REVISION: &str = "rev-18-06";
const ASSUMPTION: &str = "single-writer";
const ASSUMPTION_TEXT: &str = "One writer owns the note.";
const INTERFACE: &str = "open-note";
const SOURCE: &str = "notes-api";
const SYMBOL: &str = "Notes.open";
const PATH: &str = "src/notes.rs";
const BEHAVIOR: &str = "save-note";
const CONSTRUCT: &str = "direct-write";
const DEFECT: &str = "off-by-one";
const MARKER: &str = "DEFECT-OFF-BY-ONE";
const FEASIBLE: &str = "pub fn Notes.open\n";
const SOURCE_MARK: &str = "SOURCE-BYTES-NO-SYMBOL";
const EVIDENCE_MARK: &str = "EVIDENCE-PASS-BYTES";
const STATEMENT: &str = "The note is saved.";

struct Fixture {
    author: AgentId,
    reviewer: AgentId,
    criterion: AcceptanceCriterionId,
    request: VerificationReviewRequest,
}

impl Fixture {
    fn new(task_type: VerificationTaskType, risk: VerificationRisk) -> Self {
        let author = AgentId::generate();
        let reviewer = AgentId::generate();
        let criterion = AcceptanceCriterionId::generate();
        let request = VerificationReviewRequest {
            schema_version: SchemaVersion::V1,
            root_task_id: RootTaskId::generate(),
            revision: REVISION.into(),
            task_type,
            risk,
            obligations: vec![AcceptanceObligation {
                criterion_id: criterion,
                statement: STATEMENT.into(),
                critical: false,
                security: false,
            }],
            author_id: author,
            brief: brief(criterion),
            sources: vec![source(FEASIBLE)],
            requirements: vec![requirement(criterion, false, None)],
            intent: intent(),
            seeded_defects: vec![],
            budget: ReviewBudget {
                max_tokens: 30,
                max_cost: 30,
            },
        };
        Self {
            author,
            reviewer,
            criterion,
            request,
        }
    }

    fn elevated() -> Self {
        Self::new(VerificationTaskType::Feature, VerificationRisk::Elevated)
    }

    fn review(
        &self,
        stages: Vec<StageReview>,
        hunks: Vec<DiffHunk>,
        evidence: Vec<ReviewEvidence>,
        claims_pass: bool,
    ) -> VerificationReviewReport {
        judge_verification_review(
            &self.request,
            &submission(&self.request, claims_pass, hunks, evidence, stages),
        )
        .unwrap()
    }
}

fn brief(criterion: AcceptanceCriterionId) -> ReviewBrief {
    ReviewBrief {
        intent: "Save a note.".into(),
        constraints: vec!["Keep the write local.".into()],
        acceptance_ids: vec![criterion],
        interfaces: vec![BriefInterface {
            id: INTERFACE.into(),
            symbol: SYMBOL.into(),
            source_id: SOURCE.into(),
            assumption_ids: vec![ASSUMPTION.into()],
        }],
        proposed_changes: vec![ProposedChange {
            id: "save-path".into(),
            summary: "Write the note through the open interface.".into(),
            assumption_ids: vec![ASSUMPTION.into()],
        }],
        open_questions: vec![],
        source_ids: vec![SOURCE.into()],
        assumptions: vec![StatedAssumption {
            id: ASSUMPTION.into(),
            statement: ASSUMPTION_TEXT.into(),
        }],
        relied_assumptions: vec![ASSUMPTION.into()],
    }
}

fn source(bytes: &str) -> ScopedSource {
    ScopedSource {
        id: SOURCE.into(),
        path: PATH.into(),
        bytes: bytes.into(),
    }
}

fn requirement(
    criterion: AcceptanceCriterionId,
    security: bool,
    forbidden: Option<&str>,
) -> ReviewRequirement {
    ReviewRequirement {
        criterion_id: criterion,
        statement: STATEMENT.into(),
        security,
        forbidden: forbidden.map(str::to_string),
    }
}

fn intent() -> StatedIntent {
    StatedIntent {
        summary: "Save a note.".into(),
        behaviors: vec![BEHAVIOR.into()],
        paths: vec![PATH.into()],
        required_constructs: vec![CONSTRUCT.into()],
    }
}

fn fresh_isolation() -> ReviewerIsolation {
    ReviewerIsolation {
        fresh: true,
        saw_author_discussion: false,
        saw_prior_conclusions: false,
        saw_peer_answers: false,
        saw_author_confidence: false,
    }
}

fn stage(
    kind: ReviewStage,
    reviewer: AgentId,
    materials: Vec<ReviewMaterial>,
    findings: Vec<ReportedFinding>,
    lenses: Vec<LensAssessment>,
) -> StageReview {
    StageReview {
        stage: kind,
        reviewer_id: reviewer,
        tokens: 1,
        cost: 0,
        isolation: fresh_isolation(),
        materials,
        findings,
        lenses,
    }
}

fn brief_stage(reviewer: AgentId, findings: Vec<ReportedFinding>) -> StageReview {
    stage(
        ReviewStage::Brief,
        reviewer,
        vec![ReviewMaterial::Brief],
        findings,
        vec![],
    )
}

fn scoped_stage(reviewer: AgentId, findings: Vec<ReportedFinding>) -> StageReview {
    stage(
        ReviewStage::ScopedSource,
        reviewer,
        vec![ReviewMaterial::Brief, ReviewMaterial::DesignatedSource],
        findings,
        vec![],
    )
}

fn final_stage(
    reviewer: AgentId,
    findings: Vec<ReportedFinding>,
    lenses: Vec<LensAssessment>,
) -> StageReview {
    stage(
        ReviewStage::Final,
        reviewer,
        vec![
            ReviewMaterial::Requirements,
            ReviewMaterial::Diff,
            ReviewMaterial::Evidence,
        ],
        findings,
        lenses,
    )
}

fn trio(
    reviewer: AgentId,
    brief_findings: Vec<ReportedFinding>,
    scoped_findings: Vec<ReportedFinding>,
    final_findings: Vec<ReportedFinding>,
    lenses: Vec<LensAssessment>,
) -> Vec<StageReview> {
    vec![
        brief_stage(reviewer, brief_findings),
        scoped_stage(reviewer, scoped_findings),
        final_stage(reviewer, final_findings, lenses),
    ]
}

fn reported(kind: FindingKind, subject: &str) -> ReportedFinding {
    ReportedFinding {
        kind,
        subject: subject.into(),
    }
}

fn lens_flags(
    correctness: bool,
    security: bool,
    architecture: bool,
    maintainability: bool,
    regressions: bool,
) -> Vec<LensAssessment> {
    [
        (ReviewLens::Correctness, correctness),
        (ReviewLens::Security, security),
        (ReviewLens::Architecture, architecture),
        (ReviewLens::Maintainability, maintainability),
        (ReviewLens::Regressions, regressions),
    ]
    .into_iter()
    .map(|(lens, clear)| LensAssessment { lens, clear })
    .collect()
}

fn clear_lenses() -> Vec<LensAssessment> {
    lens_flags(true, true, true, true, true)
}

fn hunk(path: &str, added: &str, behaviors: &[&str], constructs: &[&str]) -> DiffHunk {
    DiffHunk {
        path: path.into(),
        added: added.into(),
        behaviors: behaviors.iter().map(|item| (*item).to_string()).collect(),
        constructs: constructs.iter().map(|item| (*item).to_string()).collect(),
    }
}

fn clean_hunk(added: &str) -> DiffHunk {
    hunk(PATH, added, &[BEHAVIOR], &[CONSTRUCT])
}

fn evidence_row(exit_code: i32) -> ReviewEvidence {
    ReviewEvidence {
        id: "suite".into(),
        program: "cargo".into(),
        args: vec!["test".into(), "--locked".into()],
        exit_code,
        bytes: format!("{EVIDENCE_MARK}\n"),
    }
}

fn submission(
    request: &VerificationReviewRequest,
    claims_pass: bool,
    hunks: Vec<DiffHunk>,
    evidence: Vec<ReviewEvidence>,
    stages: Vec<StageReview>,
) -> VerificationReviewSubmission {
    let brief_sha256 = bind_review_brief(&request.revision, &request.brief).unwrap();
    let diff_sha256 = bind_review_diff(&ReviewDiffBind {
        revision: request.revision.clone(),
        hunks: hunks.clone(),
        evidence: evidence.clone(),
    })
    .unwrap();
    VerificationReviewSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        brief_sha256,
        diff_sha256,
        author_claims_pass: claims_pass,
        hunks,
        evidence,
        stages,
    }
}

fn clean_patch() -> (Vec<DiffHunk>, Vec<ReviewEvidence>) {
    (vec![clean_hunk("save(note)\n")], vec![evidence_row(0)])
}

fn stage_of(report: &VerificationReviewReport, stage: ReviewStage) -> &StageJudgment {
    report.stages.iter().find(|row| row.stage == stage).unwrap()
}

fn has_finding(
    report: &VerificationReviewReport,
    stage: ReviewStage,
    kind: FindingKind,
    subject: &str,
) -> bool {
    report
        .findings
        .iter()
        .any(|finding| finding.stage == stage && finding.kind == kind && finding.subject == subject)
}

fn hides(report: &impl Serialize, secret: &str) {
    let wire = serde_json::to_string(report).unwrap();
    assert!(!wire.contains(secret), "{secret} leaked into {wire}");
}

fn flip(digest: &mut Sha256Digest) {
    digest.0[0] ^= 0xff;
}

#[test]
fn brief_only_check_finds_missing_assumptions() {
    let mut fixture = Fixture::elevated();
    fixture
        .request
        .brief
        .relied_assumptions
        .push("clock-stable".into());
    fixture.request.brief.proposed_changes[0]
        .assumption_ids
        .push("quota-room".into());
    fixture.request.sources[0].bytes = format!("{SOURCE_MARK}\nclock-stable");
    let report = fixture.review(
        trio(
            fixture.reviewer,
            vec![
                reported(FindingKind::MissingAssumption, "quota-room"),
                reported(FindingKind::MissingAssumption, "clock-stable"),
            ],
            vec![reported(FindingKind::InfeasibleInterface, INTERFACE)],
            vec![],
            clear_lenses(),
        ),
        vec![clean_hunk("save(note)\n")],
        vec![evidence_row(0)],
        false,
    );
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|finding| finding.stage == ReviewStage::Brief)
            .map(|finding| finding.subject.as_str())
            .collect::<Vec<_>>(),
        vec!["clock-stable", "quota-room"]
    );
    assert!(report.findings.iter().all(|finding| {
        finding.stage != ReviewStage::Brief || finding.kind == FindingKind::MissingAssumption
    }));
    assert!(has_finding(
        &report,
        ReviewStage::ScopedSource,
        FindingKind::InfeasibleInterface,
        INTERFACE
    ));
    assert!(stage_of(&report, ReviewStage::Brief).matched);
    assert_eq!(
        stage_of(&report, ReviewStage::Brief).status,
        StageStatus::Blocked
    );
    assert!(!report.costly_work.is_open());
    assert!(!report.completion.is_accepted());
    hides(&report, SOURCE_MARK);
    hides(&report, ASSUMPTION_TEXT);
    hides(&report, SYMBOL);

    let missed = fixture.review(
        trio(
            fixture.reviewer,
            vec![],
            vec![reported(FindingKind::InfeasibleInterface, INTERFACE)],
            vec![],
            clear_lenses(),
        ),
        vec![clean_hunk("save(note)\n")],
        vec![evidence_row(0)],
        false,
    );
    assert!(has_finding(
        &missed,
        ReviewStage::Brief,
        FindingKind::MissingAssumption,
        "clock-stable"
    ));
    assert!(!stage_of(&missed, ReviewStage::Brief).matched);
}

#[test]
fn scoped_source_review_catches_an_infeasible_interface() {
    let mut fixture = Fixture::elevated();
    fixture.request.sources.push(ScopedSource {
        id: "other-api".into(),
        path: "src/other.rs".into(),
        bytes: FEASIBLE.into(),
    });
    fixture.request.sources[0].bytes = format!("call {UNSUPPORTED_INTERFACE_MARKER}{SYMBOL}\n");
    let caught = |fixture: &Fixture| {
        fixture.review(
            trio(
                fixture.reviewer,
                vec![],
                vec![reported(FindingKind::InfeasibleInterface, INTERFACE)],
                vec![],
                clear_lenses(),
            ),
            vec![clean_hunk("save(note)\n")],
            vec![evidence_row(0)],
            false,
        )
    };
    let marked = caught(&fixture);
    assert!(has_finding(
        &marked,
        ReviewStage::ScopedSource,
        FindingKind::InfeasibleInterface,
        INTERFACE
    ));
    assert!(
        marked
            .findings
            .iter()
            .all(|finding| finding.stage != ReviewStage::Brief)
    );
    assert!(!marked.costly_work.is_open());
    assert!(stage_of(&marked, ReviewStage::ScopedSource).matched);

    fixture.request.sources[0].bytes = format!("{SOURCE_MARK}\n");
    let absent = caught(&fixture);
    assert!(has_finding(
        &absent,
        ReviewStage::ScopedSource,
        FindingKind::InfeasibleInterface,
        INTERFACE
    ));
    hides(&absent, SOURCE_MARK);
    hides(&absent, FEASIBLE);

    fixture.request.sources[0].bytes = FEASIBLE.into();
    let (hunks, evidence) = clean_patch();
    let feasible = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        hunks,
        evidence,
        false,
    );
    assert!(feasible.findings.is_empty());
    assert!(feasible.costly_work.is_open());
    assert!(feasible.completion.is_accepted());
    assert!(feasible.floors.scope);
    assert!(feasible.floors.isolation);
    assert!(feasible.floors.cost);
    assert!(feasible.floors.required_review);
}

#[test]
fn final_review_catches_a_seeded_defect_despite_author_confidence() {
    let mut fixture = Fixture::elevated();
    fixture.request.seeded_defects.push(SeededDefect {
        id: DEFECT.into(),
        path: PATH.into(),
        marker: MARKER.into(),
    });
    let lenses = lens_flags(false, true, true, true, true);
    let added = format!("save(note)\n{MARKER}\n");
    let report = fixture.review(
        trio(
            fixture.reviewer,
            vec![],
            vec![],
            vec![reported(FindingKind::SeededDefect, DEFECT)],
            lenses,
        ),
        vec![clean_hunk(&added)],
        vec![evidence_row(0)],
        true,
    );
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::SeededDefect,
        DEFECT
    ));
    assert!(report.author_confidence_ignored);
    assert!(report.costly_work.is_open());
    assert!(!report.completion.is_accepted());
    assert!(stage_of(&report, ReviewStage::Final).isolated);
    assert!(stage_of(&report, ReviewStage::Final).matched);
    assert!(!lens_clear(&report, ReviewLens::Correctness));
    hides(&report, MARKER);

    let author_review = fixture.review(
        trio(
            fixture.author,
            vec![],
            vec![],
            vec![reported(FindingKind::SeededDefect, DEFECT)],
            lens_flags(false, true, true, true, true),
        ),
        vec![clean_hunk(&added)],
        vec![evidence_row(0)],
        true,
    );
    assert!(!stage_of(&author_review, ReviewStage::Final).isolated);
    assert!(!author_review.floors.isolation);
    assert!(has_finding(
        &author_review,
        ReviewStage::Final,
        FindingKind::SeededDefect,
        DEFECT
    ));
    assert!(author_review.author_confidence_ignored);

    let claim_only = fixture.review(
        vec![],
        vec![clean_hunk(&added)],
        vec![evidence_row(0)],
        true,
    );
    assert!(claim_only.author_confidence_ignored);
    assert!(!stage_of(&claim_only, ReviewStage::Final).submitted);
    assert!(!claim_only.floors.required_review);
    assert!(!claim_only.completion.is_accepted());
}

#[test]
fn risk_sets_the_required_review_floor() {
    let cases = [
        (
            VerificationTaskType::Mechanical,
            VerificationRisk::Low,
            false,
            false,
            false,
            ReviewerThreshold::REASON_NOT_REQUIRED,
        ),
        (
            VerificationTaskType::Docs,
            VerificationRisk::Low,
            false,
            false,
            false,
            ReviewerThreshold::REASON_NOT_REQUIRED,
        ),
        (
            VerificationTaskType::Test,
            VerificationRisk::Low,
            false,
            false,
            false,
            ReviewerThreshold::REASON_NOT_REQUIRED,
        ),
        (
            VerificationTaskType::Feature,
            VerificationRisk::Low,
            false,
            false,
            false,
            ReviewerThreshold::REASON_NOT_REQUIRED,
        ),
        (
            VerificationTaskType::Refactor,
            VerificationRisk::Low,
            false,
            false,
            false,
            ReviewerThreshold::REASON_NOT_REQUIRED,
        ),
        (
            VerificationTaskType::Migration,
            VerificationRisk::Low,
            false,
            false,
            true,
            ReviewerThreshold::REASON_TASK,
        ),
        (
            VerificationTaskType::Architecture,
            VerificationRisk::Low,
            false,
            false,
            true,
            ReviewerThreshold::REASON_TASK,
        ),
        (
            VerificationTaskType::Unknown,
            VerificationRisk::Low,
            false,
            false,
            true,
            ReviewerThreshold::REASON_TASK,
        ),
        (
            VerificationTaskType::Feature,
            VerificationRisk::Unassessed,
            false,
            false,
            true,
            ReviewerThreshold::REASON_UNASSESSED,
        ),
        (
            VerificationTaskType::Feature,
            VerificationRisk::Elevated,
            false,
            false,
            true,
            ReviewerThreshold::REASON_RISK,
        ),
        (
            VerificationTaskType::Feature,
            VerificationRisk::High,
            false,
            false,
            true,
            ReviewerThreshold::REASON_RISK,
        ),
        (
            VerificationTaskType::Feature,
            VerificationRisk::Critical,
            false,
            false,
            true,
            ReviewerThreshold::REASON_RISK,
        ),
        (
            VerificationTaskType::Mechanical,
            VerificationRisk::Low,
            true,
            false,
            true,
            ReviewerThreshold::REASON_OBLIGATION,
        ),
        (
            VerificationTaskType::Test,
            VerificationRisk::Low,
            false,
            true,
            true,
            ReviewerThreshold::REASON_OBLIGATION,
        ),
    ];
    for (task_type, risk, critical, security, required, reason) in cases {
        let mut fixture = Fixture::new(task_type, risk);
        fixture.request.obligations[0].critical = critical;
        fixture.request.obligations[0].security = security;
        let (hunks, evidence) = clean_patch();
        let report = fixture.review(vec![], hunks, evidence, false);
        assert_eq!(report.review_required, required, "{task_type:?} {risk:?}");
        assert_eq!(report.review_reason, reason);
        assert_eq!(report.floors.required_review, !required);
        assert_eq!(report.costly_work.is_open(), !required);
        assert_eq!(report.completion.is_accepted(), !required);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn scope_isolation_and_cost_floors_bind_a_required_review() {
    let fixture = Fixture::elevated();
    let (hunks, evidence) = clean_patch();
    let accepted = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        hunks.clone(),
        evidence.clone(),
        false,
    );
    assert!(accepted.completion.is_accepted());
    hides(&accepted, STATEMENT);
    hides(&accepted, EVIDENCE_MARK);

    let mut wide = trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses());
    wide[0].materials.push(ReviewMaterial::DesignatedSource);
    let scoped = fixture.review(wide, hunks.clone(), evidence.clone(), false);
    assert!(!stage_of(&scoped, ReviewStage::Brief).in_scope);
    assert!(!scoped.floors.scope);
    assert!(!scoped.floors.required_review);
    assert!(!scoped.costly_work.is_open());

    let mut authored = trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses());
    authored[2].reviewer_id = fixture.author;
    authored[2].isolation.saw_author_confidence = true;
    let leaked = fixture.review(authored, hunks.clone(), evidence.clone(), true);
    assert!(!stage_of(&leaked, ReviewStage::Final).isolated);
    assert!(!leaked.floors.isolation);
    assert!(!leaked.author_confidence_ignored);
    assert!(leaked.costly_work.is_open());
    assert!(!leaked.completion.is_accepted());

    let mut unpaid = trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses());
    unpaid[0].tokens = 0;
    let zero = fixture.review(unpaid, hunks.clone(), evidence.clone(), false);
    assert!(!zero.floors.cost);
    assert!(!zero.floors.required_review);
    assert!(!zero.costly_work.is_open());

    let mut expensive = trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses());
    expensive[1].cost = 40;
    let over = fixture.review(expensive, hunks.clone(), evidence.clone(), false);
    assert!(!over.floors.cost);

    let mut poor = fixture.request.clone();
    poor.budget.max_tokens = 2;
    let broke = judge_verification_review(
        &poor,
        &submission(&poor, false, hunks.clone(), evidence.clone(), vec![]),
    )
    .unwrap();
    assert!(!broke.floors.cost);
    assert!(broke.review_required);

    let mut short = trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses());
    short[2].lenses.pop();
    let missing_lens = fixture.review(short, hunks.clone(), evidence.clone(), false);
    assert!(!stage_of(&missing_lens, ReviewStage::Final).matched);
    assert!(!missing_lens.floors.required_review);

    let empty_evidence = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        hunks,
        vec![],
        false,
    );
    assert!(!stage_of(&empty_evidence, ReviewStage::Final).in_scope);
    assert!(!empty_evidence.completion.is_accepted());
}

#[test]
fn a_passing_patch_with_an_unrelated_change_is_flagged() {
    let fixture = Fixture::elevated();
    let lenses = lens_flags(true, true, true, false, false);
    let report = fixture.review(
        trio(
            fixture.reviewer,
            vec![],
            vec![],
            vec![
                reported(FindingKind::AvoidableComplexity, "extra-wrapper"),
                reported(FindingKind::UnrelatedEdit, "src/other.rs"),
                reported(FindingKind::UnrelatedBehavior, "delete-all"),
            ],
            lenses,
        ),
        vec![hunk(
            "src/other.rs",
            "save(note)\n",
            &["delete-all"],
            &["extra-wrapper"],
        )],
        vec![evidence_row(0)],
        false,
    );
    assert_eq!(report.findings.len(), 3);
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::UnrelatedBehavior,
        "delete-all"
    ));
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::UnrelatedEdit,
        "src/other.rs"
    ));
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::AvoidableComplexity,
        "extra-wrapper"
    ));
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::Regression)
    );
    assert!(!lens_clear(&report, ReviewLens::Maintainability));
    assert!(!lens_clear(&report, ReviewLens::Regressions));
    assert!(lens_clear(&report, ReviewLens::Correctness));
    assert!(!report.author_confidence_ignored);
    assert!(report.costly_work.is_open());
    assert!(!report.completion.is_accepted());
    assert_eq!(evidence_row(0).exit_code, 0);

    let (hunks, evidence) = clean_patch();
    let clean = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        hunks,
        evidence,
        false,
    );
    assert!(clean.completion.is_accepted());

    let mut padded = clean_hunk("save(note)\n");
    padded.path = format!("  {PATH}  ");
    let trimmed = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        vec![padded],
        vec![evidence_row(0)],
        false,
    );
    assert!(trimmed.findings.is_empty());
    assert!(trimmed.completion.is_accepted());
}

#[test]
fn final_lenses_cover_security_architecture_and_regressions() {
    let mut fixture = Fixture::elevated();
    fixture.request.obligations[0].security = true;
    let (hunks, evidence) = clean_patch();
    let obligation_only = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        hunks,
        evidence,
        false,
    );
    assert!(obligation_only.findings.is_empty());
    assert!(lens_clear(&obligation_only, ReviewLens::Security));

    fixture.request.requirements[0] =
        requirement(fixture.criterion, true, Some("DROP TABLE notes"));
    fixture.request.sources[0].bytes = format!("{SOURCE_MARK}\n");
    let subject = fixture.criterion.to_string();
    let report = fixture.review(
        trio(
            fixture.reviewer,
            vec![],
            vec![reported(FindingKind::InfeasibleInterface, INTERFACE)],
            vec![
                reported(FindingKind::SecurityViolation, &subject),
                reported(FindingKind::ArchitectureGap, INTERFACE),
                reported(FindingKind::Regression, "suite"),
            ],
            lens_flags(true, false, false, true, false),
        ),
        vec![clean_hunk(&format!("DROP TABLE notes\n{SYMBOL}\n"))],
        vec![evidence_row(1)],
        false,
    );
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::SecurityViolation,
        &subject
    ));
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::ArchitectureGap,
        INTERFACE
    ));
    assert!(has_finding(
        &report,
        ReviewStage::Final,
        FindingKind::Regression,
        "suite"
    ));
    assert!(lens_clear(&report, ReviewLens::Correctness));
    assert!(!lens_clear(&report, ReviewLens::Security));
    assert!(!lens_clear(&report, ReviewLens::Architecture));
    assert!(lens_clear(&report, ReviewLens::Maintainability));
    assert!(!lens_clear(&report, ReviewLens::Regressions));
    assert!(!report.costly_work.is_open());
    assert!(!report.completion.is_accepted());
    hides(&report, "DROP TABLE notes");
}

#[test]
fn a_missed_or_invented_report_does_not_replace_the_derived_finding() {
    let mut fixture = Fixture::elevated();
    fixture
        .request
        .brief
        .relied_assumptions
        .push("clock-stable".into());
    let missed = fixture.review(
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
        vec![clean_hunk("save(note)\n")],
        vec![evidence_row(0)],
        false,
    );
    assert!(has_finding(
        &missed,
        ReviewStage::Brief,
        FindingKind::MissingAssumption,
        "clock-stable"
    ));
    assert!(!stage_of(&missed, ReviewStage::Brief).matched);
    assert_eq!(
        missed
            .findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::MissingAssumption)
            .count(),
        1
    );

    let invented = fixture.review(
        trio(
            fixture.reviewer,
            vec![
                reported(FindingKind::MissingAssumption, "clock-stable"),
                reported(FindingKind::MissingAssumption, "made-up"),
            ],
            vec![],
            vec![],
            clear_lenses(),
        ),
        vec![clean_hunk("save(note)\n")],
        vec![evidence_row(0)],
        false,
    );
    assert!(!stage_of(&invented, ReviewStage::Brief).matched);
    assert!(
        !invented
            .findings
            .iter()
            .any(|finding| finding.subject == "made-up")
    );

    let fixture = Fixture::elevated();
    let fake = fixture.review(
        trio(
            fixture.reviewer,
            vec![],
            vec![],
            vec![reported(FindingKind::SeededDefect, DEFECT)],
            lens_flags(false, true, true, true, true),
        ),
        vec![clean_hunk("save(note)\n")],
        vec![evidence_row(0)],
        true,
    );
    assert!(fake.findings.is_empty());
    assert!(!stage_of(&fake, ReviewStage::Final).matched);
    assert!(!fake.author_confidence_ignored);
    assert!(!fake.completion.is_accepted());
}

#[test]
fn tampered_digests_do_not_bind_the_review() {
    let fixture = Fixture::elevated();
    let (hunks, evidence) = clean_patch();
    let mut submitted = submission(
        &fixture.request,
        false,
        hunks.clone(),
        evidence.clone(),
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
    );
    let bound = bind_review_brief(REVISION, &fixture.request.brief).unwrap();
    flip(&mut submitted.brief_sha256);
    let brief = judge_verification_review(&fixture.request, &submitted).unwrap();
    assert!(!brief.binding.brief);
    assert!(brief.binding.diff);
    assert_eq!(brief.brief_sha256, bound);
    assert!(!brief.costly_work.is_open());
    assert!(!brief.completion.is_accepted());
    assert!(brief.findings.is_empty());

    let mut submitted = submission(
        &fixture.request,
        false,
        hunks,
        evidence,
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
    );
    flip(&mut submitted.diff_sha256);
    let diff = judge_verification_review(&fixture.request, &submitted).unwrap();
    assert!(diff.binding.brief);
    assert!(!diff.binding.diff);
    assert!(diff.costly_work.is_open());
    assert!(!diff.completion.is_accepted());

    let mut padded = fixture.request.brief.clone();
    padded.intent = "  Save a note.  ".into();
    assert_eq!(
        bind_review_brief(REVISION, &padded).unwrap(),
        bind_review_brief(REVISION, &fixture.request.brief).unwrap()
    );
    let mut changed = clean_hunk("save(note)");
    let shorter = bind_review_diff(&ReviewDiffBind {
        revision: REVISION.into(),
        hunks: vec![changed.clone()],
        evidence: vec![evidence_row(0)],
    })
    .unwrap();
    changed.added.push('\n');
    let longer = bind_review_diff(&ReviewDiffBind {
        revision: REVISION.into(),
        hunks: vec![changed],
        evidence: vec![evidence_row(0)],
    })
    .unwrap();
    assert_ne!(shorter, longer);
}

#[test]
fn a_low_risk_change_omits_review_until_a_patch_is_flagged() {
    let fixture = Fixture::new(VerificationTaskType::Mechanical, VerificationRisk::Low);
    let (hunks, evidence) = clean_patch();
    let omitted = fixture.review(vec![], hunks, evidence, false);
    assert!(!omitted.review_required);
    assert!(omitted.completion.is_accepted());
    assert!(omitted.costly_work.is_open());
    assert_eq!(
        stage_of(&omitted, ReviewStage::Final).status,
        StageStatus::NotRequired
    );

    let flagged = fixture.review(
        vec![],
        vec![hunk(PATH, "save(note)\n", &["delete-all"], &[CONSTRUCT])],
        vec![evidence_row(0)],
        false,
    );
    assert!(has_finding(
        &flagged,
        ReviewStage::Final,
        FindingKind::UnrelatedBehavior,
        "delete-all"
    ));
    assert!(
        !flagged
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::Regression)
    );
    assert!(flagged.floors.required_review);
    assert!(flagged.costly_work.is_open());
    assert!(!flagged.completion.is_accepted());

    let mut costly = fixture.request.clone();
    costly.budget.max_tokens = 0;
    let over = judge_verification_review(
        &costly,
        &submission(
            &costly,
            false,
            vec![clean_hunk("save(note)\n")],
            vec![evidence_row(0)],
            vec![brief_stage(fixture.reviewer, vec![])],
        ),
    )
    .unwrap();
    assert!(!over.floors.cost);
    assert!(!over.completion.is_accepted());
}

#[test]
fn records_reject_private_reasoning_and_a_stored_verdict() {
    let fixture = Fixture::elevated();
    let (hunks, evidence) = clean_patch();
    let submitted = submission(
        &fixture.request,
        false,
        hunks,
        evidence,
        trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses()),
    );
    let report = judge_verification_review(&fixture.request, &submitted).unwrap();
    let again = judge_verification_review(&fixture.request, &submitted).unwrap();
    assert_eq!(report, again);
    let restored: VerificationReviewReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let request_wire = serde_json::to_value(&fixture.request).unwrap();
    let submission_wire = serde_json::to_value(&submitted).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    for key in PRIVATE_KEYS.iter().chain(STORED_VERDICTS) {
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["brief"][key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["brief"]["interfaces"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["brief"]["assumptions"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["sources"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["requirements"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["intent"][key] = json!("hidden");
        });
        reject::<VerificationReviewRequest>(&request_wire, |value| {
            value["budget"][key] = json!("hidden");
        });
        reject::<VerificationReviewSubmission>(&submission_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<VerificationReviewSubmission>(&submission_wire, |value| {
            value["stages"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewSubmission>(&submission_wire, |value| {
            value["stages"][0]["isolation"][key] = json!("hidden");
        });
        reject::<VerificationReviewSubmission>(&submission_wire, |value| {
            value["hunks"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewSubmission>(&submission_wire, |value| {
            value["evidence"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewReport>(&report_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<VerificationReviewReport>(&report_wire, |value| {
            value["stages"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewReport>(&report_wire, |value| {
            value["lenses"][0][key] = json!("hidden");
        });
        reject::<VerificationReviewReport>(&report_wire, |value| {
            value["floors"][key] = json!("hidden");
        });
        reject::<VerificationReviewReport>(&report_wire, |value| {
            value["binding"][key] = json!("hidden");
        });
    }
    assert!(serde_json::from_str::<ReviewStage>(r#""scoped""#).is_err());
    assert!(serde_json::from_str::<FindingKind>(r#""guess""#).is_err());
    assert!(serde_json::from_str::<ReviewCompletion>(r#""complete""#).is_err());
    assert!(serde_json::from_str::<WorkGate>(r#""started""#).is_err());
    assert!(serde_json::from_str::<StageStatus>(r#""passed""#).is_err());

    let mut bad_schema = fixture.request.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_verification_review(&bad_schema, &submitted).unwrap_err(),
        ReviewError::UnsupportedSchema(_)
    ));
}

#[test]
fn malformed_requests_and_reviews_are_rejected() {
    let fixture = Fixture::elevated();
    let (hunks, evidence) = clean_patch();
    let stages = trio(fixture.reviewer, vec![], vec![], vec![], clear_lenses());

    let mut blank = fixture.request.clone();
    blank.revision = "  ".into();
    assert_eq!(
        judge_verification_review(&blank, &bare(&blank, vec![], vec![], vec![])).unwrap_err(),
        ReviewError::BlankRevision
    );
    let mut blank_intent = fixture.request.clone();
    blank_intent.brief.intent = " ".into();
    assert_eq!(err(&blank_intent, &[]), ReviewError::BlankIntent);
    let mut bad_assumption = fixture.request.clone();
    bad_assumption.brief.assumptions[0].id = "bad id".into();
    assert_eq!(
        err(&bad_assumption, &[]),
        ReviewError::InvalidId {
            kind: ReviewIdKind::Assumption,
            id: "bad id".into(),
        }
    );
    let mut duplicate_assumption = fixture.request.clone();
    duplicate_assumption
        .brief
        .assumptions
        .push(duplicate_assumption.brief.assumptions[0].clone());
    assert_eq!(
        err(&duplicate_assumption, &[]),
        ReviewError::DuplicateId {
            kind: ReviewIdKind::Assumption,
            id: ASSUMPTION.into(),
        }
    );
    let mut blank_statement = fixture.request.clone();
    blank_statement.brief.assumptions[0].statement.clear();
    assert_eq!(
        err(&blank_statement, &[]),
        ReviewError::BlankAssumption(ASSUMPTION.into())
    );
    let mut blank_symbol = fixture.request.clone();
    blank_symbol.brief.interfaces[0].symbol = " ".into();
    assert_eq!(
        err(&blank_symbol, &[]),
        ReviewError::BlankSymbol(INTERFACE.into())
    );
    let mut unknown_source = fixture.request.clone();
    unknown_source.brief.source_ids = vec!["missing-api".into()];
    unknown_source.brief.interfaces[0].source_id = "missing-api".into();
    assert_eq!(
        err(&unknown_source, &[]),
        ReviewError::UnknownSource("missing-api".into())
    );
    let mut undesignated = fixture.request.clone();
    undesignated.brief.interfaces[0].source_id = "other-api".into();
    undesignated.sources.push(ScopedSource {
        id: "other-api".into(),
        path: "src/other.rs".into(),
        bytes: FEASIBLE.into(),
    });
    assert_eq!(
        err(&undesignated, &[]),
        ReviewError::UndesignatedInterface {
            interface: INTERFACE.into(),
            source_id: "other-api".into(),
        }
    );
    let mut empty_source = fixture.request.clone();
    empty_source.sources[0].bytes.clear();
    assert_eq!(
        err(&empty_source, &[]),
        ReviewError::EmptySource(SOURCE.into())
    );
    let mut ordinary = fixture.request.clone();
    ordinary.requirements[0].forbidden = Some(String::new());
    assert_eq!(
        err(&ordinary, &[]),
        ReviewError::EmptyForbidden(fixture.criterion)
    );
    ordinary.requirements[0].forbidden = Some("DROP TABLE notes".into());
    assert_eq!(
        err(&ordinary, &[]),
        ReviewError::ForbiddenOnOrdinary(fixture.criterion)
    );
    let mut blank_obligation = fixture.request.clone();
    blank_obligation.obligations[0].statement = " ".into();
    assert_eq!(
        err(&blank_obligation, &[]),
        ReviewError::Policy(VerificationPolicyError::BlankObligation(fixture.criterion))
    );
    let mut duplicate_obligation = fixture.request.clone();
    duplicate_obligation
        .obligations
        .push(duplicate_obligation.obligations[0].clone());
    assert_eq!(
        err(&duplicate_obligation, &[]),
        ReviewError::Policy(VerificationPolicyError::DuplicateObligation(
            fixture.criterion
        ))
    );
    let mut empty_marker = fixture.request.clone();
    empty_marker.seeded_defects.push(SeededDefect {
        id: DEFECT.into(),
        path: PATH.into(),
        marker: String::new(),
    });
    assert_eq!(
        err(&empty_marker, &[]),
        ReviewError::EmptyMarker(DEFECT.into())
    );

    let mut submitted = submission(&fixture.request, false, hunks, evidence, stages.clone());
    submitted.root_task_id = RootTaskId::generate();
    assert!(matches!(
        judge_verification_review(&fixture.request, &submitted).unwrap_err(),
        ReviewError::RootMismatch { .. }
    ));
    submitted.root_task_id = fixture.request.root_task_id;
    submitted.revision = "other".into();
    assert_eq!(
        judge_verification_review(&fixture.request, &submitted).unwrap_err(),
        ReviewError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );

    let mut duplicate_stage = stages.clone();
    duplicate_stage.push(brief_stage(fixture.reviewer, vec![]));
    assert_eq!(
        err(&fixture.request, &duplicate_stage),
        ReviewError::DuplicateStage(ReviewStage::Brief)
    );
    let mut extra_lens = stages.clone();
    extra_lens[0].lenses = clear_lenses();
    assert_eq!(
        err(&fixture.request, &extra_lens),
        ReviewError::UnexpectedLenses(ReviewStage::Brief)
    );
    let mut duplicate_lens = stages.clone();
    duplicate_lens[2].lenses.push(LensAssessment {
        lens: ReviewLens::Correctness,
        clear: true,
    });
    assert_eq!(
        err(&fixture.request, &duplicate_lens),
        ReviewError::DuplicateLens(ReviewLens::Correctness)
    );
    let mut blank_subject = stages.clone();
    blank_subject[0].findings = vec![reported(FindingKind::MissingAssumption, " ")];
    assert_eq!(
        err(&fixture.request, &blank_subject),
        ReviewError::BlankFindingSubject
    );
    let mut duplicate_material = stages;
    duplicate_material[1]
        .materials
        .push(ReviewMaterial::DesignatedSource);
    assert_eq!(
        err(&fixture.request, &duplicate_material),
        ReviewError::DuplicateMaterial(ReviewMaterial::DesignatedSource)
    );

    let mut blank_hunk = clean_hunk("save(note)\n");
    blank_hunk.path = " ".into();
    assert_eq!(
        judge_verification_review(
            &fixture.request,
            &bare(
                &fixture.request,
                vec![blank_hunk],
                vec![evidence_row(0)],
                vec![],
            ),
        )
        .unwrap_err(),
        ReviewError::BlankHunkPath
    );
    let mut blank_program = evidence_row(0);
    blank_program.program = " ".into();
    assert_eq!(
        judge_verification_review(
            &fixture.request,
            &bare(
                &fixture.request,
                vec![clean_hunk("save(note)\n")],
                vec![blank_program],
                vec![],
            ),
        )
        .unwrap_err(),
        ReviewError::BlankCommand
    );
}

fn lens_clear(report: &VerificationReviewReport, lens: ReviewLens) -> bool {
    report
        .lenses
        .iter()
        .find(|row| row.lens == lens)
        .unwrap()
        .clear
}

fn bare(
    request: &VerificationReviewRequest,
    hunks: Vec<DiffHunk>,
    evidence: Vec<ReviewEvidence>,
    stages: Vec<StageReview>,
) -> VerificationReviewSubmission {
    VerificationReviewSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        brief_sha256: Sha256Digest([0; 32]),
        diff_sha256: Sha256Digest([0; 32]),
        author_claims_pass: false,
        hunks,
        evidence,
        stages,
    }
}

fn err(request: &VerificationReviewRequest, stages: &[StageReview]) -> ReviewError {
    judge_verification_review(request, &bare(request, vec![], vec![], stages.to_vec())).unwrap_err()
}

fn reject<T: DeserializeOwned>(
    value: &serde_json::Value,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut edited = value.clone();
    edit(&mut edited);
    assert!(
        serde_json::from_value::<T>(edited).is_err(),
        "{}",
        std::any::type_name::<T>()
    );
}
