//! P18.05: coverage trace from requirement to criterion, verifier, evidence, and status.

use std::num::NonZeroU32;

use arma_domain::*;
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

const STORED_VERDICTS: &[&str] = &["status", "completion", "verdict", "covered"];

const REVISION: &str = "rev-18-05";
const SAVED_STATEMENT: &str = "The note is saved.";
const LISTED_STATEMENT: &str = "The note is listed.";
const SAVED_SOURCE: &str = "The note is saved.\nSOURCE-BYTES-NOTE-IS-SAVED\n";
const LISTED_SOURCE: &str = "The note is listed.\n";
const SAVED_ARTIFACT: &str = "ARTIFACT-BYTES-NOTE-IS-SAVED\n";
const LISTED_ARTIFACT: &str = "listed ok\n";
const MANUAL_NOTE: &str = "MANUAL-NOTE-NOT-A-PROOF";

fn gap(reason: GapReason) -> TraceStatus {
    TraceStatus::Gap { reason }
}

fn source_of(path: &str, start: u32, end: u32, bytes: &str) -> RequirementSource {
    RequirementSource {
        path: path.into(),
        start_line: start,
        end_line: end,
        bytes: bytes.into(),
    }
}

fn saved_requirement() -> CoverageRequirement {
    CoverageRequirement {
        id: "note-saved".into(),
        statement: SAVED_STATEMENT.into(),
        source: source_of("docs/requirements.md", 1, 1, SAVED_SOURCE),
    }
}

fn listed_requirement() -> CoverageRequirement {
    CoverageRequirement {
        id: "note-listed".into(),
        statement: LISTED_STATEMENT.into(),
        source: source_of("docs/requirements.md", 2, 2, LISTED_SOURCE),
    }
}

fn criterion(
    id: AcceptanceCriterionId,
    requirement_id: &str,
    statement: &str,
) -> CoverageCriterion {
    CoverageCriterion {
        criterion_id: id,
        requirement_id: requirement_id.into(),
        statement: statement.into(),
    }
}

fn verifier(id: &str, criterion_id: AcceptanceCriterionId, args: &[&str]) -> CoverageVerifier {
    CoverageVerifier {
        id: id.into(),
        criterion_id,
        program: "cargo".into(),
        args: args.iter().map(|arg| (*arg).to_string()).collect(),
    }
}

fn saved_verifier(id: AcceptanceCriterionId) -> CoverageVerifier {
    verifier("note-saved", id, &["test", "--locked", "note_saved"])
}

fn listed_verifier(id: AcceptanceCriterionId) -> CoverageVerifier {
    verifier("note-listed", id, &["test", "--locked", "note_listed"])
}

fn request(
    requirements: Vec<CoverageRequirement>,
    criteria: Vec<CoverageCriterion>,
    verifiers: Vec<CoverageVerifier>,
) -> CoverageTraceRequest {
    CoverageTraceRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: REVISION.into(),
        requirements,
        criteria,
        verifiers,
    }
}

fn saved_request(id: AcceptanceCriterionId) -> CoverageTraceRequest {
    request(
        vec![saved_requirement()],
        vec![criterion(id, "note-saved", SAVED_STATEMENT)],
        vec![saved_verifier(id)],
    )
}

fn submission(
    sample: &CoverageTraceRequest,
    evidence: Vec<CoverageEvidence>,
) -> CoverageSubmission {
    CoverageSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: sample.root_task_id,
        revision: sample.revision.clone(),
        evidence,
    }
}

fn judge(sample: &CoverageTraceRequest, evidence: Vec<CoverageEvidence>) -> CoverageTraceReport {
    judge_coverage_trace(sample, &submission(sample, evidence)).unwrap()
}

fn judge_err(sample: &CoverageTraceRequest, evidence: Vec<CoverageEvidence>) -> CoverageError {
    judge_coverage_trace(sample, &submission(sample, evidence)).unwrap_err()
}

struct Draft {
    requirement_id: String,
    criterion_id: AcceptanceCriterionId,
    verifier_id: String,
    source_path: String,
    start_line: u32,
    end_line: u32,
    source_bytes: String,
    program: String,
    args: Vec<String>,
    artifact_path: String,
    artifact_bytes: String,
    exit_code: i32,
    bind_revision: String,
    observed_revision: String,
}

impl Draft {
    fn saved(criterion_id: AcceptanceCriterionId) -> Self {
        Self::new(
            "note-saved",
            criterion_id,
            "note-saved",
            SAVED_SOURCE,
            "target/note-saved.log",
            SAVED_ARTIFACT,
            &["test", "--locked", "note_saved"],
        )
    }

    fn listed(criterion_id: AcceptanceCriterionId) -> Self {
        Self::new(
            "note-listed",
            criterion_id,
            "note-listed",
            LISTED_SOURCE,
            "target/note-listed.log",
            LISTED_ARTIFACT,
            &["test", "--locked", "note_listed"],
        )
    }

    fn new(
        requirement_id: &str,
        criterion_id: AcceptanceCriterionId,
        verifier_id: &str,
        source_bytes: &str,
        artifact_path: &str,
        artifact_bytes: &str,
        args: &[&str],
    ) -> Self {
        Self {
            requirement_id: requirement_id.into(),
            criterion_id,
            verifier_id: verifier_id.into(),
            source_path: "docs/requirements.md".into(),
            start_line: if requirement_id == "note-listed" {
                2
            } else {
                1
            },
            end_line: if requirement_id == "note-listed" {
                2
            } else {
                1
            },
            source_bytes: source_bytes.into(),
            program: "cargo".into(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            artifact_path: artifact_path.into(),
            artifact_bytes: artifact_bytes.into(),
            exit_code: 0,
            bind_revision: REVISION.into(),
            observed_revision: REVISION.into(),
        }
    }

    fn requirement_id(mut self, id: &str) -> Self {
        self.requirement_id = id.into();
        self
    }

    fn verifier_id(mut self, id: &str) -> Self {
        self.verifier_id = id.into();
        self
    }

    fn source_path(mut self, path: &str) -> Self {
        self.source_path = path.into();
        self
    }

    fn span(mut self, start: u32, end: u32) -> Self {
        self.start_line = start;
        self.end_line = end;
        self
    }

    fn source_bytes(mut self, bytes: &str) -> Self {
        self.source_bytes = bytes.into();
        self
    }

    fn program(mut self, program: &str) -> Self {
        self.program = program.into();
        self
    }

    fn args(mut self, args: &[&str]) -> Self {
        self.args = args.iter().map(|arg| (*arg).to_string()).collect();
        self
    }

    fn artifact_path(mut self, path: &str) -> Self {
        self.artifact_path = path.into();
        self
    }

    fn artifact_bytes(mut self, bytes: &str) -> Self {
        self.artifact_bytes = bytes.into();
        self
    }

    fn exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code = exit_code;
        self
    }

    fn observed_revision(mut self, revision: &str) -> Self {
        self.observed_revision = revision.into();
        self
    }

    fn evidence(self) -> CoverageEvidence {
        let claimed_source_sha256 = content_sha256(self.source_bytes.as_bytes());
        let claimed_command_sha256 = command_sha256(&self.program, &self.args).unwrap();
        let claimed_artifact_sha256 = content_sha256(self.artifact_bytes.as_bytes());
        let evidence = bind_coverage_evidence(&CoverageBind {
            revision: self.bind_revision,
            requirement_id: self.requirement_id,
            criterion_id: self.criterion_id,
            verifier_id: self.verifier_id.clone(),
            source_path: self.source_path.clone(),
            start_line: self.start_line,
            end_line: self.end_line,
            source_bytes: self.source_bytes.clone(),
            program: self.program.clone(),
            args: self.args.clone(),
            artifact_path: self.artifact_path.clone(),
            artifact_bytes: self.artifact_bytes.clone(),
            exit_code: self.exit_code,
        })
        .unwrap();
        CoverageEvidence {
            criterion_id: self.criterion_id,
            verifier_id: self.verifier_id,
            observed_revision: self.observed_revision,
            proof: CoverageProof::Exact {
                capture: Box::new(ExactEvidence {
                    source_path: self.source_path,
                    start_line: self.start_line,
                    end_line: self.end_line,
                    source_bytes: self.source_bytes,
                    program: self.program,
                    args: self.args,
                    artifact_path: self.artifact_path,
                    artifact_bytes: self.artifact_bytes,
                    exit_code: self.exit_code,
                    claimed_source_sha256,
                    claimed_command_sha256,
                    claimed_artifact_sha256,
                    evidence,
                }),
            },
        }
    }
}

fn claim(
    criterion_id: AcceptanceCriterionId,
    verifier_id: &str,
    proof: CoverageProof,
) -> CoverageEvidence {
    CoverageEvidence {
        criterion_id,
        verifier_id: verifier_id.into(),
        observed_revision: REVISION.into(),
        proof,
    }
}

fn row(report: &CoverageTraceReport, id: AcceptanceCriterionId) -> &CriterionTrace {
    report
        .criteria
        .iter()
        .find(|item| item.criterion_id == id)
        .unwrap()
}

fn requirement<'a>(report: &'a CoverageTraceReport, id: &str) -> &'a RequirementTrace {
    report
        .requirements
        .iter()
        .find(|item| item.requirement_id == id)
        .unwrap()
}

fn linked(row: &CriterionTrace) -> bool {
    row.source.is_some() && row.command.is_some() && row.artifact.is_some()
}

fn unlinked(row: &CriterionTrace) -> bool {
    row.source.is_none() && row.command.is_none() && row.artifact.is_none()
}

fn capture(row: &mut CoverageEvidence) -> &mut ExactEvidence {
    match &mut row.proof {
        CoverageProof::Exact { capture } => capture,
        CoverageProof::ModelClaim {}
        | CoverageProof::UncheckedPass {}
        | CoverageProof::ManualNote { .. } => panic!("expected exact evidence"),
    }
}

fn flip(digest: &mut Sha256Digest) {
    digest.0[0] ^= 0xff;
}

fn saved_args() -> Vec<String> {
    ["test", "--locked", "note_saved"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

#[test]
fn coverage_gaps_block_root_completion() {
    let saved_id = AcceptanceCriterionId::generate();
    let listed_id = AcceptanceCriterionId::generate();
    let open = request(
        vec![listed_requirement(), saved_requirement()],
        vec![],
        vec![],
    );
    let report = judge(&open, vec![]);
    assert_eq!(
        report
            .requirements
            .iter()
            .map(|item| item.requirement_id.as_str())
            .collect::<Vec<_>>(),
        vec!["note-listed", "note-saved"]
    );
    assert_eq!(
        requirement(&report, "note-listed").status,
        gap(GapReason::MissingCriterion)
    );
    assert!(requirement(&report, "note-listed").criterion_ids.is_empty());
    assert_eq!(
        requirement(&report, "note-saved").status,
        gap(GapReason::MissingCriterion)
    );
    assert!(report.criteria.is_empty());
    assert_eq!(report.completion, CoverageCompletion::Blocked);
    assert!(!report.completion.is_accepted());
    assert!(
        report
            .requirements
            .iter()
            .all(|item| item.status.blocks_completion())
    );

    let unverified = request(
        vec![listed_requirement(), saved_requirement()],
        vec![criterion(saved_id, "note-saved", SAVED_STATEMENT)],
        vec![],
    );
    let report = judge(&unverified, vec![]);
    assert_eq!(
        requirement(&report, "note-listed").status,
        gap(GapReason::MissingCriterion)
    );
    assert_eq!(
        requirement(&report, "note-saved").criterion_ids,
        vec![saved_id]
    );
    assert_eq!(
        requirement(&report, "note-saved").status,
        gap(GapReason::MissingVerifier)
    );
    let saved = row(&report, saved_id);
    assert_eq!(saved.verifier_id, None);
    assert!(unlinked(saved));
    assert_eq!(saved.status, gap(GapReason::MissingVerifier));
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let planned = request(
        vec![listed_requirement(), saved_requirement()],
        vec![criterion(saved_id, "note-saved", SAVED_STATEMENT)],
        vec![saved_verifier(saved_id)],
    );
    let report = judge(&planned, vec![]);
    let saved = row(&report, saved_id);
    assert_eq!(saved.verifier_id.as_deref(), Some("note-saved"));
    assert!(unlinked(saved));
    assert_eq!(saved.status, gap(GapReason::MissingEvidence));
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let report = judge(&planned, vec![Draft::saved(saved_id).evidence()]);
    assert!(row(&report, saved_id).status.is_covered());
    assert_eq!(
        requirement(&report, "note-saved").status,
        TraceStatus::Covered {}
    );
    assert_eq!(
        requirement(&report, "note-listed").status,
        gap(GapReason::MissingCriterion)
    );
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let both = request(
        vec![listed_requirement(), saved_requirement()],
        vec![
            criterion(saved_id, "note-saved", SAVED_STATEMENT),
            criterion(listed_id, "note-listed", LISTED_STATEMENT),
        ],
        vec![saved_verifier(saved_id), listed_verifier(listed_id)],
    );
    let report = judge(&both, vec![Draft::saved(saved_id).evidence()]);
    assert_eq!(report.criteria[0].criterion_id, saved_id);
    assert_eq!(report.criteria[1].criterion_id, listed_id);
    assert!(row(&report, saved_id).status.is_covered());
    assert_eq!(
        row(&report, listed_id).status,
        gap(GapReason::MissingEvidence)
    );
    assert_eq!(
        requirement(&report, "note-listed").criterion_ids,
        vec![listed_id]
    );
    assert_eq!(
        requirement(&report, "note-listed").status,
        gap(GapReason::MissingEvidence)
    );
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let report = judge(
        &both,
        vec![
            Draft::listed(listed_id).evidence(),
            Draft::saved(saved_id).evidence(),
        ],
    );
    assert!(report.completion.is_accepted());
    assert_eq!(report.criteria[0].criterion_id, saved_id);
    assert_eq!(report.criteria[1].criterion_id, listed_id);
    assert!(report.criteria.iter().all(linked));
    assert!(
        report
            .requirements
            .iter()
            .all(|item| item.status.is_covered())
    );
    assert_eq!(
        report,
        judge_coverage_trace(
            &both,
            &submission(
                &both,
                vec![
                    Draft::saved(saved_id).evidence(),
                    Draft::listed(listed_id).evidence(),
                ]
            )
        )
        .unwrap()
    );
}

#[test]
fn each_criterion_has_a_reproducible_source_command_artifact_link() {
    let id = AcceptanceCriterionId::generate();
    let mut sample = saved_request(id);
    sample.revision = format!(" {REVISION} ");
    sample.requirements[0].source.path = " docs/requirements.md ".into();
    sample.criteria[0].requirement_id = " note-saved ".into();
    sample.verifiers[0].id = " note-saved ".into();
    sample.verifiers[0].program = " cargo ".into();
    sample.verifiers[0].args = vec![" test ".into(), " --locked ".into(), " note_saved ".into()];
    let evidence = Draft::saved(id)
        .source_path(" docs/requirements.md ")
        .program(" cargo ")
        .args(&[" test ", " --locked ", " note_saved "])
        .observed_revision(" rev-18-05 ")
        .evidence();
    let report = judge(&sample, vec![evidence]);
    assert_eq!(report.revision, REVISION);
    assert!(report.completion.is_accepted());
    let traced = row(&report, id);
    assert!(traced.status.is_covered());
    assert!(!traced.status.blocks_completion());
    let source = traced.source.as_ref().unwrap();
    assert_eq!(source.path, "docs/requirements.md");
    assert_eq!(source.start_line, 1);
    assert_eq!(source.end_line, 1);
    assert_eq!(source.revision, REVISION);
    assert_eq!(source.sha256, content_sha256(SAVED_SOURCE.as_bytes()));
    let command = traced.command.as_ref().unwrap();
    assert_eq!(command.program, "cargo");
    assert_eq!(command.args, saved_args());
    assert_eq!(
        command.sha256,
        command_sha256("cargo", &saved_args()).unwrap()
    );
    let artifact = traced.artifact.as_ref().unwrap();
    assert_eq!(artifact.path, "target/note-saved.log");
    assert_eq!(artifact.sha256, content_sha256(SAVED_ARTIFACT.as_bytes()));
    let wire = serde_json::to_string(&report).unwrap();
    assert!(!wire.contains("SOURCE-BYTES-NOTE-IS-SAVED"));
    assert!(!wire.contains("ARTIFACT-BYTES-NOTE-IS-SAVED"));
    assert!(!wire.contains(SAVED_STATEMENT));
    assert_eq!(
        report,
        judge(
            &sample,
            vec![
                Draft::saved(id)
                    .source_path(" docs/requirements.md ")
                    .program(" cargo ")
                    .args(&[" test ", " --locked ", " note_saved "])
                    .observed_revision(" rev-18-05 ")
                    .evidence()
            ]
        )
    );

    let changed = Draft::saved(id)
        .artifact_bytes("ARTIFACT-BYTES-NOTE-IS-SAVED\n!")
        .evidence();
    let changed_report = judge(&saved_request(id), vec![changed]);
    assert!(changed_report.completion.is_accepted());
    assert_ne!(
        row(&changed_report, id).artifact.as_ref().unwrap().sha256,
        artifact.sha256
    );
}

#[test]
fn a_claim_or_note_is_not_coverage() {
    let saved_id = AcceptanceCriterionId::generate();
    let listed_id = AcceptanceCriterionId::generate();
    let sample = saved_request(saved_id);
    let proofs = [
        (CoverageProof::ModelClaim {}, GapReason::ModelClaim),
        (CoverageProof::UncheckedPass {}, GapReason::UncheckedPass),
        (
            CoverageProof::ManualNote {
                note: MANUAL_NOTE.into(),
            },
            GapReason::ManualNote,
        ),
    ];
    for (proof, reason) in proofs {
        let report = judge(&sample, vec![claim(saved_id, "note-saved", proof)]);
        let traced = row(&report, saved_id);
        assert_eq!(traced.status, gap(reason));
        assert!(unlinked(traced));
        assert_eq!(traced.verifier_id.as_deref(), Some("note-saved"));
        assert_eq!(report.completion, CoverageCompletion::Blocked);
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains(MANUAL_NOTE)
        );
    }

    let both = request(
        vec![saved_requirement(), listed_requirement()],
        vec![
            criterion(saved_id, "note-saved", SAVED_STATEMENT),
            criterion(listed_id, "note-listed", LISTED_STATEMENT),
        ],
        vec![saved_verifier(saved_id), listed_verifier(listed_id)],
    );
    let report = judge(
        &both,
        vec![
            Draft::saved(saved_id).evidence(),
            claim(
                listed_id,
                "note-listed",
                CoverageProof::ManualNote {
                    note: MANUAL_NOTE.into(),
                },
            ),
        ],
    );
    assert!(row(&report, saved_id).status.is_covered());
    assert_eq!(row(&report, listed_id).status, gap(GapReason::ManualNote));
    assert_eq!(
        requirement(&report, "note-listed").status,
        gap(GapReason::ManualNote)
    );
    assert_eq!(report.completion, CoverageCompletion::Blocked);
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains(MANUAL_NOTE)
    );
}

#[test]
fn tampered_stale_and_unbound_evidence_are_gaps() {
    let id = AcceptanceCriterionId::generate();
    let sample = saved_request(id);
    let mut tampered_source = Draft::saved(id).evidence();
    flip(&mut capture(&mut tampered_source).claimed_source_sha256);
    capture(&mut tampered_source).source_bytes.push(' ');
    let mut tampered_command = Draft::saved(id).evidence();
    flip(&mut capture(&mut tampered_command).claimed_command_sha256);
    let mut tampered_artifact = Draft::saved(id).evidence();
    flip(&mut capture(&mut tampered_artifact).claimed_artifact_sha256);
    let mut tampered_and_stale = Draft::saved(id).evidence();
    flip(&mut capture(&mut tampered_and_stale).claimed_artifact_sha256);
    tampered_and_stale.observed_revision = "older".into();
    let mut stale = Draft::saved(id).observed_revision("older").evidence();
    flip(&mut capture(&mut stale).evidence);
    let mut unbound = Draft::saved(id).evidence();
    flip(&mut capture(&mut unbound).evidence);
    let mut rebound_exit = Draft::saved(id).evidence();
    capture(&mut rebound_exit).exit_code = 1;

    for evidence in [
        tampered_source,
        tampered_command,
        tampered_artifact,
        tampered_and_stale,
    ] {
        let report = judge(&sample, vec![evidence]);
        let traced = row(&report, id);
        assert_eq!(traced.status, gap(GapReason::Tampered));
        assert!(unlinked(traced));
        assert_eq!(report.completion, CoverageCompletion::Blocked);
    }
    let report = judge(&sample, vec![stale]);
    assert_eq!(row(&report, id).status, gap(GapReason::StaleRevision));
    assert!(unlinked(row(&report, id)));
    let report = judge(&sample, vec![unbound]);
    assert_eq!(row(&report, id).status, gap(GapReason::UnboundEvidence));
    assert!(unlinked(row(&report, id)));
    let report = judge(&sample, vec![rebound_exit]);
    assert_eq!(row(&report, id).status, gap(GapReason::UnboundEvidence));
    assert!(unlinked(row(&report, id)));
    assert_eq!(
        requirement(&report, "note-saved").status,
        gap(GapReason::UnboundEvidence)
    );
}

#[test]
fn the_source_and_command_must_match_the_pins() {
    let id = AcceptanceCriterionId::generate();
    let sample = saved_request(id);
    let trailing = Draft::saved(id)
        .source_bytes("The note is saved.\nSOURCE-BYTES-NOTE-IS-SAVED\n ")
        .evidence();
    let span = Draft::saved(id).span(1, 2).evidence();
    let path = Draft::saved(id).source_path("docs/other.md").evidence();
    let swapped = Draft::saved(id)
        .args(&["--locked", "test", "note_saved"])
        .evidence();
    let program = Draft::saved(id).program("rustc").evidence();
    let both = Draft::saved(id)
        .source_path("docs/other.md")
        .args(&["--locked", "test", "note_saved"])
        .evidence();

    let report = judge(&sample, vec![trailing]);
    let traced = row(&report, id);
    assert_eq!(traced.status, gap(GapReason::SourceMismatch));
    assert!(traced.source.is_none());
    assert!(traced.command.is_some());
    assert!(traced.artifact.is_some());
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let report = judge(&sample, vec![span]);
    assert_eq!(row(&report, id).status, gap(GapReason::SourceMismatch));
    assert!(row(&report, id).source.is_none());
    assert!(row(&report, id).command.is_some());

    let report = judge(&sample, vec![path]);
    assert_eq!(row(&report, id).status, gap(GapReason::SourceMismatch));
    assert!(row(&report, id).source.is_none());

    let report = judge(&sample, vec![swapped]);
    let traced = row(&report, id);
    assert_eq!(traced.status, gap(GapReason::CommandMismatch));
    assert!(traced.source.is_some());
    assert!(traced.command.is_none());
    assert!(traced.artifact.is_some());
    assert_eq!(
        traced.source.as_ref().unwrap().sha256,
        content_sha256(SAVED_SOURCE.as_bytes())
    );

    let report = judge(&sample, vec![program]);
    assert_eq!(row(&report, id).status, gap(GapReason::CommandMismatch));
    assert!(row(&report, id).command.is_none());
    assert!(row(&report, id).source.is_some());

    let report = judge(&sample, vec![both]);
    let traced = row(&report, id);
    assert_eq!(traced.status, gap(GapReason::SourceMismatch));
    assert!(traced.source.is_none());
    assert!(traced.command.is_none());
    assert!(traced.artifact.is_some());
}

#[test]
fn a_failing_exit_keeps_the_link_and_blocks() {
    let id = AcceptanceCriterionId::generate();
    let sample = saved_request(id);
    let report = judge(&sample, vec![Draft::saved(id).exit_code(1).evidence()]);
    let traced = row(&report, id);
    assert_eq!(traced.status, TraceStatus::Failed {});
    assert!(traced.status.blocks_completion());
    assert!(linked(traced));
    assert_eq!(
        traced.source.as_ref().unwrap().sha256,
        content_sha256(SAVED_SOURCE.as_bytes())
    );
    assert_eq!(
        traced.command.as_ref().unwrap().sha256,
        command_sha256("cargo", &saved_args()).unwrap()
    );
    assert_eq!(
        traced.artifact.as_ref().unwrap().sha256,
        content_sha256(SAVED_ARTIFACT.as_bytes())
    );
    assert_eq!(
        requirement(&report, "note-saved").status,
        TraceStatus::Failed {}
    );
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let mismatched = Draft::saved(id)
        .exit_code(1)
        .source_bytes("The note is saved.\nSOURCE-BYTES-NOTE-IS-SAVED\n ")
        .evidence();
    let report = judge(&sample, vec![mismatched]);
    let traced = row(&report, id);
    assert_eq!(traced.status, gap(GapReason::SourceMismatch));
    assert!(traced.source.is_none());
    assert!(traced.command.is_some());
    assert!(traced.artifact.is_some());
}

#[test]
fn one_open_criterion_blocks_its_requirement() {
    let first = AcceptanceCriterionId::generate();
    let second = AcceptanceCriterionId::generate();
    let sample = request(
        vec![saved_requirement()],
        vec![
            criterion(first, "note-saved", SAVED_STATEMENT),
            criterion(
                second,
                "note-saved",
                "The saved note is still the saved note.",
            ),
        ],
        vec![
            saved_verifier(first),
            verifier("note-saved-again", second, &["test", "note_saved_again"]),
        ],
    );
    let failed = Draft::saved(first).exit_code(1).evidence();
    let report = judge(&sample, vec![failed]);
    assert_eq!(row(&report, first).status, TraceStatus::Failed {});
    assert!(linked(row(&report, first)));
    assert_eq!(row(&report, second).status, gap(GapReason::MissingEvidence));
    assert!(unlinked(row(&report, second)));
    assert_eq!(
        requirement(&report, "note-saved").criterion_ids,
        vec![first, second]
    );
    assert_eq!(
        requirement(&report, "note-saved").status,
        gap(GapReason::MissingEvidence)
    );
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let covered = judge(
        &sample,
        vec![
            Draft::saved(first).evidence(),
            Draft::saved(second)
                .verifier_id("note-saved-again")
                .args(&["test", "note_saved_again"])
                .artifact_path("target/note-saved-again.log")
                .evidence(),
        ],
    );
    assert!(covered.completion.is_accepted());
    assert_eq!(
        requirement(&covered, "note-saved").status,
        TraceStatus::Covered {}
    );
    assert!(covered.criteria.iter().all(linked));
}

#[test]
fn a_link_does_not_cover_a_different_criterion() {
    let saved_id = AcceptanceCriterionId::generate();
    let listed_id = AcceptanceCriterionId::generate();
    let sample = request(
        vec![saved_requirement(), listed_requirement()],
        vec![
            criterion(saved_id, "note-saved", SAVED_STATEMENT),
            criterion(listed_id, "note-listed", LISTED_STATEMENT),
        ],
        vec![
            verifier("note-saved", saved_id, &["test", "--locked", "note_saved"]),
            verifier(
                "note-listed",
                listed_id,
                &["test", "--locked", "note_saved"],
            ),
        ],
    );
    let saved = Draft::saved(saved_id).evidence();
    let listed = Draft::listed(listed_id)
        .args(&["test", "--locked", "note_saved"])
        .evidence();
    let mut swapped_saved = saved.clone();
    let mut swapped_listed = listed.clone();
    capture(&mut swapped_saved).evidence = capture(&mut listed.clone()).evidence;
    capture(&mut swapped_listed).evidence = capture(&mut saved.clone()).evidence;
    let report = judge(&sample, vec![swapped_saved, swapped_listed]);
    assert_eq!(
        row(&report, saved_id).status,
        gap(GapReason::UnboundEvidence)
    );
    assert_eq!(
        row(&report, listed_id).status,
        gap(GapReason::UnboundEvidence)
    );
    assert!(unlinked(row(&report, saved_id)));
    assert!(unlinked(row(&report, listed_id)));
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let wrong_requirement = Draft::listed(listed_id)
        .requirement_id("note-saved")
        .args(&["test", "--locked", "note_saved"])
        .evidence();
    let report = judge(
        &sample,
        vec![Draft::saved(saved_id).evidence(), wrong_requirement],
    );
    assert!(row(&report, saved_id).status.is_covered());
    assert_eq!(
        row(&report, listed_id).status,
        gap(GapReason::UnboundEvidence)
    );
    assert_eq!(report.completion, CoverageCompletion::Blocked);

    let foreign_source = Draft::listed(listed_id)
        .source_bytes(SAVED_SOURCE)
        .span(1, 1)
        .args(&["test", "--locked", "note_saved"])
        .evidence();
    let report = judge(
        &sample,
        vec![Draft::saved(saved_id).evidence(), foreign_source],
    );
    assert!(row(&report, saved_id).status.is_covered());
    assert_eq!(
        row(&report, listed_id).status,
        gap(GapReason::SourceMismatch)
    );
    assert!(row(&report, listed_id).source.is_none());
    assert_eq!(report.completion, CoverageCompletion::Blocked);
}

#[test]
fn records_reject_private_reasoning_and_a_stored_status() {
    let id = AcceptanceCriterionId::generate();
    let sample = saved_request(id);
    let evidence = vec![Draft::saved(id).evidence()];
    let submitted = submission(&sample, evidence.clone());
    let report = judge_coverage_trace(&sample, &submitted).unwrap();
    assert_eq!(judge(&sample, evidence), report);
    let restored: CoverageTraceReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let request_wire = serde_json::to_value(&sample).unwrap();
    let submission_wire = serde_json::to_value(&submitted).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    for key in PRIVATE_KEYS.iter().chain(STORED_VERDICTS) {
        reject::<CoverageTraceRequest>(&request_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<CoverageTraceRequest>(&request_wire, |value| {
            value["requirements"][0][key] = json!("hidden");
        });
        reject::<CoverageTraceRequest>(&request_wire, |value| {
            value["requirements"][0]["source"][key] = json!("hidden");
        });
        reject::<CoverageTraceRequest>(&request_wire, |value| {
            value["criteria"][0][key] = json!("hidden");
        });
        reject::<CoverageTraceRequest>(&request_wire, |value| {
            value["verifiers"][0][key] = json!("hidden");
        });
        reject::<CoverageSubmission>(&submission_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<CoverageSubmission>(&submission_wire, |value| {
            value["evidence"][0][key] = json!("hidden");
        });
        reject::<CoverageSubmission>(&submission_wire, |value| {
            value["evidence"][0]["proof"][key] = json!("hidden");
        });
        reject::<CoverageSubmission>(&submission_wire, |value| {
            value["evidence"][0]["proof"]["capture"][key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value["requirements"][0][key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value["criteria"][0][key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value["criteria"][0]["source"][key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value["criteria"][0]["command"][key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value["criteria"][0]["artifact"][key] = json!("hidden");
        });
        reject::<CoverageTraceReport>(&report_wire, |value| {
            value["criteria"][0]["status"][key] = json!("hidden");
        });
    }
    assert!(serde_json::from_str::<TraceStatus>(r#"{"kind":"passed"}"#).is_err());
    assert!(
        serde_json::from_str::<TraceStatus>(r#"{"kind":"covered","reason":"tampered"}"#).is_err()
    );
    assert!(serde_json::from_str::<GapReason>(r#""skipped""#).is_err());
    assert!(serde_json::from_str::<CoverageProof>(r#"{"kind":"guess"}"#).is_err());
    assert!(serde_json::from_str::<CoverageCompletion>(r#""complete""#).is_err());

    let mut bad_schema = sample.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_err(&bad_schema, vec![]),
        CoverageError::UnsupportedSchema(_)
    ));
}

#[test]
fn malformed_requests_are_rejected() {
    let id = AcceptanceCriterionId::generate();
    let other = AcceptanceCriterionId::generate();
    let sample = saved_request(id);

    let mut blank_revision = sample.clone();
    blank_revision.revision = "  ".into();
    assert_eq!(
        judge_err(&blank_revision, vec![]),
        CoverageError::BlankRevision
    );

    assert_eq!(
        judge_err(&request(vec![], vec![], vec![]), vec![]),
        CoverageError::EmptyRequirements
    );
    assert_eq!(
        judge_err(
            &request(
                vec![],
                vec![criterion(id, "note-saved", SAVED_STATEMENT)],
                vec![],
            ),
            vec![]
        ),
        CoverageError::EmptyRequirements
    );

    let mut bad_id = sample.clone();
    bad_id.requirements[0].id = "bad id".into();
    assert_eq!(
        judge_err(&bad_id, vec![]),
        CoverageError::InvalidRequirementId("bad id".into())
    );
    bad_id.requirements[0].id = "bad_id".into();
    assert_eq!(
        judge_err(&bad_id, vec![]),
        CoverageError::InvalidRequirementId("bad_id".into())
    );
    bad_id.requirements[0].id = "bad-".into();
    assert_eq!(
        judge_err(&bad_id, vec![]),
        CoverageError::InvalidRequirementId("bad-".into())
    );

    let mut duplicate = sample.clone();
    duplicate.requirements.push(saved_requirement());
    assert_eq!(
        judge_err(&duplicate, vec![]),
        CoverageError::DuplicateRequirement("note-saved".into())
    );

    let mut blank_statement = sample.clone();
    blank_statement.requirements[0].statement = "  ".into();
    assert_eq!(
        judge_err(&blank_statement, vec![]),
        CoverageError::BlankStatement("note-saved".into())
    );
    let mut missing_statement = sample.clone();
    missing_statement.requirements[0].statement = "The note is SAVED.".into();
    assert_eq!(
        judge_err(&missing_statement, vec![]),
        CoverageError::StatementNotInSource("note-saved".into())
    );
    let mut empty_source = sample.clone();
    empty_source.requirements[0].source.bytes.clear();
    assert_eq!(
        judge_err(&empty_source, vec![]),
        CoverageError::EmptySource("note-saved".into())
    );
    let mut blank_path = sample.clone();
    blank_path.requirements[0].source.path = " ".into();
    assert_eq!(
        judge_err(&blank_path, vec![]),
        CoverageError::BlankSourcePath
    );
    let mut zero_span = sample.clone();
    zero_span.requirements[0].source.start_line = 0;
    assert_eq!(
        judge_err(&zero_span, vec![]),
        CoverageError::InvalidSpan { start: 0, end: 1 }
    );
    let mut backward_span = sample.clone();
    backward_span.requirements[0].source.start_line = 3;
    backward_span.requirements[0].source.end_line = 2;
    assert_eq!(
        judge_err(&backward_span, vec![]),
        CoverageError::InvalidSpan { start: 3, end: 2 }
    );

    let mut duplicate_criterion = sample.clone();
    duplicate_criterion
        .criteria
        .push(criterion(id, "note-saved", SAVED_STATEMENT));
    assert_eq!(
        judge_err(&duplicate_criterion, vec![]),
        CoverageError::DuplicateCriterion(id)
    );
    let mut blank_criterion = sample.clone();
    blank_criterion.criteria[0].statement = " ".into();
    assert_eq!(
        judge_err(&blank_criterion, vec![]),
        CoverageError::BlankCriterionStatement(id)
    );
    let mut unknown_requirement = sample.clone();
    unknown_requirement.criteria[0].requirement_id = "other-note".into();
    assert_eq!(
        judge_err(&unknown_requirement, vec![]),
        CoverageError::UnknownRequirement {
            criterion: id,
            requirement: "other-note".into(),
        }
    );
    let mut unslugged = sample.clone();
    unslugged.criteria[0].requirement_id = "other note".into();
    assert_eq!(
        judge_err(&unslugged, vec![]),
        CoverageError::UnknownRequirement {
            criterion: id,
            requirement: "other note".into(),
        }
    );

    let mut bad_verifier = sample.clone();
    bad_verifier.verifiers[0].id = "bad id".into();
    assert_eq!(
        judge_err(&bad_verifier, vec![]),
        CoverageError::InvalidVerifierId("bad id".into())
    );
    let mut duplicate_verifier = sample.clone();
    duplicate_verifier.verifiers.push(saved_verifier(id));
    assert_eq!(
        judge_err(&duplicate_verifier, vec![]),
        CoverageError::DuplicateVerifier("note-saved".into())
    );
    let mut second = sample.clone();
    second
        .criteria
        .push(criterion(other, "note-saved", SAVED_STATEMENT));
    second
        .verifiers
        .push(verifier("note-saved-again", id, &["test"]));
    assert_eq!(
        judge_err(&second, vec![]),
        CoverageError::DuplicateVerifierForCriterion(id)
    );
    let mut unknown_criterion = sample.clone();
    unknown_criterion.verifiers[0].criterion_id = other;
    assert_eq!(
        judge_err(&unknown_criterion, vec![]),
        CoverageError::UnknownCriterion(other)
    );
    let mut blank_program = sample.clone();
    blank_program.verifiers[0].program = " ".into();
    assert_eq!(
        judge_err(&blank_program, vec![]),
        CoverageError::BlankCommand
    );
    let mut blank_arg = sample.clone();
    blank_arg.verifiers[0].args = vec!["test".into(), " ".into()];
    assert_eq!(judge_err(&blank_arg, vec![]), CoverageError::BlankArgument);

    let mut submitted = submission(&sample, vec![]);
    submitted.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_coverage_trace(&sample, &submitted).unwrap_err(),
        CoverageError::UnsupportedSchema(_)
    ));
    submitted.schema_version = SchemaVersion::V1;
    submitted.root_task_id = RootTaskId::generate();
    assert!(matches!(
        judge_coverage_trace(&sample, &submitted).unwrap_err(),
        CoverageError::RootMismatch { .. }
    ));
    let mut revised = submission(&sample, vec![]);
    revised.revision = "other".into();
    assert_eq!(
        judge_coverage_trace(&sample, &revised).unwrap_err(),
        CoverageError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );
    revised.revision = " ".into();
    assert_eq!(
        judge_coverage_trace(&sample, &revised).unwrap_err(),
        CoverageError::BlankRevision
    );
}

#[test]
fn malformed_evidence_is_rejected() {
    let saved_id = AcceptanceCriterionId::generate();
    let listed_id = AcceptanceCriterionId::generate();
    let sample = request(
        vec![saved_requirement(), listed_requirement()],
        vec![
            criterion(saved_id, "note-saved", SAVED_STATEMENT),
            criterion(listed_id, "note-listed", LISTED_STATEMENT),
        ],
        vec![saved_verifier(saved_id), listed_verifier(listed_id)],
    );
    let unknown = AcceptanceCriterionId::generate();
    assert_eq!(
        judge_err(&sample, vec![Draft::saved(unknown).evidence()]),
        CoverageError::UnknownEvidence(unknown)
    );
    let row = Draft::saved(saved_id).evidence();
    assert_eq!(
        judge_err(&sample, vec![row.clone(), row]),
        CoverageError::DuplicateEvidence(saved_id)
    );

    let unverified = request(
        vec![saved_requirement()],
        vec![criterion(saved_id, "note-saved", SAVED_STATEMENT)],
        vec![],
    );
    assert_eq!(
        judge_err(&unverified, vec![Draft::saved(saved_id).evidence()]),
        CoverageError::UnexpectedEvidence(saved_id)
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::saved(saved_id).verifier_id("note-listed").evidence()]
        ),
        CoverageError::VerifierMismatch {
            criterion: saved_id,
            verifier: "note-listed".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![
                Draft::saved(saved_id)
                    .verifier_id("missing-verifier")
                    .evidence()
            ]
        ),
        CoverageError::UnknownVerifier {
            criterion: saved_id,
            verifier: "missing-verifier".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![claim(saved_id, "bad id", CoverageProof::ModelClaim {})]
        ),
        CoverageError::InvalidVerifierId("bad id".into())
    );

    let mut blank_artifact = Draft::saved(saved_id).evidence();
    capture(&mut blank_artifact).artifact_path = " ".into();
    assert_eq!(
        judge_err(&sample, vec![blank_artifact]),
        CoverageError::BlankArtifactPath
    );
    let mut blank_source = Draft::saved(saved_id).evidence();
    capture(&mut blank_source).source_path = " ".into();
    assert_eq!(
        judge_err(&sample, vec![blank_source]),
        CoverageError::BlankSourcePath
    );
    let mut zero_span = Draft::saved(saved_id).evidence();
    capture(&mut zero_span).start_line = 0;
    assert_eq!(
        judge_err(&sample, vec![zero_span]),
        CoverageError::InvalidSpan { start: 0, end: 1 }
    );
    let mut backward = Draft::saved(saved_id).evidence();
    capture(&mut backward).end_line = 0;
    assert_eq!(
        judge_err(&sample, vec![backward]),
        CoverageError::InvalidSpan { start: 1, end: 0 }
    );
    let mut blank_program = Draft::saved(saved_id).evidence();
    capture(&mut blank_program).program = " ".into();
    assert_eq!(
        judge_err(&sample, vec![blank_program]),
        CoverageError::BlankCommand
    );
    let mut blank_arg = Draft::saved(saved_id).evidence();
    capture(&mut blank_arg).args[1] = " ".into();
    assert_eq!(
        judge_err(&sample, vec![blank_arg]),
        CoverageError::BlankArgument
    );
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
