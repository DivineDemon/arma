//! P18.10: invalidate verification when source, dependencies, config, or model policy change.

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

const STORED_VERDICTS: &[&str] = &["completion", "verdict", "accepted", "invalidated", "status"];

const REVISION: &str = "rev-18-10";
const MERGED: &str = "rev-18-10-merged";
const PRIOR: &str = "rev-18-10-prior";
const ARTIFACT: &str = "ARTIFACT-BYTES-DO-NOT-COPY\n";
const SIGNATURE: &str = "SIG-MARKER-DO-NOT-COPY";
const SOURCE_V1: &[u8] = b"src/lib.rs fn answer() -> i32 { 1 }\n";
const SOURCE_V2: &[u8] = b"src/lib.rs fn answer() -> i32 { 2 }\n";
const DEPS_V1: &[u8] = b"serde 1.0.230\n";
const DEPS_V2: &[u8] = b"serde 1.0.231\n";
const CONFIG_V1: &[u8] = b"timeout=30\n";
const CONFIG_V2: &[u8] = b"timeout=5\n";
const POLICY_V1: &[u8] = b"model=sol effort=high\n";
const POLICY_V2: &[u8] = b"model=sol effort=low\n";
const INPUT_A: &[u8] = b"input: case-a\n";
const INPUT_B: &[u8] = b"input: case-b\n";

fn base_pins() -> VerificationPins {
    VerificationPins {
        source_sha256: content_sha256(SOURCE_V1),
        dependency_sha256: content_sha256(DEPS_V1),
        dependencies_known: true,
        config_sha256: content_sha256(CONFIG_V1),
        model_policy_sha256: content_sha256(POLICY_V1),
        input_sha256: content_sha256(INPUT_A),
    }
}

fn request(
    checks: &[&str],
    pins: VerificationPins,
    integration: Option<IntegrationEvent>,
) -> InvalidationRequest {
    InvalidationRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: REVISION.into(),
        pins,
        checks: checks.iter().map(|check| (*check).to_string()).collect(),
        integration,
    }
}

fn submission(sample: &InvalidationRequest, offers: Vec<ProofOffer>) -> InvalidationSubmission {
    InvalidationSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: sample.root_task_id,
        revision: sample.revision.clone(),
        offers,
    }
}

fn judge(sample: &InvalidationRequest, offers: Vec<ProofOffer>) -> InvalidationReport {
    judge_verification_invalidation(sample, &submission(sample, offers)).unwrap()
}

fn judge_err(sample: &InvalidationRequest, offers: Vec<ProofOffer>) -> InvalidationError {
    judge_verification_invalidation(sample, &submission(sample, offers)).unwrap_err()
}

fn merge(prior: &str) -> IntegrationEvent {
    IntegrationEvent::Merge {
        prior_revision: prior.into(),
    }
}

fn repair(prior: &str, check: &str, signature: &str) -> IntegrationEvent {
    IntegrationEvent::Repair {
        prior_revision: prior.into(),
        check_id: check.into(),
        signature: signature.into(),
    }
}

fn blocked(reason: BlockReason) -> CheckDisposition {
    CheckDisposition::Blocked { reason }
}

fn row<'a>(report: &'a InvalidationReport, id: &str) -> &'a CheckJudgment {
    report
        .checks
        .iter()
        .find(|check| check.check_id == id)
        .unwrap_or_else(|| panic!("missing check {id}"))
}

fn assert_blocked(
    report: &InvalidationReport,
    id: &str,
    reason: BlockReason,
    stale_green: bool,
    causes: &[InvalidationCause],
) {
    let found = row(report, id);
    assert_eq!(found.disposition, blocked(reason), "{id} {reason:?}");
    assert_eq!(found.stale_green, stale_green, "{id}");
    assert_eq!(found.causes.as_slice(), causes, "{id}");
}

fn hides_markers(report: &InvalidationReport) {
    let wire = serde_json::to_string(report).unwrap();
    assert!(!wire.contains(ARTIFACT), "{wire}");
    assert!(!wire.contains(SIGNATURE), "{wire}");
}

#[derive(Clone)]
struct Draft {
    check_id: String,
    kind: RecordKind,
    origin_check_id: String,
    exit_code: i32,
    revision: String,
    pins: VerificationPins,
    executed: bool,
    replayed_check: String,
    replayed_signature: String,
    artifact_bytes: String,
    claimed: Option<Sha256Digest>,
    evidence: Option<Sha256Digest>,
}

impl Draft {
    fn recorded(
        check: &str,
        kind: RecordKind,
        origin: &str,
        pins: VerificationPins,
        executed: bool,
    ) -> Self {
        Self {
            check_id: check.into(),
            kind,
            origin_check_id: origin.into(),
            exit_code: 0,
            revision: REVISION.into(),
            pins,
            executed,
            replayed_check: String::new(),
            replayed_signature: String::new(),
            artifact_bytes: ARTIFACT.into(),
            claimed: None,
            evidence: None,
        }
    }

    fn cached(check: &str, pins: VerificationPins) -> Self {
        Self::recorded(check, RecordKind::Cached, check, pins, false)
    }

    fn retest(check: &str, pins: VerificationPins) -> Self {
        Self::recorded(check, RecordKind::Retest, check, pins, true)
    }

    fn reuse(check: &str, origin: &str, pins: VerificationPins) -> Self {
        Self::recorded(check, RecordKind::Reuse, origin, pins, false)
    }

    fn revision(mut self, revision: &str) -> Self {
        self.revision = revision.into();
        self
    }

    fn exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code = exit_code;
        self
    }

    fn executed(mut self, executed: bool) -> Self {
        self.executed = executed;
        self
    }

    fn replay(mut self, check: &str, signature: &str) -> Self {
        self.replayed_check = check.into();
        self.replayed_signature = signature.into();
        self
    }

    fn artifact(mut self, bytes: &str) -> Self {
        self.artifact_bytes = bytes.into();
        self
    }

    fn bind_input(&self) -> InvalidationBind {
        InvalidationBind {
            revision: self.revision.clone(),
            check_id: self.check_id.clone(),
            kind: self.kind,
            origin_check_id: self.origin_check_id.clone(),
            exit_code: self.exit_code,
            pins: self.pins,
            executed: self.executed,
            replayed_check: self.replayed_check.clone(),
            replayed_signature: self.replayed_signature.clone(),
            artifact_bytes: self.artifact_bytes.clone(),
        }
    }

    fn freeze(mut self) -> Self {
        self.claimed = Some(content_sha256(self.artifact_bytes.as_bytes()));
        self.evidence = Some(bind_invalidation_evidence(&self.bind_input()).unwrap());
        self
    }

    fn corrupt_evidence(mut self) -> Self {
        let mut digest = bind_invalidation_evidence(&self.bind_input()).unwrap();
        digest.0[0] ^= 0xff;
        self.evidence = Some(digest);
        self
    }

    fn claim(mut self, digest: Sha256Digest) -> Self {
        self.claimed = Some(digest);
        self
    }

    fn offer(&self) -> ProofOffer {
        let claimed = self
            .claimed
            .unwrap_or_else(|| content_sha256(self.artifact_bytes.as_bytes()));
        let evidence = self
            .evidence
            .unwrap_or_else(|| bind_invalidation_evidence(&self.bind_input()).unwrap());
        self.proof(claimed, evidence)
    }

    /// Build an offer without binding. Structural rejects never reach the digest.
    fn unbound(&self) -> ProofOffer {
        let claimed = self
            .claimed
            .unwrap_or_else(|| content_sha256(b"unbound-claim"));
        let evidence = self
            .evidence
            .unwrap_or_else(|| content_sha256(b"unbound-evidence"));
        self.proof(claimed, evidence)
    }

    fn proof(&self, claimed: Sha256Digest, evidence: Sha256Digest) -> ProofOffer {
        let body = Box::new(RecordedProof {
            origin_check_id: self.origin_check_id.clone(),
            exit_code: self.exit_code,
            observed_revision: self.revision.clone(),
            pins: self.pins,
            executed: self.executed,
            replayed_check: self.replayed_check.clone(),
            replayed_signature: self.replayed_signature.clone(),
            artifact_bytes: self.artifact_bytes.clone(),
            claimed_artifact_sha256: claimed,
            evidence,
        });
        let proof = match self.kind {
            RecordKind::Cached => OfferedProof::Cached { body },
            RecordKind::Retest => OfferedProof::Retest { body },
            RecordKind::Reuse => OfferedProof::Reuse { body },
        };
        ProofOffer {
            check_id: self.check_id.clone(),
            proof,
        }
    }
}

fn claim(check: &str) -> ProofOffer {
    ProofOffer {
        check_id: check.into(),
        proof: OfferedProof::ModelClaim {},
    }
}

fn unchecked(check: &str) -> ProofOffer {
    ProofOffer {
        check_id: check.into(),
        proof: OfferedProof::UncheckedPass {},
    }
}

#[test]
fn a_matching_green_artifact_completes_an_unchanged_task() {
    let pins = base_pins();
    let mut sample = request(&[" suite "], pins, None);
    sample.revision = " rev-18-10 ".into();
    let cached = Draft::cached(" suite ", pins).offer();
    let report = judge(&sample, vec![cached.clone()]);
    let again = judge(&sample, vec![cached]);
    assert_eq!(again, report);
    assert_eq!(report.revision, REVISION);
    assert_eq!(report.checks.len(), 1);
    assert_eq!(report.checks[0].check_id, "suite");
    assert_eq!(report.checks[0].disposition, CheckDisposition::Cached {});
    assert!(report.checks[0].causes.is_empty());
    assert!(!report.checks[0].stale_green);
    assert_eq!(report.causes, Vec::<InvalidationCause>::new());
    assert_eq!(report.completion, InvalidationCompletion::Accepted);
    hides_markers(&report);
    let restored: InvalidationReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let red = judge(
        &sample,
        vec![Draft::cached("suite", pins).exit_code(1).offer()],
    );
    assert_blocked(&red, "suite", BlockReason::NotGreen, false, &[]);
    assert_eq!(red.completion, InvalidationCompletion::Blocked);

    let claimed = judge(
        &sample,
        vec![claim("suite"), Draft::cached("suite", pins).offer()],
    );
    assert_blocked(&claimed, "suite", BlockReason::ModelClaim, false, &[]);
    assert_eq!(claimed.completion, InvalidationCompletion::Blocked);

    let unchecked = judge(&sample, vec![unchecked("suite")]);
    assert_blocked(&unchecked, "suite", BlockReason::UncheckedPass, false, &[]);

    let missing = judge(&sample, vec![]);
    assert_blocked(&missing, "suite", BlockReason::MissingEvidence, false, &[]);
}

#[test]
fn source_dependency_config_and_model_policy_changes_invalidate_a_green_artifact() {
    let pins = base_pins();
    let cached = Draft::cached("suite", pins).offer();

    let mut source = pins;
    source.source_sha256 = content_sha256(SOURCE_V2);
    let report = judge(&request(&["suite"], source, None), vec![cached.clone()]);
    assert_blocked(
        &report,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );
    assert_eq!(report.causes, vec![InvalidationCause::Source]);
    assert_eq!(report.completion, InvalidationCompletion::Blocked);
    hides_markers(&report);

    let mut dependencies = pins;
    dependencies.dependency_sha256 = content_sha256(DEPS_V2);
    let report = judge(
        &request(&["suite"], dependencies, None),
        vec![cached.clone()],
    );
    assert_blocked(
        &report,
        "suite",
        BlockReason::DependencyChanged,
        true,
        &[InvalidationCause::Dependency],
    );

    let mut config = pins;
    config.config_sha256 = content_sha256(CONFIG_V2);
    let report = judge(&request(&["suite"], config, None), vec![cached.clone()]);
    assert_blocked(
        &report,
        "suite",
        BlockReason::ConfigChanged,
        true,
        &[InvalidationCause::Config],
    );

    let mut policy = pins;
    policy.model_policy_sha256 = content_sha256(POLICY_V2);
    let report = judge(&request(&["suite"], policy, None), vec![cached.clone()]);
    assert_blocked(
        &report,
        "suite",
        BlockReason::ModelPolicyChanged,
        true,
        &[InvalidationCause::ModelPolicy],
    );

    let mut both = pins;
    both.source_sha256 = content_sha256(SOURCE_V2);
    both.config_sha256 = content_sha256(CONFIG_V2);
    let report = judge(&request(&["suite"], both, None), vec![cached]);
    assert_blocked(
        &report,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );

    let red = judge(
        &request(&["suite"], source, None),
        vec![Draft::cached("suite", pins).exit_code(1).offer()],
    );
    assert_blocked(
        &red,
        "suite",
        BlockReason::SourceChanged,
        false,
        &[InvalidationCause::Source],
    );
}

#[test]
fn a_stale_green_artifact_cannot_complete_a_changed_task() {
    let pins = base_pins();
    let mut changed = pins;
    changed.source_sha256 = content_sha256(SOURCE_V2);
    let sample = request(&["suite", "lint"], changed, None);
    let report = judge(
        &sample,
        vec![
            Draft::cached("suite", pins).offer(),
            Draft::cached("lint", changed).offer(),
        ],
    );
    assert_eq!(
        report
            .checks
            .iter()
            .map(|check| check.check_id.as_str())
            .collect::<Vec<_>>(),
        vec!["suite", "lint"]
    );
    assert_blocked(
        &report,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );
    assert_eq!(
        row(&report, "lint").disposition,
        CheckDisposition::Cached {}
    );
    assert!(!row(&report, "lint").stale_green);
    assert_eq!(report.causes, vec![InvalidationCause::Source]);
    assert_eq!(report.completion, InvalidationCompletion::Blocked);

    let stale = judge(
        &request(&["suite"], changed, None),
        vec![Draft::cached("suite", pins).revision(PRIOR).offer()],
    );
    assert_blocked(
        &stale,
        "suite",
        BlockReason::StaleRevision,
        true,
        &[InvalidationCause::Revision],
    );
    assert_eq!(stale.completion, InvalidationCompletion::Blocked);
}

#[test]
fn unknown_dependencies_defeat_reuse_and_a_fresh_retest_can_pass() {
    let pins = base_pins();
    let mut unknown = pins;
    unknown.dependencies_known = false;
    let mut cache_unknown = pins;
    cache_unknown.dependencies_known = false;

    let known_task = judge(
        &request(&["suite"], pins, None),
        vec![Draft::cached("suite", cache_unknown).offer()],
    );
    assert_blocked(
        &known_task,
        "suite",
        BlockReason::UnknownDependencies,
        true,
        &[InvalidationCause::UnknownDependencies],
    );

    let unknown_cache = judge(
        &request(&["suite"], unknown, None),
        vec![Draft::cached("suite", cache_unknown).offer()],
    );
    assert_blocked(
        &unknown_cache,
        "suite",
        BlockReason::UnknownDependencies,
        true,
        &[InvalidationCause::UnknownDependencies],
    );

    let unknown_reuse = judge(
        &request(&["suite"], unknown, None),
        vec![Draft::reuse("suite", "other", cache_unknown).offer()],
    );
    assert_blocked(
        &unknown_reuse,
        "suite",
        BlockReason::UnknownDependencies,
        true,
        &[InvalidationCause::UnknownDependencies],
    );

    let mut retest_pins = unknown;
    retest_pins.dependency_sha256 = content_sha256(DEPS_V2);
    let fresh = judge(
        &request(&["suite"], unknown, None),
        vec![Draft::retest("suite", retest_pins).offer()],
    );
    assert_eq!(
        row(&fresh, "suite").disposition,
        CheckDisposition::Retested {}
    );
    assert!(row(&fresh, "suite").causes.is_empty());
    assert!(!row(&fresh, "suite").stale_green);
    assert_eq!(fresh.completion, InvalidationCompletion::Accepted);

    let claimed_known = judge(
        &request(&["suite"], unknown, None),
        vec![Draft::retest("suite", pins).offer()],
    );
    assert_blocked(
        &claimed_known,
        "suite",
        BlockReason::UnknownDependencies,
        true,
        &[InvalidationCause::UnknownDependencies],
    );

    let claimed_unknown = judge(
        &request(&["suite"], pins, None),
        vec![Draft::retest("suite", cache_unknown).offer()],
    );
    assert_blocked(
        &claimed_unknown,
        "suite",
        BlockReason::UnknownDependencies,
        true,
        &[InvalidationCause::UnknownDependencies],
    );
}

#[test]
fn unrelated_proof_reuse_requires_matching_inputs() {
    let pins = base_pins();
    let mut other_input = pins;
    other_input.input_sha256 = content_sha256(INPUT_B);
    let mismatched = judge(
        &request(&["suite"], pins, None),
        vec![Draft::reuse("suite", "other", other_input).offer()],
    );
    assert_blocked(
        &mismatched,
        "suite",
        BlockReason::InputMismatch,
        true,
        &[InvalidationCause::Inputs],
    );
    assert_eq!(mismatched.completion, InvalidationCompletion::Blocked);
    assert!(!matches!(
        row(&mismatched, "suite").disposition,
        CheckDisposition::Reused { .. }
    ));

    let reused = judge(
        &request(&["suite"], pins, None),
        vec![Draft::reuse("suite", "other", pins).offer()],
    );
    assert_eq!(
        row(&reused, "suite").disposition,
        CheckDisposition::Reused {
            origin_check_id: "other".into(),
        }
    );
    assert!(row(&reused, "suite").causes.is_empty());
    assert!(!row(&reused, "suite").stale_green);
    assert_eq!(reused.completion, InvalidationCompletion::Accepted);
    hides_markers(&reused);

    let mut other_policy = pins;
    other_policy.model_policy_sha256 = content_sha256(POLICY_V2);
    let policy = judge(
        &request(&["suite"], pins, None),
        vec![Draft::reuse("suite", "other", other_policy).offer()],
    );
    assert_blocked(
        &policy,
        "suite",
        BlockReason::ModelPolicyChanged,
        true,
        &[InvalidationCause::ModelPolicy],
    );

    let mut other_source = pins;
    other_source.source_sha256 = content_sha256(SOURCE_V2);
    let source = judge(
        &request(&["suite"], pins, None),
        vec![Draft::reuse("suite", "other", other_source).offer()],
    );
    assert_blocked(
        &source,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );

    let saved = judge(
        &request(&["suite"], pins, None),
        vec![
            Draft::cached("suite", other_source).offer(),
            Draft::reuse("suite", "other", pins).offer(),
        ],
    );
    assert_eq!(
        row(&saved, "suite").disposition,
        CheckDisposition::Reused {
            origin_check_id: "other".into(),
        }
    );
    assert_eq!(row(&saved, "suite").causes, vec![InvalidationCause::Source]);
    assert!(!row(&saved, "suite").stale_green);
    assert_eq!(saved.completion, InvalidationCompletion::Accepted);

    let rejected = judge(
        &request(&["suite"], pins, None),
        vec![
            Draft::cached("suite", other_source).offer(),
            Draft::reuse("suite", "other", other_input).offer(),
        ],
    );
    assert_blocked(
        &rejected,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );
    assert_eq!(rejected.completion, InvalidationCompletion::Blocked);

    let stale = judge(
        &request(&["suite"], pins, None),
        vec![Draft::reuse("suite", "other", pins).revision(PRIOR).offer()],
    );
    assert_blocked(
        &stale,
        "suite",
        BlockReason::StaleRevision,
        true,
        &[InvalidationCause::Revision],
    );
}

#[test]
fn a_retest_after_the_change_is_authoritative() {
    let pins = base_pins();
    let mut changed = pins;
    changed.source_sha256 = content_sha256(SOURCE_V2);
    let restored = judge(
        &request(&["suite"], changed, None),
        vec![
            Draft::cached("suite", pins).offer(),
            Draft::retest("suite", changed).offer(),
        ],
    );
    assert_eq!(
        row(&restored, "suite").disposition,
        CheckDisposition::Retested {}
    );
    assert_eq!(
        row(&restored, "suite").causes,
        vec![InvalidationCause::Source]
    );
    assert!(!row(&restored, "suite").stale_green);
    assert_eq!(restored.completion, InvalidationCompletion::Accepted);

    let still_old = judge(
        &request(&["suite"], changed, None),
        vec![
            Draft::cached("suite", pins).offer(),
            Draft::retest("suite", pins).offer(),
        ],
    );
    assert_blocked(
        &still_old,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );
    assert_eq!(still_old.completion, InvalidationCompletion::Blocked);

    let failed = judge(
        &request(&["suite"], pins, None),
        vec![
            Draft::cached("suite", pins).offer(),
            Draft::retest("suite", pins).exit_code(1).offer(),
        ],
    );
    assert_blocked(&failed, "suite", BlockReason::NotGreen, false, &[]);
    assert_eq!(failed.completion, InvalidationCompletion::Blocked);

    let unexecuted = judge(
        &request(&["suite"], pins, None),
        vec![
            Draft::cached("suite", pins).offer(),
            Draft::retest("suite", pins).executed(false).offer(),
        ],
    );
    assert_blocked(
        &unexecuted,
        "suite",
        BlockReason::RetestNotExecuted,
        false,
        &[],
    );

    let stale = judge(
        &request(&["suite"], pins, None),
        vec![
            Draft::cached("suite", pins).offer(),
            Draft::retest("suite", pins).revision(PRIOR).offer(),
        ],
    );
    assert_blocked(
        &stale,
        "suite",
        BlockReason::StaleRevision,
        true,
        &[InvalidationCause::Revision],
    );
}

#[test]
fn merge_requires_a_retest_on_the_integrated_revision() {
    let pins = base_pins();
    let copied = Draft::cached("suite", pins).revision(MERGED).offer();
    let mut open = request(&["suite"], pins, None);
    open.revision = MERGED.into();
    let accepted = judge(&open, vec![copied.clone()]);
    assert_eq!(
        row(&accepted, "suite").disposition,
        CheckDisposition::Cached {}
    );
    assert_eq!(accepted.completion, InvalidationCompletion::Accepted);

    let mut merged = open.clone();
    merged.integration = Some(merge(PRIOR));
    let report = judge(&merged, vec![copied]);
    assert_blocked(
        &report,
        "suite",
        BlockReason::MergeRetestRequired,
        true,
        &[InvalidationCause::Merge],
    );
    assert_eq!(report.completion, InvalidationCompletion::Blocked);

    let red = judge(
        &merged,
        vec![
            Draft::cached("suite", pins)
                .revision(MERGED)
                .exit_code(1)
                .offer(),
        ],
    );
    assert_blocked(
        &red,
        "suite",
        BlockReason::MergeRetestRequired,
        false,
        &[InvalidationCause::Merge],
    );

    let mut changed = pins;
    changed.source_sha256 = content_sha256(SOURCE_V2);
    let mut moved = request(&["suite"], changed, Some(merge(PRIOR)));
    moved.revision = MERGED.into();
    let hidden = judge(
        &moved,
        vec![Draft::cached("suite", pins).revision(MERGED).offer()],
    );
    assert_blocked(
        &hidden,
        "suite",
        BlockReason::MergeRetestRequired,
        true,
        &[InvalidationCause::Merge],
    );
    let exposed = judge(
        &request(&["suite"], changed, None),
        vec![Draft::cached("suite", pins).offer()],
    );
    assert_blocked(
        &exposed,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source],
    );

    let retested = judge(
        &merged,
        vec![
            Draft::cached("suite", pins).revision(MERGED).offer(),
            Draft::retest("suite", pins).revision(MERGED).offer(),
        ],
    );
    assert_eq!(
        row(&retested, "suite").disposition,
        CheckDisposition::Retested {}
    );
    assert_eq!(
        row(&retested, "suite").causes,
        vec![InvalidationCause::Merge]
    );
    assert!(!row(&retested, "suite").stale_green);
    assert_eq!(retested.completion, InvalidationCompletion::Accepted);

    let old_retest = judge(
        &merged,
        vec![Draft::retest("suite", pins).revision(PRIOR).offer()],
    );
    assert_blocked(
        &old_retest,
        "suite",
        BlockReason::StaleRevision,
        true,
        &[InvalidationCause::Revision, InvalidationCause::Merge],
    );

    let reused = judge(
        &merged,
        vec![
            Draft::reuse("suite", "other", pins)
                .revision(MERGED)
                .offer(),
        ],
    );
    assert_blocked(
        &reused,
        "suite",
        BlockReason::MergeRetestRequired,
        true,
        &[InvalidationCause::Merge],
    );

    let mut pair = merged.clone();
    pair.checks = vec!["suite".into(), "lint".into()];
    let partial = judge(
        &pair,
        vec![
            Draft::retest("suite", pins).revision(MERGED).offer(),
            Draft::cached("lint", pins).revision(MERGED).offer(),
        ],
    );
    assert_eq!(
        row(&partial, "suite").disposition,
        CheckDisposition::Retested {}
    );
    assert_blocked(
        &partial,
        "lint",
        BlockReason::MergeRetestRequired,
        true,
        &[InvalidationCause::Merge],
    );
    assert_eq!(partial.completion, InvalidationCompletion::Blocked);

    let claimed = judge(
        &merged,
        vec![
            claim("suite"),
            Draft::retest("suite", pins).revision(MERGED).offer(),
        ],
    );
    assert_blocked(
        &claimed,
        "suite",
        BlockReason::ModelClaim,
        false,
        &[InvalidationCause::Merge],
    );

    let wrong_source = judge(
        &moved,
        vec![Draft::retest("suite", pins).revision(MERGED).offer()],
    );
    assert_blocked(
        &wrong_source,
        "suite",
        BlockReason::SourceChanged,
        true,
        &[InvalidationCause::Source, InvalidationCause::Merge],
    );
}

#[test]
fn repair_requires_a_retest_that_replays_the_original_case() {
    let pins = base_pins();
    let mut current = request(&["suite"], pins, None);
    current.revision = MERGED.into();
    let copied = Draft::cached("suite", pins).revision(MERGED).offer();
    let open = judge(&current, vec![copied.clone()]);
    assert_eq!(row(&open, "suite").disposition, CheckDisposition::Cached {});

    let mut repaired = current.clone();
    repaired.integration = Some(repair(PRIOR, " suite ", &format!(" {SIGNATURE} ")));
    let required = judge(&repaired, vec![copied]);
    assert_blocked(
        &required,
        "suite",
        BlockReason::RepairRetestRequired,
        true,
        &[InvalidationCause::Repair],
    );
    hides_markers(&required);

    let missing_replay = judge(
        &repaired,
        vec![Draft::retest("suite", pins).revision(MERGED).offer()],
    );
    assert_blocked(
        &missing_replay,
        "suite",
        BlockReason::OriginalCaseNotReplayed,
        false,
        &[InvalidationCause::Repair],
    );

    let wrong_signature = judge(
        &repaired,
        vec![
            Draft::retest("suite", pins)
                .revision(MERGED)
                .replay("suite", "other-signature")
                .offer(),
        ],
    );
    assert_blocked(
        &wrong_signature,
        "suite",
        BlockReason::ReplaySignatureMismatch,
        false,
        &[InvalidationCause::Repair],
    );

    let wrong_check = judge(
        &repaired,
        vec![
            Draft::retest("suite", pins)
                .revision(MERGED)
                .replay("lint", SIGNATURE)
                .offer(),
        ],
    );
    assert_blocked(
        &wrong_check,
        "suite",
        BlockReason::OriginalCaseNotReplayed,
        false,
        &[InvalidationCause::Repair],
    );

    let old = judge(
        &repaired,
        vec![
            Draft::retest("suite", pins)
                .revision(PRIOR)
                .replay("suite", SIGNATURE)
                .offer(),
        ],
    );
    assert_blocked(
        &old,
        "suite",
        BlockReason::StaleRevision,
        true,
        &[InvalidationCause::Revision, InvalidationCause::Repair],
    );

    let replayed = judge(
        &repaired,
        vec![
            Draft::cached("suite", pins).revision(MERGED).offer(),
            Draft::retest("suite", pins)
                .revision(MERGED)
                .replay(" suite ", SIGNATURE)
                .offer(),
        ],
    );
    assert_eq!(
        row(&replayed, "suite").disposition,
        CheckDisposition::Retested {}
    );
    assert_eq!(
        row(&replayed, "suite").causes,
        vec![InvalidationCause::Repair]
    );
    assert!(!row(&replayed, "suite").stale_green);
    assert_eq!(replayed.completion, InvalidationCompletion::Accepted);
    hides_markers(&replayed);

    let mut ordered = request(&["lint"], pins, Some(repair(PRIOR, "suite", SIGNATURE)));
    ordered.revision = MERGED.into();
    let partial = judge(
        &ordered,
        vec![
            Draft::retest("lint", pins).revision(MERGED).offer(),
            Draft::cached("suite", pins).revision(MERGED).offer(),
        ],
    );
    assert_eq!(
        partial
            .checks
            .iter()
            .map(|check| check.check_id.as_str())
            .collect::<Vec<_>>(),
        vec!["lint", "suite"]
    );
    assert_eq!(
        row(&partial, "lint").disposition,
        CheckDisposition::Retested {}
    );
    assert_blocked(
        &partial,
        "suite",
        BlockReason::RepairRetestRequired,
        true,
        &[InvalidationCause::Repair],
    );
    assert_eq!(partial.completion, InvalidationCompletion::Blocked);

    let both = judge(
        &ordered,
        vec![
            Draft::retest("lint", pins).revision(MERGED).offer(),
            Draft::retest("suite", pins)
                .revision(MERGED)
                .replay("suite", SIGNATURE)
                .offer(),
        ],
    );
    assert_eq!(
        row(&both, "lint").disposition,
        CheckDisposition::Retested {}
    );
    assert_eq!(
        row(&both, "suite").disposition,
        CheckDisposition::Retested {}
    );
    assert_eq!(both.causes, vec![InvalidationCause::Repair]);
    assert_eq!(both.completion, InvalidationCompletion::Accepted);
    hides_markers(&both);
}

#[test]
fn tampered_stale_and_unbound_evidence_do_not_complete() {
    let pins = base_pins();
    let sample = request(&["suite"], pins, None);
    let tampered = judge(
        &sample,
        vec![
            Draft::cached("suite", pins)
                .revision(PRIOR)
                .corrupt_evidence()
                .claim(content_sha256(b"not-the-artifact"))
                .offer(),
        ],
    );
    assert_blocked(&tampered, "suite", BlockReason::Tampered, false, &[]);

    let stale = judge(
        &sample,
        vec![
            Draft::cached("suite", pins)
                .revision(PRIOR)
                .corrupt_evidence()
                .offer(),
        ],
    );
    assert_blocked(
        &stale,
        "suite",
        BlockReason::StaleRevision,
        true,
        &[InvalidationCause::Revision],
    );

    let unbound = judge(
        &sample,
        vec![Draft::cached("suite", pins).corrupt_evidence().offer()],
    );
    assert_blocked(&unbound, "suite", BlockReason::UnboundEvidence, false, &[]);

    let newline_claim = judge(
        &sample,
        vec![
            Draft::cached("suite", pins)
                .freeze()
                .artifact(&format!("{ARTIFACT}x"))
                .offer(),
        ],
    );
    assert_blocked(&newline_claim, "suite", BlockReason::Tampered, false, &[]);

    let newline_digest = judge(
        &sample,
        vec![
            Draft::cached("suite", pins)
                .freeze()
                .artifact(&format!("{ARTIFACT}x"))
                .claim(content_sha256(format!("{ARTIFACT}x").as_bytes()))
                .offer(),
        ],
    );
    assert_blocked(
        &newline_digest,
        "suite",
        BlockReason::UnboundEvidence,
        false,
        &[],
    );

    let flipped_exit = judge(
        &sample,
        vec![Draft::cached("suite", pins).freeze().exit_code(1).offer()],
    );
    assert_blocked(
        &flipped_exit,
        "suite",
        BlockReason::UnboundEvidence,
        false,
        &[],
    );

    let mut as_cached = Draft::retest("suite", pins).bind_input();
    as_cached.kind = RecordKind::Cached;
    as_cached.executed = false;
    let mut retest = Draft::retest("suite", pins);
    retest.evidence = Some(bind_invalidation_evidence(&as_cached).unwrap());
    let wrong_kind = judge(&sample, vec![retest.offer()]);
    assert_blocked(
        &wrong_kind,
        "suite",
        BlockReason::UnboundEvidence,
        false,
        &[],
    );

    let mut padded = Draft::cached("suite", pins)
        .replay("suite", "boom")
        .bind_input();
    padded.revision = " rev-18-10 ".into();
    padded.check_id = " suite ".into();
    padded.origin_check_id = " suite ".into();
    padded.replayed_check = " suite ".into();
    padded.replayed_signature = " boom ".into();
    let mut clean = padded.clone();
    clean.revision = REVISION.into();
    clean.check_id = "suite".into();
    clean.origin_check_id = "suite".into();
    clean.replayed_check = "suite".into();
    clean.replayed_signature = "boom".into();
    let clean_digest = bind_invalidation_evidence(&clean).unwrap();
    assert_eq!(bind_invalidation_evidence(&padded).unwrap(), clean_digest);
    let mut newline = clean.clone();
    newline.artifact_bytes.push('\n');
    assert_ne!(bind_invalidation_evidence(&newline).unwrap(), clean_digest);

    hides_markers(&judge(&sample, vec![Draft::cached("suite", pins).offer()]));
}

#[test]
fn records_reject_private_reasoning_and_a_stored_verdict() {
    let pins = base_pins();
    let mut sample = request(&["suite"], pins, Some(merge(PRIOR)));
    sample.revision = MERGED.into();
    let offers = vec![Draft::cached("suite", pins).revision(MERGED).offer()];
    let submitted = submission(&sample, offers.clone());
    let report = judge_verification_invalidation(&sample, &submitted).unwrap();
    assert_eq!(judge(&sample, offers), report);
    let restored: InvalidationReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let request_wire = serde_json::to_value(&sample).unwrap();
    let submission_wire = serde_json::to_value(&submitted).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    let bind_wire = serde_json::to_value(Draft::cached("suite", pins).bind_input()).unwrap();
    for key in PRIVATE_KEYS.iter().chain(STORED_VERDICTS) {
        reject::<InvalidationRequest>(&request_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<InvalidationRequest>(&request_wire, |value| {
            value["pins"][key] = json!("hidden");
        });
        reject::<InvalidationRequest>(&request_wire, |value| {
            value["integration"][key] = json!("hidden");
        });
        reject::<InvalidationSubmission>(&submission_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<InvalidationSubmission>(&submission_wire, |value| {
            value["offers"][0][key] = json!("hidden");
        });
        reject::<InvalidationSubmission>(&submission_wire, |value| {
            value["offers"][0]["proof"][key] = json!("hidden");
        });
        reject::<InvalidationSubmission>(&submission_wire, |value| {
            value["offers"][0]["proof"]["body"][key] = json!("hidden");
        });
        reject::<InvalidationSubmission>(&submission_wire, |value| {
            value["offers"][0]["proof"]["body"]["pins"][key] = json!("hidden");
        });
        reject::<InvalidationReport>(&report_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<InvalidationReport>(&report_wire, |value| {
            value["checks"][0][key] = json!("hidden");
        });
        reject::<InvalidationReport>(&report_wire, |value| {
            value["checks"][0]["disposition"][key] = json!("hidden");
        });
        reject::<InvalidationBind>(&bind_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<InvalidationBind>(&bind_wire, |value| {
            value["pins"][key] = json!("hidden");
        });
    }

    assert!(serde_json::from_str::<CheckDisposition>(r#"{"kind":"passed"}"#).is_err());
    assert!(
        serde_json::from_str::<CheckDisposition>(r#"{"kind":"cached","reason":"tampered"}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<BlockReason>(r#""skipped""#).is_err());
    assert!(serde_json::from_str::<OfferedProof>(r#"{"kind":"guess"}"#).is_err());
    assert!(serde_json::from_str::<OfferedProof>(r#"{"kind":"model_claim","note":"x"}"#).is_err());
    assert!(
        serde_json::from_str::<IntegrationEvent>(r#"{"kind":"rebase","prior_revision":"old"}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<InvalidationCompletion>(r#""complete""#).is_err());
    assert!(serde_json::from_str::<RecordKind>(r#""cache""#).is_err());
    assert!(serde_json::from_str::<InvalidationCause>(r#""policy""#).is_err());

    let mut bad_schema = sample.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_err(&bad_schema, vec![]),
        InvalidationError::UnsupportedSchema(_)
    ));
    let mut bad_submission = submitted;
    bad_submission.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_verification_invalidation(&sample, &bad_submission).unwrap_err(),
        InvalidationError::UnsupportedSchema(_)
    ));
}

#[test]
fn malformed_requests_are_rejected() {
    let pins = base_pins();
    let sample = request(&["suite"], pins, None);

    let mut blank_revision = sample.clone();
    blank_revision.revision = "  ".into();
    assert_eq!(
        judge_err(&blank_revision, vec![]),
        InvalidationError::BlankRevision
    );

    assert_eq!(
        judge_err(&request(&[], pins, None), vec![]),
        InvalidationError::EmptyChecks
    );
    let mut empty_merge = request(&[], pins, Some(merge(PRIOR)));
    empty_merge.revision = MERGED.into();
    assert_eq!(
        judge_err(&empty_merge, vec![]),
        InvalidationError::EmptyChecks
    );

    let mut bad_id = sample.clone();
    bad_id.checks = vec!["bad id".into()];
    assert_eq!(
        judge_err(&bad_id, vec![]),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: "bad id".into(),
        }
    );
    bad_id.checks = vec!["bad_id".into()];
    assert_eq!(
        judge_err(&bad_id, vec![]),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: "bad_id".into(),
        }
    );
    bad_id.checks = vec!["bad-".into()];
    assert_eq!(
        judge_err(&bad_id, vec![]),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: "bad-".into(),
        }
    );
    bad_id.checks = vec!["  ".into()];
    assert_eq!(
        judge_err(&bad_id, vec![]),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: String::new(),
        }
    );

    let mut duplicate = sample.clone();
    duplicate.checks = vec!["suite".into(), " suite ".into()];
    assert_eq!(
        judge_err(&duplicate, vec![]),
        InvalidationError::DuplicateCheck("suite".into())
    );

    let mut blank_prior = sample.clone();
    blank_prior.integration = Some(merge("  "));
    assert_eq!(
        judge_err(&blank_prior, vec![]),
        InvalidationError::BlankPriorRevision
    );
    let mut unchanged = sample.clone();
    unchanged.integration = Some(merge(" rev-18-10 "));
    assert_eq!(
        judge_err(&unchanged, vec![]),
        InvalidationError::IntegrationUnchanged {
            prior: REVISION.into(),
        }
    );
    let mut blank_signature = sample.clone();
    blank_signature.revision = MERGED.into();
    blank_signature.integration = Some(repair(PRIOR, "suite", "  "));
    assert_eq!(
        judge_err(&blank_signature, vec![]),
        InvalidationError::BlankSignature
    );
    let mut bad_repair = sample.clone();
    bad_repair.revision = MERGED.into();
    bad_repair.integration = Some(repair(PRIOR, "bad id", SIGNATURE));
    assert_eq!(
        judge_err(&bad_repair, vec![]),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: "bad id".into(),
        }
    );

    let mut other_root = submission(&sample, vec![]);
    other_root.root_task_id = RootTaskId::generate();
    assert_eq!(
        judge_verification_invalidation(&sample, &other_root).unwrap_err(),
        InvalidationError::RootMismatch {
            request: sample.root_task_id,
            submission: other_root.root_task_id,
        }
    );
    let mut other_revision = submission(&sample, vec![]);
    other_revision.revision = "other".into();
    assert_eq!(
        judge_verification_invalidation(&sample, &other_revision).unwrap_err(),
        InvalidationError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );
    let mut blank_submission = submission(&sample, vec![]);
    blank_submission.revision = " ".into();
    assert_eq!(
        judge_verification_invalidation(&sample, &blank_submission).unwrap_err(),
        InvalidationError::BlankRevision
    );
}

#[test]
fn malformed_offers_are_rejected() {
    let pins = base_pins();
    let sample = request(&["suite"], pins, None);
    let mut loose = Draft::cached("suite", pins);
    loose.artifact_bytes.clear();
    loose.claimed = Some(content_sha256(b"x"));
    loose.evidence = Some(content_sha256(b"x"));

    assert_eq!(
        judge_err(&sample, vec![Draft::cached("lint", pins).offer()]),
        InvalidationError::UnknownCheck("lint".into())
    );
    let bad_check = Draft::cached("bad id", pins).unbound();
    assert_eq!(
        judge_err(&sample, vec![bad_check]),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: "bad id".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![
                Draft::cached("suite", pins).offer(),
                Draft::cached("suite", pins).offer(),
            ]
        ),
        InvalidationError::DuplicateOffer {
            check: "suite".into(),
            kind: OfferKind::Cached,
        }
    );
    assert_eq!(
        judge_err(&sample, vec![claim("suite"), claim("suite")]),
        InvalidationError::DuplicateOffer {
            check: "suite".into(),
            kind: OfferKind::ModelClaim,
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::recorded("suite", RecordKind::Cached, "lint", pins, false).offer()]
        ),
        InvalidationError::InconsistentOrigin {
            check: "suite".into(),
            kind: RecordKind::Cached,
            origin: "lint".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::recorded("suite", RecordKind::Reuse, "suite", pins, false).offer()]
        ),
        InvalidationError::NotUnrelated {
            check: "suite".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::cached("suite", pins).executed(true).offer()]
        ),
        InvalidationError::InconsistentExecution {
            check: "suite".into(),
            kind: RecordKind::Cached,
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::reuse("suite", "other", pins).executed(true).offer()]
        ),
        InvalidationError::InconsistentExecution {
            check: "suite".into(),
            kind: RecordKind::Reuse,
        }
    );
    assert_eq!(
        judge_err(&sample, vec![loose.unbound()]),
        InvalidationError::EmptyArtifact {
            check: "suite".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::cached("suite", pins).revision("  ").unbound()]
        ),
        InvalidationError::BlankObservedRevision {
            check: "suite".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::retest("suite", pins).replay("", "boom").unbound()]
        ),
        InvalidationError::IncompleteReplay {
            check: "suite".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::retest("suite", pins).replay("suite", "  ").unbound()]
        ),
        InvalidationError::IncompleteReplay {
            check: "suite".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![
                Draft::retest("suite", pins)
                    .replay("bad id", "boom")
                    .unbound()
            ]
        ),
        InvalidationError::InvalidId {
            kind: InvalidationIdKind::Replay,
            id: "bad id".into(),
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![Draft::cached("suite", pins).replay("suite", "boom").offer()]
        ),
        InvalidationError::UnexpectedReplay {
            check: "suite".into(),
            kind: RecordKind::Cached,
        }
    );
    assert_eq!(
        judge_err(
            &sample,
            vec![
                Draft::reuse("suite", "other", pins)
                    .replay("suite", "boom")
                    .offer()
            ]
        ),
        InvalidationError::UnexpectedReplay {
            check: "suite".into(),
            kind: RecordKind::Reuse,
        }
    );

    let mut empty = Draft::cached("suite", pins).bind_input();
    empty.artifact_bytes.clear();
    assert_eq!(
        bind_invalidation_evidence(&empty).unwrap_err(),
        InvalidationError::EmptyArtifact {
            check: "suite".into(),
        }
    );
    let mut incomplete = Draft::cached("suite", pins).bind_input();
    incomplete.replayed_signature = "boom".into();
    assert_eq!(
        bind_invalidation_evidence(&incomplete).unwrap_err(),
        InvalidationError::IncompleteReplay {
            check: "suite".into(),
        }
    );
}

fn reject<T: DeserializeOwned>(
    wire: &serde_json::Value,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(
        serde_json::from_value::<T>(value).is_err(),
        "{}",
        std::any::type_name::<T>()
    );
}
