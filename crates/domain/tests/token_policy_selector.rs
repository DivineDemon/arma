//! P19.14: versioned token policy selector and comparison record.

use std::num::NonZeroU32;

use arma_domain::token_policy_selector::*;
use arma_domain::{SchemaVersion, Sha256Digest};

const ACTOR: &str = "actor:alice";
const INSTRUCTION_ID: &str = "instr:system";
const TOOL_ID: &str = "tool:read";
const TAIL_ID: &str = "tail:user";

fn instruction_content() -> &'static str {
    "Rule one.\nRule one.\nRule two."
}

fn tool_schema() -> &'static str {
    r#"{"type":"object","properties":{"path":{"type":"string"}}}"#
}

fn tail_content() -> &'static str {
    "Please   inspect\n\n the   repository."
}

fn manifest() -> PayloadManifest {
    PayloadManifest {
        actor: ACTOR.into(),
        permissions: vec!["read".into(), "write".into()],
        data_classification: DataClassification::Internal,
        static_instructions: vec![PayloadSegment {
            id: INSTRUCTION_ID.into(),
            content: instruction_content().into(),
        }],
        tools: vec![SelectorToolDefinition {
            id: TOOL_ID.into(),
            name: "read".into(),
            schema: tool_schema().into(),
        }],
        tail: PayloadSegment {
            id: TAIL_ID.into(),
            content: tail_content().into(),
        },
        tool_framing: ToolFraming {
            opening: "<tools>".into(),
            closing: "</tools>".into(),
        },
    }
}

fn checks() -> AuthoritativeChecks {
    AuthoritativeChecks {
        identity: IdentityCheck {
            required_actor: ACTOR.into(),
        },
        permission: PermissionCheck {
            required_permissions: vec!["read".into()],
        },
        data_classification: DataClassificationCheck {
            maximum: DataClassification::Internal,
        },
        quota: QuotaCheck {
            max_payload_bytes: 8192,
        },
        headroom: HeadroomCheck {
            capacity_bytes: 16384,
            minimum_headroom_bytes: 1024,
        },
    }
}

fn known_payload() -> KnownPayload {
    KnownPayload {
        schema_version: SchemaVersion::V1,
        manifest: manifest(),
        checks: checks(),
    }
}

fn capability(id: &str, supported: bool) -> CapabilityDeclaration {
    CapabilityDeclaration {
        id: id.into(),
        supported,
    }
}

fn retained(id: &str, content: &str) -> RetainedOriginal {
    RetainedOriginal {
        id: id.into(),
        digest: digest_bytes(content.as_bytes()),
        byte_length: content.len() as u64,
        bytes: content.as_bytes().to_vec(),
    }
}

fn approved_transform(
    id: &str,
    kind: TransformKind,
    target: TransformTarget,
    capability: &str,
) -> TokenPolicyTransform {
    TokenPolicyTransform {
        id: id.into(),
        kind,
        target,
        capability: capability.into(),
        approval: ApprovalStatus::Approved,
        approval_reference: Some(format!("approval:{id}")),
        evidence: TransformEvidence {
            digest: digest_bytes(format!("evidence:{id}").as_bytes()),
            strength: EvidenceStrength::Sufficient,
        },
        original_retained: true,
    }
}

fn instruction_target() -> TransformTarget {
    TransformTarget::Instruction {
        id: INSTRUCTION_ID.into(),
    }
}

fn tail_target() -> TransformTarget {
    TransformTarget::Tail { id: TAIL_ID.into() }
}

fn policy(transforms: Vec<TokenPolicyTransform>) -> TokenPolicy {
    TokenPolicy {
        schema_version: SchemaVersion::V1,
        policy_id: "policy:token".into(),
        policy_version: "1.0.0".into(),
        supported_capabilities: vec![
            capability("cap:compact", true),
            capability("cap:other", true),
            capability("cap:disabled", false),
        ],
        transforms,
    }
}

fn request_with(
    policy: TokenPolicy,
    retained_originals: Vec<RetainedOriginal>,
) -> TokenPolicySelectionRequest {
    TokenPolicySelectionRequest {
        schema_version: SchemaVersion::V1,
        policy,
        payload: known_payload(),
        retained_originals,
        baseline_inference_calls: 2,
    }
}

fn selection_request(
    transforms: Vec<TokenPolicyTransform>,
    retained_originals: Vec<RetainedOriginal>,
) -> TokenPolicySelectionRequest {
    request_with(policy(transforms), retained_originals)
}

fn resync_sealed(report: &mut TokenPolicySelectionReport) {
    let bytes =
        serialize_payload_manifest(&report.sealed_payload.manifest).expect("manifest serializes");
    let digest = digest_bytes(&bytes);
    let byte_length = bytes.len() as u64;
    let tool_framing_digest =
        digest_tool_framing(&report.sealed_payload.manifest.tool_framing).expect("framing");
    report.sealed_payload.serialized_bytes = bytes;
    report.sealed_payload.byte_length = byte_length;
    report.sealed_payload.digest = digest;
    report.sealed_payload.tool_framing_digest = tool_framing_digest;
    report.after.byte_length = byte_length;
    report.after.digest = digest;
}

fn apply_one_recovery_request() -> TokenPolicySelectionRequest {
    let transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    selection_request(
        vec![transform],
        vec![retained("orig:instruction", instruction_content())],
    )
}

#[test]
fn noop_policy_matches_payload_byte_for_byte_and_adds_no_inference() {
    let request = selection_request(Vec::new(), Vec::new());
    let report = select_token_policy(&request).expect("no-op selection succeeds");
    assert!(report.applied.is_empty());
    assert!(report.skipped.is_empty());
    assert!(report.recovery_handles.is_empty());
    assert_eq!(report.before, report.after);
    let baseline = serialize_payload_manifest(&request.payload.manifest).expect("serializes");
    assert_eq!(report.sealed_payload.serialized_bytes, baseline);
    assert_eq!(report.sealed_payload.byte_length, baseline.len() as u64);
    assert_eq!(report.sealed_payload.digest, digest_bytes(&baseline));
    assert_eq!(
        report.inference,
        InferenceAttribution {
            baseline_calls: 2,
            selected_calls: 2,
            added_calls: 0,
        }
    );
    let check = recheck_final_serialization(&request, &report).expect("recheck succeeds");
    assert_eq!(check.payload_digest, report.after.digest);
    assert_eq!(check.recovery_handles_verified, 0);
    assert_eq!(check.applied_count, 0);
    assert_eq!(check.skipped_count, 0);
}

#[test]
fn no_eligible_transforms_match_payload_byte_for_byte() {
    let mut transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    transform.approval = ApprovalStatus::Pending;
    transform.approval_reference = None;
    let request = selection_request(
        vec![transform],
        vec![retained("orig:instruction", instruction_content())],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert!(report.applied.is_empty());
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].reason, TransformSkipReason::Unapproved);
    assert_eq!(report.before, report.after);
    let baseline = serialize_payload_manifest(&request.payload.manifest).expect("serializes");
    assert_eq!(report.sealed_payload.serialized_bytes, baseline);
    assert_eq!(report.inference.added_calls, 0);
}

#[test]
fn approved_recovery_reference_applies_before_sealing_with_comparison_record() {
    let request = apply_one_recovery_request();
    let report = select_token_policy(&request).expect("selection succeeds");
    assert_eq!(report.applied.len(), 1);
    assert!(report.skipped.is_empty());
    let applied = &report.applied[0];
    assert_eq!(applied.transform_id, "t1");
    assert_eq!(applied.kind, TransformKind::RecoveryReference);
    assert_eq!(applied.target, instruction_target());
    assert_eq!(applied.evidence_digest, digest_bytes(b"evidence:t1"));
    assert_eq!(
        applied.span.before_digest,
        digest_bytes(instruction_content().as_bytes())
    );
    assert_eq!(
        applied.span.before_byte_length,
        instruction_content().len() as u64
    );
    assert!(report.after.byte_length < report.before.byte_length);
    assert_eq!(
        report.sealed_payload.digest,
        digest_bytes(&report.sealed_payload.serialized_bytes)
    );

    assert_eq!(report.recovery_handles.len(), 1);
    let handle = &report.recovery_handles[0];
    assert_eq!(handle.id, applied.recovery_handle_id);
    assert_eq!(handle.transform_id, "t1");
    assert_eq!(handle.original_id, "orig:instruction");
    assert_eq!(
        handle.original_digest,
        digest_bytes(instruction_content().as_bytes())
    );
    assert_eq!(
        handle.original_byte_length,
        instruction_content().len() as u64
    );
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        handle.token
    );
    assert_eq!(report.evidence_digests.len(), 1);
    assert_eq!(report.evidence_digests[0].transform_id, "t1");
    assert_eq!(
        report.evidence_digests[0].digest,
        digest_bytes(b"evidence:t1")
    );
    assert_eq!(report.inference.added_calls, 0);
    assert_eq!(report.inference.selected_calls, 2);

    let check = recheck_final_serialization(&request, &report).expect("recheck succeeds");
    assert_eq!(check.payload_digest, report.after.digest);
    assert_eq!(check.recovery_handles_verified, 1);
    assert_eq!(check.applied_count, 1);
    assert_eq!(check.skipped_count, 0);
}

#[test]
fn transforms_apply_in_sorted_id_order_regardless_of_input_order() {
    let dedup = approved_transform(
        "t1",
        TransformKind::DeduplicateLines,
        instruction_target(),
        "cap:compact",
    );
    let collapse = approved_transform(
        "t2",
        TransformKind::CollapseWhitespace,
        tail_target(),
        "cap:compact",
    );
    let instruction_original = retained("orig:instruction", instruction_content());
    let tail_original = retained("orig:tail", tail_content());

    let request_a = selection_request(
        vec![collapse.clone(), dedup.clone()],
        vec![tail_original.clone(), instruction_original.clone()],
    );
    let request_b = selection_request(
        vec![dedup, collapse],
        vec![instruction_original, tail_original],
    );
    let report_a = select_token_policy(&request_a).expect("selection succeeds");
    let report_b = select_token_policy(&request_b).expect("selection succeeds");
    assert_eq!(report_a, report_b);

    let applied_ids: Vec<&str> = report_a
        .applied
        .iter()
        .map(|applied| applied.transform_id.as_str())
        .collect();
    assert_eq!(applied_ids, ["t1", "t2"]);
    assert_eq!(
        report_a.sealed_payload.manifest.static_instructions[0].content,
        "Rule one.\nRule two. [recovery:handle:t1]"
    );
    assert_eq!(
        report_a.sealed_payload.manifest.tail.content,
        "Please inspect the repository. [recovery:handle:t2]"
    );
    assert_eq!(report_a.recovery_handles.len(), 2);
    assert_ne!(report_a.after.digest, report_a.before.digest);
    recheck_final_serialization(&request_a, &report_a).expect("recheck succeeds");
}

#[test]
fn unknown_capability_disables_only_affected_transform() {
    let unknown = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:missing",
    );
    let supported = approved_transform(
        "t2",
        TransformKind::RecoveryReference,
        tail_target(),
        "cap:compact",
    );
    let request = selection_request(
        vec![unknown.clone(), supported],
        vec![
            retained("orig:instruction", instruction_content()),
            retained("orig:tail", tail_content()),
        ],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].transform_id, "t1");
    assert_eq!(
        report.skipped[0].reason,
        TransformSkipReason::UnknownCapability
    );
    assert_eq!(report.skipped[0].evidence_digest, unknown.evidence.digest);
    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.applied[0].transform_id, "t2");
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        instruction_content()
    );
    assert_ne!(report.sealed_payload.manifest.tail.content, tail_content());
    recheck_final_serialization(&request, &report).expect("recheck succeeds");
}

#[test]
fn unsupported_capability_disables_transform() {
    let transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:disabled",
    );
    let request = selection_request(
        vec![transform],
        vec![retained("orig:instruction", instruction_content())],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert!(report.applied.is_empty());
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(
        report.skipped[0].reason,
        TransformSkipReason::UnsupportedCapability
    );
    assert_eq!(report.before, report.after);
}

#[test]
fn insufficient_evidence_disables_only_affected_transform() {
    let mut weak = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    weak.evidence.strength = EvidenceStrength::Insufficient;
    let supported = approved_transform(
        "t2",
        TransformKind::RecoveryReference,
        tail_target(),
        "cap:compact",
    );
    let request = selection_request(
        vec![weak, supported],
        vec![
            retained("orig:instruction", instruction_content()),
            retained("orig:tail", tail_content()),
        ],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].transform_id, "t1");
    assert_eq!(
        report.skipped[0].reason,
        TransformSkipReason::InsufficientEvidence
    );
    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.applied[0].transform_id, "t2");
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        instruction_content()
    );
}

#[test]
fn unavailable_original_retention_disables_only_affected_transform() {
    let mut unretained = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    unretained.original_retained = false;
    let supported = approved_transform(
        "t2",
        TransformKind::RecoveryReference,
        tail_target(),
        "cap:compact",
    );
    let request = selection_request(
        vec![unretained, supported],
        vec![
            retained("orig:instruction", instruction_content()),
            retained("orig:tail", tail_content()),
        ],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].transform_id, "t1");
    assert_eq!(
        report.skipped[0].reason,
        TransformSkipReason::UnavailableOriginal
    );
    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.applied[0].transform_id, "t2");
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        instruction_content()
    );
}

#[test]
fn missing_retained_original_bytes_disables_only_affected_transform() {
    let instruction_transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    let tail_transform = approved_transform(
        "t2",
        TransformKind::RecoveryReference,
        tail_target(),
        "cap:compact",
    );
    // Only the tail original is retained, so the instruction transform is
    // disabled while the tail transform still applies.
    let request = selection_request(
        vec![instruction_transform, tail_transform],
        vec![retained("orig:tail", tail_content())],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].transform_id, "t1");
    assert_eq!(
        report.skipped[0].reason,
        TransformSkipReason::UnavailableOriginal
    );
    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.applied[0].transform_id, "t2");
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        instruction_content()
    );
}

#[test]
fn target_not_found_is_skipped_without_changing_payload() {
    let transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        TransformTarget::Instruction {
            id: "instr:missing".into(),
        },
        "cap:compact",
    );
    let request = selection_request(vec![transform], Vec::new());
    let report = select_token_policy(&request).expect("selection succeeds");
    assert!(report.applied.is_empty());
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(
        report.skipped[0].reason,
        TransformSkipReason::TargetNotFound
    );
    assert_eq!(report.before, report.after);
}

#[test]
fn recheck_catches_serialized_bytes_and_length_drift() {
    let request = apply_one_recovery_request();
    let report = select_token_policy(&request).expect("selection succeeds");

    let mut byte_drift = report.clone();
    byte_drift.sealed_payload.serialized_bytes.push(b' ');
    let error =
        recheck_final_serialization(&request, &byte_drift).expect_err("byte drift is rejected");
    assert!(matches!(
        error,
        TokenPolicySelectorError::SerializationDrift { .. }
    ));

    let mut length_drift = report;
    length_drift.sealed_payload.byte_length += 1;
    length_drift.after.byte_length = length_drift.sealed_payload.byte_length;
    let error =
        recheck_final_serialization(&request, &length_drift).expect_err("length drift is rejected");
    assert_eq!(
        error,
        TokenPolicySelectorError::ByteLengthDrift {
            expected: length_drift.sealed_payload.serialized_bytes.len() as u64,
            actual: length_drift.sealed_payload.byte_length,
        }
    );
}

#[test]
fn recheck_catches_tool_framing_drift() {
    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection succeeds");
    report.sealed_payload.manifest.tool_framing.closing = "</other>".into();
    resync_sealed(&mut report);
    let error =
        recheck_final_serialization(&request, &report).expect_err("tool framing drift is rejected");
    assert_eq!(
        error,
        TokenPolicySelectorError::ProtectedFieldChanged("tool_framing".into())
    );
}

#[test]
fn recheck_catches_recovery_handle_digest_drift() {
    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection succeeds");
    let handle_id = report.recovery_handles[0].id.clone();
    report.recovery_handles[0].original_digest = digest_bytes(b"tampered original");
    let error = recheck_final_serialization(&request, &report)
        .expect_err("handle digest drift is rejected");
    assert_eq!(
        error,
        TokenPolicySelectorError::RecoveryHandleMismatch(handle_id)
    );
}

#[test]
fn recheck_catches_recovery_handle_token_drift_and_missing_token() {
    let request = apply_one_recovery_request();
    let report = select_token_policy(&request).expect("selection succeeds");

    let mut token_drift = report.clone();
    token_drift.recovery_handles[0].token = "[recovery:other]".into();
    let error = recheck_final_serialization(&request, &token_drift)
        .expect_err("handle token drift is rejected");
    assert_eq!(
        error,
        TokenPolicySelectorError::RecoveryHandleMismatch(
            token_drift.recovery_handles[0].id.clone()
        )
    );

    let mut missing_token = report;
    let handle_id = missing_token.recovery_handles[0].id.clone();
    missing_token.sealed_payload.manifest.static_instructions[0].content =
        "tampered content".into();
    let tampered = b"tampered content";
    missing_token.applied[0].span.after_digest = digest_bytes(tampered);
    missing_token.applied[0].span.after_byte_length = tampered.len() as u64;
    resync_sealed(&mut missing_token);
    let error = recheck_final_serialization(&request, &missing_token)
        .expect_err("missing token is rejected");
    assert_eq!(
        error,
        TokenPolicySelectorError::RecoveryHandleTokenMissing(handle_id)
    );
}

#[test]
fn identity_permission_and_classification_checks_are_authoritative() {
    let mut identity_request = selection_request(Vec::new(), Vec::new());
    identity_request.payload.manifest.actor = "actor:mallory".into();
    assert_eq!(
        select_token_policy(&identity_request).expect_err("identity fails closed"),
        TokenPolicySelectorError::IdentityViolation {
            expected: ACTOR.into(),
            actual: "actor:mallory".into(),
        }
    );

    let mut permission_request = selection_request(Vec::new(), Vec::new());
    permission_request
        .payload
        .checks
        .permission
        .required_permissions = vec!["admin".into()];
    assert_eq!(
        select_token_policy(&permission_request).expect_err("permission fails closed"),
        TokenPolicySelectorError::PermissionViolation("admin".into())
    );

    let mut classification_request = selection_request(Vec::new(), Vec::new());
    classification_request.payload.manifest.data_classification = DataClassification::Restricted;
    assert_eq!(
        select_token_policy(&classification_request).expect_err("classification fails closed"),
        TokenPolicySelectorError::DataClassificationViolation {
            classification: DataClassification::Restricted,
            maximum: DataClassification::Internal,
        }
    );

    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection succeeds");
    report.sealed_payload.manifest.data_classification = DataClassification::Public;
    resync_sealed(&mut report);
    assert_eq!(
        recheck_final_serialization(&request, &report).expect_err("weakening fails closed"),
        TokenPolicySelectorError::ProtectedFieldChanged("data_classification".into())
    );

    let mut report = select_token_policy(&request).expect("selection succeeds");
    report.sealed_payload.manifest.permissions = vec!["read".into()];
    resync_sealed(&mut report);
    assert_eq!(
        recheck_final_serialization(&request, &report).expect_err("permission narrowing fails"),
        TokenPolicySelectorError::ProtectedFieldChanged("permissions".into())
    );

    let mut report = select_token_policy(&request).expect("selection succeeds");
    report.checks_digest = digest_bytes(b"tampered checks");
    assert_eq!(
        recheck_final_serialization(&request, &report).expect_err("checks digest fails"),
        TokenPolicySelectorError::ReportMismatch("checks digest".into())
    );
}

#[test]
fn quota_exceeded_fails_selection() {
    let mut request = selection_request(Vec::new(), Vec::new());
    let baseline_len = serialize_payload_manifest(&request.payload.manifest)
        .expect("serializes")
        .len() as u64;
    request.payload.checks.quota.max_payload_bytes = baseline_len - 1;
    let error = select_token_policy(&request).expect_err("quota fails closed");
    assert_eq!(
        error,
        TokenPolicySelectorError::QuotaExceeded {
            bytes: baseline_len,
            limit: baseline_len - 1,
        }
    );
}

#[test]
fn transform_that_grows_payload_beyond_quota_is_rejected() {
    let mut request = selection_request(Vec::new(), Vec::new());
    request.payload.manifest.tail.content = "abc".into();
    let baseline_len = serialize_payload_manifest(&request.payload.manifest)
        .expect("serializes")
        .len() as u64;
    request.payload.checks.quota.max_payload_bytes = baseline_len;
    let transform = approved_transform(
        "t1",
        TransformKind::CollapseWhitespace,
        tail_target(),
        "cap:compact",
    );
    request.policy = policy(vec![transform]);
    request.retained_originals = vec![retained("orig:tail", "abc")];
    match select_token_policy(&request).expect_err("grown payload exceeds quota") {
        TokenPolicySelectorError::QuotaExceeded { bytes, limit } => {
            assert_eq!(limit, baseline_len);
            assert!(bytes > limit);
        }
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn insufficient_headroom_fails_selection() {
    let mut request = selection_request(Vec::new(), Vec::new());
    let baseline_len = serialize_payload_manifest(&request.payload.manifest)
        .expect("serializes")
        .len() as u64;
    request.payload.checks.quota.max_payload_bytes = 1_000_000;
    request.payload.checks.headroom.capacity_bytes = baseline_len + 10;
    request.payload.checks.headroom.minimum_headroom_bytes = 50;
    let error = select_token_policy(&request).expect_err("headroom fails closed");
    assert_eq!(
        error,
        TokenPolicySelectorError::HeadroomInsufficient {
            bytes: baseline_len,
            capacity: baseline_len + 10,
            minimum_headroom: 50,
        }
    );
}

#[test]
fn unsupported_schema_is_rejected() {
    let version = SchemaVersion::new(NonZeroU32::new(2).expect("nonzero"));
    let mut request = selection_request(Vec::new(), Vec::new());
    request.schema_version = version;
    assert_eq!(
        select_token_policy(&request).expect_err("request schema fails closed"),
        TokenPolicySelectorError::UnsupportedSchema(version)
    );

    let mut policy_schema = selection_request(Vec::new(), Vec::new());
    policy_schema.policy.schema_version = version;
    assert_eq!(
        select_token_policy(&policy_schema).expect_err("policy schema fails closed"),
        TokenPolicySelectorError::UnsupportedSchema(version)
    );

    let mut payload_schema = selection_request(Vec::new(), Vec::new());
    payload_schema.payload.schema_version = version;
    assert_eq!(
        select_token_policy(&payload_schema).expect_err("payload schema fails closed"),
        TokenPolicySelectorError::UnsupportedSchema(version)
    );
}

#[test]
fn blank_ids_fail_closed() {
    let mut blank_policy = selection_request(Vec::new(), Vec::new());
    blank_policy.policy.policy_id = " ".into();
    assert_eq!(
        select_token_policy(&blank_policy).expect_err("blank policy id"),
        TokenPolicySelectorError::BlankPolicyId
    );

    let mut blank_version = selection_request(Vec::new(), Vec::new());
    blank_version.policy.policy_version = "".into();
    assert_eq!(
        select_token_policy(&blank_version).expect_err("blank policy version"),
        TokenPolicySelectorError::BlankPolicyVersion
    );

    let mut blank_transform = approved_transform(
        " ",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    blank_transform.approval_reference = Some("approval:blank".into());
    let mut request = selection_request(vec![blank_transform], Vec::new());
    request.payload = known_payload();
    assert!(matches!(
        select_token_policy(&request).expect_err("blank transform id"),
        TokenPolicySelectorError::BlankTransformId(_)
    ));

    let mut blank_capability = request_with(
        TokenPolicy {
            supported_capabilities: vec![capability(" ", true)],
            transforms: Vec::new(),
            ..policy(Vec::new())
        },
        Vec::new(),
    );
    blank_capability.payload = known_payload();
    assert!(matches!(
        select_token_policy(&blank_capability).expect_err("blank capability id"),
        TokenPolicySelectorError::BlankCapabilityId(_)
    ));

    let transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        " ",
    );
    let request = selection_request(vec![transform], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("blank transform capability"),
        TokenPolicySelectorError::BlankTransformCapability("t1".into())
    );

    let transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        TransformTarget::Tail { id: " ".into() },
        "cap:compact",
    );
    let request = selection_request(vec![transform], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("blank target id"),
        TokenPolicySelectorError::BlankTransformTargetId("t1".into())
    );
}

#[test]
fn duplicate_transform_and_capability_ids_and_targets_fail_closed() {
    let first = approved_transform(
        "dup",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    let mut second = approved_transform(
        "dup",
        TransformKind::RecoveryReference,
        tail_target(),
        "cap:compact",
    );
    second.approval_reference = Some("approval:dup-2".into());
    let request = selection_request(vec![first, second], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("duplicate transform id"),
        TokenPolicySelectorError::DuplicateTransformId("dup".into())
    );

    let duplicate_capability = request_with(
        TokenPolicy {
            supported_capabilities: vec![
                capability("cap:compact", true),
                capability("cap:compact", true),
            ],
            transforms: Vec::new(),
            ..policy(Vec::new())
        },
        Vec::new(),
    );
    assert_eq!(
        select_token_policy(&duplicate_capability).expect_err("duplicate capability id"),
        TokenPolicySelectorError::DuplicateCapabilityId("cap:compact".into())
    );

    let first = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    let second = approved_transform(
        "t2",
        TransformKind::CollapseWhitespace,
        instruction_target(),
        "cap:compact",
    );
    let request = selection_request(vec![first, second], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("duplicate transform target"),
        TokenPolicySelectorError::DuplicateTransformTarget(format!("instruction:{INSTRUCTION_ID}"))
    );
}

#[test]
fn blank_payload_fields_and_permissions_fail_closed() {
    let mut blank_actor = selection_request(Vec::new(), Vec::new());
    blank_actor.payload.manifest.actor = " ".into();
    assert_eq!(
        select_token_policy(&blank_actor).expect_err("blank actor"),
        TokenPolicySelectorError::BlankPayloadField("actor".into())
    );

    let mut blank_instruction = selection_request(Vec::new(), Vec::new());
    blank_instruction.payload.manifest.static_instructions[0].content = " ".into();
    assert_eq!(
        select_token_policy(&blank_instruction).expect_err("blank instruction"),
        TokenPolicySelectorError::BlankPayloadField("instruction.content".into())
    );

    let mut blank_tool = selection_request(Vec::new(), Vec::new());
    blank_tool.payload.manifest.tools[0].name = "".into();
    assert_eq!(
        select_token_policy(&blank_tool).expect_err("blank tool name"),
        TokenPolicySelectorError::BlankPayloadField("tool.name".into())
    );

    let mut blank_tail = selection_request(Vec::new(), Vec::new());
    blank_tail.payload.manifest.tail.content = "".into();
    assert_eq!(
        select_token_policy(&blank_tail).expect_err("blank tail"),
        TokenPolicySelectorError::BlankPayloadField("tail.content".into())
    );

    let mut blank_framing = selection_request(Vec::new(), Vec::new());
    blank_framing.payload.manifest.tool_framing.opening = "".into();
    assert_eq!(
        select_token_policy(&blank_framing).expect_err("blank framing"),
        TokenPolicySelectorError::BlankPayloadField("tool_framing.opening".into())
    );

    let mut duplicate_component = selection_request(Vec::new(), Vec::new());
    duplicate_component.payload.manifest.tail.id = INSTRUCTION_ID.into();
    assert_eq!(
        select_token_policy(&duplicate_component).expect_err("duplicate component"),
        TokenPolicySelectorError::DuplicatePayloadComponentId(INSTRUCTION_ID.into())
    );

    let mut blank_permission = selection_request(Vec::new(), Vec::new());
    blank_permission
        .payload
        .manifest
        .permissions
        .push(" ".into());
    assert_eq!(
        select_token_policy(&blank_permission).expect_err("blank permission"),
        TokenPolicySelectorError::BlankPermission(" ".into())
    );

    let mut duplicate_permission = selection_request(Vec::new(), Vec::new());
    duplicate_permission
        .payload
        .manifest
        .permissions
        .push("read".into());
    assert_eq!(
        select_token_policy(&duplicate_permission).expect_err("duplicate permission"),
        TokenPolicySelectorError::DuplicatePermission("read".into())
    );
}

#[test]
fn invalid_digests_and_retained_originals_fail_closed() {
    let mut transform = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    transform.evidence.digest = Sha256Digest([0u8; 32]);
    let request = selection_request(vec![transform], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("zero evidence digest"),
        TokenPolicySelectorError::InvalidEvidenceDigest("t1".into())
    );

    let mut bad_digest = retained("orig:instruction", instruction_content());
    bad_digest.digest = digest_bytes(b"different bytes");
    let request = selection_request(Vec::new(), vec![bad_digest]);
    assert_eq!(
        select_token_policy(&request).expect_err("bad retained digest"),
        TokenPolicySelectorError::InvalidRetainedOriginalDigest("orig:instruction".into())
    );

    let mut bad_length = retained("orig:instruction", instruction_content());
    bad_length.byte_length += 1;
    let request = selection_request(Vec::new(), vec![bad_length]);
    assert_eq!(
        select_token_policy(&request).expect_err("bad retained length"),
        TokenPolicySelectorError::InvalidRetainedOriginalLength("orig:instruction".into())
    );

    let mut blank_id = retained(" ", instruction_content());
    blank_id.digest = digest_bytes(instruction_content().as_bytes());
    let request = selection_request(Vec::new(), vec![blank_id]);
    assert_eq!(
        select_token_policy(&request).expect_err("blank retained id"),
        TokenPolicySelectorError::BlankRetainedOriginalId
    );

    let request = selection_request(
        Vec::new(),
        vec![
            retained("orig:same", instruction_content()),
            retained("orig:same", instruction_content()),
        ],
    );
    assert_eq!(
        select_token_policy(&request).expect_err("duplicate retained id"),
        TokenPolicySelectorError::DuplicateRetainedOriginalId("orig:same".into())
    );
}

#[test]
fn inconsistent_approval_references_fail_closed() {
    let mut missing_reference = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    missing_reference.approval_reference = None;
    let request = selection_request(vec![missing_reference], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("approved needs reference"),
        TokenPolicySelectorError::InconsistentApprovalReference("t1".into())
    );

    let mut blank_reference = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    blank_reference.approval = ApprovalStatus::Pending;
    blank_reference.approval_reference = Some(" ".into());
    let request = selection_request(vec![blank_reference], Vec::new());
    assert_eq!(
        select_token_policy(&request).expect_err("blank approval reference"),
        TokenPolicySelectorError::InconsistentApprovalReference("t1".into())
    );
}

#[test]
fn invalid_authoritative_checks_fail_closed() {
    let mut blank_actor = selection_request(Vec::new(), Vec::new());
    blank_actor.payload.checks.identity.required_actor = " ".into();
    assert!(matches!(
        select_token_policy(&blank_actor).expect_err("blank required actor"),
        TokenPolicySelectorError::InvalidChecks(_)
    ));

    let mut duplicate_permission = selection_request(Vec::new(), Vec::new());
    duplicate_permission
        .payload
        .checks
        .permission
        .required_permissions = vec!["read".into(), "read".into()];
    assert!(matches!(
        select_token_policy(&duplicate_permission).expect_err("duplicate required permission"),
        TokenPolicySelectorError::InvalidChecks(_)
    ));

    let mut zero_quota = selection_request(Vec::new(), Vec::new());
    zero_quota.payload.checks.quota.max_payload_bytes = 0;
    assert!(matches!(
        select_token_policy(&zero_quota).expect_err("zero quota"),
        TokenPolicySelectorError::InvalidChecks(_)
    ));

    let mut zero_capacity = selection_request(Vec::new(), Vec::new());
    zero_capacity.payload.checks.headroom.capacity_bytes = 0;
    assert!(matches!(
        select_token_policy(&zero_capacity).expect_err("zero capacity"),
        TokenPolicySelectorError::InvalidChecks(_)
    ));

    let mut headroom_over_capacity = selection_request(Vec::new(), Vec::new());
    headroom_over_capacity
        .payload
        .checks
        .headroom
        .minimum_headroom_bytes = headroom_over_capacity
        .payload
        .checks
        .headroom
        .capacity_bytes
        + 1;
    assert!(matches!(
        select_token_policy(&headroom_over_capacity).expect_err("headroom over capacity"),
        TokenPolicySelectorError::InvalidChecks(_)
    ));
}

#[test]
fn serde_round_trips_and_rejects_unknown_fields() {
    let request = apply_one_recovery_request();
    let report = select_token_policy(&request).expect("selection succeeds");

    let report_json = serde_json::to_value(&report).expect("report serializes");
    let round_trip: TokenPolicySelectionReport =
        serde_json::from_value(report_json.clone()).expect("report deserializes");
    assert_eq!(round_trip, report);

    let mut unknown_report = report_json;
    unknown_report
        .as_object_mut()
        .expect("report object")
        .insert("unexpected".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<TokenPolicySelectionReport>(unknown_report).is_err());

    let request_json = serde_json::to_value(&request).expect("request serializes");
    let request_round_trip: TokenPolicySelectionRequest =
        serde_json::from_value(request_json).expect("request deserializes");
    assert_eq!(request_round_trip, request);

    let mut unknown_transform =
        serde_json::to_value(&request.policy.transforms[0]).expect("transform serializes");
    unknown_transform
        .as_object_mut()
        .expect("transform object")
        .insert("extra".into(), serde_json::json!(1));
    assert!(serde_json::from_value::<TokenPolicyTransform>(unknown_transform).is_err());
}

#[test]
fn rejected_revoked_and_pending_transforms_are_skipped_and_leave_targets_unchanged() {
    let cases: [(&str, ApprovalStatus, TransformSkipReason); 3] = [
        (
            "t-pending",
            ApprovalStatus::Pending,
            TransformSkipReason::Unapproved,
        ),
        (
            "t-rejected",
            ApprovalStatus::Rejected,
            TransformSkipReason::Rejected,
        ),
        (
            "t-revoked",
            ApprovalStatus::Revoked,
            TransformSkipReason::Revoked,
        ),
    ];
    for (id, status, reason) in cases {
        let mut transform = approved_transform(
            id,
            TransformKind::RecoveryReference,
            instruction_target(),
            "cap:compact",
        );
        transform.approval = status;
        transform.approval_reference = None;
        let request = selection_request(
            vec![transform],
            vec![retained("orig:instruction", instruction_content())],
        );
        let report = select_token_policy(&request).expect("selection succeeds");
        assert_eq!(report.applied.len(), 0, "id {id}");
        assert_eq!(report.skipped.len(), 1, "id {id}");
        assert_eq!(report.skipped[0].transform_id, id);
        assert_eq!(report.skipped[0].reason, reason, "id {id}");
        assert_eq!(
            report.sealed_payload.manifest.static_instructions[0].content,
            instruction_content()
        );
        assert!(report.recovery_handles.is_empty());
        assert_eq!(report.before, report.after);
        recheck_final_serialization(&request, &report).expect("recheck succeeds");
    }
}

#[test]
fn revoked_transform_is_skipped_and_its_target_is_unchanged() {
    let approved = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    let mut revoked = approved_transform(
        "t2",
        TransformKind::RecoveryReference,
        TransformTarget::Tool { id: TOOL_ID.into() },
        "cap:compact",
    );
    revoked.approval = ApprovalStatus::Revoked;
    revoked.approval_reference = None;
    let request = selection_request(
        vec![approved, revoked],
        vec![retained("orig:instruction", instruction_content())],
    );
    let report = select_token_policy(&request).expect("selection succeeds");
    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.applied[0].transform_id, "t1");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].transform_id, "t2");
    assert_eq!(report.skipped[0].reason, TransformSkipReason::Revoked);
    assert_eq!(
        report.sealed_payload.manifest.tools[0].schema,
        tool_schema()
    );
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        "[recovery:handle:t1]"
    );
    assert!(
        report
            .recovery_handles
            .iter()
            .all(|handle| handle.transform_id == "t1")
    );
    recheck_final_serialization(&request, &report).expect("recheck succeeds");
}

#[test]
fn recheck_rejects_extra_content_around_the_recovery_token() {
    let collapse = approved_transform(
        "t1",
        TransformKind::CollapseWhitespace,
        tail_target(),
        "cap:compact",
    );
    let request = selection_request(vec![collapse], vec![retained("orig:tail", tail_content())]);
    let mut report = select_token_policy(&request).expect("selection succeeds");
    let token = report.recovery_handles[0].token.clone();
    let tail = report.sealed_payload.manifest.tail.clone();
    assert!(tail.content.ends_with(&format!(" {token}")));
    let mut tampered = tail;
    tampered.content.push_str(" extra");
    let bytes = tampered.content.as_bytes().to_vec();
    report.sealed_payload.manifest.tail = tampered;
    let applied = &mut report.applied[0];
    applied.span.after_digest = digest_bytes(&bytes);
    applied.span.after_byte_length = bytes.len() as u64;
    resync_sealed(&mut report);
    let error = recheck_final_serialization(&request, &report)
        .expect_err("extra content around the token is rejected");
    match error {
        TokenPolicySelectorError::ReportMismatch(message) => {
            assert!(message.contains("transformed output for t1"), "{message}")
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn recheck_catches_wrong_after_span_digest_and_length() {
    for field in ["after_digest", "after_byte_length"] {
        let request = apply_one_recovery_request();
        let mut report = select_token_policy(&request).expect("selection succeeds");
        let applied = &mut report.applied[0];
        if field == "after_digest" {
            applied.span.after_digest = digest_bytes(b"tampered");
        } else {
            applied.span.after_byte_length += 1;
        }
        let error = recheck_final_serialization(&request, &report)
            .expect_err("wrong after span is rejected");
        assert!(
            matches!(&error, TokenPolicySelectorError::ReportMismatch(_)),
            "field {field}: {error}"
        );
    }
}

// ---------------------------------------------------------------------------
// Gauntlet 1.14: forged-report / skipped-transform / handle / digest attacks.
// ---------------------------------------------------------------------------

#[test]
fn skipped_transform_target_that_changed_is_rejected_by_protected_fields() {
    let mut rejected = approved_transform(
        "t-rej",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    rejected.approval = ApprovalStatus::Rejected;
    rejected.approval_reference = None;
    let request = selection_request(
        vec![rejected],
        vec![retained("orig:instruction", instruction_content())],
    );
    let mut report = select_token_policy(&request).expect("honest selection skips");
    assert_eq!(report.applied.len(), 0);
    assert_eq!(report.skipped[0].reason, TransformSkipReason::Rejected);

    // Forge a content change on the skipped transform's target.
    report.sealed_payload.manifest.static_instructions[0]
        .content
        .push_str(" FORGED");
    resync_sealed(&mut report);
    let error = recheck_final_serialization(&request, &report)
        .expect_err("changed target of a skipped transform must be rejected");
    assert!(
        matches!(&error, TokenPolicySelectorError::ProtectedFieldChanged(field) if field == "instruction_content"),
        "unexpected error: {error:?}"
    );
}

#[test]
fn revoked_transform_cannot_be_replayed_as_applied() {
    let approved_request = apply_one_recovery_request();
    let report = select_token_policy(&approved_request).expect("approved selection");
    assert_eq!(report.applied[0].transform_id, "t1");

    // The same report is presented against a policy that revoked t1.
    let mut revoked_request = approved_request.clone();
    revoked_request.policy.transforms[0].approval = ApprovalStatus::Revoked;
    revoked_request.policy.transforms[0].approval_reference = None;

    let error = recheck_final_serialization(&revoked_request, &report)
        .expect_err("a revoked transform must not verify as applied");
    assert!(
        matches!(&error, TokenPolicySelectorError::ReportMismatch(message) if message.contains("not eligible")),
        "unexpected error: {error:?}"
    );
}

#[test]
fn wrong_recovery_handle_ids_are_rejected() {
    // Mutating the applied record's handle id.
    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection");
    report.applied[0].recovery_handle_id = "handle:forged".into();
    let error = recheck_final_serialization(&request, &report).unwrap_err();
    assert!(
        matches!(&error, TokenPolicySelectorError::RecoveryHandleMismatch(_)),
        "unexpected: {error:?}"
    );

    // Mutating the handle record's own id while the applied id stays valid.
    let mut report = select_token_policy(&request).expect("selection");
    report.recovery_handles[0].id = "handle:forged".into();
    let error = recheck_final_serialization(&request, &report).unwrap_err();
    assert!(
        matches!(&error, TokenPolicySelectorError::RecoveryHandleMissing(_)),
        "unexpected: {error:?}"
    );
}

#[test]
fn swapped_before_and_after_digests_are_rejected() {
    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection");
    let before = report.applied[0].span.before_digest;
    let after = report.applied[0].span.after_digest;
    report.applied[0].span.before_digest = after;
    report.applied[0].span.after_digest = before;
    let error = recheck_final_serialization(&request, &report).unwrap_err();
    assert!(
        matches!(&error, TokenPolicySelectorError::ReportMismatch(message) if message.contains("before span")),
        "unexpected: {error:?}"
    );
}

#[test]
fn extra_bytes_around_a_recovery_reference_token_are_rejected() {
    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection");
    assert_eq!(
        report.sealed_payload.manifest.static_instructions[0].content,
        "[recovery:handle:t1]"
    );
    report.sealed_payload.manifest.static_instructions[0]
        .content
        .push_str(" extra");
    let bytes = report.sealed_payload.manifest.static_instructions[0]
        .content
        .as_bytes()
        .to_vec();
    report.applied[0].span.after_digest = digest_bytes(&bytes);
    report.applied[0].span.after_byte_length = bytes.len() as u64;
    resync_sealed(&mut report);
    let error = recheck_final_serialization(&request, &report).unwrap_err();
    assert!(
        matches!(
            &error,
            TokenPolicySelectorError::RecoveryHandleTokenMissing(_)
        ) || matches!(&error, TokenPolicySelectorError::ReportMismatch(_)),
        "unexpected: {error:?}"
    );
}

#[test]
fn duplicate_transform_targets_are_rejected_so_exact_output_cannot_be_chained() {
    // Two transforms targeting the same component would make the baseline ->
    // final mapping a chain; the exact-output check recomputes a single
    // transform from the original, so the policy validator forbids the
    // ambiguity up front.
    let first = approved_transform(
        "t1",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    let second = approved_transform(
        "t2",
        TransformKind::CollapseWhitespace,
        instruction_target(),
        "cap:compact",
    );
    let request = selection_request(
        vec![first, second],
        vec![retained("orig:instruction", instruction_content())],
    );
    let error = select_token_policy(&request).unwrap_err();
    assert!(
        matches!(
            &error,
            TokenPolicySelectorError::DuplicateTransformTarget(_)
        ),
        "unexpected: {error:?}"
    );
}

#[test]
fn forged_applied_transform_for_unknown_policy_id_is_rejected() {
    let request = apply_one_recovery_request();
    let mut report = select_token_policy(&request).expect("selection");
    report.applied[0].transform_id = "t-ghost".into();
    // Keep partition accounting consistent by renaming the handle too is not
    // enough: the applied id must exist in the policy.
    let error = recheck_final_serialization(&request, &report).unwrap_err();
    // The partition check rejects an id absent from the policy; even if
    // partition accounting were forged consistently, the per-record policy
    // lookup rejects it as an unknown applied transform.
    assert!(
        matches!(&error, TokenPolicySelectorError::ReportMismatch(message)
            if message.contains("transform partition") || message.contains("unknown applied transform")),
        "unexpected: {error:?}"
    );
}

#[test]
fn s08_revoked_transform_with_non_blank_reference_skips_as_revoked_and_blank_fails() {
    let mut revoked_with_ref = approved_transform(
        "t-rev-ref",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    revoked_with_ref.approval = ApprovalStatus::Revoked;
    revoked_with_ref.approval_reference = Some("rev-ticket-42".into());
    let req = selection_request(
        vec![revoked_with_ref],
        vec![retained("orig:instruction", instruction_content())],
    );
    let report = select_token_policy(&req).expect("non-blank ref on Revoked is allowed");
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].reason, TransformSkipReason::Revoked);

    let mut revoked_blank_ref = approved_transform(
        "t-rev-blank",
        TransformKind::RecoveryReference,
        instruction_target(),
        "cap:compact",
    );
    revoked_blank_ref.approval = ApprovalStatus::Revoked;
    revoked_blank_ref.approval_reference = Some("   ".into());
    let bad_req = selection_request(vec![revoked_blank_ref], Vec::new());
    assert_eq!(
        select_token_policy(&bad_req).expect_err("blank ref on Revoked must fail"),
        TokenPolicySelectorError::InconsistentApprovalReference("t-rev-blank".into())
    );
}
