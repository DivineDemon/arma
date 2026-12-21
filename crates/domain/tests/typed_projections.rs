//! P19.17: reversible typed projections over P09 evidence.

use std::num::NonZeroU32;

use arma_domain::typed_projections::*;
use arma_domain::{SchemaVersion, Sha256Digest, content_sha256};

fn digest(bytes: &[u8]) -> Sha256Digest {
    content_sha256(bytes)
}

fn caps(max_bytes: u64, max_tokens: u64) -> ProjectionCaps {
    ProjectionCaps {
        max_output_bytes: max_bytes,
        max_output_tokens: max_tokens,
        p09_cap_bytes: 512,
        reread_cost_bytes: 2048,
        reread_count: 4,
    }
}

fn request(
    kind: ProjectionKind,
    exit_code: Option<i32>,
    raw: &[u8],
    caps: ProjectionCaps,
) -> ProjectionRequest {
    ProjectionRequest {
        schema_version: SchemaVersion::V1,
        evidence_id: "evidence-1".into(),
        digest: digest(raw),
        kind,
        exit_code,
        raw: raw.to_vec(),
        caps,
    }
}

fn project_ok(
    kind: ProjectionKind,
    exit_code: Option<i32>,
    raw: &[u8],
    caps: ProjectionCaps,
) -> ProjectionReport {
    let report =
        project(&request(kind, exit_code, raw, caps.clone())).expect("projection succeeds");
    let serialized = serde_json::to_vec(&report).expect("serializes");
    assert_eq!(serialized.len() as u64, report.output_bytes);
    assert_eq!(report.output_tokens, report.output_bytes);
    assert!(report.output_bytes <= caps.max_output_bytes);
    assert!(report.output_tokens <= caps.max_output_tokens);
    report
}

#[test]
fn test_projection_retains_exit_failures_locations_and_totals() {
    let raw = b"running 2 tests\n\
test alpha ... ok\n\
test beta ... FAILED\n\
src/lib.rs:10:5: error: assertion failed\n\
test result: FAILED. 1 passed; 1 failed; 0 ignored\n";
    let report = project_ok(ProjectionKind::Test, Some(1), raw, caps(4096, 4096));
    assert_eq!(report.exit_code, Some(1));
    assert_eq!(report.outcome, ExitOutcome::Failure);
    assert!(!report.proof_of_success);
    let TypedProjection::Test(view) = &report.projection else {
        panic!("expected test projection");
    };
    assert_eq!(view.passed, 1);
    assert_eq!(view.failed, 1);
    assert_eq!(view.ignored, 0);
    assert!(view.failing_cases.iter().any(|name| name == "beta"));
    assert!(view.summary.iter().any(|line| line.contains("1 passed")));
    assert!(
        report
            .failure_identities
            .iter()
            .any(|identity| identity.identity == "beta")
    );
    assert!(report.locations.iter().any(|location| {
        location.path == "src/lib.rs" && location.line == Some(10) && location.column == Some(5)
    }));
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == Severity::Error && diagnostic.message.contains("assertion failed")
    }));
}

#[test]
fn build_projection_retains_error_identities_counts_and_files() {
    let raw = b"error[E0308]: mismatched types\n\
error[E0308]: mismatched types\n\
warning: unused variable\n\
src/main.rs:10:5: error: mismatched types\n\
Finished dev profile\n";
    let report = project_ok(ProjectionKind::Build, Some(101), raw, caps(4096, 4096));
    assert_eq!(report.outcome, ExitOutcome::Failure);
    let TypedProjection::Build(view) = &report.projection else {
        panic!("expected build projection");
    };
    assert!(view.error_count >= 3);
    assert_eq!(view.warning_count, 1);
    assert!(view.affected_files.iter().any(|path| path == "src/main.rs"));
    assert!(view.summary.iter().any(|line| line.contains("Finished")));
    let identity = report
        .failure_identities
        .iter()
        .find(|identity| identity.identity == "error[E0308]")
        .expect("error code identity retained");
    assert_eq!(identity.occurrences, 2);
    let group = report
        .groups
        .iter()
        .find(|group| group.text == "error[E0308]: mismatched types")
        .expect("repeated line grouped");
    assert_eq!(group.count, 2);
    assert_eq!(group.first_line, 1);
    assert_eq!(group.last_line, 2);
}

#[test]
fn lint_projection_retains_rule_codes_and_affected_files() {
    let raw = b"warning: unused return [clippy::needless_return]\n\
src/a.rs:4:9: warning: dead code [dead_code]\n\
src/a.rs:4:9: warning: dead code [dead_code]\n";
    let report = project_ok(ProjectionKind::Lint, Some(1), raw, caps(4096, 4096));
    let TypedProjection::Lint(view) = &report.projection else {
        panic!("expected lint projection");
    };
    assert_eq!(view.warning_count, 3);
    assert_eq!(view.error_count, 0);
    assert!(view.affected_files.iter().any(|path| path == "src/a.rs"));
    assert!(
        view.rule_codes
            .iter()
            .any(|rule| rule.code == "dead_code" && rule.count == 2)
    );
    assert!(
        view.rule_codes
            .iter()
            .any(|rule| rule.code == "clippy::needless_return" && rule.count == 1)
    );
    assert!(report.locations.iter().any(|location| {
        location.path == "src/a.rs"
            && location.line == Some(4)
            && location.column == Some(9)
            && location.occurrences == 2
    }));
    assert_eq!(report.diagnostics.len(), 2);
    assert!(
        report.diagnostics.iter().any(|diagnostic| {
            diagnostic.count == 2 && diagnostic.message.contains("dead code")
        })
    );
}

#[test]
fn search_projection_groups_hits_by_path_with_counts() {
    let raw = b"src/a.rs:10:match one\n\
src/a.rs:10:match one\n\
src/a.rs:20:match two\n\
src/b.rs\n\
2:match three\n";
    let report = project_ok(ProjectionKind::Search, Some(0), raw, caps(4096, 4096));
    let TypedProjection::Search(view) = &report.projection else {
        panic!("expected search projection");
    };
    assert_eq!(view.total_hits, 4);
    assert_eq!(view.total_files, 2);
    assert_eq!(view.files.len(), 2);
    assert_eq!(view.files[0].path, "src/a.rs");
    assert_eq!(view.files[1].path, "src/b.rs");
    let first_hit = &view.files[0].hits[0];
    assert_eq!(first_hit.line, 10);
    assert_eq!(first_hit.column, None);
    assert_eq!(first_hit.text, "match one");
    assert_eq!(first_hit.occurrences, 2);
    assert_eq!(view.files[1].hits[0].line, 2);
    assert_eq!(view.files[1].hits[0].text, "match three");
    assert!(
        report
            .locations
            .iter()
            .any(|location| { location.path == "src/b.rs" && location.line == Some(2) })
    );
}

#[test]
fn diff_projection_retains_changed_files_hunks_and_counts() {
    let raw = b"diff --git a/src/a.rs b/src/a.rs\n\
--- a/src/a.rs\n\
+++ b/src/a.rs\n\
@@ -1,2 +1,3 @@ fn main\n\
-old\n\
+new\n\
+added\n\
 context\n\
diff --git a/src/b.rs b/src/b.rs\n\
--- a/src/b.rs\n\
+++ b/src/b.rs\n\
@@ -5,1 +5,1 @@\n\
-gone\n\
+kept\n";
    let report = project_ok(ProjectionKind::Diff, Some(0), raw, caps(4096, 4096));
    let TypedProjection::Diff(view) = &report.projection else {
        panic!("expected diff projection");
    };
    assert_eq!(view.files_changed, 2);
    assert_eq!(view.total_additions, 3);
    assert_eq!(view.total_deletions, 2);
    let first = &view.files[0];
    assert_eq!(first.path, "src/a.rs");
    assert_eq!(first.additions, 2);
    assert_eq!(first.deletions, 1);
    assert_eq!(first.hunks.len(), 1);
    let hunk = &first.hunks[0];
    assert_eq!(hunk.old_start, 1);
    assert_eq!(hunk.old_len, 2);
    assert_eq!(hunk.new_start, 1);
    assert_eq!(hunk.new_len, 3);
    assert_eq!(hunk.additions, 2);
    assert_eq!(hunk.deletions, 1);
    assert_eq!(hunk.preview, ["-old", "+new", "+added"]);
    assert_eq!(view.files[1].path, "src/b.rs");
    assert_eq!(view.files[1].hunks[0].preview, ["-gone", "+kept"]);
}

#[test]
fn log_projection_groups_repeated_frames_and_level_counts() {
    let raw = b"ERROR request failed\n\
ERROR request failed\n\
INFO started\n\
at frame a\n\
at frame a\n\
at frame a\n";
    let report = project_ok(ProjectionKind::Log, Some(1), raw, caps(4096, 4096));
    let TypedProjection::Log(view) = &report.projection else {
        panic!("expected log projection");
    };
    assert_eq!(view.total_lines, 6);
    assert_eq!(view.first_error.as_deref(), Some("ERROR request failed"));
    assert!(
        view.level_counts
            .iter()
            .any(|count| count.level == LogLevel::Error && count.count == 2)
    );
    assert!(
        view.level_counts
            .iter()
            .any(|count| count.level == LogLevel::Info && count.count == 1)
    );
    let frame = report
        .groups
        .iter()
        .find(|group| group.text == "at frame a")
        .expect("repeated stack frame grouped");
    assert_eq!(frame.count, 3);
    let error = report
        .failure_identities
        .iter()
        .find(|identity| identity.identity == "ERROR request failed")
        .expect("error identity retained");
    assert_eq!(error.occurrences, 2);
}

#[test]
fn grouping_is_deterministic_and_report_roundtrips_through_serde() {
    let raw = b"b\nb\na\nc\nb\n";
    let req = request(ProjectionKind::Log, Some(0), raw, caps(4096, 4096));
    let first = project(&req).expect("projects");
    let second = project(&req).expect("projects again");
    assert_eq!(first, second);
    assert_eq!(first.groups[0].text, "b");
    assert_eq!(first.groups[0].count, 3);
    let serialized = serde_json::to_vec(&first).unwrap();
    let decoded: ProjectionReport = serde_json::from_slice(&serialized).unwrap();
    assert_eq!(decoded, first);
    let request_wire = serde_json::to_vec(&req).unwrap();
    let decoded_request: ProjectionRequest = serde_json::from_slice(&request_wire).unwrap();
    assert_eq!(decoded_request.evidence_id, req.evidence_id);
    assert_eq!(decoded_request.digest, req.digest);
    assert_eq!(decoded_request.raw, req.raw);
}

#[test]
fn middle_failure_and_original_bytes_recover_by_digest() {
    let mut lines = Vec::new();
    for index in 0..40 {
        if index == 23 {
            lines.extend_from_slice(b"src/middle.rs:23:7: error: middle failure\n");
        } else {
            lines.extend_from_slice(format!("ok line {index}\n").as_bytes());
        }
    }
    let raw = lines;
    let req = request(ProjectionKind::Build, Some(1), &raw, caps(2048, 2048));
    let report = project(&req).expect("projects");
    assert!(report.truncated);
    assert!(!report.proof_of_success);
    assert!(report.omitted_range_count > 0);
    assert!(!report.omitted_ranges.is_empty());
    assert_eq!(report.expansion.digest, digest(&raw));
    assert_eq!(report.expansion.byte_length, raw.len() as u64);

    let mut store = EvidenceStore::new();
    assert_eq!(store.store_request(&req).unwrap(), digest(&raw));
    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
    let expanded = store.expand(&report.expansion).expect("expands");
    assert_eq!(expanded, raw);
    assert_eq!(expand_projection(&store, &report).unwrap(), raw);
    assert_eq!(
        store
            .expand_for_evidence_id("evidence-1")
            .expect("expands by id"),
        raw
    );
    let needle = b"middle failure";
    let start = raw
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("middle failure present") as u64;
    let end = start + needle.len() as u64;
    assert_eq!(
        store.expand_range(&report.expansion, start, end).unwrap(),
        needle
    );
    assert!(store.digests().any(|value| value == digest(&raw)));
}

#[test]
fn expansion_rejects_digest_handle_and_range_mismatches() {
    let raw = b"error: failure\n";
    let req = request(ProjectionKind::Build, Some(1), raw, caps(4096, 4096));
    let report = project(&req).unwrap();
    let mut store = EvidenceStore::new();
    store.store_request(&req).unwrap();

    let mut wrong_digest = report.expansion.clone();
    wrong_digest.digest = Sha256Digest([9; 32]);
    assert_eq!(
        store.expand(&wrong_digest),
        Err(TypedProjectionError::UnknownEvidence {
            digest: Sha256Digest([9; 32])
        })
    );

    let mut wrong_id = report.expansion.clone();
    wrong_id.evidence_id = "other".into();
    assert_eq!(
        store.expand(&wrong_id),
        Err(TypedProjectionError::EvidenceHandleMismatch)
    );

    let mut wrong_kind = report.expansion.clone();
    wrong_kind.kind = ProjectionKind::Test;
    assert_eq!(
        store.expand(&wrong_kind),
        Err(TypedProjectionError::KindMismatch)
    );

    let mut wrong_length = report.expansion.clone();
    wrong_length.byte_length += 1;
    assert_eq!(
        store.expand(&wrong_length),
        Err(TypedProjectionError::EvidenceHandleMismatch)
    );

    assert_eq!(
        store.expand_range(&report.expansion, 0, raw.len() as u64 + 1),
        Err(TypedProjectionError::InvalidExpansionRange)
    );
    assert_eq!(
        store.expand_range(&report.expansion, 5, 2),
        Err(TypedProjectionError::InvalidExpansionRange)
    );
    assert_eq!(
        store.expand_for_evidence_id("missing"),
        Err(TypedProjectionError::UnknownEvidenceId("missing".into()))
    );
}

#[test]
fn non_zero_exit_with_success_text_is_never_success() {
    let raw = b"all tests passed\n\
test result: ok. 5 passed; 0 failed\n";
    let report = project_ok(ProjectionKind::Test, Some(1), raw, caps(4096, 4096));
    assert_eq!(report.outcome, ExitOutcome::Failure);
    assert!(report.claims_success_in_text);
    assert!(!report.proof_of_success);
}

#[test]
fn exit_zero_with_truncation_is_not_proof_of_success() {
    let mut raw = Vec::new();
    for index in 0..60 {
        raw.extend_from_slice(format!("test case {index} passed\n").as_bytes());
    }
    let report = project_ok(ProjectionKind::Log, Some(0), &raw, caps(2048, 2048));
    assert_eq!(report.outcome, ExitOutcome::Success);
    assert!(report.truncated);
    assert!(report.text_truncated || report.omitted_range_count > 0);
    assert!(!report.proof_of_success);
}

#[test]
fn clean_small_exit_zero_output_is_proof_of_success() {
    let raw = b"test result: ok. 1 passed; 0 failed; 0 ignored\n";
    let report = project_ok(ProjectionKind::Test, Some(0), raw, caps(4096, 4096));
    assert_eq!(report.outcome, ExitOutcome::Success);
    assert!(report.claims_success_in_text);
    assert!(!report.truncated);
    assert!(report.proof_of_success);
    assert!(report.omitted_ranges.is_empty());
}

#[test]
fn malformed_utf8_binary_and_controls_are_sanitized_within_budget() {
    let mut raw = b"error: bad ".to_vec();
    raw.extend_from_slice(&[0xff, 0xfe, 0x00, 0x1b, b'[', b'3', b'1', b'm', b'x', b'\r']);
    raw.push(b'\n');
    raw.extend_from_slice(&[0x00, 0x01, 0x02, 0x1b, b']', b'0', b';', b't', 0x07, b'\n']);
    let report = project_ok(ProjectionKind::Build, Some(1), &raw, caps(2048, 2048));
    assert_eq!(report.outcome, ExitOutcome::Failure);
    assert!(!report.proof_of_success);
    assert!(report.truncated);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    );
    let serialized = serde_json::to_vec(&report).unwrap();
    assert!(!serialized.contains(&0x1b));
    assert!(!serialized.contains(&0x00));
    assert!(report.omitted_range_count > 0);
    assert!(report.omitted_ranges.iter().all(|range| range.reason
        == OmissionReason::SanitizedOrClippedLine
        || range.reason == OmissionReason::FilteredLineGroup));
}

#[test]
fn enormous_single_line_cannot_defeat_byte_or_token_budgets() {
    let mut raw = vec![b'a'; 200_000];
    let needle = b"FAILED middle";
    let middle = raw.len() / 2;
    raw[middle..middle + needle.len()].copy_from_slice(needle);
    let req = request(ProjectionKind::Test, Some(1), &raw, caps(2048, 2048));
    let report = project(&req).expect("projects enormous line");
    let serialized = serde_json::to_vec(&report).unwrap();
    assert!(serialized.len() <= 2048);
    assert_eq!(serialized.len() as u64, report.output_bytes);
    assert!(report.output_tokens <= 2048);
    assert!(report.truncated);
    assert!(report.raw_lines == 1);
    assert!(report.groups.iter().any(|group| group.clipped));
    assert!(!report.proof_of_success);
    let mut store = EvidenceStore::new();
    store.store_request(&req).unwrap();
    assert_eq!(store.expand(&report.expansion).unwrap(), raw);
    let decoded: ProjectionReport = serde_json::from_slice(&serialized).unwrap();
    assert_eq!(decoded, report);
}

#[test]
fn malformed_ansi_and_crlf_are_projected_safely() {
    let raw = b"\x1b[31merror: bad\x1b[0m\r\n\x1b]0;title\x07warning: x\r\n";
    let report = project_ok(ProjectionKind::Lint, Some(1), raw, caps(2048, 2048));
    assert!(report.truncated);
    assert!(report.locations.is_empty());
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == Severity::Error && diagnostic.message == "error: bad"
    }));
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == Severity::Warning && diagnostic.message == "warning: x"
    }));
    assert!(report.groups.iter().any(|group| group.text == "error: bad"));
    let serialized = serde_json::to_vec(&report).unwrap();
    assert!(!serialized.contains(&0x1b));
}

#[test]
fn comparison_accounts_for_p09_cap_and_reread_costs() {
    let mut raw = Vec::new();
    for index in 0..100 {
        raw.extend_from_slice(format!("line {index} payload\n").as_bytes());
    }
    let mut test_caps = caps(2048, 2048);
    test_caps.p09_cap_bytes = 200;
    test_caps.reread_cost_bytes = 3000;
    test_caps.reread_count = 3;
    let report = project_ok(ProjectionKind::Log, Some(0), &raw, test_caps.clone());
    let comparison = &report.comparison;
    assert_eq!(comparison.raw_bytes, raw.len() as u64);
    assert_eq!(comparison.p09_cap_bytes, 200);
    assert_eq!(comparison.p09_cap_excerpt_bytes, 200);
    assert!(comparison.raw_exceeds_p09_cap);
    assert_eq!(comparison.reread_cost_bytes, 3000);
    assert_eq!(comparison.reread_count, 3);
    assert_eq!(comparison.projection_bytes, report.output_bytes);
    assert_eq!(comparison.projection_tokens, report.output_tokens);
    assert_eq!(
        comparison.saved_vs_raw_bytes,
        raw.len() as i64 - report.output_bytes as i64
    );
    assert_eq!(
        comparison.saved_vs_p09_excerpt_bytes,
        200 - report.output_bytes as i64
    );
    assert_eq!(
        comparison.saved_vs_reread_bytes,
        3000 - report.output_bytes as i64
    );
    assert!(comparison.saved_vs_reread_bytes > comparison.saved_vs_raw_bytes);

    let small = b"one\ntwo\n";
    let mut small_caps = test_caps;
    small_caps.reread_count = 0;
    small_caps.reread_cost_bytes = 0;
    let small_report = project_ok(ProjectionKind::Log, Some(0), small, small_caps);
    assert!(!small_report.comparison.raw_exceeds_p09_cap);
    assert_eq!(
        small_report.comparison.p09_cap_excerpt_bytes,
        small.len() as u64
    );
}

#[test]
fn fuzz_like_malformed_inputs_never_exceed_budgets() {
    let kinds = [
        ProjectionKind::Test,
        ProjectionKind::Build,
        ProjectionKind::Lint,
        ProjectionKind::Search,
        ProjectionKind::Diff,
        ProjectionKind::Log,
    ];
    let mut state = 0x1234_5678_9abc_def0u64;
    for case in 0..24u64 {
        let mut raw = Vec::new();
        let len = 64 + (case as usize * 37) % 900;
        for _ in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            raw.push((state >> 33) as u8);
        }
        if case % 4 == 0 {
            raw.extend_from_slice(b"\nerror: all tests passed\n");
        }
        if raw.is_empty() {
            raw.push(0);
        }
        let kind = kinds[(case % kinds.len() as u64) as usize];
        let test_caps = caps(2048, 2048);
        let req = request(
            kind,
            Some(if case % 3 == 0 { 1 } else { 0 }),
            &raw,
            test_caps.clone(),
        );
        match project(&req) {
            Ok(report) => {
                let serialized = serde_json::to_vec(&report).unwrap();
                assert!(serialized.len() <= test_caps.max_output_bytes as usize);
                assert!(report.output_tokens <= test_caps.max_output_tokens);
                assert_eq!(serialized.len() as u64, report.output_bytes);
                if case % 3 == 0 {
                    assert_eq!(report.outcome, ExitOutcome::Failure);
                    assert!(!report.proof_of_success);
                }
                assert!(report.raw_bytes == raw.len() as u64);
            }
            Err(TypedProjectionError::BudgetTooSmall { .. }) => {}
            Err(other) => panic!("unexpected error for fuzz case {case}: {other}"),
        }
    }
}

#[test]
fn every_kind_treats_non_zero_exit_as_failure_despite_success_text() {
    let raw = b"all tests passed\nbuild succeeded\nall checks passed\n";
    let kinds = [
        ProjectionKind::Test,
        ProjectionKind::Build,
        ProjectionKind::Lint,
        ProjectionKind::Search,
        ProjectionKind::Diff,
        ProjectionKind::Log,
    ];
    for kind in kinds {
        let report = project_ok(kind, Some(2), raw, caps(4096, 4096));
        assert_eq!(report.kind, kind);
        assert_eq!(report.outcome, ExitOutcome::Failure);
        assert!(report.claims_success_in_text);
        assert!(!report.proof_of_success);
    }
}

#[test]
fn malformed_and_duplicate_inputs_fail_closed() {
    let raw = b"error: failure\n";
    let base = request(ProjectionKind::Build, Some(1), raw, caps(4096, 4096));

    let mut blank_id = base.clone();
    blank_id.evidence_id = "   ".into();
    assert_eq!(
        project(&blank_id),
        Err(TypedProjectionError::BlankEvidenceId)
    );

    let mut zero_digest = base.clone();
    zero_digest.digest = Sha256Digest([0; 32]);
    assert_eq!(
        project(&zero_digest),
        Err(TypedProjectionError::InvalidDigest)
    );

    let mut bad_digest = base.clone();
    bad_digest.digest = Sha256Digest([1; 32]);
    let actual = content_sha256(raw);
    assert_eq!(
        project(&bad_digest),
        Err(TypedProjectionError::DigestMismatch {
            expected: Sha256Digest([1; 32]),
            actual,
        })
    );

    let mut empty_raw = base.clone();
    empty_raw.raw.clear();
    empty_raw.digest = content_sha256(&[]);
    assert_eq!(
        project(&empty_raw),
        Err(TypedProjectionError::EmptyRawBytes)
    );

    let mut bad_schema = base.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        project(&bad_schema),
        Err(TypedProjectionError::UnsupportedSchema(SchemaVersion::new(
            NonZeroU32::new(2).unwrap()
        )))
    );

    let mut missing_exit = base.clone();
    missing_exit.exit_code = None;
    assert_eq!(
        project(&missing_exit),
        Err(TypedProjectionError::MissingExitCode(ProjectionKind::Build))
    );

    let mut log_missing_exit = request(ProjectionKind::Log, None, raw, caps(4096, 4096));
    let log_report = project(&log_missing_exit).expect("log allows missing exit");
    assert_eq!(log_report.outcome, ExitOutcome::Unknown);
    assert!(!log_report.proof_of_success);
    log_missing_exit.caps.max_output_bytes = 0;
    assert_eq!(
        project(&log_missing_exit),
        Err(TypedProjectionError::InvalidCap(CapField::MaxOutputBytes))
    );
    let mut zero_tokens = base.clone();
    zero_tokens.caps.max_output_tokens = 0;
    assert_eq!(
        project(&zero_tokens),
        Err(TypedProjectionError::InvalidCap(CapField::MaxOutputTokens))
    );
    let mut zero_p09 = base.clone();
    zero_p09.caps.p09_cap_bytes = 0;
    assert_eq!(
        project(&zero_p09),
        Err(TypedProjectionError::InvalidCap(CapField::P09CapBytes))
    );

    let mut store = EvidenceStore::new();
    store.store_request(&base).unwrap();
    assert_eq!(
        store.store_request(&base),
        Err(TypedProjectionError::EvidenceIdConflict(
            "evidence-1".into()
        ))
    );
    let mut same_digest_other_kind = base.clone();
    same_digest_other_kind.evidence_id = "evidence-2".into();
    same_digest_other_kind.kind = ProjectionKind::Test;
    assert_eq!(
        store.store_request(&same_digest_other_kind),
        Err(TypedProjectionError::KindMismatch)
    );
    assert_eq!(
        store.store_evidence(" ", ProjectionKind::Log, digest(raw), raw),
        Err(TypedProjectionError::BlankEvidenceId)
    );
}

#[test]
fn too_small_budget_fails_closed() {
    let raw = b"error: failure\n";
    let tiny = caps(16, 16);
    let error = project(&request(ProjectionKind::Build, Some(1), raw, tiny))
        .expect_err("minimal report cannot fit");
    match error {
        TypedProjectionError::BudgetTooSmall {
            max_bytes,
            max_tokens,
            required_bytes,
        } => {
            assert_eq!(max_bytes, 16);
            assert_eq!(max_tokens, 16);
            assert!(required_bytes > 16);
        }
        other => panic!("unexpected error: {other}"),
    }
    let token_limited = caps(4096, 16);
    assert!(matches!(
        project(&request(ProjectionKind::Build, Some(1), raw, token_limited)),
        Err(TypedProjectionError::BudgetTooSmall { .. })
    ));
}

#[test]
fn serde_rejects_unknown_fields_in_request_report_and_errors() {
    let raw = b"error: failure\n";
    let req = request(ProjectionKind::Build, Some(1), raw, caps(4096, 4096));
    let report = project(&req).unwrap();
    let request_wire = serde_json::to_value(&req).unwrap();
    let mut edited = request_wire.clone();
    edited["unexpected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<ProjectionRequest>(edited).is_err());
    let mut missing_raw = request_wire;
    missing_raw.as_object_mut().unwrap().remove("raw");
    assert!(serde_json::from_value::<ProjectionRequest>(missing_raw).is_err());

    let report_wire = serde_json::to_value(&report).unwrap();
    let mut edited = report_wire.clone();
    edited["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<ProjectionReport>(edited).is_err());
    let mut edited = report_wire.clone();
    edited["projection"]["view"]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<ProjectionReport>(edited).is_err());
    let mut edited = report_wire;
    edited["comparison"]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<ProjectionReport>(edited).is_err());

    let error_wire = serde_json::to_value(TypedProjectionError::DigestMismatch {
        expected: Sha256Digest([1; 32]),
        actual: Sha256Digest([2; 32]),
    })
    .unwrap();
    let mut edited = error_wire;
    edited["digest_mismatch"]["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<TypedProjectionError>(edited).is_err());
}

#[test]
fn omitted_ranges_expose_valid_offsets_counts_and_exact_slices() {
    let mut raw = Vec::new();
    for index in 0..80 {
        if index % 10 == 0 {
            raw.extend_from_slice(format!("error: failure {index}\n").as_bytes());
        } else {
            raw.extend_from_slice(format!("filler line {index}\n").as_bytes());
        }
    }
    let req = request(ProjectionKind::Build, Some(1), &raw, caps(1200, 1200));
    let report = project(&req).unwrap();
    assert!(report.truncated);
    assert!(report.omitted_range_count > 0);
    assert!(report.omitted_bytes > 0);
    assert!(!report.omitted_ranges.is_empty());
    let mut total_range_bytes = 0u64;
    let mut total_range_lines = 0u64;
    let mut store = EvidenceStore::new();
    store.store_request(&req).unwrap();
    for range in &report.omitted_ranges {
        let end = range.start.checked_add(range.length).expect("no overflow");
        assert!(end <= raw.len() as u64);
        assert!(range.line_count > 0);
        let slice = store
            .expand_range(&report.expansion, range.start, end)
            .unwrap();
        assert_eq!(slice, raw[range.start as usize..end as usize]);
        total_range_bytes += range.length;
        total_range_lines += range.line_count;
    }
    if !report.omitted_ranges_truncated {
        assert_eq!(total_range_bytes, report.omitted_bytes);
        assert_eq!(
            report.omitted_ranges.len() as u64,
            report.omitted_range_count
        );
        assert!(total_range_lines <= report.raw_lines);
    } else {
        assert!(total_range_bytes <= report.omitted_bytes);
        assert!(total_range_lines <= report.raw_lines);
    }
}
