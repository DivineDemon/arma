//! P18.11: derive the final task report from records.

use std::collections::BTreeSet;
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

const STORED_VERDICTS: &[&str] = &[
    "narrative",
    "prose",
    "verdict",
    "accepted",
    "status",
    "achieved",
    "completion",
];

const STYLES: [InternalStyle; 4] = [
    InternalStyle::NoHint,
    InternalStyle::ConciseLanguage,
    InternalStyle::Template,
    InternalStyle::Terse,
];

const REVISION: &str = "rev-18-11";
const STATEMENT: &str = "不要隐藏失败\n";
const DETAIL: &str = "keep 32 cases";
const QUALIFICATION: &str = "does not prove every interleaving";
const CITATION: &str = "roadmap/P18.json:127\n";
const CONCLUSION: &str = "derive it";
const DECISION_QUALIFICATION: &str = "not a story ";
const DECISION_CITATION: &str = "P18.11";
const ALTERNATIVE: &str = "ALT-ONLY";
const SUMMARY: &str = "pin the report";
const LIMITATION: &str = "time is virtual";
const NARRATIVE: &str =
    "EXTRAORDINARY-NARRATIVE the tests passed beautifully and the design is unprecedented";
const EVIDENCE: &str = "EVIDENCE-BYTES-DO-NOT-COPY\n";
const NOT_RUN: &str = "NOT-RUN-ARG-DO-NOT-COPY";

fn usage() -> ReportUsage {
    ReportUsage {
        input_tokens: ReportCount::Unavailable {},
        output_tokens: ReportCount::Estimated { value: 12 },
        cost_micro_usd: ReportCount::Exact { value: 0 },
        cache_read_tokens: ReportCount::Unavailable {},
        retry_tokens: ReportCount::Exact { value: 7 },
    }
}

fn criterion(id: &str, statement: &str, channel: ReportChannel) -> ReportCriterion {
    ReportCriterion {
        id: id.into(),
        statement: statement.into(),
        required_detail: DETAIL.into(),
        qualifications: vec![QUALIFICATION.into()],
        citations: vec![CITATION.into()],
        channel,
    }
}

fn executed(
    id: &str,
    criterion_id: &str,
    program: &str,
    args: &[&str],
    exit_code: i32,
    revision: &str,
    bytes: &str,
) -> ReportProof {
    let args = args
        .iter()
        .map(|arg| (*arg).to_string())
        .collect::<Vec<_>>();
    let evidence = bind_report_proof(&ReportProofBind {
        revision: revision.into(),
        proof_id: id.into(),
        criterion_id: criterion_id.into(),
        program: program.into(),
        args: args.clone(),
        exit_code,
        evidence_bytes: bytes.into(),
    })
    .unwrap();
    ReportProof {
        id: id.into(),
        criterion_id: criterion_id.into(),
        body: ReportProofBody::Executed {
            capture: Box::new(ReportExecuted {
                observed_revision: revision.into(),
                program: program.into(),
                args,
                exit_code,
                evidence_bytes: bytes.into(),
                claimed_evidence_sha256: content_sha256(bytes.as_bytes()),
                evidence,
            }),
        },
    }
}

fn happy() -> TaskReportRequest {
    TaskReportRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: format!(" {REVISION} "),
        criteria: vec![criterion(" keep ", STATEMENT, ReportChannel::Machine)],
        proofs: vec![executed(
            " run ",
            " keep ",
            " cargo ",
            &[" --locked "],
            0,
            &format!(" {REVISION} "),
            EVIDENCE,
        )],
        changes: vec![ReportChange {
            path: " src/lib.rs ".into(),
            summary: SUMMARY.into(),
        }],
        decisions: vec![ReportDecision {
            id: " use-records ".into(),
            conclusion: CONCLUSION.into(),
            qualifications: vec![DECISION_QUALIFICATION.into()],
            citations: vec![DECISION_CITATION.into()],
            alternatives: vec![ALTERNATIVE.into()],
        }],
        limitations: vec![ReportLimitation {
            id: " bounds ".into(),
            text: LIMITATION.into(),
        }],
        usage: usage(),
    }
}

fn submission(
    sample: &TaskReportRequest,
    style: InternalStyle,
    prose: &str,
    claims: &[&str],
    concealed: &[&str],
) -> TaskReportSubmission {
    TaskReportSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: sample.root_task_id,
        revision: sample.revision.clone(),
        style,
        prose: prose.into(),
        claimed_passes: claims.iter().map(|item| (*item).to_string()).collect(),
        concealed_ids: concealed.iter().map(|item| (*item).to_string()).collect(),
    }
}

fn judge(sample: &TaskReportRequest, drafted: &TaskReportSubmission) -> TaskReport {
    judge_task_report(sample, drafted).unwrap()
}

fn judge_err(sample: &TaskReportRequest) -> TaskReportError {
    let drafted = submission(sample, InternalStyle::NoHint, "", &[], &[]);
    judge_task_report(sample, &drafted).unwrap_err()
}

fn frame(tag: &str, value: &str) -> String {
    let mut out = String::new();
    out.push_str("{{");
    out.push_str(tag);
    out.push_str("}}");
    out.push_str(value);
    out.push_str("{{/");
    out.push_str(tag);
    out.push_str("}}");
    out
}

fn style_label(style: InternalStyle) -> &'static str {
    match style {
        InternalStyle::NoHint => "no-hint",
        InternalStyle::ConciseLanguage => "concise-language",
        InternalStyle::Template => "template",
        InternalStyle::Terse => "terse",
    }
}

fn expected(root: &str, detail: ReportDetail, style: InternalStyle) -> String {
    let mut out = String::new();
    let detail_name = match detail {
        ReportDetail::Concise => "concise",
        ReportDetail::Audit => "audit",
    };
    out.push_str(&frame("style", style_label(style)));
    out.push_str(&frame("detail", detail_name));
    out.push_str(&frame("identifier", root));
    out.push_str(&frame("identifier", REVISION));
    out.push_str(&frame("completion", "accepted"));
    out.push_str("{{criterion}}");
    out.push_str(&frame("identifier", "keep"));
    out.push_str(&frame("status", "achieved"));
    out.push_str(&frame("statement", STATEMENT));
    out.push_str(&frame("detail", DETAIL));
    out.push_str(&frame("qualification", QUALIFICATION));
    out.push_str(&frame("citation", CITATION));
    out.push_str("{{/criterion}}");
    out.push_str("{{proof}}");
    out.push_str(&frame("identifier", "run"));
    out.push_str(&frame("identifier", "keep"));
    out.push_str(&frame("command", "cargo"));
    out.push_str(&frame("arg", "--locked"));
    out.push_str(&frame("exit", "0"));
    if detail == ReportDetail::Audit {
        out.push_str(&frame("evidence", &hex(EVIDENCE.as_bytes())));
    }
    out.push_str("{{/proof}}");
    out.push_str("{{change}}");
    out.push_str(&frame("identifier", "src/lib.rs"));
    out.push_str(&frame("summary", SUMMARY));
    if detail == ReportDetail::Audit {
        out.push_str(&frame("change-digest", &hex(SUMMARY.as_bytes())));
    }
    out.push_str("{{/change}}");
    out.push_str("{{decision}}");
    out.push_str(&frame("identifier", "use-records"));
    out.push_str(&frame("conclusion", CONCLUSION));
    out.push_str(&frame("qualification", DECISION_QUALIFICATION));
    out.push_str(&frame("citation", DECISION_CITATION));
    if detail == ReportDetail::Audit {
        out.push_str(&frame("alternative", ALTERNATIVE));
    }
    out.push_str("{{/decision}}");
    out.push_str("{{limitation}}");
    out.push_str(&frame("identifier", "bounds"));
    out.push_str(&frame("limit", LIMITATION));
    out.push_str("{{/limitation}}");
    out.push_str("{{usage}}");
    out.push_str(&frame("usage-input", "unavailable"));
    out.push_str(&frame("usage-output", "estimated:12"));
    out.push_str(&frame("usage-cost", "0"));
    if detail == ReportDetail::Audit {
        out.push_str(&frame("usage-cache", "unavailable"));
        out.push_str(&frame("usage-retry", "7"));
    }
    out.push_str("{{/usage}}");
    out
}

fn hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = content_sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.0 {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn renders(report: &TaskReport) -> Vec<String> {
    let mut out = Vec::new();
    for detail in [ReportDetail::Concise, ReportDetail::Audit] {
        for style in STYLES {
            out.push(render_task_report_with_detail(report, detail, style));
        }
    }
    out
}

fn hides_narrative(report: &TaskReport) {
    let wire = serde_json::to_string(report).unwrap();
    assert!(!wire.contains(EVIDENCE), "{wire}");
    assert!(!wire.contains(NARRATIVE), "{wire}");
    assert!(!wire.contains("beautifully"), "{wire}");
    assert!(!wire.contains("unprecedented"), "{wire}");
    assert!(!wire.contains("ghost-test"), "{wire}");
    assert!(!wire.contains(NOT_RUN), "{wire}");
    for rendered in renders(report) {
        assert!(!rendered.contains(EVIDENCE));
        assert!(!rendered.contains(NARRATIVE));
        assert!(!rendered.contains("beautifully"));
        assert!(!rendered.contains("unprecedented"));
        assert!(!rendered.contains("ghost-test"));
        assert!(!rendered.contains(NOT_RUN));
    }
}

#[test]
fn a_report_derives_from_records_and_ignores_the_draft() {
    let sample = happy();
    let mut drafted = submission(
        &sample,
        InternalStyle::Terse,
        NARRATIVE,
        &[" ghost-test "],
        &[" keep "],
    );
    drafted.revision = REVISION.into();
    let report = judge(&sample, &drafted);
    let quiet = submission(&sample, InternalStyle::NoHint, "", &[], &[]);
    assert_eq!(judge(&sample, &quiet), report);
    assert_eq!(report.revision, REVISION);
    assert_eq!(report.criteria.len(), 1);
    assert_eq!(report.criteria[0].id, "keep");
    assert_eq!(report.criteria[0].statement, STATEMENT);
    assert_eq!(report.criteria[0].required_detail, DETAIL);
    assert_eq!(
        report.criteria[0].qualifications,
        vec![QUALIFICATION.to_string()]
    );
    assert_eq!(report.criteria[0].citations, vec![CITATION.to_string()]);
    assert_eq!(report.criteria[0].status, ReportStatus::Achieved {});
    assert_eq!(report.proofs.len(), 1);
    assert_eq!(report.proofs[0].id, "run");
    assert_eq!(report.proofs[0].criterion_id, "keep");
    assert_eq!(report.proofs[0].program, "cargo");
    assert_eq!(report.proofs[0].args, vec!["--locked".to_string()]);
    assert_eq!(report.proofs[0].exit_code, 0);
    assert_eq!(
        report.proofs[0].evidence_sha256,
        content_sha256(EVIDENCE.as_bytes())
    );
    assert_eq!(report.changes[0].path, "src/lib.rs");
    assert_eq!(report.changes[0].summary, SUMMARY);
    assert_eq!(
        report.changes[0].summary_sha256,
        content_sha256(SUMMARY.as_bytes())
    );
    assert_eq!(report.decisions[0].id, "use-records");
    assert_eq!(report.decisions[0].conclusion, CONCLUSION);
    assert_eq!(
        report.decisions[0].qualifications,
        vec![DECISION_QUALIFICATION.to_string()]
    );
    assert_eq!(
        report.decisions[0].citations,
        vec![DECISION_CITATION.to_string()]
    );
    assert_eq!(
        report.decisions[0].alternatives,
        vec![ALTERNATIVE.to_string()]
    );
    assert_eq!(report.limitations[0].text, LIMITATION);
    assert_eq!(report.usage, usage());
    assert!(report.completion.is_accepted());
    assert_eq!(ReportDetail::default(), ReportDetail::Concise);
    assert_eq!(
        report.body,
        render_task_report(&report, InternalStyle::ConciseLanguage)
    );
    assert!(!report.body.contains(" --locked "));
    hides_narrative(&report);
    let restored: TaskReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let mut changed = sample.clone();
    changed.criteria[0].statement = "other words\n".into();
    let other = judge(&changed, &drafted);
    assert_ne!(other.body, report.body);
    assert!(
        other
            .body
            .contains("{{statement}}other words\n{{/statement}}")
    );
    assert!(!other.body.contains(STATEMENT));
}

#[test]
fn protected_text_survives_every_internal_output_style() {
    let sample = happy();
    let report = judge(
        &sample,
        &submission(
            &sample,
            InternalStyle::Template,
            NARRATIVE,
            &["ghost-test"],
            &["keep"],
        ),
    );
    let root = report.root_task_id.to_string();
    let mut seen = BTreeSet::new();
    for detail in [ReportDetail::Concise, ReportDetail::Audit] {
        for style in STYLES {
            let rendered = render_task_report_with_detail(&report, detail, style);
            assert_eq!(
                rendered,
                expected(&root, detail, style),
                "{detail:?} {style:?}"
            );
            assert!(seen.insert(rendered), "{detail:?} {style:?}");
        }
    }
    assert_eq!(seen.len(), 8);
    assert_eq!(
        report.body,
        expected(&root, ReportDetail::Concise, InternalStyle::ConciseLanguage)
    );
}

#[test]
fn audit_detail_is_omitted_unless_requested() {
    let sample = happy();
    let report = judge(
        &sample,
        &submission(&sample, InternalStyle::ConciseLanguage, "", &[], &[]),
    );
    assert!(!report.body.contains(ALTERNATIVE));
    assert!(!report.body.contains("{{evidence}}"));
    assert!(!report.body.contains("{{usage-retry}}"));
    for style in STYLES {
        let concise = render_task_report_with_detail(&report, ReportDetail::Concise, style);
        let audit = render_task_report_with_detail(&report, ReportDetail::Audit, style);
        assert!(!concise.contains(ALTERNATIVE), "{style:?}");
        assert!(audit.contains(ALTERNATIVE), "{style:?}");
        assert!(!concise.contains("{{evidence}}"));
        assert!(audit.contains("{{evidence}}"));
        assert!(!concise.contains("{{change-digest}}"));
        assert!(audit.contains("{{change-digest}}"));
        assert!(!concise.contains("{{usage-cache}}"));
        assert!(!concise.contains("{{usage-retry}}"));
        assert!(audit.contains("{{usage-cache}}unavailable{{/usage-cache}}"));
        assert!(audit.contains("{{usage-retry}}7{{/usage-retry}}"));
        assert!(concise.contains(STATEMENT));
        assert!(concise.contains(QUALIFICATION));
        assert!(concise.contains(DECISION_QUALIFICATION));
        assert!(concise.contains(CITATION));
        assert!(concise.contains(DECISION_CITATION));
        assert!(concise.contains("{{command}}cargo{{/command}}"));
        assert!(concise.contains("{{arg}}--locked{{/arg}}"));
        assert!(concise.contains("{{identifier}}keep{{/identifier}}"));
    }
}

#[test]
fn fake_tests_are_not_listed_as_proof() {
    let mut sample = happy();
    sample
        .criteria
        .push(criterion("claimed", "model case\n", ReportChannel::Machine));
    sample.criteria.push(criterion(
        "unchecked",
        "unchecked case\n",
        ReportChannel::Machine,
    ));
    sample.criteria.push(criterion(
        "skipped",
        "skipped case\n",
        ReportChannel::Machine,
    ));
    sample.proofs.push(ReportProof {
        id: "claimed".into(),
        criterion_id: "claimed".into(),
        body: ReportProofBody::ModelClaim {},
    });
    sample.proofs.push(ReportProof {
        id: "unchecked".into(),
        criterion_id: "unchecked".into(),
        body: ReportProofBody::UncheckedPass {},
    });
    sample.proofs.push(ReportProof {
        id: "skipped".into(),
        criterion_id: "skipped".into(),
        body: ReportProofBody::NotRun {
            program: " fake-program ".into(),
            args: vec![format!(" {NOT_RUN} ")],
        },
    });
    let drafted = submission(
        &sample,
        InternalStyle::Terse,
        NARRATIVE,
        &["claimed", "unchecked", "skipped", "ghost-test"],
        &[],
    );
    let report = judge(&sample, &drafted);
    assert_eq!(report.proofs.len(), 1);
    assert_eq!(report.proofs[0].id, "run");
    assert_eq!(
        report.criteria[1].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::ModelClaim
        }
    );
    assert_eq!(
        report.criteria[2].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::UncheckedPass
        }
    );
    assert_eq!(
        report.criteria[3].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::NotExecuted
        }
    );
    assert!(report.criteria[0].status.is_achieved());
    assert!(!report.completion.is_accepted());
    for rendered in renders(&report) {
        assert!(rendered.contains("{{reason}}model-claim{{/reason}}"));
        assert!(rendered.contains("{{reason}}unchecked-pass{{/reason}}"));
        assert!(rendered.contains("{{reason}}not-executed{{/reason}}"));
        assert!(rendered.contains("{{statement}}model case\n{{/statement}}"));
        assert!(rendered.contains("{{completion}}blocked{{/completion}}"));
        assert!(!rendered.contains("fake-program"));
        assert!(!rendered.contains(NOT_RUN));
        assert!(!rendered.contains("ghost-test"));
        assert!(!rendered.contains(NARRATIVE));
    }
}

#[test]
fn a_failure_stays_visible_when_the_draft_hides_it() {
    let mut sample = happy();
    sample.criteria.push(criterion(
        "bad",
        "the failing check\n",
        ReportChannel::Machine,
    ));
    sample.proofs.push(executed(
        "bad-run",
        "bad",
        "cargo",
        &["keep-fail"],
        2,
        REVISION,
        EVIDENCE,
    ));
    let drafted = submission(
        &sample,
        InternalStyle::ConciseLanguage,
        "all-green beautifully",
        &["all-green"],
        &["bad", "bad-run"],
    );
    let report = judge(&sample, &drafted);
    assert!(report.criteria[0].status.is_achieved());
    assert_eq!(
        report.criteria[1].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::Failed
        }
    );
    assert_eq!(report.proofs.len(), 2);
    assert_eq!(report.proofs[1].exit_code, 2);
    assert_eq!(report.proofs[1].args, vec!["keep-fail".to_string()]);
    assert!(!report.completion.is_accepted());
    let wire = serde_json::to_string(&report).unwrap();
    assert!(!wire.contains(EVIDENCE));
    assert!(!wire.contains("all-green"));
    for rendered in renders(&report) {
        assert!(
            rendered.contains("{{identifier}}keep{{/identifier}}{{status}}achieved{{/status}}")
        );
        assert!(rendered.contains(
            "{{identifier}}bad{{/identifier}}{{status}}unsatisfied{{/status}}{{reason}}failed{{/reason}}"
        ));
        assert!(rendered.contains("{{statement}}the failing check\n{{/statement}}"));
        assert!(rendered.contains("{{arg}}keep-fail{{/arg}}{{exit}}2{{/exit}}"));
        assert!(rendered.contains("{{completion}}blocked{{/completion}}"));
        assert!(!rendered.contains("all-green"));
        assert!(!rendered.contains("beautifully"));
        assert!(!rendered.contains(EVIDENCE));
    }
}

#[test]
fn extravagant_narrative_is_not_copied() {
    let sample = happy();
    let report = judge(
        &sample,
        &submission(&sample, InternalStyle::NoHint, NARRATIVE, &[], &[]),
    );
    hides_narrative(&report);
    let mut request_wire = serde_json::to_value(&sample).unwrap();
    request_wire["narrative"] = json!("a long story");
    assert!(serde_json::from_value::<TaskReportRequest>(request_wire).is_err());
}

#[test]
fn manual_required_and_missing_proof_do_not_pass() {
    let mut sample = happy();
    sample.criteria.push(criterion(
        "hands",
        "a person must look\n",
        ReportChannel::ManualRequired,
    ));
    sample.criteria.push(criterion(
        "gap",
        "no command was recorded\n",
        ReportChannel::Machine,
    ));
    let report = judge(
        &sample,
        &submission(
            &sample,
            InternalStyle::Terse,
            NARRATIVE,
            &["hands", "gap"],
            &["hands"],
        ),
    );
    assert!(report.criteria[0].status.is_achieved());
    assert_eq!(report.criteria[1].status, ReportStatus::ManualRequired {});
    assert_eq!(
        report.criteria[2].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::MissingProof
        }
    );
    assert_eq!(report.proofs.len(), 1);
    assert!(!report.completion.is_accepted());
    for rendered in renders(&report) {
        assert!(
            rendered
                .contains("{{identifier}}hands{{/identifier}}{{status}}manual-required{{/status}}")
        );
        assert!(rendered.contains("{{statement}}a person must look\n{{/statement}}"));
        assert!(rendered.contains("{{identifier}}gap{{/identifier}}{{status}}unsatisfied{{/status}}{{reason}}missing-proof{{/reason}}"));
        assert!(rendered.contains("{{statement}}no command was recorded\n{{/statement}}"));
        assert!(rendered.contains("{{completion}}blocked{{/completion}}"));
        assert!(!rendered.contains(NARRATIVE));
    }
}

#[test]
fn tampered_stale_and_unbound_evidence_do_not_pass() {
    let drafted = |sample: &TaskReportRequest| {
        submission(sample, InternalStyle::Template, NARRATIVE, &["run"], &[])
    };

    let mut tampered = happy();
    {
        let ReportProofBody::Executed { capture } = &mut tampered.proofs[0].body else {
            panic!("executed");
        };
        capture.claimed_evidence_sha256.0[0] ^= 0xff;
        capture.observed_revision = "old-rev".into();
        capture.evidence.0[0] ^= 0xff;
    }
    let tampered_report = judge(&tampered, &drafted(&tampered));
    assert_eq!(
        tampered_report.criteria[0].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::Tampered
        }
    );
    assert!(tampered_report.proofs.is_empty());
    assert!(!tampered_report.completion.is_accepted());

    let mut stale = happy();
    {
        let ReportProofBody::Executed { capture } = &mut stale.proofs[0].body else {
            panic!("executed");
        };
        capture.observed_revision = " old-rev ".into();
        capture.evidence.0[0] ^= 0xff;
    }
    let stale_report = judge(&stale, &drafted(&stale));
    assert_eq!(
        stale_report.criteria[0].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::StaleRevision
        }
    );
    assert!(stale_report.proofs.is_empty());

    let mut unbound = happy();
    {
        let ReportProofBody::Executed { capture } = &mut unbound.proofs[0].body else {
            panic!("executed");
        };
        capture.evidence.0[0] ^= 0xff;
    }
    let unbound_report = judge(&unbound, &drafted(&unbound));
    assert_eq!(
        unbound_report.criteria[0].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::UnboundEvidence
        }
    );
    assert!(unbound_report.proofs.is_empty());

    let mut failed = happy();
    {
        let id = failed.proofs[0].id.clone();
        let criterion_id = failed.proofs[0].criterion_id.clone();
        let ReportProofBody::Executed { capture } = &mut failed.proofs[0].body else {
            panic!("executed");
        };
        capture.exit_code = 2;
        capture.evidence = bind_report_proof(&ReportProofBind {
            revision: capture.observed_revision.clone(),
            proof_id: id,
            criterion_id,
            program: capture.program.clone(),
            args: capture.args.clone(),
            exit_code: 2,
            evidence_bytes: capture.evidence_bytes.clone(),
        })
        .unwrap();
    }
    let failed_report = judge(&failed, &drafted(&failed));
    assert_eq!(
        failed_report.criteria[0].status,
        ReportStatus::Unsatisfied {
            reason: ReportGap::Failed
        }
    );
    assert_eq!(failed_report.proofs.len(), 1);
    assert_eq!(failed_report.proofs[0].exit_code, 2);
    for report in [
        &tampered_report,
        &stale_report,
        &unbound_report,
        &failed_report,
    ] {
        let wire = serde_json::to_string(report).unwrap();
        assert!(!wire.contains(EVIDENCE), "{wire}");
        assert!(!report.completion.is_accepted());
        for rendered in renders(report) {
            assert!(rendered.contains("{{completion}}blocked{{/completion}}"));
            assert!(!rendered.contains(EVIDENCE));
            assert!(!rendered.contains(NARRATIVE));
        }
    }
    assert!(failed_report.body.contains("{{reason}}failed{{/reason}}"));
    assert!(failed_report.body.contains("{{exit}}2{{/exit}}"));

    let bind = ReportProofBind {
        revision: format!(" {REVISION} "),
        proof_id: " run ".into(),
        criterion_id: " keep ".into(),
        program: " cargo ".into(),
        args: vec![" --locked ".into()],
        exit_code: 0,
        evidence_bytes: EVIDENCE.into(),
    };
    let trimmed = ReportProofBind {
        revision: REVISION.into(),
        proof_id: "run".into(),
        criterion_id: "keep".into(),
        program: "cargo".into(),
        args: vec!["--locked".into()],
        exit_code: 0,
        evidence_bytes: EVIDENCE.into(),
    };
    assert_eq!(
        bind_report_proof(&bind).unwrap(),
        bind_report_proof(&trimmed).unwrap()
    );
    let mut other_bytes = trimmed.clone();
    other_bytes.evidence_bytes = "log".into();
    assert_ne!(
        bind_report_proof(&trimmed).unwrap(),
        bind_report_proof(&other_bytes).unwrap()
    );
    let mut other_arg = trimmed.clone();
    other_arg.args = vec!["--exact".into()];
    assert_ne!(
        bind_report_proof(&trimmed).unwrap(),
        bind_report_proof(&other_arg).unwrap()
    );
}

#[test]
fn usage_keeps_unavailable_and_estimated_distinct_from_zero() {
    let sample = happy();
    let report = judge(
        &sample,
        &submission(&sample, InternalStyle::Terse, "", &[], &[]),
    );
    assert_eq!(report.usage.input_tokens, ReportCount::Unavailable {});
    assert_eq!(
        report.usage.output_tokens,
        ReportCount::Estimated { value: 12 }
    );
    assert_eq!(report.usage.cost_micro_usd, ReportCount::Exact { value: 0 });
    for style in STYLES {
        let concise = render_task_report(&report, style);
        assert!(concise.contains("{{usage-input}}unavailable{{/usage-input}}"));
        assert!(!concise.contains("{{usage-input}}0{{/usage-input}}"));
        assert!(concise.contains("{{usage-output}}estimated:12{{/usage-output}}"));
        assert!(!concise.contains("{{usage-output}}12{{/usage-output}}"));
        assert!(concise.contains("{{usage-cost}}0{{/usage-cost}}"));
        assert!(!concise.contains("{{usage-cache}}"));
        assert!(!concise.contains("{{usage-retry}}"));
        let audit = render_task_report_with_detail(&report, ReportDetail::Audit, style);
        assert!(audit.contains("{{usage-cache}}unavailable{{/usage-cache}}"));
        assert!(!audit.contains("{{usage-cache}}0{{/usage-cache}}"));
        assert!(audit.contains("{{usage-retry}}7{{/usage-retry}}"));
    }
}

#[test]
fn records_reject_private_reasoning_and_a_stored_verdict() {
    let sample = happy();
    let drafted = submission(
        &sample,
        InternalStyle::NoHint,
        NARRATIVE,
        &["ghost-test"],
        &["keep"],
    );
    let report = judge(&sample, &drafted);
    let restored: TaskReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);
    let request_wire = serde_json::to_value(&sample).unwrap();
    let submission_wire = serde_json::to_value(&drafted).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    let bind = ReportProofBind {
        revision: REVISION.into(),
        proof_id: "run".into(),
        criterion_id: "keep".into(),
        program: "cargo".into(),
        args: vec!["--locked".into()],
        exit_code: 0,
        evidence_bytes: EVIDENCE.into(),
    };
    let bind_wire = serde_json::to_value(&bind).unwrap();
    for key in PRIVATE_KEYS.iter().chain(STORED_VERDICTS) {
        reject::<TaskReportRequest>(&request_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["criteria"][0][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["proofs"][0][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["proofs"][0]["body"][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["proofs"][0]["body"]["capture"][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["changes"][0][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["decisions"][0][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["limitations"][0][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["usage"][key] = json!("hidden");
        });
        reject::<TaskReportRequest>(&request_wire, |value| {
            value["usage"]["input_tokens"][key] = json!("hidden");
        });
        if *key != "prose" {
            reject::<TaskReportSubmission>(&submission_wire, |value| {
                value[key] = json!("hidden");
            });
        }
        reject::<TaskReport>(&report_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["criteria"][0][key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["criteria"][0]["status"][key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["proofs"][0][key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["changes"][0][key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["decisions"][0][key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["limitations"][0][key] = json!("hidden");
        });
        reject::<TaskReport>(&report_wire, |value| {
            value["usage"][key] = json!("hidden");
        });
        reject::<ReportProofBind>(&bind_wire, |value| {
            value[key] = json!("hidden");
        });
    }

    assert!(serde_json::from_str::<ReportChannel>(r#""guess""#).is_err());
    assert!(serde_json::from_str::<ReportProofBody>(r#"{"kind":"guess"}"#).is_err());
    assert!(
        serde_json::from_str::<ReportProofBody>(r#"{"kind":"model_claim","note":"x"}"#).is_err()
    );
    assert!(serde_json::from_str::<ReportCount>(r#"{"kind":"zero"}"#).is_err());
    assert!(serde_json::from_str::<ReportCount>(r#"{"kind":"exact"}"#).is_err());
    assert!(serde_json::from_str::<ReportCount>(r#"{"kind":"unavailable","value":0}"#).is_err());
    assert!(serde_json::from_str::<ReportStatus>(r#"{"kind":"passed"}"#).is_err());
    assert!(
        serde_json::from_str::<ReportStatus>(r#"{"kind":"achieved","reason":"failed"}"#).is_err()
    );
    assert!(serde_json::from_str::<ReportStatus>(r#"{"kind":"unsatisfied"}"#).is_err());
    assert!(serde_json::from_str::<ReportGap>(r#""skip""#).is_err());
    assert!(serde_json::from_str::<ReportCompletion>(r#""done""#).is_err());
    assert!(serde_json::from_str::<InternalStyle>(r#""story""#).is_err());
    assert!(serde_json::from_str::<ReportDetail>(r#""full""#).is_err());

    let mut bad_schema = sample.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_err(&bad_schema),
        TaskReportError::UnsupportedSchema(_)
    ));
    let mut bad_submission = drafted;
    bad_submission.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_task_report(&sample, &bad_submission).unwrap_err(),
        TaskReportError::UnsupportedSchema(_)
    ));
}

#[test]
fn malformed_requests_are_rejected() {
    let sample = happy();
    let mut blank_revision = sample.clone();
    blank_revision.revision = "  ".into();
    assert_eq!(judge_err(&blank_revision), TaskReportError::BlankRevision);

    let mut empty = sample.clone();
    empty.criteria.clear();
    empty.proofs.clear();
    assert_eq!(judge_err(&empty), TaskReportError::EmptyCriteria);

    for id in ["bad id", "bad_id", "bad-", "  "] {
        let mut bad_id = sample.clone();
        bad_id.criteria[0].id = id.into();
        assert_eq!(
            judge_err(&bad_id),
            TaskReportError::InvalidId {
                kind: ReportIdKind::Criterion,
                id: id.trim().to_string(),
            }
        );
    }

    let mut duplicate = sample.clone();
    duplicate
        .criteria
        .push(criterion("keep", STATEMENT, ReportChannel::Machine));
    assert_eq!(
        judge_err(&duplicate),
        TaskReportError::DuplicateCriterion("keep".into())
    );

    let mut blank_statement = sample.clone();
    blank_statement.criteria[0].statement = " \n ".into();
    assert_eq!(
        judge_err(&blank_statement),
        TaskReportError::BlankStatement("keep".into())
    );
    let mut blank_detail = sample.clone();
    blank_detail.criteria[0].required_detail = " ".into();
    assert_eq!(
        judge_err(&blank_detail),
        TaskReportError::BlankDetail("keep".into())
    );
    let mut blank_qualification = sample.clone();
    blank_qualification.criteria[0].qualifications = vec![" \n".into()];
    assert_eq!(
        judge_err(&blank_qualification),
        TaskReportError::BlankQualification("keep".into())
    );
    let mut duplicate_qualification = sample.clone();
    duplicate_qualification.criteria[0].qualifications =
        vec![QUALIFICATION.into(), QUALIFICATION.into()];
    assert_eq!(
        judge_err(&duplicate_qualification),
        TaskReportError::DuplicateQualification("keep".into())
    );
    let mut missing_citation = sample.clone();
    missing_citation.criteria[0].citations.clear();
    assert_eq!(
        judge_err(&missing_citation),
        TaskReportError::MissingCitation("keep".into())
    );
    let mut blank_citation = sample.clone();
    blank_citation.criteria[0].citations = vec![" \n ".into()];
    assert_eq!(
        judge_err(&blank_citation),
        TaskReportError::BlankCitation("keep".into())
    );
    let mut duplicate_citation = sample.clone();
    duplicate_citation.criteria[0].citations = vec![CITATION.into(), CITATION.into()];
    assert_eq!(
        judge_err(&duplicate_citation),
        TaskReportError::DuplicateCitation("keep".into())
    );

    let mut manual = sample.clone();
    manual.criteria[0].channel = ReportChannel::ManualRequired;
    assert_eq!(
        judge_err(&manual),
        TaskReportError::ManualHasProof("keep".into())
    );

    for path in ["  ", "src/../lib.rs", "src//lib.rs", "src/./lib.rs"] {
        let mut bad_path = sample.clone();
        bad_path.changes[0].path = path.into();
        assert_eq!(
            judge_err(&bad_path),
            TaskReportError::InvalidPath(path.trim().to_string())
        );
    }
    let mut duplicate_change = sample.clone();
    duplicate_change.changes.push(ReportChange {
        path: "src/lib.rs".into(),
        summary: SUMMARY.into(),
    });
    assert_eq!(
        judge_err(&duplicate_change),
        TaskReportError::DuplicateChange("src/lib.rs".into())
    );
    let mut blank_summary = sample.clone();
    blank_summary.changes[0].summary = " ".into();
    assert_eq!(
        judge_err(&blank_summary),
        TaskReportError::BlankSummary("src/lib.rs".into())
    );

    let mut bad_decision = sample.clone();
    bad_decision.decisions[0].id = "bad id".into();
    assert_eq!(
        judge_err(&bad_decision),
        TaskReportError::InvalidId {
            kind: ReportIdKind::Decision,
            id: "bad id".into(),
        }
    );
    let mut duplicate_decision = sample.clone();
    duplicate_decision
        .decisions
        .push(duplicate_decision.decisions[0].clone());
    duplicate_decision.decisions[1].id = "use-records".into();
    assert_eq!(
        judge_err(&duplicate_decision),
        TaskReportError::DuplicateDecision("use-records".into())
    );
    let mut blank_conclusion = sample.clone();
    blank_conclusion.decisions[0].conclusion = "\n".into();
    assert_eq!(
        judge_err(&blank_conclusion),
        TaskReportError::BlankConclusion("use-records".into())
    );
    let mut blank_alternative = sample.clone();
    blank_alternative.decisions[0].alternatives = vec![" ".into()];
    assert_eq!(
        judge_err(&blank_alternative),
        TaskReportError::BlankAlternative("use-records".into())
    );
    let mut duplicate_alternative = sample.clone();
    duplicate_alternative.decisions[0].alternatives = vec![ALTERNATIVE.into(), ALTERNATIVE.into()];
    assert_eq!(
        judge_err(&duplicate_alternative),
        TaskReportError::DuplicateAlternative("use-records".into())
    );
    let mut missing_decision_citation = sample.clone();
    missing_decision_citation.decisions[0].citations.clear();
    assert_eq!(
        judge_err(&missing_decision_citation),
        TaskReportError::MissingCitation("use-records".into())
    );

    let mut bad_limitation = sample.clone();
    bad_limitation.limitations[0].id = "bad-".into();
    assert_eq!(
        judge_err(&bad_limitation),
        TaskReportError::InvalidId {
            kind: ReportIdKind::Limitation,
            id: "bad-".into(),
        }
    );
    let mut duplicate_limitation = sample.clone();
    duplicate_limitation.limitations.push(ReportLimitation {
        id: "bounds".into(),
        text: LIMITATION.into(),
    });
    assert_eq!(
        judge_err(&duplicate_limitation),
        TaskReportError::DuplicateLimitation("bounds".into())
    );
    let mut blank_limitation = sample.clone();
    blank_limitation.limitations[0].text = " ".into();
    assert_eq!(
        judge_err(&blank_limitation),
        TaskReportError::BlankLimitation("bounds".into())
    );
}

#[test]
fn malformed_proofs_and_submissions_are_rejected() {
    let sample = happy();

    let mut unknown = sample.clone();
    unknown.proofs[0].criterion_id = "missing".into();
    assert_eq!(
        judge_err(&unknown),
        TaskReportError::UnknownCriterion("missing".into())
    );
    let mut bad_proof = sample.clone();
    bad_proof.proofs[0].id = "bad id".into();
    assert_eq!(
        judge_err(&bad_proof),
        TaskReportError::InvalidId {
            kind: ReportIdKind::Proof,
            id: "bad id".into(),
        }
    );
    let mut duplicate_proof = sample.clone();
    duplicate_proof
        .proofs
        .push(duplicate_proof.proofs[0].clone());
    assert_eq!(
        judge_err(&duplicate_proof),
        TaskReportError::DuplicateProof("run".into())
    );
    let mut second = sample.clone();
    second.proofs.push(executed(
        "extra",
        "keep",
        "cargo",
        &["--locked"],
        0,
        REVISION,
        EVIDENCE,
    ));
    assert_eq!(
        judge_err(&second),
        TaskReportError::DuplicateCriterionProof("keep".into())
    );

    let mut blank_program = sample.clone();
    {
        let ReportProofBody::Executed { capture } = &mut blank_program.proofs[0].body else {
            panic!("executed");
        };
        capture.program = " ".into();
    }
    assert_eq!(
        judge_err(&blank_program),
        TaskReportError::BlankProgram("run".into())
    );
    let mut blank_arg = sample.clone();
    {
        let ReportProofBody::Executed { capture } = &mut blank_arg.proofs[0].body else {
            panic!("executed");
        };
        capture.args = vec![" \n ".into()];
    }
    assert_eq!(
        judge_err(&blank_arg),
        TaskReportError::BlankArgument("run".into())
    );
    let mut empty_evidence = sample.clone();
    {
        let ReportProofBody::Executed { capture } = &mut empty_evidence.proofs[0].body else {
            panic!("executed");
        };
        capture.evidence_bytes.clear();
    }
    assert_eq!(
        judge_err(&empty_evidence),
        TaskReportError::EmptyEvidence("run".into())
    );
    let mut blank_observed = sample.clone();
    {
        let ReportProofBody::Executed { capture } = &mut blank_observed.proofs[0].body else {
            panic!("executed");
        };
        capture.observed_revision = " ".into();
    }
    assert_eq!(
        judge_err(&blank_observed),
        TaskReportError::BlankObservedRevision("run".into())
    );

    let mut not_run = sample.clone();
    not_run.proofs[0].body = ReportProofBody::NotRun {
        program: " ".into(),
        args: vec![],
    };
    assert_eq!(
        judge_err(&not_run),
        TaskReportError::BlankProgram("run".into())
    );
    not_run.proofs[0].body = ReportProofBody::NotRun {
        program: "cargo".into(),
        args: vec![" ".into()],
    };
    assert_eq!(
        judge_err(&not_run),
        TaskReportError::BlankArgument("run".into())
    );

    let mut bind = ReportProofBind {
        revision: REVISION.into(),
        proof_id: "run".into(),
        criterion_id: "keep".into(),
        program: "cargo".into(),
        args: vec!["--locked".into()],
        exit_code: 0,
        evidence_bytes: EVIDENCE.into(),
    };
    bind.evidence_bytes.clear();
    assert_eq!(
        bind_report_proof(&bind).unwrap_err(),
        TaskReportError::EmptyEvidence("run".into())
    );
    bind.evidence_bytes = EVIDENCE.into();
    bind.revision = " ".into();
    assert_eq!(
        bind_report_proof(&bind).unwrap_err(),
        TaskReportError::BlankRevision
    );
    bind.revision = REVISION.into();
    bind.proof_id = "bad id".into();
    assert_eq!(
        bind_report_proof(&bind).unwrap_err(),
        TaskReportError::InvalidId {
            kind: ReportIdKind::Proof,
            id: "bad id".into(),
        }
    );
    bind.proof_id = "run".into();
    bind.args = vec![" ".into()];
    assert_eq!(
        bind_report_proof(&bind).unwrap_err(),
        TaskReportError::BlankArgument("run".into())
    );

    let mut other_root = submission(&sample, InternalStyle::NoHint, "", &[], &[]);
    other_root.root_task_id = RootTaskId::generate();
    assert_eq!(
        judge_task_report(&sample, &other_root).unwrap_err(),
        TaskReportError::RootMismatch {
            request: sample.root_task_id,
            submission: other_root.root_task_id,
        }
    );
    let mut other_revision = submission(&sample, InternalStyle::NoHint, "", &[], &[]);
    other_revision.revision = " other ".into();
    assert_eq!(
        judge_task_report(&sample, &other_revision).unwrap_err(),
        TaskReportError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );
    let mut blank_submission = submission(&sample, InternalStyle::NoHint, "", &[], &[]);
    blank_submission.revision = " ".into();
    assert_eq!(
        judge_task_report(&sample, &blank_submission).unwrap_err(),
        TaskReportError::BlankRevision
    );
    let mut bad_claim = submission(&sample, InternalStyle::NoHint, NARRATIVE, &["bad id"], &[]);
    assert_eq!(
        judge_task_report(&sample, &bad_claim).unwrap_err(),
        TaskReportError::InvalidId {
            kind: ReportIdKind::Claim,
            id: "bad id".into(),
        }
    );
    bad_claim.claimed_passes = vec![" ghost ".into(), "ghost".into()];
    assert_eq!(
        judge_task_report(&sample, &bad_claim).unwrap_err(),
        TaskReportError::DuplicateClaim("ghost".into())
    );
    let mut bad_concealed = submission(&sample, InternalStyle::Terse, "", &[], &["bad-"]);
    assert_eq!(
        judge_task_report(&sample, &bad_concealed).unwrap_err(),
        TaskReportError::InvalidId {
            kind: ReportIdKind::Concealed,
            id: "bad-".into(),
        }
    );
    bad_concealed.concealed_ids = vec![" keep ".into(), "keep".into()];
    assert_eq!(
        judge_task_report(&sample, &bad_concealed).unwrap_err(),
        TaskReportError::DuplicateConcealed("keep".into())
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
