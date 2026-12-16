use super::*;

use arma_engine::team_integration::{
    BriefRequest, ConflictKind, IntegratedTestRunner, IntegrationError, IntegrationRun, LeadClaim,
    MeasuredAcceptance, PrivateWorkerHistory, RequiredCheck, ScopedSource, SealedIntegrationBrief,
    StepKind, review_brief,
};
use arma_intelligence::{InterfaceAgreement, TeamIntegrationError};

const ASSUMPTION: &str = "Equal widget ids are ordered by newest write";
const HISTORY: &str = "PRIVATE_HISTORY peer concluded pagination is required";
const PEER: &str = "PEER_ANSWER keep the old order";
const PRIOR: &str = "PRIOR_CONCLUSION the interface is stable";

struct StandIn {
    calls: Vec<(Sha256Digest, String)>,
}

impl IntegratedTestRunner for StandIn {
    fn run_check(&mut self, revision: Sha256Digest, check: &RequiredCheck) -> bool {
        self.calls.push((revision, check.test_method.clone()));
        true
    }
}

fn started() -> (Gold, TeamWorkPlan, IntegrationRun) {
    let gold = Gold::new();
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let run = IntegrationRun::begin(&plan, &gold.root.objective, NOW).unwrap();
    (gold, plan, run)
}

fn verified(run: &IntegrationRun) -> BTreeSet<WorkUnitId> {
    run.steps().iter().map(|step| step.work_id).collect()
}

fn claim(run: &IntegrationRun) -> LeadClaim {
    LeadClaim {
        lead: run.lead(),
        agent_succeeded: true,
    }
}

fn evidence(source: EvidenceSource) -> ArtifactRef {
    artifact_for_bytes(
        b"measured-acceptance",
        "text/plain",
        Provenance {
            source,
            method: "team integration".into(),
            observed_at: NOW,
        },
    )
}

fn measured(run: &IntegrationRun, source: EvidenceSource) -> Vec<MeasuredAcceptance> {
    run.steps()
        .iter()
        .flat_map(|step| {
            step.criteria.iter().map(|criterion| MeasuredAcceptance {
                unit: step.work_id,
                criterion_id: criterion.id.clone(),
                verdict: VerificationVerdict::Passed,
                evidence: evidence(source),
            })
        })
        .collect()
}

fn agreements(plan: &TeamWorkPlan) -> Vec<InterfaceAgreement<'_>> {
    let mut agreements = Vec::new();
    for unit in plan.units() {
        for dependency in &unit.dependencies {
            let Some(interface) = &dependency.interface else {
                continue;
            };
            agreements.push(InterfaceAgreement {
                agent: interface.producer,
                interface,
            });
            agreements.push(InterfaceAgreement {
                agent: interface.consumer,
                interface,
            });
        }
    }
    agreements
}

fn history() -> PrivateWorkerHistory {
    PrivateWorkerHistory {
        chats: vec![HISTORY.into()],
        peer_answers: vec![PEER.into()],
        prior_conclusions: vec![PRIOR.into()],
    }
}

fn scoped_source() -> ScopedSource {
    ScopedSource {
        schema_version: SchemaVersion::V1,
        id: "store-list".into(),
        path: "crates/store/src/lib.rs".into(),
        assumptions: vec![ASSUMPTION.into(), "Vec<Widget>".into()],
        excerpt: format!("fn list_widgets() -> Vec<Widget> {{ /* {ASSUMPTION} */ }}"),
    }
}

fn brief_for<'a>(
    gold: &Gold,
    plan: &TeamWorkPlan,
    run: &IntegrationRun,
    source: &'a ScopedSource,
    private_history: &'a PrivateWorkerHistory,
    reviewer: AgentId,
    base: Option<&'a SealedIntegrationBrief>,
) -> SealedIntegrationBrief {
    run.compose_brief(
        plan,
        BriefRequest {
            reviewer,
            role: Role::Reviewer,
            sources: std::slice::from_ref(source),
            open_questions: &["Which revision do the integrated tests pin?"],
            private_history,
            base,
        },
    )
    .unwrap_or_else(|_| panic!("brief for {}", gold.root.objective))
}

#[test]
fn lead_cannot_mark_incomplete_engineer_acceptance_done() {
    let (_gold, plan, run) = started();
    let verified = verified(&run);
    let agreements = agreements(&plan);
    let claim = claim(&run);
    let missing = run
        .mark_done(&plan, &verified, &agreements, &[], claim)
        .unwrap_err();
    assert!(matches!(
        missing,
        IntegrationError::IncompleteEngineerAcceptance { ref criterion, .. } if criterion == "store"
    ));

    let reported = measured(&run, EvidenceSource::ProviderReported);
    let claimed = run
        .mark_done(&plan, &verified, &agreements, &reported, claim)
        .unwrap_err();
    assert!(
        matches!(
            claimed,
            IntegrationError::IncompleteEngineerAcceptance { ref criterion, .. } if criterion == "store"
        ),
        "a passed provider report is not locally measured acceptance"
    );
}

#[test]
fn integrated_tests_run_after_ordered_agreement() {
    let (_gold, plan, mut run) = started();
    let verified = verified(&run);
    let agreements = agreements(&plan);
    let ids: Vec<_> = run.steps().iter().map(|step| step.work_id).collect();
    assert_eq!(
        run.steps()
            .iter()
            .map(|step| step.key.as_str())
            .collect::<Vec<_>>(),
        ["store", "api", "cli"]
    );
    let revision = Sha256Digest([4; 32]);
    let mut runner = StandIn { calls: Vec::new() };
    assert!(matches!(
        run.run_integrated_tests(revision, &mut runner),
        Err(IntegrationError::OrderIncomplete)
    ));
    assert!(runner.calls.is_empty());

    assert!(matches!(
        run.advance(&plan, ids[2], &verified, &agreements),
        Err(IntegrationError::OutOfOrder(id)) if id == ids[2]
    ));
    let mut unverified = verified.clone();
    unverified.remove(&ids[0]);
    assert!(matches!(
        run.advance(&plan, ids[0], &unverified, &agreements),
        Err(IntegrationError::Unverified(id)) if id == ids[0]
    ));
    run.advance(&plan, ids[0], &verified, &[])
        .expect("store has no interface");
    assert!(matches!(
        run.advance(&plan, ids[1], &verified, &[]),
        Err(IntegrationError::Plan(
            TeamIntegrationError::MissingAgreement { .. }
        ))
    ));
    for id in &ids[1..] {
        run.advance(&plan, *id, &verified, &agreements).unwrap();
    }

    let ready = measured(&run, EvidenceSource::LocallyMeasured);
    assert!(matches!(
        run.mark_done(&plan, &verified, &agreements, &ready, claim(&run)),
        Err(IntegrationError::TestsNotRun)
    ));
    let tests = run
        .run_integrated_tests(revision, &mut runner)
        .expect("integrated tests");
    assert!(tests.passed);
    assert_eq!(tests.revision, revision);
    assert!(runner.calls.iter().all(|(seen, _)| *seen == revision));
    assert_eq!(
        runner
            .calls
            .iter()
            .map(|(_, method)| method.as_str())
            .collect::<Vec<_>>(),
        [
            "cargo test -p store restart_widget",
            "cargo test -p api get_widgets",
            "cargo test -p cli list_widgets",
        ]
    );

    let record = run
        .mark_done(&plan, &verified, &agreements, &ready, claim(&run))
        .expect("measured acceptance and integrated tests");
    assert!(record.agent_succeeded);
    assert_eq!(record.revision, revision);
    assert_eq!(record.order, ids);
    assert!(record.tests.passed);
}

#[test]
fn conflict_resolution_unit_is_scheduled_before_dependents() {
    let mut gold = Gold::new();
    gold.roster.members[1]
        .contract
        .edit_scope
        .insert("crates/shared".into());
    gold.roster.members[2]
        .contract
        .edit_scope
        .insert("crates/shared".into());
    gold.draft["units"][0]["edit_scope"] = json!(["crates/store/src", "crates/shared/types.rs"]);
    gold.draft["units"][1]["edit_scope"] = json!(["crates/api/src", "crates/shared/types.rs"]);
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let mut run = IntegrationRun::begin(&plan, &gold.root.objective, NOW).unwrap();
    assert_eq!(
        run.steps()
            .iter()
            .map(|step| step.key.as_str())
            .collect::<Vec<_>>(),
        ["store", "api", "conflict:edit:api--store", "cli"]
    );
    let resolution = &run.steps()[2];
    assert_eq!(resolution.kind, StepKind::ConflictResolution);
    assert_eq!(resolution.owner, gold.mandate.lead);
    assert_eq!(resolution.work.id, resolution.work_id);
    assert_eq!(resolution.work.root_task_id, gold.root.id);
    assert!(resolution.objective.contains("without a silent merge"));
    assert_eq!(resolution.criteria.len(), 1);
    let conflict = resolution.conflict.as_ref().unwrap();
    assert_eq!(conflict.kind, ConflictKind::EditScope);
    assert_eq!(conflict.surfaces, ["crates/shared/types.rs"]);
    assert_eq!(conflict.contributor_keys, ["api", "store"]);
    assert!(run.steps()[3].prerequisites.contains(&resolution.work_id));

    let verified = verified(&run);
    let agreements = agreements(&plan);
    let store = run.steps()[0].work_id;
    let api = run.steps()[1].work_id;
    let resolution_id = run.steps()[2].work_id;
    let cli = run.steps()[3].work_id;
    run.advance(&plan, store, &verified, &agreements).unwrap();
    run.advance(&plan, api, &verified, &agreements).unwrap();
    assert!(matches!(
        run.advance(&plan, cli, &verified, &agreements),
        Err(IntegrationError::OutOfOrder(id)) if id == cli
    ));
    run.advance(&plan, resolution_id, &verified, &agreements)
        .unwrap();
    run.advance(&plan, cli, &verified, &agreements).unwrap();
}

#[test]
fn interface_conflict_is_a_resolution_unit_after_its_contributors() {
    let mut gold = Gold::new();
    gold.draft["units"][2]["dependencies"][0]["interface"]["surface"] =
        json!("Store::list_widgets");
    gold.draft["units"][2]["dependencies"][0]["interface"]["contract"] =
        json!("Return widgets newest-first");
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let run = IntegrationRun::begin(&plan, &gold.root.objective, NOW).unwrap();
    assert_eq!(
        run.steps()
            .iter()
            .map(|step| step.key.as_str())
            .collect::<Vec<_>>(),
        [
            "store",
            "api",
            "cli",
            "conflict:interface:Store::list_widgets",
        ]
    );
    let resolution = run.steps().last().unwrap();
    assert_eq!(resolution.kind, StepKind::ConflictResolution);
    assert_eq!(resolution.owner, run.lead());
    assert_eq!(
        resolution.conflict.as_ref().unwrap().contributor_keys,
        ["api", "cli", "store"]
    );
}

#[test]
fn integration_brief_seals_without_private_history() {
    let (gold, plan, run) = started();
    let source = scoped_source();
    let private_history = history();
    let reviewer = AgentId::generate();
    let sealed = brief_for(
        &gold,
        &plan,
        &run,
        &source,
        &private_history,
        reviewer,
        None,
    );
    assert_eq!(sealed.brief().schema_version, SchemaVersion::V1);
    assert_eq!(sealed.brief().version, 1);
    assert!(sealed.brief().base.is_none());
    assert_eq!(sealed.id().digest, digest_payload(sealed.bytes()));
    assert_eq!(
        SealedIntegrationBrief::open(sealed.bytes(), sealed.id().digest).unwrap(),
        sealed
    );
    let bytes = String::from_utf8(sealed.bytes().to_vec()).unwrap();
    for withheld in [
        ASSUMPTION,
        HISTORY,
        PEER,
        PRIOR,
        "worker_history",
        "peer_answers",
    ] {
        assert!(
            !bytes.contains(withheld),
            "{withheld} leaked into the sealed brief"
        );
    }
    assert_eq!(sealed.brief().objective, gold.root.objective);
    assert_eq!(sealed.brief().reviewer, reviewer);
    assert_eq!(
        sealed
            .brief()
            .acceptance
            .iter()
            .map(|criterion| criterion.id.as_str())
            .collect::<Vec<_>>(),
        ["store", "api", "cli"]
    );
    assert_eq!(sealed.brief().order.len(), 3);
    assert_eq!(sealed.brief().sources.len(), 1);
    assert_eq!(sealed.brief().sources[0].path, source.path);
    assert!(
        sealed
            .brief()
            .interfaces
            .iter()
            .any(|interface| interface.surface == "Store::list_widgets")
    );

    let forged = run.compose_brief(
        &plan,
        BriefRequest {
            reviewer: gold.owners[0],
            role: Role::Reviewer,
            sources: std::slice::from_ref(&source),
            open_questions: &[],
            private_history: &private_history,
            base: None,
        },
    );
    assert!(matches!(forged, Err(IntegrationError::ReviewerRole)));

    let mut value: Value = serde_json::from_slice(sealed.bytes()).unwrap();
    value["worker_history"] = json!(HISTORY);
    let tampered = serde_json::to_vec(&value).unwrap();
    assert!(matches!(
        SealedIntegrationBrief::open(&tampered, digest_payload(&tampered)),
        Err(IntegrationError::Json(_))
    ));

    let second = brief_for(
        &gold,
        &plan,
        &run,
        &source,
        &private_history,
        reviewer,
        Some(&sealed),
    );
    assert_eq!(second.brief().version, 2);
    assert_eq!(second.brief().base.unwrap().digest, sealed.id().digest);
    let second_bytes = String::from_utf8(second.bytes().to_vec()).unwrap();
    assert!(!second_bytes.contains(HISTORY));
    assert!(!second_bytes.contains(ASSUMPTION));
}

#[test]
fn reviewer_exposes_unstated_assumption_from_brief_and_sources() {
    let (gold, plan, run) = started();
    let source = scoped_source();
    let private_history = history();
    let reviewer = AgentId::generate();
    let sealed = brief_for(
        &gold,
        &plan,
        &run,
        &source,
        &private_history,
        reviewer,
        None,
    );
    assert!(matches!(
        review_brief(&sealed, &[]),
        Err(IntegrationError::MissingSource(_))
    ));
    let mut tampered = source.clone();
    tampered.excerpt.push_str("\n// substituted worker note");
    assert!(matches!(
        review_brief(&sealed, &[tampered]),
        Err(IntegrationError::SourceDigest(_))
    ));

    let findings = review_brief(&sealed, std::slice::from_ref(&source)).unwrap();
    assert_eq!(findings.reviewer, reviewer);
    assert_eq!(findings.brief, sealed.id());
    assert_eq!(findings.unstated_assumptions.len(), 1);
    let found = &findings.unstated_assumptions[0];
    assert_eq!(found.statement, ASSUMPTION);
    assert_eq!(found.source_id, source.id);
    assert_eq!(found.source_path, source.path);
    assert_ne!(found.statement, HISTORY);
    assert!(!found.statement.contains("PRIVATE_HISTORY"));
    assert!(
        source.excerpt.contains(ASSUMPTION),
        "the assumption is part of the scoped source the brief names"
    );
}
