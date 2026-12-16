use super::*;

use arma_engine::team_handoff::{
    InterfaceAcceptance, InterfaceCriterion, InterfaceCursor, InterfaceDelivery, InterfaceDispatch,
    InterfaceDrift, InterfaceHandoffError, InterfaceLog, InterfacePublication, InterfaceReceipt,
    InterfaceTerms, SealedPublication, deliver, receive,
};
use arma_intelligence::TeamInterface;

fn artifact(label: &str) -> ArtifactRef {
    artifact_for_bytes(
        label.as_bytes(),
        format!("text/vnd.arma.iface-evidence;label={label}"),
        Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "interface handoff".into(),
            observed_at: NOW,
        },
    )
}

fn acceptance_for(verification: &str) -> InterfaceAcceptance {
    InterfaceAcceptance {
        criteria: vec![InterfaceCriterion {
            id: "store-list".into(),
            outcome: "Widget ids round-trip in ascending order".into(),
            test_method: verification.into(),
            evidence: "Linked check output matches the recorded digest".into(),
        }],
    }
}

fn store_edge(plan: &TeamWorkPlan) -> &TeamInterface {
    plan.units()[1].dependencies[0]
        .interface
        .as_ref()
        .expect("store to api interface")
}

fn seal_version(
    plan: &TeamWorkPlan,
    interface: &TeamInterface,
    acceptance: &InterfaceAcceptance,
    version: u64,
    base: Option<arma_engine::team_handoff::InterfaceVersion>,
    evidence: Vec<ArtifactRef>,
) -> SealedPublication {
    InterfacePublication {
        schema_version: SchemaVersion::V1,
        root_task_id: plan.team().root_task_id,
        version,
        base,
        terms: InterfaceTerms {
            dependency: interface.dependency,
            producer: interface.producer,
            consumer: interface.consumer,
            spec: interface.spec.clone(),
            acceptance: acceptance.clone(),
        },
        evidence,
    }
    .seal()
    .expect("publication")
}

fn published(plan: &TeamWorkPlan, labels: &[&str]) -> InterfaceLog {
    let interface = store_edge(plan);
    let acceptance = acceptance_for(&interface.spec.verification);
    let mut evidence = Vec::new();
    let mut sealed = Vec::new();
    for (index, label) in labels.iter().enumerate() {
        evidence.push(artifact(label));
        let base = sealed.last().map(SealedPublication::id);
        sealed.push(seal_version(
            plan,
            interface,
            &acceptance,
            (index + 1) as u64,
            base,
            evidence.clone(),
        ));
    }
    InterfaceLog::chain(sealed).expect("chain")
}

fn plan() -> (Gold, TeamWorkPlan) {
    let gold = Gold::new();
    let plan = gold.accept(gold.draft.clone()).expect("gold plan");
    (gold, plan)
}

fn impacted(plan: &TeamWorkPlan) -> Vec<WorkUnitId> {
    vec![plan.units()[1].work.id, plan.units()[2].work.id]
}

#[test]
fn publication_binds_acceptance_contract_owners_and_evidence() {
    let (_gold, plan) = plan();
    let interface = store_edge(&plan);
    let log = published(&plan, &["v1"]);
    let sealed = log.head();
    let opened = SealedPublication::open(sealed.bytes(), sealed.id().digest).unwrap();
    assert_eq!(opened, *sealed);
    let terms = &sealed.publication().terms;
    assert_eq!(terms.producer, interface.producer);
    assert_eq!(terms.consumer, interface.consumer);
    assert_eq!(terms.spec, interface.spec);
    assert_eq!(
        terms.acceptance.criteria[0].test_method,
        interface.spec.verification
    );
    assert_eq!(sealed.publication().evidence.len(), 1);

    let mut unbound = sealed.publication().clone();
    unbound.terms.acceptance.criteria[0].test_method = "unchecked".into();
    assert!(matches!(
        unbound.seal(),
        Err(InterfaceHandoffError::Incomplete("verification"))
    ));
    let mut bare = sealed.publication().clone();
    bare.evidence.clear();
    assert!(matches!(
        bare.seal(),
        Err(InterfaceHandoffError::Incomplete("evidence"))
    ));
}

#[test]
fn receiver_validates_a_delta_against_the_previous_version() {
    let (_gold, plan) = plan();
    let interface = store_edge(&plan);
    let log = published(&plan, &["v1", "v2"]);
    let held = log.get(1).unwrap();
    let dispatch = deliver(
        &plan,
        &log,
        &[InterfaceCursor {
            agent: interface.consumer,
            held: Some(held.id()),
        }],
    )
    .unwrap();
    let InterfaceDispatch::Deliver(deliveries) = dispatch else {
        panic!("expected a delivery");
    };
    assert_eq!(deliveries.len(), 1);
    let delivery = &deliveries[0];
    assert_eq!(delivery.recipient(), interface.consumer);
    assert_eq!(delivery.root_task_id(), plan.team().root_task_id);
    let InterfaceDelivery::Delta {
        base,
        target,
        added,
        removed,
        ..
    } = delivery
    else {
        panic!("expected a delta from the held version");
    };
    assert_eq!(*base, held.id());
    assert_eq!(target.version, 2);
    assert!(removed.is_empty());
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].media_type, artifact("v2").media_type);
    let wire = serde_json::to_string(delivery).unwrap();
    assert!(wire.contains("label=v2"));
    assert!(!wire.contains("label=v1"));
    assert!(!wire.contains("GET /widgets"));
    assert!(!wire.contains("Return Vec<Widget> ordered by id ascending"));
    assert_eq!(
        receive(&plan, &log, interface.consumer, Some(held), delivery).unwrap(),
        InterfaceReceipt::Accepted { version: *target }
    );
}

#[test]
fn spec_or_version_drift_replans_impacted_nodes() {
    let (_gold, plan) = plan();
    let interface = store_edge(&plan);
    let log = published(&plan, &["v1", "v2"]);
    let held = log.get(1).unwrap();
    let mut drifted = log.head().publication().clone();
    drifted.terms.spec.surface = "Store::list_widgets_v2".into();
    drifted.version = 2;
    drifted.base = Some(held.id());
    let forged = drifted.seal().unwrap();
    let refresh = InterfaceDelivery::Refresh {
        root_task_id: plan.team().root_task_id,
        recipient: interface.consumer,
        publication: forged.publication().clone(),
        digest: forged.id().digest,
    };
    assert_eq!(
        receive(&plan, &log, interface.consumer, Some(held), &refresh).unwrap(),
        InterfaceReceipt::Replan {
            drift: InterfaceDrift::Spec,
            impacted: impacted(&plan),
        }
    );

    let mut delta = match deliver(
        &plan,
        &log,
        &[InterfaceCursor {
            agent: interface.consumer,
            held: Some(held.id()),
        }],
    )
    .unwrap()
    {
        InterfaceDispatch::Deliver(mut deliveries) => deliveries.pop().unwrap(),
        InterfaceDispatch::Replan { .. } => panic!("clean log should deliver"),
    };
    let InterfaceDelivery::Delta { target, .. } = &mut delta else {
        panic!("expected a delta");
    };
    target.digest.0[0] ^= 0xff;
    assert_eq!(
        receive(&plan, &log, interface.consumer, Some(held), &delta).unwrap(),
        InterfaceReceipt::Replan {
            drift: InterfaceDrift::Version,
            impacted: impacted(&plan),
        }
    );

    let drifted_log = InterfaceLog::chain(vec![held.clone(), forged]).unwrap();
    assert_eq!(
        deliver(&plan, &drifted_log, &[]).unwrap(),
        InterfaceDispatch::Replan {
            drift: InterfaceDrift::Spec,
            impacted: impacted(&plan),
        }
    );
}

#[test]
fn a_missed_change_forces_a_full_refresh() {
    let (_gold, plan) = plan();
    let interface = store_edge(&plan);
    let log = published(&plan, &["v1", "v2", "v3"]);
    let v1 = log.get(1).unwrap();
    let v2 = log.get(2).unwrap();
    let head = log.head();
    let cursors = [
        InterfaceCursor {
            agent: interface.producer,
            held: None,
        },
        InterfaceCursor {
            agent: interface.consumer,
            held: Some(v1.id()),
        },
        InterfaceCursor {
            agent: plan.units()[2].owner,
            held: None,
        },
    ];
    let InterfaceDispatch::Deliver(deliveries) = deliver(&plan, &log, &cursors).unwrap() else {
        panic!("expected a refresh");
    };
    assert_eq!(deliveries.len(), 1);
    let refresh = &deliveries[0];
    assert_eq!(refresh.recipient(), interface.consumer);
    let InterfaceDelivery::Refresh {
        publication,
        digest,
        ..
    } = refresh
    else {
        panic!("a skipped version must not be sent as a delta");
    };
    assert_eq!(*digest, head.id().digest);
    assert_eq!(publication.version, 3);
    assert_eq!(publication.evidence.len(), 3);
    let wire = serde_json::to_string(refresh).unwrap();
    assert!(wire.contains("Store::list_widgets"));
    assert!(wire.contains("label=v1") && wire.contains("label=v2") && wire.contains("label=v3"));
    assert_eq!(
        receive(&plan, &log, interface.consumer, Some(v1), refresh).unwrap(),
        InterfaceReceipt::Accepted { version: head.id() }
    );

    let terms_digest = log.agreement_digest(interface).unwrap();
    let skipped = InterfaceDelivery::Delta {
        root_task_id: plan.team().root_task_id,
        recipient: interface.consumer,
        base: v1.id(),
        target: head.id(),
        added: head.publication().evidence[1..].to_vec(),
        removed: vec![],
        terms_digest,
    };
    assert_eq!(
        receive(&plan, &log, interface.consumer, Some(v1), &skipped).unwrap(),
        InterfaceReceipt::RefreshRequired { current: head.id() }
    );
    let mut wrong_base = v1.id();
    wrong_base.digest.0[0] ^= 0xff;
    let mismatched = InterfaceDelivery::Delta {
        root_task_id: plan.team().root_task_id,
        recipient: interface.consumer,
        base: wrong_base,
        target: v2.id(),
        added: v2.publication().evidence[1..].to_vec(),
        removed: vec![],
        terms_digest,
    };
    assert_eq!(
        receive(&plan, &log, interface.consumer, Some(v1), &mismatched).unwrap(),
        InterfaceReceipt::RefreshRequired { current: head.id() }
    );
}

#[test]
fn unrelated_workers_receive_no_duplicate_interface_context() {
    let (_gold, plan) = plan();
    let interface = store_edge(&plan);
    let log = published(&plan, &["v1", "v2"]);
    let held = log.get(1).unwrap();
    let producer = interface.producer;
    let consumer = interface.consumer;
    let cli = plan.units()[2].owner;
    let cursors = [
        InterfaceCursor {
            agent: producer,
            held: None,
        },
        InterfaceCursor {
            agent: consumer,
            held: Some(held.id()),
        },
        InterfaceCursor {
            agent: consumer,
            held: Some(held.id()),
        },
        InterfaceCursor {
            agent: cli,
            held: None,
        },
    ];
    let InterfaceDispatch::Deliver(deliveries) = deliver(&plan, &log, &cursors).unwrap() else {
        panic!("expected one delta");
    };
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].recipient(), consumer);
    assert!(matches!(deliveries[0], InterfaceDelivery::Delta { .. }));
    assert!(matches!(
        receive(&plan, &log, producer, Some(held), &deliveries[0]),
        Err(InterfaceHandoffError::Unauthorized)
    ));
    assert!(matches!(
        receive(&plan, &log, cli, None, &deliveries[0]),
        Err(InterfaceHandoffError::Unauthorized)
    ));

    let current = [
        InterfaceCursor {
            agent: producer,
            held: None,
        },
        InterfaceCursor {
            agent: consumer,
            held: Some(log.head().id()),
        },
        InterfaceCursor {
            agent: cli,
            held: None,
        },
    ];
    assert_eq!(
        deliver(&plan, &log, &current).unwrap(),
        InterfaceDispatch::Deliver(vec![])
    );
}
