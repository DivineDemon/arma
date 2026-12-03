use std::num::NonZeroU64;

use arma_domain::{
    AdapterKind, AttemptId, CatalogSnapshot, CorrelationId, EventId, EventPayload, EventSequence,
    EventStreamId, EvidenceSource, EvidenceUnit, IdempotencyKey, Measurement, Modality,
    ModelAvailability, ModelDescriptor, ModelId, ModelRoute, Observation, ProjectId, Provenance,
    ProviderAccount, ProviderAccountId, ProviderId, Quantity, QuotaEvidence, Reservation,
    ReservationId, ReservationState, RunEvent, SchemaVersion, UsageEvidence, UsageScope,
    UtcTimestamp,
};
use arma_store::{StateDirs, Store, StoreError};

#[test]
fn restores_account_scoped_observations_and_catalog_history() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let first = ProviderAccountId::generate();
    let second = ProviderAccountId::generate();
    let provider = ProviderId("fixture".into());
    let scope = EventStreamId::Project(ProjectId::generate());
    let at = UtcTimestamp::from_unix_millis(123);
    let mut sequence = 0;
    let mut event = |payload| {
        sequence += 1;
        RunEvent {
            schema_version: SchemaVersion::V1,
            id: EventId::generate(),
            stream_id: scope,
            sequence: EventSequence::new(NonZeroU64::new(sequence).unwrap()),
            idempotency_key: IdempotencyKey::generate(),
            correlation_id: CorrelationId::generate(),
            occurred_at: at,
            payload,
        }
    };
    let route = |account_id| ModelRoute {
        account_id,
        provider_id: provider.clone(),
        model_id: ModelId("shared-model".into()),
    };
    let model = |account_id, name: &str| ModelDescriptor {
        route: route(account_id),
        display_name: Some(name.into()),
        input_modalities: None,
        output_modalities: None,
        context_window_tokens: None,
        max_output_tokens: None,
        capabilities: None,
        reasoning: None,
        prices: None,
        availability: None,
        provenance: None,
    };
    let observation = Observation {
        measurement: Measurement::Unknown,
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at: at,
        },
    };
    let usage = UsageEvidence {
        route: route(first),
        scope: UsageScope::Attempt {
            id: AttemptId::generate(),
        },
        usage: observation.clone(),
    };
    let quota = QuotaEvidence {
        account_id: second,
        bucket: "daily".into(),
        remaining: observation,
        resets_at: None,
    };
    let mut reservation = Reservation {
        id: ReservationId::generate(),
        account_id: first,
        bucket: "daily".into(),
        amount: Quantity {
            amount: u64::MAX,
            unit: EvidenceUnit::Requests,
        },
        state: ReservationState::Held,
    };
    for account_id in [first, second] {
        store
            .append_event(&event(EventPayload::AccountRecorded(ProviderAccount {
                id: account_id,
                provider_id: provider.clone(),
                adapter_kind: AdapterKind::NativeAgent,
                credential_ref: None,
            })))
            .unwrap();
    }
    let initial = CatalogSnapshot {
        account_id: first,
        provider_id: provider.clone(),
        models: vec![model(first, "first")],
    };
    let latest = CatalogSnapshot {
        models: vec![ModelDescriptor {
            input_modalities: Some(vec![Modality::Text]),
            output_modalities: Some(vec![Modality::Text]),
            availability: Some(ModelAvailability::Listed),
            provenance: Some(Provenance {
                source: EvidenceSource::ProviderReported,
                method: "fixture catalog".into(),
                observed_at: at,
            }),
            ..model(first, "updated")
        }],
        ..initial.clone()
    };
    for payload in [
        EventPayload::CatalogRecorded(initial.clone()),
        EventPayload::CatalogRecorded(latest.clone()),
        EventPayload::ModelRecorded(model(second, "second")),
        EventPayload::UsageObserved(usage.clone()),
        EventPayload::QuotaObserved(quota.clone()),
        EventPayload::ReservationRecorded(reservation.clone()),
    ] {
        store.append_event(&event(payload)).unwrap();
    }
    reservation.state = ReservationState::Settled;
    store
        .append_event(&event(EventPayload::ReservationRecorded(
            reservation.clone(),
        )))
        .unwrap();
    let invalid = CatalogSnapshot {
        models: vec![
            model(first, "must roll back"),
            model(second, "wrong account"),
        ],
        ..latest.clone()
    };
    let committed = store.replay_events().unwrap();
    assert!(matches!(
        store.append_event(&event(EventPayload::CatalogRecorded(invalid))),
        Err(StoreError::InvalidEventField("catalog model route"))
    ));
    assert_eq!(store.replay_events().unwrap(), committed);
    let verify =
        |store: &Store| {
            let conn = store.connection();
            let get = |sql, account: ProviderAccountId| -> String {
                conn.query_row(sql, [account.to_string()], |row| row.get(0))
                    .unwrap()
            };
            assert_eq!(
                serde_json::from_str::<UsageEvidence>(&get(
                    "SELECT evidence_json FROM usage_observations WHERE account_id = ?1",
                    first,
                ))
                .unwrap(),
                usage
            );
            assert_eq!(
                serde_json::from_str::<QuotaEvidence>(&get(
                    "SELECT evidence_json FROM quota_observations WHERE account_id = ?1",
                    second,
                ))
                .unwrap(),
                quota
            );
            assert_eq!(
                serde_json::from_str::<Reservation>(&get(
                    "SELECT reservation_json FROM reservations WHERE account_id = ?1",
                    first,
                ))
                .unwrap(),
                reservation
            );
            for (account, descriptor) in [
                (first, latest.models[0].clone()),
                (second, model(second, "second")),
            ] {
                assert_eq!(
                    serde_json::from_str::<ModelDescriptor>(&get(
                        "SELECT descriptor_json FROM models WHERE account_id = ?1",
                        account,
                    ))
                    .unwrap(),
                    descriptor
                );
            }
            let mut statement = conn.prepare(
            "SELECT snapshot_json FROM catalog_snapshots JOIN journal_events USING (event_id)
             WHERE account_id = ?1 ORDER BY journal_position"
        ).unwrap();
            let snapshots = statement
                .query_map([first.to_string()], |row| row.get::<_, String>(0))
                .unwrap()
                .map(|row| serde_json::from_str::<CatalogSnapshot>(&row.unwrap()).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(snapshots, [initial.clone(), latest.clone()]);
        };
    verify(&store);
    drop(store);
    let mut store = dirs.open_user().unwrap();
    store
        .connection()
        .execute_batch("DELETE FROM usage_observations; DELETE FROM models;")
        .unwrap();
    store.rebuild_account_projections().unwrap();
    verify(&store);
}
