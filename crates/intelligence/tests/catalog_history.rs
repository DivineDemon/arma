use std::{
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};

use arma_domain::{
    CatalogSnapshot, ModelAvailability, ModelDescriptor, ModelId, ModelRoute, ProviderAccountId,
    ProviderId,
};
use arma_intelligence::{
    CatalogChange, CatalogHistory, CatalogRefreshScheduler, CatalogScope, DispatchDecision,
    DispatchDenial, FetchBody, FetchEffect, FetchFault, FetchRequest, HistoryError, PublishOutcome,
    RefreshPolicy, RefreshReport, RefreshTrigger, SchedulerError,
};

fn account() -> ProviderAccountId {
    "00000000-0000-4000-8000-0000000000d4".parse().unwrap()
}

fn catalog_scope(partition: &str) -> CatalogScope {
    CatalogScope {
        provider_id: ProviderId("openrouter".into()),
        account_id: account(),
        partition: partition.into(),
    }
}

fn model(
    scope: &CatalogScope,
    name: &str,
    availability: Option<ModelAvailability>,
) -> ModelDescriptor {
    ModelDescriptor {
        route: ModelRoute {
            provider_id: scope.provider_id.clone(),
            account_id: scope.account_id,
            model_id: ModelId(name.into()),
        },
        display_name: Some(name.into()),
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: None,
        reasoning: None,
        prices: None,
        availability,
        provenance: None,
    }
}

fn catalog(scope: &CatalogScope, names: &[&str]) -> CatalogSnapshot {
    CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: names
            .iter()
            .map(|name| model(scope, name, Some(ModelAvailability::Listed)))
            .collect(),
    }
}

fn model_names(snapshot: &CatalogSnapshot) -> Vec<&str> {
    let mut names = snapshot
        .models
        .iter()
        .map(|model| model.route.model_id.0.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    names
}

fn decision_for(history: &CatalogHistory, scope: &CatalogScope, name: &str) -> DispatchDecision {
    history
        .admit_dispatch(scope, &ModelId(name.into()))
        .unwrap()
}

fn publish(
    history: &CatalogHistory,
    scope: &CatalogScope,
    snapshot: CatalogSnapshot,
    previous: Option<CatalogSnapshot>,
) {
    match history.publish(scope, snapshot, previous).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
}

fn publish_change(
    history: &CatalogHistory,
    scope: &CatalogScope,
    snapshot: CatalogSnapshot,
    previous: Option<CatalogSnapshot>,
) -> CatalogChange {
    match history.publish(scope, snapshot, previous).unwrap() {
        PublishOutcome::Published(change) => change,
        PublishOutcome::Unchanged { version } => {
            panic!("catalog version {} did not change", version.get())
        }
    }
}

#[test]
fn removal_becomes_ineligible_before_the_next_dispatch() {
    let scheduler = CatalogRefreshScheduler::try_new(RefreshPolicy {
        max_jitter: Duration::ZERO,
        ..RefreshPolicy::default()
    })
    .unwrap();
    let history = CatalogHistory::new();
    let scope = catalog_scope("");
    let mut now = Duration::ZERO;

    let initial = catalog(&scope, &["alpha", "beta"]);
    let stored = fetch(
        &scheduler,
        &scope,
        RefreshTrigger::Startup,
        now,
        Ok(body(&initial)),
    );
    let FetchEffect::Stored { previous } = &stored else {
        panic!("startup should store the first catalog");
    };
    assert!(previous.is_none());
    let held = scheduler.current(&scope).unwrap();
    let published = history
        .record_refresh(&scope, &held, &stored)
        .unwrap()
        .expect("the first body is a new version");
    let PublishOutcome::Published(change) = published else {
        panic!("first catalog should publish");
    };
    assert_eq!(change.version.get(), 1);
    assert!(change.previous.is_none());
    assert_eq!(route_names(&change.diff.added), ["alpha", "beta"]);
    assert!(change.diff.removed.is_empty());

    let pinned = history.pin(&scope).unwrap();
    assert_eq!(pinned.version().get(), 1);
    assert_eq!(model_names(pinned.snapshot()), ["alpha", "beta"]);
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Eligible { version } if version.get() == 1
    ));

    now += Duration::from_secs(1);
    let removed = catalog(&scope, &["beta"]);
    let stored = fetch(
        &scheduler,
        &scope,
        RefreshTrigger::OnDemand,
        now,
        Ok(body(&removed)),
    );
    let held = scheduler.current(&scope).unwrap();
    let published = history
        .record_refresh(&scope, &held, &stored)
        .unwrap()
        .expect("replacement should publish");
    let PublishOutcome::Published(change) = published else {
        panic!("removing a model should publish a diff");
    };
    assert_eq!(change.version.get(), 2);
    assert_eq!(change.previous.unwrap().get(), 1);
    assert_eq!(route_names(&change.diff.removed), ["alpha"]);
    assert!(change.diff.added.is_empty());
    assert_eq!(model_names(pinned.snapshot()), ["alpha", "beta"]);
    assert_eq!(pinned.version().get(), 1);

    assert_eq!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            version: change.version,
            cause: DispatchDenial::Removed,
        }
    );
    assert!(matches!(
        decision_for(&history, &scope, "beta"),
        DispatchDecision::Eligible { version } if version.get() == 2
    ));
    let latest = history.pin(&scope).unwrap();
    assert_eq!(latest.version().get(), 2);
    assert_eq!(model_names(latest.snapshot()), ["beta"]);

    now += Duration::from_secs(1);
    let unchanged = fetch(
        &scheduler,
        &scope,
        RefreshTrigger::OnDemand,
        now,
        Ok(FetchBody::NotModified { validator: None }),
    );
    assert_eq!(unchanged, FetchEffect::Unchanged);
    assert!(
        history
            .record_refresh(&scope, &scheduler.current(&scope).unwrap(), &unchanged)
            .unwrap()
            .is_none()
    );

    now += Duration::from_secs(1);
    let outage = fetch(
        &scheduler,
        &scope,
        RefreshTrigger::OnDemand,
        now,
        Err(FetchFault::Outage),
    );
    assert!(matches!(outage, FetchEffect::Outage { attempt: 1, .. }));
    assert!(
        history
            .record_refresh(&scope, &scheduler.current(&scope).unwrap(), &outage)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            version: change.version,
            cause: DispatchDenial::Removed,
        }
    );
    assert_eq!(
        history.changes(&scope).unwrap().len(),
        2,
        "an outage does not append a catalog change"
    );
}

#[test]
fn concurrent_pins_keep_their_version_when_a_model_is_removed() {
    let history = CatalogHistory::new();
    let scope = catalog_scope("workspace");
    let initial = catalog(&scope, &["gone", "stay"]);
    publish(&history, &scope, initial.clone(), None);
    let started = Arc::new(Barrier::new(3));
    let pinned = Arc::new(Barrier::new(3));
    let published = Arc::new(Barrier::new(3));

    thread::scope(|group| {
        let mut handles = Vec::new();
        for _ in 0..2 {
            let history = history.clone();
            let scope = scope.clone();
            let started = Arc::clone(&started);
            let pinned = Arc::clone(&pinned);
            let published = Arc::clone(&published);
            handles.push(group.spawn(move || {
                started.wait();
                let pin = history.pin(&scope).unwrap();
                pinned.wait();
                published.wait();
                assert_eq!(pin.version().get(), 1);
                assert_eq!(model_names(pin.snapshot()), ["gone", "stay"]);
                pin
            }));
        }

        started.wait();
        pinned.wait();
        let change = publish_change(&history, &scope, catalog(&scope, &["stay"]), Some(initial));
        assert_eq!(change.version.get(), 2);
        assert_eq!(route_names(&change.diff.removed), ["gone"]);
        published.wait();

        for handle in handles {
            let pin = handle.join().unwrap();
            assert_eq!(pin.version().get(), 1);
            drop(pin);
        }
    });

    assert_eq!(
        decision_for(&history, &scope, "gone"),
        DispatchDecision::Ineligible {
            version: history.pin(&scope).unwrap().version(),
            cause: DispatchDenial::Removed,
        }
    );
    let replacement = history.pin(&scope).unwrap();
    assert_eq!(replacement.version().get(), 2);
    assert_eq!(model_names(replacement.snapshot()), ["stay"]);
}

#[test]
fn dispatch_matches_the_latest_snapshot_under_concurrent_readers() {
    let history = CatalogHistory::new();
    let scope = catalog_scope("concurrent");
    let with_gone = catalog(&scope, &["gone", "stay"]);
    let stay_only = catalog(&scope, &["stay"]);
    publish(&history, &scope, with_gone.clone(), None);
    let started = Barrier::new(3);

    thread::scope(|group| {
        let started = &started;
        for _ in 0..2 {
            let history = history.clone();
            let scope = scope.clone();
            group.spawn(move || {
                started.wait();
                for _ in 0..60 {
                    let pin = history.pin(&scope).unwrap();
                    let names = model_names(pin.snapshot());
                    assert!(
                        names == ["gone", "stay"] || names == ["stay"],
                        "a pin mixed two catalog versions: {names:?}"
                    );
                    let decision = decision_for(&history, &scope, "gone");
                    assert!(decision.version() >= pin.version());
                    match (names.as_slice(), decision) {
                        (["gone", "stay"], DispatchDecision::Eligible { .. }) => {}
                        (
                            ["gone", "stay"],
                            DispatchDecision::Ineligible {
                                version,
                                cause: DispatchDenial::Removed,
                            },
                        ) => assert!(version > pin.version()),
                        (["stay"], DispatchDecision::Eligible { version }) => {
                            assert!(version > pin.version())
                        }
                        (
                            ["stay"],
                            DispatchDecision::Ineligible {
                                cause: DispatchDenial::Removed,
                                ..
                            },
                        ) => {}
                        other => panic!("dispatch diverged from the pinned snapshot: {other:?}"),
                    }
                }
            });
        }

        let history = history.clone();
        let scope = scope.clone();
        group.spawn(move || {
            started.wait();
            let mut previous = with_gone;
            for index in 0..21 {
                let next = if index % 2 == 0 {
                    stay_only.clone()
                } else {
                    catalog(&scope, &["gone", "stay"])
                };
                publish(&history, &scope, next.clone(), Some(previous));
                previous = next;
            }
        });
    });

    assert_eq!(
        decision_for(&history, &scope, "gone"),
        DispatchDecision::Ineligible {
            version: history.pin(&scope).unwrap().version(),
            cause: DispatchDenial::Removed,
        }
    );
}

#[test]
fn diffs_cover_changes_and_a_restored_model_is_eligible_again() {
    let history = CatalogHistory::new();
    let scope = catalog_scope("diff");
    let initial = catalog(&scope, &["alpha"]);
    publish(&history, &scope, initial.clone(), None);

    let mut revised = catalog(&scope, &["alpha", "beta"]);
    revised.models[0].display_name = Some("alpha-renamed".into());
    let change = publish_change(&history, &scope, revised.clone(), Some(initial));
    assert_eq!(route_names(&change.diff.added), ["beta"]);
    assert_eq!(route_names(&change.diff.changed), ["alpha"]);
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Eligible { .. }
    ));

    let mut unavailable = revised.clone();
    unavailable.models[0].availability = Some(ModelAvailability::Unavailable);
    let change = publish_change(&history, &scope, unavailable.clone(), Some(revised));
    assert_eq!(route_names(&change.diff.changed), ["alpha"]);
    assert_eq!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            version: change.version,
            cause: DispatchDenial::Unavailable,
        }
    );

    let mut unconfirmed = unavailable.clone();
    unconfirmed.models[0].availability = None;
    publish(
        &history,
        &scope,
        unconfirmed.clone(),
        Some(unavailable.clone()),
    );
    assert_eq!(
        decision_for(&history, &scope, "alpha").version(),
        history.pin(&scope).unwrap().version()
    );
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Unconfirmed,
            ..
        }
    ));

    let removed = catalog(&scope, &["beta"]);
    publish(&history, &scope, removed.clone(), Some(unconfirmed));
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    publish(&history, &scope, unavailable, Some(removed));
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Unavailable,
            ..
        }
    ));

    let other = catalog_scope("other-partition");
    publish(&history, &other, catalog(&other, &["alpha"]), None);
    assert!(matches!(
        decision_for(&history, &other, "alpha"),
        DispatchDecision::Eligible { version } if version.get() == 1
    ));
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Unavailable,
            ..
        }
    ));
}

#[test]
fn pinned_versions_survive_retention_and_inconsistent_bodies_are_rejected() {
    let history = CatalogHistory::new();
    let scope = catalog_scope("retention");
    let initial = catalog(&scope, &["m0"]);
    publish(&history, &scope, initial.clone(), None);
    let first = history.pin(&scope).unwrap().version();
    let pinned = history.pin_version(&scope, first).unwrap();
    assert_eq!(pinned.version().get(), 1);

    let mut previous = initial;
    for index in 1..24 {
        let next = catalog(&scope, &[&format!("m{index}")]);
        publish(&history, &scope, next.clone(), Some(previous));
        previous = next;
    }
    assert_eq!(
        history
            .pin_version(&scope, pinned.version())
            .unwrap()
            .version()
            .get(),
        1
    );
    let retained = history
        .versions(&scope)
        .unwrap()
        .iter()
        .map(|version| version.get())
        .collect::<Vec<_>>();
    // Version 1 stays pinned. The newest 16 versions (9 through 24) stay too.
    let mut expected = vec![1];
    expected.extend(9..=24);
    assert_eq!(retained, expected);
    let changes = history.changes(&scope).unwrap();
    assert_eq!(changes.len(), 16);
    assert_eq!(changes[0].version.get(), 9);
    assert_eq!(changes.last().unwrap().version.get(), 24);

    drop(pinned);
    let next = catalog(&scope, &["after-unpin"]);
    publish(&history, &scope, next, Some(previous));
    assert!(matches!(
        history.pin_version(&scope, first),
        Err(HistoryError::VersionUnavailable { version: 1 })
    ));

    let latest = history.pin(&scope).unwrap().snapshot().clone();
    let mismatch = history.publish(
        &scope,
        catalog(&scope, &["nope"]),
        Some(catalog(&scope, &["other"])),
    );
    assert_eq!(mismatch.unwrap_err(), HistoryError::PredecessorMismatch);
    assert!(matches!(
        history.publish(&scope, latest.clone(), None),
        Err(HistoryError::PredecessorRequired)
    ));
    assert!(matches!(
        history.publish(&scope, latest.clone(), Some(latest.clone())),
        Ok(PublishOutcome::Unchanged { .. })
    ));

    let mut duplicate = catalog(&scope, &["alpha", "alpha"]);
    duplicate.models[1].display_name = Some("other".into());
    assert!(matches!(
        history.publish(&scope, duplicate, Some(latest.clone())),
        Err(HistoryError::DuplicateModel { .. })
    ));

    let mut foreign = latest.clone();
    foreign.provider_id = ProviderId("other".into());
    assert_eq!(
        history.publish(&scope, foreign, Some(latest)).unwrap_err(),
        HistoryError::MismatchedSnapshot
    );
    assert!(matches!(
        history.pin(&catalog_scope("\n")),
        Err(HistoryError::InvalidScope { field: "partition" })
    ));
}

#[test]
fn rejected_refresh_does_not_block_a_later_removal() {
    let scheduler = CatalogRefreshScheduler::try_new(RefreshPolicy {
        max_jitter: Duration::ZERO,
        ..RefreshPolicy::default()
    })
    .unwrap();
    let history = CatalogHistory::new();
    let scope = catalog_scope("reject");
    let initial = catalog(&scope, &["alpha", "beta"]);
    let stored = fetch(
        &scheduler,
        &scope,
        RefreshTrigger::Startup,
        Duration::ZERO,
        Ok(body(&initial)),
    );
    assert!(
        history
            .record_refresh(&scope, &scheduler.current(&scope).unwrap(), &stored)
            .unwrap()
            .is_some()
    );

    let mut duplicate = catalog(&scope, &["alpha", "alpha"]);
    duplicate.models[1].display_name = Some("alias".into());
    let error = scheduler
        .refresh(
            &scope,
            RefreshTrigger::OnDemand,
            Duration::from_secs(1),
            &mut |_: &FetchRequest| Ok(body(&duplicate)),
        )
        .unwrap_err();
    assert_eq!(
        error,
        SchedulerError::DuplicateModel {
            model: "alpha".into(),
        }
    );
    assert!(matches!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Eligible { .. }
    ));

    let removed = catalog(&scope, &["beta"]);
    let stored = fetch(
        &scheduler,
        &scope,
        RefreshTrigger::OnDemand,
        Duration::from_secs(2),
        Ok(body(&removed)),
    );
    let FetchEffect::Stored { previous } = &stored else {
        panic!("the valid catalog should replace the original body");
    };
    assert_eq!(model_names(previous.as_ref().unwrap()), ["alpha", "beta"]);
    let published = history
        .record_refresh(&scope, &scheduler.current(&scope).unwrap(), &stored)
        .unwrap()
        .expect("removal publishes");
    let PublishOutcome::Published(change) = published else {
        panic!("removal should publish a new version");
    };
    assert_eq!(
        decision_for(&history, &scope, "alpha"),
        DispatchDecision::Ineligible {
            version: change.version,
            cause: DispatchDenial::Removed,
        }
    );
}

fn body(snapshot: &CatalogSnapshot) -> FetchBody {
    FetchBody::Modified {
        snapshot: snapshot.clone(),
        validator: None,
    }
}

fn fetch(
    scheduler: &CatalogRefreshScheduler,
    scope: &CatalogScope,
    trigger: RefreshTrigger,
    now: Duration,
    result: Result<FetchBody, FetchFault>,
) -> FetchEffect {
    let mut once = Some(result);
    let report = scheduler
        .refresh(scope, trigger, now, &mut |_: &FetchRequest| {
            once.take().expect("one catalog read")
        })
        .unwrap();
    match report {
        RefreshReport::Fetched(effect) => effect,
        other => panic!("expected a settled fetch, got {other:?}"),
    }
}

fn route_names(routes: &[ModelRoute]) -> Vec<&str> {
    routes
        .iter()
        .map(|route| route.model_id.0.as_str())
        .collect()
}
