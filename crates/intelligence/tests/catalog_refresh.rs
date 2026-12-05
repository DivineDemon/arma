use std::{
    cell::RefCell,
    collections::VecDeque,
    future::{Future, poll_fn},
    pin::pin,
    sync::Barrier,
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};

use arma_domain::{
    CatalogSnapshot, ModelAvailability, ModelDescriptor, ModelId, ModelRoute, ProviderAccountId,
    ProviderId,
};
use arma_intelligence::{
    Admission, CacheValidator, CatalogFetcher, CatalogRefreshScheduler, CatalogScope, FetchBody,
    FetchEffect, FetchFault, FetchRequest, RefreshPolicy, RefreshReport, RefreshTrigger,
    SchedulerError,
};
use arma_providers::fake::VirtualClock;

fn account(suffix: &str) -> ProviderAccountId {
    format!("00000000-0000-4000-8000-{suffix}").parse().unwrap()
}

fn catalog_scope(provider: &str, suffix: &str, partition: &str) -> CatalogScope {
    CatalogScope {
        provider_id: ProviderId(provider.into()),
        account_id: account(suffix),
        partition: partition.into(),
    }
}

fn snapshot(scope: &CatalogScope, name: &str) -> CatalogSnapshot {
    CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: vec![ModelDescriptor {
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
            availability: Some(ModelAvailability::Listed),
            provenance: None,
        }],
    }
}

fn validator(etag: &str) -> CacheValidator {
    CacheValidator::new(etag).unwrap()
}

fn modified(scope: &CatalogScope, name: &str, etag: Option<&str>) -> FetchBody {
    FetchBody::Modified {
        snapshot: snapshot(scope, name),
        validator: etag.map(validator),
    }
}

fn policy_at(
    interval: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> RefreshPolicy {
    RefreshPolicy {
        interval,
        max_jitter: Duration::ZERO,
        initial_backoff,
        max_backoff,
        multiplier: 2,
    }
}

fn scheduler(policy: RefreshPolicy) -> CatalogRefreshScheduler {
    CatalogRefreshScheduler::try_new(policy).unwrap()
}

fn advance_to(clock: &mut VirtualClock, target: Duration) {
    let step = target
        .checked_sub(clock.elapsed())
        .expect("virtual target is not in the past");
    clock.advance(step).expect("virtual clock");
}

struct Script {
    calls: usize,
    validators: Vec<Option<String>>,
    triggers: Vec<RefreshTrigger>,
    steps: VecDeque<Result<FetchBody, FetchFault>>,
}

impl Script {
    fn push(&mut self, step: Result<FetchBody, FetchFault>) {
        self.steps.push_back(step);
    }
}

impl CatalogFetcher for Script {
    fn fetch(&mut self, request: &FetchRequest) -> Result<FetchBody, FetchFault> {
        self.calls += 1;
        self.triggers.push(request.trigger);
        self.validators.push(
            request
                .validator
                .as_ref()
                .map(|tag| tag.as_str().to_string()),
        );
        self.steps
            .pop_front()
            .expect("catalog source was called more times than scripted")
    }
}

fn refuse_fetch(request: &FetchRequest) -> Result<FetchBody, FetchFault> {
    panic!(
        "catalog source ran for {} during an in-flight read",
        request.scope.provider_id.0
    );
}

#[test]
fn virtual_clock_refreshes_at_the_configured_interval_and_backs_off_without_stampede() {
    let interval = Duration::from_secs(15 * 60);
    let initial_backoff = Duration::from_secs(30);
    let max_backoff = Duration::from_secs(60);
    let scheduler = scheduler(policy_at(interval, initial_backoff, max_backoff));
    let scope = catalog_scope("openrouter", "0000000000c1", "");
    let other = catalog_scope("opencode", "0000000000c2", "workspace");
    let mut clock = VirtualClock::default();
    let mut source = Script {
        calls: 0,
        validators: Vec::new(),
        triggers: Vec::new(),
        steps: VecDeque::new(),
    };

    source.push(Ok(modified(&scope, "a", Some("v1"))));
    let started = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    assert_eq!(
        started,
        RefreshReport::Fetched(FetchEffect::Stored { previous: None })
    );
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "a")
    );
    assert_eq!(
        scheduler.current(&scope).unwrap().confirmed_at,
        Duration::ZERO
    );
    assert_eq!(scheduler.due_at(&scope), Some(interval));
    assert!(!scheduler.is_backing_off(&scope));

    let repeated_start = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    assert_eq!(repeated_start, RefreshReport::Waiting { due_at: interval });
    assert_eq!(source.calls, 1);

    advance_to(&mut clock, interval - Duration::from_nanos(1));
    let early = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    assert_eq!(early, RefreshReport::Waiting { due_at: interval });
    assert_eq!(source.calls, 1);

    advance_to(&mut clock, interval);
    source.push(Err(FetchFault::Outage));
    let first_outage = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    let retry_at = interval + initial_backoff;
    assert_eq!(
        first_outage,
        RefreshReport::Fetched(FetchEffect::Outage {
            attempt: 1,
            retry_at,
        })
    );
    assert!(scheduler.is_backing_off(&scope));
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "a")
    );

    advance_to(&mut clock, retry_at - Duration::from_nanos(1));
    for trigger in [
        RefreshTrigger::OnDemand,
        RefreshTrigger::Ttl,
        RefreshTrigger::Startup,
    ] {
        let waiting = scheduler
            .refresh(&scope, trigger, clock.elapsed(), &mut refuse_fetch)
            .unwrap();
        assert_eq!(waiting, RefreshReport::Waiting { due_at: retry_at });
    }
    assert_eq!(source.calls, 2);

    advance_to(&mut clock, retry_at);
    let now = clock.elapsed();
    let Admission::Granted(permit) = scheduler.admit(&scope, RefreshTrigger::Ttl, now).unwrap()
    else {
        panic!("the backoff deadline should admit one read");
    };
    let flight_id = permit.flight_id();
    assert_eq!(
        permit
            .request()
            .validator
            .as_ref()
            .map(CacheValidator::as_str),
        Some("v1")
    );
    for trigger in [RefreshTrigger::OnDemand, RefreshTrigger::Startup] {
        match scheduler.admit(&scope, trigger, now).unwrap() {
            Admission::Joined { flight_id: joined } => assert_eq!(joined, flight_id),
            other => panic!("concurrent trigger should join the open read: {other:?}"),
        }
    }
    for trigger in [
        RefreshTrigger::OnDemand,
        RefreshTrigger::Startup,
        RefreshTrigger::Ttl,
    ] {
        let joined = scheduler
            .refresh(&scope, trigger, now, &mut refuse_fetch)
            .unwrap();
        assert_eq!(joined, RefreshReport::Joined { flight_id });
    }
    assert_eq!(source.calls, 2);

    let mut other_calls = 0;
    let other_report = scheduler
        .refresh(
            &other,
            RefreshTrigger::Startup,
            now,
            &mut |_: &FetchRequest| {
                other_calls += 1;
                Ok(modified(&other, "other", None))
            },
        )
        .unwrap();
    assert_eq!(other_calls, 1);
    assert_eq!(
        other_report,
        RefreshReport::Fetched(FetchEffect::Stored { previous: None })
    );
    assert_eq!(scheduler.due_at(&other), Some(now + interval));
    assert!(!scheduler.is_backing_off(&other));

    let second_outage = permit.settle(now, Err(FetchFault::Outage)).unwrap();
    let capped_at = now + max_backoff;
    assert_eq!(
        second_outage,
        FetchEffect::Outage {
            attempt: 2,
            retry_at: capped_at,
        }
    );
    assert_eq!(scheduler.due_at(&scope), Some(capped_at));

    advance_to(&mut clock, capped_at);
    source.push(Err(FetchFault::Outage));
    let third_outage = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    let after_cap = capped_at + max_backoff;
    assert_eq!(
        third_outage,
        RefreshReport::Fetched(FetchEffect::Outage {
            attempt: 3,
            retry_at: after_cap,
        })
    );

    advance_to(&mut clock, after_cap);
    source.push(Ok(modified(&scope, "b", Some("v2"))));
    let recovered = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    assert_eq!(
        recovered,
        RefreshReport::Fetched(FetchEffect::Stored {
            previous: Some(snapshot(&scope, "a")),
        })
    );
    assert!(!scheduler.is_backing_off(&scope));
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "b")
    );
    assert_eq!(scheduler.current(&scope).unwrap().confirmed_at, after_cap);
    let recovered_due = after_cap + interval;
    assert_eq!(scheduler.due_at(&scope), Some(recovered_due));

    advance_to(&mut clock, recovered_due - Duration::from_nanos(1));
    let before_next = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Ttl,
            clock.elapsed(),
            &mut refuse_fetch,
        )
        .unwrap();
    assert_eq!(
        before_next,
        RefreshReport::Waiting {
            due_at: recovered_due,
        }
    );

    advance_to(&mut clock, recovered_due);
    source.push(Ok(modified(&scope, "c", Some("v3"))));
    let next_interval = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    assert_eq!(
        next_interval,
        RefreshReport::Fetched(FetchEffect::Stored {
            previous: Some(snapshot(&scope, "b")),
        })
    );
    assert_eq!(source.calls, 5);
    assert_eq!(
        source.triggers,
        vec![
            RefreshTrigger::Startup,
            RefreshTrigger::Ttl,
            RefreshTrigger::Ttl,
            RefreshTrigger::Ttl,
            RefreshTrigger::Ttl,
        ]
    );
    assert_eq!(
        source.validators,
        vec![
            None,
            Some("v1".into()),
            Some("v1".into()),
            Some("v1".into()),
            Some("v2".into()),
        ]
    );
    assert_eq!(scheduler.due_at(&scope), Some(recovered_due + interval));
    assert_eq!(
        scheduler.current(&other).unwrap().snapshot,
        snapshot(&other, "other")
    );
}

#[test]
fn async_provider_read_holds_the_gate_and_backs_off_from_completion() {
    let backoff = Duration::from_secs(5);
    let scheduler = scheduler(policy_at(
        Duration::from_secs(60),
        backoff,
        Duration::from_secs(20),
    ));
    let scope = catalog_scope("opencode", "0000000000cc", "workspace");
    let clock = RefCell::new(VirtualClock::default());
    let elapsed = || clock.borrow().elapsed();
    let broken_at = Duration::from_secs(10);
    let mut context = Context::from_waker(Waker::noop());
    let mut startup =
        pin!(
            scheduler.refresh_async(&scope, RefreshTrigger::Startup, elapsed, async |request| {
                assert_eq!(request.scope, scope);
                assert!(request.validator.is_none());
                poll_fn(|_| {
                    if elapsed() < broken_at {
                        Poll::Pending
                    } else {
                        Poll::Ready(Err(FetchFault::Outage))
                    }
                })
                .await
            },)
        );
    assert_eq!(startup.as_mut().poll(&mut context), Poll::Pending);

    let mut demand = pin!(scheduler.refresh_async(
        &scope,
        RefreshTrigger::OnDemand,
        elapsed,
        async |request| refuse_fetch(request),
    ));
    assert!(matches!(
        demand.as_mut().poll(&mut context),
        Poll::Ready(Ok(RefreshReport::Joined { .. }))
    ));

    advance_to(&mut clock.borrow_mut(), broken_at);
    let retry_at = broken_at + backoff;
    assert_eq!(
        startup.as_mut().poll(&mut context),
        Poll::Ready(Ok(RefreshReport::Fetched(FetchEffect::Outage {
            attempt: 1,
            retry_at,
        })))
    );
    let mut timer = pin!(scheduler.refresh_async(
        &scope,
        RefreshTrigger::Ttl,
        elapsed,
        async |request| refuse_fetch(request),
    ));
    assert_eq!(
        timer.as_mut().poll(&mut context),
        Poll::Ready(Ok(RefreshReport::Waiting { due_at: retry_at }))
    );

    advance_to(&mut clock.borrow_mut(), retry_at);
    let mut retry = pin!(scheduler.refresh_async(
        &scope,
        RefreshTrigger::Ttl,
        elapsed,
        async |request| Ok(modified(&request.scope, "restored", Some("v1"))),
    ));
    assert_eq!(
        retry.as_mut().poll(&mut context),
        Poll::Ready(Ok(RefreshReport::Fetched(FetchEffect::Stored {
            previous: None,
        })))
    );
    assert_eq!(
        scheduler.due_at(&scope),
        Some(retry_at + Duration::from_secs(60))
    );
}

#[test]
fn virtual_clock_on_demand_refreshes_before_ttl_and_restarts_the_interval() {
    let interval = Duration::from_secs(100);
    let scheduler = scheduler(policy_at(
        interval,
        Duration::from_secs(5),
        Duration::from_secs(20),
    ));
    let scope = catalog_scope("openrouter", "0000000000c3", "workspace");
    let mut clock = VirtualClock::default();
    let mut source = Script {
        calls: 0,
        validators: Vec::new(),
        triggers: Vec::new(),
        steps: VecDeque::new(),
    };

    source.push(Ok(modified(&scope, "a", None)));
    let _ = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    assert_eq!(scheduler.due_at(&scope), Some(interval));

    advance_to(&mut clock, Duration::from_secs(40));
    let startup_again = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut refuse_fetch,
        )
        .unwrap();
    assert_eq!(startup_again, RefreshReport::Waiting { due_at: interval });

    source.push(Ok(modified(&scope, "b", None)));
    let demanded = scheduler
        .refresh(
            &scope,
            RefreshTrigger::OnDemand,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    let restarted = Duration::from_secs(140);
    assert_eq!(
        demanded,
        RefreshReport::Fetched(FetchEffect::Stored {
            previous: Some(snapshot(&scope, "a")),
        })
    );
    assert_eq!(scheduler.due_at(&scope), Some(restarted));

    advance_to(&mut clock, interval);
    let old_deadline = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Ttl,
            clock.elapsed(),
            &mut refuse_fetch,
        )
        .unwrap();
    assert_eq!(old_deadline, RefreshReport::Waiting { due_at: restarted });

    advance_to(&mut clock, restarted);
    source.push(Ok(modified(&scope, "c", None)));
    let on_new_interval = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    assert!(matches!(
        on_new_interval,
        RefreshReport::Fetched(FetchEffect::Stored { .. })
    ));
    assert_eq!(source.calls, 3);
    assert_eq!(
        source.triggers,
        vec![
            RefreshTrigger::Startup,
            RefreshTrigger::OnDemand,
            RefreshTrigger::Ttl,
        ]
    );
}

#[test]
fn virtual_clock_conditional_read_keeps_the_body_and_survives_an_outage() {
    let interval = Duration::from_secs(100);
    let backoff = Duration::from_secs(10);
    let scheduler = scheduler(policy_at(interval, backoff, Duration::from_secs(40)));
    let scope = catalog_scope("openrouter", "0000000000c4", "");
    let mut clock = VirtualClock::default();
    let mut source = Script {
        calls: 0,
        validators: Vec::new(),
        triggers: Vec::new(),
        steps: VecDeque::new(),
    };

    source.push(Ok(modified(&scope, "a", Some("a"))));
    let _ = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();

    source.push(Ok(FetchBody::NotModified { validator: None }));
    let confirmed = scheduler
        .refresh(
            &scope,
            RefreshTrigger::OnDemand,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    assert_eq!(confirmed, RefreshReport::Fetched(FetchEffect::Unchanged));
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "a")
    );
    assert_eq!(
        scheduler
            .current(&scope)
            .unwrap()
            .validator
            .as_ref()
            .map(CacheValidator::as_str),
        Some("a")
    );
    assert_eq!(scheduler.due_at(&scope), Some(interval));

    advance_to(&mut clock, Duration::from_secs(50));
    source.push(Err(FetchFault::Outage));
    let outage = scheduler
        .refresh(
            &scope,
            RefreshTrigger::OnDemand,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    let retry_at = Duration::from_secs(60);
    assert_eq!(
        outage,
        RefreshReport::Fetched(FetchEffect::Outage {
            attempt: 1,
            retry_at,
        })
    );
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "a")
    );

    advance_to(&mut clock, retry_at - Duration::from_nanos(1));
    let waiting = scheduler
        .refresh(
            &scope,
            RefreshTrigger::OnDemand,
            clock.elapsed(),
            &mut refuse_fetch,
        )
        .unwrap();
    assert_eq!(waiting, RefreshReport::Waiting { due_at: retry_at });

    advance_to(&mut clock, retry_at);
    source.push(Ok(FetchBody::NotModified {
        validator: Some(validator("b")),
    }));
    let refreshed = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    assert_eq!(refreshed, RefreshReport::Fetched(FetchEffect::Unchanged));
    assert!(!scheduler.is_backing_off(&scope));
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "a")
    );
    assert_eq!(scheduler.current(&scope).unwrap().confirmed_at, retry_at);
    assert_eq!(
        scheduler
            .current(&scope)
            .unwrap()
            .validator
            .as_ref()
            .map(CacheValidator::as_str),
        Some("b")
    );
    let next_due = retry_at + interval;
    assert_eq!(scheduler.due_at(&scope), Some(next_due));

    advance_to(&mut clock, next_due);
    source.push(Ok(modified(&scope, "b", Some("c"))));
    let _ = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    assert_eq!(
        source.validators,
        vec![
            None,
            Some("a".into()),
            Some("a".into()),
            Some("a".into()),
            Some("b".into()),
        ]
    );
    assert_eq!(source.calls, 5);
}

#[test]
fn virtual_clock_applies_deterministic_jitter_around_the_interval() {
    let interval = Duration::from_secs(1000);
    let jitter = Duration::from_secs(100);
    let policy = RefreshPolicy {
        interval,
        max_jitter: jitter,
        initial_backoff: Duration::from_secs(5),
        max_backoff: Duration::from_secs(20),
        multiplier: 2,
    };
    let scheduler = scheduler(policy);
    let scope = catalog_scope("openrouter", "0000000000c5", "workspace-jitter");
    let mut clock = VirtualClock::default();
    let mut source = Script {
        calls: 0,
        validators: Vec::new(),
        triggers: Vec::new(),
        steps: VecDeque::new(),
    };

    source.push(Ok(modified(&scope, "a", None)));
    let _ = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    let due = scheduler.due_at(&scope).unwrap();
    assert_eq!(scheduler.due_at(&scope), Some(due));
    assert!(due >= interval - jitter && due <= interval + jitter);

    advance_to(&mut clock, due - Duration::from_nanos(1));
    let early = scheduler
        .refresh(
            &scope,
            RefreshTrigger::Ttl,
            clock.elapsed(),
            &mut refuse_fetch,
        )
        .unwrap();
    assert_eq!(early, RefreshReport::Waiting { due_at: due });
    assert_eq!(source.calls, 1);

    advance_to(&mut clock, due);
    source.push(Ok(modified(&scope, "b", None)));
    let _ = scheduler
        .refresh(&scope, RefreshTrigger::Ttl, clock.elapsed(), &mut source)
        .unwrap();
    let next = scheduler.due_at(&scope).unwrap();
    assert!(next >= due + interval - jitter && next <= due + interval + jitter);
    assert_eq!(source.calls, 2);

    let other = catalog_scope("openrouter", "0000000000c5", "workspace-other");
    source.push(Ok(modified(&other, "c", None)));
    let _ = scheduler
        .refresh(
            &other,
            RefreshTrigger::Startup,
            clock.elapsed(),
            &mut source,
        )
        .unwrap();
    let other_due = scheduler.due_at(&other).unwrap();
    assert!(other_due >= clock.elapsed() + interval - jitter);
    assert!(other_due <= clock.elapsed() + interval + jitter);
}

#[test]
fn concurrent_admits_at_one_virtual_instant_fetch_once() {
    let scheduler = scheduler(RefreshPolicy {
        max_jitter: Duration::ZERO,
        ..RefreshPolicy::default()
    });
    let scope = catalog_scope("openrouter", "0000000000c6", "");
    let clock = VirtualClock::default();
    let now = clock.elapsed();
    let barrier = Barrier::new(2);

    let (first, second) = thread::scope(|group| {
        let left = group.spawn(|| {
            barrier.wait();
            scheduler
                .admit(&scope, RefreshTrigger::OnDemand, now)
                .unwrap()
        });
        let right = group.spawn(|| {
            barrier.wait();
            scheduler.admit(&scope, RefreshTrigger::Ttl, now).unwrap()
        });
        (left.join().unwrap(), right.join().unwrap())
    });

    let mut grants = 0;
    for admission in [first, second] {
        match admission {
            Admission::Granted(permit) => {
                grants += 1;
                let effect = permit
                    .settle(clock.elapsed(), Ok(modified(&scope, "once", None)))
                    .unwrap();
                assert_eq!(effect, FetchEffect::Stored { previous: None });
            }
            Admission::Joined { .. } => {}
            other => panic!("unexpected admission: {other:?}"),
        }
    }
    assert_eq!(grants, 1);
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "once")
    );
}

#[test]
fn dropping_a_permit_releases_the_lane_without_backoff() {
    let scheduler = scheduler(policy_at(
        Duration::from_secs(60),
        Duration::from_secs(5),
        Duration::from_secs(20),
    ));
    let scope = catalog_scope("codex", "0000000000c7", "");
    let Admission::Granted(permit) = scheduler
        .admit(&scope, RefreshTrigger::Startup, Duration::ZERO)
        .unwrap()
    else {
        panic!("startup should grant the first read");
    };
    drop(permit);
    assert!(!scheduler.is_backing_off(&scope));
    assert!(scheduler.current(&scope).is_none());

    let Admission::Granted(permit) = scheduler
        .admit(&scope, RefreshTrigger::Startup, Duration::ZERO)
        .unwrap()
    else {
        panic!("an abandoned read should leave the lane free");
    };
    let _ = permit
        .settle(Duration::ZERO, Ok(modified(&scope, "a", None)))
        .unwrap();
    assert_eq!(scheduler.due_at(&scope), Some(Duration::from_secs(60)));
}

#[test]
fn permanent_failure_waits_for_on_demand() {
    let scheduler = scheduler(RefreshPolicy {
        max_jitter: Duration::ZERO,
        ..RefreshPolicy::default()
    });
    let scope = catalog_scope("antigravity", "0000000000c8", "");
    let Admission::Granted(permit) = scheduler
        .admit(&scope, RefreshTrigger::Startup, Duration::ZERO)
        .unwrap()
    else {
        panic!("startup should grant");
    };
    assert_eq!(
        permit
            .settle(Duration::ZERO, Err(FetchFault::Permanent))
            .unwrap(),
        FetchEffect::Permanent
    );
    assert!(scheduler.due_at(&scope).is_none());
    assert_eq!(
        scheduler
            .refresh(
                &scope,
                RefreshTrigger::Ttl,
                Duration::ZERO,
                &mut refuse_fetch
            )
            .unwrap(),
        RefreshReport::Parked
    );
    assert_eq!(
        scheduler
            .refresh(
                &scope,
                RefreshTrigger::Startup,
                Duration::from_secs(1),
                &mut refuse_fetch
            )
            .unwrap(),
        RefreshReport::Parked
    );

    let Admission::Granted(permit) = scheduler
        .admit(&scope, RefreshTrigger::OnDemand, Duration::from_secs(1))
        .unwrap()
    else {
        panic!("on-demand should retry a permanent failure");
    };
    let _ = permit
        .settle(Duration::from_secs(1), Ok(modified(&scope, "a", None)))
        .unwrap();
    assert!(!scheduler.is_backing_off(&scope));
    assert_eq!(
        scheduler.due_at(&scope),
        Some(Duration::from_secs(1) + RefreshPolicy::DEFAULT_INTERVAL)
    );
}

#[test]
fn invalid_body_does_not_replace_the_held_catalog() {
    let interval = Duration::from_secs(60);
    let scheduler = scheduler(policy_at(
        interval,
        Duration::from_secs(5),
        Duration::from_secs(20),
    ));
    let scope = catalog_scope("openrouter", "0000000000cb", "");
    let mut source = Script {
        calls: 0,
        validators: Vec::new(),
        triggers: Vec::new(),
        steps: VecDeque::new(),
    };
    source.push(Ok(modified(&scope, "a", Some("v1"))));
    let started = scheduler
        .refresh(&scope, RefreshTrigger::Startup, Duration::ZERO, &mut source)
        .unwrap();
    assert_eq!(
        started,
        RefreshReport::Fetched(FetchEffect::Stored { previous: None })
    );
    assert_eq!(scheduler.due_at(&scope), Some(interval));

    let mut duplicate = snapshot(&scope, "a");
    duplicate
        .models
        .push(snapshot(&scope, "a").models.pop().unwrap());
    duplicate.models[1].display_name = Some("alias".into());
    let mut foreign = snapshot(&scope, "b");
    foreign.models[0].route.provider_id = ProviderId("other".into());
    let mut empty = snapshot(&scope, "c");
    empty.models[0].route.model_id = ModelId(String::new());
    let rejected = [
        (
            duplicate,
            SchedulerError::DuplicateModel { model: "a".into() },
        ),
        (foreign, SchedulerError::MismatchedRoute),
        (empty, SchedulerError::InvalidModel),
    ];
    for (invalid, expected) in rejected {
        let mut once = Some(invalid);
        let error = scheduler
            .refresh(
                &scope,
                RefreshTrigger::OnDemand,
                Duration::from_secs(1),
                &mut move |_: &FetchRequest| {
                    Ok(FetchBody::Modified {
                        snapshot: once.take().expect("one catalog read"),
                        validator: None,
                    })
                },
            )
            .unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(
            scheduler.current(&scope).unwrap().snapshot,
            snapshot(&scope, "a")
        );
        assert_eq!(scheduler.due_at(&scope), Some(interval));
        assert!(!scheduler.is_backing_off(&scope));
    }

    source.push(Ok(modified(&scope, "b", Some("v2"))));
    let stored = scheduler
        .refresh(
            &scope,
            RefreshTrigger::OnDemand,
            Duration::from_secs(2),
            &mut source,
        )
        .unwrap();
    assert_eq!(
        stored,
        RefreshReport::Fetched(FetchEffect::Stored {
            previous: Some(snapshot(&scope, "a")),
        })
    );
    assert_eq!(
        scheduler.current(&scope).unwrap().snapshot,
        snapshot(&scope, "b")
    );
    assert_eq!(
        source.validators.last().map(Option::as_deref),
        Some(Some("v1"))
    );
}

#[test]
fn rejects_a_conditional_response_before_any_body_and_a_mismatched_snapshot() {
    let scheduler = scheduler(policy_at(
        Duration::from_secs(30),
        Duration::from_secs(2),
        Duration::from_secs(8),
    ));
    let scope = catalog_scope("openrouter", "0000000000c9", "");
    let Admission::Granted(permit) = scheduler
        .admit(&scope, RefreshTrigger::Startup, Duration::ZERO)
        .unwrap()
    else {
        panic!("startup should grant");
    };
    assert_eq!(
        permit
            .settle(
                Duration::ZERO,
                Ok(FetchBody::NotModified { validator: None })
            )
            .unwrap_err(),
        SchedulerError::NotModifiedWithoutBody
    );
    assert!(scheduler.current(&scope).is_none());

    let Admission::Granted(permit) = scheduler
        .admit(&scope, RefreshTrigger::Startup, Duration::ZERO)
        .unwrap()
    else {
        panic!("the rejected conditional read should not stick in flight");
    };
    let mut wrong = snapshot(&scope, "a");
    wrong.provider_id = ProviderId("other".into());
    assert_eq!(
        permit
            .settle(
                Duration::ZERO,
                Ok(FetchBody::Modified {
                    snapshot: wrong,
                    validator: None,
                })
            )
            .unwrap_err(),
        SchedulerError::MismatchedSnapshot
    );
    assert!(scheduler.current(&scope).is_none());
    assert!(!scheduler.is_backing_off(&scope));
}

#[test]
fn rejects_invalid_scope_and_validator() {
    let scheduler = scheduler(RefreshPolicy::default());
    let account_id = account("0000000000ca");
    let empty_provider = CatalogScope {
        provider_id: ProviderId(String::new()),
        account_id,
        partition: String::new(),
    };
    assert_eq!(
        scheduler
            .admit(&empty_provider, RefreshTrigger::Startup, Duration::ZERO)
            .unwrap_err(),
        SchedulerError::InvalidScope { field: "provider" }
    );
    let control_partition = CatalogScope {
        provider_id: ProviderId("openrouter".into()),
        account_id,
        partition: "\n".into(),
    };
    assert_eq!(
        scheduler
            .admit(&control_partition, RefreshTrigger::Ttl, Duration::ZERO)
            .unwrap_err(),
        SchedulerError::InvalidScope { field: "partition" }
    );
    assert!(scheduler.current(&empty_provider).is_none());
    assert_eq!(
        CacheValidator::new("").unwrap_err(),
        SchedulerError::InvalidValidator
    );
    assert_eq!(
        CacheValidator::new("tag\u{0007}").unwrap_err(),
        SchedulerError::InvalidValidator
    );
    assert_eq!(validator("W/\"catalog\"").as_str(), "W/\"catalog\"");
}
