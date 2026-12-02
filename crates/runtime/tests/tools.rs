use std::{
    num::{NonZeroU8, NonZeroU32},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use arma_domain::{
    AttemptId, LeaseId, ProjectId, RootTaskId, SchemaVersion, Sha256Digest, ToolCallId,
};
use arma_runtime::{
    permissions::{Grants, PermissionPolicy, Subject, Tool},
    tools::{ToolContext, ToolError, ToolFailure, ToolHandler, ToolRegistry, ToolRequest},
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    amount: NonZeroU8,
}

#[derive(Serialize)]
struct Response {
    total: usize,
}

struct Counter(Arc<AtomicUsize>);

impl ToolHandler for Counter {
    type Request = Request;
    type Response = Response;

    fn invoke(&self, request: Request, _context: ToolContext<'_>) -> Result<Response, ToolFailure> {
        let amount = usize::from(request.amount.get());
        Ok(Response {
            total: self.0.fetch_add(amount, Ordering::Relaxed) + amount,
        })
    }
}

fn identity() -> Tool {
    Tool {
        name: "count".into(),
        source: "builtin".into(),
        digest: Sha256Digest([1; 32]),
    }
}

fn setup() -> (ToolRegistry, Arc<AtomicUsize>, PermissionPolicy, Subject) {
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            tool: vec![identity()],
            ..Grants::default()
        },
    )
    .unwrap();
    let effects = Arc::new(AtomicUsize::new(0));
    let mut registry = ToolRegistry::default();
    registry
        .register(identity(), SchemaVersion::V1, Counter(effects.clone()))
        .unwrap();
    (registry, effects, policy, subject)
}

fn request(id: ToolCallId, arguments: &[u8]) -> ToolRequest<'_> {
    ToolRequest {
        id,
        name: "count",
        schema_version: SchemaVersion::V1,
        arguments,
    }
}

#[test]
fn rejects_unknown_unauthorized_unregistered_versions_and_invalid_arguments_before_effects() {
    let (mut registry, effects, policy, subject) = setup();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let valid = br#"{"amount":2}"#;
    let id = ToolCallId::generate();
    assert!(matches!(
        registry.register(identity(), SchemaVersion::V1, Counter(effects.clone())),
        Err(ToolError::DuplicateTool)
    ));
    assert!(matches!(
        registry.invoke(
            ToolRequest {
                name: "other",
                ..request(id, valid)
            },
            context
        ),
        Err(ToolError::UnknownTool)
    ));
    let denied = PermissionPolicy::new(NonZeroU32::MIN, subject, Grants::default()).unwrap();
    assert!(matches!(
        registry.invoke(
            request(id, valid),
            ToolContext {
                policy: &denied,
                subject
            }
        ),
        Err(ToolError::Denied(_))
    ));
    assert!(matches!(
        registry.invoke(
            ToolRequest {
                schema_version: SchemaVersion::new(2.try_into().unwrap()),
                ..request(id, valid)
            },
            context
        ),
        Err(ToolError::UnsupportedVersion)
    ));
    for invalid in [
        br#"{}"#.as_slice(),
        br#"{"amount":"2"}"#,
        br#"{"amount":0}"#,
        br#"{"amount":2,"extra":true}"#,
        br#"{"amount":2,"amount":3}"#,
        br#"{"amount":2}{}"#,
    ] {
        let malformed_id = ToolCallId::generate();
        assert!(matches!(
            registry.invoke(request(malformed_id, invalid), context),
            Err(ToolError::InvalidArguments)
        ));
        assert!(matches!(
            registry.invoke(request(malformed_id, valid), context),
            Err(ToolError::DuplicateCall)
        ));
    }
    assert_eq!(effects.load(Ordering::Relaxed), 0);

    let response = registry.invoke(request(id, valid), context).unwrap();
    assert_eq!(response.id(), id);
    assert_eq!(response.result(), &serde_json::json!({"total": 2}));
    let wire = serde_json::to_value(response).unwrap();
    assert_eq!(wire["schema_version"], 1);
    assert_eq!(wire["id"], id.to_string());
    assert!(matches!(
        registry.invoke(request(id, br#"{"amount":9}"#), context),
        Err(ToolError::DuplicateCall)
    ));
    assert_eq!(effects.load(Ordering::Relaxed), 2);
}

#[test]
fn concurrent_duplicate_is_admitted_only_once() {
    let (registry, effects, policy, subject) = setup();
    let first_call = ToolCallId::generate();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let invoke = || {
            barrier.wait();
            registry.invoke(request(first_call, br#"{"amount":1}"#), context)
        };
        let first = scope.spawn(invoke);
        let second = scope.spawn(invoke);
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(ToolError::DuplicateCall)))
                .count(),
            1
        );
    });
    assert_eq!(effects.load(Ordering::Relaxed), 1);
}
