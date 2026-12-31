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
        match registry.invoke(request(malformed_id, invalid), context) {
            Err(ToolError::InvalidArguments(detail)) => {
                assert!(
                    detail.contains("missing field")
                        || detail.contains("invalid type")
                        || detail.contains("invalid value")
                        || detail.contains("unknown field")
                        || detail.contains("duplicate field")
                        || detail.contains("trailing"),
                    "structured serde detail expected, got: {detail}"
                );
            }
            other => panic!("expected InvalidArguments, got {:?}", other.err()),
        }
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

#[test]
fn call_tracker_is_bounded_and_evicts_the_oldest() {
    let (registry, _effects, policy, subject) = setup();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let cap = arma_runtime::tools::MAX_TRACKED_CALL_IDS;
    let first = ToolCallId::generate();
    // Fill the retained window with distinct ids.
    for index in 0..cap {
        let id = if index == 0 {
            first
        } else {
            ToolCallId::generate()
        };
        registry
            .invoke(request(id, br#"{"amount":1}"#), context)
            .unwrap();
    }
    // The first id is still retained: duplicates are rejected.
    assert!(matches!(
        registry.invoke(request(first, br#"{"amount":1}"#), context),
        Err(ToolError::DuplicateCall)
    ));
    // A new id evicts the oldest (the first id).
    let newest = ToolCallId::generate();
    registry
        .invoke(request(newest, br#"{"amount":1}"#), context)
        .unwrap();
    // The evicted oldest id can be reused.
    registry
        .invoke(request(first, br#"{"amount":1}"#), context)
        .unwrap();
}

#[test]
fn invalid_arguments_diagnostic_never_echoes_secret_values() {
    let (registry, effects, policy, subject) = setup();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    // A secret-like string placed in a numeric field makes serde echo the
    // offending string value in its raw Display.
    let secret = "sk-live-9f8e7d6c5b4a_SECRETVALUE_0123456789";
    let arguments = format!(r#"{{"amount":"{secret}"}}"#);
    let error = match registry.invoke(
        request(ToolCallId::generate(), arguments.as_bytes()),
        context,
    ) {
        Err(error) => error,
        Ok(_) => panic!("a secret-typed numeric field must be rejected"),
    };
    let detail = match &error {
        ToolError::InvalidArguments(detail) => detail.clone(),
        other => panic!("expected InvalidArguments, got {other:?}"),
    };
    // Neither the structured detail nor the public Display/Debug may leak.
    assert!(!detail.contains(secret), "detail leaked secret: {detail}");
    assert!(
        !error.to_string().contains(secret),
        "Display leaked secret: {}",
        error
    );
    assert!(
        !format!("{error:?}").contains(secret),
        "Debug leaked secret"
    );
    // The diagnostic must still be actionable: field + location + category.
    assert!(detail.contains("amount"), "field not named: {detail}");
    assert!(detail.contains("line 1"), "location missing: {detail}");
    assert!(
        detail.contains("invalid type"),
        "category missing: {detail}"
    );
    assert!(detail.len() <= 220, "detail not bounded: {}", detail.len());
    // Decode failure happens before any handler effect.
    assert_eq!(effects.load(Ordering::Relaxed), 0);

    // A secret used as an unknown field NAME must also be dropped.
    let arguments = format!(r#"{{"amount":1,"{secret}":true}}"#);
    let error = match registry.invoke(
        request(ToolCallId::generate(), arguments.as_bytes()),
        context,
    ) {
        Err(error) => error,
        Ok(_) => panic!("unknown field must be rejected"),
    };
    let detail = match error {
        ToolError::InvalidArguments(detail) => detail,
        other => panic!("expected InvalidArguments, got {other:?}"),
    };
    assert!(
        !detail.contains(secret),
        "unknown-field name leaked: {detail}"
    );
    assert!(detail.contains("unknown field"));
    assert_eq!(effects.load(Ordering::Relaxed), 0);

    // Dotted JWT secret as an unknown key must never partially leak via rfind('.').
    let jwt = "eyJhbGciOiJIUzI1NiJ9.JWT_SECRET_PAYLOAD_ABC.SIGNATURE_XYZ";
    let jwt_args = format!(r#"{{"amount":1,"{jwt}":true}}"#);
    match registry.invoke(
        request(ToolCallId::generate(), jwt_args.as_bytes()),
        context,
    ) {
        Err(ToolError::InvalidArguments(detail)) => {
            assert!(!detail.contains("eyJhbGci"), "JWT header leaked: {detail}");
            assert!(
                !detail.contains("JWT_SECRET_PAYLOAD"),
                "JWT payload leaked: {detail}"
            );
            assert!(
                !detail.contains("SIGNATURE_XYZ"),
                "JWT sig leaked: {detail}"
            );
        }
        other => panic!("expected InvalidArguments, got {:?}", other.err()),
    }

    // Raw invalid UTF-8 continuation byte must not underflow/panic.
    match registry.invoke(request(ToolCallId::generate(), b"\x80"), context) {
        Err(ToolError::InvalidArguments(detail)) => {
            assert!(!detail.is_empty());
        }
        other => panic!("expected InvalidArguments, got {:?}", other.err()),
    }
}
