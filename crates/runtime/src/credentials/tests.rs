use std::{
    cell::Cell,
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};

use arma_domain::{
    AdapterKind, AttemptId, CorrelationId, EventId, EventPayload, EventSequence, EventStreamId,
    EvidenceSource, IdempotencyKey, LeaseId, ProjectId, Provenance, ProviderId, RootTaskId,
    RunEvent, SchemaVersion, UtcTimestamp,
};
use arma_store::StateDirs;

use super::*;
use crate::permissions::Grants;

struct TestStore {
    secret: Secret,
    loads: Cell<u32>,
}

impl CredentialStore for TestStore {
    fn load(&self, _: CredentialReference) -> Result<Secret, CredentialError> {
        self.loads.set(self.loads.get() + 1);
        Ok(Secret::from_value(self.secret.expose().into()).unwrap())
    }
}

fn synthetic_secret() -> Secret {
    Secret::from_value(format!("test-{}", uuid::Uuid::new_v4())).unwrap()
}

#[test]
fn only_the_granted_consumer_receives_the_credential_and_its_output_is_discarded() {
    let fixture = tempfile::tempdir().unwrap();
    let cwd = fixture.path().canonicalize().unwrap();
    let reference = CredentialReference {
        account_id: ProviderAccountId::generate(),
        id: CredentialRefId::generate(),
    };
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let account = ProviderAccount {
        id: reference.account_id,
        provider_id: ProviderId("fixture".into()),
        adapter_kind: AdapterKind::NativeAgent,
        credential_ref: Some(reference.id),
    };
    let store = TestStore {
        secret: synthetic_secret(),
        loads: Cell::new(0),
    };
    let script = r#"
test "${#FIXTURE_TOKEN}" -eq "$1" || exit 9
printf '%s' "$FIXTURE_TOKEN"
printf '%s' "$FIXTURE_TOKEN" >&2
"#;
    let command = || permissions::Command {
        executable: std::path::Path::new("/bin/sh").canonicalize().unwrap(),
        working_dir: cwd.clone(),
        args: vec![
            "-c".into(),
            script.into(),
            "fixture".into(),
            store.secret.expose().len().to_string(),
        ],
    };
    let consumer = command();
    let grant = CredentialGrant {
        reference,
        subject,
        consumer: &consumer,
        variable: "FIXTURE_TOKEN",
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![command()],
            ..Default::default()
        },
    )
    .unwrap();
    let limits = Limits {
        timeout: Duration::from_secs(4),
        stdout_bytes: 512,
        stderr_bytes: 512,
    };
    let cancel = Cancellation::default();
    assert!(matches!(
        grant.run(
            &store,
            &ProviderAccount {
                id: ProviderAccountId::generate(),
                ..account.clone()
            },
            &policy,
            subject,
            limits,
            &cancel
        ),
        Err(CredentialError::Scope)
    ));
    let stale = Subject {
        lease_id: LeaseId::generate(),
        ..subject
    };
    assert!(matches!(
        grant.run(&store, &account, &policy, stale, limits, &cancel),
        Err(CredentialError::Scope)
    ));
    let invalid = CredentialGrant {
        variable: "LD_INJECTION_TOKEN",
        ..grant
    };
    assert!(matches!(
        invalid.run(&store, &account, &policy, subject, limits, &cancel),
        Err(CredentialError::InvalidVariable)
    ));
    assert_eq!(store.loads.get(), 0);
    let proof = grant
        .run(&store, &account, &policy, subject, limits, &cancel)
        .unwrap();
    assert_eq!(proof.exit.unwrap().code, Some(0));
    assert_eq!(store.loads.get(), 1);
    let mut unrelated = Command::new("/bin/sh");
    unrelated.args(["-c", r#"test -z "${FIXTURE_TOKEN+x}""#]);
    let proof = subprocess::supervise(unrelated, &cwd, limits, &cancel).unwrap();
    assert_eq!(proof.exit.unwrap().code, Some(0));
    assert!(proof.stdout.content().is_empty());
    assert!(proof.stderr.content().is_empty());
}

#[test]
fn journal_records_references_and_derived_outputs_use_redacted_bytes() {
    let secret = synthetic_secret();
    let raw = format!("started with {}\nfinished", secret.expose());
    let redacted = redact(raw.as_bytes(), &[&secret]);
    assert_eq!(redacted, b"started with [redacted]\nfinished");
    let prompt = String::from_utf8(redacted.clone()).unwrap();
    let cli_log = format!("diagnostic: {prompt}, configuration: {secret:?}");
    assert!(!prompt.contains(secret.expose()));
    assert!(!cli_log.contains(secret.expose()));

    let fixture = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(fixture.path().canonicalize().unwrap().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let at = UtcTimestamp::from_unix_millis(0);
    let artifact = store
        .put_artifact(
            redacted.as_slice(),
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "fixture diagnostic".into(),
                observed_at: at,
            },
        )
        .unwrap();
    assert_eq!(store.read_artifact(&artifact).unwrap(), redacted);

    let reference = CredentialReference {
        account_id: ProviderAccountId::generate(),
        id: CredentialRefId::generate(),
    };
    let journal = RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::Project(ProjectId::generate()),
        sequence: EventSequence::new(NonZeroU64::MIN),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload: EventPayload::AccountRecorded(ProviderAccount {
            id: reference.account_id,
            provider_id: ProviderId("fixture".into()),
            adapter_kind: AdapterKind::NativeAgent,
            credential_ref: Some(reference.id),
        }),
    };
    store.append_event(&journal).unwrap();
    let records = serde_json::to_string(&store.replay_events().unwrap()).unwrap();
    assert!(records.contains(&reference.id.to_string()));
    assert!(!records.contains(secret.expose()));
    assert!(
        !serde_json::to_string(&reference)
            .unwrap()
            .contains(secret.expose())
    );
}

#[test]
fn redactor_removes_overlapping_values_and_suppresses_marker_collisions() {
    let a = Secret::from_value("abc".into()).unwrap();
    let b = Secret::from_value("bcd".into()).unwrap();
    assert_eq!(redact(b"abcd!", &[&a, &b]), b"[redacted]!");
    let marker = Secret::from_value("redacted".into()).unwrap();
    assert!(redact(b"contains redacted", &[&marker]).is_empty());
}
