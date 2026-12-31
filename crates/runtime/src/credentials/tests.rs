use std::{
    cell::Cell,
    num::{NonZeroU32, NonZeroU64},
    os::unix::fs::PermissionsExt,
    time::Duration,
};

use arma_domain::{
    AdapterKind, AttemptId, ConfigError, CorrelationId, EventId, EventPayload, EventSequence,
    EventStreamId, EvidenceSource, IdempotencyKey, LeaseId, ProjectId, Provenance, ProviderId,
    RootTaskId, RunEvent, SchemaVersion, UtcTimestamp,
};
use arma_store::StateDirs;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};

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
fn redactor_removes_overlapping_values_and_preserves_context_on_marker_collisions() {
    assert!(matches!(
        Secret::from_value(String::new()),
        Err(ConfigError::UnavailableCredential)
    ));
    for short in ["a", "abc", "1234567", "bad\0nul89"] {
        assert!(
            matches!(
                Secret::from_value(short.into()),
                Err(ConfigError::InvalidSecret)
            ),
            "expected short/NUL secret rejection for {short:?}"
        );
    }

    let a = Secret::from_value("alpha-overlap".into()).unwrap();
    let b = Secret::from_value("overlap-omega".into()).unwrap();
    assert_eq!(redact(b"alpha-overlap-omega!", &[&a, &b]), b"[redacted]!");

    // Marker collision: secret literally equal to "redacted" or "[redacted]" MUST NOT
    // wipe surrounding diagnostic context to empty, and MUST NOT leave the secret in output!
    let marker_lower = Secret::from_value("redacted".into()).unwrap();
    let out = redact(b"contains redacted context", &[&marker_lower]);
    assert_eq!(out, b"contains [REDACTED] context");
    assert!(!String::from_utf8_lossy(&out).contains("redacted"));

    let marker_upper = Secret::from_value("[REDACTED]".into()).unwrap();
    let both = redact(
        b"head redacted middle [REDACTED] tail",
        &[&marker_lower, &marker_upper],
    );
    let both_str = String::from_utf8(both).unwrap();
    assert!(both_str.starts_with("head "));
    assert!(both_str.contains(" middle "));
    assert!(both_str.ends_with(" tail"));
    assert!(!both_str.contains("redacted"));
    assert!(!both_str.contains("[REDACTED]"));

    // Multi-pass boundary splice: pass 1 turns `foo` + `11111111` + `bar` into
    // `foo[redacted]bar`, which matches `splice_secret`; pass 2 scrubs it while
    // preserving `keep: ` and ` :end`!
    let inner = Secret::from_value("11111111".into()).unwrap();
    let splice_secret = Secret::from_value("foo[redacted]bar".into()).unwrap();
    let spliced = redact(b"keep: foo11111111bar :end", &[&inner, &splice_secret]);
    assert_eq!(spliced, b"keep: [redacted] :end");
}

#[test]
fn redactor_scrubs_url_encoded_base64_and_json_escaped_secret_representations() {
    let special = Secret::from_value("sk-live/a+b=c \"q\"\\line\n\tend?>~".into()).unwrap();
    let raw = special.expose();

    // 1. URL percent-encoding (uppercase, lowercase, partial, form-encoded `+`, and over-encoded ASCII)
    let url_upper =
        "https://example.test/cb?api_key=sk-live%2Fa%2Bb%3Dc%20%22q%22%5Cline%0A%09end%3F%3E~&ok=1";
    let url_lower_form =
        "https://example.test/cb?api_key=sk-live%2fa%2bb%3dc+%22q%22%5cline%0a%09end%3f%3e~&ok=1";
    let over_encoded: String = raw
        .bytes()
        .map(|b| format!("%{b:02x}"))
        .collect::<Vec<_>>()
        .join("");

    for (sample, expected_prefix, expected_suffix) in [
        (
            url_upper.to_owned(),
            "https://example.test/cb?api_key=[redacted]",
            "&ok=1",
        ),
        (
            url_lower_form.to_owned(),
            "https://example.test/cb?api_key=[redacted]",
            "&ok=1",
        ),
        (
            format!("trace={over_encoded};done"),
            "trace=[redacted]",
            ";done",
        ),
    ] {
        let out = String::from_utf8(redact(sample.as_bytes(), &[&special])).unwrap();
        assert!(out.starts_with(expected_prefix), "unexpected output: {out}");
        assert!(out.ends_with(expected_suffix), "unexpected output: {out}");
        assert!(!out.contains("sk-live"), "leaked secret stem in: {out}");
    }

    // 2. Standard Base64, URL-safe Base64 (padded & unpadded), URL-encoded Base64, and HTTP Basic Auth
    let b64_secret = Secret::from_value("tok_?\u{00ff}_secret_val_99".into()).unwrap();
    let std_pad = STANDARD.encode(b64_secret.expose().as_bytes());
    let std_nopad = STANDARD_NO_PAD.encode(b64_secret.expose().as_bytes());
    let url_pad = URL_SAFE.encode(b64_secret.expose().as_bytes());
    let url_nopad = URL_SAFE_NO_PAD.encode(b64_secret.expose().as_bytes());
    let url_encoded_b64 = std_pad
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let basic_header = STANDARD.encode(format!("admin:{}", b64_secret.expose()).as_bytes());
    let query_basic = URL_SAFE.encode(format!("svc:{}", b64_secret.expose()).as_bytes());

    let composite = format!(
        "p1={std_pad} p2={std_nopad} p3={url_pad} p4={url_nopad} p5={url_encoded_b64} \
         Authorization: Basic {basic_header} query_auth={query_basic} ok=true"
    );
    let scrubbed = String::from_utf8(redact(composite.as_bytes(), &[&b64_secret])).unwrap();
    for forbidden in [
        std_pad.as_str(),
        std_nopad.as_str(),
        url_pad.as_str(),
        url_nopad.as_str(),
        url_encoded_b64.as_str(),
        basic_header.as_str(),
        query_basic.as_str(),
    ] {
        assert!(
            !scrubbed.contains(forbidden),
            "failed to redact Base64 variant {forbidden} in: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("Authorization: Basic [redacted]"));
    assert!(scrubbed.contains("query_auth=[redacted]"));
    assert!(scrubbed.ends_with("ok=true"));

    // 3. JSON-escaped (single, double, forward-slash `\/`, and `\uXXXX` Unicode escapes)
    let json_single = serde_json::to_string(raw).unwrap();
    let json_double = serde_json::to_string(&json_single).unwrap();
    let slash_escaped = json_single.replace('/', "\\/");
    let unicode_escaped: String = raw
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();

    for payload in [
        format!(r#"{{"err":{json_single},"code":401}}"#),
        format!(r#"{{"nested":{json_double},"code":401}}"#),
        format!(r#"{{"slash":{slash_escaped},"code":401}}"#),
        format!(r#"{{"uni":"{unicode_escaped}","code":401}}"#),
    ] {
        let out = String::from_utf8(redact(payload.as_bytes(), &[&special])).unwrap();
        assert!(
            !out.contains("sk-live"),
            "leaked JSON-escaped secret: {out}"
        );
        assert!(
            !out.contains("\\u0073\\u006b"),
            "leaked \\uXXXX secret: {out}"
        );
        assert!(out.contains(r#""code":401"#), "lost JSON context: {out}");
    }
}

#[test]
fn encrypted_file_keystore_roundtrips_and_fails_closed_on_tamper_aad_swap_or_insecure_perms() {
    let temp = tempfile::tempdir().unwrap();
    let ks_dir = temp.path().canonicalize().unwrap().join("keystore");
    let store = EncryptedFileKeystore::open(&ks_dir).unwrap();

    let dir_mode = fs::symlink_metadata(&ks_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let key_mode = fs::symlink_metadata(ks_dir.join(".master.key"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(key_mode, 0o600);

    let ref_a = CredentialReference {
        account_id: ProviderAccountId::generate(),
        id: CredentialRefId::generate(),
    };
    let ref_b = CredentialReference {
        account_id: ProviderAccountId::generate(),
        id: CredentialRefId::generate(),
    };
    let secret_a = Secret::from_value("ks-alpha-secret-value-987654".into()).unwrap();
    let secret_b = Secret::from_value("ks-bravo-secret-value-123456".into()).unwrap();

    assert!(matches!(
        store.load(ref_a),
        Err(CredentialError::Keystore(KeystoreFailure::NotFound))
    ));

    store.store(ref_a, &secret_a).unwrap();
    assert_eq!(store.load(ref_a).unwrap().expose(), secret_a.expose());

    // Find the single `.enc` file on disk and verify 0o600 mode + zero plaintext/base64 leakage.
    let enc_files: Vec<_> = fs::read_dir(&ks_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("enc"))
        .collect();
    assert_eq!(enc_files.len(), 1);
    let enc_a = &enc_files[0];
    assert_eq!(
        fs::symlink_metadata(enc_a).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let raw_envelope = fs::read(enc_a).unwrap();
    assert!(
        !raw_envelope
            .windows(secret_a.expose().len())
            .any(|w| w == secret_a.expose().as_bytes())
    );
    let b64_a = STANDARD_NO_PAD.encode(secret_a.expose().as_bytes());
    assert!(
        !raw_envelope
            .windows(b64_a.len())
            .any(|w| w == b64_a.as_bytes())
    );

    // Wrong master key fails closed with IntegrityFailure.
    let wrong_key_store = EncryptedFileKeystore::with_master_key(&ks_dir, [0xA5; 32]).unwrap();
    assert!(matches!(
        wrong_key_store.load(ref_a),
        Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure))
    ));

    // Bit-flip tampering in nonce, ciphertext, and HMAC tag each fail closed.
    let nonce_offset = 10;
    let cipher_offset = 8 + 24 + 4 + 2;
    let tag_offset = raw_envelope.len() - 1;
    for flip_pos in [nonce_offset, cipher_offset, tag_offset] {
        let mut tampered = raw_envelope.clone();
        tampered[flip_pos] ^= 0x01;
        fs::write(enc_a, &tampered).unwrap();
        assert!(
            matches!(
                store.load(ref_a),
                Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure))
            ),
            "expected IntegrityFailure when byte {flip_pos} was flipped"
        );
    }
    fs::write(enc_a, &raw_envelope).unwrap();
    assert_eq!(store.load(ref_a).unwrap().expose(), secret_a.expose());

    // Cross-account AAD swap: copying ref_a's valid ciphertext onto ref_b's path
    // under the SAME master key MUST fail closed because AAD binds account_id/ref_id!
    store.store(ref_b, &secret_b).unwrap();
    let enc_b = fs::read_dir(&ks_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("enc") && p != enc_a)
        .unwrap();
    fs::write(&enc_b, &raw_envelope).unwrap();
    assert!(matches!(
        store.load(ref_b),
        Err(CredentialError::Keystore(KeystoreFailure::IntegrityFailure))
    ));
    store.forget(ref_b).unwrap();

    // Group/world-readable file permissions (0o644) fail closed with InsecurePermissions.
    fs::set_permissions(enc_a, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        store.load(ref_a),
        Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions { .. }
        ))
    ));
    fs::set_permissions(enc_a, fs::Permissions::from_mode(0o600)).unwrap();

    // Group/world-accessible keystore directory permissions (0o755) fail closed.
    fs::set_permissions(&ks_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        store.load(ref_a),
        Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions { .. }
        ))
    ));
    fs::set_permissions(&ks_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Symlink replacement fails closed with InsecurePermissions.
    let outside = temp.path().join("outside.enc");
    fs::write(&outside, &raw_envelope).unwrap();
    fs::remove_file(enc_a).unwrap();
    std::os::unix::fs::symlink(&outside, enc_a).unwrap();
    assert!(matches!(
        store.load(ref_a),
        Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions { .. }
        ))
    ));
    assert!(matches!(
        store.forget(ref_a),
        Err(CredentialError::Keystore(
            KeystoreFailure::InsecurePermissions { .. }
        ))
    ));
    fs::remove_file(enc_a).unwrap();
    fs::write(enc_a, &raw_envelope).unwrap();
    fs::set_permissions(enc_a, fs::Permissions::from_mode(0o600)).unwrap();

    assert_eq!(store.load(ref_a).unwrap().expose(), secret_a.expose());
    store.forget(ref_a).unwrap();
    assert!(matches!(
        store.load(ref_a),
        Err(CredentialError::Keystore(KeystoreFailure::NotFound))
    ));
}

struct SimulatedHeadlessKeyring {
    failure: KeyringFailure,
}

impl CredentialStore for SimulatedHeadlessKeyring {
    fn load(&self, _: CredentialReference) -> Result<Secret, CredentialError> {
        Err(CredentialError::Keyring(self.failure.clone()))
    }
}

#[test]
fn fallback_store_and_keyring_error_classifier_preserve_concrete_sanitized_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let ks_dir = temp.path().canonicalize().unwrap().join("fallback-ks");
    let fallback = EncryptedFileKeystore::open(&ks_dir).unwrap();

    let present_ref = CredentialReference {
        account_id: ProviderAccountId::generate(),
        id: CredentialRefId::generate(),
    };
    let missing_ref = CredentialReference {
        account_id: ProviderAccountId::generate(),
        id: CredentialRefId::generate(),
    };
    let secret = Secret::from_value("headless-fallback-secret-42".into()).unwrap();
    fallback.store(present_ref, &secret).unwrap();

    let store = FallbackCredentialStore::new(
        SimulatedHeadlessKeyring {
            failure: KeyringFailure::PlatformFailure {
                detail: "keyutils::Unknown(38)".into(),
            },
        },
        fallback,
    );

    // Present in encrypted fallback -> loads seamlessly when OS keyring fails in headless container.
    let present_account = ProviderAccount {
        id: present_ref.account_id,
        provider_id: ProviderId("fixture".into()),
        adapter_kind: AdapterKind::DirectModel,
        credential_ref: Some(present_ref.id),
    };
    let loaded = load_account_credential(&store, &present_account)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.expose(), secret.expose());

    // Missing in both -> load_account_credential preserves the concrete KeyringFailure
    // instead of erasing it into an opaque unit error!
    let missing_account = ProviderAccount {
        id: missing_ref.account_id,
        provider_id: ProviderId("fixture".into()),
        adapter_kind: AdapterKind::DirectModel,
        credential_ref: Some(missing_ref.id),
    };
    let err = load_account_credential(&store, &missing_account).unwrap_err();
    assert!(matches!(
        &err,
        CredentialError::Keyring(KeyringFailure::PlatformFailure { detail })
            if detail == "keyutils::Unknown(38)"
    ));
    assert!(err.to_string().contains("keyutils::Unknown(38)"));

    // Fatal primary corruption (BadEncoding) NEVER silently falls through to stale fallback!
    let fatal_store = FallbackCredentialStore::new(
        SimulatedHeadlessKeyring {
            failure: KeyringFailure::BadEncoding,
        },
        EncryptedFileKeystore::open(&ks_dir).unwrap(),
    );
    assert!(matches!(
        load_account_credential(&fatal_store, &present_account),
        Err(CredentialError::Keyring(KeyringFailure::BadEncoding))
    ));

    // Concrete keyring::Error classification never leaks embedded password bytes or raw attribute values.
    let canary = "super-secret-canary-value-999";
    let bad_enc = classify_keyring_error(keyring::Error::BadEncoding(canary.as_bytes().to_vec()));
    assert_eq!(bad_enc, KeyringFailure::BadEncoding);
    assert!(!bad_enc.to_string().contains(canary));
    assert!(!format!("{bad_enc:?}").contains(canary));

    let invalid_attr =
        classify_keyring_error(keyring::Error::Invalid(canary.into(), canary.into()));
    assert_eq!(
        invalid_attr,
        KeyringFailure::InvalidAttribute {
            attribute: "attribute"
        }
    );
    assert!(!invalid_attr.to_string().contains(canary));

    let too_long = classify_keyring_error(keyring::Error::TooLong(canary.into(), 128));
    assert_eq!(
        too_long,
        KeyringFailure::AttributeTooLong {
            attribute: "attribute",
            max_chars: 128,
        }
    );
    assert!(!too_long.to_string().contains(canary));

    let io_denied = std::io::Error::from_raw_os_error(13);
    let no_access = classify_keyring_error(keyring::Error::NoStorageAccess(Box::new(io_denied)));
    assert!(
        no_access.to_string().contains("os error 13"),
        "expected concrete errno in: {no_access}"
    );
    assert_eq!(
        classify_keyring_error(keyring::Error::NoEntry),
        KeyringFailure::NotFound
    );
}

#[test]
fn redactor_handles_100_backslash_input_without_exponential_backtracking_and_scrubs_escaped_b64() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::time::Instant;

    let slashes_secret = Secret::from_value("\\".repeat(30)).unwrap();
    let slashes_input = "\\".repeat(100);
    let started = Instant::now();
    let out = redact(slashes_input.as_bytes(), &[&slashes_secret]);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(200),
        "redactor took {:?} on repeated backslashes (DoS regression)",
        started.elapsed()
    );
    assert!(
        !out.windows(30)
            .any(|w| w == slashes_secret.expose().as_bytes())
    );

    // JSON-escaped `\/` and URL-encoded Base64 enclosing `user:secret`.
    let raw_secret = Secret::from_value("s3cr3t?val>1".to_string()).unwrap();
    let b64 = STANDARD.encode(format!("user:{}", raw_secret.expose()));
    let json_escaped_b64 = b64.replace('/', "\\/");
    let url_encoded_b64 = b64
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let adjacent_b64 = format!("Basic{b64}");

    for payload in [json_escaped_b64, url_encoded_b64, adjacent_b64] {
        let scrubbed =
            String::from_utf8_lossy(&redact(payload.as_bytes(), &[&raw_secret])).into_owned();
        assert!(
            !scrubbed.contains(&b64) && scrubbed.contains("[redacted]"),
            "encoded Base64 leaked in payload {payload:?} -> {scrubbed:?}"
        );
    }
}
