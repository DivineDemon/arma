use std::{num::NonZeroU32, path::Path};

use arma_domain::{AttemptId, LeaseId, ProjectId, ProviderAccountId, RootTaskId, Sha256Digest};
use arma_runtime::permissions::{
    Command, DataClass, Denial, Effect, Grants, NetworkAccess, NetworkOperation, NetworkProtocol,
    Operation, PermissionPolicy, PolicyError, Publication, PublishOperation, SpendGrant, Subject,
    Tool,
};

fn subject() -> Subject {
    Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    }
}

fn policy(owner: Subject, user: Grants) -> PermissionPolicy {
    PermissionPolicy::new(NonZeroU32::MIN, owner, user).unwrap()
}

fn command() -> Command {
    Command {
        executable: "/opt/tools/cargo".into(),
        working_dir: "/workspace/repo".into(),
        args: vec!["test".into(), "--offline".into()],
    }
}

fn docs_fetch() -> NetworkAccess {
    NetworkAccess {
        protocol: NetworkProtocol::Https,
        host: "docs.example.test".into(),
        port: 443.try_into().unwrap(),
        operation: NetworkOperation::Fetch,
        data: DataClass::Public,
    }
}

fn tool() -> Tool {
    Tool {
        source: "builtin".into(),
        name: "read".into(),
        digest: Sha256Digest([1; 32]),
    }
}

fn publication() -> Publication {
    Publication {
        operation: PublishOperation::Push,
        repository: "forge.example.test/team/repo".into(),
        destination: "refs/heads/topic".into(),
        revision: Sha256Digest([2; 32]),
    }
}

#[test]
fn default_policy_denies_every_operation() {
    let owner = subject();
    let policy = policy(owner, Grants::default());
    let command = command();
    let network = docs_fetch();
    let tool = tool();
    let publication = publication();
    let cases = [
        (
            Effect::Read(Path::new("/workspace/repo/src/lib.rs")),
            Operation::Read,
        ),
        (
            Effect::Write(Path::new("/workspace/repo/src/lib.rs")),
            Operation::Write,
        ),
        (Effect::Execute(&command), Operation::Execute),
        (Effect::Network(&network), Operation::Network),
        (Effect::Tool(&tool), Operation::Tool),
        (
            Effect::Spend {
                account_id: ProviderAccountId::generate(),
                upper_bound_pico_usd: Some(0),
            },
            Operation::Spend,
        ),
        (Effect::Publish(&publication), Operation::Publish),
    ];
    for (request, operation) in cases {
        assert_eq!(
            policy.authorize(owner, &[request]),
            Err(Denial::OutsideGrant(operation))
        );
    }
    assert_eq!(policy.authorize(owner, &[]), Err(Denial::EmptyRequest));
}

#[test]
fn local_grants_are_independent_and_match_path_components() {
    let owner = subject();
    let policy = policy(
        owner,
        Grants {
            read: vec!["/workspace/repo".into()],
            write: vec!["/workspace/repo/tmp".into()],
            ..Grants::default()
        },
    );
    assert_eq!(
        policy.authorize(
            owner,
            &[
                Effect::Read(Path::new("/workspace/repo/src/lib.rs")),
                Effect::Write(Path::new("/workspace/repo/tmp/out")),
            ],
        ),
        Ok(())
    );
    for path in ["/workspace/repo2/lib.rs", "/workspace/secrets/key"] {
        assert_eq!(
            policy.authorize(owner, &[Effect::Read(Path::new(path))]),
            Err(Denial::OutsideGrant(Operation::Read))
        );
    }
    assert_eq!(
        policy.authorize(
            owner,
            &[Effect::Write(Path::new("/workspace/repo/src/lib.rs"))]
        ),
        Err(Denial::OutsideGrant(Operation::Write))
    );
    for path in [
        "tmp/out",
        "/workspace/repo/tmp/../../secrets/key",
        "/workspace/repo/tmp/\0",
    ] {
        assert_eq!(
            policy.authorize(owner, &[Effect::Write(Path::new(path))]),
            Err(Denial::InvalidTarget(Operation::Write))
        );
    }
}

#[test]
fn command_grant_does_not_extend_to_shell_or_modified_invocations() {
    let owner = subject();
    let policy = policy(
        owner,
        Grants {
            execute: vec![command()],
            ..Grants::default()
        },
    );
    assert_eq!(
        policy.authorize(owner, &[Effect::Execute(&command())]),
        Ok(())
    );
    let denied = [
        Command {
            executable: "/bin/sh".into(),
            args: vec!["-c".into(), "cargo test; touch ungranted".into()],
            ..command()
        },
        Command {
            executable: "/workspace/repo/cargo".into(),
            ..command()
        },
        Command {
            working_dir: "/workspace/other".into(),
            ..command()
        },
        Command {
            args: vec!["test".into(), "--offline".into(), "--release".into()],
            ..command()
        },
    ];
    for command in denied {
        assert_eq!(
            policy.authorize(owner, &[Effect::Execute(&command)]),
            Err(Denial::OutsideGrant(Operation::Execute))
        );
    }
}

#[test]
fn network_grant_matches_destination_operation_and_data_class() {
    let owner = subject();
    let policy = policy(
        owner,
        Grants {
            network: vec![docs_fetch()],
            ..Grants::default()
        },
    );
    assert_eq!(
        policy.authorize(owner, &[Effect::Network(&docs_fetch())]),
        Ok(())
    );
    let denied = [
        NetworkAccess {
            host: "docs.example.test.other.test".into(),
            ..docs_fetch()
        },
        NetworkAccess {
            host: "127.0.0.1".into(),
            ..docs_fetch()
        },
        NetworkAccess {
            port: 8443.try_into().unwrap(),
            ..docs_fetch()
        },
        NetworkAccess {
            protocol: NetworkProtocol::Http,
            ..docs_fetch()
        },
        NetworkAccess {
            operation: NetworkOperation::Send,
            ..docs_fetch()
        },
        NetworkAccess {
            data: DataClass::ProjectPrivate,
            ..docs_fetch()
        },
    ];
    for destination in denied {
        assert_eq!(
            policy.authorize(owner, &[Effect::Network(&destination)]),
            Err(Denial::OutsideGrant(Operation::Network))
        );
    }
    for host in ["*.example.test", "docs.example.test@other.test", "127.1"] {
        let destination = NetworkAccess {
            host: host.into(),
            ..docs_fetch()
        };
        assert_eq!(
            policy.authorize(owner, &[Effect::Network(&destination)]),
            Err(Denial::InvalidTarget(Operation::Network))
        );
    }
}

#[test]
fn full_autonomy_cannot_widen_user_or_parent_grants() {
    let owner = subject();
    let policy = policy(
        owner,
        Grants {
            execute: vec![command()],
            read: vec!["/workspace/repo".into()],
            ..Grants::default()
        },
    )
    .restrict(Grants {
        execute: vec![command()],
        read: vec!["/workspace/repo/src".into()],
        // A repository or planner proposing its own network grant has no effect.
        network: vec![docs_fetch()],
        ..Grants::default()
    })
    .unwrap()
    .restrict(Grants {
        execute: vec![command()],
        read: vec!["/workspace".into()],
        network: vec![docs_fetch()],
        ..Grants::default()
    })
    .unwrap();

    let mut dispatched = false;
    let mut autonomous_dispatch = |lease, effects: &[Effect<'_>]| {
        policy.authorize(lease, effects)?;
        dispatched = true;
        Ok(())
    };
    assert_eq!(
        autonomous_dispatch(
            owner,
            &[Effect::Execute(&command()), Effect::Network(&docs_fetch())]
        ),
        Err(Denial::OutsideGrant(Operation::Network))
    );
    assert_eq!(
        autonomous_dispatch(
            owner,
            &[Effect::Read(Path::new("/workspace/repo/Cargo.toml"))]
        ),
        Err(Denial::OutsideGrant(Operation::Read))
    );
    assert_eq!(
        autonomous_dispatch(
            Subject {
                lease_id: LeaseId::generate(),
                ..owner
            },
            &[Effect::Execute(&command())]
        ),
        Err(Denial::SubjectMismatch)
    );
    assert!(!dispatched);
    assert_eq!(
        policy.authorize(
            owner,
            &[Effect::Read(Path::new("/workspace/repo/src/lib.rs"))]
        ),
        Ok(())
    );
}

#[test]
fn spend_bounds_require_known_cost_and_explicit_account() {
    let owner = subject();
    let account = ProviderAccountId::generate();
    let policy = policy(
        owner,
        Grants {
            spend: vec![SpendGrant {
                account_id: account,
                max_pico_usd: 10,
            }],
            ..Grants::default()
        },
    )
    .restrict(Grants {
        spend: vec![SpendGrant {
            account_id: account,
            max_pico_usd: 0,
        }],
        ..Grants::default()
    })
    .unwrap();
    let check = |account_id, upper_bound_pico_usd| {
        policy.authorize(
            owner,
            &[Effect::Spend {
                account_id,
                upper_bound_pico_usd,
            }],
        )
    };
    assert_eq!(check(account, Some(0)), Ok(()));
    assert_eq!(
        check(account, Some(1)),
        Err(Denial::OutsideGrant(Operation::Spend))
    );
    assert_eq!(check(account, None), Err(Denial::UnknownSpend));
    assert_eq!(
        check(ProviderAccountId::generate(), Some(0)),
        Err(Denial::OutsideGrant(Operation::Spend))
    );
}

#[test]
fn tool_and_publication_grants_are_bound_to_exact_reviewed_targets() {
    let owner = subject();
    let policy = policy(
        owner,
        Grants {
            tool: vec![tool()],
            publish: vec![publication()],
            ..Grants::default()
        },
    );
    assert_eq!(
        policy.authorize(
            owner,
            &[Effect::Tool(&tool()), Effect::Publish(&publication())]
        ),
        Ok(())
    );
    let other_tools = [
        Tool {
            source: "untrusted".into(),
            ..tool()
        },
        Tool {
            name: "write".into(),
            ..tool()
        },
        Tool {
            digest: Sha256Digest([3; 32]),
            ..tool()
        },
    ];
    for tool in other_tools {
        assert_eq!(
            policy.authorize(owner, &[Effect::Tool(&tool)]),
            Err(Denial::OutsideGrant(Operation::Tool))
        );
    }
    let other_publications = [
        Publication {
            repository: "forge.example.test/other/repo".into(),
            ..publication()
        },
        Publication {
            destination: "refs/heads/main".into(),
            ..publication()
        },
        Publication {
            revision: Sha256Digest([4; 32]),
            ..publication()
        },
        Publication {
            operation: PublishOperation::OpenPullRequest,
            ..publication()
        },
    ];
    for publication in other_publications {
        assert_eq!(
            policy.authorize(owner, &[Effect::Publish(&publication)]),
            Err(Denial::OutsideGrant(Operation::Publish))
        );
    }
}

#[test]
fn grant_configuration_is_strict_and_validated_before_use() {
    let owner = subject();
    let grants: Grants = serde_json::from_str(r#"{"read":["/workspace/repo"]}"#).unwrap();
    let policy = policy(owner, grants);
    assert_eq!(policy.version(), NonZeroU32::MIN);
    assert!(serde_json::from_str::<Grants>(r#"{"allow_all":true}"#).is_err());
    assert!(
        serde_json::from_str::<Grants>(
            r#"{"execute":[{"executable":"/bin/sh","working_dir":"/","args":[],"args_glob":"*"}]}"#,
        )
        .is_err()
    );
    assert!(matches!(
        policy.restrict(Grants {
            write: vec!["../elsewhere".into()],
            ..Grants::default()
        }),
        Err(PolicyError::InvalidGrant(Operation::Write))
    ));
}

#[test]
fn effective_network_grants_narrows_across_restrictions_and_checks_subject() {
    let owner = subject();
    let fetch_a = docs_fetch();
    let fetch_b = NetworkAccess {
        protocol: NetworkProtocol::Http,
        host: "127.0.0.1".into(),
        port: 8080.try_into().unwrap(),
        operation: NetworkOperation::Fetch,
        data: DataClass::Public,
    };
    let send_c = NetworkAccess {
        protocol: NetworkProtocol::Https,
        host: "api.example.test".into(),
        port: 443.try_into().unwrap(),
        operation: NetworkOperation::Send,
        data: DataClass::ProjectPrivate,
    };
    let ungranted_d = NetworkAccess {
        protocol: NetworkProtocol::Https,
        host: "evil.example.test".into(),
        port: 443.try_into().unwrap(),
        operation: NetworkOperation::Fetch,
        data: DataClass::Public,
    };

    let base = policy(
        owner,
        Grants {
            network: vec![fetch_a.clone(), fetch_b.clone(), send_c.clone()],
            ..Grants::default()
        },
    );
    assert_eq!(base.effective_network_grants(owner).unwrap().len(), 3);

    let narrowed_once = base
        .restrict(Grants {
            network: vec![fetch_a, fetch_b.clone(), ungranted_d],
            ..Grants::default()
        })
        .unwrap();
    assert_eq!(
        narrowed_once.effective_network_grants(owner).unwrap().len(),
        2
    );

    let narrowed_twice = narrowed_once
        .restrict(Grants {
            network: vec![fetch_b.clone(), send_c],
            ..Grants::default()
        })
        .unwrap();
    let final_grants = narrowed_twice.effective_network_grants(owner).unwrap();
    assert_eq!(final_grants, vec![fetch_b]);

    let wrong_subject = Subject {
        lease_id: LeaseId::generate(),
        ..owner
    };
    assert_eq!(
        narrowed_twice.effective_network_grants(wrong_subject),
        Err(Denial::SubjectMismatch)
    );
}
