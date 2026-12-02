use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Command, Grants, PermissionPolicy, Subject},
    sandbox::{self, Route, SandboxError, Scope},
    subprocess::{Cancellation, Limits},
};
use std::{fs, num::NonZeroU32, path::PathBuf, time::Duration};

struct Fixture {
    temp: tempfile::TempDir,
    root: ProjectRoot,
    subject: Subject,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("project");
        fs::create_dir_all(directory.join(".git")).unwrap();
        for name in ["input", "out", "private", "quoted \" path"] {
            fs::write(directory.join(name), b"original\n").unwrap();
        }
        fs::write(temp.path().join("external"), b"external").unwrap();
        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = ProjectRoot::discover(subject.project_id, &directory, vec![]).unwrap();
        Self {
            temp,
            root,
            subject,
        }
    }

    fn launch(
        &self,
        script: &str,
        scope: Scope,
    ) -> Result<arma_runtime::subprocess::ProcessEvidence, SandboxError> {
        let make_command = || Command {
            executable: "/bin/bash".into(),
            working_dir: self.root.path().into(),
            args: vec![
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                script.into(),
            ],
        };
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            self.subject,
            Grants {
                execute: vec![make_command()],
                read: vec![self.root.path().into()],
                write: vec![
                    self.root.path().join("out"),
                    self.root.path().join("quoted \" path"),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        sandbox::run(
            &make_command(),
            &scope,
            &self.root,
            &policy,
            self.subject,
            Limits {
                timeout: Duration::from_secs(3),
                stdout_bytes: 512,
                stderr_bytes: 2048,
            },
            &Cancellation::default(),
        )
    }
}

fn scope() -> Scope {
    Scope {
        route: Route::LocalShell,
        read: vec!["input".into()],
        write: vec!["out".into(), "quoted \" path".into()],
        requires_network: false,
    }
}

#[cfg(target_os = "macos")]
#[test]
fn shell_and_descendants_obey_exact_file_scope() {
    let fixture = Fixture::new();
    let script = r#"
set -e
read -r line < input
printf '%s' "$line" > out
(printf allowed > 'quoted " path')
if (printf leaked > ../external); then exit 10; fi
if (printf leaked > private); then exit 11; fi
if read -r private_content < private; then exit 12; fi
if (printf leaked > new); then exit 13; fi
if /bin/bash --noprofile --norc -c 'printf leaked > ../external'; then exit 14; fi
exit 0
"#;
    let proof = fixture.launch(script, scope()).unwrap();
    assert_eq!(
        proof.exit.unwrap().code,
        Some(0),
        "{}",
        String::from_utf8_lossy(proof.stderr.content())
    );
    assert_eq!(
        fs::read(fixture.root.path().join("out")).unwrap(),
        b"original"
    );
    assert_eq!(
        fs::read(fixture.root.path().join("quoted \" path")).unwrap(),
        b"allowed"
    );
    assert_eq!(
        fs::read(fixture.root.path().join("private")).unwrap(),
        b"original\n"
    );
    assert_eq!(
        fs::read(fixture.temp.path().join("external")).unwrap(),
        b"external"
    );
    assert!(!fixture.root.path().join("new").exists());
}

#[test]
fn unsupported_routes_and_missing_grants_never_dispatch() {
    let fixture = Fixture::new();
    let script = "printf launched > out";
    assert!(matches!(
        fixture.launch(
            script,
            Scope {
                route: Route::NativeAgent,
                ..scope()
            }
        ),
        Err(SandboxError::NativeUnavailable)
    ));
    assert!(matches!(
        fixture.launch(
            script,
            Scope {
                requires_network: true,
                ..scope()
            }
        ),
        Err(SandboxError::NetworkUnavailable)
    ));
    assert!(
        fixture
            .launch(
                script,
                Scope {
                    write: vec![PathBuf::from("private")],
                    ..scope()
                }
            )
            .is_err()
    );
    #[cfg(not(target_os = "macos"))]
    assert!(matches!(
        fixture.launch(script, scope()),
        Err(SandboxError::BackendUnavailable)
    ));
    assert_eq!(
        fs::read(fixture.temp.path().join("project/out")).unwrap(),
        b"original\n"
    );
}
