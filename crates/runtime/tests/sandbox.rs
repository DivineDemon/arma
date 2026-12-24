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

#[cfg(any(target_os = "macos", target_os = "linux"))]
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
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(
        fixture.launch(script, scope()),
        Err(SandboxError::BackendUnavailable)
    ));
    assert_eq!(
        fs::read(fixture.temp.path().join("project/out")).unwrap(),
        b"original\n"
    );
}

#[cfg(target_os = "linux")]
mod linux_gauntlet {
    use super::*;
    use arma_runtime::{
        sandbox::{
            Backend,
            linux::{LinuxDriver, active_driver, probe_driver},
        },
        subprocess::Outcome,
    };
    use std::{os::unix::fs::symlink, path::Path, process::Command as StdCommand};

    #[test]
    fn selects_verified_linux_sandbox_backend_and_enforces_ro_and_overlapping_scopes() {
        let fixture = Fixture::new();
        let command = Command {
            executable: "/bin/bash".into(),
            working_dir: fixture.root.path().into(),
            args: vec![
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                "true".into(),
            ],
        };
        assert_eq!(
            sandbox::select(&command, &scope(), &fixture.root).unwrap(),
            Backend::LinuxSandbox
        );
        assert!(active_driver().is_some());
        assert!(probe_driver(LinuxDriver::BuiltIn).unwrap());

        // Even a 0755 script inside writable scope must be blocked from direct
        // execve() by MS_NOEXEC (and Landlock omitting Execute) under BuiltIn.
        let exec_target = fixture.root.path().join("out");
        fs::write(&exec_target, b"#!/bin/bash\nexit 0\n").unwrap();
        fs::set_permissions(
            &exec_target,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        // Overlap `out` in both `read` and `write`: must merge to writable without
        // double-mount conflicts, while `input` stays strictly read-only.
        let overlapping_scope = Scope {
            route: Route::LocalShell,
            read: vec!["input".into(), "out".into()],
            write: vec!["out".into()],
            requires_network: false,
        };
        let script = r#"
set -e
read -r line < input
[ "$line" = "original" ]
if (./out) 2>/dev/null; then exit 19; fi
printf 'merged-write' > out
if (printf 'bad' > input) 2>/dev/null; then exit 20; fi
if (printf 'bad' >> input) 2>/dev/null; then exit 21; fi
if (printf 'bad' > created-file) 2>/dev/null; then exit 22; fi
exit 0
"#;
        let proof = fixture.launch(script, overlapping_scope).unwrap();
        assert_eq!(
            proof.exit.unwrap().code,
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(proof.stderr.content())
        );
        assert_eq!(
            fs::read(fixture.root.path().join("out")).unwrap(),
            b"merged-write"
        );
        assert_eq!(
            fs::read(fixture.root.path().join("input")).unwrap(),
            b"original\n"
        );
    }

    #[test]
    fn enforces_kernel_isolation_caps_seccomp_pid_net_rlimits_and_host_fs_hiding() {
        let fixture = Fixture::new();
        let host_pid = std::process::id();
        let script = format!(
            r#"
set -e
# 1. Verify NoNewPrivs, Seccomp filter mode (2), zero caps across all 5 sets, and inner PID namespace
nnp=0; seccomp=0; capeff=0; capprm=0; capinh=0; capamb=0; capbnd=0; nspid=0
while IFS= read -r line; do
    case "$line" in
        "NoNewPrivs:"*"1") nnp=1 ;;
        "Seccomp:"*"2") seccomp=1 ;;
        "CapEff:"*"0000000000000000") capeff=1 ;;
        "CapPrm:"*"0000000000000000") capprm=1 ;;
        "CapInh:"*"0000000000000000") capinh=1 ;;
        "CapAmb:"*"0000000000000000") capamb=1 ;;
        "CapBnd:"*"0000000000000000") capbnd=1 ;;
        "NSpid:"*)
            inner="${{line##*	}}"
            if [ "$inner" -le 16 ] 2>/dev/null; then nspid=1; fi
            ;;
    esac
done < /proc/self/status
[ "$nnp" = "1" ] || exit 30
[ "$seccomp" = "1" ] || exit 31
[ "$capeff" = "1" ] || exit 32
[ "$capprm" = "1" ] || exit 33
[ "$capinh" = "1" ] || exit 34
[ "$capamb" = "1" ] || exit 35
[ "$capbnd" = "1" ] || exit 36
[ "$nspid" = "1" ] || exit 37

# 2. Host PID must be invisible in the new PID namespace's /proc
if [ -d "/proc/{host_pid}" ]; then exit 38; fi

# 3. Host sensitive paths must be completely absent/unreadable
for secret in /etc/passwd /etc/shadow /etc/hosts /root /home; do
    if [ -e "$secret" ]; then exit 39; fi
done

# 4. Unauthorized host binaries must not be executable
for bin in /usr/bin/env /usr/bin/id /usr/bin/git /usr/bin/unshare /usr/bin/setsid /bin/sh; do
    if ("$bin" --help) 2>/dev/null; then exit 40; fi
done

# 5. Offline network isolation: bash /dev/tcp socket(AF_INET) must fail
if (exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null; then exit 41; fi
if (exec 3<>/dev/tcp/1.1.1.1/80) 2>/dev/null; then exit 42; fi

# 6. Verify RLIMIT ceilings are actively enforced and immutable (hard limits locked)
[ "$(ulimit -c)" = "0" ] || exit 43
nofile="$(ulimit -n)"
[ "$nofile" -le 256 ] || exit 44
cpu="$(ulimit -t)"
[ "$cpu" != "unlimited" ] || exit 45
as_kb="$(ulimit -v)"
[ "$as_kb" != "unlimited" ] || exit 46
if (ulimit -c unlimited) 2>/dev/null; then exit 47; fi
if (ulimit -n 1024) 2>/dev/null; then exit 48; fi
if (ulimit -v unlimited) 2>/dev/null; then exit 49; fi
if (ulimit -t unlimited) 2>/dev/null; then exit 50; fi

printf 'verified-kernel-isolation' > out
exit 0
"#
        );
        let proof = fixture.launch(&script, scope()).unwrap();
        assert_eq!(
            proof.exit.unwrap().code,
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(proof.stderr.content())
        );
        assert_eq!(
            fs::read(fixture.root.path().join("out")).unwrap(),
            b"verified-kernel-isolation"
        );
    }

    fn count_processes_matching(needle: &str) -> usize {
        let Ok(entries) = fs::read_dir("/proc") else {
            return 0;
        };
        let mut count = 0;
        for entry in entries.flatten() {
            if !entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
            {
                continue;
            }
            if let Ok(cmdline) = fs::read(entry.path().join("cmdline"))
                && String::from_utf8_lossy(&cmdline).contains(needle)
            {
                count += 1;
            }
        }
        count
    }

    #[test]
    fn timeout_and_cancellation_kill_all_descendants_with_zero_orphans() {
        let fixture = Fixture::new();
        let sentinel = format!("arma_orphan_sentinel_{}", uuid::Uuid::new_v4());
        let make_command = || {
            Command {
            executable: "/bin/bash".into(),
            working_dir: fixture.root.path().into(),
            args: vec![
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                // Spawn multiple busy subshells carrying a unique sentinel tag
                // so we can verify PID-1 teardown kills every single descendant.
                "for i in 1 2 3 4 5; do (/bin/bash --noprofile --norc -c 'while :; do :; done' \"$1\") & done; wait".into(),
                "runner".into(),
                sentinel.clone(),
            ],
        }
        };
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            fixture.subject,
            Grants {
                execute: vec![make_command()],
                read: vec![fixture.root.path().into()],
                write: vec![fixture.root.path().join("out")],
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Timeout case
        let evidence = sandbox::run(
            &make_command(),
            &Scope {
                route: Route::LocalShell,
                read: vec!["input".into()],
                write: vec!["out".into()],
                requires_network: false,
            },
            &fixture.root,
            &policy,
            fixture.subject,
            Limits {
                timeout: Duration::from_millis(350),
                stdout_bytes: 512,
                stderr_bytes: 2048,
            },
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(evidence.outcome, Outcome::TimedOut);
        assert!(evidence.elapsed < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            count_processes_matching(&sentinel),
            0,
            "surviving orphan descendants found after timeout"
        );

        // 2. Mid-flight cancellation case
        let cancel = std::sync::Arc::new(Cancellation::default());
        let trigger = std::sync::Arc::clone(&cancel);
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            trigger.cancel();
        });
        let cancelled = sandbox::run(
            &make_command(),
            &Scope {
                route: Route::LocalShell,
                read: vec!["input".into()],
                write: vec!["out".into()],
                requires_network: false,
            },
            &fixture.root,
            &policy,
            fixture.subject,
            Limits {
                timeout: Duration::from_secs(5),
                stdout_bytes: 512,
                stderr_bytes: 2048,
            },
            &cancel,
        )
        .unwrap();
        canceller.join().unwrap();
        assert_eq!(cancelled.outcome, Outcome::Cancelled);
        assert!(cancelled.elapsed < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            count_processes_matching(&sentinel),
            0,
            "surviving orphan descendants found after cancellation"
        );
    }

    #[test]
    fn symlink_and_unsupported_scope_attacks_fail_closed_before_dispatch() {
        let fixture = Fixture::new();
        let escape_link = fixture.root.path().join("escape_link");
        symlink(fixture.temp.path().join("external"), &escape_link).unwrap();

        assert!(
            fixture
                .launch(
                    "printf pwned > escape_link",
                    Scope {
                        route: Route::LocalShell,
                        read: vec!["escape_link".into()],
                        write: vec![],
                        requires_network: false,
                    },
                )
                .is_err()
        );
        assert!(
            fixture
                .launch(
                    "printf pwned > escape_link",
                    Scope {
                        route: Route::LocalShell,
                        read: vec![],
                        write: vec!["escape_link".into()],
                        requires_network: false,
                    },
                )
                .is_err()
        );
        assert_eq!(
            fs::read(fixture.temp.path().join("external")).unwrap(),
            b"external"
        );

        // Unsupported executable, working_dir mismatch, and >64 scoped paths fail closed.
        let bad_exe = Command {
            executable: "/usr/bin/env".into(),
            working_dir: fixture.root.path().into(),
            args: vec![],
        };
        assert!(matches!(
            sandbox::select(&bad_exe, &scope(), &fixture.root),
            Err(SandboxError::UnsupportedScope)
        ));
        let bad_cwd = Command {
            executable: "/bin/bash".into(),
            working_dir: fixture.temp.path().canonicalize().unwrap(),
            args: vec![],
        };
        assert!(matches!(
            sandbox::select(&bad_cwd, &scope(), &fixture.root),
            Err(SandboxError::UnsupportedScope)
        ));
        let ok_cmd = Command {
            executable: "/bin/bash".into(),
            working_dir: fixture.root.path().into(),
            args: vec![],
        };
        let too_many = Scope {
            route: Route::LocalShell,
            read: (0..65).map(|i| PathBuf::from(format!("f{i}"))).collect(),
            write: vec![],
            requires_network: false,
        };
        assert!(matches!(
            sandbox::select(&ok_cmd, &too_many, &fixture.root),
            Err(SandboxError::UnsupportedScope)
        ));
    }

    #[test]
    fn helper_binary_fails_closed_on_tampered_and_symlink_specs() {
        let helper = Path::new(env!("CARGO_BIN_EXE_arma-sandbox"));
        let temp = tempfile::tempdir().unwrap();
        let stage_root = temp.path().join("root");
        let workdir = temp.path().join("work");
        fs::create_dir(&stage_root).unwrap();
        fs::create_dir(&workdir).unwrap();
        let outside = temp.path().join("outside");
        fs::write(&outside, b"secret").unwrap();
        let escape_link = workdir.join("escape");
        symlink(&outside, &escape_link).unwrap();

        let marker = temp.path().join("ran-marker");
        let make_spec = |requires_network: bool, file_path: &Path, working_dir: &Path| {
            serde_json::json!({
                "stage_root": stage_root,
                "executable": "/bin/bash",
                "canonical_executable": fs::canonicalize("/bin/bash").unwrap(),
                "working_dir": working_dir,
                "args": ["-c", format!("printf pwned > {}", marker.display())],
                "files": [{"path": file_path, "writable": true}],
                "requires_network": requires_network,
                "resources": {
                    "max_processes": 32,
                    "max_address_space_bytes": 1073741824u64,
                    "max_cpu_seconds": 3,
                    "max_open_files": 128,
                    "max_file_size_bytes": 1048576u64,
                    "max_core_bytes": 0
                },
                "uid_thread_baseline": 1
            })
        };

        let cases = [
            ("network_enabled", make_spec(true, &outside, &workdir)),
            ("symlink_in_scope", make_spec(false, &escape_link, &workdir)),
            (
                "parent_traversal",
                make_spec(false, Path::new("/tmp/../etc/passwd"), &workdir),
            ),
            ("root_workdir", make_spec(false, &outside, Path::new("/"))),
            (
                "proc_workdir",
                make_spec(false, &outside, Path::new("/proc/self")),
            ),
        ];

        for (label, spec) in cases {
            let spec_path = temp.path().join(format!("{label}.json"));
            fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
            let output = StdCommand::new(helper)
                .arg("--spec-file")
                .arg(&spec_path)
                .output()
                .unwrap();
            assert!(
                !output.status.success(),
                "case {label} unexpectedly succeeded"
            );
        }
        // Missing spec file and bad argv must also fail closed.
        assert!(!StdCommand::new(helper).output().unwrap().status.success());
        assert!(
            !StdCommand::new(helper)
                .arg("--spec-file")
                .arg(temp.path().join("does-not-exist.json"))
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            !marker.exists(),
            "tampered helper invocation executed payload"
        );
        assert_eq!(fs::read(&outside).unwrap(), b"secret");
    }

    #[test]
    fn unavailable_bwrap_fails_closed_when_absent() {
        if !Path::new("/usr/bin/bwrap").exists() && !Path::new("/bin/bwrap").exists() {
            assert!(!probe_driver(LinuxDriver::Bubblewrap).unwrap());
        }
    }
}
