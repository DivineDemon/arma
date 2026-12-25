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

        // Unsupported executable, working_dir mismatch, fake in-project tool,
        // `#!` shim script, world-writable binary, and >MAX_SCOPE_PATHS fail closed.
        let bad_exe = Command {
            executable: "/usr/bin/env".into(),
            working_dir: fixture.root.path().into(),
            args: vec![],
        };
        assert!(matches!(
            sandbox::select(&bad_exe, &scope(), &fixture.root),
            Err(SandboxError::UnsupportedScope)
        ));

        let in_project_cargo = fixture.root.path().join("cargo");
        fs::write(&in_project_cargo, b"\x7fELFfake").unwrap();
        fs::set_permissions(
            &in_project_cargo,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        assert!(matches!(
            sandbox::classify_executable(&in_project_cargo, fixture.root.path()),
            Err(SandboxError::UnsupportedScope)
        ));

        let shim_python = fixture.temp.path().join("python3");
        fs::write(&shim_python, b"#!/usr/bin/env bash\nexit 0\n").unwrap();
        fs::set_permissions(
            &shim_python,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        assert!(matches!(
            sandbox::classify_executable(&shim_python, fixture.root.path()),
            Err(SandboxError::UnsupportedScope)
        ));

        let world_writable_git = fixture.temp.path().join("git");
        fs::write(&world_writable_git, b"\x7fELFfake").unwrap();
        fs::set_permissions(
            &world_writable_git,
            std::os::unix::fs::PermissionsExt::from_mode(0o777),
        )
        .unwrap();
        assert!(matches!(
            sandbox::classify_executable(&world_writable_git, fixture.root.path()),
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
        // 80 paths (> 64) are now admitted by select(); MAX_SCOPE_PATHS + 1 fails closed.
        let over_64 = Scope {
            route: Route::LocalShell,
            read: (0..80).map(|i| PathBuf::from(format!("f{i}"))).collect(),
            write: vec![],
            requires_network: false,
        };
        assert_eq!(
            sandbox::select(&ok_cmd, &over_64, &fixture.root).unwrap(),
            Backend::LinuxSandbox
        );
        let too_many = Scope {
            route: Route::LocalShell,
            read: (0..=sandbox::MAX_SCOPE_PATHS)
                .map(|i| PathBuf::from(format!("f{i}")))
                .collect(),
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
                "tool_profile": "Bash",
                "executable": "/bin/bash",
                "canonical_executable": fs::canonicalize("/bin/bash").unwrap(),
                "working_dir": working_dir,
                "args": ["-c", format!("printf pwned > {}", marker.display())],
                "scopes": [{"path": file_path, "kind": "File", "writable": true}],
                "masked": [],
                "worker_slot": null,
                "extra_exec_dirs": [],
                "extra_exec_files": [],
                "extra_read_dirs": [],
                "requires_network": requires_network,
                "resources": {
                    "max_processes": 32,
                    "max_address_space_bytes": 1073741824u64,
                    "max_data_bytes": 1073741824u64,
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
            (
                "masks_workdir",
                make_spec(false, &outside, Path::new("/.arma-masks/x")),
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
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains("missing field"),
                "case {label} failed JSON parsing instead of Stage 1/2 validation: {stderr}"
            );
        }
        // Missing spec file, bad argv, and tampered `--macos-rlimit` specs must also fail closed.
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
            !StdCommand::new(helper)
                .arg("--macos-rlimit")
                .output()
                .unwrap()
                .status
                .success()
        );
        let bad_macos_spec = temp.path().join("bad-macos.json");
        fs::write(
            &bad_macos_spec,
            serde_json::to_vec(&serde_json::json!({
                "profile_path": "relative/profile.sb",
                "executable": "/bin/bash",
                "args": ["-c", "true"],
                "resources": {
                    "max_processes": 32,
                    "max_address_space_bytes": 1073741824u64,
                    "max_data_bytes": 1073741824u64,
                    "max_cpu_seconds": 3,
                    "max_open_files": 128,
                    "max_file_size_bytes": 1048576u64,
                    "max_core_bytes": 0
                },
                "uid_process_baseline": 1
            }))
            .unwrap(),
        )
        .unwrap();
        let bad_macos_out = StdCommand::new(helper)
            .arg("--macos-rlimit")
            .arg("--spec-file")
            .arg(&bad_macos_spec)
            .output()
            .unwrap();
        assert!(!bad_macos_out.status.success());
        assert!(
            String::from_utf8_lossy(&bad_macos_out.stderr).contains("must be absolute"),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&bad_macos_out.stderr)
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod phase_1_2_gauntlet {
    use super::*;
    use arma_runtime::{
        git::{Cleanliness, Repository, worktrees::Allocator},
        paths::PathError,
    };
    use std::{os::unix::fs::PermissionsExt, path::Path, process::Command as StdCommand};

    #[test]
    fn supports_over_64_paths_write_dir_creation_masked_secrets_and_subdir_cwd() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::create_dir_all(project.join("ro_dir")).unwrap();
        fs::create_dir_all(project.join("rw_dir/nested_sub")).unwrap();
        fs::create_dir_all(project.join("rw_dir/custom_excluded")).unwrap();
        fs::create_dir_all(project.join("nested_repo/.git")).unwrap();

        fs::write(project.join("ro_dir/readme.txt"), b"ro-dir-content\n").unwrap();
        fs::write(project.join("rw_dir/existing.txt"), b"before\n").unwrap();
        fs::write(project.join("rw_dir/.env"), b"TOP_SECRET=1\n").unwrap();
        fs::write(
            project.join("rw_dir/custom_excluded/secret.txt"),
            b"CUSTOM_SECRET=1\n",
        )
        .unwrap();
        fs::write(project.join("private"), b"private-data\n").unwrap();

        let mut read_paths: Vec<PathBuf> = (0..80)
            .map(|i| {
                let name = format!("f_{i:02}.txt");
                fs::write(project.join(&name), format!("val_{i}\n")).unwrap();
                PathBuf::from(name)
            })
            .collect();
        read_paths.push("ro_dir".into());
        // Deliberately include a file inside `rw_dir` in `read` too, verifying
        // directory subsumption does NOT downgrade `rw_dir/existing.txt` to RO!
        read_paths.push("rw_dir/existing.txt".into());

        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = ProjectRoot::discover(
            subject.project_id,
            &project,
            vec![PathBuf::from("rw_dir/custom_excluded")],
        )
        .unwrap();

        let script = r#"
set -e
read -r first < f_00.txt
[ "$first" = "val_0" ]
read -r last < f_79.txt
[ "$last" = "val_79" ]
read -r ro < ro_dir/readme.txt
[ "$ro" = "ro-dir-content" ]
# New file creation and existing file overwrite inside write-scoped directory
printf 'brand-new' > rw_dir/brand_new.txt
printf 'after' > rw_dir/existing.txt
printf 'nested' > rw_dir/nested_sub/deep.txt
# Writes to RO dir and unscoped root must fail
if (printf 'bad' > ro_dir/new.txt) 2>/dev/null; then exit 10; fi
if (printf 'bad' > ro_dir/readme.txt) 2>/dev/null; then exit 11; fi
if (printf 'bad' > unscoped_root.txt) 2>/dev/null; then exit 12; fi
if (read -r p < private) 2>/dev/null; then exit 13; fi
# Masked protected file and custom-excluded subdir inside write-scoped dir must fail closed
if (read -r s < rw_dir/.env) 2>/dev/null; then exit 14; fi
if (printf 'bad' > rw_dir/.env) 2>/dev/null; then exit 15; fi
if (read -r s < rw_dir/custom_excluded/secret.txt) 2>/dev/null; then exit 16; fi
if (printf 'bad' > rw_dir/custom_excluded/new.txt) 2>/dev/null; then exit 17; fi
exit 0
"#;
        let make_cmd = || Command {
            executable: "/bin/bash".into(),
            working_dir: root.path().into(),
            args: vec![
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                script.into(),
            ],
        };
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                execute: vec![make_cmd()],
                read: vec![root.path().into()],
                write: vec![root.path().join("rw_dir")],
                ..Default::default()
            },
        )
        .unwrap();
        let evidence = sandbox::run(
            &make_cmd(),
            &Scope {
                route: Route::LocalShell,
                read: read_paths,
                write: vec!["rw_dir".into()],
                requires_network: false,
            },
            &root,
            &policy,
            subject,
            Limits {
                timeout: Duration::from_secs(5),
                stdout_bytes: 512,
                stderr_bytes: 2048,
            },
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(
            evidence.exit.unwrap().code,
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(evidence.stderr.content())
        );
        assert_eq!(
            fs::read(root.path().join("rw_dir/brand_new.txt")).unwrap(),
            b"brand-new"
        );
        assert_eq!(
            fs::read(root.path().join("rw_dir/existing.txt")).unwrap(),
            b"after"
        );
        assert_eq!(
            fs::read(root.path().join("rw_dir/nested_sub/deep.txt")).unwrap(),
            b"nested"
        );
        assert_eq!(
            fs::read(root.path().join("rw_dir/.env")).unwrap(),
            b"TOP_SECRET=1\n"
        );
        assert_eq!(
            fs::read(root.path().join("rw_dir/custom_excluded/secret.txt")).unwrap(),
            b"CUSTOM_SECRET=1\n"
        );
        assert!(!root.path().join("unscoped_root.txt").exists());
        assert!(!root.path().join("ro_dir/new.txt").exists());

        // Scoping a directory containing a nested `.git` repository must fail closed.
        let make_nested_cmd = || Command {
            executable: "/bin/bash".into(),
            working_dir: root.path().into(),
            args: vec!["-c".into(), "true".into()],
        };
        let nested_policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                execute: vec![make_nested_cmd()],
                read: vec![root.path().into()],
                write: vec![root.path().into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            sandbox::run(
                &make_nested_cmd(),
                &Scope {
                    route: Route::LocalShell,
                    read: vec!["nested_repo".into()],
                    write: vec![],
                    requires_network: false,
                },
                &root,
                &nested_policy,
                subject,
                Limits {
                    timeout: Duration::from_secs(3),
                    stdout_bytes: 512,
                    stderr_bytes: 512,
                },
                &Cancellation::default(),
            ),
            Err(SandboxError::Path(PathError::RepositoryBoundary))
        ));

        // Confined subdirectory working_dir succeeds; excluded subdirectory working_dir fails.
        let make_sub_cmd = || Command {
            executable: "/bin/bash".into(),
            working_dir: root.path().join("rw_dir/nested_sub"),
            args: vec!["-c".into(), "printf sub-ok > sub_out.txt".into()],
        };
        let sub_policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                execute: vec![make_sub_cmd()],
                read: vec![root.path().into()],
                write: vec![root.path().join("rw_dir")],
                ..Default::default()
            },
        )
        .unwrap();
        let sub_ev = sandbox::run(
            &make_sub_cmd(),
            &Scope {
                route: Route::LocalShell,
                read: vec![],
                write: vec!["rw_dir".into()],
                requires_network: false,
            },
            &root,
            &sub_policy,
            subject,
            Limits {
                timeout: Duration::from_secs(3),
                stdout_bytes: 512,
                stderr_bytes: 512,
            },
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(sub_ev.exit.unwrap().code, Some(0));
        assert_eq!(
            fs::read(root.path().join("rw_dir/nested_sub/sub_out.txt")).unwrap(),
            b"sub-ok"
        );

        let excluded_cwd = Command {
            executable: "/bin/bash".into(),
            working_dir: root.path().join("rw_dir/custom_excluded"),
            args: vec!["-c".into(), "true".into()],
        };
        assert!(matches!(
            sandbox::select(&excluded_cwd, &scope(), &root),
            Err(SandboxError::UnsupportedScope)
        ));
    }

    #[test]
    fn permits_python3_and_git_tools_offline_within_exact_scope() {
        let fixture = Fixture::new();
        let rw_dir = fixture.root.path().join("out_dir");
        fs::create_dir_all(&rw_dir).unwrap();
        fs::write(rw_dir.join(".env"), b"PY_SECRET=1\n").unwrap();

        // 1. Native `/usr/bin/python3` inside sandbox: full dir ops + strict isolation.
        if Path::new("/usr/bin/python3").is_file() {
            let py_script = r#"
import os, socket, subprocess, sys

assert open("input").read() == "original\n"
with open("out_dir/created.txt", "w") as f:
    f.write("from-python")
os.mkdir("out_dir/sub")
with open("out_dir/sub/tmp.txt", "w") as f:
    f.write("moved")
os.rename("out_dir/sub/tmp.txt", "out_dir/sub/final.txt")
with open("out_dir/sub/delete_me.txt", "w") as f:
    f.write("bye")
os.unlink("out_dir/sub/delete_me.txt")

# Unscoped, external, masked secret, and RO root writes must all fail
for blocked in ["private", "../external", "out_dir/.env", "/etc/passwd"]:
    try:
        open(blocked, "rb").read()
        sys.exit(10)
    except OSError:
        pass
try:
    open("unscoped_in_root.txt", "w").write("bad")
    sys.exit(11)
except OSError:
    pass
# Offline network must fail
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("127.0.0.1", 80))
    sys.exit(12)
except OSError:
    pass
# Python3 profile must NOT allow executing `/usr/bin/git`
try:
    r = subprocess.run(["/usr/bin/git", "--version"], capture_output=True)
    if r.returncode == 0:
        sys.exit(13)
except OSError:
    pass
print("python-ok")
"#;
            let make_py_cmd = || Command {
                executable: "/usr/bin/python3".into(),
                working_dir: fixture.root.path().into(),
                args: vec!["-I".into(), "-c".into(), py_script.into()],
            };
            let py_policy = PermissionPolicy::new(
                NonZeroU32::MIN,
                fixture.subject,
                Grants {
                    execute: vec![make_py_cmd()],
                    read: vec![fixture.root.path().into()],
                    write: vec![rw_dir.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
            let ev = sandbox::run(
                &make_py_cmd(),
                &Scope {
                    route: Route::LocalShell,
                    read: vec!["input".into()],
                    write: vec!["out_dir".into()],
                    requires_network: false,
                },
                &fixture.root,
                &py_policy,
                fixture.subject,
                Limits {
                    timeout: Duration::from_secs(5),
                    stdout_bytes: 512,
                    stderr_bytes: 2048,
                },
                &Cancellation::default(),
            )
            .unwrap();
            assert_eq!(
                ev.exit.unwrap().code,
                Some(0),
                "python3 stderr: {}",
                String::from_utf8_lossy(ev.stderr.content())
            );
            assert_eq!(ev.stdout.content(), b"python-ok\n");
            assert_eq!(
                fs::read(rw_dir.join("created.txt")).unwrap(),
                b"from-python"
            );
            assert_eq!(fs::read(rw_dir.join("sub/final.txt")).unwrap(), b"moved");
            assert!(!rw_dir.join("sub/delete_me.txt").exists());
            assert_eq!(fs::read(rw_dir.join(".env")).unwrap(), b"PY_SECRET=1\n");
        }

        // 2. Native `/usr/bin/git` inside sandbox: offline hash-object works while `.git` & network fail.
        if Path::new("/usr/bin/git").is_file() {
            let make_git_hash = || Command {
                executable: "/usr/bin/git".into(),
                working_dir: fixture.root.path().into(),
                args: vec!["hash-object".into(), "input".into()],
            };
            let make_git_status = || Command {
                executable: "/usr/bin/git".into(),
                working_dir: fixture.root.path().into(),
                args: vec!["status".into()],
            };
            let git_policy = PermissionPolicy::new(
                NonZeroU32::MIN,
                fixture.subject,
                Grants {
                    execute: vec![make_git_hash(), make_git_status()],
                    read: vec![fixture.root.path().into()],
                    ..Default::default()
                },
            )
            .unwrap();
            let hash_ev = sandbox::run(
                &make_git_hash(),
                &Scope {
                    route: Route::LocalShell,
                    read: vec!["input".into()],
                    write: vec![],
                    requires_network: false,
                },
                &fixture.root,
                &git_policy,
                fixture.subject,
                Limits {
                    timeout: Duration::from_secs(5),
                    stdout_bytes: 512,
                    stderr_bytes: 2048,
                },
                &Cancellation::default(),
            )
            .unwrap();
            assert_eq!(
                hash_ev.exit.unwrap().code,
                Some(0),
                "git hash-object stderr: {}",
                String::from_utf8_lossy(hash_ev.stderr.content())
            );
            let stdout_str = String::from_utf8_lossy(hash_ev.stdout.content());
            assert_eq!(
                stdout_str.trim().len(),
                40,
                "expected 40-char git object hash"
            );

            // `.git` is excluded/denied so `git status` must fail cleanly inside sandbox.
            let status_ev = sandbox::run(
                &make_git_status(),
                &Scope {
                    route: Route::LocalShell,
                    read: vec!["input".into()],
                    write: vec![],
                    requires_network: false,
                },
                &fixture.root,
                &git_policy,
                fixture.subject,
                Limits {
                    timeout: Duration::from_secs(5),
                    stdout_bytes: 512,
                    stderr_bytes: 2048,
                },
                &Cancellation::default(),
            )
            .unwrap();
            assert_ne!(status_ev.exit.unwrap().code, Some(0));
        }
    }

    fn find_host_cargo() -> Option<PathBuf> {
        if let Some(cargo) = std::env::var_os("CARGO") {
            let p = PathBuf::from(cargo);
            if p.is_absolute() && p.is_file() {
                return Some(p);
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let p = PathBuf::from(home).join(".cargo/bin/cargo");
            if p.is_absolute() && p.is_file() {
                return Some(p);
            }
        }
        for candidate in [
            "/opt/cargo/bin/cargo",
            "/usr/bin/cargo",
            "/usr/local/bin/cargo",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    #[test]
    fn permits_offline_cargo_build_and_test_inside_worker_slot_with_strict_confinement() {
        let Some(cargo_bin) = find_host_cargo() else {
            return;
        };
        let fixture = tempfile::tempdir().unwrap();
        let storage = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fixture.path())
            .unwrap();
        let source = fixture.path().join("crate_repo");
        fs::create_dir_all(source.join("src")).unwrap();

        // Create a real pure-std Rust crate whose test itself verifies offline
        // network denial, unscoped file denial, host FS hiding, and worker slot
        // `$HOME`/`$TMPDIR` writability.
        fs::write(
            source.join("Cargo.toml"),
            r#"[package]
name = "sandbox_probe_crate"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        fs::write(
            source.join("Cargo.lock"),
            r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "sandbox_probe_crate"
version = "0.1.0"
"#,
        )
        .unwrap();
        fs::write(source.join("private.txt"), b"must-stay-hidden\n").unwrap();
        fs::write(
            source.join("src/lib.rs"),
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, net::TcpListener, path::Path};

    #[test]
    fn sandbox_cargo_test_runs_confined() {
        assert_eq!(add(20, 22), 42);
        // 1. Offline network must fail closed even inside the compiled test binary.
        assert!(TcpListener::bind("127.0.0.1:0").is_err());
        // 2. Unscoped project file and host /etc/passwd must be inaccessible.
        assert!(fs::read("private.txt").is_err());
        assert!(fs::read("/etc/passwd").is_err());
        // 3. Host CARGO_HOME credentials must never be exposed.
        if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
            assert!(!Path::new(&cargo_home).join("credentials.toml").exists());
        }
        assert!(!Path::new("/opt/cargo/credentials.toml").exists());
        assert!(!Path::new("/opt/cargo/credentials").exists());
        // 4. Worker slot TMPDIR and HOME must be writable.
        let tmp = std::env::var_os("TMPDIR").expect("worker TMPDIR set");
        let tmp_file = Path::new(&tmp).join("cargo-test-probe.txt");
        fs::write(&tmp_file, b"slot-ok").unwrap();
        assert_eq!(fs::read(&tmp_file).unwrap(), b"slot-ok");
    }
}
"#,
        )
        .unwrap();

        let run_git = |dir: &Path, args: &[&str]| {
            let out = StdCommand::new("/usr/bin/git")
                .current_dir(dir)
                .env_clear()
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&source, &["init", "-q"]);
        run_git(&source, &["add", "."]);
        run_git(
            &source,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--no-gpg-sign",
                "-qm",
                "init",
            ],
        );

        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let source_root = ProjectRoot::discover(subject.project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let repo = Repository::open(&source_root, Path::new("/usr/bin/git")).unwrap();
        let cancel = Cancellation::default();
        let alloc_policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![source_root.path().into(), storage_root.clone()],
                write: vec![storage_root.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let baseline = repo
            .snapshot(Cleanliness::PreserveDirty, &alloc_policy, subject, &cancel)
            .unwrap();
        let allocator = Allocator::open(&repo, &storage_root).unwrap();
        let worker = allocator
            .allocate(&baseline, &alloc_policy, subject, &cancel)
            .unwrap();

        let target_dir = worker.root().path().join("target");
        fs::create_dir_all(&target_dir).unwrap();

        let make_cargo_cmd = || Command {
            executable: cargo_bin.clone(),
            working_dir: worker.root().path().into(),
            args: vec![
                "test".into(),
                "--offline".into(),
                "--locked".into(),
                "--".into(),
                "--nocapture".into(),
            ],
        };
        let exec_policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                execute: vec![make_cargo_cmd()],
                read: vec![worker.root().path().into()],
                write: vec![target_dir.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let evidence = sandbox::run(
            &make_cargo_cmd(),
            &Scope {
                route: Route::LocalShell,
                read: vec!["Cargo.toml".into(), "Cargo.lock".into(), "src".into()],
                write: vec!["target".into()],
                requires_network: false,
            },
            worker.root(),
            &exec_policy,
            subject,
            Limits {
                timeout: Duration::from_secs(30),
                stdout_bytes: 32 * 1024,
                stderr_bytes: 32 * 1024,
            },
            &cancel,
        )
        .unwrap();
        let stdout = String::from_utf8_lossy(evidence.stdout.content());
        let stderr = String::from_utf8_lossy(evidence.stderr.content());
        assert_eq!(
            evidence.exit.unwrap().code,
            Some(0),
            "cargo test --offline failed inside sandbox!\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("sandbox_cargo_test_runs_confined ... ok"),
            "expected test pass in stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            fs::read(worker.root().path().join("private.txt")).unwrap(),
            b"must-stay-hidden\n"
        );
    }
}
