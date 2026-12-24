//! Dedicated single-threaded Linux kernel sandbox trampoline for `arma-runtime`.
//!
//! Invoked exclusively by [`arma_runtime::sandbox`] on Linux to establish
//! unprivileged namespaces, a minimal pivoted read-only root filesystem,
//! capability clearing, `PR_SET_NO_NEW_PRIVS`, Landlock LSM rules, `RLIMIT_*`
//! ceilings, and a seccomp-BPF syscall filter before executing the target
//! command.

use std::process::ExitCode;

fn main() -> ExitCode {
    arma_runtime::sandbox::run_linux_helper()
}
