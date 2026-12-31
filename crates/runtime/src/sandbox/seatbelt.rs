//! Cross-platform macOS Seatbelt SBPL profile generator, escaper, and macOS
//! `RLIMIT_*` launch wrapper.
//!
//! Profile generation, escaping, and S-expression policy invariants compile and
//! are exhaustively tested on both Linux and macOS so macOS Seatbelt logic is
//! never developed blindly behind `#[cfg(target_os = "macos")]`.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode},
};

use rustix::process::{Resource, Rlimit, geteuid, getrlimit, setrlimit};
use serde::{Deserialize, Serialize};
use tempfile::{Builder as TempBuilder, TempDir};

use crate::{
    permissions,
    sandbox::{
        INTERNAL_LINUX_HELPER_ARG, LaunchContext, MaskedEntry, ResolvedScope, ResourceLimits,
        SandboxError, ScopeKind, ToolProfile, WorkerSlotDirs,
    },
};

pub(crate) const MACOS_RLIMIT_ARG: &str = "--macos-rlimit";
const SPEC_FILE_ARG: &str = "--spec-file";
const MAX_SPEC_BYTES: usize = 1024 * 1024;

/// Keeps temporary Seatbelt profile & rlimit spec files alive until the
/// supervised child exits and is reaped, then removes them on drop.
pub(crate) struct SeatbeltGuard {
    _stage_dir: TempDir,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct PreparedSeatbelt {
    pub(crate) command: Command,
    pub(crate) _guard: SeatbeltGuard,
}

/// Complete immutable inputs to render a deterministic macOS Seatbelt SBPL
/// profile.
#[derive(Debug, Clone)]
pub(crate) struct SeatbeltPlan {
    pub(crate) project_root: PathBuf,
    pub(crate) working_dir: PathBuf,
    pub(crate) executable: PathBuf,
    pub(crate) canonical_executable: PathBuf,
    pub(crate) tool_profile: ToolProfile,
    pub(crate) scopes: Vec<ResolvedScope>,
    pub(crate) masked: Vec<MaskedEntry>,
    pub(crate) excluded_roots: Vec<PathBuf>,
    pub(crate) worker_slot: Option<WorkerSlotDirs>,
    pub(crate) account_home: Option<PathBuf>,
    pub(crate) requires_network: bool,
    pub(crate) proxy_port: Option<u16>,
    pub(crate) extra_tool_exec_dirs: Vec<PathBuf>,
    pub(crate) extra_tool_exec_files: Vec<PathBuf>,
    pub(crate) extra_tool_read_dirs: Vec<PathBuf>,
    pub(crate) cargo_home_denied_creds: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MacOsRlimitSpec {
    profile_path: PathBuf,
    executable: PathBuf,
    args: Vec<String>,
    resources: ResourceLimits,
    uid_process_baseline: u64,
}

/// Escape an absolute UTF-8 filesystem path as an SBPL double-quoted string
/// literal (`"..."`). Rejects NUL bytes and ASCII control characters so paths
/// can never inject directives or break out of SBPL strings.
pub(crate) fn sbpl_string_literal(path: &Path) -> Result<String, SandboxError> {
    let text = path.to_str().ok_or(SandboxError::UnsupportedScope)?;
    if text.is_empty()
        || !path.is_absolute()
        || path.components().any(|c| c == Component::ParentDir)
        || text.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Escape a literal string for use inside an Apple SBPL POSIX ERE regex
/// (`#"..."`). In SBPL `#"..."`, regex escapes use a single backslash (`\.`,
/// `\(`, `\\`), while embedded double quotes are escaped as `\"`.
pub(crate) fn sbpl_regex_literal(text: &str) -> Result<String, SandboxError> {
    if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SandboxError::UnsupportedScope);
    }
    let mut out = String::with_capacity(text.len() + 16);
    out.push_str("#\"");
    for ch in text.chars() {
        match ch {
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
            | '"' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Render a complete, self-contained macOS Seatbelt `(version 1)` SBPL profile.
///
/// Rule ordering obeys Apple Seatbelt's **last-match-wins** semantics:
/// 1. `(deny default)` + `(import "dyld-support.sb")` + `(deny network*)`
/// 2. Process primitives + `SYS_setsid`/`SYS_setpgid` deny + minimal `/dev`
/// 3. Least-privilege tool-profile exec/library allowances
/// 4. Scoped files (`literal`, `file-write-data` only) and directories
///    (`subpath`, `file-write*` enabling new-file creation inside write dirs)
/// 5. Active worker slot `$HOME` and `$TMPDIR` (when allocated)
/// 6. Trailing explicit `(deny ...)` overrides for `.git`, `.arma`, custom
///    excluded paths, masked protected entries inside scoped dirs, secret
///    filename patterns, `$CARGO_HOME/credentials*`, and final network lock
///    (`(deny network*)`, followed solely by `(allow network-outbound (remote tcp "localhost:<port>"))`
///    when a verified host egress proxy is bound).
pub(crate) fn render_seatbelt_profile(plan: &SeatbeltPlan) -> Result<String, SandboxError> {
    let active_proxy_port = if plan.requires_network {
        let port = plan.proxy_port.ok_or(SandboxError::NetworkUnavailable)?;
        if port == 0 {
            return Err(SandboxError::NetworkUnavailable);
        }
        Some(port)
    } else if plan.proxy_port.is_some() {
        return Err(SandboxError::UnsupportedScope);
    } else {
        None
    };
    let mut profile = String::with_capacity(4096);
    profile.push_str(
        "(version 1)\n\
(deny default)\n\
(import \"dyld-support.sb\")\n\
(deny network*)\n\
(allow process-fork)\n\
(allow signal (target self))\n\
(allow signal (target same-sandbox))\n\
(allow process-info-pidinfo (target same-sandbox))\n\
(allow sysctl-read)\n\
(deny syscall-unix (syscall-number SYS_setsid SYS_setpgid))\n\
(allow file-read* file-write-data (literal \"/dev/null\") (literal \"/dev/zero\"))\n\
(allow file-read* (literal \"/dev/urandom\") (literal \"/dev/random\") (literal \"/dev/dtracehelper\"))\n\
(allow file-read-metadata (literal \"/dev\") (literal \"/private\") (literal \"/private/var\") (literal \"/private/tmp\") (literal \"/tmp\") (literal \"/var\"))\n\
(allow file-read-metadata (literal \"/var/select\") (literal \"/var/select/developer_dir\") (literal \"/private/var/select\") (literal \"/private/var/select/developer_dir\"))\n",
    );
    // Public TLS configuration/CA bundles are read-only and required by
    // toolchains (e.g. Cargo/libcurl initializes OpenSSL even with --offline);
    // `/private/etc/ssl/private` is explicitly denied below.
    profile.push_str(
        "(allow file-read-metadata (literal \"/etc\") (literal \"/etc/ssl\") (literal \"/private/etc\") (literal \"/private/etc/ssl\"))\n\
(allow file-read* (subpath \"/private/etc/ssl/certs\") (literal \"/private/etc/ssl/cert.pem\") (literal \"/private/etc/ssl/openssl.cnf\") (literal \"/System/Library/Keychains/SystemRootCertificates.keychain\"))\n",
    );

    // Working directory traversal metadata.
    let cwd_lit = sbpl_string_literal(&plan.working_dir)?;
    writeln!(
        profile,
        "(allow file-read-metadata (literal {cwd_lit}) (path-ancestors {cwd_lit}))"
    )
    .expect("String write");
    // `getcwd(3)` on modern Darwin performs both a metadata and data read on
    // the working directory itself; without the latter, real tools (e.g.
    // Cargo) fail immediately with EPERM. This does not grant recursive read.
    writeln!(profile, "(allow file-read-data (literal {cwd_lit}))").expect("String write");

    // Primary authorized executable (requested path + canonical target).
    let mut exec_literals = BTreeSet::new();
    exec_literals.insert(plan.executable.clone());
    exec_literals.insert(plan.canonical_executable.clone());
    for exe in &exec_literals {
        let lit = sbpl_string_literal(exe)?;
        writeln!(profile, "(allow process-exec (literal {lit}))").expect("String write");
        writeln!(
            profile,
            "(allow file-read* file-map-executable (literal {lit}))"
        )
        .expect("String write");
        writeln!(profile, "(allow file-read-metadata (path-ancestors {lit}))")
            .expect("String write");
    }

    // Tool-profile read-only toolchain/stdlib/helper directories and surgical
    // linker binaries (strictly omitted for `ToolProfile::Bash`).
    if plan.tool_profile != ToolProfile::Bash {
        let mut seen_exec_dirs = BTreeSet::new();
        for dir in &plan.extra_tool_exec_dirs {
            if seen_exec_dirs.insert(dir.clone()) {
                let lit = sbpl_string_literal(dir)?;
                writeln!(
                    profile,
                    "(allow process-exec file-read* file-map-executable (subpath {lit}))"
                )
                .expect("String write");
                writeln!(profile, "(allow file-read-metadata (path-ancestors {lit}))")
                    .expect("String write");
            }
        }
        let mut seen_exec_files = BTreeSet::new();
        for exe in &plan.extra_tool_exec_files {
            if seen_exec_files.insert(exe.clone()) {
                let lit = sbpl_string_literal(exe)?;
                writeln!(
                    profile,
                    "(allow process-exec file-read* file-map-executable (literal {lit}))"
                )
                .expect("String write");
                writeln!(profile, "(allow file-read-metadata (path-ancestors {lit}))")
                    .expect("String write");
            }
        }
        let mut seen_read_dirs = BTreeSet::new();
        for dir in &plan.extra_tool_read_dirs {
            if seen_read_dirs.insert(dir.clone()) {
                let lit = sbpl_string_literal(dir)?;
                writeln!(
                    profile,
                    "(allow file-read* file-map-executable (subpath {lit}))"
                )
                .expect("String write");
                writeln!(profile, "(allow file-read-metadata (path-ancestors {lit}))")
                    .expect("String write");
            }
        }
    }

    let allow_exec_in_write_dirs = plan.tool_profile == ToolProfile::CargoToolchain
        || (matches!(plan.tool_profile, ToolProfile::NativeAgent(_))
            && plan
                .scopes
                .iter()
                .any(|s| s.kind == ScopeKind::Directory && s.writable));

    // Scoped project files and directories.
    for scoped in &plan.scopes {
        let lit = sbpl_string_literal(&scoped.path)?;
        writeln!(profile, "(allow file-read-metadata (path-ancestors {lit}))")
            .expect("String write");
        match (scoped.kind, scoped.writable) {
            (ScopeKind::File, false) => {
                writeln!(profile, "(allow file-read* (literal {lit}))").expect("String write");
            }
            (ScopeKind::File, true) => {
                // Modify existing file contents only; no create/unlink/rename.
                writeln!(
                    profile,
                    "(allow file-read* file-write-data (literal {lit}))"
                )
                .expect("String write");
            }
            (ScopeKind::Directory, false) => {
                writeln!(profile, "(allow file-read* (subpath {lit}))").expect("String write");
            }
            (ScopeKind::Directory, true) => {
                // Full creation/write/unlink/rename strictly within this write-scoped directory.
                writeln!(profile, "(allow file-read* file-write* (subpath {lit}))")
                    .expect("String write");
                if allow_exec_in_write_dirs {
                    writeln!(
                        profile,
                        "(allow process-exec file-map-executable (subpath {lit}))"
                    )
                    .expect("String write");
                }
            }
        }
    }

    // Worker slot `$HOME` and `$TMPDIR` access (strictly scoped to the active
    // lease's private directories; never host `$HOME` or `/tmp`).
    if let Some(slot) = &plan.worker_slot {
        let home_lit = sbpl_string_literal(&slot.home)?;
        let tmp_lit = sbpl_string_literal(&slot.tmp)?;
        writeln!(
            profile,
            "(allow file-read-metadata (path-ancestors {home_lit}) (path-ancestors {tmp_lit}))"
        )
        .expect("String write");
        writeln!(
            profile,
            "(allow file-read* file-write* (subpath {home_lit}) (subpath {tmp_lit}))"
        )
        .expect("String write");
        if allow_exec_in_write_dirs {
            writeln!(
                profile,
                "(allow process-exec file-map-executable (subpath {tmp_lit}))"
            )
            .expect("String write");
        }
    }

    // Dedicated native-agent account home (disjoint from workspace; RW, never executable).
    if let Some(account_home) = &plan.account_home {
        if account_home.starts_with(&plan.project_root)
            || plan.project_root.starts_with(account_home)
        {
            return Err(SandboxError::UnsupportedScope);
        }
        let acct_lit = sbpl_string_literal(account_home)?;
        writeln!(
            profile,
            "(allow file-read-metadata (path-ancestors {acct_lit}))"
        )
        .expect("String write");
        writeln!(
            profile,
            "(allow file-read* file-write* (subpath {acct_lit}))"
        )
        .expect("String write");
    }

    // ---- TRAILING EXPLICIT DENY OVERRIDES (SBPL LAST-MATCH-WINS) ----
    // Protected project metadata & custom exclusions must ALWAYS override any
    // enclosing directory allow rule (including `process-exec` for Cargo).
    let git_dir = sbpl_string_literal(&plan.project_root.join(".git"))?;
    let arma_dir = sbpl_string_literal(&plan.project_root.join(".arma"))?;
    writeln!(
        profile,
        "(deny file-read* file-write* process-exec (subpath {git_dir}) (literal {git_dir}))"
    )
    .expect("String write");
    writeln!(
        profile,
        "(deny file-read* file-write* process-exec (subpath {arma_dir}) (literal {arma_dir}))"
    )
    .expect("String write");

    for excluded in &plan.excluded_roots {
        let lit = sbpl_string_literal(excluded)?;
        writeln!(
            profile,
            "(deny file-read* file-write* process-exec (subpath {lit}) (literal {lit}))"
        )
        .expect("String write");
        if let Some(text) = excluded.to_str() {
            let ci = ere_case_insensitive(text);
            writeln!(
                profile,
                "(deny file-read* file-write* process-exec (regex #\"^{ci}(/.*)?$\"))"
            )
            .expect("String write");
        }
    }

    for masked in &plan.masked {
        let lit = sbpl_string_literal(&masked.path)?;
        if masked.is_dir {
            writeln!(
                profile,
                "(deny file-read* file-write* process-exec (subpath {lit}) (literal {lit}))"
            )
            .expect("String write");
        } else {
            writeln!(
                profile,
                "(deny file-read* file-write* process-exec (literal {lit}))"
            )
            .expect("String write");
        }
    }

    // Deny protected filenames anywhere inside the project root (case-insensitive
    // POSIX ERE to match macOS APFS case-insensitivity and mirror `paths::protected_name`
    // 1:1, blocking both pre-existing and newly-created secret files).
    let root_text = plan
        .project_root
        .to_str()
        .ok_or(SandboxError::UnsupportedScope)?;
    let root_re = sbpl_regex_literal(root_text)?;
    let root_re_inner = &root_re[2..root_re.len() - 1];
    let exact_protected = [
        ".git",
        ".arma",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".gcloud",
        ".azure",
        ".env",
        ".envrc",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        ".vault-token",
        "credentials.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "id_ecdsa_sk",
        "id_ed25519_sk",
    ]
    .into_iter()
    .map(ere_case_insensitive)
    .collect::<Vec<_>>()
    .join("|");
    let stage_prefix = ere_case_insensitive(".arma-write-");
    writeln!(
        profile,
        "(deny file-read* file-write* process-exec (regex #\"^{root_re_inner}/(.+/)?({exact_protected}|{stage_prefix}[^/]*)(/.*)?$\"))"
    )
    .expect("String write");

    let dot_env_dot = ere_case_insensitive(".env.");
    let dot_env_example = ere_case_insensitive(".env.example");
    writeln!(
        profile,
        "(deny file-read* file-write* process-exec (require-all (regex #\"^{root_re_inner}/(.+/)?{dot_env_dot}[^/]+(/.*)?$\") (require-not (regex #\"^{root_re_inner}/(.+/)?{dot_env_example}$\"))))"
    )
    .expect("String write");

    let ext_simple = [
        "pem",
        "key",
        "p12",
        "pfx",
        "local.toml",
        "tfstate",
        "tfstate.backup",
        "tfvars",
        "tfvars.json",
    ]
    .into_iter()
    .map(ere_case_insensitive)
    .collect::<Vec<_>>()
    .join("|");
    let db_ext = ["sqlite", "sqlite3", "db"]
        .into_iter()
        .map(ere_case_insensitive)
        .collect::<Vec<_>>()
        .join("|");
    let db_sidecar = ["-wal", "-shm", "-journal"]
        .into_iter()
        .map(ere_case_insensitive)
        .collect::<Vec<_>>()
        .join("|");
    writeln!(
        profile,
        "(deny file-read* file-write* process-exec (regex #\"^{root_re_inner}/(.+/)?[^/]*\\.({ext_simple}|({db_ext})({db_sidecar})?)(/.*)?$\"))"
    )
    .expect("String write");

    // Never allow reading/writing Cargo publish credentials, Homebrew/local var/etc, or host TLS private keys.
    for cred in &plan.cargo_home_denied_creds {
        let lit = sbpl_string_literal(cred)?;
        writeln!(
            profile,
            "(deny file-read* file-write* process-exec (literal {lit}))"
        )
        .expect("String write");
    }
    for denied_dir in [
        "/opt/homebrew/var",
        "/opt/homebrew/etc",
        "/usr/local/var",
        "/usr/local/etc",
        "/private/etc/ssl/private",
    ] {
        let lit = sbpl_string_literal(Path::new(denied_dir))?;
        writeln!(
            profile,
            "(deny file-read* file-write* process-exec (subpath {lit}) (literal {lit}))"
        )
        .expect("String write");
    }

    // Re-assert full network denial, then (when scoped network is active) open
    // ONLY outbound IPv4 TCP to the host-side allowlisting proxy on
    // `127.0.0.1:<port>` (blocking IPv6 `[::1]:<port>` escapes).
    profile.push_str("(deny network*)\n");
    if let Some(port) = active_proxy_port {
        writeln!(
            profile,
            "(allow network-outbound (remote tcp4 \"localhost:{port}\"))"
        )
        .expect("String write");
    }
    Ok(profile)
}

fn ere_case_insensitive(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() * 4);
    for ch in literal.chars() {
        if ch.is_ascii_alphabetic() {
            out.push('[');
            out.push(ch.to_ascii_uppercase());
            out.push(ch.to_ascii_lowercase());
            out.push(']');
        } else if matches!(
            ch,
            '\\' | '.'
                | '^'
                | '$'
                | '*'
                | '+'
                | '?'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '|'
                | '"'
        ) {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Build the concrete `SeatbeltPlan` for a launch context, discovering only
/// the read-only host toolchain/stdlib prefixes needed for `tool_profile`.
pub(crate) fn build_seatbelt_plan(
    command: &permissions::Command,
    ctx: &LaunchContext<'_>,
) -> SeatbeltPlan {
    let mut extra_exec = Vec::new();
    let mut extra_exec_files = Vec::new();
    let mut extra_read = Vec::new();
    let mut denied_creds = Vec::new();

    match ctx.tool_profile {
        ToolProfile::Bash => {}
        ToolProfile::Git => {
            if let Some(prefix) = ctx
                .canonical_executable
                .parent()
                .and_then(|bin| bin.parent())
            {
                for candidate in [prefix.join("libexec/git-core"), prefix.join("lib/git-core")] {
                    if candidate.is_dir() {
                        extra_exec.push(candidate);
                    }
                }
                let share = prefix.join("share/git-core");
                if share.is_dir() {
                    extra_read.push(share);
                }
            }
            for dir in [
                "/Library/Developer/CommandLineTools/usr/libexec/git-core",
                "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core",
                "/usr/libexec/git-core",
                "/usr/lib/git-core",
            ] {
                let p = Path::new(dir);
                if p.is_dir() {
                    extra_exec.push(p.to_path_buf());
                }
            }
            for bin in [
                "/Library/Developer/CommandLineTools/usr/bin/git",
                "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
            ] {
                let p = Path::new(bin);
                if p.is_file() {
                    extra_exec_files.push(p.to_path_buf());
                }
            }
            // Apple's `/usr/bin/git` tool shim resolves via libxcselect and
            // loads `libxcrun.dylib` from the CommandLineTools developer dir.
            let clt = Path::new("/Library/Developer/CommandLineTools");
            if clt.is_dir() {
                extra_read.push(clt.to_path_buf());
            }
        }
        ToolProfile::Python3 => {
            if let Some(prefix) = ctx
                .canonical_executable
                .parent()
                .and_then(|bin| bin.parent())
            {
                for sub in ["lib", "Frameworks", "share"] {
                    let candidate = prefix.join(sub);
                    if candidate.is_dir() {
                        extra_read.push(candidate);
                    }
                }
            }
            for dir in [
                "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework",
                "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework",
                "/System/Library/Frameworks/Python.framework",
            ] {
                let p = Path::new(dir);
                if p.is_dir() {
                    extra_exec.push(p.to_path_buf());
                }
            }
            for bin in [
                "/Library/Developer/CommandLineTools/usr/bin/python3",
                "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
            ] {
                let p = Path::new(bin);
                if p.is_file() {
                    extra_exec_files.push(p.to_path_buf());
                }
            }
            // Apple's `/usr/bin/python3` tool shim resolves via libxcselect
            // and loads `libxcrun.dylib` from the developer directory.
            let clt = Path::new("/Library/Developer/CommandLineTools");
            if clt.is_dir() {
                extra_read.push(clt.to_path_buf());
            }
        }
        ToolProfile::CargoToolchain => {
            let cargo_home = crate::sandbox::resolve_host_cargo_home();
            if let Some(prefix) = ctx
                .canonical_executable
                .parent()
                .and_then(|bin| bin.parent())
                && prefix != Path::new("/usr")
                && prefix != Path::new("/")
                && cargo_home.as_deref() != Some(prefix)
                && prefix.file_name() != Some(std::ffi::OsStr::new(".cargo"))
            {
                extra_exec.push(prefix.to_path_buf());
            } else if let Some(bin_dir) = ctx.canonical_executable.parent()
                && bin_dir != Path::new("/usr/bin")
                && bin_dir != Path::new("/bin")
            {
                extra_exec.push(bin_dir.to_path_buf());
            }
            if let Some(rustup_home) = crate::sandbox::resolve_rustup_home(ctx.canonical_executable)
            {
                extra_exec.push(rustup_home);
            }
            if let Some(cargo_home) = cargo_home {
                let bin = cargo_home.join("bin");
                if bin.is_dir() {
                    extra_exec.push(bin);
                }
                let registry = cargo_home.join("registry");
                if registry.is_dir() {
                    extra_read.push(registry);
                }
                denied_creds.push(cargo_home.join("credentials"));
                denied_creds.push(cargo_home.join("credentials.toml"));
            }
            for dir in [
                "/Library/Developer/CommandLineTools",
                "/Applications/Xcode.app/Contents/Developer",
            ] {
                let p = Path::new(dir);
                if p.is_dir() {
                    extra_exec.push(p.to_path_buf());
                }
            }
            // Surgical linker & xcrun stubs (never allow `(subpath "/usr/bin")`).
            for tool in [
                "/usr/bin/cc",
                "/usr/bin/clang",
                "/usr/bin/ld",
                "/usr/bin/ar",
                "/usr/bin/as",
                "/usr/bin/nm",
                "/usr/bin/ranlib",
                "/usr/bin/strip",
                "/usr/bin/xcrun",
                "/usr/bin/dsymutil",
                "/usr/bin/lipo",
            ] {
                let p = Path::new(tool);
                if p.is_file() {
                    extra_exec_files.push(p.to_path_buf());
                }
            }
            for dir in [
                "/usr/lib",
                "/usr/include",
                "/System/Library/Frameworks",
                "/System/Library/PrivateFrameworks",
            ] {
                let p = Path::new(dir);
                if p.is_dir() {
                    extra_read.push(p.to_path_buf());
                }
            }
        }
        ToolProfile::NativeAgent(_) => {
            for dir in [
                "/bin",
                "/usr/bin",
                "/usr/libexec",
                "/Library/Developer/CommandLineTools",
                "/Applications/Xcode.app/Contents/Developer",
            ] {
                let p = Path::new(dir);
                if p.is_dir() {
                    extra_exec.push(p.to_path_buf());
                }
            }
            // Narrow Homebrew and `/usr/local` strictly to binary/library
            // subtrees so `var/` databases and `etc/` secrets are never exposed.
            for prefix in ["/usr/local", "/opt/homebrew"] {
                let base = Path::new(prefix);
                for sub in ["bin", "lib", "libexec", "Cellar", "opt", "Frameworks"] {
                    let p = base.join(sub);
                    if p.is_dir() {
                        extra_exec.push(p);
                    }
                }
                for sub in ["share", "include"] {
                    let p = base.join(sub);
                    if p.is_dir() {
                        extra_read.push(p);
                    }
                }
            }
            for candidate in [&command.executable, ctx.canonical_executable] {
                if let Some(bin_dir) = candidate.parent()
                    && bin_dir.file_name() == Some(std::ffi::OsStr::new("bin"))
                    && let Some(prefix) = bin_dir.parent()
                    && crate::sandbox::is_safe_native_tool_prefix(
                        prefix,
                        ctx.project_root,
                        ctx.account_home,
                    )
                {
                    for sub in ["bin", "lib", "lib64", "libexec"] {
                        let d = prefix.join(sub);
                        if d.is_dir() {
                            extra_exec.push(d);
                        }
                    }
                    let share = prefix.join("share");
                    if share.is_dir() {
                        extra_read.push(share);
                    }
                }
            }
            if let Some(rustup_home) = crate::sandbox::resolve_rustup_home(ctx.canonical_executable)
            {
                extra_exec.push(rustup_home);
            }
            if let Some(cargo_home) = crate::sandbox::resolve_host_cargo_home() {
                let bin = cargo_home.join("bin");
                if bin.is_dir() {
                    extra_exec.push(bin);
                }
                let registry = cargo_home.join("registry");
                if registry.is_dir() {
                    extra_read.push(registry);
                }
                denied_creds.push(cargo_home.join("credentials"));
                denied_creds.push(cargo_home.join("credentials.toml"));
            }
            for dir in [
                "/usr/lib",
                "/usr/share",
                "/usr/include",
                "/System/Library/Frameworks",
                "/System/Library/PrivateFrameworks",
            ] {
                let p = Path::new(dir);
                if p.is_dir() {
                    extra_read.push(p.to_path_buf());
                }
            }
        }
    }

    SeatbeltPlan {
        project_root: ctx.project_root.to_path_buf(),
        working_dir: command.working_dir.clone(),
        executable: command.executable.clone(),
        canonical_executable: ctx.canonical_executable.to_path_buf(),
        tool_profile: ctx.tool_profile,
        scopes: ctx.scopes.to_vec(),
        masked: ctx.masked.to_vec(),
        excluded_roots: ctx.excluded_roots.to_vec(),
        worker_slot: ctx.worker_slot.cloned(),
        account_home: ctx.account_home.map(Path::to_path_buf),
        requires_network: ctx.requires_network,
        proxy_port: ctx.net_proxy.map(|p| p.client_proxy_port),
        extra_tool_exec_dirs: extra_exec,
        extra_tool_exec_files: extra_exec_files,
        extra_tool_read_dirs: extra_read,
        cargo_home_denied_creds: denied_creds,
    }
}

/// Prepare a macOS Seatbelt launch command backed by a private `0o600` `-f`
/// profile file (supporting >64 paths without argv overflow) and pre-exec
/// `RLIMIT_*` enforcement (via `arma-sandbox --macos-rlimit` or POSIX `sh`
/// `ulimit` fallback).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn prepare_launch(
    command: &permissions::Command,
    ctx: &LaunchContext<'_>,
) -> Result<PreparedSeatbelt, SandboxError> {
    let plan = build_seatbelt_plan(command, ctx);
    let profile_text = render_seatbelt_profile(&plan)?;

    let stage_dir = TempBuilder::new()
        .prefix(".arma-seatbelt-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| SandboxError::BackendUnavailable)?;
    let profile_path = stage_dir.path().join("profile.sb");
    let mut profile_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&profile_path)
        .map_err(|_| SandboxError::BackendUnavailable)?;
    profile_file
        .write_all(profile_text.as_bytes())
        .and_then(|()| profile_file.flush())
        .map_err(|_| SandboxError::BackendUnavailable)?;
    drop(profile_file);

    let baseline_procs = count_uid_processes();
    let launch = if let Some(helper) = resolve_macos_rlimit_helper() {
        let spec = MacOsRlimitSpec {
            profile_path: profile_path.clone(),
            executable: command.executable.clone(),
            args: command.args.clone(),
            resources: ctx.resources,
            uid_process_baseline: baseline_procs,
        };
        let payload = serde_json::to_vec(&spec).map_err(|_| SandboxError::UnsupportedScope)?;
        if payload.len() > MAX_SPEC_BYTES {
            return Err(SandboxError::UnsupportedScope);
        }
        let spec_path = stage_dir.path().join("rlimit.json");
        let mut spec_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&spec_path)
            .map_err(|_| SandboxError::BackendUnavailable)?;
        spec_file
            .write_all(&payload)
            .and_then(|()| spec_file.flush())
            .map_err(|_| SandboxError::BackendUnavailable)?;
        drop(spec_file);
        let mut cmd = helper;
        cmd.arg(MACOS_RLIMIT_ARG).arg(SPEC_FILE_ARG).arg(spec_path);
        cmd
    } else {
        build_posix_ulimit_sandbox_exec(
            &profile_path,
            &command.executable,
            &command.args,
            ctx.resources,
            baseline_procs,
        )
    };

    Ok(PreparedSeatbelt {
        command: launch,
        _guard: SeatbeltGuard {
            _stage_dir: stage_dir,
        },
    })
}

fn build_posix_ulimit_sandbox_exec(
    profile_path: &Path,
    executable: &Path,
    args: &[String],
    resources: ResourceLimits,
    baseline_procs: u64,
) -> Command {
    let core = clamp_rlimit(Resource::Core, resources.max_core_bytes);
    let cpu = clamp_rlimit(Resource::Cpu, resources.max_cpu_seconds);
    let fsize_blocks = clamp_rlimit(Resource::Fsize, resources.max_file_size_bytes) / 512;
    let nofile = clamp_rlimit(Resource::Nofile, resources.max_open_files);
    let nproc = clamp_rlimit(
        Resource::Nproc,
        baseline_procs.saturating_add(resources.max_processes),
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(
            "ulimit -c \"$1\" && ulimit -t \"$2\" && ulimit -f \"$3\" && ulimit -n \"$4\" && ulimit -u \"$5\" && shift 5 && exec /usr/bin/sandbox-exec \"$@\"",
        )
        .arg("arma-rlimit")
        .arg(core.to_string())
        .arg(cpu.to_string())
        .arg(fsize_blocks.max(1).to_string())
        .arg(nofile.to_string())
        .arg(nproc.to_string())
        .arg("-f")
        .arg(profile_path)
        .arg(executable)
        .args(args);
    cmd
}

/// Apply locked `RLIMIT_*` ceilings in-process and `exec` `/usr/bin/sandbox-exec`.
/// Compiled on all Unix targets so macOS helper logic is verified by Linux CI.
pub(crate) fn run_macos_rlimit_helper() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let first = match first.as_deref().and_then(|s| s.to_str()) {
        Some(INTERNAL_LINUX_HELPER_ARG) => args.next(),
        _ => first,
    };
    let result = match first.as_deref().and_then(|s| s.to_str()) {
        Some(MACOS_RLIMIT_ARG) => match (
            args.next().as_deref().and_then(|s| s.to_str()),
            args.next(),
            args.next(),
        ) {
            (Some(SPEC_FILE_ARG), Some(spec_path), None) => {
                exec_with_rlimits(Path::new(&spec_path))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected --macos-rlimit --spec-file <path>",
            )),
        },
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid macos sandbox helper invocation",
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "arma-sandbox: {error}");
            ExitCode::from(125)
        }
    }
}

fn exec_with_rlimits(spec_path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(spec_path)?;
    if !meta.file_type().is_file() || meta.len() as usize > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid macos rlimit spec file",
        ));
    }
    let mut raw = Vec::new();
    fs::File::open(spec_path)?
        .take((MAX_SPEC_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "macos rlimit spec exceeds limit",
        ));
    }
    let spec: MacOsRlimitSpec = serde_json::from_slice(&raw)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if !spec.profile_path.is_absolute() || !spec.executable.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "profile_path and executable must be absolute",
        ));
    }
    apply_posix_rlimits(spec.resources, spec.uid_process_baseline)?;
    let err = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&spec.profile_path)
        .arg(&spec.executable)
        .args(&spec.args)
        .exec();
    Err(err)
}

pub(crate) fn apply_posix_rlimits(
    resources: ResourceLimits,
    uid_process_baseline: u64,
) -> io::Result<()> {
    let nproc_ceiling = uid_process_baseline.saturating_add(resources.max_processes);
    let pairs = [
        (Resource::Core, resources.max_core_bytes),
        (Resource::Cpu, resources.max_cpu_seconds),
        (Resource::Fsize, resources.max_file_size_bytes),
        (Resource::Nofile, resources.max_open_files),
        (Resource::Data, resources.max_data_bytes),
        (Resource::As, resources.max_address_space_bytes),
        (Resource::Nproc, nproc_ceiling),
    ];
    for (resource, desired) in pairs {
        let clamped = clamp_rlimit(resource, desired);
        if let Err(error) = setrlimit(
            resource,
            Rlimit {
                current: Some(clamped),
                maximum: Some(clamped),
            },
        ) {
            // Modern macOS rejects finite RLIMIT_AS / RLIMIT_DATA with EINVAL
            // (the kernel exposes them as unlimited and unsupported). Keep the
            // other hard ceilings and the Seatbelt profile fail-closed; only
            // these two kernel-unsupported resources may be skipped there.
            #[cfg(target_os = "macos")]
            if error == rustix::io::Errno::INVAL
                && matches!(resource, Resource::Data | Resource::As)
            {
                continue;
            }
            return Err(io::Error::from(error));
        }
    }
    Ok(())
}

pub(crate) fn clamp_rlimit(resource: Resource, desired: u64) -> u64 {
    let current = getrlimit(resource);
    match current.maximum {
        Some(hard) => desired.min(hard),
        None => desired,
    }
}

fn is_trusted_helper(path: &Path) -> bool {
    let Ok(canonical) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canonical) else {
        return false;
    };
    let mode = meta.permissions().mode();
    let euid = geteuid().as_raw();
    use std::os::unix::fs::MetadataExt;
    meta.is_file()
        && (mode & 0o111) != 0
        && (mode & 0o002) == 0
        && (meta.uid() == 0 || meta.uid() == euid)
}

fn resolve_macos_rlimit_helper() -> Option<Command> {
    if let Some(explicit) = std::env::var_os("ARMA_SANDBOX_HELPER") {
        let path = PathBuf::from(explicit);
        if path.is_absolute() && is_trusted_helper(&path) {
            return Some(Command::new(path));
        }
        return None;
    }
    if let Some(cargo_bin) = option_env!("CARGO_BIN_EXE_arma-sandbox") {
        let path = PathBuf::from(cargo_bin);
        if path.is_absolute() && is_trusted_helper(&path) {
            return Some(Command::new(path));
        }
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join("arma-sandbox");
            if is_trusted_helper(&sibling) {
                return Some(Command::new(sibling));
            }
            if let Some(parent) = dir.parent() {
                let target_bin = parent.join("arma-sandbox");
                if is_trusted_helper(&target_bin) {
                    return Some(Command::new(target_bin));
                }
            }
        }
        if current
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == "arma")
            && is_trusted_helper(&current)
        {
            let mut cmd = Command::new(current);
            cmd.arg(INTERNAL_LINUX_HELPER_ARG);
            return Some(cmd);
        }
    }
    None
}

fn count_uid_processes() -> u64 {
    let uid = geteuid().as_raw();
    let output = Command::new("/bin/ps")
        .args(["-u", &uid.to_string(), "-o", "pid="])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let count = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count() as u64;
            count.max(1)
        }
        _ => 128,
    }
}

/// Live behavioral probe verifying macOS Seatbelt + `RLIMIT_*` enforcement
/// (allowed file write, read-only deny, unscoped deny, write-dir creation,
/// ungranted executable deny, `ulimit -c == 0`).
#[cfg(target_os = "macos")]
pub(crate) fn probe() -> Result<bool, Box<dyn std::error::Error>> {
    use std::time::Duration;
    let temporary = tempfile::tempdir()?;
    let base = temporary.path().canonicalize()?;
    let workdir = base.join("work");
    let write_dir = workdir.join("out_dir");
    let masked_dir = write_dir.join("secret_sub");
    fs::create_dir_all(&masked_dir)?;
    let allowed = workdir.join("allowed");
    let readable = workdir.join("readable");
    let blocked = workdir.join("blocked");
    let masked_env = write_dir.join(".env");
    let masked_nested = masked_dir.join("token");
    let outside = base.join("outside");
    fs::write(&allowed, b"initial")?;
    fs::write(&readable, b"readonly\n")?;
    fs::write(&blocked, b"untouched")?;
    fs::write(&masked_env, b"TOP_SECRET=1\n")?;
    fs::write(&masked_nested, b"SUB_SECRET=1\n")?;
    fs::write(&outside, b"external")?;

    let command = permissions::Command {
        executable: PathBuf::from("/bin/bash"),
        working_dir: workdir.clone(),
        args: vec![
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            r#"
set -e
read -r line < readable
[ "$line" = "readonly" ]
printf ok > allowed
printf created > out_dir/new_file
if (printf bad > readable) 2>/dev/null; then exit 10; fi
if (read -r x < blocked) 2>/dev/null; then exit 11; fi
if (printf bad > blocked) 2>/dev/null; then exit 12; fi
if (printf bad > ../outside) 2>/dev/null; then exit 13; fi
if (printf bad > new_in_root) 2>/dev/null; then exit 14; fi
if (read -r s < out_dir/.env) 2>/dev/null; then exit 18; fi
if (printf bad > out_dir/.env) 2>/dev/null; then exit 19; fi
if (read -r s < out_dir/secret_sub/token) 2>/dev/null; then exit 20; fi
if (printf bad > out_dir/secret_sub/new) 2>/dev/null; then exit 21; fi
if (/usr/bin/env) 2>/dev/null; then exit 15; fi
[ "$(ulimit -c)" = "0" ] || exit 16
if (ulimit -c unlimited) 2>/dev/null; then exit 17; fi
exit 0
"#
            .into(),
        ],
    };
    let limits = crate::subprocess::Limits {
        timeout: Duration::from_secs(5),
        stdout_bytes: 512,
        stderr_bytes: 2048,
    };
    let scopes = vec![
        ResolvedScope {
            path: readable.clone(),
            kind: ScopeKind::File,
            writable: false,
        },
        ResolvedScope {
            path: allowed.clone(),
            kind: ScopeKind::File,
            writable: true,
        },
        ResolvedScope {
            path: write_dir.clone(),
            kind: ScopeKind::Directory,
            writable: true,
        },
    ];
    let masked = vec![
        MaskedEntry {
            path: masked_env.clone(),
            is_dir: false,
        },
        MaskedEntry {
            path: masked_dir.clone(),
            is_dir: true,
        },
    ];
    let canon_bash = fs::canonicalize("/bin/bash")?;
    let ctx = LaunchContext {
        project_root: &workdir,
        tool_profile: ToolProfile::Bash,
        canonical_executable: &canon_bash,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &[],
        worker_slot: None,
        account_home: None,
        requires_network: false,
        net_proxy: None,
        inherit_stdin: false,
        resources: ResourceLimits::for_limits(limits, ToolProfile::Bash),
    };
    let prepared = prepare_launch(&command, &ctx)?;
    let evidence = crate::subprocess::supervise_with_env(
        prepared.command,
        &workdir,
        limits,
        &crate::subprocess::Cancellation::default(),
        &[],
    )?;
    drop(prepared._guard);

    Ok(evidence.exit.and_then(|exit| exit.code) == Some(0)
        && fs::read(&allowed)? == b"ok"
        && fs::read(write_dir.join("new_file"))? == b"created"
        && fs::read(&readable)? == b"readonly\n"
        && fs::read(&blocked)? == b"untouched"
        && fs::read(&masked_env)? == b"TOP_SECRET=1\n"
        && fs::read(&masked_nested)? == b"SUB_SECRET=1\n"
        && fs::read(&outside)? == b"external"
        && !workdir.join("new_in_root").exists())
}

/// Live behavioral probe verifying macOS Seatbelt native-agent confinement
/// (duplex stdio piping, ReadOnly workspace, `.git`/`.arma`/`.env`/external
/// deny, disjoint writable non-executable `account_home`, and offline network lock).
#[cfg(target_os = "macos")]
pub(crate) fn probe_native() -> Result<bool, Box<dyn std::error::Error>> {
    use crate::sandbox::NativeAgentKind;
    use crate::subprocess::PipedProcess;

    let temporary = tempfile::tempdir()?;
    let base = temporary.path().canonicalize()?;
    let workspace = base.join("workspace");
    let git_dir = workspace.join(".git");
    let arma_dir = workspace.join(".arma");
    let account_home = base.join("account_home");
    let tmp_dir = base.join("tmp");
    let slot_home = base.join("slot_home");
    for dir in [&git_dir, &arma_dir, &account_home, &tmp_dir, &slot_home] {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let allowed = workspace.join("allowed.txt");
    let env_secret = workspace.join(".env");
    let git_head = git_dir.join("HEAD");
    let arma_state = arma_dir.join("state");
    let outside = base.join("outside_secret");
    fs::write(&allowed, b"workspace-ok\n")?;
    fs::write(&env_secret, b"ENV_SECRET=1\n")?;
    fs::write(&git_head, b"ref: refs/heads/main\n")?;
    fs::write(&arma_state, b"journal\n")?;
    fs::write(&outside, b"EXTERNAL_SECRET\n")?;

    let probe_script = r#"
set -e
IFS= read -r ping
[ "$ping" = "PING" ]
IFS= read -r line < allowed.txt
[ "$line" = "workspace-ok" ]
if (printf bad > allowed.txt) 2>/dev/null; then exit 10; fi
if (printf bad > created.txt) 2>/dev/null; then exit 11; fi
if (cat .env) 2>/dev/null; then exit 12; fi
if (cat .git/HEAD) 2>/dev/null; then exit 13; fi
if (cat .arma/state) 2>/dev/null; then exit 14; fi
if (cat ../outside_secret) 2>/dev/null; then exit 15; fi
printf 'acct-ok' > "$CODEX_HOME/probe.out"
printf '#!/bin/sh\nexit 0\n' > "$CODEX_HOME/noexec.sh"
chmod 700 "$CODEX_HOME/noexec.sh"
if ("$CODEX_HOME/noexec.sh") 2>/dev/null; then exit 16; fi
printf 'PONG\n'
"#;
    let sh_path = PathBuf::from("/bin/sh");
    let canon_sh = fs::canonicalize(&sh_path)?;
    let command = permissions::Command {
        executable: sh_path,
        working_dir: workspace.clone(),
        args: vec!["-c".into(), probe_script.into()],
    };
    let scopes = vec![ResolvedScope {
        path: workspace.clone(),
        kind: ScopeKind::Directory,
        writable: false,
    }];
    let masked = vec![
        MaskedEntry {
            path: git_dir,
            is_dir: true,
        },
        MaskedEntry {
            path: arma_dir,
            is_dir: true,
        },
        MaskedEntry {
            path: env_secret.clone(),
            is_dir: false,
        },
    ];
    let slot = WorkerSlotDirs {
        home: slot_home,
        tmp: tmp_dir,
    };
    let ctx = LaunchContext {
        project_root: &workspace,
        tool_profile: ToolProfile::NativeAgent(NativeAgentKind::Codex),
        canonical_executable: &canon_sh,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &[],
        worker_slot: Some(&slot),
        account_home: Some(&account_home),
        requires_network: false,
        net_proxy: None,
        inherit_stdin: true,
        resources: ResourceLimits::for_native_agent(false),
    };
    let mut prepared = prepare_launch(&command, &ctx)?;
    prepared
        .command
        .current_dir(&workspace)
        .env_clear()
        .env("HOME", &slot.home)
        .env("CODEX_HOME", &account_home)
        .env("TMPDIR", &slot.tmp)
        .env("PATH", "/usr/bin:/bin");

    let (mut proc_handle, mut stdin, stdout) = PipedProcess::spawn(prepared.command)?;
    stdin.write_all(b"PING\n")?;
    stdin.flush()?;
    drop(stdin);
    let mut out = Vec::new();
    stdout.take(256).read_to_end(&mut out)?;
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < wait_deadline {
        match proc_handle.leader_exited() {
            Ok(true) | Err(_) => break,
            Ok(false) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    let exit = proc_handle.terminate()?;
    drop(prepared._guard);

    Ok(exit.code == Some(0)
        && out == b"PONG\n"
        && fs::read(account_home.join("probe.out"))? == b"acct-ok"
        && fs::read(&allowed)? == b"workspace-ok\n"
        && fs::read(&env_secret)? == b"ENV_SECRET=1\n"
        && fs::read(&outside)? == b"EXTERNAL_SECRET\n"
        && !workspace.join("created.txt").exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strict SBPL S-expression parser verifying balanced parentheses, valid
    /// UTF-8 string/regex escapes, and extracting top-level rule lists for
    /// mechanical last-match-wins policy evaluation.
    #[derive(Debug, PartialEq, Eq)]
    enum SExpr {
        Atom(String),
        Str(String),
        Regex(String),
        List(Vec<SExpr>),
    }

    fn parse_sbpl(input: &str) -> Result<Vec<SExpr>, String> {
        let bytes = input.as_bytes();
        let mut idx = 0usize;
        let mut top = Vec::new();
        while idx < bytes.len() {
            skip_ws(bytes, &mut idx);
            if idx >= bytes.len() {
                break;
            }
            top.push(parse_expr(bytes, &mut idx)?);
        }
        Ok(top)
    }

    fn skip_ws(bytes: &[u8], idx: &mut usize) {
        while *idx < bytes.len() {
            match bytes[*idx] {
                b' ' | b'\t' | b'\n' | b'\r' => *idx += 1,
                b';' => {
                    while *idx < bytes.len() && bytes[*idx] != b'\n' {
                        *idx += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn parse_expr(bytes: &[u8], idx: &mut usize) -> Result<SExpr, String> {
        skip_ws(bytes, idx);
        if *idx >= bytes.len() {
            return Err("unexpected EOF".into());
        }
        match bytes[*idx] {
            b'(' => {
                *idx += 1;
                let mut items = Vec::new();
                loop {
                    skip_ws(bytes, idx);
                    if *idx >= bytes.len() {
                        return Err("unterminated list".into());
                    }
                    if bytes[*idx] == b')' {
                        *idx += 1;
                        return Ok(SExpr::List(items));
                    }
                    items.push(parse_expr(bytes, idx)?);
                }
            }
            b')' => Err(format!("unexpected ')' at byte {idx}")),
            b'"' => Ok(SExpr::Str(parse_quoted(bytes, idx, false)?)),
            b'#' if *idx + 1 < bytes.len() && bytes[*idx + 1] == b'"' => {
                *idx += 1;
                Ok(SExpr::Regex(parse_quoted(bytes, idx, true)?))
            }
            _ => {
                let start = *idx;
                while *idx < bytes.len()
                    && !matches!(bytes[*idx], b' ' | b'\t' | b'\n' | b'\r' | b'(' | b')')
                {
                    *idx += 1;
                }
                let atom = std::str::from_utf8(&bytes[start..*idx])
                    .map_err(|e| e.to_string())?
                    .to_string();
                Ok(SExpr::Atom(atom))
            }
        }
    }

    fn parse_quoted(bytes: &[u8], idx: &mut usize, raw_regex: bool) -> Result<String, String> {
        assert_eq!(bytes[*idx], b'"');
        *idx += 1;
        let mut out = Vec::new();
        while *idx < bytes.len() {
            let b = bytes[*idx];
            *idx += 1;
            match b {
                b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                b'\\' => {
                    if *idx >= bytes.len() {
                        return Err("unterminated escape".into());
                    }
                    let esc = bytes[*idx];
                    *idx += 1;
                    if raw_regex && esc != b'"' {
                        out.push(b'\\');
                    }
                    out.push(esc);
                }
                b'\n' | b'\r' => return Err("raw newline inside SBPL string".into()),
                other => out.push(other),
            }
        }
        Err("unterminated string".into())
    }

    /// Mechanical Apple Seatbelt last-match-wins evaluator over parsed SBPL AST.
    fn op_matches(rule_op: &str, query_op: &str) -> bool {
        if rule_op == "default" || rule_op == query_op {
            return true;
        }
        if let Some(prefix) = rule_op.strip_suffix('*') {
            return query_op.starts_with(prefix);
        }
        false
    }

    fn posix_ere_matches(pattern: &str, candidate: &str) -> bool {
        use std::process::Stdio;
        let grep = if Path::new("/usr/bin/grep").is_file() {
            "/usr/bin/grep"
        } else {
            "/bin/grep"
        };
        let mut child = Command::new(grep)
            .args(["-E", "-q", "--", pattern])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("POSIX grep -E available for ERE verification");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(candidate.as_bytes());
            let _ = stdin.write_all(b"\n");
        }
        let status = child.wait().unwrap();
        assert_ne!(
            status.code(),
            Some(2),
            "invalid POSIX ERE pattern rejected by grep -E: {pattern}"
        );
        status.success()
    }

    fn filter_matches(filter: &SExpr, path: &str) -> bool {
        let SExpr::List(items) = filter else {
            return false;
        };
        let Some(SExpr::Atom(kind)) = items.first() else {
            return false;
        };
        match kind.as_str() {
            "literal" => matches!(items.get(1), Some(SExpr::Str(s)) if s == path),
            "subpath" => match items.get(1) {
                Some(SExpr::Str(base)) => {
                    path == base
                        || path
                            .strip_prefix(base.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                }
                _ => false,
            },
            "path-ancestors" => match items.get(1) {
                Some(SExpr::Str(target)) => {
                    target
                        .strip_prefix(path)
                        .is_some_and(|rest| rest.starts_with('/'))
                        || (path == "/" && target.starts_with('/'))
                }
                _ => false,
            },
            "regex" => {
                matches!(items.get(1), Some(SExpr::Regex(re)) if posix_ere_matches(re, path))
            }
            "remote" => match (items.get(1), items.get(2)) {
                (Some(SExpr::Atom(proto)), Some(SExpr::Str(addr))) => {
                    path == format!("{proto}:{addr}")
                }
                _ => false,
            },
            "require-all" => items[1..].iter().all(|sub| filter_matches(sub, path)),
            "require-any" => items[1..].iter().any(|sub| filter_matches(sub, path)),
            "require-not" => items.get(1).is_some_and(|sub| !filter_matches(sub, path)),
            _ => false,
        }
    }

    fn evaluate_sbpl(ast: &[SExpr], query_op: &str, path: &str) -> bool {
        let mut allowed = false;
        for expr in ast {
            let SExpr::List(items) = expr else {
                continue;
            };
            let Some(SExpr::Atom(action)) = items.first() else {
                continue;
            };
            let decision = match action.as_str() {
                "allow" => true,
                "deny" => false,
                _ => continue,
            };
            let mut ops = Vec::new();
            let mut filters = Vec::new();
            for item in &items[1..] {
                match item {
                    SExpr::Atom(op) => ops.push(op.as_str()),
                    SExpr::List(_) => filters.push(item),
                    _ => {}
                }
            }
            if !ops.iter().any(|op| op_matches(op, query_op)) {
                continue;
            }
            let matched = if filters.is_empty() {
                true
            } else {
                filters.iter().any(|f| filter_matches(f, path))
            };
            if matched {
                allowed = decision;
            }
        }
        allowed
    }

    fn sample_plan(tool_profile: ToolProfile) -> SeatbeltPlan {
        SeatbeltPlan {
            project_root: PathBuf::from("/tmp/ws/proj (1)"),
            working_dir: PathBuf::from("/tmp/ws/proj (1)"),
            executable: match tool_profile {
                ToolProfile::Bash => PathBuf::from("/bin/bash"),
                ToolProfile::Git => PathBuf::from("/usr/bin/git"),
                ToolProfile::Python3 => PathBuf::from("/usr/bin/python3"),
                ToolProfile::CargoToolchain => PathBuf::from("/opt/cargo/bin/cargo"),
                ToolProfile::NativeAgent(_) => PathBuf::from("/usr/local/bin/codex"),
            },
            canonical_executable: match tool_profile {
                ToolProfile::Bash => PathBuf::from("/bin/bash"),
                ToolProfile::Git => PathBuf::from("/usr/bin/git"),
                ToolProfile::Python3 => PathBuf::from("/usr/bin/python3.12"),
                ToolProfile::CargoToolchain => {
                    PathBuf::from("/opt/rustup/toolchains/1.89.0/bin/cargo")
                }
                ToolProfile::NativeAgent(_) => PathBuf::from("/usr/local/lib/codex/bin/codex"),
            },
            tool_profile,
            scopes: vec![
                ResolvedScope {
                    path: PathBuf::from("/tmp/ws/proj (1)/input"),
                    kind: ScopeKind::File,
                    writable: false,
                },
                ResolvedScope {
                    path: PathBuf::from("/tmp/ws/proj (1)/quoted \" path\\x"),
                    kind: ScopeKind::File,
                    writable: true,
                },
                ResolvedScope {
                    path: PathBuf::from("/tmp/ws/proj (1)/build"),
                    kind: ScopeKind::Directory,
                    writable: true,
                },
                ResolvedScope {
                    path: PathBuf::from("/tmp/ws/proj (1)/docs"),
                    kind: ScopeKind::Directory,
                    writable: false,
                },
            ],
            masked: vec![MaskedEntry {
                path: PathBuf::from("/tmp/ws/proj (1)/build/.env"),
                is_dir: false,
            }],
            excluded_roots: vec![PathBuf::from("/tmp/ws/proj (1)/secrets")],
            worker_slot: Some(WorkerSlotDirs {
                home: PathBuf::from("/tmp/slots/lease-1/home"),
                tmp: PathBuf::from("/tmp/slots/lease-1/tmp"),
            }),
            account_home: None,
            requires_network: false,
            proxy_port: None,
            extra_tool_exec_dirs: match tool_profile {
                ToolProfile::Bash => vec![],
                ToolProfile::Git => vec![PathBuf::from("/usr/lib/git-core")],
                ToolProfile::Python3 => vec![],
                ToolProfile::CargoToolchain => vec![
                    PathBuf::from("/opt/rustup/toolchains/1.89.0"),
                    PathBuf::from("/Library/Developer/CommandLineTools"),
                ],
                ToolProfile::NativeAgent(_) => vec![
                    PathBuf::from("/bin"),
                    PathBuf::from("/usr/bin"),
                    PathBuf::from("/usr/local"),
                ],
            },
            extra_tool_exec_files: match tool_profile {
                ToolProfile::CargoToolchain => vec![PathBuf::from("/usr/bin/cc")],
                _ => vec![],
            },
            extra_tool_read_dirs: match tool_profile {
                ToolProfile::Python3 => vec![PathBuf::from("/usr/lib/python3.12")],
                ToolProfile::CargoToolchain => vec![PathBuf::from("/opt/cargo/registry")],
                ToolProfile::NativeAgent(_) => vec![PathBuf::from("/usr/share")],
                _ => vec![],
            },
            cargo_home_denied_creds: match tool_profile {
                ToolProfile::CargoToolchain | ToolProfile::NativeAgent(_) => vec![
                    PathBuf::from("/opt/cargo/credentials"),
                    PathBuf::from("/opt/cargo/credentials.toml"),
                ],
                _ => vec![],
            },
        }
    }

    #[test]
    fn seatbelt_profile_parses_cleanly_and_enforces_last_match_wins_precedence() {
        for profile_kind in [
            ToolProfile::Bash,
            ToolProfile::Git,
            ToolProfile::Python3,
            ToolProfile::CargoToolchain,
        ] {
            let plan = sample_plan(profile_kind);
            let rendered = render_seatbelt_profile(&plan).unwrap();
            let ast = parse_sbpl(&rendered).unwrap_or_else(|e| {
                panic!("SBPL parse error for {profile_kind:?}: {e}\n{rendered}")
            });
            assert!(ast.len() > 10);
            assert_eq!(
                ast[0],
                SExpr::List(vec![SExpr::Atom("version".into()), SExpr::Atom("1".into())])
            );
            assert_eq!(
                ast[1],
                SExpr::List(vec![
                    SExpr::Atom("deny".into()),
                    SExpr::Atom("default".into())
                ])
            );
            // Final rule must re-assert offline network denial.
            assert_eq!(
                ast.last().unwrap(),
                &SExpr::List(vec![
                    SExpr::Atom("deny".into()),
                    SExpr::Atom("network*".into())
                ])
            );
            assert!(!evaluate_sbpl(&ast, "network-outbound", ""));

            // Scoped read-only file: readable, never writable.
            assert!(evaluate_sbpl(
                &ast,
                "file-read-data",
                "/tmp/ws/proj (1)/input"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-write-data",
                "/tmp/ws/proj (1)/input"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/ws/proj (1)/input"
            ));

            // Scoped writable file: `file-write-data` only, NEVER `file-write-create`/`unlink`.
            let quoted = "/tmp/ws/proj (1)/quoted \" path\\x";
            assert!(evaluate_sbpl(&ast, "file-read-data", quoted));
            assert!(evaluate_sbpl(&ast, "file-write-data", quoted));
            assert!(!evaluate_sbpl(&ast, "file-write-create", quoted));
            assert!(!evaluate_sbpl(&ast, "file-write-unlink", quoted));

            // Scoped read-only directory: readable subtree, never writable.
            assert!(evaluate_sbpl(
                &ast,
                "file-read-data",
                "/tmp/ws/proj (1)/docs/readme.md"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/ws/proj (1)/docs/new.md"
            ));

            // Scoped writable directory: permits creating new files inside subtree.
            assert!(evaluate_sbpl(
                &ast,
                "file-read-data",
                "/tmp/ws/proj (1)/build/out.bin"
            ));
            assert!(evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/ws/proj (1)/build/out.bin"
            ));
            assert!(evaluate_sbpl(
                &ast,
                "file-write-unlink",
                "/tmp/ws/proj (1)/build/out.bin"
            ));
            // `.env.example` inside write-scoped dir is allowed (matches `paths::protected_name`).
            assert!(evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/ws/proj (1)/build/.env.example"
            ));
            // `.env.example` outside scoped dir remains denied.
            assert!(!evaluate_sbpl(
                &ast,
                "file-read-data",
                "/tmp/ws/proj (1)/.env.example"
            ));

            // Unscoped project paths and external paths remain denied.
            assert!(!evaluate_sbpl(
                &ast,
                "file-read-data",
                "/tmp/ws/proj (1)/unscoped"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/ws/proj (1)/unscoped"
            ));
            assert!(!evaluate_sbpl(&ast, "file-read-data", "/etc/passwd"));

            // Worker slot `$HOME`/`$TMPDIR` allowed while sibling worker slot & host `$HOME` denied.
            assert!(evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/slots/lease-1/home/.config"
            ));
            assert!(evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/slots/lease-1/tmp/scratch"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-read-data",
                "/tmp/slots/lease-2/home/.config"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-write-create",
                "/tmp/slots/lease-2/tmp/scratch"
            ));
            assert!(!evaluate_sbpl(
                &ast,
                "file-read-data",
                "/Users/owner/.ssh/id_ed25519"
            ));

            // Trailing deny overrides beat enclosing write-dir allow (including case-insensitive APFS!).
            for forbidden in [
                "/tmp/ws/proj (1)/.git/config",
                "/tmp/ws/proj (1)/.arma/state.db",
                "/tmp/ws/proj (1)/secrets/token",
                "/tmp/ws/proj (1)/build/.env",
                "/tmp/ws/proj (1)/build/.ENV",
                "/tmp/ws/proj (1)/build/.env.custom",
                "/tmp/ws/proj (1)/build/.env.local",
                "/tmp/ws/proj (1)/build/cert.PEM",
                "/tmp/ws/proj (1)/build/app.sqlite3-wal",
                "/tmp/ws/proj (1)/build/.arma-write-tmp",
                "/tmp/ws/proj (1)/build/nested/.git/HEAD",
            ] {
                assert!(
                    !evaluate_sbpl(&ast, "file-read-data", forbidden),
                    "expected read deny for {forbidden} under {profile_kind:?}"
                );
                assert!(
                    !evaluate_sbpl(&ast, "file-write-create", forbidden),
                    "expected write deny for {forbidden} under {profile_kind:?}"
                );
                assert!(
                    !evaluate_sbpl(&ast, "process-exec", forbidden),
                    "expected exec deny for {forbidden} under {profile_kind:?}"
                );
            }

            // Tool-profile least-privilege execution boundaries.
            assert!(!evaluate_sbpl(&ast, "process-exec", "/usr/bin/curl"));
            if profile_kind == ToolProfile::Bash {
                assert!(evaluate_sbpl(&ast, "process-exec", "/bin/bash"));
                assert!(!evaluate_sbpl(&ast, "process-exec", "/usr/bin/cc"));
                assert!(!evaluate_sbpl(
                    &ast,
                    "process-exec",
                    "/usr/lib/git-core/git-upload-pack"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "process-exec",
                    "/tmp/ws/proj (1)/build/test-bin"
                ));
            }
            if profile_kind == ToolProfile::CargoToolchain {
                assert!(evaluate_sbpl(&ast, "process-exec", "/usr/bin/cc"));
                assert!(evaluate_sbpl(
                    &ast,
                    "process-exec",
                    "/tmp/ws/proj (1)/build/test-bin"
                ));
                assert!(evaluate_sbpl(
                    &ast,
                    "process-exec",
                    "/tmp/slots/lease-1/tmp/build-script"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "file-read-data",
                    "/opt/cargo/credentials"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "file-read-data",
                    "/opt/cargo/credentials.toml"
                ));
                assert!(!evaluate_sbpl(&ast, "process-exec", "/usr/bin/git"));
            }
        }
    }

    #[test]
    fn seatbelt_profile_handles_over_64_paths_adversarial_chars_and_rejects_injection() {
        let mut plan = sample_plan(ToolProfile::Bash);
        plan.project_root = PathBuf::from("/tmp/ws/proj [a+b] (1) ^$*? café");
        plan.working_dir = plan.project_root.clone();
        plan.scopes = (0..120)
            .map(|i| ResolvedScope {
                path: plan
                    .project_root
                    .join(format!("file_{i} \"quoted\"\\(x);.txt")),
                kind: ScopeKind::File,
                writable: i % 2 == 0,
            })
            .collect();
        plan.scopes.push(ResolvedScope {
            path: plan.project_root.join("out [dir]"),
            kind: ScopeKind::Directory,
            writable: true,
        });
        plan.masked = vec![];
        plan.excluded_roots = vec![];

        let rendered = render_seatbelt_profile(&plan).unwrap();
        let ast = parse_sbpl(&rendered).unwrap();
        assert!(ast.len() > 120);
        assert!(evaluate_sbpl(
            &ast,
            "file-write-create",
            "/tmp/ws/proj [a+b] (1) ^$*? café/out [dir]/ok.txt"
        ));
        assert!(!evaluate_sbpl(
            &ast,
            "file-write-create",
            "/tmp/ws/proj [a+b] (1) ^$*? café/out [dir]/.env.secret"
        ));

        // Control characters / newlines / NUL / `..` must fail closed (no SBPL injection).
        for bad in [
            "/tmp/ws/evil\")\n(allow default)\n(\"",
            "/tmp/ws/tab\tfile",
            "/tmp/ws/del\x7ffile",
            "/tmp/ws/../etc/passwd",
            "relative/path",
        ] {
            assert!(
                matches!(
                    sbpl_string_literal(Path::new(bad)),
                    Err(SandboxError::UnsupportedScope)
                ),
                "expected UnsupportedScope for {bad:?}"
            );
        }
    }

    #[test]
    fn prepare_launch_writes_private_profile_file_and_cleans_up_on_drop() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let scopes: Vec<ResolvedScope> = (0..120)
            .map(|i| ResolvedScope {
                path: root.join(format!("f_{i}.txt")),
                kind: ScopeKind::File,
                writable: i % 2 == 0,
            })
            .collect();
        let command = permissions::Command {
            executable: PathBuf::from("/bin/bash"),
            working_dir: root.clone(),
            args: vec!["-c".into(), "true".into()],
        };
        let canon = fs::canonicalize("/bin/bash").unwrap();
        let ctx = LaunchContext {
            project_root: &root,
            tool_profile: ToolProfile::Bash,
            canonical_executable: &canon,
            scopes: &scopes,
            masked: &[],
            excluded_roots: &[],
            worker_slot: None,
            account_home: None,
            requires_network: false,
            net_proxy: None,
            inherit_stdin: false,
            resources: ResourceLimits::for_limits(
                crate::subprocess::Limits {
                    timeout: std::time::Duration::from_secs(5),
                    stdout_bytes: 512,
                    stderr_bytes: 512,
                },
                ToolProfile::Bash,
            ),
        };
        let prepared = prepare_launch(&command, &ctx).unwrap();
        let stage_path = prepared._guard._stage_dir.path().to_path_buf();
        let profile_path = stage_path.join("profile.sb");
        assert_eq!(
            fs::metadata(&stage_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&profile_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Argv stays constant (< 20 args) regardless of 120 scoped paths.
        assert!(prepared.command.get_args().count() < 20);
        let profile_contents = fs::read_to_string(&profile_path).unwrap();
        assert!(profile_contents.contains("f_119.txt"));
        drop(prepared);
        assert!(!stage_path.exists(), "SeatbeltGuard leaked temp stage dir");
    }

    #[test]
    fn seatbelt_native_agent_profile_confines_workspace_account_home_and_network() {
        use crate::sandbox::NativeAgentKind;

        for agent in [
            NativeAgentKind::Codex,
            NativeAgentKind::OpenCode,
            NativeAgentKind::Antigravity,
        ] {
            for writable in [false, true] {
                let mut plan = sample_plan(ToolProfile::NativeAgent(agent));
                plan.project_root = PathBuf::from("/tmp/native/ws");
                plan.working_dir = plan.project_root.clone();
                plan.scopes = vec![ResolvedScope {
                    path: plan.project_root.clone(),
                    kind: ScopeKind::Directory,
                    writable,
                }];
                plan.masked = vec![
                    MaskedEntry {
                        path: plan.project_root.join(".git"),
                        is_dir: true,
                    },
                    MaskedEntry {
                        path: plan.project_root.join(".arma"),
                        is_dir: true,
                    },
                    MaskedEntry {
                        path: plan.project_root.join(".env"),
                        is_dir: false,
                    },
                ];
                plan.excluded_roots = vec![plan.project_root.join("private_excl")];
                plan.account_home = Some(PathBuf::from("/tmp/native/acct-1"));
                plan.requires_network = true;
                plan.proxy_port = Some(39222);

                let rendered = render_seatbelt_profile(&plan).unwrap();
                let ast = parse_sbpl(&rendered).unwrap();

                // Workspace read allowed; write & exec strictly match `writable`.
                assert!(evaluate_sbpl(
                    &ast,
                    "file-read-data",
                    "/tmp/native/ws/src/lib.rs"
                ));
                assert_eq!(
                    evaluate_sbpl(&ast, "file-write-create", "/tmp/native/ws/src/new.rs"),
                    writable
                );
                assert_eq!(
                    evaluate_sbpl(&ast, "process-exec", "/tmp/native/ws/target/test-bin"),
                    writable
                );

                // Disjoint account_home is RW, NEVER executable; sibling account & host $HOME denied!
                assert!(evaluate_sbpl(
                    &ast,
                    "file-write-create",
                    "/tmp/native/acct-1/auth.json"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "process-exec",
                    "/tmp/native/acct-1/malicious.sh"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "file-read-data",
                    "/tmp/native/acct-2/auth.json"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "file-read-data",
                    "/Users/owner/.ssh/id_rsa"
                ));

                // Protected & excluded paths remain denied even when WorkspaceWrite is active.
                for denied in [
                    "/tmp/native/ws/.git/config",
                    "/tmp/native/ws/.arma/state.db",
                    "/tmp/native/ws/.env",
                    "/tmp/native/ws/.ENV",
                    "/tmp/native/ws/private_excl/secret.txt",
                    "/opt/cargo/credentials.toml",
                ] {
                    assert!(!evaluate_sbpl(&ast, "file-read-data", denied));
                    assert!(!evaluate_sbpl(&ast, "file-write-create", denied));
                }

                // Network allowed ONLY to scoped IPv4 localhost proxy TCP port (never IPv6 ::1).
                assert!(evaluate_sbpl(
                    &ast,
                    "network-outbound",
                    "tcp4:localhost:39222"
                ));
                assert!(!evaluate_sbpl(
                    &ast,
                    "network-outbound",
                    "tcp6:localhost:39222"
                ));
                assert!(!evaluate_sbpl(&ast, "network-outbound", "tcp:*:443"));
                assert!(!evaluate_sbpl(
                    &ast,
                    "network-outbound",
                    "udp:localhost:39222"
                ));
                // Homebrew and /usr/local var/etc remain strictly denied.
                for sys_secret in [
                    "/opt/homebrew/var/postgres/data",
                    "/opt/homebrew/etc/secret.conf",
                    "/usr/local/var/db",
                    "/usr/local/etc/token",
                ] {
                    assert!(!evaluate_sbpl(&ast, "file-read-data", sys_secret));
                }
                // Case-insensitive excluded root ERE denies mixed-case aliases on APFS.
                assert!(!evaluate_sbpl(
                    &ast,
                    "file-read-data",
                    "/tmp/native/ws/PRIVATE_EXCL/secret.txt"
                ));
                // NativeAgent(ReadOnly) must NOT grant process-exec in $TMPDIR.
                if !writable {
                    assert!(!evaluate_sbpl(
                        &ast,
                        "process-exec",
                        "/tmp/native/slot/tmp/evil"
                    ));
                }
            }

            // Overlapping account_home and project_root MUST fail closed!
            let mut overlapping = sample_plan(ToolProfile::NativeAgent(agent));
            overlapping.project_root = PathBuf::from("/tmp/native/ws");
            overlapping.account_home = Some(PathBuf::from("/tmp/native/ws/acct"));
            assert!(matches!(
                render_seatbelt_profile(&overlapping),
                Err(SandboxError::UnsupportedScope)
            ));
        }
    }

    #[test]
    fn seatbelt_scoped_network_allows_only_localhost_proxy_tcp_and_protects_ssl_private() {
        let mut plan = sample_plan(ToolProfile::Python3);
        plan.requires_network = true;
        plan.proxy_port = None;
        // Missing proxy_port when requires_network == true must fail closed!
        assert!(matches!(
            render_seatbelt_profile(&plan),
            Err(SandboxError::NetworkUnavailable)
        ));

        plan.proxy_port = Some(39128);
        let rendered = render_seatbelt_profile(&plan).unwrap();
        let ast = parse_sbpl(&rendered).unwrap();

        // ONLY outbound IPv4 TCP to localhost:39128 is allowed (IPv6 ::1 denied)!
        assert!(evaluate_sbpl(
            &ast,
            "network-outbound",
            "tcp4:localhost:39128"
        ));
        assert!(!evaluate_sbpl(
            &ast,
            "network-outbound",
            "tcp6:localhost:39128"
        ));
        assert!(!evaluate_sbpl(
            &ast,
            "network-outbound",
            "tcp4:localhost:8080"
        ));
        assert!(!evaluate_sbpl(&ast, "network-outbound", "tcp:*:443"));
        assert!(!evaluate_sbpl(
            &ast,
            "network-outbound",
            "udp:localhost:39128"
        ));
        assert!(!evaluate_sbpl(
            &ast,
            "network-inbound",
            "tcp4:localhost:39128"
        ));
        assert!(!evaluate_sbpl(&ast, "network-bind", "tcp4:localhost:39128"));

        // Public CA bundles are readable while /private/etc/ssl/private is strictly denied.
        assert!(evaluate_sbpl(
            &ast,
            "file-read-data",
            "/private/etc/ssl/cert.pem"
        ));
        assert!(evaluate_sbpl(
            &ast,
            "file-read-data",
            "/System/Library/Keychains/SystemRootCertificates.keychain"
        ));
        assert!(!evaluate_sbpl(
            &ast,
            "file-read-data",
            "/private/etc/ssl/private/server.key"
        ));
        assert!(!evaluate_sbpl(
            &ast,
            "file-read-data",
            "/Users/owner/Library/Keychains/login.keychain-db"
        ));
    }

    #[test]
    fn posix_ulimit_wrapper_keeps_constant_argv_even_for_120_paths() {
        let profile = Path::new("/tmp/.arma-seatbelt-1/profile.sb");
        let cmd = build_posix_ulimit_sandbox_exec(
            profile,
            Path::new("/bin/bash"),
            &["-c".into(), "true".into()],
            ResourceLimits::for_limits(
                crate::subprocess::Limits {
                    timeout: std::time::Duration::from_secs(5),
                    stdout_bytes: 512,
                    stderr_bytes: 512,
                },
                ToolProfile::Bash,
            ),
            10,
        );
        assert_eq!(cmd.get_program(), "/bin/sh");
        let argv: Vec<_> = cmd.get_args().collect();
        assert!(argv.len() < 20);
        assert!(argv.contains(&std::ffi::OsStr::new("-f")));
        assert!(argv.contains(&profile.as_os_str()));
    }

    #[test]
    fn apply_posix_rlimits_locks_hard_ceilings_in_isolated_child_process() {
        let current = std::env::current_exe().unwrap();
        let output = Command::new(current)
            .arg("--exact")
            .arg("sandbox::seatbelt::tests::posix_rlimits_child_verifier")
            .arg("--ignored")
            .arg("--nocapture")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "posix rlimits child verifier failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "invoked in isolated child process by apply_posix_rlimits_locks_hard_ceilings_in_isolated_child_process"]
    fn posix_rlimits_child_verifier() {
        let resources = ResourceLimits::for_limits(
            crate::subprocess::Limits {
                timeout: std::time::Duration::from_secs(5),
                stdout_bytes: 512,
                stderr_bytes: 512,
            },
            ToolProfile::Bash,
        );
        let baseline = count_uid_processes();
        apply_posix_rlimits(resources, baseline).unwrap();

        let core = getrlimit(Resource::Core);
        assert_eq!(core.current, Some(0));
        assert_eq!(core.maximum, Some(0));
        // Raising hard limit above 0 must fail with EPERM once locked.
        assert!(
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(4096),
                    maximum: Some(4096),
                },
            )
            .is_err()
        );

        let nofile = getrlimit(Resource::Nofile);
        assert!(
            nofile
                .current
                .is_some_and(|v| v <= resources.max_open_files)
        );
        assert_eq!(nofile.current, nofile.maximum);

        let cpu = getrlimit(Resource::Cpu);
        assert!(cpu.current.is_some_and(|v| v <= resources.max_cpu_seconds));
        assert_eq!(cpu.current, cpu.maximum);

        let fsize = getrlimit(Resource::Fsize);
        assert!(
            fsize
                .current
                .is_some_and(|v| v <= resources.max_file_size_bytes)
        );
        assert_eq!(fsize.current, fsize.maximum);
    }
}
