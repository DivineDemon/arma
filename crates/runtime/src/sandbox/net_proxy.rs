//! Host-side `PermissionPolicy`-enforcing HTTP/1.1 & `CONNECT` egress proxy and
//! in-sandbox `CLONE_NEWNET` loopback-to-`AF_UNIX` relay.
//!
//! When `Scope { requires_network: true, .. }` is admitted, the sandboxed
//! process tree never receives direct outbound network access:
//! - On **Linux** (`BuiltIn` and `Bubblewrap`), the child runs inside an
//!   isolated `CLONE_NEWNET` network namespace with zero external interfaces;
//!   only `127.0.0.1:<inner_port>` exists, bridged over a read-only
//!   bind-mounted `AF_UNIX` socket to [`EgressProxy`] in the host process (and
//!   additionally restricted via Landlock `NetPort` + seccomp-BPF).
//! - On **macOS** (`MacOsSeatbelt`), `(deny network*)` blocks all direct
//!   outbound, inbound, and bind operations while permitting only
//!   `(allow network-outbound (remote tcp "localhost:<proxy_port>"))` to
//!   [`EgressProxy`] on `127.0.0.1:<proxy_port>`.
//!
//! Every request through [`EgressProxy`] is validated against HTTP request
//! smuggling, protocol downgrade/tunneling (`CONNECT` is prohibited on
//! `Http`-only grants; request bodies are prohibited on `Fetch` methods),
//! `DataClass` exfiltration (`Send` from a workspace-reading sandbox requires
//! `DataClass::ProjectPrivate`), proxy self-loops, link-local IMDS SSRF, and
//! DNS-rebinding to loopback before any upstream socket is opened.

use std::{
    fs,
    io::{self, Read, Write},
    net::{
        IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    },
    num::NonZeroU16,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tempfile::{Builder as TempBuilder, TempDir};

use crate::{
    permissions::{self, DataClass, NetworkAccess, NetworkOperation, NetworkProtocol},
    sandbox::SandboxError,
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_TRAILER_BYTES: usize = MAX_HEADER_BYTES;
const MAX_TRAILER_LINES: usize = 64;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_TUNNEL_BYTES: usize = 64 * 1024 * 1024;
/// Bounded concurrent proxy connections; sized so `MAX_CONCURRENT_CONNS * 2 + 2`
/// fits within `sandbox::NETWORK_RELAY_PROCESS_HEADROOM` (`48`).
pub(crate) const MAX_CONCURRENT_CONNS: usize = 16;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_POLL_SLICE: Duration = Duration::from_millis(250);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TUNNEL_LIFETIME: Duration = Duration::from_secs(300);
const DROP_JOIN_DEADLINE: Duration = Duration::from_millis(500);

type ResolverFn = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// Check once per process whether the host environment permits binding local
/// loopback TCP and private `AF_UNIX` proxy sockets.
pub(crate) fn is_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(probe_local_listeners)
}

fn probe_local_listeners() -> bool {
    let Ok(tcp) = TcpListener::bind(("127.0.0.1", 0)) else {
        return false;
    };
    drop(tcp);
    #[cfg(target_os = "linux")]
    {
        let Ok(dir) = TempBuilder::new()
            .prefix(".arma-netprobe-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
        else {
            return false;
        };
        let sock_path = dir.path().join("probe.sock");
        let Ok(unix) = UnixListener::bind(&sock_path) else {
            return false;
        };
        drop(unix);
    }
    true
}

/// Returns `true` if `grant` can authorize at least one request for a sandbox
/// invocation whose project-file exposure is `has_project_files`.
///
/// Opaque `CONNECT` tunnels (`Https`/`Ssh`) from a workspace-reading sandbox
/// are bidirectional and MUST carry `Send + ProjectPrivate`.
pub(crate) fn grant_usable_for_scope(grant: &NetworkAccess, has_project_files: bool) -> bool {
    if !grant.is_valid() {
        return false;
    }
    if matches!(
        grant.protocol,
        NetworkProtocol::Https | NetworkProtocol::Ssh
    ) && has_project_files
    {
        return grant.operation == NetworkOperation::Send
            && grant.data == DataClass::ProjectPrivate;
    }
    match grant.operation {
        NetworkOperation::Fetch => {
            matches!(grant.data, DataClass::Public | DataClass::ProjectPrivate)
        }
        NetworkOperation::Send => {
            if has_project_files {
                grant.data == DataClass::ProjectPrivate
            } else {
                matches!(grant.data, DataClass::Public | DataClass::ProjectPrivate)
            }
        }
    }
}

/// Choose a deterministic loopback port inside a fresh `CLONE_NEWNET` that does
/// not collide with any granted destination port.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn pick_inner_proxy_port(grants: &[NetworkAccess]) -> Result<u16, SandboxError> {
    (39128u16..=39999)
        .find(|candidate| !grants.iter().any(|g| g.port.get() == *candidate))
        .ok_or(SandboxError::NetworkUnavailable)
}

#[derive(Clone)]
pub(crate) struct EgressPolicy {
    grants: Arc<Vec<NetworkAccess>>,
    has_project_files: bool,
    proxy_tcp_port: Option<u16>,
    expected_proxy_auth: Option<Arc<Vec<u8>>>,
    resolver: Arc<ResolverFn>,
}

impl EgressPolicy {
    pub(crate) fn new(
        grants: Vec<NetworkAccess>,
        has_project_files: bool,
        proxy_tcp_port: Option<u16>,
    ) -> Self {
        Self {
            grants: Arc::new(grants),
            has_project_files,
            proxy_tcp_port,
            expected_proxy_auth: None,
            resolver: Arc::new(|host, port| {
                (host, port)
                    .to_socket_addrs()
                    .map(Iterator::collect::<Vec<_>>)
            }),
        }
    }

    fn with_auth_token(mut self, token: &str) -> Self {
        let encoded = STANDARD.encode(format!("arma:{token}"));
        self.expected_proxy_auth = Some(Arc::new(format!("Basic {encoded}").into_bytes()));
        self
    }

    fn verify_proxy_auth(&self, supplied: Option<&str>) -> Result<(), ProxyDenial> {
        let Some(expected) = &self.expected_proxy_auth else {
            return Ok(());
        };
        let Some(supplied) = supplied else {
            return Err(ProxyDenial::ProxyAuthRequired);
        };
        let a = expected.as_slice();
        let b = supplied.as_bytes();
        if a.len() != b.len() {
            return Err(ProxyDenial::ProxyAuthRequired);
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= std::hint::black_box(x ^ y);
        }
        if std::hint::black_box(diff) == 0 {
            Ok(())
        } else {
            Err(ProxyDenial::ProxyAuthRequired)
        }
    }

    #[cfg(test)]
    fn with_resolver(
        mut self,
        resolver: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    fn allows_http(&self, host: &str, port: NonZeroU16, op: NetworkOperation) -> bool {
        self.grants.iter().any(|g| {
            g.protocol == NetworkProtocol::Http
                && g.host == host
                && g.port == port
                && g.operation == op
                && grant_usable_for_scope(g, self.has_project_files)
        })
    }

    fn allows_connect(&self, host: &str, port: NonZeroU16) -> bool {
        self.grants.iter().any(|g| {
            matches!(g.protocol, NetworkProtocol::Https | NetworkProtocol::Ssh)
                && g.host == host
                && g.port == port
                && (!self.has_project_files
                    || (g.operation == NetworkOperation::Send
                        && g.data == DataClass::ProjectPrivate))
                && grant_usable_for_scope(g, self.has_project_files)
        })
    }

    fn explicit_loopback_ip_granted(
        &self,
        ip: IpAddr,
        port: NonZeroU16,
        request: UpstreamRequestKind,
    ) -> bool {
        let canonical = ip.to_string();
        self.grants.iter().any(|g| {
            g.host == canonical
                && g.port == port
                && match request {
                    UpstreamRequestKind::Http(operation) => {
                        g.protocol == NetworkProtocol::Http && g.operation == operation
                    }
                    UpstreamRequestKind::Connect => {
                        matches!(g.protocol, NetworkProtocol::Https | NetworkProtocol::Ssh)
                    }
                }
                && grant_usable_for_scope(g, self.has_project_files)
        })
    }

    fn resolve_safe_upstream(
        &self,
        canonical_host: &str,
        port: NonZeroU16,
        request: UpstreamRequestKind,
    ) -> Result<SocketAddr, ProxyDenial> {
        let port_u16 = port.get();
        let host_is_explicit_ip = canonical_host.parse::<IpAddr>().is_ok();
        let host_is_localhost = canonical_host == "localhost";

        let addrs = if let Ok(ip) = canonical_host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port_u16)]
        } else {
            (self.resolver)(canonical_host, port_u16).map_err(|_| ProxyDenial::UpstreamFailed)?
        };

        if addrs.is_empty() {
            return Err(ProxyDenial::UpstreamFailed);
        }

        // Validate EVERY resolved address so a multi-record DNS response
        // containing both a public IP and `127.0.0.1` / `169.254.169.254`
        // fails closed against DNS-rebinding SSRF.
        for addr in &addrs {
            self.validate_resolved_addr(
                *addr,
                port,
                host_is_explicit_ip,
                host_is_localhost,
                request,
            )?;
        }
        Ok(addrs[0])
    }

    fn validate_resolved_addr(
        &self,
        addr: SocketAddr,
        port: NonZeroU16,
        host_is_explicit_ip: bool,
        host_is_localhost: bool,
        request: UpstreamRequestKind,
    ) -> Result<(), ProxyDenial> {
        let normalized_ip = normalize_ip(addr.ip());

        // 1. Never allow connecting back to the proxy's own TCP listener port.
        if normalized_ip.is_loopback() && self.proxy_tcp_port == Some(addr.port()) {
            return Err(ProxyDenial::Forbidden);
        }

        // 2. Unconditionally reject unspecified, broadcast, multicast, and
        //    link-local / cloud metadata (169.254.0.0/16, fe80::/10) addresses.
        if is_forbidden_special_ip(normalized_ip) {
            return Err(ProxyDenial::Forbidden);
        }

        // 3. Reject DNS-rebinding of external domain names to loopback unless
        //    the request explicitly targeted `localhost`, an explicit loopback
        //    IP literal, or that exact loopback IP+port is also granted.
        if normalized_ip.is_loopback()
            && !host_is_explicit_ip
            && !host_is_localhost
            && !self.explicit_loopback_ip_granted(normalized_ip, port, request)
        {
            return Err(ProxyDenial::Forbidden);
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum UpstreamRequestKind {
    Http(NetworkOperation),
    Connect,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let seg = v6.segments();
            // IPv4-compatible IPv6 (`::a.b.c.d`, excluding `::` and `::1`).
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
                && (seg[6] != 0 || seg[7] > 1)
            {
                let octets = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            // NAT64 well-known prefix (`64:ff9b::/96`) and local-use prefix (`64:ff9b:1::/48`).
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let octets = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            IpAddr::V6(v6)
        }
    }
}

fn is_forbidden_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_rfc1918 =
                a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
            let is_ietf_protocol = a == 192 && b == 0 && c == 0;
            let is_benchmark = a == 198 && (b == 18 || b == 19);
            v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_link_local()
                || is_cgnat
                || is_rfc1918
                || is_ietf_protocol
                || is_benchmark
                || a == 0
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && (seg[2] == 0 || seg[2] == 1);
            let is_v4_compat = seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
                && (seg[6] != 0 || seg[7] > 1);
            v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || is_ula
                || is_site_local
                || is_nat64
                || is_v4_compat
        }
    }
}

enum WakeTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

/// Active host-side policy-enforcing egress proxy with deterministic RAII
/// shutdown on drop.
pub(crate) struct EgressProxy {
    client_proxy_port: u16,
    unix_socket_path: Option<PathBuf>,
    auth_token: Option<String>,
    shutdown: Arc<AtomicBool>,
    acceptor_done: Arc<AtomicBool>,
    wake: WakeTarget,
    acceptor: Option<JoinHandle<()>>,
    _stage_dir: Option<TempDir>,
}

impl EgressProxy {
    /// Start an `AF_UNIX`-backed host egress proxy for Linux `CLONE_NEWNET`
    /// sandboxes, advertising `127.0.0.1:<inner_port>` inside the netns.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn start_unix(
        grants: Vec<NetworkAccess>,
        has_project_files: bool,
        inner_port: u16,
    ) -> Result<Self, SandboxError> {
        let stage_dir = TempBuilder::new()
            .prefix(".arma-netproxy-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| SandboxError::NetworkUnavailable)?;
        let sock_path = stage_dir.path().join("proxy.sock");
        let listener =
            UnixListener::bind(&sock_path).map_err(|_| SandboxError::NetworkUnavailable)?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
            .map_err(|_| SandboxError::NetworkUnavailable)?;

        let policy = EgressPolicy::new(grants, has_project_files, None);
        let shutdown = Arc::new(AtomicBool::new(false));
        let acceptor_done = Arc::new(AtomicBool::new(false));
        let shutdown_loop = Arc::clone(&shutdown);
        let done_loop = Arc::clone(&acceptor_done);
        let acceptor = thread::spawn(move || {
            run_unix_accept_loop(listener, policy, shutdown_loop);
            done_loop.store(true, Ordering::Release);
        });

        Ok(Self {
            client_proxy_port: inner_port,
            unix_socket_path: Some(sock_path.clone()),
            auth_token: None,
            shutdown,
            acceptor_done,
            wake: WakeTarget::Unix(sock_path),
            acceptor: Some(acceptor),
            _stage_dir: Some(stage_dir),
        })
    }

    /// Start a `127.0.0.1:0` loopback TCP egress proxy with a per-session
    /// authentication token (used by macOS Seatbelt so unrelated host processes
    /// cannot pivot through the proxy).
    #[cfg_attr(all(not(target_os = "macos"), not(test)), allow(dead_code))]
    pub(crate) fn start_tcp_authenticated(
        grants: Vec<NetworkAccess>,
        has_project_files: bool,
    ) -> Result<Self, SandboxError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| SandboxError::NetworkUnavailable)?;
        let mut token = String::with_capacity(32);
        for byte in raw {
            use std::fmt::Write as _;
            let _ = write!(&mut token, "{byte:02x}");
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| SandboxError::NetworkUnavailable)?;
        let addr = listener
            .local_addr()
            .map_err(|_| SandboxError::NetworkUnavailable)?;
        let policy =
            EgressPolicy::new(grants, has_project_files, Some(addr.port())).with_auth_token(&token);
        let mut proxy = Self::start_tcp_with_listener_and_policy(listener, addr, policy)?;
        proxy.auth_token = Some(token);
        Ok(proxy)
    }

    /// Start a `127.0.0.1:0` loopback TCP egress proxy (used by cross-platform
    /// protocol tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn start_tcp(
        grants: Vec<NetworkAccess>,
        has_project_files: bool,
    ) -> Result<Self, SandboxError> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| SandboxError::NetworkUnavailable)?;
        let addr = listener
            .local_addr()
            .map_err(|_| SandboxError::NetworkUnavailable)?;
        let policy = EgressPolicy::new(grants, has_project_files, Some(addr.port()));
        Self::start_tcp_with_listener_and_policy(listener, addr, policy)
    }

    fn start_tcp_with_listener_and_policy(
        listener: TcpListener,
        addr: SocketAddr,
        policy: EgressPolicy,
    ) -> Result<Self, SandboxError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let acceptor_done = Arc::new(AtomicBool::new(false));
        let shutdown_loop = Arc::clone(&shutdown);
        let done_loop = Arc::clone(&acceptor_done);
        let acceptor = thread::spawn(move || {
            run_tcp_accept_loop(listener, policy, shutdown_loop);
            done_loop.store(true, Ordering::Release);
        });
        Ok(Self {
            client_proxy_port: addr.port(),
            unix_socket_path: None,
            auth_token: None,
            shutdown,
            acceptor_done,
            wake: WakeTarget::Tcp(addr),
            acceptor: Some(acceptor),
            _stage_dir: None,
        })
    }

    pub(crate) fn client_proxy_port(&self) -> u16 {
        self.client_proxy_port
    }

    pub(crate) fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn unix_socket_path(&self) -> Option<&Path> {
        self.unix_socket_path.as_deref()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        match &self.wake {
            WakeTarget::Tcp(addr) => {
                let _ = TcpStream::connect_timeout(addr, Duration::from_millis(50));
            }
            WakeTarget::Unix(path) => {
                let _ = UnixStream::connect(path);
            }
        }
        let deadline = Instant::now() + DROP_JOIN_DEADLINE;
        while !self.acceptor_done.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if self.acceptor_done.load(Ordering::Acquire)
            && let Some(handle) = self.acceptor.take()
        {
            let _ = handle.join();
        }
    }
}

struct ConnSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < MAX_CONCURRENT_CONNS).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                counter: Arc::clone(counter),
            })
    }
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

trait ProxyClientStream: Read + Write + Send + Sized + 'static {
    fn try_clone_stream(&self) -> io::Result<Self>;
    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()>;
    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()>;
}

impl ProxyClientStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }

    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

impl ProxyClientStream for UnixStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }

    fn shutdown_stream(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

fn join_workers_bounded(mut workers: Vec<JoinHandle<()>>) {
    let deadline = Instant::now() + DROP_JOIN_DEADLINE;
    while !workers.is_empty() && Instant::now() < deadline {
        workers.retain(|h| !h.is_finished());
        if !workers.is_empty() {
            thread::sleep(Duration::from_millis(5));
        }
    }
    for worker in workers {
        if worker.is_finished() {
            let _ = worker.join();
        }
    }
}

fn run_tcp_accept_loop(listener: TcpListener, policy: EgressPolicy, shutdown: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while let Ok((mut stream, peer)) = listener.accept() {
        if shutdown.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            break;
        }
        if !peer.ip().is_loopback() {
            let _ = write_http_error(&mut stream, 403, "Forbidden");
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }
        workers.retain(|h| !h.is_finished());
        let Some(slot) = ConnSlotGuard::try_acquire(&active) else {
            let _ = write_http_error(&mut stream, 503, "Service Unavailable");
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        };
        let conn_policy = policy.clone();
        let conn_shutdown = Arc::clone(&shutdown);
        workers.push(thread::spawn(move || {
            let _slot = slot;
            handle_proxy_client(stream, &conn_policy, &conn_shutdown);
        }));
    }
    join_workers_bounded(workers);
}

fn run_unix_accept_loop(listener: UnixListener, policy: EgressPolicy, shutdown: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while let Ok((mut stream, _)) = listener.accept() {
        if shutdown.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            break;
        }
        workers.retain(|h| !h.is_finished());
        let Some(slot) = ConnSlotGuard::try_acquire(&active) else {
            let _ = write_http_error(&mut stream, 503, "Service Unavailable");
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        };
        let conn_policy = policy.clone();
        let conn_shutdown = Arc::clone(&shutdown);
        workers.push(thread::spawn(move || {
            let _slot = slot;
            handle_proxy_client(stream, &conn_policy, &conn_shutdown);
        }));
    }
    join_workers_bounded(workers);
}

/// Spawn the in-sandbox `CLONE_NEWNET` `127.0.0.1:<inner_port>` -> `AF_UNIX`
/// byte relay used by `LinuxDriver::BuiltIn` and `LinuxDriver::Bubblewrap`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn spawn_loopback_unix_relay(listener: TcpListener, unix_socket_path: PathBuf) {
    let shutdown = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        while let Ok((tcp_stream, _)) = listener.accept() {
            let Some(slot) = ConnSlotGuard::try_acquire(&active) else {
                let _ = tcp_stream.shutdown(Shutdown::Both);
                continue;
            };
            let sock_path = unix_socket_path.clone();
            let flag = Arc::clone(&shutdown);
            thread::spawn(move || {
                let _slot = slot;
                if let Ok(unix_stream) = UnixStream::connect(&sock_path) {
                    relay_bidirectional(tcp_stream, unix_stream, &flag);
                } else {
                    let _ = tcp_stream.shutdown(Shutdown::Both);
                }
            });
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyDenial {
    BadRequest,
    ProxyAuthRequired,
    MethodNotAllowed,
    Forbidden,
    PayloadTooLarge,
    UpstreamFailed,
}

impl ProxyDenial {
    fn status(self) -> (u16, &'static str) {
        match self {
            Self::BadRequest => (400, "Bad Request"),
            Self::ProxyAuthRequired => (407, "Proxy Authentication Required"),
            Self::MethodNotAllowed => (405, "Method Not Allowed"),
            Self::Forbidden => (403, "Forbidden"),
            Self::PayloadTooLarge => (413, "Content Too Large"),
            Self::UpstreamFailed => (502, "Bad Gateway"),
        }
    }
}

fn handle_proxy_client<S: ProxyClientStream>(
    mut client: S,
    policy: &EgressPolicy,
    shutdown: &Arc<AtomicBool>,
) {
    if client
        .set_io_timeouts(Some(IO_POLL_SLICE), Some(WRITE_TIMEOUT))
        .is_err()
    {
        let _ = client.shutdown_stream(Shutdown::Both);
        return;
    }

    let outcome = process_single_request(&mut client, policy, shutdown);
    if let Err(denial) = outcome {
        let (code, reason) = denial.status();
        let _ = write_http_error(&mut client, code, reason);
    }
    let _ = client.shutdown_stream(Shutdown::Both);
}

fn process_single_request<S: ProxyClientStream>(
    client: &mut S,
    policy: &EgressPolicy,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), ProxyDenial> {
    let (raw_head, mut leftover) = read_request_head(client, shutdown)?;
    let parsed = parse_http_head(&raw_head)?;
    policy.verify_proxy_auth(parsed.proxy_authorization.as_deref())?;

    if parsed.method == "CONNECT" {
        if parsed.content_length.is_some_and(|n| n > 0)
            || parsed.chunked
            || parsed.has_upgrade
            || !leftover.is_empty()
        {
            return Err(ProxyDenial::BadRequest);
        }
        let (host, port) = parse_authority(&parsed.target, None)?;
        if let Some(ref host_hdr) = parsed.host_header {
            let (hdr_host, hdr_port) = parse_authority(host_hdr, Some(port))?;
            if hdr_host != host || hdr_port != port {
                return Err(ProxyDenial::BadRequest);
            }
        }
        if !policy.allows_connect(&host, port) {
            return Err(ProxyDenial::Forbidden);
        }
        let upstream_addr =
            policy.resolve_safe_upstream(&host, port, UpstreamRequestKind::Connect)?;
        let upstream = TcpStream::connect_timeout(&upstream_addr, CONNECT_TIMEOUT)
            .map_err(|_| ProxyDenial::UpstreamFailed)?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .and_then(|()| client.flush())
            .map_err(|_| ProxyDenial::UpstreamFailed)?;

        if let Ok(client_clone) = client.try_clone_stream() {
            relay_bidirectional(client_clone, upstream, shutdown);
        }
        return Ok(());
    }

    if parsed.has_upgrade {
        return Err(ProxyDenial::BadRequest);
    }

    let required_op = match parsed.method.as_str() {
        "GET" | "HEAD" | "OPTIONS" => NetworkOperation::Fetch,
        "POST" | "PUT" | "PATCH" | "DELETE" => NetworkOperation::Send,
        _ => return Err(ProxyDenial::MethodNotAllowed),
    };

    let default_http_port = NonZeroU16::new(80).expect("non-zero");
    let (host, port, origin_path) = if let Some(rest) = strip_http_scheme(&parsed.target) {
        let (authority, path) = split_authority_and_path(rest)?;
        let (h, p) = parse_authority(authority, Some(default_http_port))?;
        if let Some(ref host_hdr) = parsed.host_header {
            let (hdr_host, hdr_port) = parse_authority(host_hdr, Some(default_http_port))?;
            if hdr_host != h || hdr_port != p {
                return Err(ProxyDenial::BadRequest);
            }
        }
        (h, p, path)
    } else if parsed.target.starts_with('/') {
        let host_hdr = parsed
            .host_header
            .as_deref()
            .ok_or(ProxyDenial::BadRequest)?;
        let (h, p) = parse_authority(host_hdr, Some(default_http_port))?;
        (h, p, parsed.target.clone())
    } else {
        return Err(ProxyDenial::BadRequest);
    };

    if !policy.allows_http(&host, port, required_op) {
        return Err(ProxyDenial::Forbidden);
    }

    // Prohibit request bodies on Fetch (`GET`/`HEAD`/`OPTIONS`) so an attacker
    // with a Fetch-only grant cannot exfiltrate project bytes inside a GET body.
    if required_op == NetworkOperation::Fetch
        && (parsed.content_length.is_some_and(|len| len > 0) || parsed.chunked)
    {
        return Err(ProxyDenial::Forbidden);
    }

    let body = if let Some(expected_len) = parsed.content_length {
        if expected_len > MAX_HTTP_BODY_BYTES {
            return Err(ProxyDenial::PayloadTooLarge);
        }
        read_exact_body(client, &mut leftover, expected_len, shutdown)?
    } else if parsed.chunked {
        read_chunked_body(client, &mut leftover, shutdown)?
    } else {
        Vec::new()
    };

    let upstream_addr =
        policy.resolve_safe_upstream(&host, port, UpstreamRequestKind::Http(required_op))?;
    let mut upstream = TcpStream::connect_timeout(&upstream_addr, CONNECT_TIMEOUT)
        .map_err(|_| ProxyDenial::UpstreamFailed)?;
    upstream
        .set_read_timeout(Some(IO_POLL_SLICE))
        .and_then(|()| upstream.set_write_timeout(Some(WRITE_TIMEOUT)))
        .map_err(|_| ProxyDenial::UpstreamFailed)?;

    let mut out_head = Vec::with_capacity(raw_head.len() + 64);
    write!(out_head, "{} {} HTTP/1.1\r\n", parsed.method, origin_path).expect("Vec write");
    let formatted_host = format_host_header(&host, port);
    write!(out_head, "Host: {formatted_host}\r\n").expect("Vec write");
    for (name, value) in &parsed.forwarded_headers {
        write!(out_head, "{name}: {value}\r\n").expect("Vec write");
    }
    if !body.is_empty() || matches!(parsed.method.as_str(), "POST" | "PUT" | "PATCH") {
        write!(out_head, "Content-Length: {}\r\n", body.len()).expect("Vec write");
    }
    out_head.extend_from_slice(b"Connection: close\r\n\r\n");

    upstream
        .write_all(&out_head)
        .and_then(|()| {
            if body.is_empty() {
                Ok(())
            } else {
                upstream.write_all(&body)
            }
        })
        .and_then(|()| upstream.flush())
        .map_err(|_| ProxyDenial::UpstreamFailed)?;

    stream_upstream_response(&mut upstream, client, shutdown)?;
    let _ = upstream.shutdown(Shutdown::Both);
    Ok(())
}

struct ParsedHttpHead {
    method: String,
    target: String,
    host_header: Option<String>,
    proxy_authorization: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
    has_upgrade: bool,
    forwarded_headers: Vec<(String, String)>,
}

fn read_request_head<R: Read>(
    reader: &mut R,
    shutdown: &Arc<AtomicBool>,
) -> Result<(Vec<u8>, Vec<u8>), ProxyDenial> {
    let deadline = Instant::now() + HEADER_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];

    loop {
        if shutdown.load(Ordering::Acquire) || Instant::now() > deadline {
            return Err(ProxyDenial::BadRequest);
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err(ProxyDenial::BadRequest),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_double_crlf(&buf) {
                    let head_end = pos + 4;
                    let leftover = buf.split_off(head_end);
                    return Ok((buf, leftover));
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return Err(ProxyDenial::BadRequest);
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return Err(ProxyDenial::BadRequest),
        }
    }
}

fn find_double_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_head(raw_head: &[u8]) -> Result<ParsedHttpHead, ProxyDenial> {
    if raw_head.contains(&0) || !raw_head.ends_with(b"\r\n\r\n") {
        return Err(ProxyDenial::BadRequest);
    }
    let trimmed = &raw_head[..raw_head.len() - 4];
    let text = std::str::from_utf8(trimmed).map_err(|_| ProxyDenial::BadRequest)?;

    // Reject bare LF without preceding CR (RFC 9112 §2.2 smuggling defense).
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (idx == 0 || bytes[idx - 1] != b'\r') {
            return Err(ProxyDenial::BadRequest);
        }
        if b == b'\r' && (idx + 1 >= bytes.len() || bytes[idx + 1] != b'\n') {
            return Err(ProxyDenial::BadRequest);
        }
    }

    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(ProxyDenial::BadRequest)?;
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 {
        return Err(ProxyDenial::BadRequest);
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.is_empty()
        || !method.bytes().all(is_http_token_byte)
        || target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err(ProxyDenial::BadRequest);
    }

    let mut host_header: Option<String> = None;
    let mut proxy_authorization: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut has_upgrade = false;
    let mut connection_nominated: Vec<String> = Vec::new();
    let mut forwarded_headers = Vec::new();

    for line in lines {
        if line.is_empty() {
            return Err(ProxyDenial::BadRequest);
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(ProxyDenial::BadRequest);
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_token_byte) {
            return Err(ProxyDenial::BadRequest);
        }
        if raw_val
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(ProxyDenial::BadRequest);
        }
        let value = raw_val.trim_matches([' ', '\t']);
        let lower = raw_name.to_ascii_lowercase();

        match lower.as_str() {
            "host" => {
                if host_header.is_some() {
                    return Err(ProxyDenial::BadRequest);
                }
                host_header = Some(value.to_string());
            }
            "proxy-authorization" => {
                if proxy_authorization.is_some() {
                    return Err(ProxyDenial::BadRequest);
                }
                proxy_authorization = Some(value.to_string());
            }
            "content-length" => {
                if content_length.is_some() || chunked {
                    return Err(ProxyDenial::BadRequest);
                }
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ProxyDenial::BadRequest);
                }
                let parsed_len = value
                    .parse::<usize>()
                    .map_err(|_| ProxyDenial::PayloadTooLarge)?;
                content_length = Some(parsed_len);
            }
            "transfer-encoding" => {
                if content_length.is_some() || chunked {
                    return Err(ProxyDenial::BadRequest);
                }
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(ProxyDenial::BadRequest);
                }
                chunked = true;
            }
            "upgrade" => {
                has_upgrade = true;
            }
            "connection" | "proxy-connection" | "keep-alive" | "proxy-authenticate" | "te"
            | "trailer" => {
                if lower == "connection" {
                    for tok in value.split(',') {
                        let name = tok.trim().to_ascii_lowercase();
                        if name == "upgrade" {
                            has_upgrade = true;
                        } else if !name.is_empty() {
                            connection_nominated.push(name);
                        }
                    }
                }
            }
            _ => {
                forwarded_headers.push((raw_name.to_string(), value.to_string()));
            }
        }
    }

    // RFC 9110 §7.6.1: strip any header nominated by `Connection`.
    if !connection_nominated.is_empty() {
        forwarded_headers.retain(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            !connection_nominated.iter().any(|hop| hop == &lower)
        });
    }

    Ok(ParsedHttpHead {
        method: method.to_string(),
        target: target.to_string(),
        host_header,
        proxy_authorization,
        content_length,
        chunked,
        has_upgrade,
        forwarded_headers,
    })
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn strip_http_scheme(target: &str) -> Option<&str> {
    let bytes = target.as_bytes();
    if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        target.get(7..)
    } else {
        None
    }
}

fn split_authority_and_path(rest: &str) -> Result<(&str, String), ProxyDenial> {
    if rest.contains('#') {
        return Err(ProxyDenial::BadRequest);
    }
    if let Some(slash_idx) = rest.find('/') {
        let auth = &rest[..slash_idx];
        let path = &rest[slash_idx..];
        if auth.is_empty() {
            return Err(ProxyDenial::BadRequest);
        }
        Ok((auth, path.to_string()))
    } else if let Some(q_idx) = rest.find('?') {
        let auth = &rest[..q_idx];
        let query = &rest[q_idx..];
        if auth.is_empty() {
            return Err(ProxyDenial::BadRequest);
        }
        Ok((auth, format!("/{query}")))
    } else {
        if rest.is_empty() {
            return Err(ProxyDenial::BadRequest);
        }
        Ok((rest, "/".to_string()))
    }
}

fn parse_authority(
    authority: &str,
    default_port: Option<NonZeroU16>,
) -> Result<(String, NonZeroU16), ProxyDenial> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ProxyDenial::BadRequest);
    }

    let (raw_host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = after_bracket.split_once(']') else {
            return Err(ProxyDenial::BadRequest);
        };
        let v6: Ipv6Addr = ipv6_str.parse().map_err(|_| ProxyDenial::BadRequest)?;
        let port = if tail.is_empty() {
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            Some(parse_port(port_str)?)
        } else {
            return Err(ProxyDenial::BadRequest);
        };
        (IpAddr::V6(v6).to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            // Unbracketed IPv6 literal in authority is invalid per RFC 3986.
            return Err(ProxyDenial::BadRequest);
        }
        (h.to_ascii_lowercase(), Some(parse_port(p)?))
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    let port = port_opt.or(default_port).ok_or(ProxyDenial::BadRequest)?;
    if !permissions::is_valid_network_host(&raw_host) {
        return Err(ProxyDenial::BadRequest);
    }
    Ok((raw_host, port))
}

fn parse_port(port_str: &str) -> Result<NonZeroU16, ProxyDenial> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyDenial::BadRequest);
    }
    let port_u16: u16 = port_str.parse().map_err(|_| ProxyDenial::BadRequest)?;
    NonZeroU16::new(port_u16).ok_or(ProxyDenial::BadRequest)
}

fn format_host_header(canonical_host: &str, port: NonZeroU16) -> String {
    let bracketed = if canonical_host.contains(':') {
        format!("[{canonical_host}]")
    } else {
        canonical_host.to_string()
    };
    if port.get() == 80 {
        bracketed
    } else {
        format!("{bracketed}:{}", port.get())
    }
}

fn read_exact_body<R: Read>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    expected_len: usize,
    shutdown: &Arc<AtomicBool>,
) -> Result<Vec<u8>, ProxyDenial> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    let take_initial = leftover.len().min(expected_len);
    out.extend_from_slice(&leftover[..take_initial]);
    leftover.drain(..take_initial);

    let deadline = Instant::now() + WRITE_TIMEOUT;
    let mut buf = [0u8; 8192];
    while out.len() < expected_len {
        if shutdown.load(Ordering::Acquire) || Instant::now() > deadline {
            return Err(ProxyDenial::BadRequest);
        }
        let want = (expected_len - out.len()).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => return Err(ProxyDenial::BadRequest),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return Err(ProxyDenial::BadRequest),
        }
    }
    Ok(out)
}

fn read_chunked_body<R: Read>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
    shutdown: &Arc<AtomicBool>,
) -> Result<Vec<u8>, ProxyDenial> {
    let mut decoded = Vec::new();
    let deadline = Instant::now() + WRITE_TIMEOUT;

    loop {
        let size_line = read_crlf_line(reader, leftover, deadline, shutdown)?;
        let size_hex = size_line
            .split_once(';')
            .map_or(size_line.as_str(), |(hex, _)| hex)
            .trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ProxyDenial::BadRequest);
        }
        let chunk_size =
            usize::from_str_radix(size_hex, 16).map_err(|_| ProxyDenial::PayloadTooLarge)?;
        if chunk_size == 0 {
            // Drain optional trailers up to empty CRLF line with strict byte and line caps.
            let mut trailer_bytes = 0usize;
            let mut trailer_lines = 0usize;
            loop {
                let trailer = read_crlf_line(reader, leftover, deadline, shutdown)?;
                if trailer.is_empty() {
                    return Ok(decoded);
                }
                trailer_lines += 1;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_lines > MAX_TRAILER_LINES || trailer_bytes > MAX_TRAILER_BYTES {
                    return Err(ProxyDenial::PayloadTooLarge);
                }
            }
        }
        if decoded.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err(ProxyDenial::PayloadTooLarge);
        }
        let chunk_bytes = read_exact_body(reader, leftover, chunk_size, shutdown)?;
        decoded.extend_from_slice(&chunk_bytes);
        let crlf = read_exact_body(reader, leftover, 2, shutdown)?;
        if crlf != b"\r\n" {
            return Err(ProxyDenial::BadRequest);
        }
    }
}

fn read_crlf_line<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    deadline: Instant,
    shutdown: &Arc<AtomicBool>,
) -> Result<String, ProxyDenial> {
    let mut scratch = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line_bytes: Vec<u8> = buf.drain(..pos).collect();
            buf.drain(..2);
            return String::from_utf8(line_bytes).map_err(|_| ProxyDenial::BadRequest);
        }
        if buf.len() > MAX_HEADER_BYTES
            || shutdown.load(Ordering::Acquire)
            || Instant::now() > deadline
        {
            return Err(ProxyDenial::BadRequest);
        }
        match reader.read(&mut scratch) {
            Ok(0) => return Err(ProxyDenial::BadRequest),
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return Err(ProxyDenial::BadRequest),
        }
    }
}

fn stream_upstream_response<W: Write>(
    upstream: &mut TcpStream,
    client: &mut W,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), ProxyDenial> {
    let start = Instant::now();
    let mut total = 0usize;
    let mut buf = [0u8; 16 * 1024];
    loop {
        if shutdown.load(Ordering::Acquire) || start.elapsed() > MAX_TUNNEL_LIFETIME {
            break;
        }
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n);
                if total > MAX_HTTP_RESPONSE_BYTES {
                    break;
                }
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = client.flush();
    Ok(())
}

fn relay_bidirectional<A: ProxyClientStream, B: ProxyClientStream>(
    a: A,
    b: B,
    shutdown: &Arc<AtomicBool>,
) {
    let _ = a.set_io_timeouts(Some(IO_POLL_SLICE), Some(WRITE_TIMEOUT));
    let _ = b.set_io_timeouts(Some(IO_POLL_SLICE), Some(WRITE_TIMEOUT));
    let Ok(mut a_reader) = a.try_clone_stream() else {
        let _ = a.shutdown_stream(Shutdown::Both);
        let _ = b.shutdown_stream(Shutdown::Both);
        return;
    };
    let Ok(mut b_writer) = b.try_clone_stream() else {
        let _ = a.shutdown_stream(Shutdown::Both);
        let _ = b.shutdown_stream(Shutdown::Both);
        return;
    };

    let flag_worker = Arc::clone(shutdown);
    let forward = thread::spawn(move || {
        pump_one_way(&mut a_reader, &mut b_writer, &flag_worker);
        let _ = b_writer.shutdown_stream(Shutdown::Write);
    });

    let mut b_reader = b;
    let mut a_writer = a;
    pump_one_way(&mut b_reader, &mut a_writer, shutdown);
    let _ = a_writer.shutdown_stream(Shutdown::Write);

    let _ = forward.join();
    let _ = a_writer.shutdown_stream(Shutdown::Both);
    let _ = b_reader.shutdown_stream(Shutdown::Both);
}

fn pump_one_way<R: Read, W: Write>(reader: &mut R, writer: &mut W, shutdown: &Arc<AtomicBool>) {
    let start = Instant::now();
    let mut transferred = 0usize;
    let mut buf = [0u8; 16 * 1024];
    loop {
        if shutdown.load(Ordering::Acquire) || start.elapsed() > MAX_TUNNEL_LIFETIME {
            break;
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                transferred = transferred.saturating_add(n);
                if transferred > MAX_TUNNEL_BYTES {
                    break;
                }
                if writer.write_all(&buf[..n]).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

fn write_http_error<W: Write>(writer: &mut W, status: u16, reason: &str) -> io::Result<()> {
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_grant(
        host: &str,
        port: u16,
        operation: NetworkOperation,
        data: DataClass,
    ) -> NetworkAccess {
        NetworkAccess {
            protocol: NetworkProtocol::Http,
            host: host.to_string(),
            port: NonZeroU16::new(port).unwrap(),
            operation,
            data,
        }
    }

    fn https_grant(
        host: &str,
        port: u16,
        operation: NetworkOperation,
        data: DataClass,
    ) -> NetworkAccess {
        NetworkAccess {
            protocol: NetworkProtocol::Https,
            host: host.to_string(),
            port: NonZeroU16::new(port).unwrap(),
            operation,
            data,
        }
    }

    fn send_raw_proxy_request(proxy_port: u16, raw: &[u8]) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(raw).unwrap();
        stream.flush().unwrap();
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn enforces_http_allowlist_methods_dataclass_and_blocks_smuggling() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut conn, _)) = upstream.accept() {
                    let mut req = [0u8; 2048];
                    let n = conn.read(&mut req).unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&req[..n]);
                    let body = if req_text.starts_with("POST ") {
                        "posted-ok"
                    } else {
                        "fetched-ok"
                    };
                    let _ = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    // Signal end of response, then drain any unread request bytes
                    // so closing a socket with buffered input does not emit TCP RST
                    // and truncate the response on macOS/BSD.
                    let _ = conn.shutdown(Shutdown::Write);
                    let mut drain = [0u8; 512];
                    while conn.read(&mut drain).unwrap_or(0) > 0 {}
                }
            }
        });

        // Project files are present (`has_project_files = true`):
        // - `Fetch + Public` on `upstream_port` MUST allow GET
        // - `Send + Public` on `upstream_port` MUST DENY POST (requires ProjectPrivate!)
        let proxy = EgressProxy::start_tcp(
            vec![
                http_grant(
                    "127.0.0.1",
                    upstream_port,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
                http_grant(
                    "127.0.0.1",
                    upstream_port,
                    NetworkOperation::Send,
                    DataClass::Public,
                ),
            ],
            true,
        )
        .unwrap();
        let pport = proxy.client_proxy_port();

        // 1. Authorized GET succeeds.
        let ok_resp = send_raw_proxy_request(
            pport,
            format!(
                "GET http://127.0.0.1:{upstream_port}/docs HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
        assert!(ok_resp.ends_with("fetched-ok"));

        // 2. Ungranted port denied with 403.
        let bad_port = upstream_port.wrapping_add(1).max(1);
        let deny_port = send_raw_proxy_request(
            pport,
            format!("GET http://127.0.0.1:{bad_port}/docs HTTP/1.1\r\n\r\n").as_bytes(),
        );
        assert!(
            deny_port.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {deny_port}"
        );

        // 3. Ungranted host denied with 403.
        let deny_host = send_raw_proxy_request(
            pport,
            format!("GET http://ungranted.example:{upstream_port}/ HTTP/1.1\r\n\r\n").as_bytes(),
        );
        assert!(
            deny_host.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {deny_host}"
        );

        // 4. POST with only `Send + Public` while `has_project_files = true` denied with 403.
        let deny_post = send_raw_proxy_request(
            pport,
            format!(
                "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nContent-Length: 6\r\n\r\nsecret"
            )
            .as_bytes(),
        );
        assert!(
            deny_post.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {deny_post}"
        );

        // 5. GET smuggling a request body denied with 403.
        let deny_get_body = send_raw_proxy_request(
            pport,
            format!(
                "GET http://127.0.0.1:{upstream_port}/docs HTTP/1.1\r\nContent-Length: 6\r\n\r\nsecret"
            )
            .as_bytes(),
        );
        assert!(
            deny_get_body.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {deny_get_body}"
        );

        // 6. CONNECT tunnel on an `Http`-only grant denied with 403.
        let deny_connect = send_raw_proxy_request(
            pport,
            format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\n\r\n").as_bytes(),
        );
        assert!(
            deny_connect.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {deny_connect}"
        );

        // 7. Smuggling attacks (Host mismatch, CL+TE, Upgrade) denied with 400.
        let host_mismatch = send_raw_proxy_request(
            pport,
            format!(
                "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nHost: evil.example:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            host_mismatch.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {host_mismatch}"
        );

        let cl_te = send_raw_proxy_request(
            pport,
            format!(
                "POST http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            cl_te.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {cl_te}"
        );

        let upgrade = send_raw_proxy_request(
            pport,
            format!(
                "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            upgrade.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {upgrade}"
        );

        drop(proxy);

        // Now grant `Send + ProjectPrivate`: POST (including chunked encoding) succeeds!
        let proxy_priv = EgressProxy::start_tcp(
            vec![http_grant(
                "127.0.0.1",
                upstream_port,
                NetworkOperation::Send,
                DataClass::ProjectPrivate,
            )],
            true,
        )
        .unwrap();
        let post_ok = send_raw_proxy_request(
            proxy_priv.client_proxy_port(),
            format!(
                "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(post_ok.starts_with("HTTP/1.1 200 OK"), "got: {post_ok}");
        assert!(post_ok.ends_with("posted-ok"), "got: {post_ok:?}");
        drop(proxy_priv);
        let _ = server.join();
    }

    #[test]
    fn blocks_dns_rebinding_to_loopback_imds_and_proxy_self_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_port = addr.port();

        let policy = EgressPolicy::new(
            vec![
                http_grant(
                    "rebind-loopback.example",
                    8080,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
                http_grant(
                    "rebind-mapped.example",
                    8080,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
                http_grant(
                    "rebind-imds.example",
                    80,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
                http_grant(
                    "127.0.0.1",
                    proxy_port,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
            ],
            false,
            Some(proxy_port),
        )
        .with_resolver(|host, port| match host {
            "rebind-loopback.example" => {
                Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
            }
            "rebind-mapped.example" => {
                let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
                Ok(vec![SocketAddr::new(IpAddr::V6(mapped), port)])
            }
            "rebind-imds.example" => Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                port,
            )]),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "unknown")),
        });

        let proxy =
            EgressProxy::start_tcp_with_listener_and_policy(listener, addr, policy).unwrap();

        for target in [
            "http://rebind-loopback.example:8080/",
            "http://rebind-mapped.example:8080/",
            "http://rebind-imds.example/",
            &format!("http://127.0.0.1:{proxy_port}/"),
        ] {
            let resp = send_raw_proxy_request(
                proxy_port,
                format!("GET {target} HTTP/1.1\r\n\r\n").as_bytes(),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "SSRF target {target} was not blocked: {resp}"
            );
        }
        drop(proxy);
    }

    #[test]
    fn rejects_non_ascii_request_target_without_panicking() {
        let proxy = EgressProxy::start_tcp(Vec::new(), false).unwrap();
        let response = send_raw_proxy_request(
            proxy.client_proxy_port(),
            "GET http:/\u{e9} HTTP/1.1\r\nHost: example.test\r\n\r\n".as_bytes(),
        );
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {response}"
        );
    }

    #[test]
    fn loopback_alias_requires_matching_protocol_and_operation() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_server = thread::spawn(move || {
            let (mut conn, _) = upstream.accept().unwrap();
            let mut req = [0u8; 2048];
            let _ = conn.read(&mut req);
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let policy = EgressPolicy::new(
            vec![
                https_grant(
                    "mismatch-tls.example",
                    upstream_port,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
                http_grant(
                    "mismatch-http.example",
                    upstream_port,
                    NetworkOperation::Send,
                    DataClass::ProjectPrivate,
                ),
                http_grant(
                    "allowed-loopback.example",
                    upstream_port,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
                http_grant(
                    "127.0.0.1",
                    upstream_port,
                    NetworkOperation::Fetch,
                    DataClass::Public,
                ),
            ],
            true,
            Some(addr.port()),
        )
        .with_resolver(move |host, port| match host {
            "mismatch-tls.example" | "mismatch-http.example" | "allowed-loopback.example" => {
                Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
            }
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "unknown")),
        });

        let proxy =
            EgressProxy::start_tcp_with_listener_and_policy(listener, addr, policy).unwrap();
        let proxy_port = proxy.client_proxy_port();

        // Https CONNECT must not borrow an Http Fetch loopback grant.
        let connect = send_raw_proxy_request(
            proxy_port,
            format!(
                "CONNECT mismatch-tls.example:{upstream_port} HTTP/1.1\r\nHost: mismatch-tls.example:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            connect.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {connect}"
        );

        // Http Send must not borrow an Http Fetch loopback grant.
        let post = send_raw_proxy_request(
            proxy_port,
            format!(
                "POST http://mismatch-http.example:{upstream_port}/upload HTTP/1.1\r\nHost: mismatch-http.example:{upstream_port}\r\nContent-Length: 4\r\n\r\ndata"
            )
            .as_bytes(),
        );
        assert!(post.starts_with("HTTP/1.1 403 Forbidden"), "got: {post}");

        // A matching Http Fetch loopback grant still authorizes the alias.
        let get = send_raw_proxy_request(
            proxy_port,
            format!(
                "GET http://allowed-loopback.example:{upstream_port}/ HTTP/1.1\r\nHost: allowed-loopback.example:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(get.starts_with("HTTP/1.1 200 OK"), "got: {get}");
        assert!(get.ends_with("ok"));
        drop(proxy);
        upstream_server.join().unwrap();
    }

    #[test]
    fn connect_tunnel_streams_bidirectionally_only_for_send_project_private_when_files_visible() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();

        // Fetch + Public HTTPS grant MUST be denied for opaque CONNECT when workspace files are visible.
        let fetch_proxy = EgressProxy::start_tcp(
            vec![https_grant(
                "127.0.0.1",
                upstream_port,
                NetworkOperation::Fetch,
                DataClass::Public,
            )],
            true,
        )
        .unwrap();
        let denied_fetch_connect = send_raw_proxy_request(
            fetch_proxy.client_proxy_port(),
            format!(
                "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(
            denied_fetch_connect.starts_with("HTTP/1.1 403 Forbidden"),
            "opaque CONNECT on Fetch+Public must be denied when project files are visible: {denied_fetch_connect}"
        );
        drop(fetch_proxy);

        let server = thread::spawn(move || {
            let (mut conn, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 11];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"client-ping");
            conn.write_all(b"server-pong").unwrap();
            conn.flush().unwrap();
        });

        let proxy = EgressProxy::start_tcp(
            vec![https_grant(
                "127.0.0.1",
                upstream_port,
                NetworkOperation::Send,
                DataClass::ProjectPrivate,
            )],
            true,
        )
        .unwrap();
        let pport = proxy.client_proxy_port();

        // Cleartext HTTP GET must be denied on an Https-only grant (no downgrade).
        let downgrade = send_raw_proxy_request(
            pport,
            format!("GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\n\r\n").as_bytes(),
        );
        assert!(
            downgrade.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {downgrade}"
        );

        // CONNECT tunnel succeeds and forwards bidirectional bytes.
        let mut client = TcpStream::connect(("127.0.0.1", pport)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            client,
            "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        )
        .unwrap();
        client.flush().unwrap();

        let mut established = [0u8; 39];
        client.read_exact(&mut established).unwrap();
        assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        client.write_all(b"client-ping").unwrap();
        client.flush().unwrap();
        let mut reply = [0u8; 11];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"server-pong");
        drop(client);
        drop(proxy);
        server.join().unwrap();
    }

    #[test]
    fn blocks_rfc1918_cgnat_ula_site_local_nat64_and_v4_compatible_ssrf_ips() {
        let forbidden = [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "192.0.0.1",
            "198.18.0.1",
            "fd00::1",
            "fc00::1",
            "fec0::1",
            "fe80::1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "::10.0.0.1",
            "::ffff:192.168.1.1",
        ];
        for ip_str in forbidden {
            let ip: IpAddr = ip_str.parse().unwrap();
            let normalized = normalize_ip(ip);
            assert!(
                is_forbidden_special_ip(normalized),
                "SSRF IP {ip_str} (normalized {normalized}) must be blocked"
            );
        }
        // Public IPv4/IPv6 remain permitted.
        assert!(!is_forbidden_special_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_forbidden_special_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    #[test]
    fn strips_connection_nominated_headers_caps_trailers_and_enforces_proxy_auth() {
        let raw = b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive, X-Custom-Hop\r\nX-Custom-Hop: secret-hop\r\nX-Keep: ok\r\n\r\n";
        let parsed = parse_http_head(raw).unwrap();
        assert!(
            !parsed
                .forwarded_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("X-Custom-Hop"))
        );
        assert!(
            parsed
                .forwarded_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("X-Keep"))
        );

        // Oversized chunked trailers rejected.
        let mut trailer_payload = b"0\r\n".to_vec();
        for i in 0..80 {
            trailer_payload.extend_from_slice(format!("X-T{i}: val\r\n").as_bytes());
        }
        trailer_payload.extend_from_slice(b"\r\n");
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut cursor = io::Cursor::new(Vec::<u8>::new());
        let err = read_chunked_body(&mut cursor, &mut trailer_payload, &shutdown).unwrap_err();
        assert_eq!(err, ProxyDenial::PayloadTooLarge);

        // Authenticated proxy rejects unauthenticated client with 407.
        let proxy = EgressProxy::start_tcp_authenticated(
            vec![http_grant(
                "127.0.0.1",
                9,
                NetworkOperation::Fetch,
                DataClass::Public,
            )],
            false,
        )
        .unwrap();
        let resp = send_raw_proxy_request(
            proxy.client_proxy_port(),
            b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
        );
        assert!(
            resp.starts_with("HTTP/1.1 407 "),
            "expected 407, got: {resp}"
        );
        assert!(
            MAX_CONCURRENT_CONNS * 2 + 2 <= crate::sandbox::NETWORK_RELAY_PROCESS_HEADROOM as usize
        );
    }
}
