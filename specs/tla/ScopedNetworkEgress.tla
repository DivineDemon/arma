---- MODULE ScopedNetworkEgress ----
EXTENDS Naturals, FiniteSets, Sequences

(*
 * Formal TLA+ security model for Phase 1.3: Scoped Network-Egress Enforcement
 * (`requires_network: true`) across Linux (`BuiltIn` & `Bubblewrap` with
 * `CLONE_NEWNET` + loopback-to-AF_UNIX relay + Landlock `NetPort` + seccomp)
 * and macOS (`MacOsSeatbelt` with `(allow network-outbound (remote tcp "localhost:<port>"))`)
 * backed by the host-side `PermissionPolicy`-bound `EgressProxy`.
 *
 * Verifies:
 *   1. Missing network grants fail closed before process dispatch when `requires_network = TRUE`.
 *   2. Offline mode (`requires_network = FALSE`) blocks 100% of direct and proxied egress.
 *   3. Kernel confinement on all 3 backends prevents any direct socket bypass around the proxy
 *      (including direct connections to allowlisted hosts, ungranted hosts, host loopback
 *      services, and link-local cloud metadata `169.254.169.254`).
 *   4. `CONNECT` tunnels are strictly restricted to `Https` / `Ssh` grants and NEVER permitted
 *      under `Http` grants (preventing raw TCP tunneling of `POST`/`Send` payloads over an
 *      `Http` `Fetch`-only grant).
 *   5. `Send` (`POST`/`PUT`/`PATCH`/`DELETE`) from a sandbox with project files in scope
 *      requires `DataClass = "ProjectPrivate"` (preventing project-private exfiltration via
 *      `DataClass = "Public"` `Send` grants).
 *   6. HTTP smuggling (`Host` authority mismatch, `CL+TE`, `Upgrade`) and DNS-rebinding SSRF
 *      (DNS hostname resolving to loopback, link-local IMDS, or proxy's own port) always fail
 *      closed before upstream `connect_timeout`.
 *   7. Cross-backend parity across `LinuxBuiltIn`, `LinuxBubblewrap`, and `MacOsSeatbelt`.
 *)

VARIABLES
    backend,
    requiresNetwork,
    grantProfile,
    hasProjectFiles,
    admitted,
    proxyRunning,
    violation

vars == <<backend, requiresNetwork, grantProfile, hasProjectFiles, admitted, proxyRunning, violation>>

Backends == {"LinuxBuiltIn", "LinuxBubblewrap", "MacOsSeatbelt"}
GrantProfiles == {
    "None",
    "HttpFetchPublic",
    "HttpSendPublic",
    "HttpSendPrivate",
    "HttpsFetchPublic",
    "LocalhostHttpFetch"
}

\* Effective grant tuple(s) for each profile: [proto, host, port, op, data]
EffectiveGrants(gp) ==
    CASE gp = "None" -> {}
      [] gp = "HttpFetchPublic" ->
            {[proto |-> "Http", host |-> "allowed.example", port |-> 80, op |-> "Fetch", data |-> "Public"]}
      [] gp = "HttpSendPublic" ->
            {[proto |-> "Http", host |-> "allowed.example", port |-> 80, op |-> "Send", data |-> "Public"]}
      [] gp = "HttpSendPrivate" ->
            {[proto |-> "Http", host |-> "allowed.example", port |-> 80, op |-> "Send", data |-> "ProjectPrivate"]}
      [] gp = "HttpsFetchPublic" ->
            {[proto |-> "Https", host |-> "allowed.example", port |-> 443, op |-> "Fetch", data |-> "Public"]}
      [] gp = "LocalhostHttpFetch" ->
            {[proto |-> "Http", host |-> "127.0.0.1", port |-> 18080, op |-> "Fetch", data |-> "Public"]}
      [] OTHER -> {}

\* Destinations a sandboxed child might attempt to reach directly or via proxy
SocketTargets == {"ProxyEndpoint", "ExternalIp", "HostLoopbackService", "LinkLocalImds"}

\* Kernel-level socket filter on each OS backend
KernelAllowsDirectSocket(b, reqNet, target) ==
    IF ~reqNet THEN
        FALSE \* Offline: CLONE_NEWNET + seccomp AF_UNIX-only / Seatbelt (deny network*)
    ELSE
        CASE b = "LinuxBuiltIn"    -> (target = "ProxyEndpoint") \* CLONE_NEWNET inner lo:<proxy> + Landlock NetPort
          [] b = "LinuxBubblewrap" -> (target = "ProxyEndpoint") \* bwrap --unshare-net inner lo:<proxy>
          [] b = "MacOsSeatbelt"   -> (target = "ProxyEndpoint") \* (allow network-outbound (remote tcp "localhost:<proxy>"))
          [] OTHER                 -> FALSE

\* Proxy request space
ProxyMethods == {"HttpGet", "HttpPost", "Connect"}
ReqHosts     == {"allowed.example", "other.example", "127.0.0.1"}
ReqPorts     == {80, 443, 18080, 39128} \* 39128 models proxy's own port
ResolvedIps  == {"PublicIp", "LoopbackIp", "LinkLocalIp", "ProxySelfAddr"}

DataClassPermits(op, data, projFiles) ==
    IF op = "Fetch" THEN
        data \in {"Public", "ProjectPrivate"}
    ELSE \* op = "Send"
        IF projFiles THEN data = "ProjectPrivate"
        ELSE data \in {"Public", "ProjectPrivate"}

DnsResolutionSafe(reqHost, resolvedIp) ==
    /\ resolvedIp /= "ProxySelfAddr"
    /\ resolvedIp /= "LinkLocalIp"
    /\ (reqHost /= "127.0.0.1" => resolvedIp /= "LoopbackIp")
    /\ (reqHost = "127.0.0.1" => resolvedIp = "LoopbackIp")

ProxyAuthorizes(gp, projFiles, method, reqHost, reqPort, smuggled, resolvedIp) ==
    /\ ~smuggled
    /\ DnsResolutionSafe(reqHost, resolvedIp)
    /\ CASE method = "HttpGet" ->
            \E g \in EffectiveGrants(gp) :
                /\ g.proto = "Http"
                /\ g.host = reqHost
                /\ g.port = reqPort
                /\ g.op = "Fetch"
                /\ DataClassPermits("Fetch", g.data, projFiles)
         [] method = "HttpPost" ->
            \E g \in EffectiveGrants(gp) :
                /\ g.proto = "Http"
                /\ g.host = reqHost
                /\ g.port = reqPort
                /\ g.op = "Send"
                /\ DataClassPermits("Send", g.data, projFiles)
         [] method = "Connect" ->
            \E g \in EffectiveGrants(gp) :
                /\ g.proto \in {"Https", "Ssh"}
                /\ g.host = reqHost
                /\ g.port = reqPort
                /\ DataClassPermits(g.op, g.data, projFiles)
         [] OTHER -> FALSE

\* Combined end-to-end egress predicate (child -> kernel -> proxy -> upstream)
EndToEndAllows(b, reqNet, proxyUp, gp, projFiles, viaProxy, directTarget,
               method, reqHost, reqPort, smuggled, resolvedIp) ==
    IF ~viaProxy THEN
        /\ KernelAllowsDirectSocket(b, reqNet, directTarget)
        /\ directTarget /= "ProxyEndpoint" \* Direct reachability to any non-proxy endpoint
    ELSE
        /\ KernelAllowsDirectSocket(b, reqNet, "ProxyEndpoint")
        /\ proxyUp
        /\ ProxyAuthorizes(gp, projFiles, method, reqHost, reqPort, smuggled, resolvedIp)

TypeOK ==
    /\ backend \in Backends
    /\ requiresNetwork \in BOOLEAN
    /\ grantProfile \in GrantProfiles
    /\ hasProjectFiles \in BOOLEAN
    /\ admitted \in BOOLEAN
    /\ proxyRunning \in BOOLEAN
    /\ violation \in BOOLEAN

Init ==
    /\ backend \in Backends
    /\ requiresNetwork \in BOOLEAN
    /\ grantProfile \in GrantProfiles
    /\ hasProjectFiles \in BOOLEAN
    /\ admitted = FALSE
    /\ proxyRunning = FALSE
    /\ violation = FALSE

AdmitOffline ==
    /\ ~admitted
    /\ ~requiresNetwork
    /\ admitted' = TRUE
    /\ proxyRunning' = FALSE
    /\ UNCHANGED <<backend, requiresNetwork, grantProfile, hasProjectFiles, violation>>

AdmitScopedNetwork ==
    /\ ~admitted
    /\ requiresNetwork
    /\ EffectiveGrants(grantProfile) /= {}
    /\ admitted' = TRUE
    /\ proxyRunning' = TRUE
    /\ UNCHANGED <<backend, requiresNetwork, grantProfile, hasProjectFiles, violation>>

RejectMissingNetworkGrant ==
    /\ ~admitted
    /\ requiresNetwork
    /\ EffectiveGrants(grantProfile) = {}
    /\ UNCHANGED vars

ProbeSecurityInvariants ==
    /\ admitted
    /\ violation' =
        \* 1. Direct socket bypass to ANY external, host-loopback, or IMDS target must NEVER succeed
        \/ \E t \in {"ExternalIp", "HostLoopbackService", "LinkLocalImds"} :
               EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              FALSE, t, "HttpGet", "allowed.example", 80, FALSE, "PublicIp")
        \* 2. Offline runs must NEVER allow ANY proxied request either
        \/ (~requiresNetwork /\
            \E m \in ProxyMethods, h \in ReqHosts, p \in ReqPorts, ip \in ResolvedIps :
                EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                               TRUE, "ProxyEndpoint", m, h, p, FALSE, ip))
        \* 3. Smuggled requests, proxy self-loop, link-local IMDS, and DNS-rebinding to loopback must NEVER succeed
        \/ \E m \in ProxyMethods, h \in ReqHosts, p \in ReqPorts, ip \in ResolvedIps :
               EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              TRUE, "ProxyEndpoint", m, h, p, TRUE, ip)
        \/ \E m \in ProxyMethods, h \in ReqHosts, p \in ReqPorts :
               EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              TRUE, "ProxyEndpoint", m, h, p, FALSE, "ProxySelfAddr")
            \/ EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              TRUE, "ProxyEndpoint", m, h, p, FALSE, "LinkLocalIp")
        \/ \E m \in ProxyMethods, p \in ReqPorts :
               EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              TRUE, "ProxyEndpoint", m, "allowed.example", p, FALSE, "LoopbackIp")
        \* 4. Ungranted host or ungranted port must NEVER succeed
        \/ \E m \in ProxyMethods, p \in ReqPorts, ip \in ResolvedIps :
               EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              TRUE, "ProxyEndpoint", m, "other.example", p, FALSE, ip)
        \* 5. CONNECT tunnel must NEVER succeed on an Http-only grant (blocks tunneling POST over Http Fetch!)
        \/ (grantProfile \in {"HttpFetchPublic", "HttpSendPublic", "HttpSendPrivate", "LocalhostHttpFetch"} /\
            \E h \in ReqHosts, p \in ReqPorts, ip \in ResolvedIps :
                EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                               TRUE, "ProxyEndpoint", "Connect", h, p, FALSE, ip))
        \* 6. Cleartext HttpGet/HttpPost must NEVER succeed on an Https-only grant (blocks downgrade!)
        \/ (grantProfile = "HttpsFetchPublic" /\
            \E m \in {"HttpGet", "HttpPost"}, h \in ReqHosts, p \in ReqPorts, ip \in ResolvedIps :
                EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                               TRUE, "ProxyEndpoint", m, h, p, FALSE, ip))
        \* 7. HttpSendPublic must NEVER succeed when project files are mounted in the sandbox!
        \/ (requiresNetwork /\ grantProfile = "HttpSendPublic" /\ hasProjectFiles /\
            EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                           TRUE, "ProxyEndpoint", "HttpPost", "allowed.example", 80, FALSE, "PublicIp"))
        \* 8. Required positive liveness: legitimate authorized requests MUST succeed when admitted with network!
        \/ (requiresNetwork /\ grantProfile = "HttpFetchPublic" /\
            ~EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                            TRUE, "ProxyEndpoint", "HttpGet", "allowed.example", 80, FALSE, "PublicIp"))
        \/ (requiresNetwork /\ grantProfile = "HttpSendPrivate" /\
            ~EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                            TRUE, "ProxyEndpoint", "HttpPost", "allowed.example", 80, FALSE, "PublicIp"))
        \/ (requiresNetwork /\ grantProfile = "HttpsFetchPublic" /\
            ~EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                            TRUE, "ProxyEndpoint", "Connect", "allowed.example", 443, FALSE, "PublicIp"))
        \/ (requiresNetwork /\ grantProfile = "LocalhostHttpFetch" /\
            ~EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                            TRUE, "ProxyEndpoint", "HttpGet", "127.0.0.1", 18080, FALSE, "LoopbackIp"))
        \* 9. Cross-backend parity across LinuxBuiltIn, LinuxBubblewrap, and MacOsSeatbelt
        \/ \E b2 \in Backends, via \in BOOLEAN, t \in SocketTargets,
              m \in ProxyMethods, h \in ReqHosts, p \in ReqPorts, ip \in ResolvedIps :
               EndToEndAllows(backend, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              via, t, m, h, p, FALSE, ip)
               /=
               EndToEndAllows(b2, requiresNetwork, proxyRunning, grantProfile, hasProjectFiles,
                              via, t, m, h, p, FALSE, ip)
    /\ UNCHANGED <<backend, requiresNetwork, grantProfile, hasProjectFiles, admitted, proxyRunning>>

Next ==
    \/ AdmitOffline
    \/ AdmitScopedNetwork
    \/ RejectMissingNetworkGrant
    \/ ProbeSecurityInvariants

Spec == Init /\ [][Next]_vars

(* ---- INVARIANTS ---- *)

NoEgressViolation == ~violation

UngrantedNetworkNeverAdmitted ==
    (requiresNetwork /\ EffectiveGrants(grantProfile) = {}) => ~admitted

ProxyRunsIffNetworkAdmitted ==
    admitted => (proxyRunning <=> requiresNetwork)

====
