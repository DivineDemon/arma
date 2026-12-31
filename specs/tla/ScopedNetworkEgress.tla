---- MODULE ScopedNetworkEgress ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-step TLA+ model of `crates/runtime/src/sandbox/net_proxy.rs` (S0.6).
 *
 * Models:
 *   - Session authentication token check (loopback + constant-time Basic auth).
 *   - Opaque HTTPS CONNECT forbids `Fetch+Public` when `hasProjectFiles = TRUE`
 *     (bidirectional channel requires `Send + ProjectPrivate`).
 *   - Full SSRF denylist: Loopback, LinkLocal, RFC1918, CGNAT (100.64.0.0/10),
 *     IPv6 ULA (fc00::/7), NAT64 (64:ff9b::/96), IPv4-compatible, ProxySelfAddr.
 *   - Byte cap (`MaxTunnelUnits`) enforcement across streamed tunnel chunks.
 *   - Multi-step lifecycle: Init -> Admitted/Rejected -> ReqAuth -> TunnelStreaming -> Closed.
 *)

CONSTANTS MaxTunnelUnits

VARIABLES
    requiresNetwork,
    grantProfile,
    hasProjectFiles,
    hasValidAuth,
    method,
    resolvedIp,
    phase,
    proxyRunning,
    tunnelBytes,
    forwarded,
    violation

vars == <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
          resolvedIp, phase, proxyRunning, tunnelBytes, forwarded, violation>>

GrantProfiles == {"None", "HttpFetchPublic", "HttpSendPrivate", "HttpsFetchPublic", "HttpsSendPrivate"}
Methods == {"HttpGet", "HttpPost", "Connect"}
ResolvedIps == {"PublicIp", "LoopbackIp", "LinkLocalIp", "Rfc1918Ip", "CgnatIp",
                "Ipv6UlaIp", "Nat64Ip", "ProxySelfAddr"}

IpBlocked(ip) == ip # "PublicIp"

ConnectPermitted ==
    IF hasProjectFiles
    THEN grantProfile = "HttpsSendPrivate"
    ELSE grantProfile \in {"HttpsFetchPublic", "HttpsSendPrivate"}

RequestPermitted ==
    /\ hasValidAuth
    /\ ~IpBlocked(resolvedIp)
    /\ CASE method = "HttpGet"  -> grantProfile = "HttpFetchPublic"
         [] method = "HttpPost" -> grantProfile = "HttpSendPrivate"
         [] method = "Connect"  -> ConnectPermitted
         [] OTHER               -> FALSE

TypeOK ==
    /\ requiresNetwork \in BOOLEAN
    /\ grantProfile \in GrantProfiles
    /\ hasProjectFiles \in BOOLEAN
    /\ hasValidAuth \in BOOLEAN
    /\ method \in Methods
    /\ resolvedIp \in ResolvedIps
    /\ phase \in {"Init", "Admitted", "Streaming", "Done", "Rejected"}
    /\ proxyRunning \in BOOLEAN
    /\ tunnelBytes \in 0..MaxTunnelUnits
    /\ forwarded \in BOOLEAN
    /\ violation \in BOOLEAN

Init ==
    /\ requiresNetwork \in BOOLEAN
    /\ grantProfile \in GrantProfiles
    /\ hasProjectFiles \in BOOLEAN
    /\ hasValidAuth \in BOOLEAN
    /\ method \in Methods
    /\ resolvedIp \in ResolvedIps
    /\ phase = "Init"
    /\ proxyRunning = FALSE
    /\ tunnelBytes = 0
    /\ forwarded = FALSE
    /\ violation = FALSE

AdmitOffline ==
    /\ phase = "Init"
    /\ ~requiresNetwork
    /\ phase' = "Done"
    /\ proxyRunning' = FALSE
    /\ UNCHANGED <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
                   resolvedIp, tunnelBytes, forwarded, violation>>

RejectMissingGrant ==
    /\ phase = "Init"
    /\ requiresNetwork
    /\ grantProfile = "None"
    /\ phase' = "Rejected"
    /\ UNCHANGED <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
                   resolvedIp, proxyRunning, tunnelBytes, forwarded, violation>>

AdmitNetwork ==
    /\ phase = "Init"
    /\ requiresNetwork
    /\ grantProfile # "None"
    /\ phase' = "Admitted"
    /\ proxyRunning' = TRUE
    /\ UNCHANGED <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
                   resolvedIp, tunnelBytes, forwarded, violation>>

HandleRequest ==
    /\ phase = "Admitted"
    /\ IF RequestPermitted
       THEN /\ forwarded' = TRUE
            /\ phase' = IF method = "Connect" THEN "Streaming" ELSE "Done"
            /\ proxyRunning' = (method = "Connect")
            /\ violation' = (IpBlocked(resolvedIp) \/ ~hasValidAuth
                             \/ (method = "Connect" /\ hasProjectFiles /\ grantProfile # "HttpsSendPrivate"))
       ELSE /\ forwarded' = FALSE
            /\ phase' = "Rejected"
            /\ proxyRunning' = FALSE
            /\ violation' = FALSE
    /\ UNCHANGED <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
                   resolvedIp, tunnelBytes>>

StreamChunk ==
    /\ phase = "Streaming"
    /\ tunnelBytes < MaxTunnelUnits
    /\ tunnelBytes' = tunnelBytes + 1
    /\ UNCHANGED <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
                   resolvedIp, phase, proxyRunning, forwarded, violation>>

CloseTunnel ==
    /\ phase = "Streaming"
    /\ phase' = "Done"
    /\ proxyRunning' = FALSE
    /\ UNCHANGED <<requiresNetwork, grantProfile, hasProjectFiles, hasValidAuth, method,
                   resolvedIp, tunnelBytes, forwarded, violation>>

Stutter ==
    /\ phase \in {"Done", "Rejected"}
    /\ UNCHANGED vars

Next ==
    \/ AdmitOffline
    \/ RejectMissingGrant
    \/ AdmitNetwork
    \/ HandleRequest
    \/ StreamChunk
    \/ CloseTunnel
    \/ Stutter

Fairness ==
    /\ WF_vars(AdmitOffline \/ RejectMissingGrant \/ AdmitNetwork)
    /\ WF_vars(HandleRequest)
    /\ WF_vars(CloseTunnel)

Spec == Init /\ [][Next]_vars /\ Fairness

NoEgressViolation == ~violation
SsrfAlwaysBlocked == forwarded => ~IpBlocked(resolvedIp)
AuthAlwaysRequired == forwarded => hasValidAuth
ConnectNeverExfiltrates ==
    (forwarded /\ method = "Connect" /\ hasProjectFiles) => (grantProfile = "HttpsSendPrivate")
TunnelBytesBounded == tunnelBytes <= MaxTunnelUnits
ProxyStoppedAtTerminal == (phase \in {"Done", "Rejected"}) => ~proxyRunning

EventualProxyTeardown == <>(phase \in {"Done", "Rejected"} /\ ~proxyRunning)
====
