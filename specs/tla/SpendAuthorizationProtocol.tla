---- MODULE SpendAuthorizationProtocol ----
EXTENDS Naturals, FiniteSets

(*
 * Multi-actor TLA+ model of `crates/intelligence/src/{spend_authorization,free_eligibility,route_policy}.rs` (S0.2).
 *
 * Models concurrent dispatch admission and settlement against:
 *   - Default `SpendLimit::FreeOnly` (zero unapproved spend).
 *   - Missing/stale pricing or `None` provenance (fail closed).
 *   - Zero-cost paid route spoofing (`knownCost = 0` on paid route rejected).
 *   - Duplicate `PriceUnit` rejection.
 *   - Task budget cap conservation across concurrent reservations + settlements.
 *)

Reqs == {"r1", "r2"}
CONSTANTS TaskCap

VARIABLES
    spendMode,          \* "FreeOnly" | "PaidCapped"
    reqState,           \* [Reqs -> {"Pending", "Reserved", "Settled", "Denied"}]
    reqCost,            \* [Reqs -> 0..2]
    reqHasProvenance,   \* [Reqs -> BOOLEAN]
    reqPriceFresh,      \* [Reqs -> BOOLEAN]
    reqIsPaid,          \* [Reqs -> BOOLEAN]
    reqDupUnit,         \* [Reqs -> BOOLEAN]
    reserved,
    settled

vars == <<spendMode, reqState, reqCost, reqHasProvenance, reqPriceFresh,
          reqIsPaid, reqDupUnit, reserved, settled>>

TypeOK ==
    /\ spendMode \in {"FreeOnly", "PaidCapped"}
    /\ reqState \in [Reqs -> {"Pending", "Reserved", "Settled", "Denied"}]
    /\ reqCost \in [Reqs -> 0..2]
    /\ reqHasProvenance \in [Reqs -> BOOLEAN]
    /\ reqPriceFresh \in [Reqs -> BOOLEAN]
    /\ reqIsPaid \in [Reqs -> BOOLEAN]
    /\ reqDupUnit \in [Reqs -> BOOLEAN]
    /\ reserved \in 0..TaskCap
    /\ settled \in 0..TaskCap

Init ==
    /\ spendMode \in {"FreeOnly", "PaidCapped"}
    /\ reqState = [r \in Reqs |-> "Pending"]
    /\ reqCost \in [Reqs -> 0..2]
    /\ reqHasProvenance \in [Reqs -> BOOLEAN]
    /\ reqPriceFresh \in [Reqs -> BOOLEAN]
    /\ reqIsPaid \in [Reqs -> BOOLEAN]
    /\ reqDupUnit \in [Reqs -> BOOLEAN]
    /\ reserved = 0
    /\ settled = 0

Eligible(r) ==
    /\ reqHasProvenance[r]
    /\ reqPriceFresh[r]
    /\ ~reqDupUnit[r]
    /\ IF ~reqIsPaid[r]
       THEN reqCost[r] = 0
       ELSE /\ spendMode = "PaidCapped"
            /\ reqCost[r] > 0
            /\ reserved + settled + reqCost[r] <= TaskCap

Authorize(r) ==
    /\ reqState[r] = "Pending"
    /\ IF Eligible(r)
       THEN /\ reqState' = [reqState EXCEPT ![r] = "Reserved"]
            /\ reserved' = reserved + reqCost[r]
       ELSE /\ reqState' = [reqState EXCEPT ![r] = "Denied"]
            /\ UNCHANGED reserved
    /\ UNCHANGED <<spendMode, reqCost, reqHasProvenance, reqPriceFresh,
                   reqIsPaid, reqDupUnit, settled>>

Settle(r) ==
    /\ reqState[r] = "Reserved"
    /\ reqState' = [reqState EXCEPT ![r] = "Settled"]
    /\ reserved' = reserved - reqCost[r]
    /\ settled' = settled + reqCost[r]
    /\ UNCHANGED <<spendMode, reqCost, reqHasProvenance, reqPriceFresh,
                   reqIsPaid, reqDupUnit>>

Stutter ==
    /\ \A r \in Reqs : reqState[r] \in {"Settled", "Denied"}
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Reqs : Authorize(r)
    \/ \E r \in Reqs : Settle(r)
    \/ Stutter

Fairness ==
    /\ \A r \in Reqs : WF_vars(Authorize(r))
    /\ \A r \in Reqs : WF_vars(Settle(r))

Spec == Init /\ [][Next]_vars /\ Fairness

FreeOnlyZeroSpend ==
    spendMode = "FreeOnly" => (reserved = 0 /\ settled = 0)

BudgetNeverExceeded ==
    reserved + settled <= TaskCap

NoUnverifiedAdmission ==
    \A r \in Reqs :
        (reqState[r] \in {"Reserved", "Settled"}) =>
            (reqHasProvenance[r] /\ reqPriceFresh[r] /\ ~reqDupUnit[r]
             /\ (reqIsPaid[r] => reqCost[r] > 0))

EventualSettlement ==
    <>(\A r \in Reqs : reqState[r] \in {"Settled", "Denied"} /\ reserved = 0)
====
