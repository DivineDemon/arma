---- MODULE ReadCoalescingAuthorization ----
EXTENDS Naturals, FiniteSets

\* Exhaustive safety model for Todo 1.14 read coalescing authorization.
\*
\* Models coalesce_reads: cancelled/unauthorized calls never execute or
\* deliver; writes never coalesce or memoize; pure-read memo reuse requires
\* request-time AND delivery-time authorization, matching scope/key, matching
\* result, and a sequence strictly inside (memo.sequence, memo.expires_at].
\* A memo with expires_at <= sequence is rejected.

\* Sequences are bounded to keep the state space finite.
SeqVals == {0, 1, 2}

VARIABLES
    phase,
    sequence,
    memo_sequence,
    memo_expires,
    memo_exists,
    call_pure,
    call_cancelled,
    request_authorized,
    delivery_authorized,
    key_match,
    result_match,
    outcome,
    memoIdSet,
    genMinSeq,
    genMaxSeq

OutcomeVals == {"None", "Cancelled", "NotPure", "Unauthorized",
                "Reused", "BeforeMemoSequence", "Expired",
                "KeyMismatch", "ResultMismatch", "NoMemo"}

\* Id of a memo generated from an execution group (F-1).
GenMemoId == "memo-gen"

vars == <<phase, sequence, memo_sequence, memo_expires, memo_exists,
          call_pure, call_cancelled, request_authorized,
          delivery_authorized, key_match, result_match, outcome,
          memoIdSet, genMinSeq, genMaxSeq>>

Init ==
    /\ phase = "Init"
    /\ sequence \in SeqVals
    /\ memo_sequence \in SeqVals
    /\ memo_expires \in SeqVals
    /\ memo_exists \in BOOLEAN
    /\ call_pure \in BOOLEAN
    /\ call_cancelled \in BOOLEAN
    /\ request_authorized \in BOOLEAN
    /\ delivery_authorized \in BOOLEAN
    /\ key_match \in BOOLEAN
    /\ result_match \in BOOLEAN
    /\ outcome = "None"
    /\ memoIdSet = {}
    /\ genMinSeq \in SeqVals
    /\ genMaxSeq \in SeqVals
    /\ (memo_exists = FALSE \/ memo_expires > memo_sequence)

\* A memo is valid only when expires_at > sequence (zero TTL rejected).
MemoValid == memo_exists /\ memo_expires > memo_sequence

\* Reuse conditions: pure read, not cancelled, request-time authorized,
\* delivery-time authorized, memo valid, key matches, result matches,
\* sequence strictly inside (memo.sequence, memo.expires_at].
ReuseOK == call_pure /\ ~call_cancelled /\ request_authorized
    /\ delivery_authorized /\ memo_exists /\ MemoValid
    /\ key_match /\ result_match
    /\ sequence > memo_sequence /\ sequence <= memo_expires

JudgeCancelled ==
    /\ phase = "Init"
    /\ call_cancelled
    /\ phase' = "Done"
    /\ outcome' = "Cancelled"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeWriteNeverCoalesceOrMemoize ==
    /\ phase = "Init"
    /\ ~call_cancelled
    /\ ~call_pure
    /\ phase' = "Done"
    /\ outcome' = "NotPure"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_cancelled, call_pure, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeNotAuthorizedNeverReusesMemo ==
    /\ phase = "Init"
    /\ ~call_cancelled
    /\ call_pure
    /\ request_authorized = FALSE
    /\ phase' = "Done"
    /\ outcome' = "Unauthorized"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeDeliveryUnauthorizedOrRevoked ==
    /\ phase = "Init"
    /\ ~call_cancelled
    /\ call_pure
    /\ request_authorized
    /\ delivery_authorized = FALSE
    /\ phase' = "Done"
    /\ outcome' = "Unauthorized"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeReuseMemo ==
    /\ phase = "Init"
    /\ ReuseOK
    /\ phase' = "Done"
    /\ outcome' = "Reused"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeMissBeforeMemoSequence ==
    /\ phase = "Init"
    /\ call_pure
    /\ ~call_cancelled
    /\ request_authorized
    /\ delivery_authorized
    /\ memo_exists
    /\ sequence <= memo_sequence
    /\ phase' = "Done"
    /\ outcome' = "BeforeMemoSequence"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeMissExpired ==
    /\ phase = "Init"
    /\ call_pure
    /\ ~call_cancelled
    /\ request_authorized
    /\ delivery_authorized
    /\ memo_exists
    /\ sequence > memo_expires
    /\ phase' = "Done"
    /\ outcome' = "Expired"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeMissKeyMismatch ==
    /\ phase = "Init"
    /\ call_pure
    /\ ~call_cancelled
    /\ request_authorized
    /\ delivery_authorized
    /\ memo_exists
    /\ ~key_match
    /\ sequence > memo_sequence
    /\ sequence <= memo_expires
    /\ phase' = "Done"
    /\ outcome' = "KeyMismatch"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeMissResultMismatch ==
    /\ phase = "Init"
    /\ call_pure
    /\ ~call_cancelled
    /\ request_authorized
    /\ delivery_authorized
    /\ memo_exists
    /\ ~result_match
    /\ sequence > memo_sequence
    /\ sequence <= memo_expires
    /\ phase' = "Done"
    /\ outcome' = "ResultMismatch"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

JudgeNoMemo ==
    /\ phase = "Init"
    /\ call_pure
    /\ ~call_cancelled
    /\ request_authorized
    /\ delivery_authorized
    /\ memo_exists = FALSE
    /\ phase' = "Done"
    /\ outcome' = "NoMemo"
    /\ UNCHANGED <<sequence, memo_sequence, memo_expires, memo_exists,
                    call_pure, call_cancelled, request_authorized,
                    delivery_authorized, key_match, result_match, memoIdSet, genMinSeq, genMaxSeq>>

\* F-1: generate a memo from an execution group whose call sequences
\* lie in [genMinSeq, genMaxSeq]. The generated memo has sequence =
\* genMinSeq and expires_at = max(genMaxSeq, genMinSeq + 1), so a
\* singleton group (min == max) is clamped to a one-sequence forward
\* window and a multi-call group keeps its observed upper bound.
GenMemoFromGroup ==
    /\ phase = "Init"
    /\ genMinSeq <= genMaxSeq
    /\ GenMemoId \notin memoIdSet
    /\ memo_sequence' = genMinSeq
    /\ memo_expires' = IF genMaxSeq > genMinSeq THEN genMaxSeq ELSE genMinSeq + 1
    /\ memo_exists' = TRUE
    /\ memoIdSet' = memoIdSet \union {GenMemoId}
    /\ UNCHANGED <<phase, sequence, outcome, call_pure, call_cancelled,
                    request_authorized, delivery_authorized,
                    key_match, result_match, genMinSeq, genMaxSeq>>

Done ==
    /\ phase = "Done"
    /\ UNCHANGED vars

Next ==
    \/ JudgeCancelled
    \/ JudgeWriteNeverCoalesceOrMemoize
    \/ JudgeNotAuthorizedNeverReusesMemo
    \/ JudgeDeliveryUnauthorizedOrRevoked
    \/ JudgeReuseMemo
    \/ JudgeMissBeforeMemoSequence
    \/ JudgeMissExpired
    \/ JudgeMissKeyMismatch
    \/ JudgeMissResultMismatch
    \/ JudgeNoMemo
    \/ GenMemoFromGroup
    \/ Done

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

\* 1. Cancelled calls never execute or deliver.
CancelledNeverExecutesOrDelivers ==
    (call_cancelled /\ phase = "Done") =>
        (outcome = "Cancelled")

\* 2. Writes never coalesce or memoize.  (A cancelled call is handled
\*    by the Cancelled action, so it is excluded here.)
WriteNeverCoalescesOrMemoizes ==
    (~call_pure /\ ~call_cancelled /\ phase = "Done") =>
        (outcome = "NotPure")

\* 3. Pure-read reuse requires request-time authorization.
ReuseRequiresRequestTimeAuthorization ==
    (phase = "Done" /\ outcome = "Reused") =>
        (request_authorized)

\* 4. Pure-read reuse requires delivery-time authorization.
ReuseRequiresDeliveryTimeAuthorization ==
    (phase = "Done" /\ outcome = "Reused") =>
        (delivery_authorized)

\* 5. Reuse requires scope/key match.
ReuseRequiresKeyMatch ==
    (phase = "Done" /\ outcome = "Reused") =>
        (key_match)

\* 6. Reuse requires result match.
ReuseRequiresResultMatch ==
    (phase = "Done" /\ outcome = "Reused") =>
        (result_match)

\* 7. Sequence strictly inside (memo.sequence, memo.expires_at].
SequenceStrictlyInsideMemoBounds ==
    (phase = "Done" /\ outcome = "Reused") =>
        (sequence > memo_sequence /\ sequence <= memo_expires)

\* 8. Zero-TTL memos are rejected: usable memo requires expires_at > sequence.
ZeroTtlRejected ==
    (ReuseOK) => (memo_expires > memo_sequence)

\* 9. Sequence must not precede or equal memo sequence (before-memo-sequence
\*    takes precedence over expiry).
BeforeMemoSequenceMiss ==
    (phase = "Done" /\ outcome = "BeforeMemoSequence") =>
        (sequence <= memo_sequence)

\* 10. Expired memo miss when sequence exceeds expiry.
ExpiredMemoMiss ==
    (phase = "Done" /\ outcome = "Expired") =>
        (sequence > memo_expires)

\* 11. Every memo in the final memo set (seeded or generated) has a
\* non-empty window: expires_at > sequence (zero TTL rejected).
GeneratedMemoWindowValid ==
    (/\ (memo_exists => memo_expires > memo_sequence))

\* 12. Generated memo ids do not collide: every id in the memo id set
\* is one of the allowed generated ids.
GeneratedMemoIdsDoNotCollide ==
    (memoIdSet = {} \/ memoIdSet = {GenMemoId})
====
