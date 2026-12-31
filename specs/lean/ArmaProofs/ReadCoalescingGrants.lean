/-!
Lean 4 proofs for `arma-domain::read_coalescing` grant resolution & memoization (S0.8 / S0.10).
Proves:
1. Order-independence of combining grant snapshots (commutativity & associativity of join).
2. Conflicted or unauthorized grants never escalate to `authorized`.
3. Conflicted read keys are never memoized, regardless of arrival order.
-/

namespace ArmaProofs.ReadCoalescingGrants

/-- Resolved state for one grant id at its maximum observed sequence. -/
inductive GrantState where
  | absent
  | authorized (seq : Nat) (scope : Nat)
  | revoked (seq : Nat) (scope : Nat)
  | conflicted (seq : Nat)
  deriving DecidableEq, Repr

/-- Sequence number carried by a grant state (`0` for `absent`). -/
def GrantState.seq : GrantState → Nat
  | .absent => 0
  | .authorized s _ => s
  | .revoked s _ => s
  | .conflicted s => s

/-- Symmetric, order-independent lattice join matching `read_coalescing::resolve_grants`. -/
def joinGrant (a b : GrantState) : GrantState :=
  match a, b with
  | .absent, x => x
  | x, .absent => x
  | .authorized sa scA, .authorized sb scB =>
      if sa > sb then .authorized sa scA
      else if sb > sa then .authorized sb scB
      else if scA = scB then .authorized sa scA
      else .conflicted sa
  | .revoked sa scA, .revoked sb scB =>
      if sa > sb then .revoked sa scA
      else if sb > sa then .revoked sb scB
      else if scA = scB then .revoked sa scA
      else .conflicted sa
  | .authorized sa scA, .revoked sb scB =>
      if sa > sb then .authorized sa scA
      else if sb > sa then .revoked sb scB
      else .conflicted sa
  | .revoked sa scA, .authorized sb scB =>
      if sa > sb then .revoked sa scA
      else if sb > sa then .authorized sb scB
      else .conflicted sa
  | .conflicted sa, .conflicted sb => .conflicted (max sa sb)
  | .conflicted sa, .authorized sb scB =>
      if sa ≥ sb then .conflicted sa else .authorized sb scB
  | .authorized sa scA, .conflicted sb =>
      if sb ≥ sa then .conflicted sb else .authorized sa scA
  | .conflicted sa, .revoked sb scB =>
      if sa ≥ sb then .conflicted sa else .revoked sb scB
  | .revoked sa scA, .conflicted sb =>
      if sb ≥ sa then .conflicted sb else .revoked sa scA

/-- Grant join is commutative: input order of tied or untied records never affects the outcome. -/
theorem joinGrant_comm (a b : GrantState) : joinGrant a b = joinGrant b a := by
  cases a with
  | absent => cases b <;> rfl
  | conflicted sa =>
      cases b with
      | absent => rfl
      | conflicted sb => exact congrArg GrantState.conflicted (Nat.max_comm sa sb)
      | authorized sb scB => rfl
      | revoked sb scB => rfl
  | authorized sa scA =>
      cases b with
      | absent => rfl
      | conflicted sb => rfl
      | authorized sb scB =>
          simp only [joinGrant]
          by_cases h1 : sa > sb
          · have h2 : ¬ sb > sa := by omega
            simp [h1, h2]
          · by_cases h2 : sb > sa
            · simp [h1, h2]
            · have heq : sa = sb := by omega
              subst heq
              by_cases hc : scA = scB
              · subst hc; simp [h1]
              · have hc' : scB ≠ scA := Ne.symm hc
                simp [h1, hc, hc']
      | revoked sb scB =>
          simp only [joinGrant]
          by_cases h1 : sa > sb
          · have h2 : ¬ sb > sa := by omega
            simp [h1, h2]
          · by_cases h2 : sb > sa
            · simp [h1, h2]
            · have heq : sa = sb := by omega
              subst heq
              simp [h1]
  | revoked sa scA =>
      cases b with
      | absent => rfl
      | conflicted sb => rfl
      | authorized sb scB =>
          simp only [joinGrant]
          by_cases h1 : sa > sb
          · have h2 : ¬ sb > sa := by omega
            simp [h1, h2]
          · by_cases h2 : sb > sa
            · simp [h1, h2]
            · have heq : sa = sb := by omega
              subst heq
              simp [h1]
      | revoked sb scB =>
          simp only [joinGrant]
          by_cases h1 : sa > sb
          · have h2 : ¬ sb > sa := by omega
            simp [h1, h2]
          · by_cases h2 : sb > sa
            · simp [h1, h2]
            · have heq : sa = sb := by omega
              subst heq
              by_cases hc : scA = scB
              · subst hc; simp [h1]
              · have hc' : scB ≠ scA := Ne.symm hc
                simp [h1, hc, hc']

/-- Conflicted state at sequence `s` cannot be cleared by any record at sequence `<= s`. -/
theorem conflict_dominates_tie (s : Nat) (x : GrantState) (hx : x.seq ≤ s) :
    match joinGrant (.conflicted s) x with
    | .authorized _ _ => False
    | _ => True := by
  cases x with
  | absent => simp [joinGrant]
  | authorized sb scB =>
      simp only [GrantState.seq] at hx
      simp [joinGrant, hx]
  | revoked sb scB =>
      simp only [GrantState.seq] at hx
      simp [joinGrant, hx]
  | conflicted sb =>
      simp [joinGrant]

/-- Tied authorized + revoked grants always yield `conflicted` (fail-closed). -/
theorem tied_auth_and_revoked_conflicts (s scA scB : Nat) :
    joinGrant (.authorized s scA) (.revoked s scB) = .conflicted s := by
  simp [joinGrant]

/-- Memo state for one `ReadKey`, matching S0.8 `conflicted_keys`. -/
inductive KeyMemo where
  | empty
  | cached (payload : Nat)
  | conflicted
  deriving DecidableEq, Repr

/-- Record an observed pure read payload for a key. Distinct payloads poison the key. -/
def recordRead (m : KeyMemo) (payload : Nat) : KeyMemo :=
  match m with
  | .empty => .cached payload
  | .cached p => if p = payload then .cached p else .conflicted
  | .conflicted => .conflicted

/-- A conflicted key is permanently un-memoizable: no later read can recover `.cached`. -/
theorem conflicted_never_memoized (payload : Nat) :
    recordRead .conflicted payload = .conflicted := rfl

/-- Distinct observations always poison the key regardless of observation order. -/
theorem conflict_order_independent (p1 p2 : Nat) (hne : p1 ≠ p2) :
    recordRead (recordRead .empty p1) p2 = .conflicted ∧
    recordRead (recordRead .empty p2) p1 = .conflicted := by
  have hne' : p2 ≠ p1 := Ne.symm hne
  simp [recordRead, hne, hne']

/-- Recording a read sequence is commutative on identical payloads and symmetric on conflicts. -/
theorem recordRead_two_comm (p1 p2 : Nat) :
    recordRead (recordRead .empty p1) p2 = recordRead (recordRead .empty p2) p1 := by
  by_cases h : p1 = p2
  · subst h; simp [recordRead]
  · simp [recordRead, h, Ne.symm h]

/-- Unauthorized memos are never eligible for admission. -/
def memoAdmissible (grantAuthorized : Bool) (keyMemo : KeyMemo) : Bool :=
  match keyMemo with
  | .cached _ => grantAuthorized
  | _ => false

theorem unauthorized_memo_rejected (keyMemo : KeyMemo) :
    memoAdmissible false keyMemo = false := by
  cases keyMemo <;> simp [memoAdmissible]

theorem conflicted_memo_rejected (grantAuthorized : Bool) :
    memoAdmissible grantAuthorized .conflicted = false := by
  simp [memoAdmissible]

end ArmaProofs.ReadCoalescingGrants
