/-!
Lean 4 proofs for `arma` spend-authorization arithmetic (S0.10).
Models `FreeOnly` zero-spend guarantee, exact ceiling token-envelope pricing,
and per-task <= per-day <= per-month cap preservation.
-/

namespace ArmaProofs.SpendAuthorization

/-- Ceiling division for non-negative naturals: `ceil(num / den)` when `den > 0`. -/
def ceilDiv (num den : Nat) : Nat :=
  if den = 0 then 0 else (num + den - 1) / den

/-- Exact token-envelope upper bound in pico-USD: `ceil(tokens * ratePicoPerMillion / 1_000_000)`. -/
def envelopePicoUsd (tokens ratePicoPerMillion : Nat) : Nat :=
  ceilDiv (tokens * ratePicoPerMillion) 1_000_000

/-- A route admitted under `SpendLimit::FreeOnly` has zero payable cost. -/
theorem free_only_envelope_is_zero (tokens : Nat) :
    envelopePicoUsd tokens 0 = 0 := by
  simp [envelopePicoUsd, ceilDiv]

/-- Ceiling division never under-estimates the true rational product `num <= ceilDiv num den * den`. -/
theorem ceilDiv_ge_exact (num den : Nat) (hden : 0 < den) :
    num ≤ ceilDiv num den * den := by
  unfold ceilDiv
  have hne : den ≠ 0 := Nat.ne_of_gt hden
  rw [ite_eq_right hne]
  have hmod : (num + den - 1) % den < den := Nat.mod_lt _ hden
  have hdiv : den * ((num + den - 1) / den) + (num + den - 1) % den = num + den - 1 :=
    Nat.div_add_mod (num + den - 1) den
  rw [Nat.mul_comm]
  omega

/-- Ceiling division is the least upper bound: strictly below it fails to cover `num`. -/
theorem ceilDiv_minimal (num den k : Nat) (hden : 0 < den) (hcover : num ≤ k * den) :
    ceilDiv num den ≤ k := by
  unfold ceilDiv
  have hne : den ≠ 0 := Nat.ne_of_gt hden
  rw [ite_eq_right hne]
  have hlt : num + den - 1 < (k + 1) * den := by
    have : (k + 1) * den = k * den + den := by rw [Nat.add_mul, Nat.one_mul]
    omega
  have hdiv : (num + den - 1) / den < k + 1 := Nat.div_lt_of_lt_mul (by
    rw [Nat.mul_comm]
    exact hlt)
  omega

/-- Ceiling pricing never under-charges the token envelope. -/
theorem envelope_never_undercharges (tokens rate : Nat) :
    tokens * rate ≤ envelopePicoUsd tokens rate * 1_000_000 :=
  ceilDiv_ge_exact (tokens * rate) 1_000_000 (by omega)

/-- Envelope pricing is monotone in token count. -/
theorem envelope_mono_tokens {t1 t2 rate : Nat} (h : t1 ≤ t2) :
    envelopePicoUsd t1 rate ≤ envelopePicoUsd t2 rate := by
  apply ceilDiv_minimal _ _ _ (by omega)
  calc
    t1 * rate ≤ t2 * rate := Nat.mul_le_mul_right rate h
    _ ≤ envelopePicoUsd t2 rate * 1_000_000 := envelope_never_undercharges t2 rate

/-- A zero-rate paid route is explicitly rejected when `isPaid = true`. -/
def paidFits (isPaid : Bool) (knownPicoUsd budgetRemaining : Nat) : Bool :=
  if isPaid then
    (knownPicoUsd > 0) && (knownPicoUsd ≤ budgetRemaining)
  else
    knownPicoUsd = 0

theorem paid_zero_cost_rejected (budget : Nat) :
    paidFits true 0 budget = false := by
  simp [paidFits]

theorem free_nonzero_cost_rejected (cost budget : Nat) (hpos : 0 < cost) :
    paidFits false cost budget = false := by
  have hne : cost ≠ 0 := Nat.ne_of_gt hpos
  simp [paidFits, hne]

/-- Per-task <= per-day <= per-month cap preservation after admitting `charge`. -/
structure BudgetCaps where
  taskSpent : Nat
  daySpent : Nat
  monthSpent : Nat
  taskCap : Nat
  dayCap : Nat
  monthCap : Nat

def BudgetCaps.withinCaps (b : BudgetCaps) : Prop :=
  b.taskSpent ≤ b.taskCap ∧
  b.daySpent ≤ b.dayCap ∧
  b.monthSpent ≤ b.monthCap

def admitSpend (b : BudgetCaps) (charge : Nat) : Option BudgetCaps :=
  if b.taskSpent + charge ≤ b.taskCap ∧
     b.daySpent + charge ≤ b.dayCap ∧
     b.monthSpent + charge ≤ b.monthCap then
    some { b with
      taskSpent := b.taskSpent + charge
      daySpent := b.daySpent + charge
      monthSpent := b.monthSpent + charge }
  else
    none

theorem admitSpend_preserves_caps {b b' : BudgetCaps} {charge : Nat}
    (h : admitSpend b charge = some b') : b'.withinCaps := by
  unfold admitSpend at h
  split at h
  · injection h with heq
    subst heq
    assumption
  · contradiction

end ArmaProofs.SpendAuthorization
