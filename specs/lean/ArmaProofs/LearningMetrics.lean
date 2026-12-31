/-!
Lean 4 proofs for `arma-domain`'s overflow-free `learning_metrics::error_margin_bp` (S0.8 / S0.10).
Proves the exact threshold predicate `y^2 * n^3 >= s * (n - s) * 19600^2`:
- Monotonicity in `y` (validating binary search correctness)
- Upper bound `9800` always covers every `(n, s)` with `n >= 2` and `s <= n`
- Degenerate endpoints `s = 0` and `s = n` yield exact margin `0`
- Exact ceiling property: `result` covers and `result - 1` does not
-/

namespace ArmaProofs.LearningMetrics

def zBp : Nat := 19600
def maxMarginBp : Nat := 9800

/-- Predicate checked by the 256-bit binary search in `crates/domain/src/learning_metrics.rs`. -/
def covers (n s y : Nat) : Prop :=
  y * y * n * n * n ≥ s * (n - s) * zBp * zBp

/-- Decidable check matching the Rust `U256` comparison. -/
def coversBool (n s y : Nat) : Bool :=
  s * (n - s) * zBp * zBp ≤ y * y * n * n * n

theorem coversBool_iff (n s y : Nat) : coversBool n s y = true ↔ covers n s y := by
  simp [coversBool, covers]

/-- Monotonicity of `covers` in `y`, which guarantees binary search soundness. -/
theorem covers_mono_y {n s y1 y2 : Nat} (hy : y1 ≤ y2) (h : covers n s y1) :
    covers n s y2 := by
  unfold covers at *
  have hsq : y1 * y1 ≤ y2 * y2 := Nat.mul_le_mul hy hy
  have h1 : y1 * y1 * n ≤ y2 * y2 * n := Nat.mul_le_mul_right n hsq
  have h2 : y1 * y1 * n * n ≤ y2 * y2 * n * n := Nat.mul_le_mul_right n h1
  have h3 : y1 * y1 * n * n * n ≤ y2 * y2 * n * n * n := Nat.mul_le_mul_right n h2
  exact Nat.le_trans h h3

/-- Fundamental AM-GM bound: `4 * s * (n - s) <= n * n` for all `s <= n`. -/
theorem four_mul_variance_le_sq (n s : Nat) (hs : s ≤ n) :
    4 * (s * (n - s)) ≤ n * n := by
  have hsq : (0 : Int) ≤ ((n : Int) - 2 * s) * ((n : Int) - 2 * s) := by
    by_cases h : (2 * s : Int) ≤ n
    · exact Int.mul_nonneg (by omega) (by omega)
    · have hneg : (n : Int) - 2 * s = -((2 * s : Int) - n) := by omega
      rw [hneg, Int.neg_mul_neg]
      exact Int.mul_nonneg (by omega) (by omega)
  have hmul :
      (n : Int) * (n : Int) - 4 * ((s : Int) * ((n : Int) - (s : Int))) =
        ((n : Int) - 2 * (s : Int)) * ((n : Int) - 2 * (s : Int)) := by
    have h1 :
        ((n : Int) - 2 * (s : Int)) * ((n : Int) - 2 * (s : Int)) =
          (n : Int) * (n : Int) - 4 * ((s : Int) * (n : Int)) + 4 * ((s : Int) * (s : Int)) := by
      have ha : (n : Int) * (2 * (s : Int)) = 2 * ((s : Int) * (n : Int)) := by
        rw [← Int.mul_assoc, Int.mul_comm (n : Int) 2, Int.mul_assoc, Int.mul_comm (n : Int) (s : Int)]
      have hb : (2 * (s : Int)) * (n : Int) = 2 * ((s : Int) * (n : Int)) := by
        rw [Int.mul_assoc]
      have hc : (2 * (s : Int)) * (2 * (s : Int)) = 4 * ((s : Int) * (s : Int)) := by
        calc
          (2 * (s : Int)) * (2 * (s : Int))
              = (2 * 2) * ((s : Int) * (s : Int)) := by ac_rfl
          _ = 4 * ((s : Int) * (s : Int)) := by
            have : (2 : Int) * 2 = 4 := by decide
            rw [this]
      simp only [Int.sub_mul, Int.mul_sub, ha, hb, hc]
      omega
    have h2 :
        4 * ((s : Int) * ((n : Int) - (s : Int))) =
          4 * ((s : Int) * (n : Int)) - 4 * ((s : Int) * (s : Int)) := by
      simp only [Int.mul_sub]
    omega
  have hsub : ((n - s : Nat) : Int) = (n : Int) - (s : Int) := Int.ofNat_sub hs
  have hnat : ((4 * (s * (n - s)) : Nat) : Int) ≤ ((n * n : Nat) : Int) := by
    change (4 : Int) * ((s : Int) * ((n - s : Nat) : Int)) ≤ (n : Int) * (n : Int)
    rw [hsub]
    omega
  exact Int.ofNat_le.mp hnat

/-- `y = 9800` always covers every valid `(n, s)` with `n >= 2` and `s <= n`. -/
theorem maxMargin_always_covers (n s : Nat) (hn : 2 ≤ n) (hs : s ≤ n) :
    covers n s maxMarginBp := by
  unfold covers maxMarginBp zBp
  have hvar : 4 * (s * (n - s)) ≤ n * n := four_mul_variance_le_sq n s hs
  have hlhs_eq : 9800 * 9800 * n * n * n = (n * n) * n * 96040000 := by
    have : 9800 * 9800 = 96040000 := by decide
    rw [this]
    ac_rfl
  have hrhs_eq : s * (n - s) * 19600 * 19600 = (4 * (s * (n - s))) * 96040000 := by
    have : 19600 * 19600 = 4 * 96040000 := by decide
    rw [show s * (n - s) * 19600 * 19600 = s * (n - s) * (19600 * 19600) by ac_rfl, this]
    ac_rfl
  rw [hlhs_eq, hrhs_eq]
  apply Nat.mul_le_mul_right
  have hn1 : 1 ≤ n := by omega
  calc
    4 * (s * (n - s)) ≤ n * n := hvar
    _ = n * n * 1 := by simp
    _ ≤ n * n * n := Nat.mul_le_mul_left (n * n) hn1

/-- Exact zero margin at `s = 0`. -/
theorem zero_at_zero_success (n : Nat) : covers n 0 0 := by
  simp [covers]

/-- Exact zero margin at `s = n`. -/
theorem zero_at_full_success (n : Nat) : covers n n 0 := by
  simp [covers]

/-- Binary search loop returning the least `y ∈ [lo, hi]` with `coversBool n s y = true`. -/
def bsearch (n s lo hi : Nat) : Nat :=
  if h : lo < hi then
    let mid := lo + (hi - lo) / 2
    if coversBool n s mid then
      bsearch n s lo mid
    else
      bsearch n s (mid + 1) hi
  else
    lo
termination_by hi - lo
decreasing_by
  · omega
  · omega

theorem bsearch_spec (n s lo hi : Nat) (hlo_le : lo ≤ hi) (hhi : covers n s hi) :
    lo ≤ bsearch n s lo hi ∧
    bsearch n s lo hi ≤ hi ∧
    covers n s (bsearch n s lo hi) ∧
    ∀ y, lo ≤ y → y < bsearch n s lo hi → ¬ covers n s y := by
  rw [bsearch]
  split
  · rename_i hlt
    dsimp only
    let mid := lo + (hi - lo) / 2
    have hmid_lo : lo ≤ mid := by omega
    have hmid_hi : mid < hi := by omega
    change lo ≤ (if coversBool n s mid then bsearch n s lo mid else bsearch n s (mid + 1) hi) ∧
      (if coversBool n s mid then bsearch n s lo mid else bsearch n s (mid + 1) hi) ≤ hi ∧
      covers n s (if coversBool n s mid then bsearch n s lo mid else bsearch n s (mid + 1) hi) ∧
      ∀ y, lo ≤ y → y < (if coversBool n s mid then bsearch n s lo mid else bsearch n s (mid + 1) hi) → ¬ covers n s y
    by_cases hcov : coversBool n s mid = true
    · rw [ite_eq_left hcov]
      have hcov_p : covers n s mid := (coversBool_iff n s mid).mp hcov
      have ih := bsearch_spec n s lo mid hmid_lo hcov_p
      exact ⟨ih.1, Nat.le_trans ih.2.1 (Nat.le_of_lt hmid_hi), ih.2.2.1, ih.2.2.2⟩
    · rw [ite_eq_right hcov]
      have hncov_p : ¬ covers n s mid := by
        intro hc
        exact hcov ((coversBool_iff n s mid).mpr hc)
      have ih := bsearch_spec n s (mid + 1) hi (by omega) hhi
      refine ⟨Nat.le_trans (by omega) ih.1, ih.2.1, ih.2.2.1, ?_⟩
      intro y hy_lo hy_lt hcy
      by_cases hcmp : y ≤ mid
      · exact hncov_p (covers_mono_y hcmp hcy)
      · exact ih.2.2.2 y (by omega) hy_lt hcy
  · refine ⟨Nat.le_refl lo, hlo_le, ?_, ?_⟩
    · have : lo = hi := by omega
      subst this
      exact hhi
    · intro y hy_lo hy_lt
      omega
termination_by hi - lo
decreasing_by
  · omega
  · omega

/-- Matches `crates/domain/src/learning_metrics.rs::error_margin_bp` exactly. -/
def errorMarginBp (n s : Nat) : Nat :=
  let sc := min s n
  if n < 2 ∨ sc = 0 ∨ sc = n then 0 else bsearch n sc 0 maxMarginBp

/-- Main theorem: `errorMarginBp` is bounded in `0..=9800`, covers the variance, and is minimal. -/
theorem errorMarginBp_correct (n s : Nat) :
    errorMarginBp n s ≤ maxMarginBp ∧
    (2 ≤ n → s ≤ n → covers n s (errorMarginBp n s)) ∧
    (2 ≤ n → s ≤ n → ∀ y, y < errorMarginBp n s → ¬ covers n s y) := by
  unfold errorMarginBp
  dsimp only
  let sc := min s n
  change (if n < 2 ∨ sc = 0 ∨ sc = n then 0 else bsearch n sc 0 maxMarginBp) ≤ maxMarginBp ∧
    (2 ≤ n → s ≤ n → covers n s (if n < 2 ∨ sc = 0 ∨ sc = n then 0 else bsearch n sc 0 maxMarginBp)) ∧
    (2 ≤ n → s ≤ n → ∀ y, y < (if n < 2 ∨ sc = 0 ∨ sc = n then 0 else bsearch n sc 0 maxMarginBp) → ¬ covers n s y)
  by_cases hcond : n < 2 ∨ sc = 0 ∨ sc = n
  · rw [ite_eq_left hcond]
    refine ⟨by decide, ?_, ?_⟩
    · intro hn hs
      have hsc : sc = s := Nat.min_eq_left hs
      cases hcond with
      | inl hlt => omega
      | inr hrest =>
        cases hrest with
        | inl hz =>
          have : s = 0 := by omega
          rw [this]; exact zero_at_zero_success n
        | inr hf =>
          have : s = n := by omega
          rw [this]; exact zero_at_full_success n
    · intro _ _ y hy
      omega
  · rw [ite_eq_right hcond]
    have hn : 2 ≤ n := by omega
    have hsc_le : sc ≤ n := Nat.min_le_right s n
    have hspec := bsearch_spec n sc 0 maxMarginBp (by decide) (maxMargin_always_covers n sc hn hsc_le)
    refine ⟨hspec.2.1, ?_, ?_⟩
    · intro _ hs
      have hsc : sc = s := Nat.min_eq_left hs
      simpa [hsc] using hspec.2.2.1
    · intro _ hs y hy
      have hsc : sc = s := Nat.min_eq_left hs
      have := hspec.2.2.2 y (Nat.zero_le y) hy
      simpa [hsc] using this

end ArmaProofs.LearningMetrics
