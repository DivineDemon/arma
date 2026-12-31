/-!
Lean 4 proofs for `ReadTool` -> `anchored_edit` line-range splice invariants (S0.5 / S0.10).
Proves 1-based range validity, non-overlap preservation, and exact line-count conservation.
-/

namespace ArmaProofs.AnchoredEditRanges

/-- Valid 1-based inclusive line range within a file of `totalLines` lines. -/
structure LineRange where
  startLine : Nat
  endLine : Nat
  deriving DecidableEq, Repr

def LineRange.valid (r : LineRange) (totalLines : Nat) : Prop :=
  1 ≤ r.startLine ∧ r.startLine ≤ r.endLine ∧ r.endLine ≤ totalLines

def LineRange.span (r : LineRange) : Nat :=
  r.endLine - r.startLine + 1

/-- Exact 0-based splice slice length equals `LineRange.span`. -/
theorem splice_bounds_in_file (r : LineRange) (totalLines : Nat) (h : r.valid totalLines) :
    r.startLine - 1 + r.span = r.endLine ∧ r.endLine ≤ totalLines := by
  unfold LineRange.valid LineRange.span at *
  constructor <;> omega

/-- Two valid ranges are strictly ordered and non-overlapping. -/
def nonOverlapping (a b : LineRange) : Prop :=
  a.endLine < b.startLine

/-- Splicing `r` (replacing `r.span` lines with `replLines` lines) preserves total line count formula. -/
def splicedLineCount (totalLines : Nat) (r : LineRange) (replLines : Nat) : Nat :=
  totalLines - r.span + replLines

theorem splicedLineCount_exact (totalLines : Nat) (r : LineRange) (replLines : Nat)
    (h : r.valid totalLines) :
    r.span ≤ totalLines ∧
    splicedLineCount totalLines r replLines + r.span = totalLines + replLines := by
  simp only [LineRange.valid, LineRange.span, splicedLineCount] at *
  omega

/-- Replacing a line range with the exact same number of lines preserves total file line count. -/
theorem identity_span_preserves_count (totalLines : Nat) (r : LineRange)
    (h : r.valid totalLines) :
    splicedLineCount totalLines r r.span = totalLines := by
  have hle : r.span ≤ totalLines := (splicedLineCount_exact totalLines r r.span h).1
  unfold splicedLineCount
  omega

/-- Shifting a later non-overlapping range `b` after editing `a` keeps `b` strictly valid. -/
def shiftAfter (b a : LineRange) (replLines : Nat) : LineRange :=
  { startLine := b.startLine - a.span + replLines
    endLine := b.endLine - a.span + replLines }

theorem shiftAfter_preserves_validity (totalLines replLines : Nat) (a b : LineRange)
    (ha : a.valid totalLines)
    (hb : b.valid totalLines)
    (hsep : nonOverlapping a b) :
    (shiftAfter b a replLines).valid (splicedLineCount totalLines a replLines) ∧
    (shiftAfter b a replLines).span = b.span := by
  simp only [LineRange.valid, LineRange.span, nonOverlapping, shiftAfter, splicedLineCount] at *
  omega

/-- Splicing two non-overlapping ranges leaves `a` disjoint from shifted `b` (when `replLines > 0`). -/
theorem shiftAfter_preserves_disjointness (a b : LineRange) (totalLines replLines : Nat)
    (ha : a.valid totalLines)
    (_hb : b.valid totalLines)
    (hsep : nonOverlapping a b) :
    a.startLine - 1 + replLines < (shiftAfter b a replLines).startLine := by
  simp only [LineRange.valid, LineRange.span, nonOverlapping, shiftAfter] at *
  omega

end ArmaProofs.AnchoredEditRanges
