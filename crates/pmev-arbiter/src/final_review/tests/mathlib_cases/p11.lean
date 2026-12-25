import Mathlib.Algebra.Polynomial.Div
import Mathlib.Algebra.Polynomial.RingDivision
import Mathlib.Algebra.Polynomial.Derivative
import Mathlib.Algebra.Polynomial.BigOperators
import Mathlib.Data.Matrix.Basic
import Mathlib.LinearAlgebra.Matrix.Trace
import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic.Ring
import Mathlib.Tactic.Linarith
section
namespace ProofMesh.Shared
-- Copyright (c) 2026 CappuChira. MIT License.
-- Adapted from Char2Chowla.Part11EulerTraceAndResidueCollapse (github.com/CappuChira/fq-char2-full-chowla-collapse).
open Polynomial Matrix

def companionMat {R : Type*} [CommRing R] (A : R[X]) :
    Matrix (Fin A.natDegree) (Fin A.natDegree) R :=
  Matrix.of fun i j =>
    (if i.1 = j.1 + 1 then 1 else 0) - (if j.1 = A.natDegree - 1 then A.coeff i.1 else 0)

end ProofMesh.Shared
end

section
open ProofMesh.Shared Polynomial Matrix

theorem companionMat_apply {R : Type*} [CommRing R] (A : R[X]) (i j : Fin A.natDegree) :
    companionMat A i j =
      (if i.1 = j.1 + 1 then 1 else 0) - (if j.1 = A.natDegree - 1 then A.coeff i.1 else 0) := rfl


theorem companionMat_apply_ite {R : Type*} [CommRing R] (A : Polynomial R) (i j : Fin A.natDegree) :
    ProofMesh.Shared.companionMat A i j =
      if i.1 = j.1 + 1 then 1 else if j.1 = A.natDegree - 1 then -A.coeff i.1 else 0 := by
  rw [companionMat_apply]
  by_cases h1 : i.1 = j.1 + 1
  · have h2 : j.1 ≠ A.natDegree - 1 := by have := i.2; omega
    simp [h1, h2]
  · by_cases h2 : j.1 = A.natDegree - 1
    · have h1' : i.1 ≠ A.natDegree - 1 + 1 := by omega
      simp [h2, h1']
    · simp [h1, h2]
end
