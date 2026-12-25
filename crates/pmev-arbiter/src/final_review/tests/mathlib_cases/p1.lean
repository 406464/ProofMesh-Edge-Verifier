import Mathlib.FieldTheory.Separable
import Mathlib.FieldTheory.Perfect
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Data.ZMod.Basic
import Mathlib.LinearAlgebra.BilinearForm.Basic
import Mathlib.LinearAlgebra.Dimension.Finrank
import Mathlib.LinearAlgebra.Dimension.Finite
import Mathlib.LinearAlgebra.Dimension.RankNullity
import Mathlib.LinearAlgebra.FreeModule.Finite.Basic
import Mathlib.Tactic.FinCases
import Mathlib.Tactic.Ring
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Mathlib.Tactic.Abel
section
namespace ProofMesh.Shared
-- Copyright (c) 2026 CappuChira. MIT License.
-- Adapted from Char2Chowla.Part1QuadraticCollapse (github.com/CappuChira/fq-char2-full-chowla-collapse).
open Polynomial Finset Module
open scoped Classical

lemma zmod2_eq_zero_or_one (a : ZMod 2) : a = 0 ∨ a = 1 := by
  fin_cases a
  · left; rfl
  · right; rfl

lemma zmod2_add_self (a : ZMod 2) : a + a = 0 := by
  fin_cases a <;> decide

lemma v_add_self {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (u : V) :
    u + u = 0 := by
  calc
    u + u = (1 : ZMod 2) • u + (1 : ZMod 2) • u := by rw [one_smul]
    _ = ((1 : ZMod 2) + 1) • u := by rw [← add_smul]
    _ = (0 : ZMod 2) • u := by rw [zmod2_add_self]
    _ = 0 := zero_smul _ _

def signZ2 (a : ZMod 2) : ℤ :=
  if a = 0 then 1 else -1

lemma signZ2_zero : signZ2 0 = 1 := rfl
lemma signZ2_one : signZ2 1 = -1 := by decide

lemma signZ2_add (a b : ZMod 2) : signZ2 (a + b) = signZ2 a * signZ2 b := by
  fin_cases a <;> fin_cases b <;> decide

lemma signZ2_sq (a : ZMod 2) : signZ2 a * signZ2 a = 1 := by
  fin_cases a <;> decide

lemma sum_signZ2_addMonoidHom {G : Type*} [AddCommGroup G] [Fintype G]
    (f : G →+ ZMod 2) :
    (∑ x : G, signZ2 (f x)) =
      if ∀ x : G, f x = 0 then (Fintype.card G : ℤ) else 0 := by
  classical
  by_cases h : ∀ x : G, f x = 0
  · simp [h, signZ2_zero]
  · simp only [h, ↓reduceIte]
    have hex : ∃ x₀ : G, f x₀ ≠ 0 := by
      by_contra hno
      apply h
      intro x
      by_contra hx
      exact hno ⟨x, hx⟩
    rcases hex with ⟨x₀, hx₀⟩
    have hfx₀ : f x₀ = 1 := (zmod2_eq_zero_or_one (f x₀)).resolve_left hx₀
    have hshift : (∑ x : G, signZ2 (f x)) = ∑ x : G, signZ2 (f (x + x₀)) := by
      exact (Fintype.sum_equiv (Equiv.addRight x₀)
        (fun x => signZ2 (f (x + x₀))) (fun x => signZ2 (f x)) (fun _ => rfl)).symm
    have hneg : (∑ x : G, signZ2 (f (x + x₀))) = -(∑ x : G, signZ2 (f x)) := by
      calc
        ∑ x : G, signZ2 (f (x + x₀))
            = ∑ x : G, signZ2 (f x) * (-1) := by
              refine Finset.sum_congr rfl (fun x _ => ?_)
              rw [map_add, signZ2_add, hfx₀, signZ2_one]
        _ = (∑ x : G, signZ2 (f x)) * (-1) := by rw [← Finset.sum_mul]
        _ = -(∑ x : G, signZ2 (f x)) := by ring
    omega

structure F2Quadratic (V : Type*) [AddCommGroup V] [Module (ZMod 2) V] where
  toFun : V → ZMod 2
  polar_add_left : ∀ u₁ u₂ v : V,
    (toFun (u₁ + u₂ + v) + toFun (u₁ + u₂) + toFun v + toFun 0) =
    (toFun (u₁ + v) + toFun u₁ + toFun v + toFun 0) +
    (toFun (u₂ + v) + toFun u₂ + toFun v + toFun 0)

namespace F2Quadratic


def polar {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) (u v : V) : ZMod 2 :=
  q.toFun (u + v) + q.toFun u + q.toFun v + q.toFun 0

lemma polar_comm {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) (u v : V) : q.polar u v = q.polar v u := by
  unfold polar
  rw [add_comm u v]
  ring

lemma polar_zero_left {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) (v : V) : q.polar 0 v = 0 := by
  unfold polar
  rw [zero_add]
  calc
    q.toFun v + q.toFun 0 + q.toFun v + q.toFun 0
        = (q.toFun v + q.toFun v) + (q.toFun 0 + q.toFun 0) := by ring
    _ = 0 := by rw [zmod2_add_self, zmod2_add_self, add_zero]

lemma polar_self {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) (u : V) : q.polar u u = 0 := by
  unfold polar
  rw [v_add_self u]
  calc
    q.toFun 0 + q.toFun u + q.toFun u + q.toFun 0
        = (q.toFun 0 + q.toFun 0) + (q.toFun u + q.toFun u) := by ring
    _ = 0 := by rw [zmod2_add_self, zmod2_add_self, add_zero]

lemma polar_add_left' {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) (u₁ u₂ v : V) :
    q.polar (u₁ + u₂) v = q.polar u₁ v + q.polar u₂ v :=
  q.polar_add_left u₁ u₂ v

lemma polar_add_right' {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) (u v₁ v₂ : V) :
    q.polar u (v₁ + v₂) = q.polar u v₁ + q.polar u v₂ := by
  rw [polar_comm, q.polar_add_left', q.polar_comm v₁ u, q.polar_comm v₂ u]

def polarBilin {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) : LinearMap.BilinForm (ZMod 2) V :=
  LinearMap.mk₂ (ZMod 2) q.polar
    (fun u₁ u₂ v => q.polar_add_left' u₁ u₂ v)
    (fun c u v => by
      rcases zmod2_eq_zero_or_one c with rfl | rfl
      · rw [zero_smul, zero_smul, q.polar_zero_left]
      · rw [one_smul, one_smul])
    (fun u v₁ v₂ => q.polar_add_right' u v₁ v₂)
    (fun c u v => by
      rcases zmod2_eq_zero_or_one c with rfl | rfl
      · rw [zero_smul, zero_smul, polar_comm, q.polar_zero_left]
      · rw [one_smul, one_smul])

def radical {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) : Submodule (ZMod 2) V := by
  refine { carrier := {h : V | ∀ x : V, q.polar x h = 0}, add_mem' := ?_, zero_mem' := ?_, smul_mem' := ?_ }
  ·
    intro h₁ h₂ hh₁ hh₂ x
    rw [q.polar_add_right', hh₁ x, hh₂ x, add_zero]
  ·
    intro x
    rw [polar_comm, q.polar_zero_left]
  ·
    intro c h hh x
    rcases zmod2_eq_zero_or_one c with rfl | rfl
    · rw [zero_smul, polar_comm, q.polar_zero_left]
    · rw [one_smul]; exact hh x

end F2Quadratic
end ProofMesh.Shared
end

section
open ProofMesh.Shared ProofMesh.Shared.F2Quadratic
open Polynomial Finset Module
open scoped Classical

section

def radicalLinear {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] (q : F2Quadratic V) : q.radical →+ ZMod 2 where
  toFun h := q.toFun h.1 + q.toFun 0
  map_zero' := zmod2_add_self (q.toFun 0)
  map_add' h₁ h₂ := by
    have hpol : q.polar h₁.1 h₂.1 = 0 := h₂.2 h₁.1
    unfold polar at hpol
    have h0 := zmod2_add_self (q.toFun 0)
    have h1 := zmod2_add_self (q.toFun h₁.1)
    have h2 := zmod2_add_self (q.toFun h₂.1)
    calc
      q.toFun (h₁.1 + h₂.1) + q.toFun 0
          = (q.toFun (h₁.1 + h₂.1) + q.toFun h₁.1 + q.toFun h₂.1 + q.toFun 0) +
            ((q.toFun h₁.1 + q.toFun 0) + (q.toFun h₂.1 + q.toFun 0)) -
            (q.toFun h₁.1 + q.toFun h₁.1) - (q.toFun h₂.1 + q.toFun h₂.1) -
            (q.toFun 0 + q.toFun 0) := by ring
      _ = (q.toFun h₁.1 + q.toFun 0) + (q.toFun h₂.1 + q.toFun 0) := by
            rw [hpol, h1, h2, h0]; ring

theorem dickson_char_sum_sq {V : Type*} [AddCommGroup V] [Module (ZMod 2) V] [Fintype V] [DecidableEq V] (q : F2Quadratic V) :
    (∑ x : V, signZ2 (q.toFun x)) ^ 2 =
      if ∀ h : q.radical, q.toFun h.1 = q.toFun 0
      then (Fintype.card V : ℤ) * (Nat.card q.radical : ℤ)
      else 0 := by
  classical
  have hsq :
      (∑ x : V, signZ2 (q.toFun x)) ^ 2 =
      ∑ h : V, signZ2 (q.toFun h + q.toFun 0) * ∑ x : V, signZ2 (q.polar x h) := by
    calc
      (∑ x : V, signZ2 (q.toFun x)) ^ 2
          = (∑ x : V, signZ2 (q.toFun x)) * (∑ y : V, signZ2 (q.toFun y)) := sq _
      _ = ∑ x : V, ∑ y : V, signZ2 (q.toFun x) * signZ2 (q.toFun y) := by
          rw [Finset.sum_mul_sum]
      _ = ∑ x : V, ∑ h : V, signZ2 (q.toFun x) * signZ2 (q.toFun (x + h)) := by
          refine Finset.sum_congr rfl (fun x _ => ?_)
          exact (Fintype.sum_equiv (Equiv.addLeft x)
            (fun h => signZ2 (q.toFun x) * signZ2 (q.toFun (x + h)))
            (fun y => signZ2 (q.toFun x) * signZ2 (q.toFun y))
            (fun _ => rfl)).symm
      _ = ∑ h : V, ∑ x : V, signZ2 (q.toFun x + q.toFun (x + h)) := by
          rw [Finset.sum_comm]
          refine Finset.sum_congr rfl (fun h _ => Finset.sum_congr rfl (fun x _ => ?_))
          rw [← signZ2_add]
      _ = ∑ h : V, ∑ x : V, signZ2 (q.toFun h + q.toFun 0) * signZ2 (q.polar x h) := by
          refine Finset.sum_congr rfl (fun h _ => Finset.sum_congr rfl (fun x _ => ?_))
          rw [← signZ2_add]
          congr 1
          unfold polar
          have hh := zmod2_add_self (q.toFun h)
          have h0 := zmod2_add_self (q.toFun 0)
          calc
            q.toFun x + q.toFun (x + h)
                = (q.toFun h + q.toFun 0) +
                  (q.toFun (x + h) + q.toFun x + q.toFun h + q.toFun 0) -
                  (q.toFun h + q.toFun h) - (q.toFun 0 + q.toFun 0) := by ring
            _ = (q.toFun h + q.toFun 0) +
                (q.toFun (x + h) + q.toFun x + q.toFun h + q.toFun 0) := by
                  rw [hh, h0]; ring
      _ = ∑ h : V, signZ2 (q.toFun h + q.toFun 0) * ∑ x : V, signZ2 (q.polar x h) := by
          refine Finset.sum_congr rfl (fun h _ => ?_)
          rw [← Finset.mul_sum]
  rw [hsq]
  have hinner : ∀ h : V,
      (∑ x : V, signZ2 (q.polar x h)) =
        if h ∈ q.radical then (Fintype.card V : ℤ) else 0 := by
    intro h
    let fh : V →+ ZMod 2 := (q.polarBilin.flip h).toAddMonoidHom
    have hfh : ∀ x, fh x = q.polar x h := fun _ => rfl
    simpa [hfh, radical] using sum_signZ2_addMonoidHom fh
  let _ : Fintype q.radical := Fintype.ofFinite q.radical
  have hreduce :
      (∑ h : V, signZ2 (q.toFun h + q.toFun 0) * ∑ x : V, signZ2 (q.polar x h)) =
      (Fintype.card V : ℤ) * ∑ h : q.radical, signZ2 ((radicalLinear q) h) := by
    calc
      ∑ h : V, signZ2 (q.toFun h + q.toFun 0) * ∑ x : V, signZ2 (q.polar x h)
          = ∑ h : V, if h ∈ q.radical
              then (Fintype.card V : ℤ) * signZ2 (q.toFun h + q.toFun 0) else 0 := by
            refine Finset.sum_congr rfl (fun h _ => ?_)
            rw [hinner h]
            split_ifs <;> ring
      _ = ∑ h : q.radical, (Fintype.card V : ℤ) * signZ2 ((radicalLinear q) h) := by
            rw [← Finset.sum_filter]
            refine Finset.sum_bij (fun h hh => ⟨h, (Finset.mem_filter.mp hh).2⟩) ?_ ?_ ?_ ?_
            · intro _ _; exact Finset.mem_univ _
            · intro _ _ _ _ hEq; exact congrArg Subtype.val hEq
            · intro h _
              exact ⟨h.1, Finset.mem_filter.mpr ⟨Finset.mem_univ _, h.2⟩, by cases h; rfl⟩
            · intro _ _; rfl
      _ = (Fintype.card V : ℤ) * ∑ h : q.radical, signZ2 ((radicalLinear q) h) := by
            rw [← Finset.mul_sum]
  rw [hreduce, sum_signZ2_addMonoidHom (radicalLinear q)]
  have hiff : (∀ h : q.radical, (radicalLinear q) h = 0) ↔
      (∀ h : q.radical, q.toFun h.1 = q.toFun 0) := by
    constructor
    · intro h x
      have hx : q.toFun x.1 + q.toFun 0 = 0 := h x
      have h0 := zmod2_add_self (q.toFun 0)
      calc
        q.toFun x.1 = (q.toFun x.1 + q.toFun 0) + q.toFun 0 - (q.toFun 0 + q.toFun 0) := by ring
        _ = q.toFun 0 := by rw [hx, h0]; ring
    · intro h x
      change q.toFun x.1 + q.toFun 0 = 0
      rw [h x]
      exact zmod2_add_self _
  have hcard : (Fintype.card q.radical : ℤ) = (Nat.card q.radical : ℤ) := by
    rw [Nat.card_eq_fintype_card]
  by_cases hc : ∀ h : q.radical, q.toFun h.1 = q.toFun 0
  · simp [hc, hiff.mpr hc, hcard]
  · have hnc : ¬ ∀ h : q.radical, (radicalLinear q) h = 0 := fun h => hc (hiff.mp h)
    split_ifs
    · exact (hnc ‹_›).elim
    · ring

end


theorem alternating_rank_even_aux :
    ∀ n : ℕ, ∀ (V : Type*) [AddCommGroup V] [Module (ZMod 2) V] [FiniteDimensional (ZMod 2) V],
      Module.finrank (ZMod 2) V = n →
      ∀ (B : LinearMap.BilinForm (ZMod 2) V),
        (∀ x : V, B x x = 0) →
        Even (Module.finrank (ZMod 2) V -
              Module.finrank (ZMod 2) (LinearMap.ker B)) := by
  intro n
  induction n using Nat.strong_induction_on with
  | ind n ih =>
    intro V _ _ _ hdim B halt
    have hsymm : ∀ x y : V, B x y = B y x := by
      intro x y
      have hxy := halt (x + y)
      simp only [map_add, LinearMap.add_apply, halt x, halt y, zero_add, add_zero] at hxy
      have h2 := zmod2_add_self (B y x)
      calc
        B x y = (B y x + B x y) + B y x - (B y x + B y x) := by ring
        _ = B y x := by rw [hxy, h2]; ring
    by_cases hzero : ∀ x y : V, B x y = 0
    · have hker : LinearMap.ker B = ⊤ := by
        ext x
        simp only [LinearMap.mem_ker, Submodule.mem_top, iff_true]
        ext y
        exact hzero x y
      rw [hker, finrank_top, Nat.sub_self]
      exact ⟨0, rfl⟩
    · have hex : ∃ u v : V, B u v ≠ 0 := by
        by_contra hno
        apply hzero
        intro x y
        by_contra hxy
        exact hno ⟨x, y, hxy⟩
      rcases hex with ⟨u, v, huv⟩
      have huv1 : B u v = 1 := (zmod2_eq_zero_or_one (B u v)).resolve_left huv
      have hvu1 : B v u = 1 := by rw [hsymm, huv1]

      let f : V →ₗ[ZMod 2] (ZMod 2 × ZMod 2) :=
        LinearMap.prod (B u) (B v)
      let W : Submodule (ZMod 2) V := LinearMap.ker f
      have hf_surj : Function.Surjective f := by
        rintro ⟨a, b⟩
        refine ⟨b • u + a • v, ?_⟩
        ext
        · simp [f, halt u, huv1]
        · simp [f, hvu1, halt v]
      have hdim_range : Module.finrank (ZMod 2) (LinearMap.range f) = 2 := by
        rw [LinearMap.range_eq_top.mpr hf_surj, finrank_top, Module.finrank_prod,
          Module.finrank_self]
      have hdim_W : Module.finrank (ZMod 2) W + 2 = n := by
        have hrn := LinearMap.finrank_range_add_finrank_ker f
        rw [hdim_range, hdim] at hrn
        change Module.finrank (ZMod 2) (LinearMap.ker f) + 2 = n
        omega

      let B_W : LinearMap.BilinForm (ZMod 2) W :=
        LinearMap.flip (LinearMap.comp (LinearMap.flip (LinearMap.comp B W.subtype)) W.subtype)
      have hBW_apply : ∀ x y : W, B_W x y = B x.1 y.1 := fun _ _ => rfl
      have hBW_alt : ∀ x : W, B_W x x = 0 := fun x => halt x.1
      have hker_le_W : LinearMap.ker B ≤ W := by
        intro x hx
        rw [LinearMap.mem_ker] at hx
        change f x = 0
        ext
        · change B u x = 0
          rw [hsymm, hx]; rfl
        · change B v x = 0
          rw [hsymm, hx]; rfl
      have hker_equiv : Nonempty (LinearMap.ker B ≃ₗ[ZMod 2] LinearMap.ker B_W) := by
        refine ⟨{
          toFun := fun x => ⟨⟨x.1, hker_le_W x.2⟩, by
            rw [LinearMap.mem_ker]
            ext y
            change B x.1 y.1 = 0
            rw [LinearMap.mem_ker.mp x.2]; rfl⟩
          invFun := fun x => ⟨x.1.1, by
            rw [LinearMap.mem_ker]
            ext y
            let w : V := y + (B v y) • u + (B u y) • v
            have hw : w ∈ W := by
              change f w = 0
              ext
              · change B u w = 0
                simp only [w, map_add, map_smul, smul_eq_mul, halt u, mul_zero, add_zero, huv1,
                  mul_one]
                exact zmod2_add_self _
              · change B v w = 0
                simp only [w, map_add, map_smul, smul_eq_mul, halt v, mul_zero, add_zero, hvu1,
                  mul_one]
                exact zmod2_add_self _
            have hxw : B x.1.1 w = 0 := by
              have hx := LinearMap.mem_ker.mp x.2
              exact LinearMap.congr_fun hx ⟨w, hw⟩
            have hxu : B x.1.1 u = 0 := by
              rw [hsymm]
              exact congrArg Prod.fst (LinearMap.mem_ker.mp x.1.2)
            have hxv : B x.1.1 v = 0 := by
              rw [hsymm]
              exact congrArg Prod.snd (LinearMap.mem_ker.mp x.1.2)
            have hy : y = w + (B v y) • u + (B u y) • v := by
              dsimp only [w]
              have h1 := v_add_self ((B v y) • u)
              have h2 := v_add_self ((B u y) • v)
              calc
                y = y + 0 + 0 := by abel
                _ = y + ((B v y) • u + (B v y) • u) + ((B u y) • v + (B u y) • v) := by
                    rw [h1, h2]
                _ = (y + (B v y) • u + (B u y) • v) + (B v y) • u + (B u y) • v := by abel
            rw [hy, map_add, map_add, map_smul, map_smul, hxw, hxu, hxv]
            simp⟩
          map_add' := fun _ _ => rfl
          map_smul' := fun _ _ => rfl
          left_inv := fun _ => rfl
          right_inv := fun _ => rfl
        }⟩
      have hker_dim : Module.finrank (ZMod 2) (LinearMap.ker B) =
          Module.finrank (ZMod 2) (LinearMap.ker B_W) :=
        hker_equiv.some.finrank_eq
      have hW_lt : Module.finrank (ZMod 2) W < n := by omega
      have hEvenW := ih (Module.finrank (ZMod 2) W) hW_lt W rfl B_W hBW_alt
      have hker_le : Module.finrank (ZMod 2) (LinearMap.ker B_W) ≤ Module.finrank (ZMod 2) W :=
        Submodule.finrank_le _
      rcases hEvenW with ⟨ρ, hρ⟩
      refine ⟨ρ + 1, ?_⟩
      rw [hdim, hker_dim]
      omega

theorem dickson_char_sum_exact {V : Type*} [AddCommGroup V] [Module (ZMod 2) V]
    [Fintype V] [DecidableEq V] (q : ProofMesh.Shared.F2Quadratic V) :
    ∃ ρ : ℕ,
      2 * ρ = Module.finrank (ZMod 2) V - Module.finrank (ZMod 2) q.radical ∧
      ((∑ x : V, ProofMesh.Shared.signZ2 (q.toFun x)) = 0 ∨
       |∑ x : V, ProofMesh.Shared.signZ2 (q.toFun x)| = (2 : ℤ) ^ (Module.finrank (ZMod 2) V - ρ)) := by
  classical
  have hker_eq : LinearMap.ker q.polarBilin = q.radical := by
    ext x
    constructor
    · intro hx y
      have := LinearMap.congr_fun hx y
      change q.polar x y = 0 at this
      rwa [q.polar_comm]
    · intro hx
      rw [LinearMap.mem_ker]
      ext y
      change q.polar x y = 0
      rw [q.polar_comm]
      exact hx y
  have heven := alternating_rank_even_aux (Module.finrank (ZMod 2) V) V rfl
    q.polarBilin q.polar_self
  rw [hker_eq] at heven
  rcases heven with ⟨ρ, hρ⟩
  refine ⟨ρ, by omega, ?_⟩
  have hsq := (dickson_char_sum_sq q)
  by_cases hconst : ∀ h : q.radical, q.toFun h.1 = q.toFun 0
  · right
    rw [ite_eq_left_iff.mpr (fun h => (h hconst).elim)] at hsq
    have hcardV : Fintype.card V = 2 ^ Module.finrank (ZMod 2) V := by
      have := Module.card_eq_pow_finrank (K := ZMod 2) (V := V)
      simpa [ZMod.card] using this
    let _ : Fintype q.radical := Fintype.ofFinite q.radical
    have hcardR : Nat.card q.radical = 2 ^ Module.finrank (ZMod 2) q.radical := by
      rw [Nat.card_eq_fintype_card]
      have := Module.card_eq_pow_finrank (K := ZMod 2) (V := q.radical)
      simpa [ZMod.card] using this
    have hR_le : Module.finrank (ZMod 2) q.radical ≤ Module.finrank (ZMod 2) V :=
      Submodule.finrank_le _
    have hpow :
        (Fintype.card V : ℤ) * (Nat.card q.radical : ℤ) =
        ((2 : ℤ) ^ (Module.finrank (ZMod 2) V - ρ)) ^ 2 := by
      rw [hcardV, hcardR]
      push_cast
      rw [← pow_add, ← pow_mul]
      congr 1
      omega
    rw [hpow] at hsq
    have habs_sq : |∑ x : V, signZ2 (q.toFun x)| ^ 2 =
        ((2 : ℤ) ^ (Module.finrank (ZMod 2) V - ρ)) ^ 2 := by
      rw [sq_abs, hsq]
    have hnonneg1 : 0 ≤ |∑ x : V, signZ2 (q.toFun x)| := abs_nonneg _
    have hnonneg2 : (0 : ℤ) ≤ (2 : ℤ) ^ (Module.finrank (ZMod 2) V - ρ) := by positivity
    nlinarith
  · left
    rw [ite_eq_right_iff.mpr (fun h => (hconst h).elim)] at hsq
    exact sq_eq_zero_iff.mp hsq
end
