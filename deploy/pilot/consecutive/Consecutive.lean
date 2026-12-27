theorem pairStep (n : Nat) : (n + 1) * (n + 2) = n * (n + 1) + 2 * (n + 1) := by
  rw [Nat.mul_comm (n + 1) (n + 2), Nat.add_mul]

theorem tripleStep (n : Nat) : (n + 1) * (n + 2) * (n + 3) = n * (n + 1) * (n + 2) + 3 * ((n + 1) * (n + 2)) := by
  rw [Nat.mul_comm _ (n + 3), Nat.add_mul, Nat.mul_assoc n]

theorem pairEven (n : Nat) : 2 ∣ n * (n + 1) := by
  induction n with
  | zero => exact ⟨0, rfl⟩
  | succ n ih =>
    obtain ⟨k, hk⟩ := ih
    refine ⟨k + (n + 1), ?_⟩
    rw [pairStep n, hk, Nat.mul_add 2 k (n + 1)]

theorem sixDividesThreeConsecutive (n : Nat) : 6 ∣ n * (n + 1) * (n + 2) := by
  induction n with
  | zero => exact ⟨0, rfl⟩
  | succ n ih =>
    obtain ⟨k, hk⟩ := ih
    obtain ⟨m, hm⟩ := pairEven (n + 1)
    refine ⟨k + m, ?_⟩
    rw [tripleStep n, hk, hm, ← Nat.mul_assoc 3 2 m, Nat.mul_add 6 k m]
