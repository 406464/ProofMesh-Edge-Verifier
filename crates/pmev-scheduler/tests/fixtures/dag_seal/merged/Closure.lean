def Big.two : Nat := 2
theorem Big.A.aux : 1 + 1 = 2 := rfl
theorem Big.A.main : Big.two = 1 + 1 := Big.A.aux.symm
theorem Big.C.aux : 2 + 2 = 4 := rfl
theorem Big.C.main : Big.two + Big.two = 4 := Big.C.aux
theorem Big.Root.main : Big.two + Big.two = 4 ∧ Big.two = 2 := ⟨Big.C.main, Big.A.main⟩
#print axioms Big.Root.main
