import Big.Defs
theorem Big.aux : 1 + 1 = 2 := rfl
theorem Big.A.main : Big.two = 1 + 1 := Big.aux.symm
