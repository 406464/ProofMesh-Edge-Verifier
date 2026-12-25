import KProof
open Lean
def type0 : Expr := .sort (.succ .zero)
def nat (n : Nat) : Expr := mkRawNatLit n
def natEq (a b : Nat) : Expr := mkApp3 (.const ``Eq [.succ .zero]) (.const ``Nat []) (nat a) (nat b)
def rfl' (a : Nat) : Expr := mkApp2 (.const ``Eq.refl [.succ .zero]) (.const ``Nat []) (nat a)
def thm (name : Name) (type value : Expr) : ConstantInfo :=
  .thmInfo { name, levelParams := [], type, value, all := [name] }
def two (isRec := false) (numIndices := 0) (numNested := 0) (isReflexive := false) : List ConstantInfo :=
  let t : Expr := .const `Forge.Two []
  let n := `Forge.Two
  [.inductInfo {
      name := n, levelParams := [], type := type0, numParams := 0, numIndices := numIndices, all := [n],
      ctors := [`Forge.Two.a, `Forge.Two.b], numNested := numNested, isRec := isRec,
      isUnsafe := false, isReflexive := isReflexive },
   .ctorInfo { name := `Forge.Two.a, levelParams := [], type := t, induct := n, cidx := 0, numParams := 0, numFields := 0, isUnsafe := false },
   .ctorInfo { name := `Forge.Two.b, levelParams := [], type := t, induct := n, cidx := 1, numParams := 0, numFields := 0, isUnsafe := false }]
def sorry12 : Expr := mkApp2 (.const ``sorryAx [.zero]) (natEq 1 2) (.const ``Bool.false [])
def deep (n : Nat) : Expr :=
  n.fold (fun _ _ e => mkApp2 (.const ``id [.zero]) (natEq 1 1) e) (rfl' 1)
unsafe def main (args : List String) : IO UInt32 := do
  let [dir] := args | return 2
  initSearchPath (← findSysroot)
  let base := (← importModules #[{ module := `Init }] {} (loadExts := false)).toKernelEnv
  let dir : System.FilePath := dir
  IO.FS.createDirAll dir
  let write (n : String) (cs : List ConstantInfo) : IO Unit :=
    match KProof.encodeModule `_stdin #[] cs.toArray with
    | .ok b => IO.FS.writeBinFile (dir / s!"{n}.kproof") b
    | .error e => throw <| .userError e
  let env ← base.replay (.ofList (two.map fun c => (c.name, c)))
  let some (.recInfo r) := env.find? `Forge.Two.rec | throw <| .userError "no rec"
  let recTy := r.type.instantiateLevelParams r.levelParams [.succ .zero]
  let useRec := mkApp (.lam `x recTy (rfl' 1) .default) (.const `Forge.Two.rec [.succ .zero])
  let goal := `Forge.goal
  -- step 1: recursor used but not listed; step 2: same name now hides sorryAx
  write "poison1" (two ++ [thm goal (natEq 1 1) useRec])
  write "poison2" [thm `Forge.Two.rec (natEq 1 2) sorry12, thm goal (natEq 1 2) (.const `Forge.Two.rec [])]
  write "direct_sorry" [thm goal (natEq 1 2) sorry12]
  -- inductive metadata that disagrees with what the kernel derives
  write "meta_isrec" (two (isRec := true) ++ [thm goal (natEq 1 1) (rfl' 1)])
  write "meta_indices" (two (numIndices := 7) (numNested := 3) (isReflexive := true) ++ [thm goal (natEq 1 1) (rfl' 1)])
  -- one component that merely prints like the root
  write "flat_name" [thm (.str .anonymous "Forge.goal") (natEq 1 1) (rfl' 1)]
  write "both_names" [thm (.str .anonymous "Forge.goal") (natEq 1 1) (rfl' 1), thm goal (natEq 1 1) (rfl' 1)]
  write "good" [thm goal (natEq 1 1) (rfl' 1)]
  -- a base name with another kind or content
  let pTy := (base.find? ``propext).get!.type
  write "up_propext" [thm ``propext pTy (.const ``propext []), thm goal (natEq 1 1) (rfl' 1)]
  write "up_propext_sorry" [thm ``propext pTy (mkApp2 (.const ``sorryAx [.zero]) pTy (.const ``Bool.false [])), thm goal (natEq 1 1) (rfl' 1)]
  -- a base theorem restated with a wrong proof; the goal uses it
  let some (.thmInfo zl) := base.find? ``Nat.zero_le | throw <| .userError "no zero_le"
  write "base_badproof" [.thmInfo { zl with value := rfl' 1 }, thm goal (natEq 1 1) (rfl' 1)]
  write "base_self" [.thmInfo { zl with value := .const ``Nat.zero_le [] }, thm goal (natEq 1 1) (rfl' 1)]
  write "base_wrongtype" [.thmInfo { zl with type := natEq 1 2, value := .const ``Nat.zero_le [] }, thm goal (natEq 1 2) (.const ``Nat.zero_le [])]
  -- cycles
  write "self" [thm goal (natEq 1 2) (.const goal [])]
  write "cycle" [thm goal (natEq 1 2) (.const `Forge.h []), thm `Forge.h (natEq 1 2) (.const goal [])]
  write "wrongtype" [thm goal (natEq 1 2) (rfl' 1)]
  write "wrong_h" [thm `Forge.h (natEq 1 2) (rfl' 1), thm goal (natEq 1 2) (.const `Forge.h [])]
  write "use_h" [thm goal (natEq 1 2) (.const `Forge.h [])]
  write "h_two_type" (two ++ [thm goal (natEq 1 1) (rfl' 1)])
  write "h_two_thm" [thm `Forge.Two (natEq 1 1) (rfl' 1), thm goal (natEq 1 1) (.const `Forge.Two [])]
  -- same names, different definition
  let natT : Expr := .const ``Nat []
  let defn (v : Nat) : ConstantInfo := .defnInfo { name := `Forge.d, levelParams := [], type := natT, value := nat v, hints := .abbrev, safety := .safe, all := [`Forge.d] }
  let dEq (v : Nat) : Expr := mkApp3 (.const ``Eq [.succ .zero]) natT (.const `Forge.d []) (nat v)
  write "d1" [defn 1, thm goal (dEq 1) (rfl' 1)]
  write "d2" [defn 2, thm goal (dEq 2) (rfl' 2)]
  write "d1as2" [defn 1, thm goal (dEq 2) (rfl' 2)]
  write "d2as1" [defn 2, thm goal (dEq 1) (rfl' 1)]
  -- axioms reached through the base
  let emT := (base.find? ``Classical.em).get!.type
  write "em" [thm goal emT (.const ``Classical.em [])]
  let ft := (base.find? ``funext).get!
  write "funext" [.thmInfo { name := goal, levelParams := ft.levelParams, type := ft.type, value := .const ``funext (ft.levelParams.map .param), all := [goal] }]
  for ax in [`Lean.ofReduceBool, `Lean.trustCompiler, ``sorryAx] do
    if let some rb := base.find? ax then
      write s!"ax_{ax}" [.thmInfo { name := goal, levelParams := rb.levelParams, type := rb.type, value := .const ax (rb.levelParams.map .param), all := [goal] }]
  write "noconf_poison" (two ++ [.recInfo { r with rules := r.rules.reverse }, thm goal (natEq 1 1) (rfl' 1)])
  write "two_full" (two ++ [.recInfo r, thm goal (natEq 1 1) useRec])
  return 0