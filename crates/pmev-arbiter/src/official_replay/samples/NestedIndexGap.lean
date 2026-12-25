import KProof

/-!
Writes the `.kproof` files that tell the two kernels apart:

* `nested_index_full.kproof`: a nested inductive whose index mentions the type being defined, with
  complete recursors. Lean 4.36.0 refuses it. fast-lean-kernel 07954486 accepts it.
* `nested_index_control.kproof`: the first, legal, declaration alone with its recursor. Both accept it.
* `forged_nat_add.kproof`: redefines `Nat.add` and proves `1 + 1 = 1` with it. Both refuse it. The
  idea is that of `m4_issue249_forged_nat_add_proves_false_and_requires_verify_builtins` in the same
  repository (tests/redteam_soundness_m4.rs), where 07954486 accepts a whole environment of this kind
  unless `--verify-builtins` is given.

The declarations are translated from the test
`issue446_nested_inductive_index_mentioning_outer_rejected` of fast-lean-kernel, commit
726f4871 (crates/flk-kernel/src/tests.rs), licensed under Apache-2.0. The names are prefixed with
`Gap` and a goal theorem is added.

Run from tools/kproof-export: `lake env lean --run <this file> <out dir>`.
-/

open Lean

def type0 : Expr := .sort (.succ .zero)
def sortU : Expr := .sort (.param `u)
def b (n : Nat) : Expr := .bvar n
def pis (binders : List (Name × Expr)) (body : Expr) : Expr :=
  binders.foldr (fun (n, t) e => .forallE n t e .default) body
def lams (binders : List (Name × Expr)) (body : Expr) : Expr :=
  binders.foldr (fun (n, t) e => .lam n t e .default) body
def app (f : Expr) (args : List Expr) : Expr := args.foldl .app f

def ind (name : Name) (type : Expr) (numParams numIndices : Nat) (ctors : List Name)
    (isRec : Bool) (numNested : Nat) : ConstantInfo :=
  .inductInfo {
    name, levelParams := [], type, numParams, numIndices, all := [name], ctors, numNested
    isRec, isUnsafe := false, isReflexive := false }
def ctor (name induct : Name) (type : Expr) (cidx numParams numFields : Nat) : ConstantInfo :=
  .ctorInfo { name, levelParams := [], type, induct, cidx, numParams, numFields, isUnsafe := false }
def recursor (name induct : Name) (type : Expr) (numParams numIndices numMotives numMinors : Nat)
    (rules : List RecursorRule) : ConstantInfo :=
  .recInfo {
    name, levelParams := [`u], type, all := [induct], numParams, numIndices, numMotives, numMinors
    rules, k := false, isUnsafe := false }

def fam (args : List Expr) : Expr := app (.const `Gap.Fam []) args
def famMk (args : List Expr) : Expr := app (.const `Gap.Fam.mk []) args

/-- `inductive Fam (A : Type) : A → Type | mk (x : A) : Fam A x` -/
def famBlock : List ConstantInfo :=
  let motive := pis [(`x, b 0), (`f, fam [b 1, b 0])] sortU
  let minor := pis [(`x, b 1)] (app (b 1) [b 0, famMk [b 2, b 0]])
  let head := [(`A, type0), (`motive, motive), (`mk, minor), (`x, b 2)]
  [ind `Gap.Fam (pis [(`A, type0), (`x, b 0)] type0) 1 1 [`Gap.Fam.mk] false 0,
   ctor `Gap.Fam.mk `Gap.Fam (pis [(`A, type0), (`x, b 0)] (fam [b 1, b 0])) 0 1 1,
   recursor `Gap.Fam.rec `Gap.Fam (pis (head ++ [(`f, fam [b 3, b 0])]) (app (b 3) [b 1, b 0])) 1 1 1 1
     [{ ctor := `Gap.Fam.mk, nfields := 1, rhs := lams head (app (b 1) [b 0]) }]]

/-- `inductive T : Type | leaf : T | node (t : T) (f : Fam T t) : T`, which Lean refuses. -/
def outerBlock : List ConstantInfo :=
  let t : Expr := .const `Gap.T []
  let famT := fam [t, b 0]
  let rec0 (args : List Expr) := app (.const `Gap.T.rec [.param `u]) args
  let rec1 (args : List Expr) := app (.const `Gap.T.rec_1 [.param `u]) args
  let head := [
    (`motive_1, pis [(`t, t)] sortU),
    (`motive_2, pis [(`t, t), (`f, famT)] sortU),
    (`leaf, app (b 1) [.const `Gap.T.leaf []]),
    (`node, pis [(`t, t), (`f, famT), (`t_ih, app (b 4) [b 1]), (`f_ih, app (b 4) [b 2, b 1])]
      (app (b 6) [app (.const `Gap.T.node []) [b 3, b 2]])),
    (`mk, pis [(`x, t), (`x_ih, app (b 4) [b 0])] (app (b 4) [b 1, famMk [t, b 1]]))]
  [ind `Gap.T type0 0 0 [`Gap.T.leaf, `Gap.T.node] true 1,
   ctor `Gap.T.leaf `Gap.T t 0 0 0,
   ctor `Gap.T.node `Gap.T (pis [(`t, t), (`f, famT)] t) 1 0 2,
   recursor `Gap.T.rec `Gap.T (pis (head ++ [(`t, t)]) (app (b 5) [b 0])) 0 0 2 3
     [{ ctor := `Gap.T.leaf, nfields := 0, rhs := lams head (b 2) },
      { ctor := `Gap.T.node, nfields := 2, rhs := lams (head ++ [(`t, t), (`f, famT)])
          (app (b 3) [b 1, b 0, rec0 [b 6, b 5, b 4, b 3, b 2, b 1],
            rec1 [b 6, b 5, b 4, b 3, b 2, b 1, b 0]]) }],
   recursor `Gap.T.rec_1 `Gap.T (pis (head ++ [(`t, t), (`f, famT)]) (app (b 5) [b 1, b 0])) 0 1 2 3
     [{ ctor := `Gap.Fam.mk, nfields := 1, rhs := lams (head ++ [(`x, t)])
          (app (b 1) [b 0, rec0 [b 5, b 4, b 3, b 2, b 1, b 0]]) }]]

/-- `1 = 1`, so that the goal itself is fine and only the inductive type is at fault. -/
def goal : ConstantInfo :=
  let one := mkRawNatLit 1
  .thmInfo {
    name := `Gap.goal, levelParams := [], all := [`Gap.goal]
    type := mkApp3 (.const ``Eq [.succ .zero]) (.const ``Nat []) one one
    value := mkApp2 (.const ``Eq.refl [.succ .zero]) (.const ``Nat []) one }

def forgedNatAdd : List ConstantInfo :=
  let nat : Expr := .const ``Nat []
  let one := mkRawNatLit 1
  [.defnInfo {
     name := ``Nat.add, levelParams := [], all := [``Nat.add], safety := .safe, hints := .abbrev
     type := pis [(`a, nat), (`b, nat)] nat, value := lams [(`a, nat), (`b, nat)] (b 0) },
   .thmInfo {
     name := `Gap.goal, levelParams := [], all := [`Gap.goal]
     type := mkApp3 (.const ``Eq [.succ .zero]) nat (mkApp2 (.const ``Nat.add []) one one) one
     value := mkApp2 (.const ``Eq.refl [.succ .zero]) nat one }]

unsafe def main (args : List String) : IO UInt32 := do
  let [out] := args | IO.eprintln "usage: <this file> <out dir>"; return 2
  let write (name : String) (cs : List ConstantInfo) : IO Unit := do
    match KProof.encodeModule `_stdin #[] cs.toArray with
    | .ok bytes => IO.FS.writeBinFile s!"{out}/{name}.kproof" bytes
    | .error msg => throw <| .userError s!"{name}: {msg}"
  write "nested_index_control" (famBlock ++ [goal])
  write "nested_index_full" (famBlock ++ outerBlock ++ [goal])
  write "forged_nat_add" forgedNatAdd
  return 0
