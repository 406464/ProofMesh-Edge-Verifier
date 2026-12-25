import Lean

/-!
`lake env lean Issue446.lean` checks that Lean 4.36.0 refuses the counterexample of sieve commit
726f487: a nested inductive type whose index mentions the outer type. It succeeds only if the
kernel refuses `T` and `TL` and accepts the control `Tree`. `nested_index` in `Forge.lean` asks the
same through a `.kproof` file.
-/

open Lean

def type : Expr := .sort (.succ .zero)
def pi (name : Name) (domain body : Expr) : Expr := .forallE name domain body .default

/-- `Fam (A : Type) : A → Type | mk (x : A) : Fam A x` -/
def fam : Declaration := .inductDecl [] 1 [{
  name := `Fam
  type := pi `A type (pi `x (.bvar 0) type)
  ctors := [{
    name := `Fam.mk
    type := pi `A type (pi `x (.bvar 0) (mkApp2 (.const `Fam []) (.bvar 1) (.bvar 0))) }] }] false

/-- `T : Type | leaf : T | node (t : T) (f : Fam T t) : T` -/
def outer : Declaration :=
  let T : Expr := .const `T []
  .inductDecl [] 0 [{
    name := `T
    type := type
    ctors := [
      { name := `T.leaf, type := T },
      { name := `T.node, type := pi `t T (pi `f (mkApp2 (.const `Fam []) T (.bvar 0)) T) }] }] false

/-- As `T`, with an index that does not mention the outer type: `Fam Nat 0` beside `Box Tree`. -/
def box : Declaration := .inductDecl [] 1 [{
  name := `Box
  type := pi `A type (pi `n (.const ``Nat []) type)
  ctors := [{
    name := `Box.mk
    type := pi `A type (pi `a (.bvar 0)
      (mkApp2 (.const `Box []) (.bvar 1) (.const ``Nat.zero []))) }] }] false

def tree : Declaration :=
  let Tree : Expr := .const `Tree []
  .inductDecl [] 0 [{
    name := `Tree
    type := type
    ctors := [
      { name := `Tree.leaf, type := Tree },
      { name := `Tree.node
        type := pi `b (mkApp2 (.const `Box []) Tree (.const ``Nat.zero [])) Tree }] }] false

run_cmd Elab.Command.liftCoreM do
  let accept (env : Kernel.Environment) (decl : Declaration) : CoreM Kernel.Environment := do
    match env.addDeclCore 0 0 decl none with
    | .ok env => return env
    | .error e => throwError e.toMessageData {}
  let env ← accept (← accept (← accept (← getEnv).toKernelEnv box) tree) fam
  match env.addDeclCore 0 0 outer none with
  | .ok _ => throwError "the kernel accepts T"
  | .error e => logInfo m!"Lean {versionString} refuses T: {e.toMessageData {}}"

-- The same in source. Without the option Lean turns the index into a parameter.
set_option inductive.autoPromoteIndices false

inductive FamL (A : Type) : List A → Type
  | mk (x : List A) : FamL A x

/-- error: (kernel) unknown constant 'TL' -/
#guard_msgs in
inductive TL : Type
  | leaf : TL
  | node (f : FamL TL []) : TL
