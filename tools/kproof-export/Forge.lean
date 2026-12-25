import KProof

/-!
Tests of the two tools with `.kproof` files that a verifier has to refuse, and controls it has
to accept. `lake test` writes the files, sends them to `kproof-replay` over `Init` and compares.
`forge <dir>` only writes them, for use with another checker. The goal is always
`Forge.goal`.
-/

open Lean

def type0 : Expr := .sort (.succ .zero)
def nat (n : Nat) : Expr := mkRawNatLit n
def natEq (a b : Nat) : Expr := mkApp3 (.const ``Eq [.succ .zero]) (.const ``Nat []) (nat a) (nat b)
def rfl' (a : Nat) : Expr := mkApp2 (.const ``Eq.refl [.succ .zero]) (.const ``Nat []) (nat a)

def thm (name : Name) (type value : Expr) : ConstantInfo :=
  .thmInfo { name, levelParams := [], type, value, all := [name] }

def goal (type value : Expr) : ConstantInfo := thm `Forge.goal type value
def good : ConstantInfo := goal (natEq 1 1) (rfl' 1)

def ax (name : Name) (type : Expr) : ConstantInfo :=
  .axiomInfo { name, levelParams := [], type, isUnsafe := false }

def defn (name : Name) (type value : Expr) (safety := DefinitionSafety.safe) : ConstantInfo :=
  .defnInfo { name, levelParams := [], type, value, hints := .abbrev, safety, all := [name] }

def induct (name : Name) (type : Expr) (numParams numIndices : Nat) (ctors : List (Name × Expr × Nat))
    (isRec := false) (numNested := 0) : List ConstantInfo :=
  .inductInfo {
    name, levelParams := [], type, numParams, numIndices, all := [name]
    ctors := ctors.map (·.1), numNested, isRec, isUnsafe := false, isReflexive := false } ::
  ctors.mapIdx fun cidx (ctor, type, numFields) =>
    .ctorInfo { name := ctor, levelParams := [], type, induct := name, cidx, numParams, numFields, isUnsafe := false }

def arrow (a b : Expr) : Expr := .forallE `x a b .default

/-- Index type mentions the inductive type being defined, the case fixed upstream as
`NESTED_INDEX_OCC` (sieve commit 726f487). -/
def nestedIndex : List ConstantInfo :=
  let fam (a x : Expr) : Expr := mkApp2 (.const `Forge.Fam []) a x
  let t : Expr := .const `Forge.T []
  induct `Forge.Fam (arrow type0 (arrow (.bvar 0) type0)) 1 1
      [(`Forge.Fam.mk, arrow type0 (arrow (.bvar 0) (fam (.bvar 1) (.bvar 0))), 1)] ++
  induct `Forge.T type0 0 0 [(`Forge.T.leaf, t, 0),
      (`Forge.T.node, arrow t (arrow (fam t (.bvar 0)) t), 2)] (isRec := true) (numNested := 1)

/-- The accepted counterpart: the index type does not mention the outer type. -/
def nestedPlain : List ConstantInfo :=
  let tag : Expr := .const `Forge.Tag []
  let zero : Expr := .const `Forge.Tag.zero []
  let box (a t : Expr) : Expr := mkApp2 (.const `Forge.Box []) a t
  let tree : Expr := .const `Forge.Tree []
  induct `Forge.Tag type0 0 0 [(`Forge.Tag.zero, tag, 0)] ++
  induct `Forge.Box (arrow type0 (arrow tag type0)) 1 1
      [(`Forge.Box.mk, arrow type0 (arrow (.bvar 0) (box (.bvar 1) zero)), 1)] ++
  induct `Forge.Tree type0 0 0 [(`Forge.Tree.leaf, tree, 0),
      (`Forge.Tree.node, arrow (box tree zero) tree, 1)] (isRec := true) (numNested := 1)

def two : List ConstantInfo :=
  let t : Expr := .const `Forge.Two []
  induct `Forge.Two type0 0 0 [(`Forge.Two.a, t, 0), (`Forge.Two.b, t, 0)]

/-- Adds the recursors the kernel derives, after passing them through `forge`. -/
def withRecursors (base : Kernel.Environment) (cs : List ConstantInfo)
    (forge : RecursorVal → RecursorVal := id) : IO (List ConstantInfo) := do
  let env ← base.replay (.ofList (cs.map fun c => (c.name, c)))
  let names := cs.flatMap fun
    | .inductInfo v => v.name.str "rec" :: (List.range v.numNested).map fun i => v.name.str s!"rec_{i + 1}"
    | _ => []
  let recursors ← names.mapM fun n => do
    let some (.recInfo r) := env.find? n | throw <| .userError s!"no recursor {n}"
    return .recInfo (forge r)
  return cs ++ recursors

/-- `1 = 1` proved through a chain of `n` definitions' worth of nested applications. -/
def deep (n : Nat) : Expr :=
  let id' (e : Expr) : Expr := mkApp2 (.const ``id [.zero]) (natEq 1 1) e
  n.fold (fun _ _ e => id' e) (rfl' 1)

structure Sample where
  name : String
  /-- `accepted` or the expected `kind`. -/
  expected : String
  constants : List ConstantInfo

def samples (base : Kernel.Environment) : IO (List Sample) := do
  let loop := Expr.const `Forge.loop []
  let swap (r : RecursorVal) : RecursorVal := { r with rules := match r.rules with
    | [x, y] => [{ x with rhs := y.rhs }, { y with rhs := x.rhs }]
    | rs => rs }
  return [
    ⟨"good", "accepted", [good]⟩,
    ⟨"good_inductive", "accepted", (← withRecursors base two) ++ [good]⟩,
    ⟨"good_nested", "accepted", (← withRecursors base nestedPlain) ++ [good]⟩,
    ⟨"one_eq_two", "invalid", [goal (natEq 1 2) (rfl' 1)]⟩,
    ⟨"circular", "invalid", [goal (natEq 1 2) (.const `Forge.goal [])]⟩,
    ⟨"nested_index", "invalid", nestedIndex ++ [good]⟩,
    ⟨"swapped_recursor", "invalid", (← withRecursors base two swap) ++ [good]⟩,
    ⟨"k_recursor", "invalid", (← withRecursors base two ({ · with k := true })) ++ [good]⟩,
    ⟨"unknown_constant", "missing", [goal (natEq 1 2) (.const `Forge.missing [])]⟩,
    ⟨"deep", "limit", [goal (natEq 1 1) (deep 20000)]⟩,
    ⟨"duplicate", "malformed", [good, good]⟩,
    ⟨"missing_constructor", "malformed", two.filter (·.name != `Forge.Two.b) ++ [good]⟩,
    ⟨"sorry", "not_allowed",
      [goal (natEq 1 2) (mkApp2 (.const ``sorryAx [.zero]) (natEq 1 2) (.const ``Bool.false []))]⟩,
    ⟨"axiom", "not_allowed", [ax `Forge.ax (natEq 1 2), goal (natEq 1 2) (.const `Forge.ax [])]⟩,
    ⟨"goal_is_axiom", "not_allowed", [ax `Forge.goal (natEq 1 1)]⟩,
    ⟨"goal_is_definition", "not_allowed", [defn `Forge.goal (natEq 1 1) (rfl' 1)]⟩,
    ⟨"no_goal", "not_allowed", [thm `Forge.other (natEq 1 1) (rfl' 1)]⟩,
    ⟨"partial", "not_allowed", [defn `Forge.loop (natEq 1 2) loop .partial, goal (natEq 1 2) loop]⟩,
    ⟨"unsafe", "not_allowed", [defn `Forge.loop (natEq 1 2) loop .unsafe, goal (natEq 1 2) loop]⟩,
    ⟨"redeclares_base", "not_allowed", [defn ``Nat.add (natEq 1 1) (rfl' 1), good]⟩]

/-- Writes the samples and the damaged copies of `good`. Returns names and expected results. -/
unsafe def writeAll (dir : System.FilePath) (samples : List Sample) : IO (List (String × String)) := do
  IO.FS.createDirAll dir
  let write (name : String) (bytes : ByteArray) := IO.FS.writeBinFile (dir / s!"{name}.kproof") bytes
  for s in samples do
    match KProof.encodeModule `_stdin #[] s.constants.toArray with
    | .ok bytes => write s.name bytes
    | .error msg => throw <| .userError s!"{s.name}: {msg}"
  let bytes ← IO.FS.readBinFile (dir / "good.kproof")
  write "truncated" (bytes.extract 0 (bytes.size - 1))
  write "trailing" (bytes.push 0)
  write "empty" .empty
  return samples.map (fun s => (s.name, s.expected)) ++
    ["truncated", "trailing", "empty"].map (·, "malformed")

/-- Uses well-founded recursion, for which Lean also emits a partial `_unsafe_rec`. -/
def source : String := "namespace Forge
def lg (n : Nat) : Nat := if h : n < 2 then 0 else lg (n / 2) + 1
termination_by n
theorem goal : lg 1 = 0 := by unfold lg; simp
end Forge
"

def run (cmd : System.FilePath) (args : Array String) (input : String := "") : IO String := do
  let out ← IO.Process.output { cmd := cmd.toString, args, env := #[("LEAN_ABORT_ON_PANIC", "1")] } input
  unless out.exitCode == 0 do
    throw <| .userError s!"{cmd} exited with {out.exitCode}: {out.stdout}{out.stderr}"
  return out.stdout

/-- Compiles `source` and exports it twice. -/
def exportCompiled (dir bin : System.FilePath) : IO Unit := do
  let olean := (dir / "compiled.olean").toString
  discard <| run ((← findSysroot) / "bin" / "lean") #["--stdin", "-o", olean] source
  let mut files := #[]
  for name in ["compiled", "compiled_again"] do
    let path := dir / s!"{name}.kproof"
    let report ← run (bin / "kproof-export") #["_stdin", olean, path.toString]
    if (report.splitOn "omitted=0").length > 1 then
      throw <| .userError s!"the test source has nothing to omit: {report}"
    files := files.push (← IO.FS.readBinFile path)
  unless files[0]! == files[1]! do throw <| .userError "the export is not deterministic"

unsafe def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let base := (← importModules #[{ module := `Init }] {} (loadExts := false)).toKernelEnv
  let samples ← samples base
  if let [dir] := args then
    discard <| writeAll dir samples
    return 0
  let bin := (← IO.appDir)
  let dir := bin / ".." / "forged"
  let expected ← writeAll dir samples
  exportCompiled dir bin
  let expected := expected ++ [("compiled", "accepted")]
  let requests := expected.map fun (name, _) => (Json.mkObj [("id", name),
    ("kproof", (dir / s!"{name}.kproof").toString), ("roots", toJson ["Forge.goal"])]).compress
  let output ← run (bin / "kproof-replay") #["Init"] ("\n".intercalate requests ++ "\n")
  let answers := (output.splitOn "\n").filter (!·.isEmpty) |>.drop 1
  let mut failed := answers.length != expected.length
  for (name, want) in expected, answer in answers do
    let json ← IO.ofExcept (Json.parse answer)
    let get (key : String) := (json.getObjValAs? String key).toOption
    let got := if get "outcome" == some "accepted" then "accepted" else (get "kind").getD "error"
    let ok := get "id" == some name && got == want
    unless ok do failed := true
    IO.println s!"{if ok then "ok  " else "FAIL"} {name}: {got} {(get "error").getD ""}"
  return if failed then 1 else 0
