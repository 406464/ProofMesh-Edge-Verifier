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

/-- `2 ^ k + k = n`, with `n` as a literal of up to 65536 bytes. -/
def literals : List ConstantInfo :=
  good :: [6, 7, 55, 56, 57, 63, 64, 111, 112, 113, 168, 449, 100000, 458751].map fun k =>
    let binary (f : Name) (a b : Expr) := mkApp2 (.const f []) a b
    let sum := binary ``Nat.add (binary ``Nat.pow (nat 2) (nat k)) (nat k)
    let nat' := Expr.const ``Nat []
    thm (.num `Forge.literal k) (mkApp3 (.const ``Eq [.succ .zero]) nat' sum (nat (2 ^ k + k)))
      (mkApp2 (.const ``Eq.refl [.succ .zero]) nat' (nat (2 ^ k + k)))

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
  let sorry12 := mkApp2 (.const ``sorryAx [.zero]) (natEq 1 2) (.const ``Bool.false [])
  let twoRec := Expr.const `Forge.Two.rec [.succ .zero]
  -- `1 = 1`, but the proof mentions `e`.
  let mentioning (type e : Expr) := goal (natEq 1 1) (mkApp (.lam `x type (rfl' 1) .default) e)
  let env ← base.replay (.ofList (two.map fun c => (c.name, c)))
  let some rec' := env.find? `Forge.Two.rec | throw <| .userError "no recursor"
  let usesRecursor := mentioning (rec'.type.instantiateLevelParams rec'.levelParams [.succ .zero]) twoRec
  let relabel (f : InductiveVal → InductiveVal) (cs : List ConstantInfo) : List ConstantInfo := cs.map fun
    | .inductInfo v => .inductInfo (f v)
    | c => c
  let dotted := Name.str .anonymous "Forge.goal"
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
    -- The kernel computes the same numbers, so this fails if a literal is misread.
    ⟨"literals", "accepted", literals⟩,
    ⟨"deep", "accepted", [goal (natEq 1 1) (deep 19000)]⟩,
    ⟨"too_deep", "limit", [goal (natEq 1 1) (deep 20000)]⟩,
    ⟨"duplicate", "malformed", [good, good]⟩,
    ⟨"missing_constructor", "malformed", two.filter (·.name != `Forge.Two.b) ++ [good]⟩,
    ⟨"sorry", "not_allowed", [goal (natEq 1 2) sorry12]⟩,
    ⟨"base_unsafe_axiom", "invalid", [goal (natEq 1 2) (mkApp (.const ``lcProof []) (natEq 1 2))]⟩,
    ⟨"all_axioms", "accepted", [mentioning
      (mkApp2 (.const ``Or []) (.const ``True []) (mkApp (.const ``Not []) (.const ``True [])))
      (mkApp (.const ``Classical.em []) (.const ``True []))]⟩,
    -- The next three belong together: a recursor of one request must not vouch for a constant
    -- of the same name in a later one.
    ⟨"uses_recursor", "accepted", (← withRecursors base two) ++ [usesRecursor]⟩,
    ⟨"unlisted_recursor", "missing", two ++ [usesRecursor]⟩,
    ⟨"fake_recursor", "not_allowed",
      [thm `Forge.Two.rec (natEq 1 2) sorry12, goal (natEq 1 2) (.const `Forge.Two.rec [])]⟩,
    ⟨"unlisted_unused_recursor", "malformed", two ++ [good]⟩,
    ⟨"wrong_is_rec", "malformed",
      relabel ({ · with isRec := true }) (← withRecursors base two) ++ [good]⟩,
    ⟨"wrong_indices", "malformed",
      relabel ({ · with numIndices := 7, isReflexive := true }) (← withRecursors base two) ++ [good]⟩,
    ⟨"dotted_name", "not_allowed", [thm dotted (natEq 1 1) (rfl' 1)]⟩,
    ⟨"dotted_twin", "not_allowed", [thm dotted (natEq 1 1) (rfl' 1), good]⟩,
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

def run (cmd : System.FilePath) (args : Array String) (input : String := "")
    (env : Array (String × String) := #[]) : IO String := do
  let child ← IO.Process.spawn {
    cmd := cmd.toString, args, env := env.push ("LEAN_ABORT_ON_PANIC", "1") |>.map fun (k, v) => (k, some v)
    stdin := .piped, stdout := .piped, stderr := .inherit }
  let (stdin, child) ← child.takeStdin
  -- Write on another thread: a long input and a long output would otherwise block each other.
  let writer ← IO.asTask (do stdin.putStr input; stdin.flush) .dedicated
  let stdout ← child.stdout.readToEnd
  let code ← child.wait
  unless code == 0 do throw <| .userError s!"{cmd} exited with {code}: {stdout}"
  IO.ofExcept writer.get
  return stdout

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

/-- What the centre compiles: shared definitions and the expected types. -/
def frozen (good : String := "0 < size t") : String := s!"namespace ProofMesh.Shared
inductive Tree where
  | leaf
  | node (l r : Tree)
def size : Tree → Nat
  | .leaf => 1
  | .node l r => size l + size r
def Good (t : Tree) : Prop := {good}
end ProofMesh.Shared
universe u v
private abbrev proofMeshExecutorExpectedType_0 : Prop := ∀ t, ProofMesh.Shared.Good t
private abbrev proofMeshExecutorExpectedType_1 : Prop :=
  ∀ (α : Type u) (β : Type v) (f : α → β) (x : α), (fun y => f y) x = f x
"

def lockSamples : List (String × String) :=
  let node (body : String) (second := "theorem goal2 (α : Type u) (β : Type v) (f : α → β) (x : α) :
    (fun y => f y) x = f x := rfl") := s!"namespace ProofMesh.Node_a
open ProofMesh.Shared
{body}
{second}
end ProofMesh.Node_a
"
  let proof := "theorem goal (t : Tree) : Good t := by
  induction t with
  | leaf => exact Nat.zero_lt_one
  | node l r hl hr => exact Nat.lt_of_lt_of_le hl (Nat.le_add_right _ _)"
  let own := "inductive Own | a | b
def lg (n : Nat) : Nat := if h : n < 2 then 0 else lg (n / 2) + 1
termination_by n
"
  [("center", frozen),
   ("good", frozen ++ node (own ++ proof)),
   ("other_type", frozen ++ node "theorem goal (t : Tree) : Good t ∨ True := .inr trivial"),
   ("other_definition", frozen (good := "0 < size t ∨ True") ++ node "theorem goal (t : Tree) : Good t := .inr trivial"),
   ("sorry", frozen ++ node "theorem goal (t : Tree) : Good t := sorry"),
   ("axiom", frozen ++ node "axiom cheat (t : Tree) : Good t
theorem goal (t : Tree) : Good t := cheat t"),
   ("goal_is_axiom", frozen ++ node "axiom goal (t : Tree) : Good t"),
   ("goal_is_definition", frozen ++ node (proof.replace "theorem goal" "def goal")),
   ("flat_name", frozen ++ node (proof.replace "theorem goal" "theorem _root_.«ProofMesh.Node_a.goal»")),
   ("twin_name", frozen ++ node (proof ++ "\ntheorem _root_.«ProofMesh.Node_a.goal» : True := trivial")),
   ("missing_target", frozen ++ node proof (second := "")),
   ("reserved_name", frozen ++ node (proof ++ "\ntheorem _root_.proofMeshWitness.w0 : True := trivial"))]

/-- Compiles and exports the inputs of the statement lock tests. -/
def exportLockSamples (dir bin : System.FilePath) : IO Unit := do
  let dir := dir / "lock"
  IO.FS.createDirAll dir
  for (name, source) in lockSamples do
    let olean := (dir / s!"{name}.olean").toString
    discard <| run ((← findSysroot) / "bin" / "lean") #["--stdin", "-DautoImplicit=false", "-o", olean] source
    discard <| run (bin / "kproof-export") #["_stdin", olean, (dir / s!"{name}.kproof").toString]

/-- Modules that import each other, as in a DAG of proofs. `Big.Defs` holds definitions. For
every other module the centre compiles only the statement, as an axiom. -/
def closureSeals : List (String × String) :=
  let size := "inductive Big.Tree where
  | leaf
  | node (l r : Big.Tree)
def Big.size : Big.Tree → Nat
  | .leaf => 1
  | .node l r => Big.size l + Big.size r
"
  [("Defs", size),
   ("A", "import Big.Defs\naxiom Big.A.main (t : Big.Tree) : match t with | .leaf => True | t => 0 < Big.size t"),
   ("B", "import Big.Defs\naxiom Big.B.main (l r : Big.Tree) : 0 < Big.size (.node l r)"),
   ("Statement", "import Big.Defs
private abbrev proofMeshExecutorExpectedType_0 : Prop := ∀ t : Big.Tree, 0 < Big.size (.node t t)")]

/-- Every proof has a `helper` and an inductive type `Kind`, each time different ones. -/
def closureProofs : List (String × String) :=
  let a (main : String) := "import Big.Defs
namespace Big
inductive Kind | one | two
theorem helper (k : Kind) : k = .one ∨ k = .two := by cases k <;> simp
theorem positive (t : Tree) : 0 < size t := by
  induction t with
  | leaf => exact Nat.zero_lt_one
  | node l r hl hr => exact Nat.lt_of_lt_of_le hl (Nat.le_add_right _ _)
" ++ main
  [("a", a "theorem A.main (t : Tree) : match t with | .leaf => True | t => 0 < size t :=
  (helper .one).elim (fun _ => by cases t; trivial; exact positive _) (fun h => nomatch h)"),
   ("a_other_type", a "theorem A.main (t : Tree) : match t with | .leaf => True | t => 0 < size t + 1 := by
  cases t; trivial; exact Nat.succ_pos _"),
   ("a_sorry", a "theorem A.main (t : Tree) : match t with | .leaf => True | t => 0 < size t := sorry"),
   ("b", "import Big.A
namespace Big
inductive Kind (α : Type) | only (a : α) (more : List (Kind α))
theorem helper (k : Kind Nat) : ∃ a more, k = .only a more := by cases k; exact ⟨_, _, rfl⟩
theorem B.main (l r : Tree) : 0 < size (.node l r) :=
  (helper (.only 0 [])).elim fun _ _ => A.main (.node l r)"),
   ("root", "import Big.Defs
import Big.A
import Big.B
private abbrev proofMeshExecutorExpectedType_0 : Prop := ∀ t : Big.Tree, 0 < Big.size (.node t t)
namespace Big
inductive Kind : Prop | proof
theorem helper : Kind := .proof
theorem Main.goal (t : Tree) : 0 < size (.node t t) :=
  have _ := helper; have _ := A.main t; B.main t t")]

/-- Compiles and exports the inputs of the closure tests. -/
def exportClosureSamples (dir bin : System.FilePath) : IO Unit := do
  let dir := dir / "closure"
  IO.FS.createDirAll (dir / "Big")
  let lean := (← findSysroot) / "bin" / "lean"
  let compile (name : String) (olean : System.FilePath) (source : String) := do
    discard <| run lean #["--stdin", "-DautoImplicit=false", "-o", olean.toString] source
      #[("LEAN_PATH", dir.toString)]
    discard <| run (bin / "kproof-export") #["_stdin", olean.toString, (dir / s!"{name}.kproof").toString]
  for (name, source) in closureSeals do
    compile s!"center_{name.toLower}" (dir / "Big" / s!"{name}.olean") source
  for (name, source) in closureProofs do
    compile name (dir / s!"{name}.olean") source

structure Request where
  name : String
  path : System.FilePath

/-- The answers of one process to these requests, without the ids. -/
def ask (bin : System.FilePath) (requests : Array Request) : IO (Array String) := do
  let lines := requests.map fun r =>
    (Json.mkObj [("id", r.name), ("kproof", r.path.toString), ("roots", toJson ["Forge.goal"])]).compress
  let output ← run (bin / "kproof-replay") #["Init"] ("\n".intercalate lines.toList ++ "\n")
  let answers := (output.splitOn "\n").filter (!·.isEmpty) |>.drop 1 |>.toArray
  unless answers.size == requests.size do throw <| .userError "an answer is missing"
  requests.zip answers |>.mapM fun (r, answer) => do
    let json ← IO.ofExcept (Json.parse answer)
    unless (json.getObjValAs? String "id").toOption == some r.name do
      throw <| .userError s!"{r.name} got {answer}"
    return (json.setObjVal! "id" .null).compress

/-- Runs `act` on all items, a few at a time. -/
def inParallel (items : Array α) (act : α → IO β) : IO (Array β) := do
  let mut out := #[]
  for start in [0:items.size:8] do
    let tasks ← (items.extract start (start + 8)).mapM fun item => IO.asTask (act item) .dedicated
    for task in tasks do out := out.push (← IO.ofExcept task.get)
  return out

unsafe def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let base := (← importModules #[{ module := `Init }] {} (loadExts := false)).toKernelEnv
  let samples ← samples base
  if let [dir] := args then
    unless dir == "--isolated-pairs" do
      discard <| writeAll dir samples
      return 0
  let bin ← IO.appDir
  let dir := bin / ".." / "forged"
  let expected := (← writeAll dir samples) ++ [("compiled", "accepted")]
  exportCompiled dir bin
  exportLockSamples dir bin
  exportClosureSamples dir bin
  let requests := expected.toArray.map fun (name, _) => { name, path := dir / s!"{name}.kproof" : Request }
  let mut failed := false
  let alone ← inParallel requests fun r => return (← ask bin #[r])[0]!
  for (name, want) in expected, answer in alone do
    let json ← IO.ofExcept (Json.parse answer)
    let get (key : String) := (json.getObjValAs? String key).toOption
    let got := if get "outcome" == some "accepted" then "accepted" else (get "kind").getD ""
    unless got == want do failed := true
    IO.println s!"{if got == want then "ok  " else "FAIL"} {name}: {got} {(get "error").getD ""}"
  -- No request may change the answer to a later one. By default one process gets every ordered
  -- pair in turn; `--isolated-pairs` also starts a new process for each pair.
  let known := requests.zip alone
  let pairs := known.flatMap fun a => known.map fun b => #[a, b]
  let report (batch : Array (Request × String)) (answers : Array String) : IO Bool := do
    let mut bad := false
    for ((r, want), got) in batch.zip answers do
      unless got == want do
        bad := true
        IO.println s!"FAIL {r.name} in {(batch.extract 0 2).map (·.1.name)}…: {got} instead of {want}"
    return bad
  let all := pairs.flatten
  if ← report all (← ask bin (all.map (·.1))) then failed := true
  IO.println s!"{pairs.size} pairs in one process"
  if args == ["--isolated-pairs"] then
    let answers ← inParallel pairs fun pair => ask bin (pair.map (·.1))
    for pair in pairs, answer in answers do
      if ← report pair answer then failed := true
    IO.println s!"{pairs.size} pairs in a process each"
  return if failed then 1 else 0
