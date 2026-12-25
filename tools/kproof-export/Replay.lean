import KProof

/-!
`kproof-replay <root module>…` keeps the constants of the given modules loaded and sends the
declarations of each `.kproof` file it is asked about to the official Lean kernel.

The base modules themselves are loaded without being checked again. LEAN_PATH locates them.
LEAN_ABORT_ON_PANIC=1 is required: by default Lean code continues with a made-up value after a
panic, which a verifier must never do.

One JSON object per line on stdin and stdout, see README.md. Only `accepted` means that every
declaration of the file passed the kernel and the roots rest on allowed axioms.
-/

open Lean

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- The same limit as the kernel service. -/
def maxFileBytes : UInt64 := 256 * 1024 * 1024

/-- Why a file was not accepted. Only `invalid` says something about the proof itself. -/
inductive Kind where
  /-- The kernel refused a declaration. -/
  | invalid
  /-- A declaration refers to a constant that neither the file nor the base has. -/
  | missingConstant
  /-- The kernel or this tool gave up. -/
  | limit
  /-- The file does not decode, or its declarations do not fit together. -/
  | malformed
  /-- Declarations, roots or axioms that are never accepted, whatever the kernel says. -/
  | notAllowed

def Kind.toString : Kind → String
  | .invalid => "invalid"
  | .missingConstant => "missing"
  | .limit => "limit"
  | .malformed => "malformed"
  | .notAllowed => "not_allowed"

inductive Verdict where
  | accepted (declarations : Nat) (axioms : Array Name)
  /-- The file was read and is not acceptable. -/
  | rejected (kind : Kind) (message : String)
  /-- Nothing was learned about the file. -/
  | error (message : String)

abbrev Checked := Except (Kind × String)

def isTheorem : ConstantInfo → Bool
  | .thmInfo _ => true
  | _ => false

/-- `finalizeImport` tolerates a second copy of a theorem, because modules may derive the same
equation lemma independently. The copy in the base is the one that stays. -/
def sameTheorem (a b : ConstantInfo) : Bool :=
  isTheorem a && isTheorem b && a.name == b.name && a.levelParams == b.levelParams && a.type == b.type

/-- What `Kernel.Environment.replay` skips or assumes must be refused beforehand. Missing
constants are found here too, because the kernel reports `unknown constant` for other reasons as
well, such as a declaration that refers to itself. -/
def collect (base : Kernel.Environment) (constants : Array ConstantInfo) :
    Checked (Std.HashMap Name ConstantInfo) := do
  let mut seen : NameSet := {}
  let mut fresh : Std.HashMap Name ConstantInfo := {}
  for c in constants do
    if seen.contains c.name then throw (.malformed, s!"duplicate declaration {c.name}")
    seen := seen.insert c.name
    if c.isUnsafe || c.isPartial then throw (.notAllowed, s!"unsafe or partial declaration {c.name}")
    if c matches .axiomInfo _ then throw (.notAllowed, s!"axiom declaration {c.name}")
    if let some b := base.find? c.name then
      if sameTheorem b c then continue
      throw (.notAllowed, s!"{c.name} is already declared in the base")
    fresh := fresh.insert c.name c
  for (name, c) in fresh do
    match c with
    | .inductInfo v =>
      unless v.all.contains name do
        throw (.malformed, s!"{name} is missing from its own mutual block")
      for n in v.all do
        let some (.inductInfo w) := fresh[n]?
          | throw (.malformed, s!"inductive type {n} of {name} is missing")
        unless w.all == v.all && w.levelParams == v.levelParams && w.numParams == v.numParams do
          throw (.malformed, s!"inconsistent mutual block of {name}")
      for n in v.ctors do
        unless fresh[n]? matches some (.ctorInfo _) do
          throw (.malformed, s!"constructor {n} of {name} is missing")
    | _ => pure ()
    for n in c.getUsedConstantsAsSet do
      if !fresh.contains n && (base.find? n).isNone then
        throw (.missingConstant, s!"{name} refers to the unknown constant {n}")
  return fresh

/-- `Kernel.Environment.replay` only passes text on. These messages are fixed and come last. A
limit that is not recognised would be reported as `invalid`, so callers must not treat that as
proof that the theorem is false. -/
def replayFailure (message : String) : Kind :=
  let limits := ["(kernel) deep recursion detected", "(kernel) deterministic timeout",
    "(kernel) excessive memory consumption detected", "(kernel) interrupted"]
  if limits.any (message.endsWith ·) then .limit else .invalid

def usedBy (c : ConstantInfo) : NameSet :=
  match c with
  | .inductInfo v => v.ctors.foldl (·.insert ·) c.getUsedConstantsAsSet
  | _ => c.getUsedConstantsAsSet

/-- Axioms below `roots`. `clean` holds base constants already known to rest on allowed axioms
only; they are not walked again and their axioms are not reported again. -/
def axiomsBelow (env : Kernel.Environment) (isBase : Name → Bool) (clean : Std.HashSet Name)
    (roots : Array Name) : Except String (Array Name × Std.HashSet Name) := do
  let mut axioms : Array Name := #[]
  let mut seen : Std.HashSet Name := clean
  let mut visited : Array Name := #[]
  let mut stack := roots
  while !stack.isEmpty do
    let n := stack.back!
    stack := stack.pop
    if seen.contains n then continue
    seen := seen.insert n
    if isBase n then visited := visited.push n
    let some c := env.find? n | throw s!"unknown constant {n}"
    if c matches .axiomInfo _ then axioms := axioms.push n
    for m in usedBy c do
      unless seen.contains m do stack := stack.push m
  let ok := axioms.all allowedAxioms.contains
  return (axioms, if ok then visited.foldl (·.insert ·) clean else clean)

def findRoot (constants : Array ConstantInfo) (root : String) : Checked Name :=
  match constants.filter fun c => c.name.toString (escape := false) == root with
  | #[c] => if isTheorem c then .ok c.name else .error (.notAllowed, s!"{root} is not a theorem")
  | #[] => .error (.notAllowed, s!"{root} is not declared")
  | _ => .error (.notAllowed, s!"{root} is ambiguous")

def check (base : Kernel.Environment) (cleanRef : IO.Ref (Std.HashSet Name)) (path : String)
    (roots : Array String) : IO Verdict := do
  if roots.isEmpty then return .error "no roots were given"
  let info ← System.FilePath.metadata path
  if info.byteSize > maxFileBytes then return .rejected .limit "kproof exceeds the size limit"
  let bytes ← IO.FS.readBinFile path
  let .ok decoded := KProof.decodeModule bytes
    | return .rejected .malformed "malformed kproof"
  let prepared : Checked (Array Name × Std.HashMap Name ConstantInfo) := do
    let fresh ← collect base decoded.constants
    return (← roots.mapM (findRoot decoded.constants), fresh)
  let (names, fresh) ← match prepared with
    | .error (kind, msg) => return .rejected kind msg
    | .ok r => pure r
  let env ← try base.replay fresh catch e =>
    return .rejected (replayFailure (toString e)) (toString e)
  for (name, _) in fresh do
    if (env.find? name).isNone then return .error s!"{name} did not reach the kernel"
  match axiomsBelow env (fun n => !fresh.contains n) (← cleanRef.get) names with
  | .error msg => return .error msg
  | .ok (axioms, clean) =>
    cleanRef.set clean
    if let some bad := axioms.find? (!allowedAxioms.contains ·) then
      return .rejected .notAllowed s!"the proof rests on the axiom {bad}"
    return .accepted decoded.constants.size axioms

def respond (id : Json) : Verdict → Json
  | .accepted n axioms => Json.mkObj [("id", id), ("outcome", "accepted"), ("declarations", toJson n),
      ("axioms", toJson (axioms.map toString)), ("kind", .null), ("error", .null)]
  | .rejected kind msg => failure "rejected" kind.toString msg
  | .error msg => failure "error" "internal" msg
where
  failure (outcome kind msg : String) : Json :=
    Json.mkObj [("id", id), ("outcome", outcome), ("declarations", (0 : Nat)), ("axioms", .arr #[]),
      ("kind", kind), ("error", (msg.take 4000).toString)]

def handle (base : Kernel.Environment) (clean : IO.Ref (Std.HashSet Name)) (line : String) : IO Json := do
  let request ← match Json.parse line with
    | .error msg => return respond .null (.error s!"invalid request: {msg}")
    | .ok j => pure j
  let id := (request.getObjVal? "id").toOption.getD .null
  if (request.getObjValAs? String "cmd").toOption == some "ping" then
    return Json.mkObj [("id", id), ("ok", true)]
  let parsed : Except String (String × Array String) := do
    return (← request.getObjValAs? String "kproof", ← request.getObjValAs? (Array String) "roots")
  match parsed with
  | .error msg => return respond id (.error s!"invalid request: {msg}")
  | .ok (path, roots) =>
    let verdict ← try check base clean path roots catch e => pure (.error (toString e))
    return respond id verdict

def main (args : List String) : IO UInt32 := do
  if args.isEmpty then
    IO.eprintln "usage: kproof-replay <root module>…"; return 2
  unless (← IO.getEnv "LEAN_ABORT_ON_PANIC") == some "1" do
    IO.eprintln "LEAN_ABORT_ON_PANIC=1 is required"; return 2
  initSearchPath (← findSysroot)
  let imports := args.toArray.map fun m => { module := m.toName : Import }
  let env ← importModules imports {} (trustLevel := 0) (loadExts := false)
  let base := env.toKernelEnv
  let clean ← IO.mkRef {}
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let say (j : Json) : IO Unit := do
    stdout.putStrLn j.compress
    stdout.flush
  say <| Json.mkObj [("ready", true), ("lean", Lean.versionString), ("githash", Lean.githash),
    ("modules", toJson env.header.moduleNames.size)]
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    unless line.trimAscii.isEmpty do say (← handle base clean line)
  return 0
