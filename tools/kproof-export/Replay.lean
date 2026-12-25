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
/-- The kernel recurses over terms. It checks 50000 nested applications in milliseconds, but at
100000 it did not answer within 25 seconds. Terms can still get deeper while they are checked,
so the caller needs a time limit as well. -/
def maxDepth : Nat := 20000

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

/-- Which axioms something rests on: one bit for each allowed axiom, the last bit for all others. -/
abbrev AxiomSet := UInt8

def otherAxiom : AxiomSet := 128

def axiomBit (name : Name) : AxiomSet :=
  match allowedAxioms.idxOf? name with
  | some i => 1 <<< i.toUInt8
  | none => otherAxiom

def axiomNames (set : AxiomSet) : Array Name :=
  (allowedAxioms.filter fun n => set &&& axiomBit n != 0).toArray

/-- An inductive block, its constructors and its recursors refer to each other. They count as one
node, named after the first type of the block. A recursor mentions nothing the types do not. -/
def blockOf (base : Kernel.Environment) (name : Name) : Name :=
  let first (type : Name) : Name :=
    match base.find? type with
    | some (.inductInfo v) => v.all.headD type
    | _ => type
  match base.find? name with
  | some (.inductInfo _) => first name
  | some (.ctorInfo v) => first v.induct
  | some (.recInfo v) => first (v.all.headD name)
  | _ => name

def blockDependencies (base : Kernel.Environment) (block : Name) : Except String NameSet := do
  let find (n : Name) : Except String ConstantInfo :=
    match base.find? n with
    | some c => .ok c
    | none => .error s!"{n} is missing from the base"
  let used ← match ← find block with
    | .inductInfo v =>
      let mut used : NameSet := {}
      for n in v.all do
        let .inductInfo w ← find n | throw s!"{n} is not an inductive type"
        used := used ++ w.type.getUsedConstantsAsSet
        for ctor in w.ctors do used := used ++ (← find ctor).type.getUsedConstantsAsSet
      pure used
    | c => pure c.getUsedConstantsAsSet
  return (used.foldl (fun s n => s.insert (blockOf base n)) ({} : NameSet)).erase block

/-- Axiom sets of blocks of the base. -/
abbrev Memo := Std.HashMap Name AxiomSet

/-- Extends `memo` by the block of `name`. The result depends on nothing but the base, so it may
outlive a request. A cycle would mean the base is not what the kernel builds. -/
def baseAxioms (base : Kernel.Environment) (memo : Memo) (name : Name) :
    Except String (AxiomSet × Memo) := do
  let root := blockOf base name
  let mut memo := memo
  let mut opened : NameSet := {}
  let mut stack := #[root]
  while !stack.isEmpty do
    let block := stack.back!
    if memo.contains block then
      stack := stack.pop
      continue
    let used ← blockDependencies base block
    if opened.contains block then
      let mut set := if base.find? block matches some (.axiomInfo _) then axiomBit block else 0
      for n in used do
        let some below := memo[n]? | throw s!"{block} depends on itself"
        set := set ||| below
      memo := memo.insert block set
      stack := stack.pop
    else
      opened := opened.insert block
      for n in used do
        unless memo.contains n do stack := stack.push n
  let some set := memo[root]? | throw s!"no result for {root}"
  return (set, memo)

/-- Every name a declaration mentions, including the ones outside its type and value. -/
def mentions (c : ConstantInfo) : NameSet :=
  let used := c.getUsedConstantsAsSet
  match c with
  | .ctorInfo v => used.insert v.induct
  | .recInfo v => v.rules.foldl (fun s r => (s ++ r.rhs.getUsedConstantsAsSet).insert r.ctor) used
  | _ => used

/-- Axioms below `roots`. A constant is taken from the base only if the base has it. Everything
else is looked up in `env`, the result of the replay, which includes what the kernel derived. -/
def axiomsBelow (base env : Kernel.Environment) (memo : Memo) (roots : Array Name) :
    Except String (AxiomSet × Memo) := do
  let mut memo := memo
  let mut set : AxiomSet := 0
  let mut seen : NameSet := {}
  let mut stack := roots
  while !stack.isEmpty do
    let n := stack.back!
    stack := stack.pop
    if seen.contains n then continue
    seen := seen.insert n
    if (base.find? n).isSome then
      let (below, extended) ← baseAxioms base memo n
      set := set ||| below
      memo := extended
    else
      let some c := env.find? n | throw s!"unknown constant {n}"
      if c matches .axiomInfo _ then set := set ||| otherAxiom
      for m in mentions c do
        unless seen.contains m do stack := stack.push m
  return (set, memo)

/-- `replay` compares constructors and the recursors it was given. Compare the rest as well, so
that nothing in the file describes something the kernel did not see and nothing the kernel
derived is absent from the file. -/
def compare (base env : Kernel.Environment) (fresh : Std.HashMap Name ConstantInfo) : Except String Unit := do
  for (name, c) in fresh do
    let some e := env.find? name | throw s!"{name} did not reach the kernel"
    let same := match c, e with
      | .thmInfo a, .thmInfo b => a == b
      | .defnInfo a, .defnInfo b => a == b
      | .opaqueInfo a, .opaqueInfo b => a == b
      | .inductInfo a, .inductInfo b => a == b
      | .ctorInfo a, .ctorInfo b => a == b
      | .recInfo a, .recInfo b => a == b
      | _, _ => false
    unless same do throw s!"{name} differs from what the kernel derived"
    if let .inductInfo v := e then
      let derived := name.str "rec" :: if v.all.head? != some name then [] else
        (List.range v.numNested).map fun i => name.str s!"rec_{i + 1}"
      for n in derived do
        unless (fresh[n]? matches some (.recInfo _)) && (base.find? n).isNone do
          throw s!"the recursor {n} is not declared"

/-- Names can contain dots. Such a name must not pass for a root it only prints like. -/
def printsPlainly : Name → Bool
  | .anonymous => true
  | .str p s => !s.contains '.' && printsPlainly p
  | .num p _ => printsPlainly p

def findRoot (constants : Array ConstantInfo) (root : String) : Checked Name :=
  match constants.filter fun c => c.name.toString (escape := false) == root with
  | #[c] =>
    if !isTheorem c then .error (.notAllowed, s!"{root} is not a theorem")
    else if !printsPlainly c.name then .error (.notAllowed, s!"{root} is not declared under that name")
    else .ok c.name
  | #[] => .error (.notAllowed, s!"{root} is not declared")
  | _ => .error (.notAllowed, s!"{root} is ambiguous")

def check (base : Kernel.Environment) (memoRef : IO.Ref Memo) (path : String)
    (roots : Array String) : IO Verdict := do
  if roots.isEmpty then return .error "no roots were given"
  let info ← System.FilePath.metadata path
  if info.byteSize > maxFileBytes then return .rejected .limit "kproof exceeds the size limit"
  let bytes ← IO.FS.readBinFile path
  let .ok decoded := KProof.decodeModule bytes
    | return .rejected .malformed "malformed kproof"
  if decoded.depth > maxDepth then
    return .rejected .limit s!"terms nest {decoded.depth} deep, the limit is {maxDepth}"
  let prepared : Checked (Array Name × Std.HashMap Name ConstantInfo) := do
    let fresh ← collect base decoded.constants
    return (← roots.mapM (findRoot decoded.constants), fresh)
  let (names, fresh) ← match prepared with
    | .error (kind, msg) => return .rejected kind msg
    | .ok r => pure r
  let env ← try base.replay fresh catch e =>
    return .rejected (replayFailure (toString e)) (toString e)
  if let .error msg := compare base env fresh then return .rejected .malformed msg
  match axiomsBelow base env (← memoRef.get) names with
  | .error msg => return .error msg
  | .ok (set, memo) =>
    memoRef.set memo
    if set &&& otherAxiom != 0 then
      return .rejected .notAllowed "the proof rests on an axiom that is not allowed"
    return .accepted decoded.constants.size (axiomNames set)

def respond (id : Json) : Verdict → Json
  | .accepted n axioms => Json.mkObj [("id", id), ("outcome", "accepted"), ("declarations", toJson n),
      ("axioms", toJson (axioms.map toString)), ("kind", .null), ("error", .null)]
  | .rejected kind msg => failure "rejected" kind.toString msg
  | .error msg => failure "error" "internal" msg
where
  failure (outcome kind msg : String) : Json :=
    Json.mkObj [("id", id), ("outcome", outcome), ("declarations", (0 : Nat)), ("axioms", .arr #[]),
      ("kind", kind), ("error", (msg.take 4000).toString)]

def handle (base : Kernel.Environment) (memo : IO.Ref Memo) (line : String) : IO Json := do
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
    -- `lean` checks on threads with an 8 MiB stack too. The main thread has far more on Windows,
    -- where leaving a recursion that deep takes minutes.
    let task ← IO.asTask (check base memo path roots) .dedicated
    match ← IO.wait task with
    | .ok verdict => return respond id verdict
    | .error e => return respond id (.error (toString e))

def main (args : List String) : IO UInt32 := do
  if args.isEmpty then
    IO.eprintln "usage: kproof-replay <root module>…"; return 2
  unless (← IO.getEnv "LEAN_ABORT_ON_PANIC") == some "1" do
    IO.eprintln "LEAN_ABORT_ON_PANIC=1 is required"; return 2
  initSearchPath (← findSysroot)
  let imports := args.toArray.map fun m => { module := m.toName : Import }
  let env ← importModules imports {} (trustLevel := 0) (loadExts := false)
  let base := env.toKernelEnv
  -- The only state besides `base`, which never changes, that a request leaves behind.
  let memo ← IO.mkRef {}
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
    unless line.trimAscii.isEmpty do say (← handle base memo line)
  return 0
