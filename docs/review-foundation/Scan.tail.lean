unsafe def dep (e : Expr) : StateM (Std.HashMap USize Nat) Nat := do
  let k := ptrAddrUnsafe e
  if let some d := (← get)[k]? then return d
  let d ← match e with
    | .app f a => pure (max (← dep f) (← dep a) + 1)
    | .lam _ t b _ | .forallE _ t b _ => pure (max (← dep t) (← dep b) + 1)
    | .letE _ t v b _ => pure (max (max (← dep t) (← dep v)) (← dep b) + 1)
    | .mdata _ b | .proj _ _ b => pure ((← dep b) + 1)
    | _ => pure 1
  modify (·.insert k d)
  return d
def plain (env : Environment) (root : Name) : AxiomSet := Id.run do
  let mut seen : NameSet := {}
  let mut stack := #[root]
  let mut set : AxiomSet := 0
  while !stack.isEmpty do
    let n := stack.back!
    stack := stack.pop
    if seen.contains n then continue
    seen := seen.insert n
    let some c := env.find? n | return 64
    if c matches .axiomInfo _ then set := set ||| axiomBit n
    for m in c.getUsedConstantsAsSet do stack := stack.push m
    if let .inductInfo v := c then for m in v.ctors do stack := stack.push m
  return set
unsafe def scan : IO Unit := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{module := `Init}] {} (trustLevel := 0) (loadExts := false)
  let base := env.toKernelEnv
  let mut best := 0
  let mut who := Name.anonymous
  let mut n := 0
  let mut memo : Memo := {}
  let mut errs := 0
  let mut bad := 0
  let mut cmp := 0
  for (name, c) in env.constants.map₁.toList do
    n := n + 1
    let d := (dep c.type).run' {} |>.run
    let v := match c.value? (allowOpaque := true) with | some v => (dep v).run' {} |>.run | none => 0
    if max d v > best then best := max d v; who := name
    if c.isUnsafe || c.isPartial then continue
    match baseAxioms base memo name with
    | .error m => errs := errs + 1; if errs < 6 then IO.println s!"error {name}: {m}"
    | .ok (s, m) =>
      memo := m
      if n % 100 == 0 then
        cmp := cmp + 1
        let want := plain env name
        if want != s then
          bad := bad + 1
          if bad < 6 then IO.println s!"mismatch {name} {want} {s}"
  IO.println s!"constants {n}, deepest {best} ({who}), memo {memo.size}, errors {errs}, compared {cmp}, mismatches {bad}"
unsafe def main : IO Unit := scan