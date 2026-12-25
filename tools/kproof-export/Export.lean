import KProof

/-!
`kproof-export <module> <olean> <out>` writes the kernel declarations of one compiled module.

It reads the single `.olean` it is given and loads none of its imports. Unsafe and partial
constants are compiler output that the kernel service refuses, so they are left out. That only
shrinks the environment: the remaining declarations are still checked one by one, and one that
needed a missing constant would fail there. Such a reference is reported here already.
-/

open Lean

def exported (c : ConstantInfo) : Bool := !c.isUnsafe && !c.isPartial

/-- Every name a declaration mentions, including the ones outside its expressions. -/
def mentions (c : ConstantInfo) : NameSet :=
  let used := c.getUsedConstantsAsSet
  match c with
  | .inductInfo v => (v.all ++ v.ctors).foldl (·.insert ·) used
  | .ctorInfo v => used.insert v.induct
  | .recInfo v => v.rules.foldl (fun s r => r.rhs.getUsedConstants.foldl (·.insert ·) (s.insert r.ctor)) used
  | _ => used

unsafe def main (args : List String) : IO UInt32 := do
  let [modName, olean, out] := args
    | IO.eprintln "usage: kproof-export <module> <olean> <out>"; return 2
  let (data, _) ← readModuleData olean
  if data.isModule then
    IO.eprintln "files using the module system are split over several .olean files and are not supported"
    return 1
  let mut omitted : NameSet := {}
  for c in data.constants do
    unless exported c do omitted := omitted.insert c.name
  let kept := data.constants.filter exported
  for c in kept do
    for n in mentions c do
      if omitted.contains n then
        IO.eprintln s!"{c.name} depends on the unsafe or partial constant {n}"
        return 1
  match KProof.encodeModule modName.toName #[] kept with
  | .error msg => IO.eprintln s!"export failed: {msg}"; return 1
  | .ok bytes =>
    IO.FS.writeBinFile out bytes
    IO.println s!"constants={kept.size} omitted={data.constants.size - kept.size} bytes={bytes.size}"
    return 0
