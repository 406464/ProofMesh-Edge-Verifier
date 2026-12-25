/-
The `KPRF\x01` codec, taken from the `KProof` namespace of `lean/CheckLemma.lean` in
https://github.com/OurGoldbachProofs/goldbach-proofs, licensed under Apache-2.0
(see LICENSE-APACHE in this directory).

Changes: the literal limit is lowered to the one the kernel service enforces, the decoder
refuses bound variable indices and definition heights that Lean cannot represent, it
reports how deeply the entries nest, long literals are read in chunks, and the surrounding checker was left out.
-/
import Lean

open Lean

namespace KProof

def magic : ByteArray := "KPRF".toUTF8.push 1

def maxNames : Nat := 2000000
def maxLevels : Nat := 500000
def maxExprs : Nat := 50000000
def maxConstants : Nat := 200000
def maxListLen : Nat := 100000
def maxStrBytes : Nat := 4194304
/-- The kernel service stops at 65536 bytes, so nothing longer may be written or read here. -/
def maxBigNatBytes : Nat := 65536
/-- `Expr` packs the loose bound variable range into 20 bits and panics beyond that. -/
def maxBVar : Nat := 1048574

partial def putVarNat (b : ByteArray) (n : Nat) : ByteArray :=
  if n < 128 then
    b.push n.toUInt8
  else
    putVarNat (b.push ((n % 128).toUInt8 ||| 0x80)) (n / 128)

def putByte (b : ByteArray) (x : UInt8) : ByteArray := b.push x

def putBool (b : ByteArray) (v : Bool) : ByteArray := b.push (if v then 1 else 0)

def putBytes (b : ByteArray) (bs : ByteArray) : ByteArray :=
  (putVarNat b bs.size) ++ bs

def putStr (b : ByteArray) (s : String) : ByteArray :=
  putBytes b s.toUTF8

def putNatList (b : ByteArray) (xs : List Nat) : ByteArray := Id.run do
  let mut out := putVarNat b xs.length
  for x in xs do
    out := putVarNat out x
  return out

partial def stripTopMData : Expr → Expr
  | .mdata _ e => stripTopMData e
  | e => e

structure ExportState where
  nameMap : Std.HashMap Name Nat := ({} : Std.HashMap Name Nat).insert .anonymous 0
  nameBuf : ByteArray := ByteArray.emptyWithCapacity 4096
  nameCount : Nat := 1
  levelMap : Std.HashMap Level Nat := ({} : Std.HashMap Level Nat).insert .zero 0
  levelBuf : ByteArray := ByteArray.emptyWithCapacity 512
  levelCount : Nat := 1
  exprPtrs : Std.HashMap USize (Expr × Nat) := {}
  exprBuf : ByteArray := ByteArray.emptyWithCapacity 65536
  exprCount : Nat := 0

partial def internName (n : Name) : StateM ExportState Nat := do
  if let some idx := (← get).nameMap[n]? then
    return idx
  match n with
  | .anonymous => return 0
  | .str p s =>
    let pidx ← internName p
    modifyGet fun st =>
      let idx := st.nameCount
      let buf := putStr (putVarNat (putByte st.nameBuf 1) pidx) s
      (idx, { st with nameMap := st.nameMap.insert n idx, nameBuf := buf, nameCount := idx + 1 })
  | .num p k =>
    let pidx ← internName p
    modifyGet fun st =>
      let idx := st.nameCount
      let buf := putVarNat (putVarNat (putByte st.nameBuf 2) pidx) k
      (idx, { st with nameMap := st.nameMap.insert n idx, nameBuf := buf, nameCount := idx + 1 })

partial def internLevel (u : Level) : StateM ExportState (Except String Nat) := do
  if let some idx := (← get).levelMap[u]? then
    return .ok idx
  match u with
  | .zero => return .ok 0
  | .succ v =>
    let .ok vidx ← internLevel v | return .error "level contains metavariable"
    modifyGet fun st =>
      let idx := st.levelCount
      let buf := putVarNat (putByte st.levelBuf 1) vidx
      (.ok idx, { st with levelMap := st.levelMap.insert u idx, levelBuf := buf, levelCount := idx + 1 })
  | .max v w =>
    let .ok vidx ← internLevel v | return .error "level contains metavariable"
    let .ok widx ← internLevel w | return .error "level contains metavariable"
    modifyGet fun st =>
      let idx := st.levelCount
      let buf := putVarNat (putVarNat (putByte st.levelBuf 2) vidx) widx
      (.ok idx, { st with levelMap := st.levelMap.insert u idx, levelBuf := buf, levelCount := idx + 1 })
  | .imax v w =>
    let .ok vidx ← internLevel v | return .error "level contains metavariable"
    let .ok widx ← internLevel w | return .error "level contains metavariable"
    modifyGet fun st =>
      let idx := st.levelCount
      let buf := putVarNat (putVarNat (putByte st.levelBuf 3) vidx) widx
      (.ok idx, { st with levelMap := st.levelMap.insert u idx, levelBuf := buf, levelCount := idx + 1 })
  | .param nm =>
    let nidx ← internName nm
    modifyGet fun st =>
      let idx := st.levelCount
      let buf := putVarNat (putByte st.levelBuf 4) nidx
      (.ok idx, { st with levelMap := st.levelMap.insert u idx, levelBuf := buf, levelCount := idx + 1 })
  | .mvar _ => return .error "level contains metavariable"

def encodeBinderInfo : BinderInfo → UInt8
  | .default => 0
  | .implicit => 1
  | .strictImplicit => 2
  | .instImplicit => 3

/-- Iterative post-order DAG interning: O(1) C stack depth regardless of expression depth. -/
unsafe def internExpr (root : Expr) : StateM ExportState (Except String Nat) := do
  let rootClean := stripTopMData root
  if let some (_, idx) := (← get).exprPtrs[ptrAddrUnsafe rootClean]? then
    return .ok idx
  let mut stack : Array (Expr × Bool) := #[(rootClean, false)]
  while stack.size > 0 do
    let (e, ready) := stack.back!
    stack := stack.pop
    let addr := ptrAddrUnsafe e
    if (← get).exprPtrs.contains addr then
      continue
    if !ready then
      stack := stack.push (e, true)
      match e with
      | .app f a =>
        stack := stack.push (stripTopMData a, false)
        stack := stack.push (stripTopMData f, false)
      | .lam _ t b _ | .forallE _ t b _ =>
        stack := stack.push (stripTopMData b, false)
        stack := stack.push (stripTopMData t, false)
      | .letE _ t v b _ =>
        stack := stack.push (stripTopMData b, false)
        stack := stack.push (stripTopMData v, false)
        stack := stack.push (stripTopMData t, false)
      | .proj _ _ s =>
        stack := stack.push (stripTopMData s, false)
      | .bvar _ | .sort _ | .const _ _ | .lit _ => pure ()
      | .fvar _ | .mvar _ | .mdata _ _ =>
        return .error "expression contains free or meta variables"
    else
      let lookupChild (child : Expr) : StateM ExportState Nat := do
        let c := stripTopMData child
        return ((← get).exprPtrs[ptrAddrUnsafe c]!).2
      -- Take ownership so appending this node can reuse the accumulated bytes.
      let mut nodeBuf ← modifyGet fun st => (st.exprBuf, { st with exprBuf := ByteArray.empty })
      match e with
      | .bvar k =>
        nodeBuf := putVarNat (putByte nodeBuf 0) k
      | .sort u =>
        let .ok uidx ← internLevel u | return .error "sort level contains metavariable"
        nodeBuf := putVarNat (putByte nodeBuf 1) uidx
      | .const nm us =>
        let nidx ← internName nm
        let mut lidxs : List Nat := []
        for u in us do
          let .ok uidx ← internLevel u | return .error "const level contains metavariable"
          lidxs := uidx :: lidxs
        nodeBuf := putNatList (putVarNat (putByte nodeBuf 2) nidx) lidxs.reverse
      | .app f a =>
        let fidx ← lookupChild f
        let aidx ← lookupChild a
        nodeBuf := putVarNat (putVarNat (putByte nodeBuf 3) fidx) aidx
      | .lam nm t b bi =>
        let nidx ← internName nm
        let tidx ← lookupChild t
        let bidx ← lookupChild b
        nodeBuf := putByte (putVarNat (putVarNat (putVarNat (putByte nodeBuf 4) nidx) tidx) bidx) (encodeBinderInfo bi)
      | .forallE nm t b bi =>
        let nidx ← internName nm
        let tidx ← lookupChild t
        let bidx ← lookupChild b
        nodeBuf := putByte (putVarNat (putVarNat (putVarNat (putByte nodeBuf 5) nidx) tidx) bidx) (encodeBinderInfo bi)
      | .letE nm t v b nd =>
        let nidx ← internName nm
        let tidx ← lookupChild t
        let vidx ← lookupChild v
        let bidx ← lookupChild b
        nodeBuf := putBool (putVarNat (putVarNat (putVarNat (putVarNat (putByte nodeBuf 6) nidx) tidx) vidx) bidx) nd
      | .lit (.natVal k) =>
        let start := nodeBuf.size + 1
        nodeBuf := putVarNat (putByte nodeBuf 7) k
        if nodeBuf.size - start > maxBigNatBytes then
          return .error s!"nat literal exceeds kproof varint limit ({maxBigNatBytes} bytes)"
      | .lit (.strVal s) =>
        if s.utf8ByteSize > maxStrBytes then
          return .error s!"string literal exceeds kproof byte limit ({maxStrBytes} bytes)"
        nodeBuf := putStr (putByte nodeBuf 8) s
      | .proj tn idx s =>
        let tnidx ← internName tn
        let sidx ← lookupChild s
        nodeBuf := putVarNat (putVarNat (putVarNat (putByte nodeBuf 9) tnidx) idx) sidx
      | .fvar _ | .mvar _ | .mdata _ _ =>
        return .error "unexpected open expression"
      modify fun st =>
        let idx := st.exprCount
        { st with exprPtrs := st.exprPtrs.insert addr (e, idx), exprBuf := nodeBuf, exprCount := idx + 1 }
  let some (_, finalIdx) := (← get).exprPtrs[ptrAddrUnsafe rootClean]?
    | return .error "internal DAG export miss"
  return .ok finalIdx

def internNameList (ns : List Name) : StateM ExportState (List Nat) :=
  ns.mapM internName

unsafe def encodeConstant (c : ConstantInfo) : StateM ExportState (Except String ByteArray) := do
  let nidx ← internName c.name
  let lps ← internNameList c.levelParams
  let .ok tidx ← internExpr c.type | return .error s!"failed to export type of {c.name}"
  let putHeader (tag : UInt8) : ByteArray :=
    putVarNat (putNatList (putVarNat (ByteArray.emptyWithCapacity 64 |>.push tag) nidx) lps) tidx
  match c with
  | .thmInfo v =>
    let .ok vidx ← internExpr v.value | return .error s!"failed to export proof of {c.name}"
    let all ← internNameList v.all
    return .ok (putNatList (putVarNat (putHeader 0) vidx) all)
  | .defnInfo v =>
    let .ok vidx ← internExpr v.value | return .error s!"failed to export value of {c.name}"
    let all ← internNameList v.all
    let (htag, hval) : UInt8 × Nat := match v.hints with
      | .opaque => (0, 0) | .abbrev => (1, 0) | .regular h => (2, h.toNat)
    let stag : UInt8 := match v.safety with
      | .unsafe => 0 | .safe => 1 | .partial => 2
    return .ok (putNatList (putByte (putVarNat (putByte (putVarNat (putHeader 1) vidx) htag) hval) stag) all)
  | .opaqueInfo v =>
    let .ok vidx ← internExpr v.value | return .error s!"failed to export opaque value of {c.name}"
    let all ← internNameList v.all
    return .ok (putNatList (putBool (putVarNat (putHeader 2) vidx) v.isUnsafe) all)
  | .axiomInfo v =>
    return .ok (putBool (putHeader 3) v.isUnsafe)
  | .inductInfo v =>
    let all ← internNameList v.all
    let ctors ← internNameList v.ctors
    let mut b := putHeader 4
    b := putVarNat (putVarNat b v.numParams) v.numIndices
    b := putNatList (putNatList b all) ctors
    b := putBool (putBool (putBool (putVarNat b v.numNested) v.isRec) v.isUnsafe) v.isReflexive
    return .ok b
  | .ctorInfo v =>
    let indIdx ← internName v.induct
    let mut b := putHeader 5
    b := putBool (putVarNat (putVarNat (putVarNat (putVarNat b indIdx) v.cidx) v.numParams) v.numFields) v.isUnsafe
    return .ok b
  | .recInfo v =>
    let all ← internNameList v.all
    let mut b := putNatList (putHeader 6) all
    b := putVarNat (putVarNat (putVarNat (putVarNat b v.numParams) v.numIndices) v.numMotives) v.numMinors
    b := putVarNat b v.rules.length
    for r in v.rules do
      let cidx ← internName r.ctor
      let .ok ridx ← internExpr r.rhs | return .error s!"failed to export recursor rhs of {c.name}"
      b := putVarNat (putVarNat (putVarNat b cidx) r.nfields) ridx
    b := putBool (putBool b v.k) v.isUnsafe
    return .ok b
  | .quotInfo _ =>
    return .error s!"quotient primitive {c.name} cannot be declared in a user module"

unsafe def encodeModule (mod : Name) (extras : Array Name) (constants : Array ConstantInfo) :
    Except String ByteArray := Id.run do
  let runExport : StateM ExportState (Except String (Nat × List Nat × ByteArray)) := do
    let midx ← internName mod
    let eidxs ← internNameList extras.toList
    let mut cbuf := putVarNat (ByteArray.emptyWithCapacity 4096) constants.size
    for c in constants do
      match ← encodeConstant c with
      | .error msg => return .error msg
      | .ok encoded => cbuf := cbuf ++ encoded
    return .ok (midx, eidxs, cbuf)
  let (res, st) := runExport.run {}
  match res with
  | .error msg => return .error msg
  | .ok (midx, eidxs, cbuf) =>
    let mut out := magic
    out := (putVarNat out st.nameCount) ++ st.nameBuf
    out := (putVarNat out st.levelCount) ++ st.levelBuf
    out := (putVarNat out st.exprCount) ++ st.exprBuf
    out := putNatList (putVarNat out midx) eidxs
    out := out ++ cbuf
    return .ok out

structure DecodedModule where
  module : Name
  extras : Array Name
  constants : Array ConstantInfo
  /-- Nesting of the deepest name, level or expression. -/
  depth : Nat

abbrev DecodeM := StateT Nat (Except String)

def readByte (bs : ByteArray) : DecodeM UInt8 := do
  let pos ← get
  if h : pos < bs.size then
    set (pos + 1)
    return bs[pos]
  else
    throw "unexpected end of kproof stream"

def readBool (bs : ByteArray) : DecodeM Bool := do
  match ← readByte bs with
  | 0 => return false
  | 1 => return true
  | _ => throw "invalid boolean byte in kproof"

def readVarNatBounded (bs : ByteArray) (maxBytes : Nat) : DecodeM Nat := do
  let mut acc : Nat := 0
  let mut shift : Nat := 0
  for _ in [0:maxBytes] do
    let byte ← readByte bs
    acc := acc + ((byte &&& 0x7f).toNat <<< shift)
    if (byte &&& 0x80) == 0 then
      return acc
    shift := shift + 7
  throw "varint exceeds byte limit in kproof"

def readCount (bs : ByteArray) (limit : Nat) : DecodeM Nat := do
  let n ← readVarNatBounded bs 10
  if n > limit then
    throw s!"kproof count {n} exceeds limit {limit}"
  return n

/-- Reads eight groups at a time and joins neighbours, so long literals take no quadratic time. -/
def readBigNat (bs : ByteArray) : DecodeM Nat := do
  let mut parts : Array Nat := #[]
  let mut part : UInt64 := 0
  let mut groups : UInt64 := 0
  let mut more := true
  for _ in [0:maxBigNatBytes] do
    let byte ← readByte bs
    part := part ||| ((byte &&& 0x7f).toUInt64 <<< (7 * groups))
    groups := groups + 1
    more := (byte &&& 0x80) != 0
    if groups == 8 || !more then
      parts := parts.push part.toNat
      part := 0
      groups := 0
    if !more then break
  if more then throw "literal exceeds byte limit in kproof"
  let mut width := 56
  while parts.size > 1 do
    let mut joined : Array Nat := Array.mkEmpty (parts.size / 2 + 1)
    for i in [0:(parts.size + 1) / 2] do
      joined := joined.push (parts[2 * i]! + (parts.getD (2 * i + 1) 0 <<< width))
    parts := joined
    width := 2 * width
  return parts.getD 0 0

def readStr (bs : ByteArray) : DecodeM String := do
  let len ← readCount bs maxStrBytes
  let pos ← get
  if pos + len > bs.size then
    throw "truncated string in kproof"
  set (pos + len)
  match String.fromUTF8? (bs.extract pos (pos + len)) with
  | some s => return s
  | none => throw "invalid UTF-8 string in kproof"

def getAt (arr : Array α) (idx : Nat) (label : String) : DecodeM α := do
  if h : idx < arr.size then
    return arr[idx]
  else
    throw s!"out-of-bounds {label} index {idx} (size {arr.size})"

def readIndexedList (bs : ByteArray) (arr : Array α) (label : String) : DecodeM (List α) := do
  let len ← readCount bs maxListLen
  let mut out : Array α := Array.mkEmpty len
  for _ in [0:len] do
    let idx ← readVarNatBounded bs 10
    out := out.push (← getAt arr idx label)
  return out.toList

/-- Total, non-recursive, memory-safe decoder for `KProof` binary DAGs. -/
def decodeModule (bs : ByteArray) : Except String DecodedModule := do
  if bs.size < magic.size || bs.extract 0 magic.size != magic then
    throw "invalid kproof header magic"
  let action : DecodeM DecodedModule := do
    let nNames ← readCount bs maxNames
    if nNames < 1 then throw "kproof name table must include anonymous root"
    let mut names : Array Name := Array.mkEmpty nNames
    names := names.push .anonymous
    let mut nameDepths : Array Nat := #[0]
    let mut deepest := 0
    for _ in [1:nNames] do
      let tag ← readByte bs
      let pidx ← readVarNatBounded bs 10
      let parent ← getAt names pidx "name parent"
      nameDepths := nameDepths.push (nameDepths[pidx]! + 1)
      deepest := max deepest nameDepths.back!
      match tag with
      | 1 => names := names.push (.str parent (← readStr bs))
      | 2 => names := names.push (.num parent (← readBigNat bs))
      | _ => throw s!"invalid name tag {tag}"

    let nLevels ← readCount bs maxLevels
    if nLevels < 1 then throw "kproof level table must include zero root"
    let mut levels : Array Level := Array.mkEmpty nLevels
    levels := levels.push .zero
    let mut levelDepths : Array Nat := #[0]
    for _ in [1:nLevels] do
      let tag ← readByte bs
      let mut below := 0
      match tag with
      | 1 =>
        let i ← readVarNatBounded bs 10
        let u ← getAt levels i "level"
        below := max below levelDepths[i]!
        levels := levels.push (.succ u)
      | 2 =>
        let i ← readVarNatBounded bs 10
        let u ← getAt levels i "level"
        below := max below levelDepths[i]!
        let i ← readVarNatBounded bs 10
        let v ← getAt levels i "level"
        below := max below levelDepths[i]!
        levels := levels.push (.max u v)
      | 3 =>
        let i ← readVarNatBounded bs 10
        let u ← getAt levels i "level"
        below := max below levelDepths[i]!
        let i ← readVarNatBounded bs 10
        let v ← getAt levels i "level"
        below := max below levelDepths[i]!
        levels := levels.push (.imax u v)
      | 4 =>
        let nm ← getAt names (← readVarNatBounded bs 10) "level param name"
        levels := levels.push (.param nm)
      | _ => throw s!"invalid level tag {tag}"
      levelDepths := levelDepths.push (below + 1)
      deepest := max deepest (below + 1)

    let decodeBI (b : UInt8) : DecodeM BinderInfo :=
      match b with
      | 0 => return .default
      | 1 => return .implicit
      | 2 => return .strictImplicit
      | 3 => return .instImplicit
      | _ => throw s!"invalid binder info {b}"

    let nExprs ← readCount bs maxExprs
    let mut exprs : Array Expr := Array.mkEmpty nExprs
    let mut depths : Array Nat := Array.mkEmpty nExprs
    for _ in [0:nExprs] do
      let tag ← readByte bs
      let mut below := 0
      match tag with
      | 0 =>
        let idx ← readVarNatBounded bs 10
        if idx > maxBVar then throw s!"bound variable index {idx} is too large"
        exprs := exprs.push (.bvar idx)
      | 1 => exprs := exprs.push (.sort (← getAt levels (← readVarNatBounded bs 10) "sort level"))
      | 2 =>
        let nm ← getAt names (← readVarNatBounded bs 10) "const name"
        let us ← readIndexedList bs levels "const level"
        exprs := exprs.push (.const nm us)
      | 3 =>
        let i ← readVarNatBounded bs 10
        let f ← getAt exprs i "app fn"
        below := max below depths[i]!
        let i ← readVarNatBounded bs 10
        let a ← getAt exprs i "app arg"
        below := max below depths[i]!
        exprs := exprs.push (.app f a)
      | 4 =>
        let nm ← getAt names (← readVarNatBounded bs 10) "lam binder"
        let i ← readVarNatBounded bs 10
        let ty ← getAt exprs i "lam type"
        below := max below depths[i]!
        let i ← readVarNatBounded bs 10
        let bd ← getAt exprs i "lam body"
        below := max below depths[i]!
        let bi ← decodeBI (← readByte bs)
        exprs := exprs.push (.lam nm ty bd bi)
      | 5 =>
        let nm ← getAt names (← readVarNatBounded bs 10) "forall binder"
        let i ← readVarNatBounded bs 10
        let ty ← getAt exprs i "forall type"
        below := max below depths[i]!
        let i ← readVarNatBounded bs 10
        let bd ← getAt exprs i "forall body"
        below := max below depths[i]!
        let bi ← decodeBI (← readByte bs)
        exprs := exprs.push (.forallE nm ty bd bi)
      | 6 =>
        let nm ← getAt names (← readVarNatBounded bs 10) "let binder"
        let i ← readVarNatBounded bs 10
        let ty ← getAt exprs i "let type"
        below := max below depths[i]!
        let i ← readVarNatBounded bs 10
        let vl ← getAt exprs i "let val"
        below := max below depths[i]!
        let i ← readVarNatBounded bs 10
        let bd ← getAt exprs i "let body"
        below := max below depths[i]!
        let nd ← readBool bs
        exprs := exprs.push (.letE nm ty vl bd nd)
      | 7 => exprs := exprs.push (.lit (.natVal (← readBigNat bs)))
      | 8 => exprs := exprs.push (.lit (.strVal (← readStr bs)))
      | 9 =>
        let tn ← getAt names (← readVarNatBounded bs 10) "proj type"
        let idx ← readVarNatBounded bs 10
        let i ← readVarNatBounded bs 10
        let st ← getAt exprs i "proj struct"
        below := max below depths[i]!
        exprs := exprs.push (.proj tn idx st)
      | _ => throw s!"invalid expr tag {tag}"
      depths := depths.push (below + 1)
      deepest := max deepest (below + 1)

    let mod ← getAt names (← readVarNatBounded bs 10) "module name"
    let extrasList ← readIndexedList bs names "module extra"
    let nConsts ← readCount bs maxConstants
    let mut consts : Array ConstantInfo := Array.mkEmpty nConsts
    for _ in [0:nConsts] do
      let ctag ← readByte bs
      let cName ← getAt names (← readVarNatBounded bs 10) "decl name"
      let lps ← readIndexedList bs names "level param"
      let cType ← getAt exprs (← readVarNatBounded bs 10) "decl type"
      let base : ConstantVal := { name := cName, levelParams := lps, type := cType }
      match ctag with
      | 0 =>
        let val ← getAt exprs (← readVarNatBounded bs 10) "thm value"
        let all ← readIndexedList bs names "thm all"
        consts := consts.push (.thmInfo { toConstantVal := base, value := val, all })
      | 1 =>
        let val ← getAt exprs (← readVarNatBounded bs 10) "defn value"
        let htag ← readByte bs
        let hval ← readVarNatBounded bs 10
        let hints : ReducibilityHints ← match htag with
          | 0 => pure .opaque
          | 1 => pure .abbrev
          | 2 =>
            if hval ≥ UInt32.size then throw s!"definition height {hval} is too large"
            pure (.regular hval.toUInt32)
          | _ => throw s!"invalid reducibility hint {htag}"
        let safety : DefinitionSafety ← match ← readByte bs with
          | 0 => pure .unsafe
          | 1 => pure .safe
          | 2 => pure .partial
          | s => throw s!"invalid definition safety {s}"
        let all ← readIndexedList bs names "defn all"
        consts := consts.push (.defnInfo { toConstantVal := base, value := val, hints, safety, all })
      | 2 =>
        let val ← getAt exprs (← readVarNatBounded bs 10) "opaque value"
        let isUnsafe ← readBool bs
        let all ← readIndexedList bs names "opaque all"
        consts := consts.push (.opaqueInfo { toConstantVal := base, value := val, isUnsafe, all })
      | 3 =>
        let isUnsafe ← readBool bs
        consts := consts.push (.axiomInfo { toConstantVal := base, isUnsafe })
      | 4 =>
        let numParams ← readVarNatBounded bs 10
        let numIndices ← readVarNatBounded bs 10
        let all ← readIndexedList bs names "induct all"
        let ctors ← readIndexedList bs names "induct ctors"
        let numNested ← readVarNatBounded bs 10
        let isRec ← readBool bs
        let isUnsafe ← readBool bs
        let isReflexive ← readBool bs
        consts := consts.push (.inductInfo {
          toConstantVal := base, numParams, numIndices, all, ctors, numNested, isRec, isUnsafe, isReflexive
        })
      | 5 =>
        let induct ← getAt names (← readVarNatBounded bs 10) "ctor induct"
        let cidx ← readVarNatBounded bs 10
        let numParams ← readVarNatBounded bs 10
        let numFields ← readVarNatBounded bs 10
        let isUnsafe ← readBool bs
        consts := consts.push (.ctorInfo { toConstantVal := base, induct, cidx, numParams, numFields, isUnsafe })
      | 6 =>
        let all ← readIndexedList bs names "rec all"
        let numParams ← readVarNatBounded bs 10
        let numIndices ← readVarNatBounded bs 10
        let numMotives ← readVarNatBounded bs 10
        let numMinors ← readVarNatBounded bs 10
        let nRules ← readCount bs maxListLen
        let mut rules : Array RecursorRule := Array.mkEmpty nRules
        for _ in [0:nRules] do
          let ctor ← getAt names (← readVarNatBounded bs 10) "rec rule ctor"
          let nfields ← readVarNatBounded bs 10
          let rhs ← getAt exprs (← readVarNatBounded bs 10) "rec rule rhs"
          rules := rules.push { ctor, nfields, rhs }
        let k ← readBool bs
        let isUnsafe ← readBool bs
        consts := consts.push (.recInfo {
          toConstantVal := base, all, numParams, numIndices, numMotives, numMinors, rules := rules.toList, k, isUnsafe
        })
      | _ => throw s!"invalid constant tag {ctag}"

    let endPos ← get
    if endPos != bs.size then
      throw s!"trailing bytes in kproof ({bs.size - endPos} extra bytes)"
    return { module := mod, extras := extrasList.toArray, constants := consts, depth := deepest }
  (action.run magic.size).map Prod.fst

end KProof
