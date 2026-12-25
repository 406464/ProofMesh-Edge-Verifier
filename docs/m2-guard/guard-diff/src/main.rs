use guard_diff::guard_v2::{guard, GuardInput};
use pm_domain::ExecutionClass;
use pm_executor::{verification::{Module, Verifier}, Limits, TrustedBaseline, CANNED, CAPTURED};
use pmev_contract::pm_v1::FailureClass;
use std::{collections::{BTreeSet, BTreeMap}, path::Path, sync::atomic::AtomicBool, time::Duration};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, n: usize) -> usize { (self.next() >> 11) as usize % n }
    fn pick<'a, T: ?Sized>(&mut self, v: &[&'a T]) -> &'a T { v[self.below(v.len())] }
}
const LINES: &[&str] = &[
  "import Mathlib", "import Mathlib.Data.Nat.Basic", "import Evil", "import Lib.A", "import /- x -/ Mathlib", "import Mathlib /- open", "-/", "import Mathlib -- c",
  "section", "section ProofMeshHelpers", "end ProofMeshHelpers", "end", "namespace ProofMesh.Shared", "end ProofMesh.Shared", "namespace ProofMesh.Node_a1", "end ProofMesh.Node_a1", "namespace X", "end X",
  "theorem goal : 1 + 1 = 2 :=", "theorem goal : 1 + 1 = 2 := by", "theorem foo (n : Nat) : n = n :=", "theorem goal : 1 + 1 = 2", ":=", "  rfl", "  by", "  decide", "theorem foo (n : Nat) : n = n := fun _ => rfl",
  "private abbrev proofMeshFrozenType : Prop := (1 + 1 = 2)", "private abbrev proofMeshRootFrozenContract : Prop := True", "example : proofMeshFrozenType := @goal", "def h : Nat := 1", "local instance : Inhabited Nat := ⟨0⟩", "noncomputable local instance foo2 : Inhabited Nat := ⟨0⟩",
  "open Nat", "open scoped Nat", "open Nat in", "mutual", "private theorem q : True := trivial", "set_option maxHeartbeats 200000 in", "set_option maxHeartbeats 900000 in", "set_option", "maxRecDepth 100 in", "@[simp] theorem s : True := trivial", "@[local simp] theorem s : True := trivial",
  "notation \"x\" => 1", "macro \"x\" : term => `(1)", "#eval 1", "#check Nat", "axiom a : False", "sorry", "sorryAx", "a%b", "f x%", "native_decide", "-- comment", "/- block -/", "/-- doc -/", "/-", "/-!", "/--/", "/-/", "/-/- a -/", "x // -- y", "a <-- b", "a \\/- b", "\\/-- b", "", "", "", " ", "\t", "lemma goal : True := trivial", "def goal := 1", "theorem goal2 : True := trivial", "_root_.foo", "variable (n : Nat)", "elabX", "prefixes", "importx", "x import y", "\u{85}import Mathlib", "\x0c", "\u{200b}", "-/ theorem goal : 1 + 1 = 2 :=", "/- -/ theorem goal : 1 + 1 = 2 :=", "end -- c", "section /- x", "\u{2028}", "proofMeshExecutorExpectedType_0",
];
const GOOD: &[&str] = &[
  "import Mathlib\n\nsection\ntheorem foo (n : Nat) : n = n := by\n  rfl\nend\n",
  "import Mathlib\nsection\nnamespace ProofMesh.Shared\ndef a : Nat := 1\nend ProofMesh.Shared\nend\nsection\nnamespace ProofMesh.Node_a1\nprivate abbrev proofMeshFrozenType : Prop := (1 + 1 = 2)\nsection ProofMeshHelpers\ndef h : Nat := 1\nend ProofMeshHelpers\ntheorem goal : 1 + 1 = 2 :=\n  rfl\nexample : proofMeshFrozenType := @goal\nend ProofMesh.Node_a1\nend\n",
  "import Mathlib\nnamespace ProofMesh.Shared\nend ProofMesh.Shared\nsection\nprivate abbrev proofMeshRootFrozenContract : Prop := True\nend\nnamespace ProofMesh.Node_n1\ntheorem goal : 1 + 1 = 2 := by\n  decide\nend ProofMesh.Node_n1\nsection\ntheorem foo (n : Nat) : n = n :=\n  @ProofMesh.Node_n1.goal\nend\n",
  "theorem goal : 1 + 1 = 2 := by\n  /- a /- b -/ c -/ rfl\n",
];
const SIGS: &[&str] = &["theorem goal : 1 + 1 = 2", "theorem foo (n : Nat) : n = n", "theorem goal\r\n : 1 + 1 = 2", "theorem goal : 1 + 1 = 2", "theorem foo (n : Nat) : n = n", "theorem _x : True", "lemma goal : True", "theorem goal", "theorem goal := 1", "theorem goal : "];
const CHARS: &[&str] = &["/", "-", "\\", "<", "\n", "\r", " ", "\"", "%", "#", "import", ":", "=", ".", "\u{1c}", "\u{a0}", "é", "∀", "\u{0}", "'", "_", "sorry", "in", "\u{1f}", "\u{2003}"];
const DIAG: &[&str] = &["'goal' does not depend on any axioms", "'foo' does not depend on any axioms", "'ProofMesh.Node_a1.goal' does not depend on any axioms", "'ProofMesh.Node_n1.goal' depends on axioms: [propext]", "'foo' depends on axioms: [propext,", " Classical.choice,", " Quot.sound]", "'foo' depends on axioms:", "[propext, Quot.sound]", "'goal' depends on axioms: [sorryAx]", "'goal' depends on axioms: [propext, Classical.choice, Quot.sound]", "'goal' depends on axioms: [propext", ",", "propext", "]", "[", "[]", "", " ", "<stdin>:9:0: warning: x", "<stdin>:12:3: error: y", "<stdin>:3:3: info: y", "<stdin>:14:1: warning: declaration uses `sorry`", "warning: z", "lake: warning: q", "ProofMeshSelfcheckLean:4.36.0", "ProofMeshSelfcheckLean:4.35.0", "\"ProofMeshBenchmarkLeanStarted\" : String", "junk é", "'a b' does not depend on any axioms", "<stdin>:99999999999999999999:1: error: y", "<stdin>:+9:1: error: y"];

fn cut(s: &str) -> String { let s = s.trim(); let mut e = s.len().min(4096); while !s.is_char_boundary(e) { e -= 1; } s[..e].to_owned() }

fn main() {
    let n: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20000);
    let dir = std::env::temp_dir().join("guard-diff-ws");
    let dir = dir.as_path();
    let tc = "leanprover/lean4:v4.36.0";
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("lean-toolchain"), tc).unwrap();
    std::fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    let manifest = { use sha2::Digest; format!("{:x}", sha2::Sha256::digest(b"{}")) };
    let mut rng = Rng(std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(0x9E3779B97F4A7C15));
    let allowed: BTreeSet<String> = ["ResearchSupport.GRH", "Conjectures.A"].iter().map(|s| s.to_string()).collect();
    let mut stats: BTreeMap<String, u64> = BTreeMap::new();
    let mut bad = 0;
    for case in 0..n {
        let mut src = if rng.below(4) != 0 { rng.pick(GOOD).to_string() } else { String::new() };
        for _ in 0..rng.below(if src.is_empty() { 14 } else { 4 }) {
            let mut ls: Vec<String> = src.split_inclusive('\n').map(str::to_owned).collect();
            let at = rng.below(ls.len() + 1);
            match rng.below(6) { 0 if !ls.is_empty() => { ls.remove(at.min(ls.len() - 1)); }
                1 if ls.len() > 1 => { let b = rng.below(ls.len()); let a = at.min(ls.len() - 1); ls.swap(a, b); }
                2 => { let s: String = ls.concat(); let mut p = rng.below(s.len() + 1); while !s.is_char_boundary(p) { p -= 1; } let ins = rng.pick(CHARS); ls = vec![format!("{}{}{}", &s[..p], ins, &s[p..])]; }
                _ => ls.insert(at, format!("{}{}", rng.pick(LINES), if rng.below(9) == 0 { "\r\n" } else { "\n" })) }
            src = ls.concat();
        }
        if rng.below(12) == 0 { src = src.replace('\n', "\r\n"); }
        if rng.below(12) == 0 { src = src.trim_end().to_owned(); }
        let k = 1 + (rng.below(5) == 0) as usize;
        let mut sigs: Vec<String> = Vec::new();
        for s in SIGS[..2].iter() { if src.contains(s) && rng.below(8) != 0 { sigs.push(s.to_string()); } }
        while sigs.len() < k { sigs.push(rng.pick(SIGS).to_string()); }
        let template = rng.below(5) == 0;
        let target = if rng.below(9) == 0 { Some("Mathlib") } else { None };
        let mut diag = String::new();
        for _ in 0..rng.below(6) { diag.push_str(rng.pick(DIAG)); diag.push('\n'); }
        let input = GuardInput { source: &src, signatures: &sigs, allowed_imports: &allowed, target_module: target, allow_sorry: template };
        let new = guard(&input);
        if let Ok(g) = &new { if rng.below(3) != 0 { for t in &g.target_constants {
            diag.push_str(&match rng.below(5) { 0 => format!("'{t}' depends on axioms: [propext,\n Quot.sound]\n"), 1 => format!("'{t}' depends on axioms: [propext, evil]\n"), 2 => format!("'{t}' depends on axioms:\n  [propext,\n  Classical.choice]\n<stdin>:20:1: warning: w\n"), _ => format!("'{t}' does not depend on any axioms\n") });
        } if template { diag.push_str("\"ProofMeshBenchmarkLeanStarted\" : String\n"); } } }
        if rng.below(8) != 0 { diag.push_str("ProofMeshSelfcheckLean:4.36.0\n"); }
        CANNED.with(|c| *c.borrow_mut() = diag.clone().into_bytes());
        CAPTURED.with(|c| *c.borrow_mut() = None);
        let sr: Vec<&str> = sigs.iter().map(String::as_str).collect();
        let module = Module { source: &src, signatures: &sr, allowed_imports: &allowed, target_module: target };
        let v = Verifier { lean: Path::new("E:/lean"), lake: None, directory: dir, baseline: TrustedBaseline { lean_toolchain: tc, lake_manifest_sha256: &manifest, project_revision: "0123456789012345678901234567890123456789" }, memory_mb: 1024, threads: 1, limits: Limits { timeout: Duration::from_secs(60), output_bytes: 65536, address_space_bytes: u64::MAX }, workspace_lock: dir };
        let stop = AtomicBool::new(false);
        let (ok, class, text) = if template { let r = v.verify_template(&module, &stop); (r.elaborated, r.execution_class, r.diagnostic) } else { let r = v.verify(&module, &stop); (r.ok, r.execution_class, r.diagnostic) };
        let captured = CAPTURED.with(|c| c.borrow_mut().take()).map(|b| String::from_utf8(b).unwrap());
        let conv = |c: Option<ExecutionClass>| c.map(|c| match c { ExecutionClass::LeanDiag => FailureClass::ProofRejected, ExecutionClass::EnvFault => FailureClass::Environment, _ => panic!("class") });
        let old = (ok, captured.clone(), conv(class), cut(&text));
        let (hard, now) = match &new {
            Err(e) => (e.detail.starts_with("comment delimiters") || (src.contains("proofMeshExecutorExpectedType") && e.detail.starts_with("unsupported")), (false, None, Some(e.class), e.detail.clone())),
            Ok(g) => match g.audit_success(&diag, "4.36.0") { Ok(()) => (false, (true, Some(g.assembled.clone()), None, String::new())), Err(e) => (false, (false, Some(g.assembled.clone()), Some(e.class), e.detail)) },
        };
        let key = if old == now { format!("same ok={} compiled={}", old.0, old.1.is_some()) } else if hard { format!("hardened (old compiled={})", old.1.is_some()) } else { "MISMATCH".into() };
        if key == "MISMATCH" { bad += 1; if bad <= 4 { println!("--- case {case}\nsrc={src:?}\nsigs={sigs:?} diag={diag:?}\nold={old:?}\nnew={now:?}"); } }
        *stats.entry(key).or_default() += 1;
    }
    println!("{stats:#?}");
}

