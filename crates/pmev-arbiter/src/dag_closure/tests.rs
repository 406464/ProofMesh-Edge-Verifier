//! The samples come from `lake test` in `tools/kproof-export`, where `closureSeals` and
//! `closureProofs` hold their sources. `Big.Main` uses `Big.B`, which uses `Big.A`; all of them
//! use `Big.Defs` and declare a `Big.helper` and a `Big.Kind` of their own.
use super::*;
use crate::guard_v2::FrozenTarget;
use crate::statement_lock::tests::ask_kernels;
use crate::statement_lock::{Frozen, LockError, LockedProof};
use std::process::Command;
use std::time::Instant;

macro_rules! sample {
    ($name:literal) => {
        include_bytes!(concat!("samples/", $name, ".kproof.bin")) as &[u8]
    };
}

const DEFS: &[u8] = sample!("center_defs");
const SEAL_A: &[u8] = sample!("center_a");
const SEAL_B: &[u8] = sample!("center_b");
const STATEMENT: &[u8] = sample!("center_statement");
const A: &[u8] = sample!("a");
/// Proves something weaker than its seal says.
const A_OTHER_TYPE: &[u8] = sample!("a_other_type");
const A_SORRY: &[u8] = sample!("a_sorry");
const B: &[u8] = sample!("b");
const ROOT: &[u8] = sample!("root");

/// The assembled files of `Big.Defs`, `Big.A`, `Big.B` and `Big.Main`.
fn files(defs: &[u8], a: &[u8]) -> [Vec<u8>; 4] {
    [
        defs.to_vec(),
        assemble(a, &[defs]).unwrap(),
        assemble(B, &[defs, SEAL_A]).unwrap(),
        assemble(ROOT, &[defs, SEAL_A, SEAL_B]).unwrap(),
    ]
}

/// Not in dependency order, which `merge` must find by itself.
fn modules(files: &[Vec<u8>; 4]) -> Vec<ClosureModule<'_>> {
    let proof = |name, deps: &[&'static str], theorem, file| ClosureModule {
        name,
        deps: deps.to_vec(),
        kind: ModuleKind::Proof {
            theorems: vec![theorem],
        },
        kproof: file,
    };
    vec![
        proof("Big.Main", &["Big.B", "Big.A"], "Big.Main.goal", &files[3]),
        proof("Big.B", &["Big.A"], "Big.B.main", &files[2]),
        proof("Big.A", &["Big.Defs"], "Big.A.main", &files[1]),
        ClosureModule {
            name: "Big.Defs",
            deps: vec![],
            kind: ModuleKind::Definitions,
            kproof: &files[0],
        },
    ]
}

fn merged(defs: &[u8], a: &[u8]) -> Vec<u8> {
    merge(&modules(&files(defs, a)), "Big.Main").unwrap()
}

fn lock(merged: &[u8]) -> Result<LockedProof, LockError> {
    let target = FrozenTarget {
        constant: "Big.Main.goal".into(),
        expected_type: "proofMeshExecutorExpectedType_0".into(),
    };
    Frozen::from_kproofs(STATEMENT, &[DEFS], &[target])
        .unwrap()
        .lock(merged)
}

#[track_caller]
fn assert_refused(modules: &[ClosureModule<'_>], why: &str) {
    let error = merge(modules, "Big.Main").unwrap_err();
    assert!(matches!(error, ClosureError::Module { .. }), "{error}");
    assert!(error.to_string().contains(why), "{error}");
}

/// Renames a constructor in place.
fn other_definitions(file: &[u8]) -> Vec<u8> {
    let at = file.windows(5).position(|w| w == b"\x04leaf").unwrap();
    let mut out = file.to_vec();
    out[at + 4] = b'd';
    out
}

fn constant<'d>(dag: &'d KproofDag<'_>, name: &str) -> &'d Constant {
    let find = |c: &&Constant| dag.prints_as(c.name, name);
    dag.constants().iter().find(find).unwrap()
}

/// `Big.A.main` keeps its type and gets the proof of `Big.positive`.
fn forged_proof() -> Vec<u8> {
    let dag = KproofDag::parse(A).unwrap();
    let value = |name| match constant(&dag, name).kind {
        ConstantKind::Theorem { value, .. } => value,
        _ => panic!("{name} is no theorem"),
    };
    let main = constant(&dag, "Big.A.main");
    let entry = |value| {
        let mut out = vec![0];
        put_indices(&mut out, &[main.name, 0, main.ty, value]);
        out
    };
    let (old, new) = (entry(value("Big.A.main")), entry(value("Big.positive")));
    let at = A.windows(old.len()).rposition(|w| w == old).unwrap();
    [&A[..at], &new, &A[at + old.len()..]].concat()
}

#[test]
fn joins_modules_that_use_the_same_private_names() {
    let merged = merged(DEFS, A);
    let dag = KproofDag::parse(&merged).unwrap();
    let names: Vec<String> = dag
        .constants()
        .iter()
        .map(|c| dag.display(c.name))
        .collect();
    for name in [
        "Big.size",
        "Big.A.main",
        "Big.B.main",
        "Big.Main.goal",
        "Big.helper",
        "Big.Kind.rec",
        "pmevClosure.1.Big.helper",
        "pmevClosure.1.Big.Kind.rec_1",
        "pmevClosure.2.Big.helper",
        "pmevClosure.2.Big.Kind.rec",
    ] {
        assert!(names.iter().any(|n| n == name), "{name} in {names:?}");
    }
    assert!(dag.constants().iter().all(|c| !c.is_axiom()));
    assert_eq!(merged, self::merged(DEFS, A));
    lock(&merged).unwrap();
}

#[test]
fn refuses_a_seal_with_another_type_than_the_theorem() {
    let files = files(DEFS, A_OTHER_TYPE);
    assert_refused(&modules(&files), "was sealed with another type");
}

#[test]
fn refuses_other_definitions_under_the_same_name() {
    let mut files = files(DEFS, A);
    files[0] = other_definitions(DEFS);
    assert_refused(&modules(&files), "differs from the declaration");
}

#[test]
fn refuses_seals_that_no_module_proves() {
    let mut files = files(DEFS, A);
    let mut unproved = modules(&files);
    unproved[2].kind = ModuleKind::Proof { theorems: vec![] };
    assert_refused(&unproved, "no theorem of an upstream module");
    let mut absent = modules(&files);
    absent[2].kind = ModuleKind::Proof {
        theorems: vec!["Big.A.other"],
    };
    assert_refused(&absent, "Big.A.other is not proved here");
    // Without the seal there would be no type to compare.
    files[2] = assemble(B, &[DEFS]).unwrap();
    assert_refused(&modules(&files), "without a seal");
}

#[test]
fn refuses_incomplete_and_cyclic_graphs() {
    let files = files(DEFS, A);
    let good = modules(&files);
    let assert_graph = |modules: &[ClosureModule<'_>], root: &str, why: &str| {
        let error = merge(modules, root).unwrap_err();
        assert!(matches!(error, ClosureError::Graph(_)), "{error}");
        assert!(error.to_string().contains(why), "{error}");
    };
    assert_graph(&good[..2], "Big.Main", "needs Big.A, which is missing");
    assert_graph(&good[1..], "Big.Main", "the root Big.Main is missing");
    assert_graph(&good, "Big.Defs", "proves nothing");
    assert_graph(&good, "Big.B", "Big.Main is not upstream of Big.B");
    let mut twice = good.clone();
    twice.push(good[3].clone());
    assert_graph(&twice, "Big.Main", "given twice");
    let mut cycle = good.clone();
    cycle[2].deps.push("Big.B");
    assert_graph(&cycle, "Big.Main", "cycle");
    let mut upside_down = good.clone();
    upside_down[3].deps.push("Big.A");
    assert_graph(&upside_down, "Big.Main", "need proof");
}

#[test]
fn refuses_files_beyond_the_size_limit() {
    let half = vec![0; MAX_KPROOF_BYTES as usize / 2 + 1];
    let files = files(DEFS, A);
    let mut large = modules(&files);
    large[1].kproof = &half;
    large[2].kproof = &half;
    let error = merge(&large, "Big.Main").unwrap_err();
    assert!(matches!(error, ClosureError::TooLarge(_)), "{error}");
    let error = assemble(&half, &[&half]).unwrap_err();
    assert!(matches!(error, ClosureError::TooLarge(_)), "{error}");
}

#[test]
fn assembling_refuses_axioms_and_contradictions() {
    let error = assemble(SEAL_A, &[DEFS]).unwrap_err().to_string();
    assert!(error.contains("Big.A.main is an axiom"), "{error}");
    let error = assemble(A, &[DEFS, SEAL_A]).unwrap_err().to_string();
    assert!(error.contains("Big.A.main is declared twice"), "{error}");
    let error = assemble(A, &[DEFS, &other_definitions(DEFS)]).unwrap_err();
    assert!(error.to_string().contains("declared twice"), "{error}");
    assert!(assemble(&A[..A.len() - 1], &[DEFS]).is_err());
}

#[test]
fn a_seal_and_its_theorem_have_the_same_signature() {
    let signature = |file: &[u8]| {
        let dag = KproofDag::parse(file).unwrap();
        dag.digests().signature(constant(&dag, "Big.A.main"))
    };
    assert_eq!(signature(SEAL_A), signature(A));
    assert_ne!(signature(SEAL_A), signature(A_OTHER_TYPE));
}

/// What the module documentation promises: inputs that fit together but are wrong can be
/// merged, and the result is still refused.
#[test]
fn the_lock_refuses_wrong_modules_that_fit_together() {
    let refused = |file: &[u8]| matches!(lock(file), Err(LockError::Refused(_)));
    assert!(refused(&merged(DEFS, A_SORRY)));
    // Seals that are left over: the assembled root, not merged with anything.
    assert!(refused(&files(DEFS, A)[3]));
    assert!(refused(&other_definitions(&merged(DEFS, A))));
}

/// See `ask_kernels` for the variables it needs.
#[test]
#[ignore = "needs Lean 4.36.0, the pinned sieve and the replay tool"]
fn both_kernels_decide_on_a_closure() {
    let good = lock(&merged(DEFS, A)).unwrap();
    let forged = lock(&merged(DEFS, &forged_proof())).unwrap();
    for answer in ask_kernels(&[("good", &good), ("forged", &forged)]) {
        assert!(answer[0].contains("accepted"), "{answer:?}");
        assert!(!answer[1].contains("accepted"), "{answer:?}");
        assert!(answer[1].contains("Big.A.main"), "{answer:?}");
    }
}

/// D39 checks every module together with all modules above it. This compiles a chain of ten
/// modules and prints what that costs. It needs the variables of `ask_kernels`, and the export
/// program in PMEV_EXPORT.
#[test]
#[ignore = "needs Lean 4.36.0, the pinned sieve, the replay tool and the export program"]
fn a_chain_of_ten_modules() {
    const LENGTH: usize = 10;
    let variable = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("Big")).unwrap();
    // Compiles `source` to the module `olean` and exports it.
    let compile = |olean: &str, source: String| -> Vec<u8> {
        let input = dir.path().join("source.lean");
        std::fs::write(&input, source).unwrap();
        let lean = Command::new(format!("{}/bin/lean", variable("PMEV_TOOLCHAIN")))
            .args(["--stdin", "-DautoImplicit=false", "-o", olean])
            .current_dir(dir.path())
            .env("LEAN_PATH", dir.path())
            .stdin(std::fs::File::open(&input).unwrap())
            .status();
        assert!(lean.unwrap().success(), "{olean}");
        let export = Command::new(variable("PMEV_EXPORT"))
            .args(["_stdin", olean, "out.kproof"])
            .current_dir(dir.path())
            .env("LEAN_ABORT_ON_PANIC", "1")
            .output();
        assert!(export.unwrap().status.success(), "{olean}");
        std::fs::read(dir.path().join("out.kproof")).unwrap()
    };

    let defs = compile(
        "Big/Defs.olean",
        "inductive Big.Tree where\n  | leaf\n  | node (l r : Big.Tree)\n\
         def Big.size : Big.Tree → Nat\n  | .leaf => 1\n  | .node l r => Big.size l + Big.size r\n"
            .into(),
    );
    let names: Vec<_> = (0..LENGTH).map(|i| format!("Big.M{i}")).collect();
    let theorems: Vec<_> = names.iter().map(|name| format!("{name}.main")).collect();
    let (mut seals, mut statements, mut files) = (vec![], vec![], vec![]);
    for i in 0..LENGTH {
        let ty = format!("∀ t : Big.Tree, 0 < Big.size t + {i}");
        let (import, proof) = match i {
            0 => (String::new(), "positive t".to_owned()),
            _ => (
                format!("import Big.M{}\n", i - 1),
                format!("Nat.lt_succ_of_lt (M{}.main t)", i - 1),
            ),
        };
        let statement = format!(
            "import Big.Defs\n{import}\
             private abbrev proofMeshExecutorExpectedType_0 : Prop := {ty}\n"
        );
        let source = format!(
            "{statement}namespace Big\n\
             inductive Kind | one | two\n\
             theorem helper (k : Kind) : k = .one ∨ k = .two := by cases k <;> simp\n\
             theorem positive (t : Tree) : 0 < size t := by\n  induction t with\n  \
             | leaf => exact Nat.zero_lt_one\n  \
             | node l r hl hr => exact Nat.lt_of_lt_of_le hl (Nat.le_add_right _ _)\n\
             theorem M{i}.main : {ty} := fun t =>\n  \
             (helper .one).elim (fun _ => {proof}) (fun h => nomatch h)\n"
        );
        let own = compile("own.olean", source);
        let mut upstream: Vec<&[u8]> = vec![&defs];
        upstream.extend(seals.iter().map(|seal: &Vec<u8>| &seal[..]));
        files.push(assemble(&own, &upstream).unwrap());
        statements.push(compile("statement.olean", statement));
        let seal = format!("import Big.Defs\naxiom Big.M{i}.main : {ty}\n");
        seals.push(compile(&format!("Big/M{i}.olean"), seal));
    }

    let mut locked = Vec::new();
    for root in 0..LENGTH {
        let started = Instant::now();
        let mut modules = vec![ClosureModule {
            name: "Big.Defs",
            deps: vec![],
            kind: ModuleKind::Definitions,
            kproof: &defs,
        }];
        modules.extend((0..=root).map(|i| {
            ClosureModule {
                name: &names[i],
                deps: names[..i]
                    .last()
                    .map(|name| &name[..])
                    .into_iter()
                    .chain(["Big.Defs"])
                    .collect(),
                kind: ModuleKind::Proof {
                    theorems: vec![&theorems[i]],
                },
                kproof: &files[i],
            }
        }));
        let merged = merge(&modules, &names[root]).unwrap();
        let target = FrozenTarget {
            constant: theorems[root].clone(),
            expected_type: "proofMeshExecutorExpectedType_0".into(),
        };
        let frozen = Frozen::from_kproofs(&statements[root], &[&defs], &[target]).unwrap();
        let proof = frozen.lock(&merged).unwrap();
        let (own, all) = (files[root].len(), proof.kernel_bytes.len());
        println!(
            "{}: {own} bytes, closure {all} bytes, {:?}",
            names[root],
            started.elapsed()
        );
        locked.push(proof);
    }
    let requests: Vec<_> = names.iter().map(|name| &name[..]).zip(&locked).collect();
    for answers in ask_kernels(&requests) {
        assert!(
            answers.iter().all(|a| a.contains("accepted")),
            "{answers:?}"
        );
    }
}
