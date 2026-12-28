//! The samples come from `lake test` in `tools/kproof-export`, where `lockSamples` holds their
//! sources. `CENTER` is the frozen prefix alone, the others add a submission to it.
use super::*;
use std::io::Write;
use std::process::{Command, Stdio};

macro_rules! sample {
    ($name:literal) => {
        include_bytes!(concat!("samples/", $name, ".kproof.bin")) as &[u8]
    };
}

const CENTER: &[u8] = sample!("center");
/// Has an inductive type and a well-founded recursion of its own.
const GOOD: &[u8] = sample!("good");
/// The right name, but `goal` proves something weaker.
const OTHER_TYPE: &[u8] = sample!("other_type");

fn targets() -> Vec<FrozenTarget> {
    ["goal", "goal2"]
        .iter()
        .enumerate()
        .map(|(index, name)| FrozenTarget {
            constant: format!("ProofMesh.Node_a.{name}"),
            expected_type: format!("proofMeshExecutorExpectedType_{index}"),
        })
        .collect()
}

fn frozen() -> Frozen {
    Frozen::from_kproof(CENTER, &targets()).unwrap()
}

#[track_caller]
fn assert_refused(edge: &[u8], why: &str) {
    match frozen().lock(edge) {
        Err(LockError::Refused(text)) => assert!(text.contains(why), "{text}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn named_statement_never_falls_back_to_a_matching_stdin_abbreviation() {
    for name in ["Big.A", "Big.B", "Big..A", ""] {
        assert!(matches!(
            Frozen::from_module_kproofs(CENTER, &[], &targets(), name),
            Err(LockError::Unconfirmed(_))
        ));
    }
    assert!(frozen().lock(GOOD).is_ok());
}

#[test]
fn adds_a_witness_for_every_target() {
    let locked = frozen().lock(GOOD).unwrap();
    assert_eq!(
        locked.roots,
        [
            "ProofMesh.Node_a.goal",
            "ProofMesh.Node_a.goal2",
            "proofMeshWitness.w0",
            "proofMeshWitness.w1"
        ]
    );
    assert_eq!(locked.source_sha256[..], Sha256::digest(GOOD)[..]);
    assert_eq!(
        locked.kernel_sha256[..],
        Sha256::digest(&locked.kernel_bytes)[..]
    );
    let mut foreign = locked.foreign_inductives.clone();
    foreign.sort();
    let own = ["", ".a", ".b", ".rec"].map(|part| format!("ProofMesh.Node_a.Own{part}"));
    assert_eq!(foreign, own);

    let before = KproofDag::parse(GOOD).unwrap();
    let after = KproofDag::parse(&locked.kernel_bytes).unwrap();
    assert_eq!(after.constants().len(), before.constants().len() + 2);
    assert_eq!(frozen().lock(GOOD).unwrap(), locked);
}

#[test]
fn refuses_a_changed_definition_behind_an_unchanged_statement() {
    assert_refused(sample!("other_definition"), "ProofMesh.Shared.Good differs");
}

#[test]
fn refuses_sorry_and_axioms() {
    assert_refused(sample!("sorry"), "sorry");
    assert_refused(sample!("axiom"), "ProofMesh.Node_a.cheat is an axiom");
    assert_refused(
        sample!("goal_is_axiom"),
        "ProofMesh.Node_a.goal is an axiom",
    );
}

#[test]
fn a_target_is_a_theorem_with_that_very_name() {
    assert_refused(sample!("goal_is_definition"), "goal is not a theorem");
    // `«ProofMesh.Node_a.goal»` prints like the target.
    assert_refused(
        sample!("flat_name"),
        "ProofMesh.Node_a.goal is not declared",
    );
    assert_refused(sample!("twin_name"), "another declaration is also called");
    assert_refused(
        sample!("missing_target"),
        "ProofMesh.Node_a.goal2 is not declared",
    );
    assert_refused(sample!("reserved_name"), "proofMeshWitness");
    assert_refused(CENTER, "ProofMesh.Node_a.goal is not declared");
}

#[test]
fn refuses_damaged_files() {
    assert_refused(b"", "magic");
    assert_refused(&GOOD[..GOOD.len() - 1], "kproof");
    assert_refused(&[GOOD, b"\0"].concat(), "trailing");
    let frozen = frozen();
    let mut bytes = GOOD.to_vec();
    for index in (0..bytes.len()).step_by(97) {
        let old = bytes[index];
        for new in [0, old ^ 1, 0x7f, 0xff] {
            bytes[index] = new;
            let _ = frozen.lock(&bytes);
        }
        bytes[index] = old;
    }
}

#[test]
fn a_useless_central_file_confirms_nothing() {
    let unconfirmed = |central: &[u8], targets: &[FrozenTarget]| {
        matches!(
            Frozen::from_kproof(central, targets),
            Err(LockError::Unconfirmed(_))
        )
    };
    assert!(unconfirmed(b"", &targets()));
    assert!(unconfirmed(CENTER, &[]));
    assert!(unconfirmed(sample!("axiom"), &targets()));
    assert!(unconfirmed(sample!("sorry"), &targets()));
    let mut other = targets();
    other[1].expected_type.push('0');
    assert!(unconfirmed(CENTER, &other));
}

/// The lock leaves the type of a target to the kernels, so this checks its output with both.
#[test]
#[ignore = "needs Lean 4.36.0, the pinned sieve and the replay tool"]
fn both_kernels_decide_whether_a_target_has_its_expected_type() {
    let good = frozen().lock(GOOD).unwrap();
    let other = frozen().lock(OTHER_TYPE).unwrap();
    for answer in ask_kernels(&[("good", &good), ("other_type", &other)]) {
        assert!(answer[0].contains("accepted"), "{answer:?}");
        assert!(!answer[1].contains("accepted"), "{answer:?}");
        assert!(answer[1].contains("proofMeshWitness.w0"), "{answer:?}");
    }
}

/// The answers of the official kernel and of sieve, each in the order of `files`:
/// PMEV_TOOLCHAIN=<lean> PMEV_SIEVE=<exe> PMEV_REPLAY=<exe> \
///     cargo test -p pmev-arbiter --lib both_kernels_decide -- --ignored
/// `tools/kproof-export/README.md` says where these programs come from.
pub(crate) fn ask_kernels(files: &[(&str, &LockedProof)]) -> [Vec<String>; 2] {
    let variable = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let base = format!("{}/lib/lean", variable("PMEV_TOOLCHAIN"));
    let dir = tempfile::tempdir().unwrap();
    let mut requests = String::new();
    for (name, locked) in files {
        let path = dir.path().join(format!("{name}.kproof"));
        std::fs::write(&path, &locked.kernel_bytes).unwrap();
        let request = serde_json::json!({ "id": name, "kproof": path, "roots": locked.roots });
        requests.push_str(&format!("{request}\n"));
    }
    let mut replay = Command::new(variable("PMEV_REPLAY"));
    replay.arg("Init");
    let mut sieve = Command::new(variable("PMEV_SIEVE"));
    sieve
        .args(["--serve-kproof", "--olean", "Init", "--lean-path", &base])
        .args([
            "--allowed-axioms",
            "propext,Classical.choice,Quot.sound",
            "-j",
            "2",
        ])
        .arg("--kproof-root")
        .arg(dir.path());
    [replay, sieve].map(|mut kernel| {
        let mut child = kernel
            .env("LEAN_ABORT_ON_PANIC", "1")
            .env("LEAN_SYSROOT", variable("PMEV_TOOLCHAIN"))
            .env("LEAN_PATH", &base)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(requests.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let output = String::from_utf8(output.stdout).unwrap();
        println!("{output}");
        let answer = |(name, _): &(&str, &LockedProof)| {
            let id = format!("\"id\":\"{name}\"");
            let line = output.lines().find(|line| line.contains(&id));
            line.unwrap().to_owned()
        };
        files.iter().map(answer).collect()
    })
}
