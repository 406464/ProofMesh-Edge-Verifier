//! The samples are written by `tools/kproof-export` (`forge <dir>`, `lake test`).
use super::*;

const GOOD: &[u8] = include_bytes!("samples/good.kproof.bin");
const ONE_EQ_TWO: &[u8] = include_bytes!("samples/one_eq_two.kproof.bin");
const DOTTED: &[u8] = include_bytes!("samples/dotted_name.kproof.bin");
const DOTTED_TWIN: &[u8] = include_bytes!("samples/dotted_twin.kproof.bin");
const DUPLICATE: &[u8] = include_bytes!("samples/duplicate.kproof.bin");
const INDUCTIVE: &[u8] = include_bytes!("samples/good_inductive.kproof.bin");
/// Exported from a compiled source with an inductive type and a well-founded recursion.
const COMPILED: &[u8] = include_bytes!("samples/compiled.kproof.bin");

const GOAL: [Name<'static>; 2] = [Name::Str(0, "Forge"), Name::Str(0, "goal")];

fn constant<'d>(dag: &'d KproofDag<'_>, name: &[Name<'_>]) -> &'d Constant {
    let name = dag.find_name(name).unwrap();
    dag.constants().iter().find(|c| c.name == name).unwrap()
}

/// Calls everything that indexes into the tables.
fn exercise(bytes: &[u8]) -> bool {
    let Ok(dag) = KproofDag::parse(bytes) else {
        return false;
    };
    for constant in dag.constants() {
        dag.display(constant.name);
        dag.prints_as(constant.name, "Forge.goal");
    }
    dag.referenced_names();
    let all: Vec<&Constant> = dag.constants().iter().collect();
    assert_eq!(dag.digests().constants(&all).len(), all.len());
    true
}

#[test]
fn reads_what_the_exporter_writes() {
    for bytes in [GOOD, ONE_EQ_TWO, DOTTED, DOTTED_TWIN, INDUCTIVE, COMPILED] {
        assert!(exercise(bytes));
    }
    let dag = KproofDag::parse(GOOD).unwrap();
    let goal = constant(&dag, &GOAL);
    assert!(goal.is_theorem() && goal.is_safe() && !goal.is_axiom());
    assert_eq!(dag.display(goal.name), "Forge.goal");
    let dag = KproofDag::parse(INDUCTIVE).unwrap();
    let parts = dag.constants().iter().filter(|c| c.is_inductive_part());
    assert_eq!(parts.count(), 4);
}

#[test]
fn rejects_truncation_trailing_bytes_and_repeated_declarations() {
    for bytes in [GOOD, INDUCTIVE, COMPILED] {
        for len in 0..bytes.len() {
            assert!(KproofDag::parse(&bytes[..len]).is_err(), "{len}");
        }
        assert!(KproofDag::parse(&[bytes, b"\0"].concat()).is_err());
    }
    assert!(KproofDag::parse(DUPLICATE).is_err());
}

#[test]
fn no_changed_byte_causes_a_panic() {
    // The long file takes minutes in a debug build if every byte is changed.
    for (bytes, step) in [(GOOD, 1), (INDUCTIVE, 1), (COMPILED, 41)] {
        let mut bytes = bytes.to_vec();
        for index in (0..bytes.len()).step_by(step) {
            let old = bytes[index];
            for new in [0, 1, old ^ 1, old.wrapping_add(1), 0x7f, 0x80, 0xff] {
                bytes[index] = new;
                exercise(&bytes);
            }
            bytes[index] = old;
        }
    }
}

#[test]
fn rejects_padding_repeated_names_and_huge_counts() {
    // One name, one level, no expressions, module 0, no extras, no constants.
    let file = |names: &[u8]| [KPROOF_MAGIC, names, &[1, 0, 0, 0, 0]].concat();
    assert!(exercise(&file(&[1])));
    assert!(!exercise(&file(&[0x81, 0])));
    assert!(exercise(&file(&[3, 1, 0, 1, b'a', 1, 0, 1, b'b'])));
    assert!(!exercise(&file(&[3, 1, 0, 1, b'a', 1, 0, 1, b'a'])));
    // An entry must not refer to itself.
    assert!(!exercise(&file(&[2, 1, 1, 1, b'a'])));
    let huge = [0xff, 0xff, 0xff, 0x0f];
    assert!(!exercise(&[KPROOF_MAGIC, &huge[..]].concat()));
    assert!(!exercise(
        &[KPROOF_MAGIC, &[1, 1, 0x80, 0xe1, 0xeb, 0x17][..]].concat()
    ));
}

#[test]
fn a_name_that_only_prints_the_same_is_another_name() {
    let dag = KproofDag::parse(DOTTED).unwrap();
    let [only] = dag.constants() else { panic!() };
    assert!(dag.prints_as(only.name, "Forge.goal"));
    assert_ne!(dag.find_name(&GOAL), Some(only.name));
    assert_eq!(
        dag.find_name(&[Name::Str(0, "Forge.goal")]),
        Some(only.name)
    );

    let dag = KproofDag::parse(DOTTED_TWIN).unwrap();
    let printed = dag
        .constants()
        .iter()
        .filter(|c| dag.prints_as(c.name, "Forge.goal"));
    assert_eq!(printed.count(), 2);
    let digests = dag.digests();
    let [a, b] = dag.constants() else { panic!() };
    assert_ne!(digests.name(a.name), digests.name(b.name));
}

#[test]
fn digests_compare_content_across_files() {
    let digest = |bytes: &[u8]| {
        let dag = KproofDag::parse(bytes).unwrap();
        dag.digests().constants(&[constant(&dag, &GOAL)])[0]
    };
    assert_eq!(digest(GOOD), digest(INDUCTIVE));
    assert_ne!(digest(GOOD), digest(ONE_EQ_TWO));
}

#[test]
fn appended_theorems_leave_the_rest_alone() {
    let dag = KproofDag::parse(COMPILED).unwrap();
    let goal = constant(&dag, &GOAL);
    let theorem = AppendedTheorem {
        name: "w0".into(),
        level_params: vec![],
        ty: goal.name,
        value: goal.name,
        value_levels: vec![],
    };
    let bytes = dag
        .with_theorems("witness", std::slice::from_ref(&theorem))
        .unwrap();
    let longer = KproofDag::parse(&bytes).unwrap();
    let (added, old) = longer.constants().split_last().unwrap();
    assert_eq!(old, dag.constants());
    let all: Vec<&Constant> = dag.constants().iter().collect();
    assert_eq!(
        longer.digests().constants(&all),
        dag.digests().constants(&all)
    );
    assert_eq!(longer.display(added.name), "witness.w0");
    let expected = Expr::Const {
        name: goal.name,
        levels: vec![],
    };
    assert_eq!(longer.expr(added.ty), expected);
    assert!(longer.with_theorems("witness", &[theorem]).is_err());
}
