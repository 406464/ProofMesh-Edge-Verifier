use super::*;
use pmev_contract::pm_v1::{FailureClass::*, Request};

const GOAL: &str = "theorem goal : True";

fn check(
    source: &str,
    signatures: &[&str],
    allowed: &[&str],
    target_module: Option<&str>,
) -> Result<GuardedSource, GuardRejection> {
    let signatures: Vec<String> = signatures.iter().map(|s| s.to_string()).collect();
    guard(&GuardInput {
        source,
        signatures: &signatures,
        allowed_imports: &allowed.iter().map(|s| s.to_string()).collect(),
        target_module,
        allow_sorry: false,
    })
}

fn goal(source: &str) -> Result<GuardedSource, GuardRejection> {
    check(source, &[GOAL], &[], None)
}

#[track_caller]
fn refused(
    result: Result<GuardedSource, GuardRejection>,
    class: FailureClass,
    detail: &str,
    case: &str,
) {
    let error = result.expect_err(case);
    assert_eq!(error.class, class, "{case}: {error}");
    assert!(error.detail.contains(detail), "{case}: {error}");
}

const AMBIGUOUS_COMMENT: &str = "comment delimiters are ambiguous";
const BAD_SCOPE: &str = "unsupported or ambiguous declaration scope";
const NO_SIGNATURE: &str = "expected exactly one frozen theorem signature";

#[test]
fn forbidden_tokens_are_named_with_their_line() {
    for (line, token) in [
        ("axiom lie : False", "axiom"),
        ("theorem lie : False := sorryAx _", "sorry"),
        ("theorem lie : 1 = 2 := by admit", "admit"),
        ("theorem x : 2 = 2 := by native_decide", "native"),
        ("theorem x : 2 = 2 := by decide +native", "native"),
        ("theorem x : 2 = 2 := Lean.ofReduceBool _ _ rfl", "Lean"),
        ("open Lean", "Lean"),
        ("macro \"trivial\" : tactic => x", "macro"),
        ("macro_rules | x => y", "macro"),
        ("local notation x => y", "notation"),
        ("infixl:65 x => y", "infix"),
        ("syntax x : tactic", "syntax"),
        ("elab_rules : tactic", "elab"),
        ("unsafe def f := 1", "unsafe"),
        ("opaque f : Nat", "opaque"),
        ("partial def f := f", "partial"),
        ("@[implemented_by g] def f := 1", "@["),
        ("attribute [simp] f", "attribute"),
        ("def «goal» := 1", "«"),
        ("def f := \"theorem goal : True\"", "\""),
        ("def f := _root_.True", "_root_"),
        ("#print axioms goal", "#print"),
        ("#eval 1", "#eval"),
        ("run_cmd x", "run_cmd"),
        ("def f := `(tactic| x)", "`(tactic|"),
        ("def f := $(x)", "$("),
        ("set_option debug.skipKernelTC true", "set_option"),
        ("variable (h : False)", "variable"),
        ("add_decl_doc x", "add_decl_doc"),
        ("def f (a b : Nat) := a%b", "a%"),
        ("-- axiom in a comment", "axiom"),
        ("/- a /- nested macro -/ comment -/", "macro"),
    ] {
        for source in [
            format!("def ok := 1\n{line}\n{GOAL} := trivial\n"),
            format!("def ok := 1\n{line}\n{GOAL} := by\n  sorry\n"),
        ] {
            let error = goal(&source).expect_err(line);
            assert_eq!(error.class, ProofRejected, "{line}");
            let first = error.detail.lines().next().unwrap();
            assert!(
                first.starts_with(&format!("line 2: \"{token}\" is not allowed")),
                "{line}: {first}"
            );
        }
    }
    for line in [
        "def variable_count := 1",
        "def Leaning := 1",
        "def myaxiom := 1",
        "@[local simp] theorem f : 1 = 1 := rfl",
        "def f (a b : Nat) := a % b",
        "set_option maxHeartbeats 400000 in",
        "set_option maxRecDepth 4096 in",
    ] {
        let source = format!("{line}\n{GOAL} := trivial\n");
        assert!(goal(&source).is_ok(), "{line}: {:?}", goal(&source));
    }
    refused(
        goal(&format!(
            "@[simp] theorem f : 1 = 1 := rfl\n{GOAL} := trivial\n"
        )),
        Environment,
        "global simp normalization",
        "@[simp]",
    );
}

#[test]
fn resource_options_have_bounds() {
    for (option, max) in [
        ("maxHeartbeats", 400_000u64),
        ("maxRecDepth", 4_096),
        ("synthInstance.maxSize", 256),
        ("synthInstance.maxHeartbeats", 80_000),
    ] {
        for (value, ok) in [
            (0, false),
            (1, true),
            (max, true),
            (max + 1, false),
            (u64::MAX, false),
        ] {
            let source = format!("set_option {option} {value} in\n{GOAL} := trivial\n");
            let result = goal(&source);
            if ok {
                assert!(result.is_ok(), "{source}: {result:?}");
            } else {
                refused(result, ProofRejected, "out of allowed range", &source);
            }
        }
    }
    refused(
        goal(&format!(
            "set_option maxHeartbeats 100\n{GOAL} := trivial\n"
        )),
        ProofRejected,
        "\"set_option\" is not allowed",
        "without in",
    );
}

#[test]
fn import_header_rules() {
    let with = |header: &str| format!("{header}\n{GOAL} := trivial\n");
    let run = |header: &str, allowed: &[&str], target: Option<&str>| {
        check(&with(header), &[GOAL], allowed, target)
    };
    for header in [
        "import Mathlib",
        "import Mathlib.Data.Nat.Basic\nimport Lib.A\n\n-- note\nimport New.B",
        "/- a\nb -/ import Main\r\nimport Statements\r",
    ] {
        let guarded = run(header, &[], None).unwrap_or_else(|e| panic!("{header}: {e:?}"));
        assert_eq!(guarded.imports.len(), header.matches("import").count());
    }
    let grh = ["ResearchSupport.GRH"];
    assert!(run("import Conjectures.A", &["Conjectures.A"], None).is_ok());
    assert!(run("import ResearchSupport.GRHSource.X", &grh, None).is_ok());
    for (header, allowed, target, detail) in [
        (
            "import Lean",
            &[][..],
            None,
            "line 1: import Lean is not allowed",
        ),
        (
            "import Mathlib\nimport Conjectures.A",
            &[],
            None,
            "line 2: import Conjectures.A is not",
        ),
        (
            "import MathlibX",
            &[],
            None,
            "import MathlibX is not allowed",
        ),
        (
            "import ResearchSupport.GRHSource",
            &grh,
            None,
            "is not allowed",
        ),
        (
            "import ResearchSupport.GRHSourceX.Y",
            &grh,
            None,
            "is not allowed",
        ),
        (
            "import Lib.Self",
            &["Lib.Self"],
            Some("Lib.Self"),
            "import Lib.Self is not allowed",
        ),
        (
            "def x := 1\nimport Mathlib",
            &[],
            None,
            "line 2: the word \"import\" appears after",
        ),
        (
            "import Mathlib Lib.A",
            &[],
            None,
            "line 1: the word \"import\" appears after",
        ),
        (
            "import «Mathlib»",
            &[],
            None,
            "line 1: the word \"import\" appears after",
        ),
        ("/- unclosed", &[], None, "unbalanced comment"),
        ("-/", &[], None, "unbalanced comment"),
        (
            "\u{feff}import Mathlib",
            &[],
            None,
            "invisible or direction-changing",
        ),
        ("-- \u{202e}", &[], None, "invisible or direction-changing"),
        ("-- \u{b}", &[], None, "control characters"),
        ("def a := 1\rimport Lean", &[], None, "control characters"),
        ("-- \0", &[], None, "NUL byte"),
    ] {
        refused(run(header, allowed, target), ProofRejected, detail, header);
    }
    refused(goal(""), ProofRejected, "proof file is empty", "empty");

    let names: Vec<String> = (0..=MAX_COMMUNITY_IMPORTS)
        .map(|i| format!("Conjectures.C{i}"))
        .collect();
    let allowed: Vec<&str> = names.iter().map(String::as_str).collect();
    let header = |n: usize| format!("import {}", names[..n].join("\nimport "));
    assert!(run(&header(MAX_COMMUNITY_IMPORTS), &allowed, None).is_ok());
    refused(
        run(&header(MAX_COMMUNITY_IMPORTS + 1), &allowed, None),
        ProofRejected,
        "community imports (33) exceed limit of 32",
        "33 imports",
    );
}

#[test]
fn source_and_signature_limits_are_exact() {
    let base = format!("{GOAL} := trivial\n--");
    let fill = |len: usize| format!("{base}{}", "x".repeat(len - base.len()));
    assert!(goal(&fill(MAX_SOURCE_BYTES)).is_ok());
    refused(
        goal(&fill(MAX_SOURCE_BYTES + 1)),
        ProofRejected,
        "exceeds",
        "size",
    );

    let source = format!("{GOAL} := trivial\n");
    let huge = format!("theorem goal : {}", "x".repeat(MAX_SIGNATURE_BYTES));
    let many = vec![GOAL; MAX_SIGNATURES + 1];
    for signatures in [&[][..], &[huge.as_str()], &many] {
        refused(
            check(&source, signatures, &[], None),
            Environment,
            "invalid frozen declaration set",
            "signature set",
        );
    }
    let names: Vec<String> = (0..MAX_SIGNATURES)
        .map(|i| format!("theorem t{i} : True"))
        .collect();
    let signatures: Vec<&str> = names.iter().map(String::as_str).collect();
    let source = names.join(" := trivial\n") + " := trivial\n";
    let guarded = check(&source, &signatures, &[], None).unwrap();
    assert_eq!(guarded.target_constants.len(), MAX_SIGNATURES);
    assert_eq!(guarded.target_constants[127], "t127");
}

#[test]
fn details_are_bounded_on_a_character_boundary() {
    let source = format!("{}{GOAL} := trivial\n", "axiom «ℕ»\n".repeat(20_000));
    let detail = goal(&source).unwrap_err().detail;
    assert!(detail.len() <= MAX_DETAIL_LEN && detail.len() > MAX_DETAIL_LEN - 100);
    let wide = GuardRejection::proof(&"证".repeat(MAX_DETAIL_LEN));
    assert_eq!(wide.detail.len(), MAX_DETAIL_LEN / 3 * 3);
}

#[test]
fn frozen_signatures_match_verbatim_and_once() {
    for source in [
        "theorem goal : True := trivial\n",
        "  theorem goal : True\n  := trivial\n",
        "theorem goal : True :=\n  trivial\n",
        "theorem goal2 : True := trivial\ntheorem goal : True := goal2\n",
        "-- theorem goal : True := x\ntheorem goal : True := trivial\n",
    ] {
        assert!(goal(source).is_ok(), "{source}: {:?}", goal(source));
    }
    for source in [
        "theorem goal : False := x\n",
        "theorem goal  : True := trivial\n",
        "theorem goal : True ∧ True := x\n",
        "theorem goal (h : False) : True := trivial\n",
        "theorem goal : True :=trivial\n",
        "theorem goal : True:= trivial\n",
        "theorem goal : True\n",
        "lemma goal : True := trivial\n",
        "def x := 1 theorem goal : True := trivial\n",
        "theorem goal2 : True := trivial\n",
        "/- theorem goal : True := trivial -/\n",
        "theorem goal : True := trivial\ntheorem goal : True := trivial\n",
        "theorem goal : True := trivial\ndef goal : Nat := 1\n",
    ] {
        refused(goal(source), ProofRejected, NO_SIGNATURE, source);
    }
    let source = "theorem goal : True := trivial\n";
    for signature in [
        "goal : True",
        "lemma goal : True",
        "theorem goal",
        "theorem goal :",
        "theorem goal' : True",
        "theorem _goal : True",
        "theorem (goal) : True",
        "theorem goal := x",
        "",
    ] {
        refused(
            check(source, &[signature], &[], None),
            Environment,
            "invalid frozen signature",
            signature,
        );
    }
    refused(
        check(source, &[GOAL, GOAL], &[], None),
        Environment,
        "duplicate audit target",
        "duplicate",
    );
}

#[test]
fn binders_close_over_the_expected_type() {
    for (signature, expected) in [
        ("theorem goal : a = b", Some("(a = b)")),
        (
            "theorem goal (n : Nat) {m : Nat} : n = m",
            Some("(∀ (n : Nat) {m : Nat}, (n = m))"),
        ),
        (
            "theorem goal ⦃n : Nat⦄ [h : C n] :\n  P n",
            Some("(∀ ⦃n : Nat⦄ [h : C n], (P n))"),
        ),
        (
            "theorem goal (h : x := 1) : P",
            Some("(∀ (h : x := 1), (P))"),
        ),
        ("theorem goal (h : x)", None),
        ("theorem goal ((h : x) : y", None),
    ] {
        assert_eq!(
            frozen_type_expr(signature).as_deref(),
            expected,
            "{signature}"
        );
    }
}

#[test]
fn targets_are_qualified_or_refused() {
    let node = |body: &str| {
        format!("section\nnamespace ProofMesh.Node_a\n{body}\nend ProofMesh.Node_a\nend\n")
    };
    for (source, constant) in [
        ("theorem goal : True := trivial\n".into(), "goal"),
        ("section\nopen scoped BigOperators\ntheorem goal : True := trivial\nend\n".into(), "goal"),
        ("section S\nlocal noncomputable instance : C := x\ntheorem goal : True := trivial\nend S\n".into(), "goal"),
        (node("theorem goal : True := trivial"), "ProofMesh.Node_a.goal"),
        (
            "section\nprivate abbrev proofMeshRootFrozenContract : Prop :=\n  True\nend\n".to_owned()
                + &node("private abbrev proofMeshFrozenType : Prop :=\n  True\ntheorem goal : True := trivial"),
            "ProofMesh.Node_a.goal",
        ),
    ] {
        let guarded = goal(&source).unwrap_or_else(|e| panic!("{source}: {e:?}"));
        assert_eq!(guarded.target_constants, [constant], "{source}");
    }
    for source in [
        "namespace A\ndef False : Prop := True\nend A\nopen A\ntheorem goal : True := trivial",
        "private abbrev False : Prop := True\ntheorem goal : True := trivial",
        "private abbrev proofMeshFrozenType : Prop := True\ntheorem goal : True := trivial",
        "section\nprivate abbrev proofMeshRootFrozenContract : Prop := True def False : Prop := True\nend\ntheorem goal : True := trivial",
        "section\nlocal instance : C := x instance (priority := 10000) : D := y\ntheorem goal : True := trivial\nend",
        "end\ntheorem goal : True := trivial",
        "section\ntheorem goal : True := trivial",
        "namespace Other\ntheorem goal : True := trivial\nend Other",
        "namespace ProofMesh.Node_A\ntheorem goal : True := trivial\nend B",
        "namespace ProofMesh.Node_A\nnamespace B\ntheorem goal : True := trivial\nend B\nend ProofMesh.Node_A",
        "theorem goal : True := trivial\ninstance : C := x",
        "local instance : C := x\ntheorem goal : True := trivial",
        "theorem goal : True := trivial\nexport Nat (succ)",
        "open scoped BigOperators\ntheorem goal : True := trivial",
        "section\nscoped def helper : Nat := 1\ntheorem goal : True := trivial\nend",
        "mutual\ntheorem goal : True := trivial\nend",
        "def proofMeshExecutorExpectedType_0 : Prop := True\ntheorem goal : True := trivial",
        "-- proofMeshExecutorExpectedType\ntheorem goal : True := trivial",
    ] {
        refused(goal(source), Environment, BAD_SCOPE, source);
    }
    let deep = |n: usize| {
        format!(
            "{}{GOAL} := trivial\n{}",
            "section\n".repeat(n),
            "end\n".repeat(n)
        )
    };
    assert!(goal(&deep(128)).is_ok());
    refused(goal(&deep(129)), Environment, BAD_SCOPE, "deep nesting");
}

#[test]
fn comments_that_two_readers_delimit_differently_are_refused() {
    for hiding in [
        "/-/- x -/\nexport Evil (T)\n-- -/\n",
        "/--/ def x := 1 /- -/\n",
        "def f := a <-- b\n",
        "def f := a //- b -/\n",
        "def f := a \\/- b -/\n",
        "def f := a </- b -/\n",
        "def f := a D--[0+1]\n",
        "def f := a D/- b -/\n",
        "def f := (a).D--b\n",
        "def f := 1D--b\n",
    ] {
        let source = format!("{hiding}{GOAL} := trivial\n");
        refused(goal(&source), ProofRejected, AMBIGUOUS_COMMENT, hiding);
    }
    for clear in [
        "/- a /- b -/ c -/\n",
        "/-- doc -/\ndef f := 1\n",
        "/-! module /- nested -/ doc -/\n",
        "-- line with /- and -/\n",
        "-----\n",
        "def aD := 1\ndef f := aD-- comment\n",
        "def Nat.D := 1\ndef f := Nat.D/- comment -/\n",
        "def x1D' := 1\ndef f := x1D'-- comment\n",
    ] {
        let source = format!("{clear}{GOAL} := trivial\n");
        assert!(goal(&source).is_ok(), "{clear}: {:?}", goal(&source));
    }
}

#[test]
fn assembled_text_is_exact() {
    let quiet =
        "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n";
    let shared = "import Lib.A\nsection\nnamespace ProofMesh.Shared\ndef P : Prop := True\nend ProofMesh.Shared\n\nend\n";
    let body = "theorem goal (n : Nat) : ProofMesh.Shared.P := trivial\n";
    let signature = "theorem goal (n : Nat) : ProofMesh.Shared.P";
    let source = format!("{shared}{body}");
    let guarded = check(&source, &[signature], &["Lib.A"], None).unwrap();
    let prefix = format!(
        "{shared}{quiet}private abbrev proofMeshExecutorExpectedType_0 : Prop := (∀ (n : Nat), (ProofMesh.Shared.P))\nend\n"
    );
    let snippet = format!("{quiet}example : proofMeshExecutorExpectedType_0 := @goal\nend\n");
    assert_eq!(guarded.frozen_type_check_snippet, snippet);
    assert_eq!(
        guarded.assembled,
        format!("{prefix}{body}\n{snippet}#print axioms goal\n#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)\n")
    );
    let frozen = guarded.frozen_statement().unwrap();
    assert_eq!(frozen.source, prefix);
    assert_eq!(
        frozen.targets,
        [FrozenTarget {
            constant: "goal".into(),
            expected_type: "proofMeshExecutorExpectedType_0".into(),
        }]
    );
}

#[test]
fn only_a_closed_leading_shared_block_precedes_the_expected_types() {
    let before = |source: &str| {
        let guarded = goal(source).unwrap_or_else(|e| panic!("{source}: {e:?}"));
        let at = guarded
            .assembled
            .find("proofMeshExecutorExpectedType_0")
            .unwrap();
        let head = &guarded.assembled[..at];
        (
            head.contains("ProofMesh.Shared"),
            head.contains("sneaky"),
            guarded,
        )
    };
    let shared = "namespace ProofMesh.Shared\ndef ok := 1\nend ProofMesh.Shared\n";
    let tail = format!("{GOAL} := trivial\n");
    for source in [
        format!("{shared}{tail}"),
        format!("section\n{shared}end\n{tail}"),
        format!("section\n{shared}\n-- note\nend\n{tail}"),
    ] {
        let (has_shared, _, guarded) = before(&source);
        assert!(has_shared && guarded.frozen_statement().is_ok(), "{source}");
    }
    for source in [
        format!("section\n{shared}def sneaky := 1\nend\n{tail}"),
        // Unicode blanks count as content here, as they did in the old executor.
        format!("section\n{shared}\u{2028}\nend\n{tail}"),
        format!("def sneaky := 1\n{shared}{tail}"),
        format!("section\ndef sneaky := 1\n{shared}end\n{tail}"),
    ] {
        let (has_shared, has_sneaky, guarded) = before(&source);
        assert!(!has_shared && !has_sneaky, "{source}");
        let error = guarded.frozen_statement().unwrap_err();
        assert_eq!(error.class, Environment);
        assert!(error.detail.contains("not a leading block"), "{error}");
    }
    let (_, has_sneaky, _) = before(&format!("{shared}def sneaky := 1\n{tail}"));
    assert!(!has_sneaky);
}

#[test]
fn unapproved_imports_cannot_freeze_a_statement() {
    let source = format!("import Mathlib\nimport Lib.A\n{GOAL} := trivial\n");
    let frozen = |allowed: &[&str]| {
        let guarded = check(&source, &[GOAL], allowed, None).unwrap();
        guarded.frozen_statement().map(|_| ()).map_err(Clone::clone)
    };
    assert!(frozen(&["Lib.A"]).is_ok());
    let error = frozen(&[]).unwrap_err();
    assert_eq!(error.class, Environment);
    assert!(
        error.detail.contains("import Lib.A was not approved"),
        "{error}"
    );
}

#[test]
fn payload_fields_reach_the_guard() {
    let payload = LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
            project_id: "p".into(),
            bench_id: "b".into(),
            manifest_version: "0.1.0".into(),
            work_id: "n42".into(),
            work_version: 1,
            delivery_id: "vj_0123456789abcdef0123456789abcdef".into(),
            capability: "lean4:l1".into(),
            environment_id: "e".into(),
            content_sha256: "0".repeat(64),
        },
        source: format!("import Conjectures.A\n{GOAL} := sorry\n"),
        signatures: vec![GOAL.into()],
        allowed_imports: Some(["Conjectures.A".to_string()].into()),
        required_modules: BTreeSet::new(),
        target_module: Some("Conjectures.B".into()),
        allow_sorry: true,
        submitter_member_id: None,
    };
    let guarded = guard(&GuardInput::from_payload(&payload)).unwrap();
    assert!(guarded
        .assembled
        .contains("#check \"ProofMeshBenchmarkLeanStarted\""));
    assert!(!guarded.assembled.contains("#print axioms"));
    for broken in [
        LeanPayload {
            allowed_imports: None,
            ..payload.clone()
        },
        LeanPayload {
            target_module: Some("Conjectures.A".into()),
            ..payload.clone()
        },
        LeanPayload {
            allow_sorry: false,
            ..payload.clone()
        },
        LeanPayload {
            source: format!("{GOAL} := sorryAx _\n"),
            ..payload
        },
    ] {
        assert!(
            guard(&GuardInput::from_payload(&broken)).is_err(),
            "{broken:?}"
        );
    }
}

#[test]
fn diagnostics_map_back_to_submitted_lines() {
    let guarded = goal(&format!("import Mathlib\n{GOAL} := trivial\n")).unwrap();
    // Line 1 is the import, 2-6 are injected, 7 is the theorem.
    assert_eq!(
        guarded.assembled.lines().nth(6).unwrap(),
        "theorem goal : True := trivial"
    );
    for (from, to) in [
        ("<stdin>:7:3: error: x\n", "<stdin>:2:3: error: x\n"),
        ("<stdin>:1:0: error: x", "<stdin>:1:0: error: x"),
        ("<stdin>:4:0: error: x", "<stdin>:4:0: error: x"),
        ("<stdin>:6:0: error: x", "<stdin>:6:0: error: x"),
        (
            "  <stdin>:7:3: x\nother:7:1\n",
            "  <stdin>:7:3: x\nother:7:1\n",
        ),
        ("<stdin>:x:3: a\n<stdin>:", "<stdin>:x:3: a\n<stdin>:"),
        (
            "<stdin>:99999999999999999999999:0: x",
            "<stdin>:99999999999999999999999:0: x",
        ),
    ] {
        assert_eq!(guarded.remap_diagnostic(from), to);
    }
}

const MARK: &str = "ProofMeshSelfcheckLean:4.36.0\n";

#[test]
fn axiom_reports_parse_in_target_order() {
    let long = format!("ProofMesh.Node_{}.goal", "x".repeat(90));
    let diagnostic = format!(
        "<stdin>:1:0: warning: note\n'short' does not depend on any axioms\r\n'{long}' depends on axioms:\n[propext\n, Classical.choice,\n Quot.sound]\n<stdin>:99:0: warning: old\nlake: warning: cache\n{MARK}"
    );
    let reports = parse_axiom_reports(&diagnostic, &["short", &long]).unwrap();
    assert_eq!(
        reports[0],
        AxiomReport {
            name: "short",
            axioms: vec![]
        }
    );
    assert_eq!(
        reports[1],
        AxiomReport {
            name: &long,
            axioms: ALLOWED_AXIOMS.to_vec()
        }
    );
    assert_eq!(audit_axiom_reports(&diagnostic, &["short", &long]), Ok(()));
}

#[test]
fn unapproved_axioms_reject_the_proof() {
    for axioms in [
        "sorryAx",
        "propext,\n sorryAx,\n Quot.sound",
        "propext, Lean.ofReduceBool",
        "propext, Lean.trustCompiler",
        "customAx",
        "Classical.choice2",
        "Propext",
    ] {
        let error = audit_axiom_reports(
            &format!("'goal' depends on axioms: [{axioms}]\n{MARK}"),
            &["goal"],
        )
        .expect_err(axioms);
        assert_eq!(error.class, ProofRejected, "{axioms}");
    }
}

#[test]
fn forged_or_damaged_axiom_reports_are_environment_faults() {
    use AxiomParseError::{Ambiguous, Malformed};
    let clean = "'goal' depends on axioms: [propext]\n";
    let none = "'goal' does not depend on any axioms\n";
    for (body, tail, expected) in [
        ("", MARK, Malformed),
        (clean, "", Malformed),
        (
            clean,
            "ProofMeshSelfcheckLean:4.36.0\nunknown tail\n",
            Malformed,
        ),
        (
            clean,
            "ProofMeshSelfcheckLean:4.36.0\nProofMeshSelfcheckLean:4.36.0\n",
            Ambiguous,
        ),
        ("'other' does not depend on any axioms\n", MARK, Malformed),
        (
            "'goal' does not depend on any axioms\n'goal' depends on axioms: [propext]\n",
            MARK,
            Ambiguous,
        ),
        (
            "'other' does not depend on any axioms\n'goal' does not depend on any axioms\n",
            MARK,
            Ambiguous,
        ),
        ("'goal' depends on axioms: []\n", MARK, Malformed),
        ("'goal' depends on axioms: [propext,]\n", MARK, Malformed),
        (
            "'goal' depends on axioms: [propext] trailing\n",
            MARK,
            Malformed,
        ),
        ("'goal' depends on axioms: [propext\n", MARK, Malformed),
        ("'goal' depends on axioms: [prop\n ext]\n", MARK, Malformed),
        (
            "'goal' depends on axioms: [propext\n Quot.sound]\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext,\n\n Quot.sound]\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext,\n<stdin>:1:0: warning: x\nQuot.sound]\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext]\nunknown output\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext]\n<stdin>:9:0 warning: x\n",
            MARK,
            Malformed,
        ),
        (
            "'goal' depends on axioms: [propext]\n<stdin>:x:0: warning: x\n",
            MARK,
            Malformed,
        ),
        (" 'goal' does not depend on any axioms\n", MARK, Malformed),
    ] {
        let diagnostic = format!("{body}{tail}");
        assert_eq!(
            parse_axiom_reports(&diagnostic, &["goal"]),
            Err(expected),
            "{diagnostic}"
        );
        let error = audit_axiom_reports(&diagnostic, &["goal"]).unwrap_err();
        assert_eq!(error.class, Environment, "{diagnostic}");
    }
    let swapped =
        format!("'two' does not depend on any axioms\n'one' does not depend on any axioms\n{MARK}");
    assert_eq!(
        parse_axiom_reports(&swapped, &["one", "two"]),
        Err(Malformed)
    );
    assert_eq!(
        parse_axiom_reports(&format!("{none}{MARK}"), &["goal", "goal"]),
        Err(Malformed)
    );

    let empty = audit_axiom_reports(MARK, &["goal"]).unwrap_err();
    assert_eq!(
        empty.detail,
        "missing Lean axiom report (empty compiler output)"
    );
    let noisy = format!("old\n1\n2\n3\n{}ℕ→Prop\n{MARK}", "警告".repeat(300));
    let detail = audit_axiom_reports(&noisy, &["goal"]).unwrap_err().detail;
    assert!(detail.starts_with("missing Lean axiom report\n") && detail.ends_with("ℕ→Prop"));
    assert!(
        detail.len() <= "missing Lean axiom report\n".len() + 300 && !detail.contains(MARK.trim())
    );
}

#[test]
fn a_successful_exit_still_needs_clean_output() {
    let proof = goal(&format!("{GOAL} := trivial\n")).unwrap();
    let report = "'goal' does not depend on any axioms\n";
    let audit = |text: &str| proof.audit_success(text, "4.36.0");
    assert_eq!(audit(&format!("{report}{MARK}")), Ok(()));
    let huge = format!("{}\n{report}{MARK}", "x".repeat(MAX_DIAGNOSTIC_BYTES));
    for (text, class, detail) in [
        (
            format!("{report}ProofMeshSelfcheckLean:4.35.0\n"),
            Environment,
            "Lean version",
        ),
        (report.to_string(), Environment, "Lean version"),
        (format!("{report}{MARK}{MARK}"), Environment, "Lean version"),
        (
            format!("<stdin>:9:1: error: x\n{report}{MARK}"),
            Environment,
            "source errors",
        ),
        (
            format!("<stdin>:9:1: error(lean.x): x\n{report}{MARK}"),
            Environment,
            "source errors",
        ),
        (
            format!("<stdin>:9:1: warning: declaration uses `sorry`\n{report}{MARK}"),
            ProofRejected,
            "<stdin>:4:1: warning",
        ),
        (huge, Environment, "exceed the audit limit"),
    ] {
        let error = audit(&text).unwrap_err();
        assert_eq!(error.class, class, "{error}");
        assert!(error.detail.contains(detail), "{error}");
    }
}

/// Deterministic mutation of hostile fragments: no panic, bounded details, and an
/// accepted source is carried into the assembled file unchanged.
#[test]
fn hostile_fragments_never_panic() {
    const PARTS: &[&str] = &[
        "theorem goal : True",
        " := trivial",
        "\n",
        "\r\n",
        "\r",
        " ",
        "section",
        "namespace ",
        "ProofMesh.Shared",
        "ProofMesh.Node_a",
        "end",
        "/-",
        "-/",
        "--",
        "/--",
        "<-",
        "\\/",
        "ℕ",
        "é",
        "\u{2028}",
        "\u{85}",
        "\u{1c}",
        "import ",
        "Mathlib",
        "set_option ",
        "maxRecDepth 1 in",
        "instance",
        "local ",
        "open ",
        "«",
        "\"",
        "%",
        "a%",
        "#ab",
        "`(",
        "axiom",
        "'",
        "[",
        "]",
        ",",
        "'goal' depends on axioms:",
        "'goal' does not depend on any axioms",
        "propext",
        "<stdin>:3:1:",
        "<stdin>:",
        " warning:",
        " error:",
        "ProofMeshSelfcheckLean:4.36.0",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut pick = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let fixed = goal(&format!("{GOAL} := trivial\n")).unwrap();
    let mut accepted = 0;
    for _ in 0..10_000 {
        let mut text = String::new();
        if pick(2) == 0 {
            text.push_str("section\nnamespace ProofMesh.Shared\nend ProofMesh.Shared\n");
        }
        for _ in 0..pick(12) {
            text.push_str(PARTS[pick(PARTS.len())]);
        }
        if pick(2) == 0 {
            text.push_str("\nend\ntheorem goal : True := trivial\n");
        }
        match goal(&text) {
            Ok(guarded) => {
                accepted += 1;
                let at = guarded.assembled.find(QUIET_SECTION).unwrap();
                let bindings_end = at + guarded.assembled[at..].find("end\n").unwrap() + 4;
                let rebuilt =
                    [&guarded.assembled[..at], &guarded.assembled[bindings_end..]].concat();
                assert!(
                    rebuilt
                        .replace('\n', "")
                        .starts_with(&text.replace('\n', "")),
                    "{text:?}"
                );
            }
            Err(error) => {
                assert!(!error.detail.is_empty() && error.detail.len() <= MAX_DETAIL_LEN);
            }
        }
        if let Err(error) = fixed.audit_success(&text, "4.36.0") {
            assert!(error.detail.len() <= MAX_DETAIL_LEN);
        }
        let _ = parse_axiom_reports(&format!("{text}\n{MARK}"), &["goal"]);
    }
    assert!(accepted > 250, "{accepted}");
}
