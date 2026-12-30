// @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
//! Mode-M admission for the opt-in DAG listener. Definitions go directly to
//! the center compiler, so accept a small positive grammar, not arbitrary Lean.
//! Proofs still pass the regular guard at assignment and closure review.

use pmev_contract::lane::valid_module_name;
use pmev_scheduler::dag_l2::{Plan, Role};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn check(plan: &Plan, sources: &BTreeMap<String, String>) -> Result<(), String> {
    // Reserve the proof constants up front, including those in later branches.
    // A proof module can never be an ancestor of a definitions module.
    let mut names = BTreeMap::new();
    for module in plan.modules() {
        for signature in &module.signatures {
            let name = crate::dag_driver::signature_constant_name(signature)
                .ok_or_else(|| format!("module {} is outside Mode-M", module.module_name))?;
            names.insert(name, module.module_name.as_str());
        }
    }
    let mut proofs = BTreeSet::new();
    for module in plan.modules() {
        // Plan::check_sources already checked the correspondence and all digests.
        let source = sources
            .get(&module.source_sha256)
            .ok_or_else(|| format!("missing source for module {}", module.module_name))?;
        if module.imports.iter().chain(&module.deps).any(|name| {
            let root = name.split('.').next().unwrap_or_default();
            root.eq_ignore_ascii_case("Lake") || root == "all"
        }) {
            return Err(format!("module {} is outside Mode-M", module.module_name));
        }
        let allowed = match module.role {
            Role::Definitions => {
                // Topological order alone does not grant access to siblings.
                // Track modules, not a fresh copy of all constants per branch.
                let mut visible = BTreeSet::new();
                let mut pending = vec![module];
                while let Some(parent) = pending.pop() {
                    if visible.insert(parent.module_name.as_str()) {
                        pending.extend(parent.deps.iter().filter_map(|name| plan.module(name)));
                    }
                }
                definitions(source, &module.module_name, &mut names, &visible)
            }
            Role::Proof => {
                // A source digest may be shared. Bound scanning to unique
                // sources, but always check each module's own seal signatures.
                (!proofs.insert(&module.source_sha256) || proof(source))
                    && module.signatures.iter().all(|s| signature(s))
            }
        };
        if !allowed {
            // Never echo source, signatures or options in diagnostics.
            return Err(format!("module {} is outside Mode-M", module.module_name));
        }
    }
    Ok(())
}

// One declaration per line. No binders, attributes, commands, syntax
// extensions or term elaborators. Only prior definition names can occur
// in expressions. Lean checks actual visibility, types and precedence.
fn definitions<'a>(
    source: &'a str,
    module: &'a str,
    names: &mut BTreeMap<&'a str, &'a str>,
    visible: &BTreeSet<&str>,
) -> bool {
    if !source.is_ascii()
        || source
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return false;
    }
    let mut any = false;
    for line in source.lines().filter(|line| !line.trim().is_empty()) {
        let Some(decl) = line.strip_prefix("def ") else {
            return false;
        };
        let Some((header, expr)) = decl.split_once(":=") else {
            return false;
        };
        let Some((name, ty)) = header.split_once(':') else {
            return false;
        };
        let name = name.trim();
        if !valid_module_name(name)
            || !proof(name)
            || !matches!(ty.trim(), "Nat" | "Int" | "Bool" | "Prop")
            || !expression(expr, names, visible)
            || names.insert(name, module).is_some()
        {
            return false;
        }
        any = true;
    }
    any
}

fn expression(expr: &str, names: &BTreeMap<&str, &str>, visible: &BTreeSet<&str>) -> bool {
    let mut atom = true;
    for token in expr.split_ascii_whitespace() {
        if atom {
            if !(matches!(token, "true" | "false" | "True" | "False")
                || token.bytes().all(|b| b.is_ascii_digit())
                || names
                    .get(token)
                    .is_some_and(|owner| visible.contains(owner)))
            {
                return false;
            }
        } else if !matches!(token, "+" | "-" | "*" | "=" | "<" | "<=" | "&&" | "||") {
            return false;
        }
        atom = !atom;
    }
    !atom
}

// The DAG has one fixed compiler policy even where guard_v2 would permit
// a bounded option or a local attribute. Check signatures independently:
// they are also used to generate downstream axiom-only seals.
fn proof(text: &str) -> bool {
    !text.contains(['#', '"', '«', '»', '`'])
        && ![
            "@[",
            "$(",
            "%[",
            "include_str",
            "simproc",
            "register_",
            "declare_",
        ]
        .iter()
        .any(|pattern| text.contains(pattern))
        && !text
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| {
                matches!(
                    word,
                    "module"
                        | "def"
                        | "opaque"
                        | "structure"
                        | "inductive"
                        | "notation"
                        | "abbrev"
                        | "prelude"
                        | "import"
                        | "instance"
                        | "set_option"
                        | "attribute"
                        | "initialize"
                        | "builtin_initialize"
                        | "unsafe"
                        | "partial"
                        | "axiom"
                        | "syntax"
                        | "macro"
                        | "elab"
                        | "run_cmd"
                        | "run_elab"
                        | "run_tac"
                        | "run_meta"
                        | "by_elab"
                        | "elab_rules"
                        | "macro_rules"
                        | "deriving"
                        | "sorry"
                        | "sorryAx"
                        | "admit"
                        | "native_decide"
                        | "IO"
                        | "Lake"
                        | "System"
                        | "Lean"
                        | "Meta"
                        | "Elab"
                        | "Process"
                        | "FS"
                        | "extern"
                        | "implemented_by"
                )
            })
}

fn signature(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        && !text.contains("--")
        && !text.contains("/-")
        && !text.contains(":=")
        && proof(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_m_accepts_only_declared_definitions_and_pure_expressions() {
        let mut names = BTreeMap::new();
        let visible = BTreeSet::from(["Big.Defs"]);
        assert!(definitions(
            "def Big.two : Nat := 1 + 1\n",
            "Big.Defs",
            &mut names,
            &visible,
        ));
        assert!(definitions(
            "def Big.ok : Prop := Big.two = 2\r\ndef Big.b : Bool := true\n",
            "Big.Defs",
            &mut names,
            &visible,
        ));
        for bad in [
            "",
            "module",
            "import all A",
            "set_option maxHeartbeats 0",
            "instance : Inhabited Nat := ⟨1⟩",
            "@[simp] def x : Nat := 1",
            "def x : Nat := by exact 1",
            "def x : Nat := Other.x",
            "def x : Nat := 1 +",
            "def x : Nat := 1\ninitialize pure ()",
            "def x : Nat := 1 -- comment",
            "def x : Nat := 1\u{2028}#eval 1",
            "def x : Nat := 1; #eval 1",
            "unsafe def x : Nat := 0",
            "def x : IO Unit := pure ()",
            "syntax \"m\" : term",
            "run_cmd pure ()",
            "import Lake\nopen Lake DSL",
        ] {
            assert!(
                !definitions(bad, "Big.Defs", &mut BTreeMap::new(), &visible),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn mode_m_definition_scope_follows_imports_not_manifest_order() {
        use serde_json::json;
        use sha2::{Digest, Sha256};

        let run = |deps: &[&str], declaration: &str| {
            let mut sources = BTreeMap::new();
            let mut add = |body: &str| {
                let hash = hex::encode(Sha256::digest(body.as_bytes()));
                sources.insert(hash.clone(), body.to_owned());
                hash
            };
            let manifest = json!({
                "schema_version": 1, "root": "Big.Root",
                "modules": [
                    {"module_name": "Big.A", "role": "definitions", "imports": ["Init"],
                        "source_sha256": add("def Big.two : Nat := 2")},
                    {"module_name": "Big.B", "role": "definitions", "deps": ["Big.A"],
                        "source_sha256": add("def Big.zero : Nat := 0")},
                    {"module_name": "Big.C", "role": "definitions", "imports": ["Init"],
                        "source_sha256": add(declaration), "deps": deps},
                    {"module_name": "Big.Root", "role": "proof", "deps": ["Big.B", "Big.C"],
                        "signatures": ["theorem Big.t : True"],
                        "source_sha256": add("theorem Big.t : True := trivial")}
                ]
            });
            let plan = Plan::parse(&manifest.to_string()).unwrap();
            plan.check_sources(&sources).unwrap();
            check(&plan, &sources)
        };
        let body = "def Big.four : Nat := Big.two + Big.two";
        assert!(run(&["Big.B"], body).is_ok());
        assert!(run(&["Big.A"], body).is_ok());
        assert!(run(&[], body).is_err());
        assert!(run(&[], "def Big.t : Nat := 3").is_err());
        assert!(run(&[], "def Big.two : Nat := 5").is_err());
    }

    #[test]
    fn mode_m_rejects_commands_in_proofs_and_seal_signatures() {
        assert!(signature("theorem Big.t : 2 + 2 = 4"));
        assert!(proof("theorem Big.t : True := by\n  trivial\n"));
        for bad in [
            "set_option maxHeartbeats 5",
            "@[simp]",
            "module",
            "instance",
            "run_tac",
            "admit",
            "sorryAx",
            "native_decide",
            "$(x)",
            "include_str",
            "by_elab",
            "def",
            "#eval 1",
            "import all Big.X",
            "Lake",
            "initialize",
        ] {
            assert!(!proof(bad));
            assert!(!signature(&format!("theorem Big.t : True {bad}")));
        }
        assert!(!signature("theorem Big.t : True\naxiom extra : False"));
        assert!(!signature("theorem Big.t : True /-"));
        assert!(!signature("theorem Big.t : True\u{2028}end"));
        assert!(!signature("theorem Big.t : True := by trivial"));
    }
}
