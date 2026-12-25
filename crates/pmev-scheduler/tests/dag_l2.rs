//! 模块依赖图的纯逻辑：恶意清单、伪造上游、部分失败、闭包复核与重启恢复。

use pmev_contract::pm_v1::{FailureClass, LeanPayload, Request};
use pmev_scheduler::dag_l2::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const DEFS: &str = "def Big.two : Nat := 2\n";

fn sha(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn proof(name: &str, deps: &[&str]) -> Module {
    let signature = format!("theorem {name}.main : Big.two = 2");
    Module {
        module_name: name.into(),
        role: Role::Proof,
        source_sha256: sha(&format!("{signature} := rfl\n")),
        deps: deps.iter().map(|d| (*d).into()).collect(),
        imports: BTreeSet::from(["Init".into()]),
        signatures: vec![signature],
    }
}

fn definitions(name: &str, deps: &[&str]) -> Module {
    Module {
        role: Role::Definitions,
        source_sha256: sha(DEFS),
        signatures: Vec::new(),
        ..proof(name, deps)
    }
}

/// Root 只直接依赖 B；A 与 Defs 是间接上游。Side 与 B 互不依赖。
fn manifest() -> Manifest {
    Manifest {
        schema_version: 1,
        root: "Big.Root".into(),
        modules: vec![
            proof("Big.Root", &["Big.B", "Big.Side"]),
            proof("Big.B", &["Big.A"]),
            proof("Big.Side", &["Big.Defs"]),
            proof("Big.A", &["Big.Defs"]),
            definitions("Big.Defs", &[]),
        ],
    }
}

fn parse(manifest: &Manifest) -> Result<Plan, ManifestError> {
    Plan::parse(&serde_json::to_string(manifest).unwrap())
}

fn plan() -> Plan {
    parse(&manifest()).unwrap()
}

fn source_of(module: &Module) -> String {
    match module.role {
        Role::Definitions => DEFS.into(),
        Role::Proof => format!("{} := rfl\n", module.signatures[0]),
    }
}

fn sources(manifest: &Manifest) -> BTreeMap<String, String> {
    let all = manifest.modules.iter().map(source_of);
    all.map(|s| (sha(&s), s)).collect()
}

fn kind(theorem: &str) -> String {
    sha(&format!("type of {theorem}"))
}

/// 诚实的中心对该模块给出的完整闭包证书（决策 D39：assumed 恒为空）。
fn certificate(plan: &Plan, progress: &Progress, name: &str) -> Certificate {
    let theorems = plan.module(name).unwrap().signatures.iter().map(|s| {
        let theorem = s.split(' ').nth(1).unwrap().to_owned();
        let kind = kind(&theorem);
        (theorem, kind)
    });
    Certificate {
        module_name: name.into(),
        artifact_sha256: sha(&format!("artifact of {name}")),
        dependencies: progress.order(plan, name).unwrap().dependencies,
        theorems: theorems.collect(),
        axioms: ["propext".into()].into(),
        assumed: BTreeMap::new(),
    }
}

fn seal(plan: &Plan, progress: &mut Progress, name: &str) {
    progress.start(plan, name).unwrap();
    let certificate = certificate(plan, progress, name);
    progress.seal(plan, &certificate).unwrap();
}

fn sealed(plan: &Plan) -> Progress {
    let mut progress = Progress::new(plan);
    while let Some(name) = progress.ready(plan).first().copied() {
        seal(plan, &mut progress, name);
    }
    progress
}

fn closure(plan: &Plan) -> ClosureCertificate {
    ClosureCertificate {
        manifest_sha256: plan.manifest_sha256().into(),
        definitions: [("Big.Defs".into(), sha("artifact of Big.Defs"))].into(),
        theorems: [("Big.Root.main".into(), kind("Big.Root.main"))].into(),
        axioms: ["Quot.sound".into(), "propext".into()].into(),
    }
}

#[test]
fn modules_come_after_their_dependencies() {
    let plan = plan();
    let order: Vec<_> = plan.modules().map(|m| m.module_name.as_str()).collect();
    // 并列时按清单中的先后。
    assert_eq!(
        order,
        ["Big.Defs", "Big.Side", "Big.A", "Big.B", "Big.Root"]
    );
    assert_eq!(plan.root().module_name, "Big.Root");
    let text = serde_json::to_string(&manifest()).unwrap();
    assert_eq!(plan.manifest_sha256(), sha(&text));
    assert_eq!(
        plan.assemble("Big.B", "theorem x").unwrap(),
        "import Big.A\nimport Init\ntheorem x"
    );
}

#[test]
fn bad_manifests_are_refused() {
    use ManifestError as E;
    type Change = fn(&mut Manifest);
    let cases: &[(Change, E)] = &[
        (|m| m.schema_version = 2, E::UnsupportedVersion),
        (|m| m.modules.clear(), E::ModuleCount),
        (|m| m.root = "Big.Gone".into(), E::MissingRoot),
        (|m| m.root = "Big.Defs".into(), E::RootIsNotAProof),
        // 环：不经过根、自环和整圈。
        (|m| m.modules[3].deps.push("Big.B".into()), E::Cycle),
        (|m| m.modules[1].deps.push("Big.Root".into()), E::Cycle),
        (
            |m| m.modules[3].deps.push("Big.A".into()),
            E::InvalidDependency("Big.A".into()),
        ),
        (
            |m| m.modules[3].deps.push("Big.Defs".into()),
            E::InvalidDependency("Big.A".into()),
        ),
        (
            |m| m.modules[3].deps.push("Big.Gone".into()),
            E::MissingDependency {
                module: "Big.A".into(),
                dependency: "Big.Gone".into(),
            },
        ),
        (
            |m| m.modules[3].deps.push("x\ny".repeat(9_999)),
            E::MissingDependency {
                module: "Big.A".into(),
                dependency: "an invalid name".into(),
            },
        ),
        (
            |m| m.modules[4].deps.push("Big.A".into()),
            E::DefinitionNeedsProof("Big.Defs".into()),
        ),
        (
            |m| m.modules.push(proof("Big.Extra", &["Big.Defs"])),
            E::Unreachable("Big.Extra".into()),
        ),
        // 重名，含只差大小写的。
        (
            |m| m.modules.push(proof("Big.A", &[])),
            E::DuplicateModule("Big.A".into()),
        ),
        (
            |m| m.modules.push(proof("big.a", &[])),
            E::DuplicateModule("big.a".into()),
        ),
        (
            |m| m.modules[1].signatures = m.modules[3].signatures.clone(),
            E::DuplicateConstant("Big.A.main".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "theorem propext : False".into(),
            E::DuplicateConstant("propext".into()),
        ),
        // 冒用库的名字，或与外部 import 同一首段。
        (
            |m| m.modules.push(proof("Mathlib.Extra", &[])),
            E::ReservedName("Mathlib.Extra".into()),
        ),
        (
            |m| m.modules.push(proof("MATHLIB", &[])),
            E::ReservedName("MATHLIB".into()),
        ),
        (
            |m| {
                m.modules[1].imports.insert("Big.Installed".into());
            },
            E::ReservedName("Big.Root".into()),
        ),
        (|m| m.modules[1].module_name = "../B".into(), E::InvalidName),
        (
            |m| m.modules[1].module_name = "Big.NUL".into(),
            E::InvalidName,
        ),
        (
            |m| m.modules[1].module_name = "Big.com1".into(),
            E::InvalidName,
        ),
        (
            |m| m.modules[1].source_sha256 = "AB".repeat(32),
            E::InvalidDigest("Big.B".into()),
        ),
        // 头部为空会让源码开头的 prelude 生效。
        (
            |m| m.modules[4].imports.clear(),
            E::InvalidImports("Big.Defs".into()),
        ),
        (
            |m| {
                m.modules[1].imports.insert("Init\nimport Evil".into());
            },
            E::InvalidImports("Big.B".into()),
        ),
        (
            |m| m.modules[1].signatures.clear(),
            E::InvalidSignatures("Big.B".into()),
        ),
        (
            |m| m.modules[4].signatures.push("theorem Big.x : True".into()),
            E::InvalidSignatures("Big.Defs".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "axiom Big.B.main : False".into(),
            E::InvalidSignatures("Big.B".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "theorem «Big» : True".into(),
            E::InvalidSignatures("Big.B".into()),
        ),
        (
            |m| m.modules[1].signatures[0] = "theorem Big.".into(),
            E::InvalidSignatures("Big.B".into()),
        ),
    ];
    for (i, (change, expected)) in cases.iter().enumerate() {
        let mut bad = manifest();
        change(&mut bad);
        let error = parse(&bad).unwrap_err();
        assert_eq!(error, *expected, "case {i}");
        assert!(error.to_string().len() < 700);
    }
}

#[test]
fn malformed_text_is_refused() {
    let good = serde_json::to_string(&manifest()).unwrap();
    let extra = good.replacen('{', "{\"x\":1,", 1);
    let role = good.replacen("\"definitions\"", "\"trusted\"", 1);
    let deep = "[".repeat(200_000);
    for text in ["", "{}", "null", &good[1..], &extra, &role, &deep] {
        assert_eq!(Plan::parse(text).unwrap_err(), ManifestError::Malformed);
    }
    let padded = good.clone() + &" ".repeat(MAX_MANIFEST_BYTES - good.len());
    assert!(Plan::parse(&padded).is_ok());
    assert_eq!(
        Plan::parse(&(padded + " ")).unwrap_err(),
        ManifestError::TooLarge
    );
}

/// 一条长链，每个模块最多再依赖前面的 `fan` 个。
fn chain(length: usize, fan: usize) -> Manifest {
    let name = |i: usize| format!("Big.M{i}");
    let modules = (0..length).map(|i| {
        let deps: Vec<String> = (i.saturating_sub(fan)..i).map(name).collect();
        proof(
            &name(i),
            &deps.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    });
    Manifest {
        schema_version: 1,
        root: name(length - 1),
        // 倒序列出，拓扑排序不能依赖清单的次序。
        modules: modules.rev().collect(),
    }
}

#[test]
fn limits_are_exact() {
    let plan = parse(&chain(MAX_MODULES, 1)).unwrap();
    assert_eq!(plan.modules().next().unwrap().module_name, "Big.M0");
    assert_eq!(
        parse(&chain(MAX_MODULES + 1, 1)).unwrap_err(),
        ManifestError::ModuleCount
    );

    // 8 + ... 使边数恰为上限：去掉前几个模块缺的，再补齐。
    let mut dense = chain(1_000, 9);
    let edges = |m: &Manifest| m.modules.iter().map(|m| m.deps.len()).sum::<usize>();
    let mut i = 0;
    while edges(&dense) > MAX_EDGES {
        dense.modules[i].deps.remove(0);
        i += 1;
    }
    assert_eq!(edges(&dense), MAX_EDGES);
    assert!(parse(&dense).is_ok());
    dense.modules[0].deps.insert(0, "Big.M0".into());
    assert_eq!(parse(&dense).unwrap_err(), ManifestError::TooManyEdges);
}

/// 定理数到上限、名字到最长时，进度仍不超过存储层的 2 MiB。
#[test]
fn the_largest_progress_fits_the_store() {
    let mut large = chain(32, 1);
    for (i, module) in large.modules.iter_mut().enumerate() {
        module.signatures = (0..128)
            .map(|j| format!("theorem {:x<256} : True", format!("t{i}_{j}_")))
            .collect();
    }
    let plan = parse(&large).unwrap();
    let progress = sealed(&plan);
    assert!(!progress.awaits_closure());
    assert_eq!(progress.outcome(&plan), Some(DagOutcome::Complete));
    assert!(progress.closure_sha256(&plan).is_some());
    let text = progress.to_json();
    // 失败说明最多再占几十 KiB：条数、长度都有上限，也不含需要长转义的控制字符。
    assert!(text.len() > 1_000_000 && text.len() < 2 * 1_024 * 1_024);
    assert_eq!(Progress::from_json(&plan, &text).unwrap(), progress);

    large.modules.push(proof("Big.One", &[]));
    assert_eq!(parse(&large).unwrap_err(), ManifestError::TooManyTheorems);
}

#[test]
fn sources_match_the_manifest() {
    let (manifest, plan) = (manifest(), plan());
    let good = sources(&manifest);
    assert_eq!(plan.check_sources(&good), Ok(()));

    let digest = manifest.modules[1].source_sha256.clone();
    let mut missing = good.clone();
    missing.remove(&digest);
    assert_eq!(
        plan.check_sources(&missing),
        Err(ManifestError::MissingSource("Big.B".into()))
    );
    let mut unused = good.clone();
    unused.insert(sha("x"), "x".into());
    assert_eq!(
        plan.check_sources(&unused),
        Err(ManifestError::UnusedSource)
    );
    let mut swapped = good.clone();
    swapped.insert(digest.clone(), "theorem Big.B.main : False := sorry".into());
    assert_eq!(
        plan.check_sources(&swapped),
        Err(ManifestError::SourceMismatch)
    );
    for bad in ["".to_owned(), "a\0".into(), "a".repeat(2 * 1_024 * 1_024)] {
        let mut large = good.clone();
        large.insert(digest.clone(), bad);
        assert_eq!(
            plan.check_sources(&large),
            Err(ManifestError::SourceTooLarge)
        );
    }
}

#[test]
fn sources_cannot_import_on_their_own() {
    for (text, refused) in [
        ("import Mathlib.Evil\ntheorem x", true),
        ("/- c -/import Mathlib.Evil", true),
        ("-- an import in a comment", true),
        ("def important := 1", false),
        ("def my_import := 1", false),
    ] {
        let mut manifest = manifest();
        manifest.modules[4].source_sha256 = sha(text);
        let mut sources = sources(&manifest);
        sources.remove(&sha(DEFS));
        sources.insert(sha(text), text.into());
        let expected = if refused {
            Err(ManifestError::ImportInSource("Big.Defs".into()))
        } else {
            Ok(())
        };
        assert_eq!(
            parse(&manifest).unwrap().check_sources(&sources),
            expected,
            "{text}"
        );
    }
}

/// 根的承诺覆盖它在别的模块里引用到的定义与命题，而不受证明写法影响。
#[test]
fn the_root_seal_covers_every_statement_and_definition() {
    let root = |m: &Manifest| parse(m).unwrap().seal("Big.Root").unwrap();
    let base = root(&manifest());
    let mut other_proof = manifest();
    other_proof.modules[3].source_sha256 = sha("another proof");
    assert_eq!(root(&other_proof), base);

    type Change = fn(&mut Manifest);
    let changes: [Change; 5] = [
        |m| m.modules[4].source_sha256 = sha("def Big.two : Nat := 3"),
        |m| m.modules[3].signatures[0] += " ",
        |m| m.modules[2].signatures[0] += " ",
        |m| {
            m.modules[4].imports.insert("Mathlib".into());
        },
        |m| m.modules[1].deps.push("Big.Side".into()),
    ];
    let mut seen = BTreeSet::from([base]);
    for change in changes {
        let mut changed = manifest();
        change(&mut changed);
        assert!(seen.insert(root(&changed)));
    }
}

#[test]
fn modules_wait_for_all_their_dependencies() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    assert_eq!(progress.ready(&plan), ["Big.Defs"]);
    assert_eq!(progress.start(&plan, "Big.A"), Err(ProgressError::NotReady));
    assert_eq!(progress.order(&plan, "Big.A"), None);
    assert_eq!(progress.assumptions(&plan, "Big.A"), None);
    assert_eq!(
        progress.start(&plan, "Big.Gone"),
        Err(ProgressError::UnknownModule)
    );

    seal(&plan, &mut progress, "Big.Defs");
    assert_eq!(progress.ready(&plan), ["Big.Side", "Big.A"]);
    progress.start(&plan, "Big.A").unwrap();
    progress.start(&plan, "Big.A").unwrap();
    assert_eq!(progress.ready(&plan), ["Big.Side"]);
    assert_eq!(progress.running(&plan), ["Big.A"]);
    seal(&plan, &mut progress, "Big.A");
    seal(&plan, &mut progress, "Big.B");
    assert_eq!(
        progress.start(&plan, "Big.Root"),
        Err(ProgressError::NotReady)
    );
    seal(&plan, &mut progress, "Big.Side");
    let order = progress.order(&plan, "Big.Root").unwrap();
    let names: Vec<_> = order.dependencies.keys().map(String::as_str).collect();
    assert_eq!(names, ["Big.A", "Big.B", "Big.Defs", "Big.Side"]);
}

/// 伪造上游与 D39 封口公理收紧：换产物、漏报、多报，或携带任何非空 `assumed`。
#[test]
fn forged_dependencies_are_refused() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    for name in ["Big.Defs", "Big.Side", "Big.A"] {
        seal(&plan, &mut progress, name);
    }
    progress.start(&plan, "Big.B").unwrap();
    // 合成器仍可经 assumptions 查询上游已封口定理的类型摘要用于替换与核对。
    let expected_type = kind("Big.A.main");
    assert_eq!(
        progress.assumptions(&plan, "Big.B"),
        Some(BTreeMap::from([("Big.A.main", expected_type.as_str())]))
    );
    let good = certificate(&plan, &progress, "Big.B");
    // 间接上游 Defs 也在内，无关的 Side 不在；按 D39 assumed 必须为空。
    assert_eq!(good.dependencies.len(), 2);
    assert!(good.assumed.is_empty());

    use ProgressError as E;
    type Change = fn(&mut Certificate);
    let cases: &[(Change, E)] = &[
        (
            |c| {
                c.dependencies.insert("Big.A".into(), sha("forged"));
            },
            E::DependencyMismatch,
        ),
        (
            |c| {
                c.dependencies.remove("Big.Defs");
            },
            E::DependencyMismatch,
        ),
        (
            |c| {
                c.dependencies
                    .insert("Big.Side".into(), sha("artifact of Big.Side"));
            },
            E::DependencyMismatch,
        ),
        // D39：即使名字和类型都与上游已封口定理完全一致，非空 assumed 也一律拒绝。
        (
            |c| {
                c.assumed.insert("Big.A.main".into(), kind("Big.A.main"));
            },
            E::UnexpectedAxiom,
        ),
        // 名字对，类型不对。
        (
            |c| {
                c.assumed.insert("Big.A.main".into(), sha("False"));
            },
            E::UnexpectedAxiom,
        ),
        // 已封口，但不是 B 的上游。
        (
            |c| {
                c.assumed
                    .insert("Big.Side.main".into(), kind("Big.Side.main"));
            },
            E::UnexpectedAxiom,
        ),
        // 不按前缀放行，也不能假设自己。
        (
            |c| {
                c.assumed.insert("Big.A.main.x".into(), kind("Big.A.main"));
            },
            E::UnexpectedAxiom,
        ),
        (
            |c| {
                c.assumed.insert("Big.B.main".into(), kind("Big.B.main"));
            },
            E::UnexpectedAxiom,
        ),
        (
            |c| {
                c.axioms.insert("sorryAx".into());
            },
            E::UnexpectedAxiom,
        ),
        // 封口命题不能混进内核公理一栏绕过类型比对。
        (
            |c| {
                c.axioms.insert("Big.A.main".into());
            },
            E::UnexpectedAxiom,
        ),
        (|c| c.theorems.clear(), E::TheoremMismatch),
        (
            |c| {
                c.theorems.insert("Big.B.extra".into(), kind("x"));
            },
            E::TheoremMismatch,
        ),
        (
            |c| {
                c.theorems.insert("Big.B.main".into(), "x".into());
            },
            E::InvalidCertificate,
        ),
        (|c| c.artifact_sha256 = "x".into(), E::InvalidCertificate),
        (|c| c.module_name = "Big.Gone".into(), E::UnknownModule),
        (|c| c.module_name = "Big.A".into(), E::TheoremMismatch),
    ];
    let before = progress.clone();
    for (i, (change, expected)) in cases.iter().enumerate() {
        let mut bad = good.clone();
        change(&mut bad);
        assert_eq!(progress.seal(&plan, &bad), Err(*expected), "case {i}");
        assert_eq!(progress, before, "case {i}");
    }
    progress.seal(&plan, &good).unwrap();
    progress.seal(&plan, &good).unwrap();

    // 已封口的结论不能被改写。
    let mut other = good.clone();
    other.artifact_sha256 = sha("other");
    assert_eq!(progress.seal(&plan, &other), Err(E::Conflict));
    let mut other = good;
    other.theorems.insert("Big.B.main".into(), kind("other"));
    assert_eq!(progress.seal(&plan, &other), Err(E::Conflict));
    assert_eq!(
        progress.fail(&plan, "Big.B", FailureClass::ProofRejected, ""),
        Err(E::Conflict)
    );
}

#[test]
fn sealing_needs_a_started_module() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    let certificate = certificate(&plan, &progress, "Big.Defs");
    assert_eq!(
        progress.seal(&plan, &certificate),
        Err(ProgressError::NotRunning)
    );
    assert_eq!(
        progress.fail(&plan, "Big.Defs", FailureClass::Timeout, ""),
        Err(ProgressError::NotRunning)
    );
}

/// 构造一份 D30 遗留格式的快照：全部模块已封口但 `closure` 仍为 `pending`。
fn legacy_pending_closure(plan: &Plan) -> Progress {
    let complete = sealed(plan);
    let mut value: serde_json::Value = serde_json::from_str(&complete.to_json()).unwrap();
    value["closure"] = serde_json::json!("pending");
    Progress::from_json(plan, &value.to_string()).unwrap()
}

/// D39：根模块自身以完整闭包证书封口时即直接闭环，无需第二轮内核复核；
/// 同时继续拒绝伪造证书，并兼容遗留 `closure = pending` 快照。
#[test]
fn completion_needs_the_closure_review() {
    let plan = plan();
    let mut early = Progress::new(&plan);
    for name in ["Big.Defs", "Big.Side", "Big.A", "Big.B"] {
        seal(&plan, &mut early, name);
    }
    // 根模块尚未封口：整体仍未完成，不能提前 close。
    assert!(!early.awaits_closure());
    assert_eq!(early.outcome(&plan), None);
    assert_eq!(early.closure_sha256(&plan), None);
    assert_eq!(
        early.close(&plan, &closure(&plan)),
        Err(ProgressError::NotReady)
    );
    assert_eq!(
        early.fail_closure(FailureClass::ResourceLimit),
        Err(ProgressError::NotReady)
    );

    // 根模块携带非空 assumed 时不得封口，也不得闭环。
    early.start(&plan, "Big.Root").unwrap();
    let root_cert = certificate(&plan, &early, "Big.Root");
    let mut bad_root = root_cert.clone();
    bad_root
        .assumed
        .insert("Big.B.main".into(), kind("Big.B.main"));
    assert_eq!(
        early.seal(&plan, &bad_root),
        Err(ProgressError::UnexpectedAxiom)
    );
    assert_eq!(early.outcome(&plan), None);
    assert_eq!(early.closure_sha256(&plan), None);

    // 根模块以合法完整闭包证书（assumed 为空、仅标准内核公理）封口后，直接达成 Complete。
    early.seal(&plan, &root_cert).unwrap();
    early.seal(&plan, &root_cert).unwrap();
    assert_eq!(early.outcome(&plan), Some(DagOutcome::Complete));
    assert!(!early.awaits_closure());
    assert_eq!(
        early.closure_sha256(&plan),
        Some(root_cert.artifact_sha256.as_str())
    );
    assert_eq!(
        early.fail_closure(FailureClass::ResourceLimit),
        Err(ProgressError::Conflict)
    );

    // `ClosureCertificate::from_root` 与 `close_from_root` 直接复用根证书且校验不变量。
    let derived = ClosureCertificate::from_root(&plan, &root_cert).unwrap();
    assert_eq!(derived.manifest_sha256, plan.manifest_sha256());
    assert_eq!(derived.definitions, closure(&plan).definitions);
    assert_eq!(derived.theorems, root_cert.theorems);
    early.close(&plan, &derived).unwrap();
    early.close_from_root(&plan, &root_cert).unwrap();
    assert_eq!(
        ClosureCertificate::from_root(&plan, &bad_root),
        Err(ProgressError::UnexpectedAxiom)
    );
    let mut wrong_artifact = root_cert.clone();
    wrong_artifact.artifact_sha256 = sha("other-root-closure");
    assert_eq!(
        early.close_from_root(&plan, &wrong_artifact),
        Err(ProgressError::Conflict)
    );
    let mut non_root_cert = root_cert.clone();
    non_root_cert.module_name = "Big.B".into();
    assert_eq!(
        ClosureCertificate::from_root(&plan, &non_root_cert),
        Err(ProgressError::InvalidCertificate)
    );

    // 遗留 `closure = pending` 快照仍必须逐项校验闭包证书后才可关闭。
    let mut progress = legacy_pending_closure(&plan);
    assert!(progress.awaits_closure());
    assert_eq!(progress.outcome(&plan), None);
    assert_eq!(progress.closure_sha256(&plan), None);
    use ProgressError as E;
    type Change = fn(&mut ClosureCertificate);
    let cases: &[(Change, E)] = &[
        (|c| c.manifest_sha256 = sha("x"), E::DependencyMismatch),
        (|c| c.definitions.clear(), E::DependencyMismatch),
        (
            |c| {
                c.definitions.insert("Big.Defs".into(), sha("x"));
            },
            E::DependencyMismatch,
        ),
        (
            |c| {
                c.theorems.insert("Big.Root.main".into(), kind("True"));
            },
            E::TheoremMismatch,
        ),
        (|c| c.theorems.clear(), E::TheoremMismatch),
        // 闭包里不得再剩封口公理，哪怕是如实封口的。
        (
            |c| {
                c.axioms.insert("Big.A.main".into());
            },
            E::UnexpectedAxiom,
        ),
        (
            |c| {
                c.axioms.insert("sorryAx".into());
            },
            E::UnexpectedAxiom,
        ),
    ];
    for (i, (change, expected)) in cases.iter().enumerate() {
        let mut bad = closure(&plan);
        change(&mut bad);
        assert_eq!(progress.close(&plan, &bad), Err(*expected), "case {i}");
        assert_eq!(progress.outcome(&plan), None, "case {i}");
        // 即使在已通过根封口自动闭环的进度上，伪造的闭包证书同样被拒。
        assert_eq!(early.close(&plan, &bad), Err(*expected), "early case {i}");
    }

    let mut limited = progress.clone();
    limited.fail_closure(FailureClass::ResourceLimit).unwrap();
    limited.fail_closure(FailureClass::ResourceLimit).unwrap();
    let fault = |class| {
        Some(DagOutcome::Fault {
            module: None,
            class,
        })
    };
    assert_eq!(limited.outcome(&plan), fault(FailureClass::ResourceLimit));
    assert_eq!(limited.close(&plan, &closure(&plan)), Err(E::Conflict));

    // 中心自相矛盾时不能把责任算到证明上。
    let mut contradicted = progress.clone();
    contradicted
        .fail_closure(FailureClass::ProofRejected)
        .unwrap();
    assert_eq!(
        contradicted.outcome(&plan),
        fault(FailureClass::Environment)
    );

    // 遗留快照可经 `close_from_root` 直接用根证书关闭。
    let mut via_root = progress.clone();
    via_root.close_from_root(&plan, &root_cert).unwrap();
    assert_eq!(via_root.outcome(&plan), Some(DagOutcome::Complete));
    assert_eq!(
        via_root.closure_sha256(&plan),
        Some(root_cert.artifact_sha256.as_str())
    );

    progress.close(&plan, &closure(&plan)).unwrap();
    progress.close(&plan, &closure(&plan)).unwrap();
    assert_eq!(progress.outcome(&plan), Some(DagOutcome::Complete));
    assert!(!progress.awaits_closure());
    assert_eq!(
        progress.fail_closure(FailureClass::ResourceLimit),
        Err(E::Conflict)
    );
}

#[test]
fn a_failure_stops_new_work_and_the_order_of_reports_does_not_matter() {
    let plan = plan();
    let mut start = Progress::new(&plan);
    seal(&plan, &mut start, "Big.Defs");
    start.start(&plan, "Big.A").unwrap();
    start.start(&plan, "Big.Side").unwrap();

    let reports = [
        ("Big.A", FailureClass::Timeout),
        ("Big.Side", FailureClass::ProofRejected),
    ];
    let mut outcomes = Vec::new();
    for reversed in [false, true] {
        let mut progress = start.clone();
        let mut reports = reports;
        if reversed {
            reports.reverse();
        }
        for (i, (name, class)) in reports.into_iter().enumerate() {
            progress.fail(&plan, name, class, "").unwrap();
            progress.fail(&plan, name, class, "").unwrap();
            assert!(progress.ready(&plan).is_empty());
            if i == 0 && class == FailureClass::Timeout {
                // Side 可能还会被拒，先不下结论。
                assert_eq!(progress.outcome(&plan), None);
                assert_eq!(progress.running(&plan), ["Big.Side"]);
            }
        }
        assert!(progress
            .statuses(&plan)
            .contains(&("Big.Root", ModuleStatus::Skipped)));
        assert!(!progress.awaits_closure());
        outcomes.push(progress.outcome(&plan));
    }
    let rejected = Some(DagOutcome::Rejected {
        module: "Big.Side".into(),
    });
    assert_eq!(outcomes, [rejected.clone(), rejected]);

    // 在途模块可以正常收尾，但救不回整体。
    let mut progress = start;
    progress
        .fail(&plan, "Big.A", FailureClass::ResourceLimit, "")
        .unwrap();
    let late = certificate(&plan, &progress, "Big.Side");
    progress.seal(&plan, &late).unwrap();
    assert_eq!(
        progress.outcome(&plan),
        Some(DagOutcome::Fault {
            module: Some("Big.A".into()),
            class: FailureClass::ResourceLimit
        })
    );
    assert_eq!(
        progress.fail(&plan, "Big.A", FailureClass::Timeout, ""),
        Err(ProgressError::Conflict)
    );
}

#[test]
fn an_expired_dag_waits_for_nothing_but_keeps_what_was_decided() {
    let plan = plan();
    let mut start = Progress::new(&plan);
    assert_eq!(start.started_at_ms(), None);
    start.start_clock(7);
    start.start_clock(9);
    assert_eq!(start.started_at_ms(), Some(7));
    seal(&plan, &mut start, "Big.Defs");
    start.start(&plan, "Big.A").unwrap();
    let timeout = Some(DagOutcome::Fault {
        module: None,
        class: FailureClass::Timeout,
    });

    let mut late = start.clone();
    late.expire(&plan);
    late = Progress::from_json(&plan, &late.to_json()).unwrap();
    assert_eq!(late.outcome(&plan), timeout);
    assert!(late.ready(&plan).is_empty());
    assert_eq!(late.running(&plan), ["Big.A"]);
    assert_eq!(late.start(&plan, "Big.Side"), Err(ProgressError::NotReady));

    // 已知的故障比“到期”更具体；已定的结局到期后不变。
    let mut fault = start.clone();
    fault.start(&plan, "Big.Side").unwrap();
    let class = FailureClass::ResourceLimit;
    fault.fail(&plan, "Big.A", class, "").unwrap();
    assert_eq!(fault.outcome(&plan), None);
    fault.expire(&plan);
    let module = Some("Big.A".into());
    assert_eq!(
        fault.outcome(&plan),
        Some(DagOutcome::Fault { module, class })
    );
    let mut rejected = start;
    rejected
        .fail(&plan, "Big.A", FailureClass::ProofRejected, "")
        .unwrap();
    let mut complete = sealed(&plan);
    for progress in [&mut rejected, &mut complete] {
        let before = progress.clone();
        progress.expire(&plan);
        assert_eq!(*progress, before);
    }

    // 根模块正在执行时到期，晚到的根封口也不能把超时改写为 Complete。
    let mut racing = Progress::new(&plan);
    for name in ["Big.Defs", "Big.Side", "Big.A", "Big.B"] {
        seal(&plan, &mut racing, name);
    }
    racing.start(&plan, "Big.Root").unwrap();
    let root_cert = certificate(&plan, &racing, "Big.Root");
    racing.expire(&plan);
    assert_eq!(racing.outcome(&plan), timeout);
    racing.seal(&plan, &root_cert).unwrap();
    assert_eq!(racing.outcome(&plan), timeout);
    assert_eq!(racing.closure_sha256(&plan), None);
    assert!(!racing.awaits_closure());
    assert_eq!(
        racing.close(&plan, &closure(&plan)),
        Err(ProgressError::Conflict)
    );

    let mut unreviewed = legacy_pending_closure(&plan);
    unreviewed.expire(&plan);
    assert_eq!(unreviewed.outcome(&plan), timeout);
    assert!(!unreviewed.awaits_closure());
    assert_eq!(
        unreviewed.close(&plan, &closure(&plan)),
        Err(ProgressError::Conflict)
    );
}

#[test]
fn central_attempts_are_limited_across_restarts() {
    let plan = plan();
    let mut progress = Progress::new(&plan);
    assert_eq!(
        progress.begin_compile(&plan, "Big.Defs"),
        Err(ProgressError::NotRunning)
    );
    progress.start(&plan, "Big.Defs").unwrap();
    for more in [true, true, true, false, false] {
        assert_eq!(progress.begin_compile(&plan, "Big.Defs"), Ok(more));
        progress = Progress::from_json(&plan, &progress.to_json()).unwrap();
    }
    assert_eq!(progress.begin_closure(), Err(ProgressError::NotReady));
    // 按 D39 封口根模块后已闭环，无需单独的闭包计次。
    let mut complete = sealed(&plan);
    assert_eq!(complete.begin_closure(), Err(ProgressError::NotReady));
    // 遗留未闭环快照仍保留闭包计次上限。
    let mut progress = legacy_pending_closure(&plan);
    for more in [true, true, true, false] {
        assert_eq!(progress.begin_closure(), Ok(more));
        progress = Progress::from_json(&plan, &progress.to_json()).unwrap();
    }
}

#[test]
fn failure_details_are_bounded() {
    let names: Vec<String> = (0..200).map(|i| format!("Big.M{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut modules = vec![proof("Big.Root", &names)];
    modules.extend(names.iter().map(|name| proof(name, &[])));
    let manifest = Manifest {
        modules,
        ..manifest()
    };
    let plan = parse(&manifest).unwrap();
    let mut progress = Progress::new(&plan);
    let detail = "\u{1}坏".repeat(200);
    assert_eq!(progress.ready(&plan).len(), names.len());
    for name in &names {
        progress.start(&plan, name).unwrap();
    }
    for name in &names {
        progress
            .fail(&plan, name, FailureClass::Timeout, &detail)
            .unwrap();
    }
    let kept: Vec<_> = names
        .iter()
        .filter_map(|name| progress.detail(&plan, name))
        .collect();
    assert_eq!(kept.len(), 64);
    assert!(kept
        .iter()
        .all(|d| d.len() == 256 && d.starts_with(" 坏 坏")));
    let text = progress.to_json();
    assert_eq!(Progress::from_json(&plan, &text), Ok(progress));
}

#[test]
fn progress_survives_a_restart_at_every_step() {
    let plan = plan();
    let reload = |p: &Progress| Progress::from_json(&plan, &p.to_json()).unwrap();
    let mut progress = reload(&Progress::new(&plan));
    while let Some(name) = progress.ready(&plan).first().copied() {
        progress.start(&plan, name).unwrap();
        progress = reload(&progress);
        // 在途的模块按同一份订单重派。
        assert_eq!(progress.running(&plan), [name]);
        seal(&plan, &mut progress, name);
        progress = reload(&progress);
    }
    let reloaded = reload(&progress);
    assert_eq!(reloaded.outcome(&plan), Some(DagOutcome::Complete));
    assert_eq!(
        reloaded.closure_sha256(&plan),
        Some(sha("artifact of Big.Root").as_str())
    );
}

#[test]
fn corrupt_progress_never_counts_as_sealed() {
    let plan = plan();
    let mut progress = sealed(&plan);
    progress.close(&plan, &closure(&plan)).unwrap();
    let good: serde_json::Value = serde_json::from_str(&progress.to_json()).unwrap();
    let bad = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut value = good.clone();
        change(&mut value);
        assert_ne!(value, good);
        assert_eq!(
            Progress::from_json(&plan, &value.to_string()),
            Err(ProgressError::Corrupt),
            "{value}"
        );
    };
    bad(&|v| v["schema_version"] = 2.into());
    bad(&|v| v["manifest_sha256"] = sha("x").into());
    bad(&|v| v["modules"].as_array_mut().unwrap().truncate(4));
    bad(&|v| v["extra"] = 1.into());
    // 上游未封口，下游却已封口；或仍有模块未封口，闭包却已通过。
    bad(&|v| v["modules"][4] = "waiting".into());
    bad(&|v| v["modules"][0] = "waiting".into());
    bad(&|v| v["modules"][0] = "building".into());
    bad(&|v| v["modules"][1]["sealed"]["artifact"] = "x".into());
    bad(&|v| v["modules"][1]["sealed"]["theorems"] = serde_json::json!({}));
    bad(&|v| v["modules"][1]["sealed"]["theorems"]["Big.B.main"] = "x".into());
    bad(&|v| v["central_attempts"] = serde_json::json!([]));
    bad(&|v| v["details"]["1"] = "of a sealed module".into());
    bad(&|v| v["details"]["9"] = "of no module".into());
    for text in ["", "{}", "null"] {
        assert_eq!(
            Progress::from_json(&plan, text),
            Err(ProgressError::Corrupt)
        );
    }
}

fn parent(manifest: &Manifest) -> LeanPayload {
    let source = serde_json::to_string(manifest).unwrap();
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "req-1".into(),
            project_id: "project".into(),
            bench_id: "lean4".into(),
            manifest_version: "m1".into(),
            work_id: "work".into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: DAG_CAPABILITY.into(),
            environment_id: "lean436".into(),
            content_sha256: sha(&source),
        },
        source,
        signatures: manifest.modules[0].signatures.clone(),
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: Some(manifest.root.clone()),
        allow_sorry: false,
        submitter_member_id: Some("member".into()),
    }
}

#[test]
fn module_jobs_are_bound_to_the_sealed_inputs() {
    let (manifest, plan) = (manifest(), plan());
    let parent = parent(&manifest);
    parent.validate().unwrap();
    let mut progress = Progress::new(&plan);
    let order = progress.order(&plan, "Big.Defs").unwrap();
    assert_eq!(module_payload(&plan, &parent, &order, DEFS), None);
    seal(&plan, &mut progress, "Big.Defs");

    let order = progress.order(&plan, "Big.A").unwrap();
    let source = source_of(&manifest.modules[3]);
    let job = module_payload(&plan, &parent, &order, &source).unwrap();
    job.validate().unwrap();
    assert_eq!(job.request.capability, MODULE_CAPABILITY);
    assert_eq!(
        job.source,
        format!("import Big.Defs\nimport Init\n{source}")
    );
    assert_eq!(job.request.content_sha256, sha(&job.source));
    assert_eq!(job.target_module.as_deref(), Some("Big.A"));
    assert_eq!(job.submitter_member_id, parent.submitter_member_id);
    assert_eq!(job.request.request_id, module_task_id(&parent, &order));
    assert_eq!(
        module_payload(&plan, &parent, &order, &source),
        Some(job.clone())
    );

    // 上游产物、父请求或模块变了，就是另一个任务。
    let id = |order: &Order, parent: &LeanPayload| {
        let payload = module_payload(&plan, parent, order, &source).unwrap();
        payload.request.request_id
    };
    let mut other = order.clone();
    other.dependencies.insert("Big.Defs".into(), sha("x"));
    let mut again = parent.clone();
    again.request.request_id = "req-2".into();
    let ids = BTreeSet::from([
        job.request.request_id,
        id(&other, &parent),
        id(&order, &again),
    ]);
    assert_eq!(ids.len(), 3);

    // 不属于这份清单的父请求，或换过的源码。
    again.request.content_sha256 = sha("x");
    assert_eq!(module_payload(&plan, &again, &order, &source), None);
    assert_eq!(module_payload(&plan, &parent, &order, "theorem x"), None);
}

/// 随机图与逐轮删除的朴素算法比对，再随机推进，检查不变量。
#[test]
fn random_graphs_agree_with_a_naive_model() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let (mut cyclic, mut complete, mut failed) = (0, 0, 0);
    for _ in 0..400 {
        let n = 2 + below(8) as usize;
        let name = |i: usize| format!("Big.M{i}");
        let mut edges = vec![BTreeSet::new(); n];
        for (i, list) in edges.iter_mut().enumerate() {
            for d in 0..n {
                // 多数边指向编号小的模块；少量反向边会造出环。
                let odds = if d < i { 3 } else { 40 };
                if d != i && (i == n - 1 || below(odds) == 0) {
                    list.insert(d);
                }
            }
        }
        let manifest = Manifest {
            schema_version: 1,
            root: name(n - 1),
            modules: (0..n)
                .map(|i| {
                    let deps: Vec<String> = edges[i].iter().map(|&d| name(d)).collect();
                    proof(
                        &name(i),
                        &deps.iter().map(String::as_str).collect::<Vec<_>>(),
                    )
                })
                .collect(),
        };
        let mut left: BTreeSet<usize> = (0..n).collect();
        while let Some(i) = left.iter().copied().find(|&i| edges[i].is_disjoint(&left)) {
            left.remove(&i);
        }
        let plan = match parse(&manifest) {
            Err(error) => {
                assert_eq!(error, ManifestError::Cycle);
                assert!(!left.is_empty());
                cyclic += 1;
                continue;
            }
            Ok(plan) => plan,
        };
        assert!(left.is_empty());

        let mut progress = Progress::new(&plan);
        let mut done = BTreeSet::new();
        loop {
            let ready = progress.ready(&plan);
            for module in &ready {
                let deps = &plan.module(module).unwrap().deps;
                assert!(deps.iter().all(|d| done.contains(d)));
            }
            for module in ready {
                progress.start(&plan, module).unwrap();
            }
            let running = progress.running(&plan);
            if running.is_empty() {
                break;
            }
            let module = running[below(running.len() as u64) as usize];
            if below(12) == 0 {
                progress
                    .fail(&plan, module, FailureClass::Timeout, "")
                    .unwrap();
            } else {
                seal(&plan, &mut progress, module);
                done.insert(module.to_owned());
            }
            progress = Progress::from_json(&plan, &progress.to_json()).unwrap();
        }
        assert!(!progress.awaits_closure());
        if done.len() == n {
            assert_eq!(progress.outcome(&plan), Some(DagOutcome::Complete));
            assert!(progress.closure_sha256(&plan).is_some());
            complete += 1;
        } else {
            assert!(matches!(
                progress.outcome(&plan),
                Some(DagOutcome::Fault { .. })
            ));
            assert_eq!(progress.closure_sha256(&plan), None);
            failed += 1;
        }
    }
    assert!(cyclic > 20 && complete > 20 && failed > 20);
}
