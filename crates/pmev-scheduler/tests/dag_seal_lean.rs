//! 封口方案的依据，用真实的 Lean 复现：封口类型必须逐个核对，合成闭包时辅助定理必须
//! 改名。见 `docs/DAG_L2.md`。样本只用核心库，在 `fixtures/dag_seal`。
//!
//! 默认忽略。`PMEV_LEAN_BIN` 指向 Lean 4.36.0 的 `lean` 可执行文件，发行包可从
//! <https://github.com/leanprover/lean4/releases/tag/v4.36.0> 获取。

use std::path::Path;
use std::process::Command;

/// 退出码是否为零，以及全部输出。
fn lean(library: &Path, args: &[&Path]) -> (bool, String) {
    let output = Command::new(std::env::var_os("PMEV_LEAN_BIN").expect("PMEV_LEAN_BIN"))
        .args(args)
        .env("LEAN_PATH", library)
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

/// 依次编译三个上游模块，再检查根模块。产物写进临时目录。
fn check_root(case: &str) -> (bool, String) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dag_seal")
        .join(case);
    let built = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("dag-seal")
        .join(case);
    std::fs::create_dir_all(built.join("Big")).unwrap();
    for module in ["Defs", "A", "C"] {
        let olean = built.join(format!("Big/{module}.olean"));
        let file = source.join(format!("Big/{module}.lean"));
        let (ok, text) = lean(&built, &[Path::new("-o"), &olean, &file]);
        assert!(ok, "{case} {module}: {text}");
    }
    lean(&built, &[&source.join("Root.lean")])
}

#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_LEAN_BIN"]
fn sealing_needs_the_types_and_merging_needs_new_names() {
    let (ok, text) = check_root("sealed");
    assert!(
        ok && text.contains("depends on axioms: [Big.A.main, Big.C.main]"),
        "{text}"
    );

    // 名字没变，类型换成假命题：下游证出 False，公理清单却看不出异样。
    let (ok, text) = check_root("forged");
    assert!(
        ok && text.contains("depends on axioms: [Big.A.main]"),
        "{text}"
    );

    let (ok, text) = check_root("real");
    assert!(
        !ok && text.contains("environment already contains 'Big.aux'"),
        "{text}"
    );

    let merged =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dag_seal/merged/Closure.lean");
    let (ok, text) = lean(Path::new(""), &[&merged]);
    assert!(
        ok && text.contains("does not depend on any axioms"),
        "{text}"
    );
}
