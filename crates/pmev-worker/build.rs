//! 把 `preload/aegis_mmap_lock.c` 编译成动态库并嵌入 worker。

use std::env;
use std::path::Path;

const SOURCE: &str = "../../preload/aegis_mmap_lock.c";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed={SOURCE}");
    let var = |name: &str| env::var(name).unwrap_or_default();
    let out = var("OUT_DIR");
    let arch = var("CARGO_CFG_TARGET_ARCH");
    let supported =
        var("CARGO_CFG_TARGET_OS") == "linux" && matches!(arch.as_str(), "x86_64" | "aarch64");
    let embedded = if supported {
        let library = Path::new(&out).join("libaegis_mmap_lock.so");
        // 库要装进官方 Lean 的进程，那是 glibc 程序；worker 自己常按 musl 静态链接。
        let status = cc::Build::new()
            .target(&format!("{arch}-unknown-linux-gnu"))
            .opt_level(2)
            .debug(false)
            .get_compiler()
            .to_command()
            .args(["-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(SOURCE)
            .status()
            .expect("cannot run the C compiler");
        assert!(status.success(), "cannot build {SOURCE}");
        "Some(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/libaegis_mmap_lock.so\")))"
    } else {
        "None"
    };
    std::fs::write(Path::new(&out).join("mmap_lock.rs"), embedded).expect("cannot write OUT_DIR");
}
