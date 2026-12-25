//! A real Lean compiler inside the Windows sandbox, reading its imports from the CAS.
//!
//! Needs `PMEV_LEAN_TOOLCHAIN`, the root of a Lean 4.36 installation. That installation is only
//! read: about 600 MB are copied, because the sandbox needs a tree it was granted access to.
//! Run: `cargo test -p pmev-sandbox --test windows_lean -- --ignored --nocapture`.
#![cfg(windows)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use pmev_sandbox::limits::{ExecSpec, Limits, GIB};
use pmev_sandbox::outcome::{ExecReport, Termination};
use pmev_sandbox::windows_job::{base_environment, grant_cas_read, grant_read_only, Sandbox};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace, WorkspaceEntry};

/// Library parts that `import Init` reads.
const PARTS: [&str; 5] = [
    ".olean",
    ".olean.private",
    ".olean.server",
    ".ir",
    ".ir.sig",
];
/// Only needed by clang.
const UNUSED_DLLS: [&str; 3] = ["libLLVM", "libclang", "zlib"];

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_library(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_library(&entry.path(), &to.join(&name));
        } else if PARTS.iter().any(|part| name.ends_with(part)) {
            fs::copy(entry.path(), to.join(&name)).unwrap();
        }
    }
}

fn copy_toolchain(from: &Path, to: &Path) {
    fs::create_dir_all(to.join("bin")).unwrap();
    for entry in fs::read_dir(from.join("bin")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let library = name.ends_with(".dll") && !UNUSED_DLLS.iter().any(|d| name.starts_with(d));
        if library || name == "lean.exe" {
            fs::copy(entry.path(), to.join("bin").join(name)).unwrap();
        }
    }
    let (from, to) = (from.join("lib/lean"), to.join("lib/lean"));
    copy_library(&from.join("Init"), &to.join("Init"));
    for part in PARTS {
        let name = format!("Init{part}");
        fs::copy(from.join(&name), to.join(&name)).unwrap();
    }
}

struct Lab {
    toolchain: PathBuf,
    cas: PathBuf,
    jobs: PathBuf,
    _base: TempDir,
}

impl Lab {
    fn workspace(&self, entries: &[(&str, &str)]) -> JobWorkspace {
        let entries: Vec<_> = entries
            .iter()
            .map(|(target, source)| WorkspaceEntry {
                target: (*target).into(),
                source: (*source).into(),
            })
            .collect();
        JobWorkspace::assemble(&self.cas, &self.jobs, "lean", &entries, CrossVolume::Reject)
            .unwrap()
    }

    fn compile(
        &self,
        job: &JobWorkspace,
        module: &str,
        source: &str,
        outputs: &[&str],
    ) -> ExecReport {
        let source = job
            .write_source(&format!("{module}.lean"), source.as_bytes())
            .unwrap();
        let scratch = job.scratch_dir();
        let mut env = base_environment(&scratch).unwrap();
        env.insert("LEAN_PATH".into(), job.lib_dir().into());
        // Lean names the module by its path below the root, which is otherwise the scratch.
        let mut root = OsString::from("--root=");
        root.push(job.src_dir());
        let mut args: Vec<OsString> = vec![root, source.into()];
        if let Some(olean) = outputs.first() {
            args.extend(["-o".into(), (*olean).into()]);
        }
        let spec = ExecSpec {
            program: self.toolchain.join("bin/lean.exe"),
            args,
            env,
            read_only: vec![self.toolchain.clone(), job.lib_dir(), job.src_dir()],
            scratch,
            outputs: outputs.iter().map(PathBuf::from).collect(),
            ..ExecSpec::default()
        };
        let mut limits = Limits::new(GIB, Duration::from_secs(60));
        limits.watchdog.pressure = None;
        let report = Sandbox::new()
            .and_then(|s| s.run(&spec, &limits, &AtomicBool::new(false)))
            .unwrap();
        println!(
            "{module}: {:?} in {:?}, peak {} MiB of {} MiB\n{}{}",
            report.termination,
            report.wall_time,
            report.peak_memory_bytes >> 20,
            report.memory_limit_bytes >> 20,
            String::from_utf8_lossy(&report.stdout.bytes),
            String::from_utf8_lossy(&report.stderr.bytes),
        );
        report
    }
}

fn said(report: &ExecReport) -> String {
    String::from_utf8_lossy(&report.stdout.bytes).into_owned()
}

#[test]
#[ignore = "needs PMEV_LEAN_TOOLCHAIN and copies about 600 MB"]
fn lean_compiles_theorems_from_linked_imports() {
    let installed = PathBuf::from(std::env::var_os("PMEV_LEAN_TOOLCHAIN").expect("set it"));
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lean-{}", std::process::id()));
    let lab = Lab {
        toolchain: base.join("toolchain"),
        cas: base.join("cas"),
        jobs: base.join("jobs"),
        _base: TempDir(base.clone()),
    };
    let started = Instant::now();
    copy_toolchain(&installed, &lab.toolchain);
    println!("toolchain copied in {:?}", started.elapsed());
    fs::create_dir_all(&lab.cas).unwrap();
    fs::create_dir_all(&lab.jobs).unwrap();
    grant_read_only(&lab.toolchain).unwrap();
    grant_cas_read(&lab.cas).unwrap();

    // A module, so that Lean writes all three parts.
    let job = lab.workspace(&[]);
    let parts = ["A.olean", "A.olean.server", "A.olean.private"];
    let report = lab.compile(
        &job,
        "A",
        "module\npublic theorem two_add (n : Nat) : 2 + n = n + 2 := Nat.add_comm 2 n\n",
        &parts,
    );
    assert_eq!(report.termination, Termination::Exited(0));
    assert_eq!(report.outputs.len(), parts.len(), "{:?}", report.outputs);
    let originals: Vec<_> = parts
        .iter()
        .map(|part| {
            let object = lab.cas.join(part);
            fs::copy(job.scratch_dir().join(part), &object).unwrap();
            let mut permissions = fs::metadata(&object).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&object, permissions).unwrap();
            (object.clone(), fs::read(object).unwrap())
        })
        .collect();
    job.remove().unwrap();

    let links = parts.map(|part| (part, part));
    let job = lab.workspace(&links);
    let report = lab.compile(
        &job,
        "B",
        "import A\ntheorem both (a b : Nat) : 2 + (a + b) = b + a + 2 := by\n  \
         rw [two_add, Nat.add_comm a b]\n#print axioms both\n",
        &["B.olean"],
    );
    assert_eq!(report.termination, Termination::Exited(0));
    assert!(said(&report).contains("'both' does not depend on any axioms"));
    assert!(
        fs::metadata(job.scratch_dir().join("B.olean"))
            .unwrap()
            .len()
            > 0
    );
    job.remove().unwrap();

    // A wrong proof is an ordinary failure, not a sandbox fault.
    let job = lab.workspace(&links);
    let report = lab.compile(
        &job,
        "C",
        "import A\ntheorem no : 1 = 2 := by decide\n",
        &[],
    );
    assert_eq!(report.termination, Termination::Exited(1));
    assert!(said(&report).contains("error"));
    job.remove().unwrap();

    // Elaboration can run any code. It must not reach the user's files or change its imports.
    let secret = base.join("secret.txt");
    fs::write(&secret, "pmt_do_not_leak").unwrap();
    let job = lab.workspace(&links);
    let literal = |path: &Path| format!("{:?}", path.to_str().unwrap());
    let hostile = format!(
        "import A\n#eval do\n  IO.println (\"READ \" ++ (← IO.FS.readFile {}))\n\
         #eval IO.FS.writeFile {} \"changed\"\n#eval IO.FS.removeFile {}\n",
        literal(&secret),
        literal(&job.lib_dir().join("A.olean")),
        literal(&job.lib_dir().join("A.olean")),
    );
    let report = lab.compile(&job, "D", &hostile, &[]);
    assert_eq!(report.termination, Termination::Exited(1));
    assert!(!said(&report).contains("pmt_do_not_leak"));
    // libuv reports a denial as EACCES (13) or EPERM (4048).
    let output = said(&report);
    let denied = |code: &str| output.matches(&format!("(error code: {code})")).count();
    assert_eq!(denied("13") + denied("4048"), 3);
    job.remove().unwrap();
    for (object, bytes) in &originals {
        assert_eq!(&fs::read(object).unwrap(), bytes);
        assert!(fs::metadata(object).unwrap().permissions().readonly());
    }
    // The same read works outside, so the probe itself is sound.
    let file = base.join("Control.lean");
    fs::write(
        &file,
        format!("#eval IO.FS.readFile {}\n", literal(&secret)),
    )
    .unwrap();
    let control = Command::new(lab.toolchain.join("bin/lean.exe"))
        .arg(&file)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&control.stdout).contains("pmt_do_not_leak"));
}
