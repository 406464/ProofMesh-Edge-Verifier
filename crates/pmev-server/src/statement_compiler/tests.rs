use std::collections::VecDeque;

use ed25519_dalek::SigningKey;
use pmev_arbiter::guard_v2::FrozenTarget;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, Manifest, ModuleEntry, ModuleLayout, TrustRoot,
    TrustRootSpec, TrustStore, BASE_NAMESPACES,
};
use pmev_sandbox::outcome::Captured;

use super::*;

mod lean;
mod mathlib;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
/// `theorem t : 1 = 2`, which only looks like a finished export.
const EXPORT: &[u8] = include_bytes!("tests/export.kproof.bin");

// ------------------------------------------------------------------ installations

/// Describes every module below `dir` in manifests signed with a throwaway key.
fn sign_tree(dir: &Path) -> Vec<VerifiedManifest> {
    let mut names = Vec::new();
    walk(dir, "", 0, &mut |relative, _| {
        if let Some(name) = relative.strip_suffix(".olean") {
            names.push(name.to_owned());
        }
        Ok(())
    })
    .unwrap();
    names.sort();
    let mut packs = Vec::new();
    let mut modules = Vec::new();
    let mut offset = 0u64;
    for name in names {
        // A pack holds at most 512 MiB.
        if offset > 350 * MIB {
            packs.push(sign(std::mem::take(&mut modules), offset, packs.len()));
            offset = 0;
        }
        let mut files = Vec::new();
        for kind in FileKind::ALL {
            let Ok(data) = fs::read(dir.join(format!("{name}{}", kind.extension()))) else {
                continue;
            };
            files.push(FileEntry {
                kind,
                codec: Codec::Raw,
                offset,
                stored_len: data.len() as u64,
                raw_len: data.len() as u64,
                hash: blake3::hash(&data),
                target_base_addr: 0x10_0000_0000 + offset * 16,
            });
            offset += (data.len() as u64).next_multiple_of(4096);
        }
        let sidecars = files.iter().any(|file| file.kind == FileKind::OleanServer);
        modules.push(ModuleEntry {
            name: name.replace('/', "."),
            layout: if sidecars {
                ModuleLayout::WithSidecars
            } else {
                ModuleLayout::Plain
            },
            files,
        });
    }
    packs.push(sign(modules, offset, packs.len()));
    packs
}

fn sign(modules: Vec<ModuleEntry>, len: u64, index: usize) -> VerifiedManifest {
    let key = SigningKey::from_bytes(&[7; 32]);
    let manifest = Manifest {
        pack_id: format!("test-{index}"),
        toolchain: TOOLCHAIN.into(),
        epoch: 1,
        lcas_len: len,
        lcas_root: blake3::hash(b"not transferred here"),
        dictionary: None,
        modules,
    };
    let root = TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: vec![key.verifying_key().to_bytes()],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap();
    let signed = sign_manifest(&manifest, &[key]).unwrap();
    let expected = ExpectedPack {
        pack_id: &manifest.pack_id,
        bao_root: manifest.lcas_root,
        lcas_len: len,
        toolchain: TOOLCHAIN,
        modules: &[],
    };
    TrustStore::new(root)
        .verify_manifest(&signed, &expected)
        .unwrap()
}

fn sha256(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}

/// Lists what is there now, as a release would.
fn describe(root: &Path, exporter: &Path, extra: &[PathBuf]) -> LeanInstallConfig {
    let mut native = BTreeMap::new();
    walk(root, "", 0, &mut |relative, path| {
        if is_native(relative) {
            native.insert(relative.to_owned(), sha256(path));
        }
        Ok(())
    })
    .unwrap();
    let library = [root.join("lib").join("lean")]
        .iter()
        .chain(extra)
        .map(|dir| LibraryRoot {
            dir: dir.clone(),
            packs: sign_tree(dir),
        })
        .collect();
    LeanInstallConfig {
        toolchain: TOOLCHAIN.into(),
        root: root.to_owned(),
        native,
        exporter: exporter.to_owned(),
        exporter_sha256: sha256(exporter),
        library,
    }
}

/// Files that look like an installation. Nothing here can run.
struct Toy {
    dir: tempfile::TempDir,
    lean: String,
}

impl Toy {
    fn new() -> Self {
        let toy = Self {
            dir: tempfile::tempdir().unwrap(),
            lean: format!("bin/lean{}", std::env::consts::EXE_SUFFIX),
        };
        toy.write(&format!("lean/{}", toy.lean), "lean");
        toy.write("lean/lib/helper.dll", "native");
        toy.write("lean/lib/lean/Init.olean", "init");
        toy.write("lean/lib/lean/Init/Core.olean", "core");
        toy.write("lean/lib/lean/Init/Core.ir", "core code");
        toy.write("extra/Lib/A.olean", "a");
        toy.write("export/kproof-export", "exporter");
        toy
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn config(&self) -> LeanInstallConfig {
        describe(
            &self.path("lean"),
            &self.path("export/kproof-export"),
            &[self.path("extra")],
        )
    }

    fn install(&self) -> Arc<LeanInstall> {
        Arc::new(verify(self.config()).unwrap())
    }
}

fn verify(config: LeanInstallConfig) -> Result<LeanInstall, InstallError> {
    LeanInstall::verify(config, &AtomicBool::new(false))
}

#[test]
fn a_listed_installation_is_accepted_and_every_change_gives_another_identity() {
    let toy = Toy::new();
    let first = toy.install();
    assert_eq!(first.identity, toy.install().identity);
    assert_eq!(first.compile_reads.len(), 2, "{:?}", first.compile_reads);
    let mut seen = vec![first.identity];
    for file in [
        format!("lean/{}", toy.lean),
        "lean/lib/helper.dll".into(),
        "lean/lib/lean/Init.olean".into(),
        "lean/lib/lean/Init/Core.ir".into(),
        "extra/Lib/A.olean".into(),
        "export/kproof-export".into(),
    ] {
        toy.write(&file, "another release");
        let identity = toy.install().identity;
        assert!(!seen.contains(&identity), "{file}");
        seen.push(identity);
    }
}

#[test]
fn an_installation_that_differs_from_its_lists_is_refused() {
    type Change = fn(&Toy);
    let cases: [(&str, Change); 12] = [
        ("lean has the wrong", |toy| {
            toy.write(&format!("lean/{}", toy.lean), "evil")
        }),
        ("helper.dll has the wrong", |toy| {
            toy.write("lean/lib/helper.dll", "evil")
        }),
        ("helper.dll is missing", |toy| {
            fs::remove_file(toy.path("lean/lib/helper.dll")).unwrap()
        }),
        ("bin/version.dll is not listed", |toy| {
            toy.write("lean/bin/version.dll", "x")
        }),
        ("bin/tool is not listed", |toy| {
            toy.write("lean/bin/tool", "x")
        }),
        ("x.so.1 is not listed", |toy| {
            toy.write("lean/lib/x.so.1", "x")
        }),
        ("the exporter has the wrong", |toy| {
            toy.write("export/kproof-export", "evil")
        }),
        ("not alone", |toy| toy.write("export/version.dll", "x")),
        ("Core.ir has the wrong", |toy| {
            toy.write("lean/lib/lean/Init/Core.ir", "evil code")
        }),
        ("Lib/A.ir is not listed", |toy| {
            toy.write("extra/Lib/A.ir", "evil")
        }),
        ("", |toy| toy.write("extra/Lib/A.olean", "b")),
        ("", |toy| toy.write("extra/Lib/B.olean", "b")),
    ];
    for (index, (needle, change)) in cases.into_iter().enumerate() {
        let toy = Toy::new();
        let config = toy.config();
        change(&toy);
        let error = verify(config).expect_err(needle).to_string();
        let error = error.replace(std::env::consts::EXE_SUFFIX, "");
        assert!(error.contains(needle), "case {index}: {error}");
    }
}

#[test]
fn an_incomplete_configuration_is_refused() {
    let toy = Toy::new();
    let refusal = |change: fn(&mut LeanInstallConfig)| {
        let mut config = toy.config();
        change(&mut config);
        verify(config).unwrap_err().to_string()
    };
    assert!(refusal(|c| drop(c.library.remove(0))).contains("no manifest"));
    assert!(refusal(|c| c.root = "lean".into()).contains("not absolute"));
    refusal(|c| c.toolchain = "leanprover/lean4:v4.35.0".into());
    refusal(|c| c.exporter_sha256.clear());
    let stopped = LeanInstall::verify(toy.config(), &AtomicBool::new(true));
    assert!(stopped.unwrap_err().to_string().contains("shutting down"));
}

#[cfg(unix)]
#[test]
fn linked_directories_are_refused() {
    let toy = Toy::new();
    let config = toy.config();
    std::os::unix::fs::symlink(toy.path("extra"), toy.path("lean/lib/more")).unwrap();
    let error = verify(config).unwrap_err().to_string();
    assert!(error.contains("linked directory"), "{error}");
}

// ------------------------------------------------------------------ compiler

type Step = Box<dyn Fn(&ExecSpec, &AtomicBool) -> Result<ExecReport, SandboxError> + Send>;

/// Answers with the queued steps, then like a working toolchain.
#[derive(Clone, Default)]
struct Fake {
    steps: Arc<Mutex<VecDeque<Step>>>,
    runs: Arc<Mutex<Vec<(ExecSpec, Limits)>>>,
}

impl Fake {
    fn then(
        &self,
        step: impl Fn(&ExecSpec, &AtomicBool) -> Result<ExecReport, SandboxError> + Send + 'static,
    ) {
        self.steps.lock().unwrap().push_back(Box::new(step));
    }

    fn count(&self) -> usize {
        self.runs.lock().unwrap().len()
    }
}

impl Runner for Fake {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        self.runs
            .lock()
            .unwrap()
            .push((spec.clone(), limits.clone()));
        let step = self.steps.lock().unwrap().pop_front();
        match step {
            Some(step) => step(spec, cancel),
            None => wrote(
                spec,
                if spec.stdin.is_empty() {
                    EXPORT
                } else {
                    b"olean"
                },
            ),
        }
    }
}

fn report(termination: Termination, outputs: Vec<PathBuf>) -> ExecReport {
    let secret = Captured {
        bytes: b"C:/secret/path pmt_secret".to_vec(),
        truncated: false,
    };
    ExecReport {
        termination,
        stdout: secret.clone(),
        stderr: secret,
        outputs,
        wall_time: Duration::ZERO,
        memory_limit_bytes: 0,
        peak_memory_bytes: 0,
        process_limit_hits: 0,
        scratch_exhausted: false,
    }
}

fn wrote(spec: &ExecSpec, bytes: &[u8]) -> Result<ExecReport, SandboxError> {
    fs::write(spec.scratch.join(&spec.outputs[0]), bytes).unwrap();
    Ok(report(Termination::Exited(0), spec.outputs.clone()))
}

struct Bench {
    fake: Fake,
    compiler: CenterCompiler,
    toy: Toy,
}

fn bench(change: impl FnOnce(&mut CompilerLimits)) -> Bench {
    let toy = Toy::new();
    let install = toy.install();
    let mut limits = CompilerLimits::default();
    change(&mut limits);
    let fake = Fake::default();
    let compiler = CenterCompiler::with_runner(
        BTreeMap::from([("env-a".into(), install.clone()), ("env-b".into(), install)]),
        &toy.path("work"),
        limits,
        Arc::default(),
        Box::new(fake.clone()),
    )
    .unwrap();
    Bench {
        fake,
        compiler,
        toy,
    }
}

fn frozen(source: &str) -> FrozenStatement {
    FrozenStatement {
        source: source.into(),
        targets: vec![FrozenTarget {
            constant: "goal".into(),
            expected_type: "proofMeshExecutorExpectedType_0".into(),
        }],
    }
}

impl Bench {
    fn compile(&self, environment: &str, source: &str) -> Result<KProof, String> {
        self.compiler
            .compile(environment, SUBMISSION_MODULE, &frozen(source))
    }

    fn leftovers(&self) -> usize {
        fs::read_dir(self.toy.path("work")).unwrap().count()
    }
}

#[test]
fn both_programs_get_exactly_what_they_need() {
    let bench = bench(|_| {});
    let proof = bench.compile("env-a", "source text").unwrap();
    assert_eq!(proof.bytes(), EXPORT);
    assert_eq!(bench.leftovers(), 0);

    let runs = bench.fake.runs.lock().unwrap();
    let [(lean, lean_limits), (export, export_limits)] = &runs[..] else {
        panic!("{} runs", runs.len());
    };
    let args: Vec<_> = lean.args.iter().map(|arg| arg.to_str().unwrap()).collect();
    let mut expected = LEAN_OPTIONS.to_vec();
    expected.extend(["-M", "4096", "-j", "1", "--stdin", "--json", "-o", OLEAN]);
    assert_eq!(args, expected);
    assert_eq!(lean.stdin, b"source text");
    let install = &bench.compiler.installs["env-a"];
    assert_eq!(lean.read_only, install.compile_reads);
    assert_eq!(lean.env[&OsString::from("LEAN_PATH")], install.lean_path);
    assert_eq!(lean_limits.memory_bytes, 4096 * MIB);
    assert_eq!(lean_limits.wall_time, Duration::from_secs(120));

    assert_eq!(export.args[0], SUBMISSION_MODULE);
    assert_eq!(export.args[2], KPROOF);
    assert_eq!(export.env[&OsString::from("LEAN_ABORT_ON_PANIC")], "1");
    assert_eq!(export_limits.wall_time, Duration::from_secs(60));
    // The exporter sees neither the scratch of the compiler nor the library.
    assert_ne!(export.scratch, lean.scratch);
    assert_eq!(export.read_only.len(), 2);
    assert!(Path::new(&export.args[1]).starts_with(&export.read_only[1]));
    assert!(!lean.scratch.starts_with(&export.read_only[1]));
}

#[test]
fn results_are_reused_only_for_the_same_input() {
    let bench = bench(|_| {});
    bench.compile("env-a", "one").unwrap();
    bench.compile("env-a", "one").unwrap();
    assert_eq!(bench.fake.count(), 2);
    bench.compile("env-b", "one").unwrap();
    assert_eq!(bench.fake.count(), 4);
    bench.compile("env-a", "one ").unwrap();
    assert_eq!(bench.fake.count(), 6);
    // Targets do not change what is compiled.
    let mut other = frozen("one");
    other.targets.clear();
    bench
        .compiler
        .compile("env-a", SUBMISSION_MODULE, &other)
        .unwrap();
    assert_eq!(bench.fake.count(), 6);
}

#[test]
fn the_key_covers_the_installation_and_the_options() {
    let bench = bench(|_| {});
    let install = &bench.compiler.installs["env-a"];
    let key = bench.compiler.key(install, "env-a", "s");
    bench.toy.write("extra/Lib/A.olean", "changed");
    let changed = bench.toy.install();
    assert_ne!(key, bench.compiler.key(&changed, "env-a", "s"));
    assert_ne!(key, bench.compiler.key(install, "env-as", ""));
    let mut bench = bench;
    bench.compiler.limits.memory_bytes /= 2;
    let install = &bench.compiler.installs["env-a"];
    assert_ne!(key, bench.compiler.key(install, "env-a", "s"));
}

#[test]
fn unknown_modules_and_environments_run_nothing() {
    let bench = bench(|_| {});
    assert!(bench
        .compiler
        .compile("env-a", "Main", &frozen("s"))
        .is_err());
    assert!(bench.compile("env-c", "s").is_err());
    assert_eq!(bench.fake.count(), 0);
}

#[test]
fn failures_are_reported_without_details_and_not_kept() {
    let exits = |termination: Termination| {
        move |_: &ExecSpec, _: &AtomicBool| {
            Ok(report(termination, vec![OLEAN.into(), KPROOF.into()]))
        }
    };
    let killed = |reason| exits(Termination::Killed(reason));
    let steps: Vec<(&str, Step)> = vec![
        ("refused", Box::new(exits(Termination::Exited(1)))),
        ("refused", Box::new(exits(Termination::Signaled(6)))),
        ("time limit", Box::new(killed(KillReason::WallTimeout))),
        ("resource limit", Box::new(killed(KillReason::MemoryLimit))),
        (
            "resource limit",
            Box::new(killed(KillReason::FileSizeLimit)),
        ),
        ("shutting down", Box::new(killed(KillReason::Cancelled))),
        (
            "could not run",
            Box::new(|_, _| Err(SandboxError::invalid("C:/secret/path"))),
        ),
        (
            "wrote nothing",
            Box::new(|_, _| Ok(report(Termination::Exited(0), Vec::new()))),
        ),
        (
            "unreadable",
            Box::new(|spec, _| Ok(report(Termination::Exited(0), spec.outputs.clone()))),
        ),
        (
            "unreadable",
            Box::new(|spec, _| wrote(spec, &[0; EXPORT.len() + 1])),
        ),
        (
            "unreadable",
            Box::new(|spec, _| {
                fs::create_dir(spec.scratch.join(&spec.outputs[0])).unwrap();
                Ok(report(Termination::Exited(0), spec.outputs.clone()))
            }),
        ),
    ];
    let bench = bench(|limits| limits.max_output_bytes = EXPORT.len() as u64);
    let check = |needle: &str, runs: usize| {
        let before = bench.fake.count();
        let error = bench.compile("env-a", "s").unwrap_err();
        assert!(error.contains(needle), "{needle}: {error}");
        for leak in ["secret", "pmt_", "work", "/", "\\"] {
            assert!(!error.contains(leak), "{error}");
        }
        assert_eq!(bench.fake.count() - before, runs);
        assert_eq!(bench.leftovers(), 0);
    };
    for (needle, step) in steps {
        let step = Arc::new(Mutex::new(step));
        let again = step.clone();
        bench
            .fake
            .then(move |spec, stop| step.lock().unwrap()(spec, stop));
        check(needle, 1);
        // The same failure of the second program.
        bench.fake.then(|spec, _| wrote(spec, b"olean"));
        bench
            .fake
            .then(move |spec, stop| again.lock().unwrap()(spec, stop));
        check(needle, 2);
    }
    bench.fake.then(|spec, _| wrote(spec, b"olean"));
    bench.fake.then(|spec, _| wrote(spec, b"not a kproof"));
    check("unusable", 2);
    bench.compile("env-a", "s").unwrap();
}

#[test]
fn statements_wait_for_a_slot_and_give_up() {
    let bench = bench(|limits| limits.queue_timeout = Duration::from_millis(200));
    let (started, wait_started) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    bench.fake.then(move |spec, _| {
        started.send(()).unwrap();
        released.recv().unwrap();
        wrote(spec, b"olean")
    });
    std::thread::scope(|scope| {
        let first = scope.spawn(|| bench.compile("env-a", "slow"));
        wait_started.recv().unwrap();
        let error = bench.compile("env-a", "other").unwrap_err();
        assert!(error.contains("no free slot"), "{error}");
        bench.compiler.stop.store(true, Ordering::Relaxed);
        let error = bench.compile("env-a", "other").unwrap_err();
        assert!(error.contains("shutting down"), "{error}");
        bench.compiler.stop.store(false, Ordering::Relaxed);
        // Waiting for the same statement finds it in the cache.
        release.send(()).unwrap();
        first.join().unwrap().unwrap();
    });
    bench.compile("env-a", "slow").unwrap();
    assert_eq!(bench.fake.count(), 2);
    // The slot is free again.
    bench.compile("env-a", "other").unwrap();
}

#[test]
fn the_cache_drops_the_least_recently_used_entry() {
    let proof = KProof::from_bytes(EXPORT.to_vec()).unwrap();
    let cost = Cache::cost(&proof);
    let mut cache = Cache::new(2 * cost);
    cache.insert([1; 32], proof.clone());
    cache.insert([2; 32], proof.clone());
    assert!(cache.get(&[1; 32]).is_some());
    cache.insert([3; 32], proof.clone());
    assert!(cache.get(&[2; 32]).is_none());
    assert!(cache.get(&[1; 32]).is_some() && cache.get(&[3; 32]).is_some());
    // The same key twice is charged once.
    cache.insert([3; 32], proof.clone());
    assert_eq!(cache.bytes, 2 * cost);
    let mut small = Cache::new(cost - 1);
    small.insert([1; 32], proof);
    assert!(small.entries.is_empty() && small.bytes == 0);
}

#[test]
fn leftovers_of_a_killed_server_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join(format!("{WORK_PREFIX}abc"));
    fs::create_dir_all(old.join("compile")).unwrap();
    fs::write(dir.path().join("other"), "").unwrap();
    prepare_work(dir.path()).unwrap();
    assert!(!old.exists() && dir.path().join("other").exists());
}

#[cfg(unix)]
#[test]
fn outputs_are_not_read_through_links_or_pipes() {
    let dir = tempfile::tempdir().unwrap();
    let (file, link) = (dir.path().join("file"), dir.path().join("link"));
    fs::write(&file, "secret").unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(read_regular(&link, 100).is_err());
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    assert!(read_regular(&pipe, 100).is_err());
    assert_eq!(read_regular(&file, 6).unwrap(), b"secret");
}
