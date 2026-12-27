//! Signed bases and a fake kernel for the tests of this crate.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest, ModuleEntry, ModuleLayout,
    TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
};

use crate::kernel_pool::{hash_file, PoolLimits};

pub const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

pub fn limits() -> PoolLimits {
    PoolLimits {
        workers: 1,
        max_waiting: 8,
        queue_timeout: Duration::from_secs(60),
        startup_timeout: Duration::from_secs(60),
        check_timeout: Duration::from_secs(30),
        ping_interval: Duration::from_secs(60),
        ping_timeout: Duration::from_secs(30),
        memory_limit_bytes: 200 << 20,
        recycle_memory_bytes: None,
        recycle_growth_bytes: None,
        backoff_min: Duration::from_millis(20),
        backoff_max: Duration::from_millis(200),
    }
}

/// A private copy of the fake kernel, so that its control files belong to one test.
pub struct FakeKernel {
    dir: tempfile::TempDir,
    pub program: PathBuf,
    pub sha256: String,
}

impl FakeKernel {
    pub fn new() -> Self {
        static BUILT: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
        let name = format!("fake_kernel{}", std::env::consts::EXE_SUFFIX);
        let (_, built) = BUILT.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let program = dir.path().join(&name);
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let source =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("src/test_support/fake_kernel.rs");
            let status = Command::new(rustc)
                .args(["--edition=2021", "-o"])
                .arg(&program)
                .arg(source)
                .status()
                .unwrap();
            assert!(status.success());
            (dir, program)
        });
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join(&name);
        fs::copy(built, &program).unwrap();
        let sha256 = hash_file(&program, u64::MAX).unwrap();
        Self {
            dir,
            program,
            sha256,
        }
    }

    /// Creates or removes a control file.
    pub fn set(&self, name: &str, on: bool) {
        let path = self.dir.path().join(name);
        if on {
            fs::write(path, "").unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    /// The command line of every start so far.
    pub fn starts(&self) -> Vec<String> {
        fs::read_to_string(self.dir.path().join("starts"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

pub fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let start = Instant::now();
    while !holds() {
        assert!(start.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Describes every module below `dir` in manifests signed with a throwaway key.
pub fn sign_tree(dir: &Path) -> Vec<VerifiedManifest> {
    let mut names = Vec::new();
    modules(dir, "", &mut names);
    names.sort();
    let mut packs = Vec::new();
    let mut pack = Vec::new();
    let mut offset = 0u64;
    for name in names {
        let path = dir.join(name.replace('.', "/"));
        let mut files = Vec::new();
        let start = offset;
        for kind in [
            FileKind::Olean,
            FileKind::OleanServer,
            FileKind::OleanPrivate,
        ] {
            let Ok(data) = fs::read(format!("{}{}", path.display(), kind.extension())) else {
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
        let layout = if files.len() == 1 {
            ModuleLayout::Plain
        } else {
            ModuleLayout::WithSidecars
        };
        // A pack holds at most 512 MiB.
        if offset > 400 << 20 {
            packs.push(sign(std::mem::take(&mut pack), start, packs.len()));
            for file in &mut files {
                file.offset -= start;
                file.target_base_addr -= start * 16;
            }
            offset -= start;
        }
        pack.push(ModuleEntry {
            name,
            layout,
            files,
        });
    }
    packs.push(sign(pack, offset, packs.len()));
    packs
}

fn modules(dir: &Path, prefix: &str, names: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap().map(Result::unwrap) {
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            modules(&entry.path(), &format!("{prefix}{name}."), names);
        } else if let Some(name) = name.strip_suffix(".olean") {
            names.push(format!("{prefix}{name}"));
        }
    }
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
