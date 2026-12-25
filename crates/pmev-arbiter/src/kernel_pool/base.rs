//! The `.olean` tree the kernels load, checked against signed manifests before every start.
//!
//! The kernel takes the base environment on trust, so a wrong file here is as bad as a wrong
//! kernel. Existence alone says nothing: a missing `.olean.private` only makes the kernel
//! load less (docs/DECISIONS.md D7).

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::sync::PoisonError;
use std::thread;

use pmev_cas::packfile::{FileKind, VerifiedManifest};

/// Deeper than any Lean library, shallow enough to stop a directory cycle.
const MAX_DEPTH: usize = 64;
const HASH_THREADS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseError {
    Config(String),
    /// The tree on disk is not the signed one.
    Mismatch(String),
    Io(String),
    Stopped,
}

impl fmt::Display for BaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) => write!(f, "base configuration: {why}"),
            Self::Mismatch(why) => write!(f, "base differs from its signed manifest: {why}"),
            Self::Io(why) => write!(f, "cannot read base: {why}"),
            Self::Stopped => f.write_str("shutting down"),
        }
    }
}

impl std::error::Error for BaseError {}

/// One directory of the Lean search path and the signed manifests that describe all of it.
pub struct BaseRoot {
    pub dir: PathBuf,
    pub packs: Vec<VerifiedManifest>,
}

struct Expected {
    len: u64,
    hash: blake3::Hash,
}

struct Root {
    dir: PathBuf,
    /// By path relative to `dir`, with `/` separators.
    files: BTreeMap<String, Expected>,
}

pub struct BaseInventory {
    roots: Vec<Root>,
    modules: HashSet<String>,
}

impl BaseInventory {
    /// `toolchain` must be the one every manifest was signed for.
    pub fn new(toolchain: &str, roots: Vec<BaseRoot>) -> Result<Self, BaseError> {
        let config = |why: String| Err(BaseError::Config(why));
        if roots.is_empty() {
            return config("no search path".into());
        }
        let mut modules = HashSet::new();
        let mut checked = Vec::with_capacity(roots.len());
        for root in roots {
            // The kernel splits --lean-path itself, on both characters on Unix.
            let Some(text) = root.dir.to_str() else {
                return config("a search path is not UTF-8".into());
            };
            if !root.dir.is_absolute() || text.contains(';') || (cfg!(unix) && text.contains(':')) {
                return config(format!("{text} cannot be used as a search path"));
            }
            let mut files = BTreeMap::new();
            for pack in &root.packs {
                if pack.toolchain != toolchain {
                    return config(format!(
                        "pack {} is for {}, not {toolchain}",
                        pack.pack_id, pack.toolchain
                    ));
                }
                for module in &pack.modules {
                    // The first directory on the path would silently win.
                    if !modules.insert(module.name.clone()) {
                        return config(format!("module {} is listed twice", module.name));
                    }
                    for file in module.files.iter().filter(|file| is_loaded(file.kind)) {
                        files.insert(
                            module.relative_path(file.kind),
                            Expected {
                                len: file.raw_len,
                                hash: file.hash,
                            },
                        );
                    }
                }
            }
            checked.push(Root {
                dir: root.dir,
                files,
            });
        }
        Ok(Self {
            roots: checked,
            modules,
        })
    }

    pub fn contains(&self, module: &str) -> bool {
        self.modules.contains(module)
    }

    pub(crate) fn has_root(&self, dir: &Path) -> bool {
        self.roots.iter().any(|root| root.dir == dir)
    }

    /// The search path, joined with what the program at hand splits on.
    pub(crate) fn lean_path(&self, separator: &str) -> OsString {
        let mut path = OsString::new();
        for (index, root) in self.roots.iter().enumerate() {
            if index > 0 {
                path.push(separator);
            }
            path.push(&root.dir);
        }
        path
    }

    /// Checks that the directories hold exactly the listed `.olean` files with the listed
    /// contents. An unlisted one is an error too, since an import could reach it.
    ///
    /// The files must stay unwritable to untrusted users afterwards; this cannot see a
    /// change made between the check and the load.
    pub fn verify(&self, stop: &AtomicBool) -> Result<(), BaseError> {
        for root in &self.roots {
            let mut found = 0;
            walk(root, &root.dir, "", 0, &mut found)?;
            if found != root.files.len() {
                let missing = root
                    .files
                    .keys()
                    .find(|path| fs::symlink_metadata(root.dir.join(path)).is_err());
                return Err(BaseError::Mismatch(format!(
                    "{} is missing",
                    missing.map_or("a listed file", String::as_str)
                )));
            }
        }
        let files: Vec<(PathBuf, &Expected)> = self
            .roots
            .iter()
            .flat_map(|root| {
                root.files
                    .iter()
                    .map(|(path, expected)| (root.dir.join(path), expected))
            })
            .collect();
        let next = AtomicUsize::new(0);
        let failure = Mutex::new(None);
        let threads = thread::available_parallelism()
            .map_or(1, usize::from)
            .min(HASH_THREADS);
        thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    while let Some((path, expected)) =
                        files.get(next.fetch_add(1, Ordering::Relaxed))
                    {
                        let result = if stop.load(Ordering::Relaxed) {
                            Err(BaseError::Stopped)
                        } else {
                            verify_file(path, expected)
                        };
                        if let Err(error) = result {
                            // Lets the other threads run out of work.
                            next.store(files.len(), Ordering::Relaxed);
                            failure
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get_or_insert(error);
                            return;
                        }
                    }
                });
            }
        });
        match failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

fn is_loaded(kind: FileKind) -> bool {
    matches!(
        kind,
        FileKind::Olean | FileKind::OleanServer | FileKind::OleanPrivate
    )
}

fn is_olean_name(name: &str) -> bool {
    // Case-insensitive because the file systems of Windows and macOS are.
    let name = name.to_ascii_lowercase();
    [".olean", ".olean.server", ".olean.private"]
        .iter()
        .any(|extension| name.ends_with(extension))
}

fn walk(
    root: &Root,
    dir: &Path,
    prefix: &str,
    depth: usize,
    found: &mut usize,
) -> Result<(), BaseError> {
    let io = |err: std::io::Error| BaseError::Io(format!("{}: {err}", dir.display()));
    if depth > MAX_DEPTH {
        return Err(BaseError::Mismatch(format!("{prefix} is nested too deep")));
    }
    for entry in fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let kind = entry.file_type().map_err(io)?;
        let name = entry.file_name();
        let relative = format!("{prefix}{}", name.to_string_lossy());
        if kind.is_symlink() {
            return Err(BaseError::Mismatch(format!("{relative} is a link")));
        }
        if kind.is_dir() {
            walk(
                root,
                &entry.path(),
                &format!("{relative}/"),
                depth + 1,
                found,
            )?;
        } else if is_olean_name(&relative) {
            if !kind.is_file() || !root.files.contains_key(&relative) {
                return Err(BaseError::Mismatch(format!("{relative} is not listed")));
            }
            *found += 1;
        }
    }
    Ok(())
}

fn verify_file(path: &Path, expected: &Expected) -> Result<(), BaseError> {
    let io = |err: std::io::Error| BaseError::Io(format!("{}: {err}", path.display()));
    let file = File::open(path).map_err(io)?;
    if file.metadata().map_err(io)?.len() != expected.len {
        return Err(BaseError::Mismatch(format!(
            "{} has the wrong length",
            path.display()
        )));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file).map_err(io)?;
    if hasher.finalize() != expected.hash {
        return Err(BaseError::Mismatch(format!(
            "{} has the wrong content",
            path.display()
        )));
    }
    Ok(())
}
