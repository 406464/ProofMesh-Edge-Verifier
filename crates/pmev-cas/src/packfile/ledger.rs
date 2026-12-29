//! 信任根轮转账本：把已验签的 `v<N>.pmroot` 持久化到私有目录，重启后从创世根逐版重放。
//!
//! 任何损坏、缺版、未达到门限、回滚或非普通文件（如符号链接、FIFO）都会返回错误，
//! 绝不静默跳过或回退到旧根。

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{PackError, TrustRoot, TrustStore, MAX_TRUST_ROOT_LEN};

const ROOT_SUFFIX: &str = ".pmroot";

#[derive(Debug, thiserror::Error)]
pub enum TrustRootLedgerError {
    #[error("trust root ledger i/o: {0}")]
    Io(#[from] io::Error),
    #[error("trust root ledger path is not a plain directory: {0}")]
    UnsafeLayout(PathBuf),
    #[error("trust root ledger entry {name}: {source}")]
    InvalidEntry {
        name: String,
        #[source]
        source: PackError,
    },
    #[error(
        "trust root ledger has a version gap: expected v{expected}.pmroot before v{found}.pmroot"
    )]
    VersionGap { expected: u64, found: u64 },
    #[error("trust root ledger file v{version}.pmroot exceeds {MAX_TRUST_ROOT_LEN} bytes")]
    TooLarge { version: u64 },
    #[error(transparent)]
    Pack(#[from] PackError),
}

/// 持久化的信任根状态机。
///
/// 目录中以 `v<version>.pmroot` 存放每一版通过校验的轮转文档；启动时从创世根依次重放
/// 严格连续的 `v{g+1}.pmroot`、`v{g+2}.pmroot` …… 恢复最新根。
#[derive(Clone, Debug)]
pub struct TrustRootLedger {
    dir: PathBuf,
    store: TrustStore,
}

impl TrustRootLedger {
    /// 打开或初始化账本目录，并从 `genesis` 起严格连续地重放所有已持久化的轮转文档。
    pub fn open(genesis: TrustRoot, dir: impl Into<PathBuf>) -> Result<Self, TrustRootLedgerError> {
        let dir = dir.into();
        ensure_private_dir(&dir)?;

        let genesis_version = genesis.version();
        let mut entries: BTreeMap<u64, (String, PathBuf)> = BTreeMap::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            // 上次崩溃残留的临时文件直接清理（不跟随符号链接）。
            if name.starts_with('.') && name.ends_with(".tmp") {
                if fs::symlink_metadata(entry.path()).is_ok_and(|meta| meta.is_file()) {
                    let _ = fs::remove_file(entry.path());
                }
                continue;
            }
            if !name.ends_with(ROOT_SUFFIX) {
                continue;
            }
            let Some(version) = parse_rotation_filename(name) else {
                return Err(TrustRootLedgerError::InvalidEntry {
                    name: name.to_owned(),
                    source: PackError::Malformed("invalid trust root rotation filename"),
                });
            };
            if version == 0 {
                return Err(TrustRootLedgerError::InvalidEntry {
                    name: name.to_owned(),
                    source: PackError::BadTrustRoot("version is zero"),
                });
            }
            entries.insert(version, (name.to_owned(), entry.path()));
        }

        let mut store = TrustStore::new(genesis);
        for (version, (name, path)) in entries {
            // 若配置里的创世根已手动推进，旧版本文件不再重放，绝不回滚。
            if version <= genesis_version {
                continue;
            }
            let expected = store.root().version().checked_add(1).ok_or(
                TrustRootLedgerError::InvalidEntry {
                    name: name.clone(),
                    source: PackError::RootVersion {
                        current: store.root().version(),
                        got: version,
                    },
                },
            )?;
            if version != expected {
                return Err(TrustRootLedgerError::VersionGap {
                    expected,
                    found: version,
                });
            }
            let bytes = read_rotation_file(&path, version)?;
            store
                .rotate(&bytes)
                .map_err(|source| TrustRootLedgerError::InvalidEntry { name, source })?;
        }

        Ok(Self { dir, store })
    }

    /// 先在副本上完整验签并校验版本号，再原子落盘到 `v<new_version>.pmroot`，最后提交内存状态。
    pub fn apply_rotation(&mut self, signed: &[u8]) -> Result<u64, TrustRootLedgerError> {
        let mut candidate = self.store.clone();
        candidate.rotate(signed)?;
        let new_version = candidate.root().version();

        ensure_private_dir(&self.dir)?;
        let final_path = self.dir.join(format!("v{new_version}{ROOT_SUFFIX}"));
        write_atomic_private(&self.dir, &final_path, new_version, signed)?;
        self.store = candidate;
        Ok(new_version)
    }

    pub fn store(&self) -> &TrustStore {
        &self.store
    }

    pub fn root(&self) -> &TrustRoot {
        self.store.root()
    }

    pub fn version(&self) -> u64 {
        self.store.root().version()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// 严格解析规范的 `v<N>.pmroot` 文件名（拒绝前导零和正负号）。
fn parse_rotation_filename(name: &str) -> Option<u64> {
    let body = name.strip_prefix('v')?.strip_suffix(ROOT_SUFFIX)?;
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version: u64 = body.parse().ok()?;
    (format!("v{version}{ROOT_SUFFIX}") == name).then_some(version)
}

fn ensure_private_dir(path: &Path) -> Result<(), TrustRootLedgerError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = builder;
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    // 拒绝符号链接或联接目录。
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(TrustRootLedgerError::UnsafeLayout(path.to_owned()));
    }
    Ok(())
}

fn read_rotation_file(path: &Path, version: u64) -> Result<Vec<u8>, TrustRootLedgerError> {
    let file = open_no_follow(path, false)?;
    let mut bytes = Vec::new();
    file.take(MAX_TRUST_ROOT_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TRUST_ROOT_LEN {
        return Err(TrustRootLedgerError::TooLarge { version });
    }
    Ok(bytes)
}

fn write_atomic_private(
    dir: &Path,
    final_path: &Path,
    version: u64,
    bytes: &[u8],
) -> Result<(), TrustRootLedgerError> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let temp_path = dir.join(format!(".v{version}-{}-{seq}.tmp", std::process::id()));

    let write_result = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, final_path)?;
        let _ = sync_dir(dir);
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error.into());
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_no_follow(path: &Path, writable: bool) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    // 与各目标平台 libc 的 O_NOFOLLOW | O_NONBLOCK 一致，不引入额外依赖。
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "s390x",
            target_arch = "loongarch64",
        )
    ))]
    const FLAGS: i32 = 0o400_000 | 0o4_000;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    const FLAGS: i32 = 0o100_000 | 0o4_000;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    const FLAGS: i32 = 0x0100 | 0x0004;

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    compile_error!("define O_NOFOLLOW | O_NONBLOCK for this Unix target");

    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(FLAGS)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn open_no_follow(path: &Path, writable: bool) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    let file = OpenOptions::new().read(true).write(writable).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::super::testing::{key, trust_root, Fixture};
    use super::super::{sign_manifest, sign_trust_root};
    use super::*;

    fn chain() -> (TrustRoot, Vec<u8>, TrustRoot, Vec<u8>, TrustRoot) {
        let v1 = trust_root(1, 2, &[key(1), key(2), key(3)]);
        let v2 = trust_root(2, 2, &[key(2), key(3), key(4)]);
        let v3 = trust_root(3, 2, &[key(3), key(4), key(5)]);
        let doc2 = sign_trust_root(&v2, &[key(1), key(2), key(3), key(4)]).unwrap();
        let doc3 = sign_trust_root(&v3, &[key(2), key(3), key(4), key(5)]).unwrap();
        (v1, doc2, v2, doc3, v3)
    }

    #[test]
    fn ledger_persists_multi_step_rotations_and_replays_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_dir = dir.path().join("trust-roots");
        let (v1, doc2, v2, doc3, v3) = chain();

        let mut ledger = TrustRootLedger::open(v1.clone(), &ledger_dir).unwrap();
        assert_eq!(ledger.version(), 1);
        assert_eq!(ledger.root(), &v1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&ledger_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        assert_eq!(ledger.apply_rotation(&doc2).unwrap(), 2);
        assert_eq!(ledger.root(), &v2);
        assert_eq!(ledger.apply_rotation(&doc3).unwrap(), 3);
        assert_eq!(ledger.root(), &v3);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(ledger_dir.join("v2.pmroot"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 重启后从创世根重放 v2 与 v3，结果完全一致。
        drop(ledger);
        let reopened = TrustRootLedger::open(v1, &ledger_dir).unwrap();
        assert_eq!(reopened.version(), 3);
        assert_eq!(reopened.root(), &v3);

        let fixture = Fixture::new();
        let old_toc = sign_manifest(&fixture.pack.manifest, &[key(1), key(2)]).unwrap();
        let new_toc = sign_manifest(&fixture.pack.manifest, &[key(4), key(5)]).unwrap();
        assert!(reopened.store().open_manifest(&old_toc).is_err());
        assert!(reopened.store().open_manifest(&new_toc).is_ok());

        // 配置里的创世根升级到 v2 后，已有 v2.pmroot 不阻塞启动，仍能重放 v3.pmroot。
        let bumped = TrustRootLedger::open(v2, &ledger_dir).unwrap();
        assert_eq!(bumped.version(), 3);
        assert_eq!(bumped.root(), &v3);
    }

    #[test]
    fn ledger_rejects_rollback_skips_and_forged_rotations_without_mutating_disk() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_dir = dir.path().join("trust-roots");
        let (v1, doc2, _v2, doc3, _v3) = chain();

        let mut ledger = TrustRootLedger::open(v1.clone(), &ledger_dir).unwrap();
        // 跳版本（v1 -> v3）被拒且不落盘。
        assert!(matches!(
            ledger.apply_rotation(&doc3),
            Err(TrustRootLedgerError::Pack(PackError::RootVersion {
                current: 1,
                got: 3
            }))
        ));
        assert!(!ledger_dir.join("v3.pmroot").exists());

        // 伪造签名被拒且不落盘。
        let forged =
            sign_trust_root(&trust_root(2, 2, &[key(8), key(9)]), &[key(8), key(9)]).unwrap();
        assert!(matches!(
            ledger.apply_rotation(&forged),
            Err(TrustRootLedgerError::Pack(PackError::Untrusted { .. }))
        ));
        assert!(!ledger_dir.join("v2.pmroot").exists());

        // 正常推进到 v3 后，回滚到 v2 或重放 v1 均被拒绝。
        assert_eq!(ledger.apply_rotation(&doc2).unwrap(), 2);
        assert_eq!(ledger.apply_rotation(&doc3).unwrap(), 3);
        assert!(matches!(
            ledger.apply_rotation(&doc2),
            Err(TrustRootLedgerError::Pack(PackError::RootVersion {
                current: 3,
                got: 2
            }))
        ));
        // 历史 v1 文档的旧密钥已失效（Untrusted），即使由当前 v3 密钥重签回滚也被 RootVersion 拒绝。
        let old_doc1 = sign_trust_root(&v1, &[key(1), key(2)]).unwrap();
        assert!(matches!(
            ledger.apply_rotation(&old_doc1),
            Err(TrustRootLedgerError::Pack(PackError::Untrusted { .. }))
        ));
        let resigned_doc1 = sign_trust_root(&v1, &[key(3), key(4)]).unwrap();
        assert!(matches!(
            ledger.apply_rotation(&resigned_doc1),
            Err(TrustRootLedgerError::Pack(PackError::RootVersion {
                current: 3,
                got: 1
            }))
        ));
        assert_eq!(ledger.version(), 3);
    }

    #[test]
    fn ledger_open_fails_closed_on_gaps_corruption_and_bad_filenames() {
        let (v1, doc2, _v2, doc3, _v3) = chain();

        // 缺 v2.pmroot、只有 v3.pmroot -> VersionGap。
        let gap_dir = tempfile::tempdir().unwrap();
        fs::write(gap_dir.path().join("v3.pmroot"), &doc3).unwrap();
        assert!(matches!(
            TrustRootLedger::open(v1.clone(), gap_dir.path()),
            Err(TrustRootLedgerError::VersionGap {
                expected: 2,
                found: 3
            })
        ));

        // 损坏的 v2.pmroot -> InvalidEntry（绝不静默跳过）。
        let corrupt_dir = tempfile::tempdir().unwrap();
        let mut bad_doc2 = doc2.clone();
        *bad_doc2.last_mut().unwrap() ^= 0xff;
        fs::write(corrupt_dir.path().join("v2.pmroot"), &bad_doc2).unwrap();
        assert!(matches!(
            TrustRootLedger::open(v1.clone(), corrupt_dir.path()),
            Err(TrustRootLedgerError::InvalidEntry { .. })
        ));

        // 超长文件 -> TooLarge。
        let big_dir = tempfile::tempdir().unwrap();
        fs::write(
            big_dir.path().join("v2.pmroot"),
            vec![0u8; MAX_TRUST_ROOT_LEN + 1],
        )
        .unwrap();
        assert!(matches!(
            TrustRootLedger::open(v1.clone(), big_dir.path()),
            Err(TrustRootLedgerError::TooLarge { version: 2 })
        ));

        // 非规范文件名（含前导零、v0 或乱写）-> InvalidEntry。
        for bad_name in ["v0.pmroot", "v02.pmroot", "v+2.pmroot", "bad.pmroot"] {
            let bad_dir = tempfile::tempdir().unwrap();
            fs::write(bad_dir.path().join(bad_name), &doc2).unwrap();
            assert!(
                matches!(
                    TrustRootLedger::open(v1.clone(), bad_dir.path()),
                    Err(TrustRootLedgerError::InvalidEntry { .. })
                ),
                "{bad_name}"
            );
        }

        // 残留临时文件在 open 时被清理，不影响正常重放。
        let tmp_dir = tempfile::tempdir().unwrap();
        fs::write(tmp_dir.path().join(".v2-999-0.tmp"), b"partial").unwrap();
        fs::write(tmp_dir.path().join("v2.pmroot"), &doc2).unwrap();
        let ledger = TrustRootLedger::open(v1, tmp_dir.path()).unwrap();
        assert_eq!(ledger.version(), 2);
        assert!(!tmp_dir.path().join(".v2-999-0.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn ledger_rejects_symlinks_for_dir_and_rotation_files() {
        let (v1, doc2, _, _, _) = chain();
        let dir = tempfile::tempdir().unwrap();
        let real_file = dir.path().join("real-v2");
        fs::write(&real_file, &doc2).unwrap();

        let ledger_dir = dir.path().join("ledger");
        fs::create_dir(&ledger_dir).unwrap();
        std::os::unix::fs::symlink(&real_file, ledger_dir.join("v2.pmroot")).unwrap();
        assert!(matches!(
            TrustRootLedger::open(v1.clone(), &ledger_dir),
            Err(TrustRootLedgerError::Io(_))
        ));

        let real_dir = dir.path().join("real-dir");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.path().join("link-dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(matches!(
            TrustRootLedger::open(v1, &link_dir),
            Err(TrustRootLedgerError::UnsafeLayout(_))
        ));
    }
}
