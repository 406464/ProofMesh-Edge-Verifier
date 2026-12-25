//! 签名自升级：Ed25519 发布清单 + SHA-256 锁定，不经过 Docker。
//!
//! 信任链：编译时内置的信任根 → 逐版轮转的信任根 → 发布公钥 → 清单 → 制品哈希。
//! 每一版信任根都要同时由上一版和自己的根密钥签名，因此发布密钥泄露后可以用离线根密钥换掉。
//!
//! 调用顺序：
//! 1. `start` 启动时调用 [`Updater::on_startup`]；返回 [`Startup::RolledBack`] 时立即退出，由 systemd 拉起旧版。
//! 2. 第一次心跳成功后调用 [`Updater::confirm_startup`]。启动失败可直接调用 [`Updater::rollback`]。
//! 3. 每个任务在执行期间持有 [`ActivityGate::begin_task`] 返回的守卫。
//! 4. 定期 [`Updater::check`] → [`Updater::download`] → [`Updater::activate`]；成功后退出进程以换用新版。
//!
//! 候选程序必须支持 `self-check` 子命令：打印 [`self_check_line`] 并以 0 退出，且不得调用本模块。
//! 所有方法都是阻塞的，在异步运行时里要放进 `spawn_blocking`。

use std::cmp::Ordering;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod signed;

use signed::{
    check_url, malformed, open_manifest, DocError, Envelope, Feed, TrustRoot, MAX_FEED_BYTES,
    MAX_ROOT_CHAIN, PRODUCT,
};

/// 发布构建时用环境变量 `PMEV_UPDATE_ROOT_JSON` 写入的信任根（只含公钥）。
/// 没有设置时自升级不可用，不会退化成不验签。
pub const EMBEDDED_ROOT_JSON: Option<&str> = option_env!("PMEV_UPDATE_ROOT_JSON");

/// 新版本最多允许启动这么多次而未确认，再启动就回滚。
pub const MAX_PROBATION_STARTS: u32 = 3;

const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_REJECTED: usize = 32;
const MAX_REDIRECTS: usize = 5;
const MAX_SELF_CHECK_OUTPUT: u64 = 64 * 1024;
const FEED_TIMEOUT: Duration = Duration::from_secs(30);
const ARTIFACT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

type Result<T> = std::result::Result<T, UpdateError>;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("this build has no embedded update root; self-update is disabled")]
    NoTrustRoot,
    #[error("update URL is not allowed: {0}")]
    InsecureUrl(&'static str),
    #[error("update request failed: {0}")]
    Http(String),
    #[error("update server returned HTTP {0}")]
    HttpStatus(u16),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("response exceeds {0} bytes")]
    TooLarge(u64),
    #[error("malformed {what}: {why}")]
    Malformed { what: &'static str, why: String },
    #[error("{0} does not carry enough valid signatures")]
    BadSignature(&'static str),
    #[error("root chain jumps from version {have} to {got}")]
    RootGap { have: u64, got: u64 },
    #[error("update root has expired")]
    RootExpired,
    #[error("release manifest has expired")]
    Expired,
    #[error("release manifest is dated in the future; check the system clock")]
    NotYetValid,
    #[error("release manifest is older than one already seen")]
    Replayed,
    #[error("refusing to downgrade from {running} to {offered}")]
    Downgrade { running: Version, offered: Version },
    #[error("release has no artifact for {0}")]
    NoArtifact(String),
    #[error("artifact size does not match the manifest")]
    SizeMismatch,
    #[error("artifact SHA-256 does not match the manifest")]
    HashMismatch,
    #[error("a task is running; update postponed")]
    Busy,
    #[error("another update operation is in progress")]
    UpdateInProgress,
    #[error("an update is already installed and waiting for restart or confirmation")]
    RestartPending,
    #[error("candidate failed its self-check: {0}")]
    SelfCheckFailed(String),
    #[error("no unconfirmed update to roll back")]
    NothingToRollBack,
    #[error("previous executable is missing or altered; cannot roll back")]
    BackupDamaged,
    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl From<DocError> for UpdateError {
    fn from(error: DocError) -> Self {
        match error {
            DocError::Malformed { what, why } => Self::Malformed { what, why },
            DocError::BadSignature(what) => Self::BadSignature(what),
            DocError::RootGap { have, got } => Self::RootGap { have, got },
            DocError::RootExpired => Self::RootExpired,
            DocError::Expired => Self::Expired,
            DocError::NotYetValid => Self::NotYetValid,
            DocError::NoArtifact(target) => Self::NoArtifact(target),
            DocError::TooLarge(limit) => Self::TooLarge(limit),
            DocError::InsecureUrl(why) => Self::InsecureUrl(why),
        }
    }
}

fn io_err(context: &'static str) -> impl FnOnce(io::Error) -> UpdateError {
    move |source| UpdateError::Io { context, source }
}

// ---------------------------------------------------------------- 本地状态

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// 内置根之后的轮转记录，读取时重新验签。
    root_chain: Vec<Envelope>,
    sequence: u64,
    manifest_sha256: String,
    /// 见过的最晚签发时间；本机时钟被拨回时用它判断过期。
    clock_floor_ms: u64,
    /// 启动失败并已回滚的制品，不再安装。
    rejected: Vec<String>,
    pending: Option<Pending>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    from_version: Version,
    to_version: Version,
    from_sha256: String,
    to_sha256: String,
    starts: u32,
}

impl State {
    fn reject(&mut self, sha256: &str) {
        if !self.rejected.iter().any(|known| known == sha256) {
            if self.rejected.len() >= MAX_REJECTED {
                self.rejected.remove(0);
            }
            self.rejected.push(sha256.to_owned());
        }
    }
}

// ---------------------------------------------------------------- 任务互斥

/// 任务与升级之间的跨进程互斥。锁由内核持有，进程崩溃后自动释放。
#[derive(Debug, Clone)]
pub struct ActivityGate {
    path: PathBuf,
}

/// 任务执行期间持有；存在任意一个守卫时不会替换程序。
#[derive(Debug)]
pub struct TaskGuard {
    _lock: FileLock,
}

/// 持有的 flock。必须显式解锁：其他线程正在拉起的子进程在 `exec` 之前也持有这个描述符，
/// 只关闭文件的话，锁会多留一段时间，下一次加锁会误报占用。
#[derive(Debug)]
struct FileLock(File);

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.0);
    }
}

impl ActivityGate {
    pub fn new(state_dir: &Path) -> Result<Self> {
        create_private_dir(state_dir)?;
        Ok(Self {
            path: state_dir.join("activity.lock"),
        })
    }

    /// 返回 `None` 表示正在换版，此时不应领取任务。
    pub fn begin_task(&self) -> Result<Option<TaskGuard>> {
        let file = open_lock(&self.path)?;
        match fs4::FileExt::try_lock_shared(&file) {
            Ok(()) => Ok(Some(TaskGuard {
                _lock: FileLock(file),
            })),
            Err(fs4::TryLockError::WouldBlock) => Ok(None),
            Err(fs4::TryLockError::Error(e)) => Err(io_err("lock activity file")(e)),
        }
    }

    fn exclusive(&self) -> Result<FileLock> {
        try_exclusive(&self.path, UpdateError::Busy)
    }
}

fn open_lock(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(io_err("open lock file"))
}

fn try_exclusive(path: &Path, busy: UpdateError) -> Result<FileLock> {
    let file = open_lock(path)?;
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(FileLock(file)),
        Err(fs4::TryLockError::WouldBlock) => Err(busy),
        Err(fs4::TryLockError::Error(e)) => Err(io_err("lock update file")(e)),
    }
}

// ---------------------------------------------------------------- 升级器

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub feed_url: String,
    pub state_dir: PathBuf,
    /// 要替换的程序，必须是解析过符号链接的真实路径。
    pub executable: PathBuf,
    pub running_version: Version,
    pub target: String,
    /// 只放行 `http://127.0.0.0/8` 和 `http://[::1]`，供测试使用。
    pub allow_loopback_http: bool,
}

impl UpdaterConfig {
    /// 必须在进程启动时调用：程序被替换后 Linux 的 `current_exe` 会指向已删除的文件。
    pub fn for_current_exe(feed_url: String, state_dir: PathBuf) -> Result<Self> {
        let executable = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(io_err("locate current executable"))?;
        let running_version =
            Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| malformed("build version", e))?;
        let target =
            current_target().ok_or_else(|| UpdateError::NoArtifact("this platform".into()))?;
        Ok(Self {
            feed_url,
            state_dir,
            executable,
            running_version,
            target: target.to_owned(),
            allow_loopback_http: false,
        })
    }
}

/// 当前构建对应的发布目标名；未列出的平台不提供自升级。
pub fn current_target() -> Option<&'static str> {
    let musl = cfg!(target_env = "musl");
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") if musl => Some("x86_64-unknown-linux-musl"),
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") if musl => Some("aarch64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        ("windows", "aarch64") => Some("aarch64-pc-windows-msvc"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        _ => None,
    }
}

/// `self-check` 子命令成功时必须单独打印的一行。
pub fn self_check_line(version: &Version) -> String {
    format!("{PRODUCT} {version} self-check ok")
}

/// 已通过验签、可以下载的版本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    version: Version,
    sequence: u64,
    expires_at_ms: u64,
    url: String,
    size: u64,
    sha256: [u8; 32],
}

impl Release {
    pub fn version(&self) -> &Version {
        &self.version
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    UpToDate,
    Available(Release),
    /// 该版本曾在本机启动失败并回滚，等待下一个版本。
    PreviouslyFailed(Version),
    RestartPending,
}

/// 大小和 SHA-256 已核对的制品，只存在于内存。
#[derive(Debug)]
pub struct VerifiedArtifact {
    release: Release,
    bytes: Vec<u8>,
}

/// 新程序已就位。持有期间不会有新任务开始，调用方应尽快退出进程。
#[derive(Debug)]
#[must_use = "restart the process to run the new version"]
pub struct Activated {
    pub version: Version,
    _activity: FileLock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    Normal,
    /// 新版本试运行中，健康后要调用 [`Updater::confirm_startup`]。
    Probation {
        version: Version,
        starts: u32,
    },
    /// 已换回旧程序，当前进程必须退出并由守护服务重新拉起。
    RolledBack {
        failed: Version,
        restored: Version,
    },
}

pub struct Updater {
    config: UpdaterConfig,
    root: TrustRoot,
    agent: ureq::Agent,
    gate: ActivityGate,
    self_check_args: Vec<OsString>,
    self_check_timeout: Duration,
}

impl Updater {
    pub fn with_embedded_root(config: UpdaterConfig) -> Result<Self> {
        Self::new(config, EMBEDDED_ROOT_JSON.ok_or(UpdateError::NoTrustRoot)?)
    }

    pub fn new(config: UpdaterConfig, root_json: &str) -> Result<Self> {
        let root = TrustRoot::parse(root_json)?;
        let gate = ActivityGate::new(&config.state_dir)?;
        // rustls 弃用 ring 是因为它没有后量子算法；aws-lc-rs 会给家用机构建引入 CMake/NASM。
        // 制品的真实性由 Ed25519 清单保证，不依赖 TLS。
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        // 重定向由 fetch 逐跳检查，不交给 HTTP 库。
        let mut builder = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!config.allow_loopback_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .user_agent(concat!("pmev-worker/", env!("CARGO_PKG_VERSION")));
        if config.allow_loopback_http {
            builder = builder.proxy(None);
        }
        let updater = Self {
            agent: builder.build().new_agent(),
            config,
            root,
            gate,
            self_check_args: vec!["self-check".into()],
            self_check_timeout: SELF_CHECK_TIMEOUT,
        };
        check_url(&updater.config.feed_url, updater.config.allow_loopback_http)?;
        Ok(updater)
    }

    /// 拉取并验证发布清单。只更新信任根和防重放记录，不下载制品。
    pub fn check(&self) -> Result<Check> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        if state.pending.is_some() {
            return Ok(Check::RestartPending);
        }
        let bytes = self.fetch(&self.config.feed_url, MAX_FEED_BYTES, FEED_TIMEOUT)?;
        self.evaluate(&bytes, &mut state, now_ms()?)
    }

    fn evaluate(&self, feed: &[u8], state: &mut State, system_now: u64) -> Result<Check> {
        let feed: Feed = serde_json::from_slice(feed).map_err(|e| malformed("feed", e))?;
        // 保存的链若接不上内置根（例如重新发布了内置根），就从内置根重新开始。
        let (known, mut chain) = self
            .root
            .advance(&state.root_chain)
            .unwrap_or_else(|_| (self.root.clone(), Vec::new()));
        let (root, added) = known.advance(&feed.roots)?;
        if !added.is_empty() {
            chain.extend(added);
            if chain.len() > MAX_ROOT_CHAIN {
                return Err(malformed("root", "chain too long").into());
            }
            state.root_chain = chain;
            if root.release != known.release {
                // 旧发布密钥可能曾签出极大的序号，换钥后重新计数，避免更新被永久卡死。
                state.sequence = 0;
                state.manifest_sha256.clear();
                state.clock_floor_ms = 0;
            }
            // 先落盘：即使清单不合格，已撤销的发布密钥也不能再用。
            self.save_state(state)?;
        }
        let now = system_now.max(state.clock_floor_ms);
        let payload = &feed.manifest.payload;
        let (doc, version) = open_manifest(&root, &feed.manifest, system_now, now)?;
        let digest = hex::encode(Sha256::digest(payload.as_bytes()));
        if doc.sequence < state.sequence
            || (doc.sequence == state.sequence
                && !state.manifest_sha256.is_empty()
                && state.manifest_sha256 != digest)
        {
            return Err(UpdateError::Replayed);
        }
        if state.manifest_sha256 != digest {
            state.sequence = doc.sequence;
            state.manifest_sha256 = digest;
            state.clock_floor_ms = state.clock_floor_ms.max(doc.issued_at_ms);
            self.save_state(state)?;
        }

        match version.cmp_precedence(&self.config.running_version) {
            Ordering::Equal => return Ok(Check::UpToDate),
            Ordering::Less => {
                return Err(UpdateError::Downgrade {
                    running: self.config.running_version.clone(),
                    offered: version,
                })
            }
            Ordering::Greater => {}
        }
        let (artifact, sha256) =
            doc.artifact(&self.config.target, self.config.allow_loopback_http)?;
        if state.rejected.contains(&hex::encode(sha256)) {
            return Ok(Check::PreviouslyFailed(version));
        }
        Ok(Check::Available(Release {
            version,
            sequence: doc.sequence,
            expires_at_ms: doc.expires_at_ms,
            url: artifact.url.clone(),
            size: artifact.size,
            sha256,
        }))
    }

    /// 下载到内存并核对大小与哈希；未通过核对的内容不会写入磁盘。
    pub fn download(&self, release: &Release) -> Result<VerifiedArtifact> {
        let bytes = self.fetch(&release.url, release.size, ARTIFACT_TIMEOUT)?;
        if bytes.len() as u64 != release.size {
            return Err(UpdateError::SizeMismatch);
        }
        if Sha256::digest(&bytes)[..] != release.sha256 {
            return Err(UpdateError::HashMismatch);
        }
        Ok(VerifiedArtifact {
            release: release.clone(),
            bytes,
        })
    }

    /// 自检候选程序并原子替换。有任务在执行时返回 [`UpdateError::Busy`]，空闲后可用同一制品重试。
    pub fn activate(&self, artifact: &VerifiedArtifact) -> Result<Activated> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        if state.pending.is_some() {
            return Err(UpdateError::RestartPending);
        }
        // 下载期间另一个进程可能已见过更新的清单。
        if artifact.release.sequence < state.sequence {
            return Err(UpdateError::Replayed);
        }
        if artifact.release.expires_at_ms <= now_ms()?.max(state.clock_floor_ms) {
            return Err(UpdateError::Expired);
        }
        let activity = self.gate.exclusive()?;
        let version = artifact.release.version.clone();
        let executable = &self.config.executable;
        let staged = self.sibling("staged");
        self.remove_leftovers();

        let prepared = write_new_executable(&staged, &artifact.bytes)
            .and_then(|()| self.self_check(&staged, &version))
            .and_then(|()| copy_synced(executable, &self.sibling("previous")));
        let from_sha256 = match prepared {
            Ok(hash) => hash,
            Err(e) => {
                self.remove_leftovers();
                return Err(e);
            }
        };
        // 先记账再替换，这样在任何一步断电，下次启动都能按哈希判断停在哪里。
        state.pending = Some(Pending {
            from_version: self.config.running_version.clone(),
            to_version: version.clone(),
            from_sha256,
            to_sha256: hex::encode(artifact.release.sha256),
            starts: 0,
        });
        self.save_state(&state)?;
        if let Err(e) = replace_file(&staged, executable, &self.sibling("displaced")) {
            state.pending = None;
            self.save_state(&state)?;
            return Err(e);
        }
        Ok(Activated {
            version,
            _activity: activity,
        })
    }

    /// 只由长期运行的 `start` 调用。每次调用计一次启动，次数用完仍未确认就回滚。
    pub fn on_startup(&self) -> Result<Startup> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        let Some(pending) = state.pending.as_mut() else {
            self.remove_leftovers();
            return Ok(Startup::Normal);
        };
        let current = hash_file(&self.config.executable)?;
        if current == pending.to_sha256 {
            if pending.starts >= MAX_PROBATION_STARTS {
                return self.roll_back(state);
            }
            pending.starts += 1;
            let startup = Startup::Probation {
                version: pending.to_version.clone(),
                starts: pending.starts,
            };
            self.save_state(&state)?;
            return Ok(startup);
        }
        // 程序不是新版：替换没有发生、回滚后没来得及记账，或用户重新安装过。
        if current == pending.from_sha256 && pending.starts > 0 {
            let failed = pending.to_sha256.clone();
            state.reject(&failed);
        }
        state.pending = None;
        self.save_state(&state)?;
        self.remove_leftovers();
        Ok(Startup::Normal)
    }

    /// 新版本已健康运行。重复调用无副作用；旧进程调用不会误确认。
    pub fn confirm_startup(&self) -> Result<()> {
        let _operation = self.lock_operation()?;
        let mut state = self.load_state()?;
        let confirmed = state.pending.as_ref().is_some_and(|pending| {
            pending.starts > 0 && pending.to_version == self.config.running_version
        });
        if confirmed {
            state.pending = None;
            self.save_state(&state)?;
            self.remove_leftovers();
        }
        Ok(())
    }

    /// 新版本自己发现无法工作时立即换回旧版。
    pub fn rollback(&self) -> Result<Startup> {
        let _operation = self.lock_operation()?;
        self.roll_back(self.load_state()?)
    }

    fn roll_back(&self, mut state: State) -> Result<Startup> {
        let pending = state.pending.take().ok_or(UpdateError::NothingToRollBack)?;
        let previous = self.sibling("previous");
        if hash_file(&previous).ok().as_ref() != Some(&pending.from_sha256) {
            return Err(UpdateError::BackupDamaged);
        }
        replace_file(
            &previous,
            &self.config.executable,
            &self.sibling("displaced"),
        )?;
        state.reject(&pending.to_sha256);
        self.save_state(&state)?;
        Ok(Startup::RolledBack {
            failed: pending.to_version,
            restored: pending.from_version,
        })
    }

    fn lock_operation(&self) -> Result<FileLock> {
        try_exclusive(
            &self.config.state_dir.join("update.lock"),
            UpdateError::UpdateInProgress,
        )
    }

    fn state_path(&self) -> PathBuf {
        self.config.state_dir.join("update-state.json")
    }

    fn load_state(&self) -> Result<State> {
        let file = match File::open(self.state_path()) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(io_err("open update state")(e)),
        };
        let bytes = read_limited(file, MAX_STATE_BYTES, "read update state")?;
        serde_json::from_slice(&bytes).map_err(|e| malformed("update state", e).into())
    }

    fn save_state(&self, state: &State) -> Result<()> {
        let bytes = serde_json::to_vec(state).map_err(|e| malformed("update state", e))?;
        let temporary = self.config.state_dir.join("update-state.json.tmp");
        let mut file = File::create(&temporary).map_err(io_err("create update state"))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(io_err("write update state"))?;
        drop(file);
        fs::rename(&temporary, self.state_path()).map_err(io_err("replace update state"))?;
        sync_parent(&temporary)
    }

    /// 与程序同目录的辅助文件，保证同一文件系统内改名；保留扩展名以便 Windows 执行。
    fn sibling(&self, role: &str) -> PathBuf {
        let executable = &self.config.executable;
        let mut name = executable.file_stem().unwrap_or_default().to_owned();
        name.push(".");
        name.push(role);
        if let Some(extension) = executable.extension() {
            name.push(".");
            name.push(extension);
        }
        executable.with_file_name(name)
    }

    /// 尽力清理。Windows 上仍在运行的旧程序删不掉，留到下次启动。
    fn remove_leftovers(&self) {
        for role in ["staged", "previous", "displaced"] {
            let _ = fs::remove_file(self.sibling(role));
        }
    }

    fn self_check(&self, candidate: &Path, version: &Version) -> Result<()> {
        // 输出写文件而不是管道，候选程序不会因管道写满或孙进程占用而卡住这里。
        let output_path = self.config.state_dir.join("self-check.out");
        let output = File::create(&output_path).map_err(io_err("create self-check output"))?;
        let mut attempts = 0;
        let mut child = loop {
            let stdout = output
                .try_clone()
                .map_err(io_err("clone self-check output"))?;
            match Command::new(candidate)
                .args(&self.self_check_args)
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => break child,
                // 其他线程此刻 fork 出的子进程可能短暂继承了写句柄（ETXTBSY）。
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(UpdateError::SelfCheckFailed(e.to_string())),
            }
        };
        let deadline = Instant::now() + self.self_check_timeout;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(io_err("wait for self-check"))? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(UpdateError::SelfCheckFailed("timed out".into()));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        drop(output);
        if !status.success() {
            return Err(UpdateError::SelfCheckFailed(status.to_string()));
        }
        let file = File::open(&output_path).map_err(io_err("open self-check output"))?;
        let mut text = Vec::new();
        file.take(MAX_SELF_CHECK_OUTPUT)
            .read_to_end(&mut text)
            .map_err(io_err("read self-check output"))?;
        let expected = self_check_line(version);
        if !String::from_utf8_lossy(&text)
            .lines()
            .any(|line| line.trim_end() == expected)
        {
            return Err(UpdateError::SelfCheckFailed(
                "program does not report the version in the manifest".into(),
            ));
        }
        Ok(())
    }

    fn fetch(&self, start: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>> {
        let mut url = check_url(start, self.config.allow_loopback_http)?;
        for _ in 0..=MAX_REDIRECTS {
            let mut response = self
                .agent
                .get(url.as_str())
                .config()
                .timeout_global(Some(timeout))
                .build()
                .call()
                .map_err(|e| UpdateError::Http(e.to_string().chars().take(200).collect()))?;
            match response.status().as_u16() {
                200 => {
                    if response
                        .body()
                        .content_length()
                        .is_some_and(|len| len > limit)
                    {
                        return Err(UpdateError::TooLarge(limit));
                    }
                    return read_limited(response.body_mut().as_reader(), limit, "read response");
                }
                301 | 302 | 303 | 307 | 308 => {
                    let next = response
                        .headers()
                        .get("location")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| url.join(value).ok())
                        .ok_or(UpdateError::InsecureUrl("bad redirect"))?;
                    url = check_url(next.as_str(), self.config.allow_loopback_http)?;
                }
                status => return Err(UpdateError::HttpStatus(status)),
            }
        }
        Err(UpdateError::TooManyRedirects)
    }
}

// ---------------------------------------------------------------- 文件工具

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or(UpdateError::NotYetValid)
}

fn read_limited(reader: impl Read, limit: u64, context: &'static str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_err(context))?;
    if bytes.len() as u64 > limit {
        return Err(UpdateError::TooLarge(limit));
    }
    Ok(bytes)
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(io_err("open executable"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer).map_err(io_err("read executable"))? {
            0 => return Ok(hex::encode(hasher.finalize())),
            read => hasher.update(&buffer[..read]),
        }
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .map_err(io_err("create state directory"))
}

fn write_new_executable(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o755);
    let mut file = options
        .open(path)
        .map_err(io_err("create staged executable"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(io_err("write staged executable"))
}

/// 备份当前程序并返回备份内容的哈希。
fn copy_synced(from: &Path, to: &Path) -> Result<String> {
    fs::copy(from, to).map_err(io_err("back up executable"))?;
    OpenOptions::new()
        .write(true)
        .open(to)
        .and_then(|file| file.sync_all())
        .map_err(io_err("sync executable backup"))?;
    hash_file(to)
}

/// 用 `source` 替换 `target`。Unix 上是一次原子改名。
/// Windows 不能覆盖正在运行的 exe，但允许给它改名，所以退回到两步改名；第二步失败时恢复原状。
fn replace_file(source: &Path, target: &Path, displaced: &Path) -> Result<()> {
    let direct = fs::rename(source, target);
    if !cfg!(windows) || direct.is_ok() {
        direct.map_err(io_err("replace executable"))?;
        return sync_parent(target);
    }
    let _ = fs::remove_file(displaced);
    rename_retrying(target, displaced)?;
    if let Err(e) = rename_retrying(source, target) {
        rename_retrying(displaced, target)?;
        return Err(e);
    }
    Ok(())
}

/// 杀毒软件扫描新文件时会短暂占用，稍后重试。
fn rename_retrying(from: &Path, to: &Path) -> Result<()> {
    let mut attempts = 0;
    loop {
        match fs::rename(from, to) {
            Err(_) if attempts < 20 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result.map_err(io_err("replace executable")),
        }
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(io_err("sync directory"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests;
