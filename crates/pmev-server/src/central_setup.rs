//! Loads and checks the programs of the central review: the trusted compiler and both
//! kernels. Without all of them nothing can be signed as passed, and there is no option to
//! leave one out.

use crate::canary_checker::{CanaryCheckerLimits, CenterCanaryChecker};
use crate::central_review::{alert, CentralKernels, CentralReview};
use crate::edge_api::{CanaryDesk, EdgeConfig, PackIndex};
use crate::http_util::stopped;
use crate::metrics::Metrics;
use crate::statement_compiler::{
    CenterCompiler, CompilerLimits, LeanInstall, LeanInstallConfig, LibraryRoot,
};
use pmev_arbiter::final_review::{FinalReviewer, ReviewerConfig};
use pmev_arbiter::kernel_pool::{
    BaseInventory, BaseRoot, KernelConfig, KernelPool, PoolLimits, PoolStatus, Staging,
};
use pmev_arbiter::official_replay::{ReplayConfig, ReplayPool};
use pmev_cas::packfile::{ExpectedPack, TrustStore, VerifiedManifest};
use pmev_cas::Hash;
use pmev_contract::pm_v1::is_valid_sha256_hex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;
const READY_POLL: Duration = Duration::from_secs(1);
/// Finished jobs waiting for a review thread. The rest waits in the store.
const REVIEW_QUEUE: usize = 64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub program: PathBuf,
    pub sha256: String,
}

/// A signed `.ltoc` file and the pack it must describe.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub file: PathBuf,
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryDir {
    pub dir: PathBuf,
    pub manifests: Vec<ManifestFile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Resources {
    /// Processes of each kernel, and proofs reviewed at the same time.
    pub workers: usize,
    pub kernel_threads: u32,
    /// Per kernel process. Lean with Mathlib alone needs about 8 GB.
    pub kernel_memory_mb: u64,
    pub compiler_memory_mb: u64,
    pub startup_secs: u64,
    pub check_secs: u64,
    pub proofs_per_process: NonZeroU32,
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            workers: 1,
            kernel_threads: 4,
            kernel_memory_mb: 16_384,
            compiler_memory_mb: 4_096,
            startup_secs: 900,
            check_secs: 900,
            proofs_per_process: NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN),
        }
    }
}

/// What the center uses to judge the jobs of one environment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentralEnvironment {
    /// The Lean installation, with `bin` and `lib`.
    pub lean: PathBuf,
    /// SHA-256 of every program and shared library below `lean`.
    pub native: BTreeMap<String, String>,
    /// Alone in its directory.
    pub exporter: Program,
    /// In search order; `lib/lean` of the installation has to be one of them.
    pub library: Vec<LibraryDir>,
    pub sieve: Program,
    pub replay: Program,
    /// Modules the kernels keep loaded, for example `Mathlib`.
    pub preload: Vec<String>,
    #[serde(default)]
    pub resources: Resources,
}

/// By environment id of the Host.
pub type CentralConfig = BTreeMap<String, CentralEnvironment>;

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} is too large", path.display()));
    }
    Ok(bytes)
}

impl CentralEnvironment {
    fn check(&self) -> Result<(), &'static str> {
        let programs = [&self.exporter, &self.sieve, &self.replay];
        let mut paths = programs
            .iter()
            .map(|program| &program.program)
            .chain([&self.lean])
            .chain(self.library.iter().map(|root| &root.dir))
            .chain(
                self.library
                    .iter()
                    .flat_map(|r| r.manifests.iter().map(|m| &m.file)),
            );
        if !paths.all(|path| path.is_absolute()) {
            return Err("contains a path that is not absolute");
        }
        let mut digests = programs
            .iter()
            .map(|program| &program.sha256)
            .chain(self.native.values());
        if !digests.all(|digest| is_valid_sha256_hex(digest)) {
            return Err("contains an invalid sha256");
        }
        if self.native.is_empty() || self.library.is_empty() || self.preload.is_empty() {
            return Err("needs native, library and preload");
        }
        let limits = &self.resources;
        if !(1..=64).contains(&limits.workers)
            || !(1..=256).contains(&limits.kernel_threads)
            || !(256..=1 << 20).contains(&limits.kernel_memory_mb)
            || !(256..=1 << 20).contains(&limits.compiler_memory_mb)
            || !(1..=86_400).contains(&limits.startup_secs)
            || !(1..=86_400).contains(&limits.check_secs)
        {
            return Err("has resources out of range");
        }
        Ok(())
    }
}

/// Only the shape is checked here. The files are read in the background, see [`run`].
pub fn read_config(path: &Path, edge: &EdgeConfig) -> Result<CentralConfig, String> {
    let text = read_bounded(path, MAX_CONFIG_BYTES).map_err(|_| "cannot be read")?;
    let config: CentralConfig = serde_json::from_slice(&text).map_err(|error| {
        // The message of serde could quote a file that was named by mistake.
        let (line, column) = (error.line(), error.column());
        format!("is not valid JSON of the expected shape (line {line}, column {column})")
    })?;
    if edge.pack_trust.is_none() {
        return Err("requires PM_VERIFY_EDGE_PACK_TRUST_ROOT".into());
    }
    for (id, environment) in &config {
        if !edge.environments.contains_key(id) {
            return Err(format!(
                "names environment {id}, which nodes are not offered"
            ));
        }
        environment
            .check()
            .map_err(|reason| format!("{reason} (environment {id})"))?;
    }
    Ok(config)
}

fn manifests(
    root: &LibraryDir,
    toolchain: &str,
    trust: &TrustStore,
) -> Result<Vec<VerifiedManifest>, String> {
    root.manifests
        .iter()
        .map(|entry| {
            let signed = read_bounded(&entry.file, MAX_MANIFEST_BYTES)?;
            let expected = ExpectedPack {
                pack_id: &entry.pack_id,
                bao_root: Hash::from_hex(&entry.bao_root).map_err(|error| error.to_string())?,
                lcas_len: entry.size,
                toolchain,
                modules: &[],
            };
            trust
                .verify_manifest(&signed, &expected)
                .map_err(|error| format!("manifest of pack {}: {error}", entry.pack_id))
        })
        .collect()
}

/// Returns once the pool serves. A pool that fails to start keeps trying by itself.
fn await_pool(
    name: &str,
    environment: &str,
    ready: impl Fn(Duration) -> bool,
    status: impl Fn() -> PoolStatus,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut reported = None;
    while !ready(READY_POLL) {
        if stop.load(Ordering::Relaxed) {
            return Err("the server is stopping".into());
        }
        let error = status().last_error;
        if error.is_some() && error != reported {
            tracing::error!(
                environment,
                kernel = name,
                ?error,
                "a central kernel does not start"
            );
            reported = error;
        }
    }
    Ok(())
}

struct PreparedEnvironment {
    kernels: CentralKernels,
    canary: CenterCanaryChecker,
}

/// Reads the whole base several times and starts the kernels.
fn prepare(
    id: &str,
    environment: &CentralEnvironment,
    toolchain: &str,
    trust: &TrustStore,
    directory: &Path,
    metrics: Arc<Metrics>,
    stop: &Arc<AtomicBool>,
) -> Result<PreparedEnvironment, String> {
    let resources = &environment.resources;
    let mut library = Vec::new();
    let mut base = Vec::new();
    for root in &environment.library {
        let packs = manifests(root, toolchain, trust)?;
        base.push(BaseRoot {
            dir: root.dir.clone(),
            packs: packs.clone(),
        });
        library.push(LibraryRoot {
            dir: root.dir.clone(),
            packs,
        });
    }
    let install = LeanInstallConfig {
        toolchain: toolchain.to_owned(),
        root: environment.lean.clone(),
        native: environment.native.clone(),
        exporter: environment.exporter.program.clone(),
        exporter_sha256: environment.exporter.sha256.clone(),
        library,
    };
    let install = Arc::new(LeanInstall::verify(install, stop).map_err(|error| error.to_string())?);
    let compiler = CenterCompiler::start(
        BTreeMap::from([(id.to_owned(), install.clone())]),
        &directory.join("compiler"),
        CompilerLimits {
            memory_bytes: resources.compiler_memory_mb << 20,
            parallel: resources.workers,
            ..CompilerLimits::default()
        },
        stop.clone(),
    )?;
    let canary = CenterCanaryChecker::start(
        install,
        &directory.join("canary"),
        CanaryCheckerLimits {
            memory_bytes: resources.compiler_memory_mb << 20,
            wall_timeout: Duration::from_secs(resources.check_secs).min(Duration::from_secs(180)),
            ..CanaryCheckerLimits::default()
        },
        stop.clone(),
    )?;

    let samples = directory.join("disagreements");
    std::fs::create_dir_all(&samples).map_err(|error| format!("sample directory: {error}"))?;
    let staging = Staging::open(&directory.join("staging"))
        .map_err(|error| format!("staging directory: {error}"))?;
    let base =
        Arc::new(BaseInventory::new(toolchain, base).map_err(|error| format!("base: {error}"))?);
    let limits = PoolLimits {
        workers: resources.workers,
        max_waiting: REVIEW_QUEUE,
        queue_timeout: Duration::from_secs(resources.check_secs),
        startup_timeout: Duration::from_secs(resources.startup_secs),
        check_timeout: Duration::from_secs(resources.check_secs),
        ping_interval: Duration::from_secs(60),
        ping_timeout: Duration::from_secs(30),
        memory_limit_bytes: resources.kernel_memory_mb << 20,
        backoff_min: Duration::from_secs(1),
        backoff_max: Duration::from_secs(300),
    };
    let sieve = KernelConfig {
        program: environment.sieve.program.clone(),
        program_sha256: environment.sieve.sha256.clone(),
        preload: environment.preload.clone(),
        threads: resources.kernel_threads,
        limits: limits.clone(),
    };
    let sieve = KernelPool::start(sieve, base.clone(), staging.clone())
        .map_err(|error| format!("sieve: {error}"))?;
    let official = ReplayConfig {
        program: environment.replay.program.clone(),
        program_sha256: environment.replay.sha256.clone(),
        toolchain: environment.lean.clone(),
        preload: environment.preload.clone(),
        proofs_per_process: resources.proofs_per_process,
        limits,
    };
    let official = ReplayPool::start(official, base, &staging)
        .map_err(|error| format!("official replay: {error}"))?;
    await_pool(
        "sieve",
        id,
        |time| sieve.wait_ready(time),
        || sieve.status(),
        stop,
    )?;
    await_pool(
        "official",
        id,
        |time| official.wait_ready(time),
        || official.status(),
        stop,
    )?;

    let (sieve, official) = (Arc::new(sieve), Arc::new(official));
    let reviewer = FinalReviewer::new(
        ReviewerConfig {
            environment_id: id.to_owned(),
            samples,
        },
        Arc::new(compiler),
        sieve.clone(),
        official.clone(),
        staging,
        alert(metrics),
    );
    Ok(PreparedEnvironment {
        kernels: CentralKernels {
            reviewer: Arc::new(reviewer),
            sieve,
            official,
            threads: resources.workers,
        },
        canary,
    })
}

pub struct CentralSetup {
    pub config: CentralConfig,
    pub edge: EdgeConfig,
    pub state_dir: PathBuf,
    pub metrics: Arc<Metrics>,
    pub central: Arc<CentralReview>,
    pub canaries: Arc<CanaryDesk>,
    pub packs: Option<Arc<PackIndex>>,
}

/// Attach one environment after the other while the server already listens, then wait for
/// shutdown. An environment that fails stays without a review: its jobs wait unsigned.
pub async fn run(setup: CentralSetup, mut shutdown: watch::Receiver<bool>) {
    let stop = Arc::new(AtomicBool::new(false));
    let work = {
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || attach_all(&setup, &stop))
    };
    stopped(&mut shutdown).await;
    stop.store(true, Ordering::Relaxed);
    if work.await.is_err() {
        tracing::error!("the setup of the central review ended abnormally");
    }
}

fn attach_all(setup: &CentralSetup, stop: &Arc<AtomicBool>) {
    for (id, environment) in &setup.config {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // Both were checked by `read_config`.
        let trust = setup
            .packs
            .as_ref()
            .map(|packs| packs.trust_store())
            .or_else(|| setup.edge.pack_trust.clone());
        let (Some(offered), Some(trust)) = (setup.edge.environments.get(id), trust) else {
            continue;
        };
        let name = hex::encode(&Sha256::digest(id.as_bytes())[..8]);
        let directory = setup.state_dir.join("central").join(name);
        let prepared = prepare(
            id,
            environment,
            &offered.toolchain,
            &trust,
            &directory,
            setup.metrics.clone(),
            stop,
        );
        let attached = prepared.and_then(|prepared| {
            setup
                .central
                .attach(id, prepared.kernels)
                .map_err(|error| error.to_string())?;
            setup.canaries.attach(id, Box::new(prepared.canary));
            Ok(())
        });
        match attached {
            Ok(()) => tracing::info!(environment = %id, "central review is ready"),
            Err(_) if stop.load(Ordering::Relaxed) => return,
            Err(error) => tracing::error!(
                environment = %id,
                %error,
                "no central review; delivered proofs wait and nothing is signed as passed"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment() -> serde_json::Value {
        let base = std::env::temp_dir();
        let program = |name: &str| serde_json::json!({ "program": base.join(name), "sha256": "ab".repeat(32) });
        serde_json::json!({
            "lean": base.join("lean"),
            "native": { "bin/lean": "ab".repeat(32) },
            "exporter": program("kproof-export"),
            "library": [{ "dir": base.join("lib"), "manifests": [] }],
            "sieve": program("fast-lean-kernel"),
            "replay": program("kproof-replay"),
            "preload": ["Init"],
        })
    }

    fn check(value: serde_json::Value) -> Result<(), String> {
        let parsed: CentralEnvironment =
            serde_json::from_value(value).map_err(|error| error.to_string())?;
        parsed.check().map_err(str::to_owned)
    }

    #[test]
    fn no_component_can_be_left_out() {
        check(environment()).unwrap();
        for name in [
            "lean", "native", "exporter", "library", "sieve", "replay", "preload",
        ] {
            let mut value = environment();
            value.as_object_mut().unwrap().remove(name);
            assert!(check(value).unwrap_err().contains(name), "{name}");
        }
        for name in ["native", "library", "preload"] {
            let mut value = environment();
            value[name] = if name == "native" {
                serde_json::json!({})
            } else {
                serde_json::json!([])
            };
            assert!(check(value).is_err(), "{name}");
        }
    }

    #[test]
    fn unclear_programs_and_limits_are_refused() {
        for (pointer, bad) in [
            ("/sieve/program", serde_json::json!("fast-lean-kernel")),
            ("/replay/sha256", serde_json::json!("")),
            ("/native/bin~1lean", serde_json::json!("AB")),
        ] {
            let mut value = environment();
            *value.pointer_mut(pointer).unwrap() = bad;
            assert!(check(value).is_err(), "{pointer}");
        }
        for resources in [
            serde_json::json!({ "workers": 0 }),
            serde_json::json!({ "check_secs": 0 }),
            serde_json::json!({ "proofs_per_process": 0 }),
            serde_json::json!({ "skip_replay": true }),
        ] {
            let mut value = environment();
            value["resources"] = resources.clone();
            assert!(check(value).is_err(), "{resources}");
        }
    }
}
