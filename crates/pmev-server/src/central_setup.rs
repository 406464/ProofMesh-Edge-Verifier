//! Loads and checks the programs of the central review: the trusted compiler, official
//! Lean 4.36.0 `kproof-replay`, and optional secondary independent kernel (`sieve`, per
//! decision D46). Without the trusted compiler and official replay, nothing can be signed
//! as passed.

use crate::canary_checker::{CanaryCheckerLimits, CenterCanaryChecker};
use crate::central_review::{alert, CentralKernels, CentralReview};
use crate::dag_driver::{
    ArbiterDagClosureReviewer, ArbiterDagClosureReviewerConfig, SandboxDagCompiler,
};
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
    /// Review threads running at the same time (and default for `replay_workers`).
    pub workers: usize,
    /// Resident `sieve` processes. Defaults to `1` when omitted: `sieve` holds ~99% unshareable
    /// private heap (`USS`) yet runs 3x-5x faster than `kproof-replay`, so 1 process saturates
    /// multi-thread review without duplicating ~3.5 GiB of private RAM per extra worker.
    pub sieve_workers: Option<usize>,
    /// Resident official `kproof-replay` processes. Defaults to `workers` when omitted:
    /// `kproof-replay` shares >90% of `.olean*` mmap pages across processes, so a 2nd process
    /// costs only ~7%-8% marginal physical RAM and hides `proofs_per_process` rotation latency.
    pub replay_workers: Option<usize>,
    /// Concurrent `CenterCompiler` + `CenterCanaryChecker` (`lean`) statement-compilation slots.
    /// Defaults to `(workers / 4).clamp(1, 8)` when omitted: stays `1` on small `1..=7`-worker
    /// hosts (preventing cold Mathlib `lean` overlap) while scaling to `4` on 16-worker hosts and
    /// capping at `8` on 32..=64-worker servers (saving ~25.6 GiB vs 1:1 coupling at 48 workers).
    pub compiler_parallel: Option<usize>,
    pub kernel_threads: u32,
    /// Per kernel process. Lean with Mathlib alone needs about 8 GB.
    pub kernel_memory_mb: u64,
    /// Optional soft post-job RSS ceiling per kernel process (MiB). When strictly above the
    /// worker's freshly-warmed baseline, exceeding it after a 300 ms allocator-purge grace
    /// window cleanly replaces the worker without error or backoff.
    pub kernel_recycle_memory_mb: Option<u64>,
    /// Soft post-job RSS growth ceiling above each worker's freshly-warmed baseline (MiB).
    /// Defaults to `2048` MiB (clamped to `kernel_memory_mb`) when omitted, preventing a single
    /// heavy Formal proof from leaving `sieve` or `kproof-replay` bloated for hours; set `0` to
    /// disable growth-based soft recycling.
    pub kernel_recycle_growth_mb: Option<u64>,
    pub compiler_memory_mb: u64,
    pub startup_secs: u64,
    pub check_secs: u64,
    pub proofs_per_process: NonZeroU32,
}

impl Resources {
    pub fn effective_sieve_workers(&self) -> usize {
        self.sieve_workers.unwrap_or(1)
    }

    pub fn effective_replay_workers(&self) -> usize {
        self.replay_workers.unwrap_or(self.workers)
    }

    pub fn effective_compiler_parallel(&self) -> usize {
        self.compiler_parallel
            .unwrap_or_else(|| (self.workers / 4).clamp(1, 8))
    }

    pub fn effective_recycle_memory_bytes(&self) -> Option<u64> {
        self.kernel_recycle_memory_mb.map(|mb| mb << 20)
    }

    pub fn effective_recycle_growth_bytes(&self) -> Option<u64> {
        match self.kernel_recycle_growth_mb {
            Some(0) => None,
            Some(mb) => Some(mb.min(self.kernel_memory_mb) << 20),
            None => Some(2_048u64.min(self.kernel_memory_mb) << 20),
        }
    }
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            workers: 1,
            sieve_workers: None,
            replay_workers: None,
            compiler_parallel: None,
            kernel_threads: 4,
            kernel_memory_mb: 16_384,
            kernel_recycle_memory_mb: None,
            kernel_recycle_growth_mb: None,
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
    /// Optional independent secondary kernel (e.g., `sieve`). Omit for official-only mode (D46).
    #[serde(default)]
    pub sieve: Option<Program>,
    /// Official Lean 4.36.0 `kproof-replay` binary (always required).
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
        let programs = [&self.exporter, &self.replay]
            .into_iter()
            .chain(self.sieve.as_ref());
        let mut paths = programs
            .clone()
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
            || !(1..=64).contains(&limits.effective_sieve_workers())
            || !(1..=64).contains(&limits.effective_replay_workers())
            || !(1..=64).contains(&limits.effective_compiler_parallel())
            || !(1..=256).contains(&limits.kernel_threads)
            || !(256..=1 << 20).contains(&limits.kernel_memory_mb)
            || !limits
                .kernel_recycle_memory_mb
                .is_none_or(|mb| (256..=limits.kernel_memory_mb).contains(&mb))
            || !limits
                .kernel_recycle_growth_mb
                .is_none_or(|mb| mb == 0 || (64..=limits.kernel_memory_mb).contains(&mb))
            || !(256..=1 << 20).contains(&limits.compiler_memory_mb)
            || !(1..=86_400).contains(&limits.startup_secs)
            || !(1..=86_400).contains(&limits.check_secs)
            || !(1..=10_000).contains(&limits.proofs_per_process.get())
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
    required_within: Option<Duration>,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let mut reported = None;
    while !ready(READY_POLL) {
        if stop.load(Ordering::Relaxed) {
            return Err("the server is stopping".into());
        }
        let error = status().last_error;
        if required_within.is_some_and(|limit| error.is_some() || started.elapsed() >= limit) {
            return Err(format!("required {name} pool failed to become ready"));
        }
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

pub(crate) struct DagReview {
    pub compiler: Arc<SandboxDagCompiler>,
    pub reviewer: Arc<ArbiterDagClosureReviewer>,
}

struct PreparedEnvironment {
    kernels: CentralKernels,
    canary: CenterCanaryChecker,
    dag: Option<DagReview>,
}

/// Reads the whole base several times and starts the kernels.
#[allow(clippy::too_many_arguments)]
fn prepare(
    id: &str,
    environment: &CentralEnvironment,
    toolchain: &str,
    trust: &TrustStore,
    directory: &Path,
    metrics: Arc<Metrics>,
    stop: &Arc<AtomicBool>,
    dag_enabled: bool,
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
    let compiler_limits = CompilerLimits {
        memory_bytes: resources.compiler_memory_mb << 20,
        parallel: resources.effective_compiler_parallel(),
        ..CompilerLimits::default()
    };
    let compiler = CenterCompiler::start(
        BTreeMap::from([(id.to_owned(), install.clone())]),
        &directory.join("compiler"),
        compiler_limits.clone(),
        stop.clone(),
    )?;
    let canary = CenterCanaryChecker::start(
        install.clone(),
        &directory.join("canary"),
        CanaryCheckerLimits {
            memory_bytes: resources.compiler_memory_mb << 20,
            wall_timeout: Duration::from_secs(resources.check_secs).min(Duration::from_secs(180)),
            ..CanaryCheckerLimits::default()
        },
        stop.clone(),
    )?
    .with_compile_gate(compiler.compile_gate());

    let samples = directory.join("disagreements");
    std::fs::create_dir_all(&samples).map_err(|error| format!("sample directory: {error}"))?;
    let staging = Staging::open(&directory.join("staging"))
        .map_err(|error| format!("staging directory: {error}"))?;
    let base =
        Arc::new(BaseInventory::new(toolchain, base).map_err(|error| format!("base: {error}"))?);
    let base_limits = PoolLimits {
        workers: resources.effective_replay_workers(),
        max_waiting: REVIEW_QUEUE,
        queue_timeout: Duration::from_secs(resources.check_secs),
        startup_timeout: Duration::from_secs(resources.startup_secs),
        check_timeout: Duration::from_secs(resources.check_secs),
        ping_interval: Duration::from_secs(60),
        ping_timeout: Duration::from_secs(30),
        memory_limit_bytes: resources.kernel_memory_mb << 20,
        recycle_memory_bytes: resources.effective_recycle_memory_bytes(),
        recycle_growth_bytes: resources.effective_recycle_growth_bytes(),
        backoff_min: Duration::from_secs(1),
        backoff_max: Duration::from_secs(300),
    };
    let sieve = match &environment.sieve {
        Some(program) => {
            let mut sieve_limits = base_limits.clone();
            sieve_limits.workers = resources.effective_sieve_workers();
            let config = KernelConfig {
                program: program.program.clone(),
                program_sha256: program.sha256.clone(),
                preload: environment.preload.clone(),
                threads: resources.kernel_threads,
                limits: sieve_limits,
            };
            let pool = KernelPool::start(config, base.clone(), staging.clone())
                .map_err(|error| format!("sieve: {error}"))?;
            Some(Arc::new(pool))
        }
        None => {
            tracing::warn!(
                environment = %id,
                proofs_per_process = resources.proofs_per_process.get(),
                "central review starting in official-only mode without secondary kernel (D46); \
                 official kproof-replay, guard, and statement lock remain enforced"
            );
            None
        }
    };
    let official = ReplayConfig {
        program: environment.replay.program.clone(),
        program_sha256: environment.replay.sha256.clone(),
        toolchain: environment.lean.clone(),
        preload: environment.preload.clone(),
        proofs_per_process: resources.proofs_per_process,
        limits: base_limits,
    };
    let official = Arc::new(
        ReplayPool::start(official, base, &staging)
            .map_err(|error| format!("official replay: {error}"))?,
    );
    // Ordinary lanes can wait in the background. DAG opt-in must prove that all
    // configured kernels are ready within the configured startup budget.
    let required_within = dag_enabled.then(|| Duration::from_secs(resources.startup_secs));
    if let Some(sieve_pool) = &sieve {
        await_pool(
            "sieve",
            id,
            |time| sieve_pool.wait_ready(time),
            || sieve_pool.status(),
            stop,
            required_within,
        )?;
    }
    await_pool(
        "official",
        id,
        |time| official.wait_ready(time),
        || official.status(),
        stop,
        required_within,
    )?;
    let dag = if dag_enabled {
        let dag_compiler = Arc::new(
            SandboxDagCompiler::start(
                BTreeMap::from([(id.to_owned(), install)]),
                &directory.join("dag-compiler"),
                compiler_limits,
                stop.clone(),
            )?
            .with_compile_gate(compiler.compile_gate()),
        );
        let reviewer = ArbiterDagClosureReviewer::with_optional_secondary(
            ArbiterDagClosureReviewerConfig::new(id, directory.join("dag-disagreements")),
            dag_compiler.clone(),
            sieve.clone(),
            official.clone(),
            staging.clone(),
            metrics.clone(),
        );
        Some(DagReview {
            compiler: dag_compiler,
            reviewer: Arc::new(reviewer),
        })
    } else {
        None
    };

    let reviewer = FinalReviewer::with_optional_secondary(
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
        dag,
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

/// Prepare exactly the DAG environment synchronously before accepting work. Remove it
/// from the normal asynchronous pass to avoid duplicate kernels or clearing live files.
pub(crate) async fn prepare_dag(
    setup: &mut CentralSetup,
    id: &str,
    stop: Arc<AtomicBool>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<DagReview, String> {
    let environment = setup
        .config
        .remove(id)
        .ok_or("DAG central environment missing")?;
    let trust = setup
        .packs
        .as_ref()
        .ok_or("DAG pack trust missing")?
        .trust_store();
    let toolchain = setup
        .edge
        .environments
        .get(id)
        .ok_or("DAG edge environment missing")?
        .toolchain
        .clone();
    let name = hex::encode(&Sha256::digest(id.as_bytes())[..8]);
    let directory = setup.state_dir.join("central").join(name);
    let metrics = setup.metrics.clone();
    let owned = id.to_owned();
    let work = {
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || {
            prepare(
                &owned,
                &environment,
                &toolchain,
                &trust,
                &directory,
                metrics,
                &stop,
                true,
            )
        })
    };
    let prepared = tokio::select! {
        result = work => result.map_err(|_| "DAG preparation aborted")??,
        () = stopped(&mut shutdown) => {
            stop.store(true, Ordering::Relaxed);
            return Err("server stopped during DAG preparation".into());
        }
    };
    let dag = prepared.dag.ok_or("DAG compiler and reviewer missing")?;
    setup
        .central
        .attach(id, prepared.kernels)
        .map_err(|error| error.to_string())?;
    setup.canaries.attach(id, Box::new(prepared.canary));
    Ok(dag)
}

/// Attach one environment after the other while the server already listens, then wait for
/// shutdown. An environment that fails stays without a review: its jobs wait unsigned.
pub async fn run(setup: CentralSetup, shutdown: watch::Receiver<bool>) {
    run_with_stop(setup, shutdown, Arc::new(AtomicBool::new(false))).await;
}

pub(crate) async fn run_with_stop(
    setup: CentralSetup,
    mut shutdown: watch::Receiver<bool>,
    stop: Arc<AtomicBool>,
) {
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
            false,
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
    fn mandatory_components_cannot_be_left_out_while_secondary_sieve_is_optional() {
        check(environment()).unwrap();
        // D46: omitting `sieve` (or setting it to null) selects official-only mode.
        let mut official_only = environment();
        official_only.as_object_mut().unwrap().remove("sieve");
        check(official_only).unwrap();
        let mut null_sieve = environment();
        null_sieve["sieve"] = serde_json::Value::Null;
        check(null_sieve).unwrap();

        // All core components including official `replay` remain strictly mandatory.
        for name in ["lean", "native", "exporter", "library", "replay", "preload"] {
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
            serde_json::json!({ "sieve_workers": 0 }),
            serde_json::json!({ "replay_workers": 0 }),
            serde_json::json!({ "compiler_parallel": 0 }),
            serde_json::json!({ "sieve_workers": 65 }),
            serde_json::json!({ "kernel_recycle_memory_mb": 128 }),
            serde_json::json!({ "kernel_memory_mb": 4096, "kernel_recycle_memory_mb": 8192 }),
            serde_json::json!({ "kernel_recycle_growth_mb": 32 }),
            serde_json::json!({ "kernel_memory_mb": 4096, "kernel_recycle_growth_mb": 8192 }),
            serde_json::json!({ "check_secs": 0 }),
            serde_json::json!({ "proofs_per_process": 0 }),
            serde_json::json!({ "proofs_per_process": 100_000 }),
            serde_json::json!({ "skip_replay": true }),
        ] {
            let mut value = environment();
            value["resources"] = resources.clone();
            assert!(check(value).is_err(), "{resources}");
        }
    }

    #[test]
    fn decoupled_pool_resources_default_to_low_memory_asymmetric_sizing() {
        let mut value = environment();
        value["resources"] = serde_json::json!({ "workers": 2 });
        let parsed: CentralEnvironment = serde_json::from_value(value).unwrap();
        parsed.check().unwrap();
        assert_eq!(parsed.resources.effective_sieve_workers(), 1);
        assert_eq!(parsed.resources.effective_replay_workers(), 2);
        assert_eq!(parsed.resources.effective_compiler_parallel(), 1);
        assert_eq!(parsed.resources.effective_recycle_memory_bytes(), None);
        assert_eq!(
            parsed.resources.effective_recycle_growth_bytes(),
            Some(2_048 << 20)
        );

        let mut explicit = environment();
        explicit["resources"] = serde_json::json!({
            "workers": 4,
            "sieve_workers": 2,
            "replay_workers": 3,
            "compiler_parallel": 2,
            "kernel_memory_mb": 12288,
            "kernel_recycle_memory_mb": 6144,
            "kernel_recycle_growth_mb": 0
        });
        let parsed2: CentralEnvironment = serde_json::from_value(explicit).unwrap();
        parsed2.check().unwrap();
        assert_eq!(parsed2.resources.effective_sieve_workers(), 2);
        assert_eq!(parsed2.resources.effective_replay_workers(), 3);
        assert_eq!(parsed2.resources.effective_compiler_parallel(), 2);
        assert_eq!(
            parsed2.resources.effective_recycle_memory_bytes(),
            Some(6_144 << 20)
        );
        assert_eq!(parsed2.resources.effective_recycle_growth_bytes(), None);

        for (workers, expected_compiler_parallel) in [
            (1, 1),
            (2, 1),
            (4, 1),
            (7, 1),
            (8, 2),
            (16, 4),
            (32, 8),
            (48, 8),
            (64, 8),
        ] {
            let mut scaled = environment();
            scaled["resources"] = serde_json::json!({ "workers": workers });
            let parsed_scaled: CentralEnvironment = serde_json::from_value(scaled).unwrap();
            parsed_scaled.check().unwrap();
            assert_eq!(
                parsed_scaled.resources.effective_compiler_parallel(),
                expected_compiler_parallel,
                "workers={workers}"
            );
        }
    }

    #[test]
    fn deploy_central_example_parses_in_d46_official_only_mode() {
        let raw = include_str!("../../../deploy/central.json.example");
        let config: CentralConfig =
            serde_json::from_str(raw).expect("deploy/central.json.example must parse");
        assert!(!config.is_empty());
        for (env_id, env) in &config {
            assert!(
                env.sieve.is_none(),
                "{env_id}: example must omit optional sieve (D46 official-only mode)"
            );
            assert_eq!(env.resources.proofs_per_process.get(), 50);
            for root in &env.library {
                for manifest in &root.manifests {
                    Hash::from_hex(&manifest.bao_root)
                        .expect("example manifest bao_root must be valid 64-hex");
                }
            }
            #[cfg(unix)]
            env.check()
                .unwrap_or_else(|why| panic!("{env_id}: example failed check(): {why}"));
        }
    }
}
