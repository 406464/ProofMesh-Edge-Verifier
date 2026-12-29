//! The real guard, statement lock, store and signer, with real files from Lean. The kernels
//! are processes that speak the protocol but only say what a test tells them to.

use super::*;
use crate::config::ServerConfig;
use crate::edge_api::settle::Settler;
use pmev_arbiter::final_review::{ReviewerConfig, StatementCompiler};
use pmev_arbiter::guard_v2::FrozenStatement;
use pmev_arbiter::kernel_pool::{
    BaseInventory, BaseRoot, KProof, KernelConfig, PoolLimits, Staging,
};
use pmev_arbiter::official_replay::ReplayConfig;
use pmev_cas::packfile::{
    sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest, ModuleEntry, ModuleLayout,
    TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
};
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{InternalJobState, Receipt};
use pmev_contract::tier::MemoryTier;
use pmev_store::{
    ClaimFilter, JobSchedule, NewJob, StoreOptions, Submission, WorkerProfile, WorkerReport,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// The statements as the center compiles them, a proof of them, and a proof of less.
const STATEMENTS: &[u8] =
    include_bytes!("../../../pmev-arbiter/src/statement_lock/samples/center.kproof.bin");
const PROOF: &[u8] =
    include_bytes!("../../../pmev-arbiter/src/statement_lock/samples/good.kproof.bin");
const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const SOURCE: &str = "section
namespace ProofMesh.Node_a
theorem goal : 1 = 1 := by decide
end ProofMesh.Node_a
end
";

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Default)]
struct Compiler {
    broken: AtomicBool,
}

impl StatementCompiler for Compiler {
    fn compile(&self, _: &str, _: &str, _: &FrozenStatement) -> Result<KProof, String> {
        if self.broken.load(Ordering::Relaxed) {
            return Err("no sandbox".into());
        }
        KProof::from_bytes(STATEMENTS.to_vec()).map_err(|error| error.to_string())
    }
}

struct Kernel {
    dir: tempfile::TempDir,
    program: PathBuf,
}

impl Kernel {
    fn new() -> Self {
        static BUILT: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
        let name = format!("kernel{}", std::env::consts::EXE_SUFFIX);
        let (_, built) = BUILT.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let program = dir.path().join(&name);
            let source =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("src/central_review/fake_kernel.rs");
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let status = Command::new(rustc)
                .args(["--edition=2021", "-o"])
                .args([&program, &source])
                .status()
                .unwrap();
            assert!(status.success());
            (dir, program)
        });
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join(&name);
        fs::copy(built, &program).unwrap();
        Self { dir, program }
    }

    fn refuse(&self) {
        fs::write(self.dir.path().join("refuse"), "").unwrap();
    }

    /// Whether it lacks a constant that every proof uses.
    fn miss(&self, missing: bool) {
        let path = self.dir.path().join("missing");
        if missing {
            fs::write(path, "").unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    fn checks(&self) -> usize {
        fs::read_to_string(self.dir.path().join("checks"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    fn sha256(&self) -> String {
        digest(&fs::read(&self.program).unwrap())
    }
}

/// A base of one module, signed with a throwaway key.
fn base(library: &Path) -> VerifiedManifest {
    let data = b"Init";
    fs::create_dir_all(library).unwrap();
    fs::write(library.join("Init.olean"), data).unwrap();
    let len = data.len() as u64;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let manifest = Manifest {
        pack_id: "test".into(),
        toolchain: TOOLCHAIN.into(),
        epoch: 1,
        lcas_len: 4_096,
        lcas_root: blake3::hash(b"not transferred here"),
        dictionary: None,
        modules: vec![ModuleEntry {
            name: "Init".into(),
            layout: ModuleLayout::Plain,
            files: vec![FileEntry {
                kind: FileKind::Olean,
                codec: Codec::Raw,
                offset: 0,
                stored_len: len,
                raw_len: len,
                hash: blake3::hash(data),
                target_base_addr: 0x10_0000_0000,
            }],
        }],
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
        lcas_len: manifest.lcas_len,
        toolchain: TOOLCHAIN,
        modules: &[],
    };
    TrustStore::new(root)
        .verify_manifest(&signed, &expected)
        .unwrap()
}

fn lanes(state: &Path) -> Vec<LaneConfig> {
    let vars = [
        ("PM_VERIFY_STATE", state.to_str().unwrap()),
        ("PM_VERIFY_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        (
            "PM_VERIFY_SUBMIT_TOKEN",
            "unit-submit-token-0123456789abcdef-01",
        ),
        (
            "PM_VERIFY_RECEIPT_KEY",
            "unit-receipt-key-0123456789abcdef-001",
        ),
        ("PM_VERIFY_RECEIPT_KEY_ID", "k1"),
    ];
    let get = |name: &str| {
        let found = vars.iter().find(|(key, _)| *key == name);
        Ok(found.map(|(_, value)| (*value).to_owned()))
    };
    ServerConfig::load(&get).unwrap().lanes
}

struct Center {
    dir: tempfile::TempDir,
    store: Store,
    metrics: Arc<Metrics>,
    review: Arc<CentralReview>,
    compiler: Arc<Compiler>,
    sieve: Kernel,
    official: Kernel,
    /// Used up by a second start of the kernels.
    round: u32,
}

impl Center {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let options = StoreOptions {
            retry_backoff_ms: 1,
            member_backoff_ms: 1,
            max_central_attempts: 3,
            ..StoreOptions::default()
        };
        let store = Store::open(&dir.path().join("store"), options).unwrap();
        fs::create_dir_all(certificate_dir(dir.path())).unwrap();
        let metrics = Arc::new(Metrics::default());
        let review = Self::review(dir.path(), &store, &metrics);
        for name in ["a", "b", "c", "center"] {
            let profile = WorkerProfile {
                worker_id: format!("worker-{name}"),
                member_id: format!("member-{name}"),
                display_name: None,
                memory_tier: MemoryTier::T1_16G,
                total_ram_mb: 16_384,
                sandbox_cap_ram_mb: 8_192,
                zram_cap_mb: 0,
                cpu_logical_cores: 8,
                nat_type: NatType::Cone,
                uplink_kbps: 20_000,
                isp_region_tag: "test".into(),
                iroh_node_id: None,
            };
            store.register_worker(profile, now_ms()).unwrap();
        }
        Self {
            dir,
            store,
            metrics,
            review,
            compiler: Arc::default(),
            sieve: Kernel::new(),
            official: Kernel::new(),
            round: 0,
        }
    }

    fn review(state_dir: &Path, store: &Store, metrics: &Arc<Metrics>) -> Arc<CentralReview> {
        CentralReview::new(CentralReviewSetup {
            store: store.clone(),
            state_dir,
            lanes: &lanes(state_dir),
            metrics: metrics.clone(),
            wake: Arc::default(),
        })
        .unwrap()
    }

    /// As after a new start of the process: nothing but the store remembers.
    fn restart(&mut self) {
        self.review.close();
        self.review = Self::review(self.dir.path(), &self.store, &self.metrics);
    }

    fn attach(&mut self) {
        self.attach_with_threads(1);
    }

    fn attach_with_threads(&mut self, threads: usize) {
        self.round += 1;
        let dir = self.dir.path().join(format!("central-{}", self.round));
        let toolchain = dir.join("toolchain");
        let library = toolchain.join("lib").join("lean");
        for name in ["staging", "samples"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let packs = vec![base(&library)];
        let root = BaseRoot {
            dir: library,
            packs,
        };
        let base = Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap());
        let staging = Staging::open(&dir.join("staging")).unwrap();
        let limits = PoolLimits {
            workers: threads,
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
        };
        let sieve = KernelConfig {
            program: self.sieve.program.clone(),
            program_sha256: self.sieve.sha256(),
            preload: vec!["Init".into()],
            threads: 1,
            limits: limits.clone(),
        };
        let official = ReplayConfig {
            program: self.official.program.clone(),
            program_sha256: self.official.sha256(),
            toolchain,
            preload: vec!["Init".into()],
            proofs_per_process: std::num::NonZeroU32::new(100).unwrap(),
            limits,
        };
        let sieve = Arc::new(KernelPool::start(sieve, base.clone(), staging.clone()).unwrap());
        let official = Arc::new(ReplayPool::start(official, base, &staging).unwrap());
        let reviewer = FinalReviewer::new(
            ReviewerConfig {
                environment_id: "env-v1".into(),
                samples: dir.join("samples"),
            },
            self.compiler.clone(),
            sieve.clone(),
            official.clone(),
            staging,
            alert(self.metrics.clone()),
        );
        let kernels = CentralKernels {
            reviewer: Arc::new(reviewer),
            sieve: Some(sieve),
            official,
            threads,
        };
        self.review.attach("env-v1", kernels).unwrap();
    }

    fn attach_official_only(&mut self, threads: usize) {
        self.round += 1;
        let dir = self.dir.path().join(format!("central-{}", self.round));
        let toolchain = dir.join("toolchain");
        let library = toolchain.join("lib").join("lean");
        for name in ["staging", "samples"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let packs = vec![base(&library)];
        let root = BaseRoot {
            dir: library,
            packs,
        };
        let base = Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap());
        let staging = Staging::open(&dir.join("staging")).unwrap();
        let limits = PoolLimits {
            workers: threads,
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
        };
        let official = ReplayConfig {
            program: self.official.program.clone(),
            program_sha256: self.official.sha256(),
            toolchain,
            preload: vec!["Init".into()],
            proofs_per_process: std::num::NonZeroU32::new(100).unwrap(),
            limits,
        };
        let official = Arc::new(ReplayPool::start(official, base, &staging).unwrap());
        let reviewer = FinalReviewer::new_official_only(
            ReviewerConfig {
                environment_id: "env-v1".into(),
                samples: dir.join("samples"),
            },
            self.compiler.clone(),
            official.clone(),
            staging,
            alert(self.metrics.clone()),
        );
        let kernels = CentralKernels {
            reviewer: Arc::new(reviewer),
            sieve: None,
            official,
            threads,
        };
        self.review.attach("env-v1", kernels).unwrap();
    }

    fn wait_ready(&self) {
        // pass() only reports certificates waiting on a starting pool. These
        // tests wait before enqueueing, when even a cold pool has no work.
        let start = Instant::now();
        loop {
            let ready = lock(&self.review.attached)
                .as_ref()
                .and_then(|attached| attached.get("env-v1"))
                .expect("attach the test environment before waiting")
                .ready();
            if ready {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "kernels never ready"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn enqueue(&self, id: &str) {
        self.enqueue_as("lean4:l1", id);
    }

    fn enqueue_as(&self, capability: &str, id: &str) {
        let payload = json!({
            "request": {
                "schema_version": 1, "request_id": id, "project_id": "p", "bench_id": "lean4",
                "manifest_version": "m1", "work_id": "w", "work_version": 1, "delivery_id": "d",
                "capability": capability, "environment_id": "env-v1",
                "content_sha256": digest(SOURCE.as_bytes()),
            },
            "source": SOURCE, "signatures": ["theorem goal : 1 = 1"], "allowed_imports": null,
            "submitter_member_id": "submitter", "target_module": "T",
        });
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        self.store.enqueue(job, now_ms()).unwrap();
    }

    /// False if the member may not have the job.
    fn deliver(&self, name: &str, id: &str, certificate: &[u8]) -> bool {
        self.deliver_with_declared_size(name, id, certificate, certificate.len() as u64)
    }

    fn deliver_with_declared_size(
        &self,
        name: &str,
        id: &str,
        certificate: &[u8],
        size_bytes: u64,
    ) -> bool {
        let worker_id = format!("worker-{name}");
        let filter = ClaimFilter {
            lane_id: "L1".into(),
            worker_id: worker_id.clone(),
            capabilities: vec!["lean4:l1".into(), "lean4:dag-module".into()],
            ip_prefix_16: "203.0".into(),
            start_ttl_ms: 30_000,
            trusted: name == "center",
            memory_cap_mb: 8_192,
            request_id: Some(id.into()),
            environment_ids: vec!["env-v1".into()],
        };
        let Some(claimed) = self.store.claim(filter, now_ms()).unwrap() else {
            return false;
        };
        let lease = claimed.lease.lease_ref();
        self.store
            .start(&lease, &worker_id, 60_000, now_ms())
            .unwrap();
        let sha256 = digest(certificate);
        fs::write(certificate_dir(self.dir.path()).join(&sha256), certificate).unwrap();
        let submission = Submission {
            lease,
            worker_id,
            digest: digest(format!("{name} {id}").as_bytes()),
            report: WorkerReport::KproofUploaded { sha256, size_bytes },
        };
        self.store.submit(submission, now_ms()).unwrap();
        true
    }

    fn until(&self, what: &str, mut holds: impl FnMut(&Self) -> bool) {
        let start = Instant::now();
        loop {
            self.review.pass().unwrap();
            if holds(self) {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn state(&self, id: &str) -> InternalJobState {
        self.store.job("L1", id).unwrap().unwrap().state
    }

    fn settle(&self) {
        let lanes = lanes(self.dir.path());
        let settler = Settler::new(self.store.clone(), self.dir.path(), &lanes).unwrap();
        assert_eq!(settler.pass(), Ok(0));
    }

    /// What the Host gets, with a signature checked by the key of the lane.
    fn receipt(&self, id: &str) -> Receipt {
        let view = self.store.job_status("L1", id).unwrap().unwrap().view;
        let signed = view.signed.expect("a receipt");
        assert!(self.review.lanes["L1"].signer.verify(&signed));
        serde_json::from_str(&signed.payload).unwrap()
    }

    fn count(&self, line: &str) -> bool {
        let mut text = String::new();
        self.metrics.render(&mut text);
        text.lines().any(|l| l == line)
    }
}

const QUEUED: InternalJobState = InternalJobState::Queued;
const WAITING: InternalJobState = InternalJobState::VerifyingCentral;
const COMPLETED: InternalJobState = InternalJobState::Completed;

#[test]
fn a_certificate_waits_for_the_kernels_and_then_passes() {
    let mut center = Center::new();
    for id in ["one", "two", "three"] {
        center.enqueue(id);
        assert!(center.deliver("a", id, PROOF));
    }
    // Without kernels nothing is decided, and waiting costs nothing.
    for _ in 0..10 {
        center.review.pass().unwrap();
    }
    center.settle();
    assert_eq!(center.state("one"), WAITING);
    assert!(center.count("pmev_central_review_attached{environment=\"env-v1\"} 0"));
    assert!(center.count("pmev_certificates_waiting 3"));

    // They were delivered to an earlier process.
    center.restart();
    center.attach();
    assert!(center.count("pmev_central_review_attached{environment=\"env-v1\"} 1"));
    center.until("all are decided", |c| {
        ["one", "two", "three"]
            .iter()
            .all(|id| c.state(id) == COMPLETED)
    });
    for id in ["one", "two", "three"] {
        let receipt = center.receipt(id);
        assert_eq!((receipt.outcome, receipt.trusted), (Outcome::Passed, true));
        assert_eq!((receipt.request_id.as_str(), receipt.attempt), (id, 1));
        assert_eq!(receipt.worker_id, "worker-a");
    }
    // Each by both kernels, exactly once.
    assert_eq!((center.sieve.checks(), center.official.checks()), (3, 3));
    assert!(center.count("pmev_central_reviews_total{result=\"passed\"} 3"));
    assert!(center.count("pmev_certificates_waiting 0"));
}

#[test]
fn a_late_pass_never_writes_a_receipt_for_a_released_lease() {
    let mut center = Center::new();
    center.attach();
    center.wait_ready();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.review.pass().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while lock(&center.review.inbox.results).is_empty() {
        assert!(Instant::now() < deadline, "review did not finish");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut first = lock(&center.review.state).reviewing.remove("job").unwrap();
    let late = lock(&center.review.inbox.results).pop().unwrap();
    assert!(late.passed());
    let record = |work: &Work, review: Review| {
        center
            .review
            .record(&mut lock(&center.review.state), work, review)
    };
    // An equal request ID alone must not route evidence to a different job
    // or certificate, even while the original lease is still current.
    first.request.work_version += 1;
    assert!(matches!(
        record(&first, late.clone()),
        Err(StoreError::StaleLease(_))
    ));
    first.request.work_version -= 1;
    first.kproof_sha256 = digest(STATEMENTS);
    assert!(matches!(
        record(&first, late.clone()),
        Err(StoreError::StaleLease(_))
    ));
    first.kproof_sha256 = digest(PROOF);
    let reference = first.lease.lease_ref();
    center
        .store
        .reject_evidence(&reference, "worker-a", "already replaced", now_ms())
        .unwrap();
    // A pending result can be delayed before its first recording or retried
    // after a different member already finished this request.
    assert!(matches!(
        record(&first, late.clone()),
        Err(StoreError::StaleLease(_))
    ));
    assert!(!center.dir.path().join("lanes/L1/signed_receipts").exists());
    assert!(center.deliver("b", "job", PROOF));
    center.until("the current lease passes", |c| c.state("job") == COMPLETED);
    let current = center.receipt("job");
    assert_eq!(current.worker_id, "worker-b");
    assert_ne!(current.lease_id, first.lease.lease_id);
    let signer = &center.review.lanes["L1"].signer;
    let signed = signer.load(&current).unwrap().unwrap();
    assert_eq!(record(&first, late), Err(StoreError::AlreadySettled));
    assert_eq!(signer.load(&current).unwrap(), Some(signed));
    assert_eq!((center.sieve.checks(), center.official.checks()), (2, 2));
}

#[test]
fn a_rejection_needs_proofs_of_two_members() {
    let mut center = Center::new();
    center.sieve.refuse();
    center.official.refuse();
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("the first is refused", |c| c.state("job") == QUEUED);
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(1));
    // For good, not only for a moment.
    std::thread::sleep(Duration::from_millis(20));
    assert!(!center.deliver("a", "job", PROOF));

    assert!(center.deliver("b", "job", PROOF));
    center.until("the second settles it", |c| c.state("job") == COMPLETED);
    let receipt = center.receipt("job");
    assert_eq!(receipt.outcome, Outcome::Failed);
    assert_eq!(receipt.failure_class, Some(FailureClass::ProofRejected));
    assert_eq!(center.store.invalid_certificates("member-b", 0), Ok(0));
}

#[test]
fn proofs_refused_for_two_members_leave_the_job_to_the_center() {
    // What the machine of the center then delivers decides.
    for good in [true, false] {
        let mut center = Center::new();
        center.sieve.refuse();
        center.official.refuse();
        center.review.know_center(crate::edge_api::Center {
            members: ["member-center".to_owned()].into(),
            can_run: Box::new(|environment, _| environment == "env-v1"),
        });
        center.attach();
        center.enqueue("job");
        for name in ["a", "b"] {
            assert!(center.deliver(name, "job", PROOF));
            center.until("it is refused", |c| c.state("job") == QUEUED);
            let member = format!("member-{name}");
            assert_eq!(center.store.invalid_certificates(&member, 0), Ok(1));
        }
        std::thread::sleep(Duration::from_millis(20));
        for name in ["a", "b", "c"] {
            assert!(!center.deliver(name, "job", PROOF), "{name}");
        }
        if good {
            for kernel in [&center.sieve, &center.official] {
                fs::remove_file(kernel.dir.path().join("refuse")).unwrap();
            }
        }
        assert!(center.deliver("center", "job", PROOF));
        center.until("the center settles it", |c| c.state("job") == COMPLETED);
        let receipt = center.receipt("job");
        let (outcome, class) = if good {
            (Outcome::Passed, None)
        } else {
            (Outcome::Failed, Some(FailureClass::ProofRejected))
        };
        assert_eq!((receipt.outcome, receipt.failure_class), (outcome, class));
    }
}

#[test]
fn a_worthless_file_bars_its_member_and_never_fails_the_job() {
    let mut center = Center::new();
    center.attach();
    center.enqueue("job");
    // The file of the center proves nothing, and the other is no certificate at all.
    for (name, file) in [("a", STATEMENTS), ("b", b"junk".as_slice())] {
        assert!(center.deliver(name, "job", file));
        center.until("it is refused", |c| c.state("job") == QUEUED);
        let member = format!("member-{name}");
        assert_eq!(center.store.invalid_certificates(&member, 0), Ok(1));
        assert!(!center.deliver(name, "job", PROOF));
    }
    assert_eq!((center.sieve.checks(), center.official.checks()), (0, 0));
    assert!(center.deliver("c", "job", PROOF));
    center.until("an honest member passes", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").outcome, Outcome::Passed);
}

#[test]
fn kernels_that_disagree_sign_nothing_and_bar_nobody_for_good() {
    let mut center = Center::new();
    center.official.refuse();
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("the job is queued again", |c| c.state("job") == QUEUED);
    assert!(center.count("pmev_kernel_disagreements_total 1"));
    assert!(center.count("pmev_central_reviews_total{result=\"disagreement\"} 1"));
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(0));
    let faults = center.store.member_faults("member-a", 0).unwrap();
    assert_eq!(faults.faults, 1);
    let samples = center.dir.path().join("central-1").join("samples");
    assert_eq!(fs::read_dir(samples).unwrap().count(), 2);
}

#[test]
fn trouble_of_the_center_costs_neither_the_job_nor_its_member() {
    let mut center = Center::new();
    center.compiler.broken.store(true, Ordering::Relaxed);
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    // More often than a certificate may be tried.
    let unfinished = "pmev_central_reviews_total{result=\"unfinished\"} 8";
    center.until("it was tried again and again", |c| c.count(unfinished));
    assert_eq!(center.state("job"), WAITING);
    center.compiler.broken.store(false, Ordering::Relaxed);
    center.until("the center works again", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").outcome, Outcome::Passed);
    assert_eq!(center.store.member_faults("member-a", 0).unwrap().faults, 0);
}

#[test]
fn a_certificate_with_an_unknown_constant_does_not_end_the_job() {
    let mut center = Center::new();
    center.sieve.miss(true);
    center.official.miss(true);
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("another member is wanted", |c| c.state("job") == QUEUED);
    assert_eq!(center.sieve.checks(), 2);
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(0));
    assert_eq!(center.store.member_faults("member-a", 0).unwrap().faults, 1);

    center.sieve.miss(false);
    center.official.miss(false);
    assert!(center.deliver("b", "job", PROOF));
    center.until("an honest member passes", |c| c.state("job") == COMPLETED);
    let receipt = center.receipt("job");
    assert_eq!((receipt.outcome, receipt.trusted), (Outcome::Passed, true));
    assert_eq!(receipt.worker_id, "worker-b");
}

#[test]
fn two_members_without_a_verdict_end_the_job_as_a_fault() {
    let mut center = Center::new();
    center.sieve.miss(true);
    center.official.miss(true);
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("another member is wanted", |c| c.state("job") == QUEUED);
    assert!(center.deliver("b", "job", PROOF));
    center.until("the second had its two reviews", |c| {
        c.count("pmev_central_reviews_total{result=\"unfinished\"} 4")
    });
    center.settle();
    let receipt = center.receipt("job");
    assert_eq!(
        (receipt.outcome, receipt.trusted),
        (Outcome::InfraFault, false)
    );
    assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
}

#[test]
fn a_certificate_that_stops_the_center_goes_to_another_member() {
    let mut center = Center::new();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    // The center ended during each of these reviews.
    let lease = center.store.pending_verifications(None, 10).unwrap()[0]
        .lease
        .clone();
    for number in 1.. {
        let begun = center
            .store
            .begin_verification(&lease.lease_ref(), &lease.worker_id, now_ms());
        match begun.unwrap() {
            CentralAttempt::Begun { number: counted } => assert_eq!(counted, number),
            CentralAttempt::GaveUp => break,
        }
    }
    center.restart();
    center.attach();
    center.until("another member is wanted", |c| c.state("job") == QUEUED);
    assert!(center.count("pmev_central_reviews_total{result=\"gave_up\"} 1"));
    assert!(center.deliver("b", "job", PROOF));
    center.until("an honest member passes", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").worker_id, "worker-b");
}

#[test]
fn no_module_of_a_dag_is_reviewed_or_signed() {
    let mut center = Center::new();
    center.attach();
    center.enqueue_as("lean4:dag-module", "module");
    center.enqueue("leaf");
    assert!(center.deliver("a", "module", PROOF));
    assert!(center.deliver("a", "leaf", PROOF));
    center.until("the leaf passes", |c| c.state("leaf") == COMPLETED);
    for _ in 0..5 {
        std::thread::sleep(PAUSES[0]);
        center.review.pass().unwrap();
    }
    assert_eq!(center.state("module"), WAITING);
    assert_eq!(center.sieve.checks(), 1);
}

#[test]
fn a_result_that_cannot_be_stored_is_kept_and_not_reviewed_again() {
    let mut center = Center::new();
    center.attach();
    let receipts = center
        .dir
        .path()
        .join("lanes")
        .join("L1")
        .join("signed_receipts");
    fs::create_dir_all(receipts.parent().unwrap()).unwrap();
    fs::write(&receipts, "in the way").unwrap();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("the review ended", |c| {
        !lock(&c.review.state).results.is_empty()
    });
    assert_eq!(center.state("job"), WAITING);
    fs::remove_file(&receipts).unwrap();
    center.until("it is recorded", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").outcome, Outcome::Passed);
    assert_eq!(center.sieve.checks(), 1);
}

#[test]
fn a_damaged_payload_ends_as_a_fault_of_the_center() {
    let mut center = Center::new();
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    fn damage(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap().map(Result::unwrap) {
            if entry.file_type().unwrap().is_dir() {
                damage(&entry.path());
            } else if entry.metadata().unwrap().len() > 0 {
                let mut bytes = fs::read(entry.path()).unwrap();
                bytes.truncate(bytes.len() / 2);
                fs::write(entry.path(), bytes).unwrap();
            }
        }
    }
    damage(
        &center
            .dir
            .path()
            .join("store")
            .join("blobs")
            .join("payloads"),
    );
    let gave_up = "pmev_central_reviews_total{result=\"gave_up\"} 1";
    center.until("the center gives up", |c| c.count(gave_up));
    center.settle();
    assert_eq!(center.receipt("job").outcome, Outcome::InfraFault);
    assert_eq!(center.sieve.checks(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn running_reviews_are_recorded_before_the_end() {
    let mut center = Center::new();
    center.attach();
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(center.review.clone().run(stopping));
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.review.notify();
    while center.state("job") != COMPLETED {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .unwrap()
        .unwrap();
    // Too late for new kernels.
    assert!(lock(&center.review.attached).is_none());
}

#[test]
fn round_robin_fairness_interleaves_members_on_single_thread() {
    let mut center = Center::new();
    center.attach_with_threads(1);
    center.wait_ready();

    // Deliver 3 certificates from member-a first, then 2 from member-b.
    for id in ["a1", "a2", "a3"] {
        center.enqueue(id);
        assert!(center.deliver("a", id, PROOF));
    }
    for id in ["b1", "b2"] {
        center.enqueue(id);
        assert!(center.deliver("b", id, PROOF));
    }

    let mut dispatched_members = Vec::new();
    for step in 0..5 {
        center.review.pass().unwrap();
        let active: Vec<(String, String)> = lock(&center.review.state)
            .reviewing
            .iter()
            .map(|(req, work)| (req.clone(), work.member_id.clone()))
            .collect();
        assert_eq!(active.len(), 1, "step {step}: {active:?}");
        dispatched_members.push(active[0].1.clone());

        let deadline = Instant::now() + Duration::from_secs(30);
        while lock(&center.review.inbox.results).is_empty() {
            assert!(Instant::now() < deadline, "step {step} never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    // Record the final result.
    center.review.pass().unwrap();
    for id in ["a1", "a2", "a3", "b1", "b2"] {
        assert_eq!(center.state(id), COMPLETED, "{id}");
    }
    // Strict member alternation: A, B, A, B, A instead of A, A, A, B, B.
    assert_eq!(
        dispatched_members,
        vec!["member-a", "member-b", "member-a", "member-b", "member-a"]
    );
}

#[test]
fn slow_member_does_not_starve_other_member_with_multiple_threads() {
    let mut center = Center::new();
    // Add a second worker belonging to the SAME member (mixed case to test normalization).
    center
        .store
        .register_worker(
            WorkerProfile {
                worker_id: "worker-a2".into(),
                member_id: "MEMBER-A".into(),
                display_name: None,
                memory_tier: MemoryTier::T1_16G,
                total_ram_mb: 16_384,
                sandbox_cap_ram_mb: 8_192,
                zram_cap_mb: 0,
                cpu_logical_cores: 8,
                nat_type: NatType::Cone,
                uplink_kbps: 20_000,
                isp_region_tag: "test".into(),
                iroh_node_id: None,
            },
            now_ms(),
        )
        .unwrap();

    center.attach_with_threads(2);
    center.wait_ready();

    // Hold sieve so member-a's first certificate stays active on thread 1.
    let hold = center.sieve.dir.path().join("hold");
    fs::write(&hold, "").unwrap();

    center.enqueue("a1");
    assert!(center.deliver("a", "a1", PROOF));
    assert!(
        !center.review.pass().unwrap(),
        "the first certificate must not be waiting for kernel startup"
    );

    let deadline = Instant::now() + Duration::from_secs(30);
    while center.sieve.checks() < 1 {
        assert!(Instant::now() < deadline, "a1 never reached sieve");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Queue a second certificate for member-a (via worker-a2 / MEMBER-A) and one for member-b.
    center.enqueue("a2");
    assert!(center.deliver("a2", "a2", PROOF));
    center.enqueue("b1");
    assert!(center.deliver("b", "b1", PROOF));

    // Even if the round-robin cursor currently favors member-a next, per_member_cap = 1
    // prevents member-a from taking the second thread while member-b is waiting.
    lock(&center.review.state)
        .last_member
        .insert("env-v1".into(), "member-b".into());

    center.review.pass().unwrap();
    let active: BTreeSet<String> = lock(&center.review.state)
        .reviewing
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        active,
        BTreeSet::from(["a1".to_owned(), "b1".to_owned()]),
        "member-b must get the second thread instead of member-a's second cert"
    );

    // Release sieve and let all three finish cleanly.
    fs::remove_file(&hold).unwrap();
    center.until("all certificates complete", |c| {
        ["a1", "a2", "b1"].iter().all(|id| c.state(id) == COMPLETED)
    });
    for id in ["a1", "a2", "b1"] {
        assert_eq!(center.receipt(id).outcome, Outcome::Passed);
    }
}

#[test]
fn single_waiting_member_uses_all_threads_without_wasting_capacity() {
    let mut center = Center::new();
    center.attach_with_threads(2);
    center.wait_ready();

    let hold = center.sieve.dir.path().join("hold");
    fs::write(&hold, "").unwrap();

    for id in ["a1", "a2"] {
        center.enqueue(id);
        assert!(center.deliver("a", id, PROOF));
    }
    center.review.pass().unwrap();
    let active: BTreeSet<String> = lock(&center.review.state)
        .reviewing
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        active,
        BTreeSet::from(["a1".to_owned(), "a2".to_owned()]),
        "solo waiting member should utilize all available review threads"
    );

    fs::remove_file(&hold).unwrap();
    center.until("both complete", |c| {
        ["a1", "a2"].iter().all(|id| c.state(id) == COMPLETED)
    });
}

#[test]
fn official_only_central_review_passes_valid_and_requires_confirmation_on_rejection() {
    let mut center = Center::new();
    center.attach_official_only(1);
    center.wait_ready();

    // 1. Valid proof passes via official replay alone (zero sieve checks).
    center.enqueue("ok-official");
    assert!(center.deliver("a", "ok-official", PROOF));
    center.until("official-only pass", |c| {
        c.state("ok-official") == COMPLETED
    });
    let receipt = center.receipt("ok-official");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);
    assert_eq!(center.sieve.checks(), 0);
    assert!(center.official.checks() >= 1);

    // 2. When official replay rejects a proof, member-a alone MUST NOT settle ProofRejected
    //    (D33 / D41): job requeues for another member, and settles only after member-b confirms!
    center.official.refuse();
    center.enqueue("rej-official");
    assert!(center.deliver("a", "rej-official", PROOF));
    center.until("first rejection requeued", |c| {
        c.state("rej-official") == InternalJobState::Queued
    });
    assert!(center.deliver("b", "rej-official", PROOF));
    center.until("second member confirms rejection", |c| {
        c.state("rej-official") == COMPLETED
    });
    let rej_receipt = center.receipt("rej-official");
    assert_eq!(rej_receipt.outcome, Outcome::Failed);
    assert_eq!(rej_receipt.failure_class, Some(FailureClass::ProofRejected));
    assert_eq!(center.sieve.checks(), 0);
}

#[test]
fn is_fast_certificate_treats_none_and_large_as_slow() {
    let make = |size: Option<u64>| PendingVerification {
        lane_id: "L1".into(),
        lease: JobLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: "req".into(),
            worker_id: "worker-a".into(),
            epoch: 1,
            attempt: 1,
            acquired_at_ms: 1,
            expires_at_ms: 2,
        },
        reported_outcome: Outcome::Passed,
        reported_failure_class: None,
        reported_detail: None,
        kproof_sha256: Some(digest(PROOF)),
        kproof_size_bytes: size,
        mode: pmev_store::VerificationMode::KproofCentral,
        has_quorum: false,
    };
    assert!(!is_fast_certificate(&make(None)));
    assert!(is_fast_certificate(&make(Some(0))));
    assert!(is_fast_certificate(&make(Some(FAST_KPROOF_BYTES))));
    assert!(!is_fast_certificate(&make(Some(FAST_KPROOF_BYTES + 1))));
}

#[test]
fn wfq_7_to_1_prioritizes_small_certificates_without_starving_large_ones() {
    let mut center = Center::new();
    center.attach_with_threads(1);
    center.wait_ready();

    // Deliver a 2 MiB slow certificate FIRST, followed by 9 small (4 KiB) fast certificates.
    center.enqueue("slow-1");
    assert!(center.deliver_with_declared_size("a", "slow-1", PROOF, 2 * 1024 * 1024));
    for i in 1..=9 {
        let id = format!("f{i}");
        center.enqueue(&id);
        assert!(center.deliver_with_declared_size("a", &id, PROOF, 4 * 1024));
    }

    let mut dispatched = Vec::new();
    for step in 0..10 {
        center.review.pass().unwrap();
        let active: Vec<String> = lock(&center.review.state)
            .reviewing
            .keys()
            .cloned()
            .collect();
        assert_eq!(active.len(), 1, "step {step}: {active:?}");
        dispatched.push(active[0].clone());

        let deadline = Instant::now() + Duration::from_secs(30);
        while lock(&center.review.inbox.results).is_empty() {
            assert!(Instant::now() < deadline, "step {step} never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    center.review.pass().unwrap();

    // 7:1 WFQ: first 7 fast certs jump ahead of the 2 MiB slow cert, then slow-1 is
    // guaranteed slot 8 (zero starvation), followed by f8 and f9.
    assert_eq!(
        dispatched,
        vec!["f1", "f2", "f3", "f4", "f5", "f6", "f7", "slow-1", "f8", "f9"]
    );
    for id in dispatched {
        assert_eq!(center.state(&id), COMPLETED, "{id}");
    }
}

#[test]
fn suspect_member_loses_fast_lane_priority_to_honest_certificates() {
    let mut center = Center::new();
    center.attach_with_threads(1);
    center.wait_ready();

    // 1. member-a submits 1 worthless certificate -> rejected (invalid_certificates == 1).
    center.enqueue("bad-a");
    assert!(center.deliver("a", "bad-a", STATEMENTS));
    center.until("bad-a rejected", |c| c.state("bad-a") == QUEUED);
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(1));

    // 2. Now suspect member-a delivers two tiny 4 KiB certs FIRST, followed by clean
    //    member-b delivering one tiny 4 KiB cert.
    for id in ["a-small-1", "a-small-2"] {
        center.enqueue(id);
        assert!(center.deliver_with_declared_size("a", id, PROOF, 4 * 1024));
    }
    center.enqueue("b-honest");
    assert!(center.deliver_with_declared_size("b", "b-honest", PROOF, 4 * 1024));

    let mut dispatched = Vec::new();
    for step in 0..3 {
        center.review.pass().unwrap();
        let active: Vec<String> = lock(&center.review.state)
            .reviewing
            .keys()
            .cloned()
            .collect();
        assert_eq!(active.len(), 1, "step {step}: {active:?}");
        dispatched.push(active[0].clone());

        let deadline = Instant::now() + Duration::from_secs(30);
        while lock(&center.review.inbox.results).is_empty() {
            assert!(Instant::now() < deadline, "step {step} never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    center.review.pass().unwrap();

    // Clean member-b's fast cert MUST jump ahead of suspect member-a's demoted certs,
    // while member-a's valid certs still complete in the slow lane (no starvation).
    assert_eq!(dispatched, vec!["b-honest", "a-small-1", "a-small-2"]);
    for id in dispatched {
        assert_eq!(center.state(&id), COMPLETED, "{id}");
    }
}

#[test]
fn central_member_kernel_refusal_settles_without_prior_history_or_barring() {
    // 1. Central member runs first (empty `state.rejections`, e.g. `trusted_only` job):
    //    must settle immediately as Failed/ProofRejected with 0 invalid_certificates/faults.
    let mut center = Center::new();
    center.sieve.refuse();
    center.official.refuse();
    center.review.know_center(crate::edge_api::Center {
        members: ["MEMBER-CENTER".to_owned()].into(),
        can_run: Box::new(|environment, _| environment == "env-v1"),
    });
    center.attach();
    center.enqueue("first-central");
    assert!(center.deliver("center", "first-central", PROOF));
    center.until("central refusal settles immediately", |c| {
        c.state("first-central") == COMPLETED
    });
    let receipt = center.receipt("first-central");
    assert_eq!(
        (receipt.outcome, receipt.failure_class, receipt.trusted),
        (Outcome::Failed, Some(FailureClass::ProofRejected), true)
    );
    assert_eq!(center.store.invalid_certificates("member-center", 0), Ok(0));
    assert_eq!(
        center
            .store
            .member_faults("member-center", 0)
            .unwrap()
            .faults,
        0
    );

    // 2. Two untrusted members fail -> `reject_evidence_for_center` sets `center_only = 1`,
    //    then server restarts (clearing in-memory `state.rejections`), then central member runs
    //    and is kernel-refuted -> must STILL settle as Failed/ProofRejected without sticking
    //    the job in Queued or barring `member-center`.
    center.enqueue("after-restart");
    for name in ["a", "b"] {
        assert!(center.deliver(name, "after-restart", PROOF));
        center.until("untrusted refusal requeued", |c| {
            c.state("after-restart") == QUEUED
        });
    }
    center.restart();
    center.review.know_center(crate::edge_api::Center {
        members: ["member-center".to_owned()].into(),
        can_run: Box::new(|environment, _| environment == "env-v1"),
    });
    center.attach();
    assert!(lock(&center.review.state).rejections.is_empty());
    assert!(center.deliver("center", "after-restart", PROOF));
    center.until("central settles after restart", |c| {
        c.state("after-restart") == COMPLETED
    });
    let receipt = center.receipt("after-restart");
    assert_eq!(
        (receipt.outcome, receipt.failure_class, receipt.trusted),
        (Outcome::Failed, Some(FailureClass::ProofRejected), true)
    );
    assert_eq!(center.store.invalid_certificates("member-center", 0), Ok(0));
    assert_eq!(
        center
            .store
            .member_faults("member-center", 0)
            .unwrap()
            .faults,
        0
    );
}

#[test]
fn central_member_is_exempt_from_suspect_slow_lane_demotion() {
    let mut center = Center::new();
    center.review.know_center(crate::edge_api::Center {
        members: ["member-center".to_owned()].into(),
        can_run: Box::new(|environment, _| environment == "env-v1"),
    });
    center.attach();
    center.enqueue("bad-evidence");
    assert!(center.deliver("center", "bad-evidence", STATEMENTS));
    center.until("bad evidence requeued", |c| {
        c.state("bad-evidence") == QUEUED
    });
    assert_eq!(center.store.invalid_certificates("member-center", 0), Ok(1));

    let mut cache = HashMap::new();
    assert!(
        !center
            .review
            .is_suspect_member(&mut cache, "member-center", now_ms())
            .unwrap(),
        "central members must never be demoted into the suspect slow lane"
    );
}
