mod mathlib;
mod real_kernels;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::mpsc::channel;
use std::time::Duration;

use pmev_contract::pm_v1::format_lease_id;
use sha2::{Digest, Sha256};

use super::*;
use crate::kernel_pool::{BaseInventory, BaseRoot, KernelConfig, PoolLimits};
use crate::official_replay::ReplayConfig;
use crate::receipt_signer::ReceiptKey;
use crate::statement_lock::Frozen;
use crate::test_support::{eventually, limits, sign_tree, FakeKernel, TOOLCHAIN};

const CONTROL: &[u8] = include_bytes!("../official_replay/samples/nested_index_control.kproof.bin");
/// Accepted by the pinned fast kernel, refused by Lean (D25).
const GAP: &[u8] = include_bytes!("../official_replay/samples/nested_index_full.kproof.bin");
/// The pair of D27. An early replay tool accepted the second after the first.
const UNLISTED_RECURSOR: &[u8] =
    include_bytes!("../official_replay/samples/unlisted_recursor.kproof.bin");
const FAKE_RECURSOR: &[u8] = include_bytes!("../official_replay/samples/fake_recursor.kproof.bin");

const ENVIRONMENT: &str = "lean436-mathlib";
const CANONICAL: &str = "canonical-worker";

fn payload(name: &str, statement: &str) -> LeanPayload {
    let source = format!("theorem {name} : {statement} := by decide\n");
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
            project_id: "goldbach".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "0.1.0".into(),
            work_id: "n42".into(),
            work_version: 3,
            delivery_id: "vj_0123456789abcdef0123456789abcdef".into(),
            capability: "lean4:l1".into(),
            environment_id: ENVIRONMENT.into(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        },
        source,
        signatures: vec![format!("theorem {name} : {statement}")],
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: None,
    }
}

fn lease(worker_id: &str) -> ExecutionLease {
    ExecutionLease {
        lease_id: format_lease_id(7),
        request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
        worker_id: worker_id.into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 1,
        expires_at: 2,
    }
}

/// Stands for the statement lock, which has its own tests.
enum Gate {
    /// Vouches for the proof as it is.
    Open,
    Foreign,
    Uncovered,
    Fails(LockError),
}

impl StatementGate for Gate {
    fn lock(
        &self,
        _: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        _: &VerifiedLocks,
    ) -> Result<Candidate, LockError> {
        let targets = frozen.targets.iter().map(|target| target.constant.clone());
        let (mut source, mut roots) = (proof.sha256().to_owned(), targets.collect());
        match self {
            Self::Open => {}
            Self::Foreign => source = "0".repeat(64),
            Self::Uncovered => roots = vec!["Other.goal".into()],
            Self::Fails(failure) => return Err(failure.clone()),
        }
        Ok(Candidate::uncached(Arc::new(LockedInput {
            source_sha256: source,
            kernel: proof.clone(),
            roots,
            foreign_inductives: Arc::new(["Gap.T".into()]),
        })))
    }
}

type Answer<T> = Box<dyn Fn(&StagedProof, &[String]) -> T + Send + Sync>;
type Checks = Answer<Result<KernelAccepted, KernelFailure>>;
type Replays = Answer<Result<ReplayAccepted, ReplayFailure>>;

struct Scripted {
    check: Option<Checks>,
    replay: Replays,
}

impl Kernels for Scripted {
    fn has_secondary(&self) -> bool {
        self.check.is_some()
    }

    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>> {
        self.check.as_ref().map(|check| check(proof, roots))
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        (self.replay)(proof, roots)
    }
}

fn sieve_accepts() -> Checks {
    Box::new(|proof, roots| Ok(KernelAccepted::for_test(proof.sha256(), roots)))
}

fn sieve_fails(kind: KernelFailureKind) -> Checks {
    Box::new(move |_, _| Err(KernelFailure::new(kind, "from sieve")))
}

fn official_accepts() -> Replays {
    Box::new(|proof, roots| Ok(ReplayAccepted::for_test(proof.sha256(), roots)))
}

fn official_refuses(kind: KernelFailureKind) -> Replays {
    Box::new(move |_, _| {
        Err(ReplayFailure::Refused(KernelFailure::new(
            kind,
            "from lean",
        )))
    })
}

fn official_fails(kind: KernelFailureKind) -> Replays {
    Box::new(move |_, _| {
        Err(ReplayFailure::NotChecked(KernelFailure::new(
            kind,
            "from lean",
        )))
    })
}

/// The parts around a reviewer, all in one temporary directory.
struct Center {
    dir: tempfile::TempDir,
    staging: Arc<Staging>,
    signer: ReceiptSigner,
    alerts: Arc<Mutex<Vec<Disagreement>>>,
}

impl Center {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["staging", "samples", "receipts", "inbox"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        let key = ReceiptKey::new("0123456789abcdef0123456789abcdef", None).unwrap();
        Self {
            staging: Staging::open(&dir.path().join("staging")).unwrap(),
            signer: ReceiptSigner::new(&dir.path().join("receipts"), key, Vec::new()).unwrap(),
            alerts: Arc::default(),
            dir,
        }
    }

    fn config(&self) -> ReviewerConfig {
        ReviewerConfig {
            environment_id: ENVIRONMENT.into(),
            samples: self.dir.path().join("samples"),
        }
    }

    fn alert(&self) -> impl Fn(&Disagreement) + Send + Sync + 'static {
        let alerts = self.alerts.clone();
        move |report| alerts.lock().unwrap().push(report.clone())
    }

    fn scripted(
        &self,
        gate: impl StatementGate + 'static,
        check: Checks,
        replay: Replays,
    ) -> FinalReviewer {
        FinalReviewer::with_kernels(
            self.config(),
            Box::new(gate),
            Box::new(Scripted {
                check: Some(check),
                replay,
            }),
            self.staging.clone(),
            Box::new(self.alert()),
        )
    }

    fn scripted_official_only(
        &self,
        gate: impl StatementGate + 'static,
        replay: Replays,
    ) -> FinalReviewer {
        FinalReviewer::with_kernels(
            self.config(),
            Box::new(gate),
            Box::new(Scripted {
                check: None,
                replay,
            }),
            self.staging.clone(),
            Box::new(self.alert()),
        )
    }

    fn job(&self, worker_id: &str, bytes: &[u8], payload: LeanPayload) -> ReviewJob {
        let sha256 = hex::encode(Sha256::digest(bytes));
        let kproof_path = self.dir.path().join("inbox").join(&sha256);
        fs::write(&kproof_path, bytes).unwrap();
        ReviewJob {
            payload,
            worker_id: worker_id.into(),
            kproof_path,
            kproof_sha256: sha256,
        }
    }

    fn goal(&self, bytes: &[u8]) -> ReviewJob {
        self.job("edge-1", bytes, payload("Gap.goal", "1 = 1"))
    }

    fn receipt(&self, review: &Review) -> Receipt {
        let signed = review
            .sign(&self.signer, &lease(review.worker_id()), CANONICAL)
            .unwrap();
        assert!(self.signer.verify(&signed));
        let receipt: Receipt = serde_json::from_str(&signed.payload).unwrap();
        receipt.validate().unwrap();
        receipt
    }

    /// The disagreement ends in a signed `infra_fault`, a saved sample and one alert.
    #[track_caller]
    fn assert_disagreement(&self, review: &Review, bytes: &[u8]) {
        assert!(!review.passed(), "{review:?}");
        let refusal = review.refusal().unwrap();
        assert_eq!(refusal.basis, Basis::Disagreement, "{refusal:?}");
        assert!(review.kernels_disagree() && !review.certificate_is_invalid());
        let receipt = self.receipt(review);
        assert_eq!(receipt.outcome, Outcome::InfraFault);
        assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
        assert!(!receipt.trusted);
        let alerts = self.alerts.lock().unwrap();
        let [alert] = alerts.as_slice() else {
            panic!("{alerts:?}");
        };
        assert_eq!(alert.worker_id, review.worker_id());
        assert_eq!(fs::read(alert.sample.as_ref().unwrap()).unwrap(), bytes);
        assert!(alert
            .sample
            .as_ref()
            .unwrap()
            .with_extension("json")
            .exists());
    }
}

fn is_staging_empty(center: &Center) -> bool {
    fs::read_dir(center.staging.dir()).unwrap().count() == 0
}

#[test]
fn four_confirmations_make_a_signed_pass() {
    let center = Center::new();
    let reviewer = center.scripted(Gate::Open, sieve_accepts(), official_accepts());
    let review = reviewer.review(&center.goal(CONTROL));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(review.foreign_inductives(), ["Gap.T"]);
    let receipt = center.receipt(&review);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert_eq!(receipt.failure_class, None);
    assert!(receipt.trusted);
    assert_eq!(receipt.worker_id, "edge-1");
    assert_eq!(receipt.attempt, 1);
    assert!(is_staging_empty(&center));
}

#[test]
fn failures_are_filed_by_what_both_kernels_say() {
    use FailureClass::{Environment, ProofRejected, ResourceLimit, Timeout};
    use KernelFailureKind as Kind;
    let center = Center::new();
    for (check, replay, basis, class) in [
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::ProofRejected),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            sieve_fails(Kind::NotAllowed),
            official_refuses(Kind::NotAllowed),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::NotChecked),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::NotAllowed),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::MissingDependency),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_fails(Kind::Timeout),
            Basis::Inconclusive,
            Timeout,
        ),
        (
            sieve_accepts(),
            official_fails(Kind::Memory),
            Basis::Inconclusive,
            ResourceLimit,
        ),
        (
            sieve_accepts(),
            official_fails(Kind::Unavailable),
            Basis::Infrastructure,
            Environment,
        ),
        (
            sieve_fails(Kind::Unavailable),
            official_accepts(),
            Basis::Infrastructure,
            Environment,
        ),
        (
            sieve_fails(Kind::Timeout),
            official_accepts(),
            Basis::Inconclusive,
            Timeout,
        ),
        (
            sieve_fails(Kind::NotChecked),
            official_accepts(),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::MissingDependency),
            official_accepts(),
            Basis::Inconclusive,
            Environment,
        ),
    ] {
        let review = center
            .scripted(Gate::Open, check, replay)
            .review(&center.goal(CONTROL));
        let refusal = review.refusal().unwrap();
        assert_eq!(
            (refusal.basis, refusal.class),
            (basis, class),
            "{refusal:?}"
        );
        assert_eq!(review.needs_confirmation(), class == ProofRejected);
        assert_eq!(review.certificate_is_invalid(), class == ProofRejected);
        assert!(!review.kernels_disagree());
        assert_eq!(review.is_inconclusive(), basis == Basis::Inconclusive);
    }
    assert!(center.alerts.lock().unwrap().is_empty());
}

/// D4: the signer would sign `not_run`, but it must not end a job.
#[test]
fn no_receipt_says_not_run() {
    let center = Center::new();
    for basis in [
        Basis::Guard,
        Basis::Evidence,
        Basis::Statement,
        Basis::Kernels,
        Basis::Disagreement,
        Basis::Inconclusive,
        Basis::Infrastructure,
    ] {
        for (class, outcome) in [
            (FailureClass::ProofRejected, Outcome::Failed),
            (FailureClass::ResourceLimit, Outcome::InfraFault),
            (FailureClass::Timeout, Outcome::InfraFault),
            (FailureClass::Environment, Outcome::InfraFault),
        ] {
            let refusal = Refusal::new(basis, class, "why");
            let mut review = Review::refused(&center.goal(CONTROL), refusal);
            review.confirmed = true;
            let receipt = center.receipt(&review);
            assert_eq!(
                (receipt.outcome, receipt.failure_class),
                (outcome, Some(class))
            );
        }
    }
}

#[test]
fn kernels_that_disagree_never_sign_a_pass() {
    use KernelFailureKind as Kind;
    for (check, replay) in [
        (sieve_accepts(), official_refuses(Kind::ProofRejected)),
        (sieve_accepts(), official_refuses(Kind::NotChecked)),
        (sieve_accepts(), official_refuses(Kind::MissingDependency)),
        (sieve_fails(Kind::ProofRejected), official_accepts()),
        (sieve_fails(Kind::NotAllowed), official_accepts()),
    ] {
        let center = Center::new();
        let reviewer = center.scripted(Gate::Open, check, replay);
        center.assert_disagreement(&reviewer.review(&center.goal(CONTROL)), CONTROL);
    }
}

#[test]
fn confirmations_must_be_about_the_locked_bytes_and_roots() {
    let digest = "1".repeat(64);
    let other = digest.clone();
    let roots = vec!["Other.goal".to_owned()];
    let fewer = roots.clone();
    let cases: Vec<(Checks, Replays)> = vec![
        (
            Box::new(move |_, roots| Ok(KernelAccepted::for_test(&digest, roots))),
            official_accepts(),
        ),
        (
            sieve_accepts(),
            Box::new(move |_, roots| Ok(ReplayAccepted::for_test(&other, roots))),
        ),
        (
            Box::new(move |proof, _| Ok(KernelAccepted::for_test(proof.sha256(), &roots))),
            official_accepts(),
        ),
        (
            sieve_accepts(),
            Box::new(move |proof, _| Ok(ReplayAccepted::for_test(proof.sha256(), &fewer))),
        ),
    ];
    let center = Center::new();
    for (check, replay) in cases {
        let review = center
            .scripted(Gate::Open, check, replay)
            .review(&center.goal(CONTROL));
        assert_eq!(review.refusal().unwrap().class, FailureClass::Environment);
    }
}

#[test]
fn nothing_reaches_a_kernel_before_guard_and_lock_agree() {
    fn never<T: 'static>() -> Answer<T> {
        Box::new(|_, _| panic!("a kernel was asked"))
    }
    let center = Center::new();
    let refuse = |gate: Gate, job: ReviewJob, basis: Basis, class: FailureClass| {
        let review = center.scripted(gate, never(), never()).review(&job);
        let refusal = review.refusal().unwrap();
        assert_eq!(
            (refusal.basis, refusal.class),
            (basis, class),
            "{refusal:?}"
        );
        assert_eq!(
            review.certificate_is_invalid(),
            matches!(basis, Basis::Evidence | Basis::Statement)
        );
    };
    let environment = FailureClass::Environment;

    for (gate, basis) in [
        (
            Gate::Fails(LockError::Refused("x".into())),
            Basis::Statement,
        ),
        (
            Gate::Fails(LockError::Unconfirmed("x".into())),
            Basis::Infrastructure,
        ),
        (Gate::Foreign, Basis::Infrastructure),
        (Gate::Uncovered, Basis::Infrastructure),
    ] {
        refuse(gate, center.goal(CONTROL), basis, environment);
    }

    let mut cheat = payload("Gap.goal", "1 = 1");
    cheat.source = "axiom cheat : False\ntheorem Gap.goal : 1 = 1 := cheat.elim\n".into();
    cheat.request.content_sha256 = hex::encode(Sha256::digest(cheat.source.as_bytes()));
    let job = center.job("edge-1", CONTROL, cheat);
    refuse(Gate::Open, job, Basis::Guard, FailureClass::ProofRejected);

    // D29: without a frozen statement even a gate that vouches for everything is not asked.
    let mut job = center.goal(CONTROL);
    job.payload.source.insert_str(0, "import Lib.A\n");
    job.payload.request.content_sha256 = hex::encode(Sha256::digest(job.payload.source.as_bytes()));
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let mut job = center.goal(CONTROL);
    job.payload.request.environment_id = "lean437".into();
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let mut job = center.goal(CONTROL);
    job.payload.request.capability = DRAFT_CAPABILITY.into();
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let job = center.goal(b"not a proof");
    refuse(Gate::Open, job, Basis::Evidence, environment);

    // Damaged after it arrived, which is not the worker's doing (D33).
    let job = center.goal(CONTROL);
    fs::write(&job.kproof_path, b"not a proof").unwrap();
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let mut job = center.goal(CONTROL);
    job.kproof_path.set_extension("gone");
    refuse(Gate::Open, job, Basis::Infrastructure, environment);
}

const STATEMENTS: &[u8] = include_bytes!("../statement_lock/samples/center.kproof.bin");
const SUBMISSION: &[u8] = include_bytes!("../statement_lock/samples/good.kproof.bin");
/// Declares `goal` with a weaker type than the statement asks for.
const WEAKER: &[u8] = include_bytes!("../statement_lock/samples/other_type.kproof.bin");

/// Answers with the center's file, but only for what the guard has frozen.
struct Compiler(Result<&'static [u8], &'static str>);

impl StatementCompiler for Compiler {
    fn compile(
        &self,
        environment_id: &str,
        module: &str,
        frozen: &FrozenStatement,
    ) -> Result<KProof, String> {
        assert_eq!((environment_id, module), (ENVIRONMENT, "_stdin"));
        assert!(!frozen.source.contains("submitted"));
        Ok(KProof::from_bytes(self.0?.to_vec()).unwrap())
    }
}

/// Only the names have to fit the samples, because no Lean runs here.
fn node_payload() -> LeanPayload {
    let mut payload = payload("goal", "1 = 1");
    payload.source = "section
namespace ProofMesh.Node_a
theorem goal : 1 = 1 := by decide -- submitted
end ProofMesh.Node_a
end
"
    .into();
    payload.request.content_sha256 = hex::encode(Sha256::digest(payload.source.as_bytes()));
    payload
}

// Check reuse directly without giving the production caller a cache probe.
fn cached(reviewer: &FinalReviewer, job: &ReviewJob) -> bool {
    let proof = KProof::open(&job.kproof_path, &job.kproof_sha256).unwrap();
    let guarded = guard(&GuardInput::from_payload(&job.payload)).unwrap();
    let frozen = guarded.frozen_statement().unwrap();
    let prepare = || {
        reviewer
            .gate
            .lock(&job.payload, frozen, &proof, &reviewer.verified_locks)
            .unwrap()
            .input
    };
    Arc::ptr_eq(&prepare(), &prepare())
}

#[test]
fn a_verified_lock_is_reused_only_for_the_same_inputs_and_every_kernel_runs_again() {
    let center = Center::new();
    let first = center.job("edge-1", SUBMISSION, node_payload());
    let mut next = first.clone();
    next.worker_id = "edge-2".into();
    next.payload.request.request_id = "next-request".into();
    next.payload.request.delivery_id = "next-delivery".into();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let seen = paths.clone();
    let replay: Replays = Box::new(move |proof, roots| {
        let mut paths = seen.lock().unwrap();
        paths.push(proof.path().to_owned());
        if paths.len() == 1 || paths.len() == 4 {
            return Err(ReplayFailure::NotChecked(KernelFailure::new(
                KernelFailureKind::Timeout,
                "unavailable",
            )));
        }
        Ok(ReplayAccepted::for_test(proof.sha256(), roots))
    });
    let sieve_paths = Arc::new(Mutex::new(Vec::new()));
    let seen = sieve_paths.clone();
    let check: Checks = Box::new(move |proof, roots| {
        seen.lock().unwrap().push(proof.path().to_owned());
        Ok(KernelAccepted::for_test(proof.sha256(), roots))
    });
    let gate = CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS))));
    let reviewer = center.scripted(gate, check, replay);
    assert!(reviewer.review(&first).is_inconclusive());
    assert!(!cached(&reviewer, &first));
    assert!(reviewer.review(&first).passed());
    assert!(cached(&reviewer, &next));
    let review = reviewer.review(&next);
    assert!(review.passed());
    assert_eq!(review.request(), &next.payload.request);
    assert_eq!(review.worker_id(), "edge-2");
    assert_eq!(review.kproof_sha256(), next.kproof_sha256);
    assert!(reviewer.review(&next).is_inconclusive());
    let paths = paths.lock().unwrap();
    assert_eq!(*paths, *sieve_paths.lock().unwrap());
    assert_eq!(paths.iter().collect::<BTreeSet<_>>().len(), 4);
    assert!(is_staging_empty(&center));

    let mut changed = next.clone();
    changed.payload.request.work_version += 1;
    assert!(!cached(&reviewer, &changed));
    changed = next.clone();
    changed.payload.allowed_imports = Some(BTreeSet::new());
    assert!(!cached(&reviewer, &changed));
    changed = next.clone();
    changed.payload.submitter_member_id = Some("another".into());
    assert!(!cached(&reviewer, &changed));
    changed = next.clone();
    changed.payload.source.push('\n');
    changed.payload.request.content_sha256 =
        hex::encode(Sha256::digest(changed.payload.source.as_bytes()));
    assert!(!cached(&reviewer, &changed));
    let other = center.scripted_official_only(
        CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS)))),
        official_accepts(),
    );
    assert!(!cached(&other, &next));
}

#[test]
fn a_cached_lock_never_masks_missing_changed_or_untrusted_inputs() {
    struct ChangingCompiler(Arc<AtomicBool>);
    impl StatementCompiler for ChangingCompiler {
        fn compile(&self, _: &str, _: &str, _: &FrozenStatement) -> Result<KProof, String> {
            let bytes = if self.0.load(Ordering::Relaxed) {
                CONTROL
            } else {
                STATEMENTS
            };
            Ok(KProof::from_bytes(bytes.to_vec()).unwrap())
        }
    }
    let center = Center::new();
    let changed = Arc::new(AtomicBool::new(false));
    let gate = CompiledStatements(Arc::new(ChangingCompiler(changed.clone())));
    let reviewer = center.scripted_official_only(gate, official_accepts());
    let job = center.job("edge", SUBMISSION, node_payload());
    assert!(reviewer.review(&job).passed());
    assert!(cached(&reviewer, &job));
    // A different trusted compilation under the very same environment name.
    changed.store(true, Ordering::Relaxed);
    assert_eq!(
        reviewer.review(&job).refusal().unwrap().basis,
        Basis::Infrastructure
    );
    changed.store(false, Ordering::Relaxed);
    let other = center.job("edge", STATEMENTS, node_payload());
    assert_eq!(
        reviewer.review(&other).refusal().unwrap().basis,
        Basis::Statement
    );
    // Even when the original digest and path still match a cached entry.
    fs::write(&job.kproof_path, WEAKER).unwrap();
    assert_eq!(
        reviewer.review(&job).refusal().unwrap().basis,
        Basis::Infrastructure
    );
    fs::remove_file(&job.kproof_path).unwrap();
    assert_eq!(
        reviewer.review(&job).refusal().unwrap().basis,
        Basis::Infrastructure
    );
    #[cfg(unix)]
    {
        let copy = job.kproof_path.with_extension("other");
        fs::write(&copy, SUBMISSION).unwrap();
        std::os::unix::fs::symlink(copy, &job.kproof_path).unwrap();
        assert_eq!(
            reviewer.review(&job).refusal().unwrap().basis,
            Basis::Infrastructure
        );
    }
}

#[test]
fn the_kernels_check_the_locked_bytes_with_a_witness_per_target() {
    let center = Center::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let check: Checks = Box::new(move |proof, roots| {
        let bytes = fs::read(proof.path()).unwrap();
        log.lock().unwrap().push((bytes, roots.to_vec()));
        Ok(KernelAccepted::for_test(proof.sha256(), roots))
    });
    let gate = CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS))));
    let reviewer = center.scripted(gate, check, official_accepts());

    let review = reviewer.review(&center.job("edge-1", SUBMISSION, node_payload()));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(review.foreign_inductives().len(), 4);
    let calls = std::mem::take(&mut *seen.lock().unwrap());
    let [(bytes, roots)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert_ne!(bytes, SUBMISSION);
    assert_eq!(
        roots.as_slice(),
        ["ProofMesh.Node_a.goal", "proofMeshWitness.w0"]
    );

    // The center's own file proves nothing, so the lock refuses it before any kernel.
    let review = reviewer.review(&center.job("edge-1", STATEMENTS, node_payload()));
    assert_eq!(review.refusal().unwrap().basis, Basis::Statement);
    assert!(review.certificate_is_invalid());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_center_that_cannot_compile_the_statements_signs_nothing() {
    let center = Center::new();
    // The second is a proof, but not of these statements.
    for answer in [Err("no sandbox"), Ok(CONTROL)] {
        let gate = CompiledStatements(Arc::new(Compiler(answer)));
        let review = center
            .scripted(gate, sieve_accepts(), official_accepts())
            .review(&center.job("edge-1", SUBMISSION, node_payload()));
        let refusal = review.refusal().unwrap();
        assert_eq!(refusal.class, FailureClass::Environment);
        assert_eq!(refusal.basis, Basis::Infrastructure, "{refusal:?}");
        assert!(!review.certificate_is_invalid());
    }
}

#[test]
fn preflight_rejects_wrong_theorem_before_invoking_statement_compiler() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingCompiler {
        calls: Arc<AtomicUsize>,
    }

    impl StatementCompiler for CountingCompiler {
        fn compile(&self, _: &str, _: &str, _: &FrozenStatement) -> Result<KProof, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(KProof::from_bytes(STATEMENTS.to_vec()).unwrap())
        }
    }

    let center = Center::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = CompiledStatements(Arc::new(CountingCompiler {
        calls: calls.clone(),
    }));
    let reviewer = center.scripted(gate, sieve_accepts(), official_accepts());

    // 1. Center statement file (no goal theorem) and unrelated valid `.kproof` (CONTROL)
    //    must BOTH be rejected by preflight BEFORE CenterCompiler is ever called!
    for forged in [STATEMENTS, CONTROL] {
        let review = reviewer.review(&center.job("attacker", forged, node_payload()));
        let refusal = review.refusal().expect("forged proof must be refused");
        assert_eq!(refusal.basis, Basis::Statement);
        assert!(review.certificate_is_invalid());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "preflight must reject wrong-theorem replays with 0 CenterCompiler invocations"
        );
    }

    // 2. A legitimate proof passes preflight and invokes StatementCompiler exactly once.
    let review = reviewer.review(&center.job("honest", SUBMISSION, node_payload()));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_rejection_needs_two_workers() {
    use KernelFailureKind::ProofRejected;
    let center = Center::new();
    let reviewer = center.scripted(
        Gate::Open,
        sieve_fails(ProofRejected),
        official_refuses(ProofRejected),
    );
    let review =
        |worker: &str| reviewer.review(&center.job(worker, CONTROL, payload("Gap.goal", "1 = 1")));
    let mut first = review("edge-1");
    assert!(matches!(
        first.sign(&center.signer, &lease("edge-1"), CANONICAL),
        Err(SignError::NeedsConfirmation)
    ));
    assert!(!first.confirm(&review("edge-1")));
    let mut other = review("edge-2");
    other.request.work_version += 1;
    assert!(!first.confirm(&other));
    let mut passed = center
        .scripted(Gate::Open, sieve_accepts(), official_accepts())
        .review(&center.job("edge-2", CONTROL, payload("Gap.goal", "1 = 1")));
    assert!(!first.confirm(&passed));
    assert!(!passed.confirm(&first));
    assert!(first.needs_confirmation());

    assert!(first.confirm(&review("edge-2")));
    let receipt = center.receipt(&first);
    assert_eq!(receipt.outcome, Outcome::Failed);
    assert_eq!(receipt.failure_class, Some(FailureClass::ProofRejected));
    assert!(receipt.trusted);

    let mut central = review("center-1");
    assert!(central.needs_confirmation());
    assert!(central.confirm_by_center());
    assert!(!central.needs_confirmation());
    assert!(!central.confirm_by_center());
    assert!(!passed.confirm_by_center());
    let central_receipt = center.receipt(&central);
    assert_eq!(central_receipt.outcome, Outcome::Failed);
    assert_eq!(
        central_receipt.failure_class,
        Some(FailureClass::ProofRejected)
    );
    assert!(central_receipt.trusted);
}

#[test]
fn a_review_is_only_signed_for_its_own_lease() {
    let center = Center::new();
    let review = center
        .scripted(Gate::Open, sieve_accepts(), official_accepts())
        .review(&center.goal(CONTROL));
    let mut wrong_request = lease("edge-1");
    wrong_request.request_id = "pmjob-ffffffffffffffffffffffffffffffff".into();
    for lease in [lease("edge-2"), wrong_request] {
        assert!(matches!(
            review.sign(&center.signer, &lease, CANONICAL),
            Err(SignError::WrongLease)
        ));
    }
}

#[test]
fn samples_do_not_fill_the_disk() {
    let center = Center::new();
    for index in 0..MAX_SAVED_SAMPLES {
        fs::write(center.config().samples.join(format!("{index}.kproof")), "").unwrap();
    }
    let reviewer = center.scripted(
        Gate::Open,
        sieve_accepts(),
        official_refuses(KernelFailureKind::ProofRejected),
    );
    assert!(!reviewer.review(&center.goal(CONTROL)).passed());
    let alerts = center.alerts.lock().unwrap();
    assert_eq!(alerts[0].sample, Err("the sample directory is full".into()));
}

#[cfg(unix)]
#[test]
fn disagreement_samples_never_follow_existing_links() {
    for extension in ["partial", "json", "kproof"] {
        let center = Center::new();
        let reviewer = center.scripted(
            Gate::Open,
            sieve_accepts(),
            official_refuses(KernelFailureKind::ProofRejected),
        );
        let job = center.goal(CONTROL);
        let path = center
            .config()
            .samples
            .join(&job.kproof_sha256)
            .with_extension(extension);
        let target = center.dir.path().join("untouched");
        fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(reviewer.review(&job).kernels_disagree());
        assert!(center.alerts.lock().unwrap()[0].sample.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"original");
        assert_eq!(fs::read_dir(center.config().samples).unwrap().count(), 1);
    }
}

#[test]
fn the_service_reports_every_job_and_survives_a_panic() {
    let center = Center::new();
    let check: Answer<_> = Box::new(|proof: &StagedProof, roots: &[String]| {
        assert_eq!(proof.sha256().len(), 64);
        if fs::metadata(proof.path()).unwrap().len() == GAP.len() as u64 {
            panic!("a bug");
        }
        Ok(KernelAccepted::for_test(proof.sha256(), roots))
    });
    let reviewer = Arc::new(center.scripted(Gate::Open, check, official_accepts()));
    let (sender, results) = channel();
    let service = ReviewService::start(reviewer, 1, 4, move |job, review| {
        sender.send((job.worker_id, review)).unwrap();
        panic!("a bug in the callback");
    })
    .unwrap();
    for (worker, bytes) in [("edge-1", GAP), ("edge-2", CONTROL)] {
        let job = center.job(worker, bytes, payload("Gap.goal", "1 = 1"));
        service.submit(job).unwrap();
    }
    let next = || results.recv_timeout(Duration::from_secs(60)).unwrap();
    let (worker, review) = next();
    assert_eq!(worker, "edge-1");
    assert_eq!(review.refusal().unwrap().detail, "the review panicked");
    assert!(review.is_inconclusive());
    assert_eq!(review.refusal().unwrap().class, FailureClass::Environment);
    let (worker, review) = next();
    assert_eq!(worker, "edge-2");
    assert!(review.passed());
    assert!(is_staging_empty(&center));
}

#[test]
fn a_full_service_gives_the_job_back() {
    let center = Center::new();
    let (release, wait) = channel::<()>();
    let wait = Mutex::new(wait);
    let check: Answer<_> = Box::new(move |_: &StagedProof, _: &[String]| {
        let _ = wait.lock().unwrap().recv();
        Err(KernelFailure::new(KernelFailureKind::Timeout, "x"))
    });
    let reviewer = Arc::new(center.scripted(Gate::Open, check, official_accepts()));
    let (sender, results) = channel();
    let service = ReviewService::start(reviewer, 1, 1, move |_, review| {
        let _ = sender.send(review);
    })
    .unwrap();
    // One runs and one waits; the thread may still have to fetch the first.
    service.submit(center.goal(CONTROL)).unwrap();
    eventually("the first job is running", || !is_staging_empty(&center));
    service.submit(center.goal(CONTROL)).unwrap();
    let returned = service.submit(center.goal(CONTROL)).unwrap_err();
    assert_eq!(returned.worker_id, "edge-1");
    drop(release);
    for _ in 0..2 {
        let review = results.recv_timeout(Duration::from_secs(60)).unwrap();
        assert_eq!(review.refusal().unwrap().class, FailureClass::Timeout);
    }
}

/// Programs, base and limits for a reviewer that talks to processes.
struct Installation {
    sieve: PathBuf,
    sieve_sha256: String,
    replay: PathBuf,
    replay_sha256: String,
    toolchain: PathBuf,
    limits: PoolLimits,
}

impl Installation {
    fn base(&self) -> Arc<BaseInventory> {
        let library = self.toolchain.join("lib").join("lean");
        let root = BaseRoot {
            packs: sign_tree(&library),
            dir: library,
        };
        Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap())
    }

    fn sieve_config(&self) -> KernelConfig {
        KernelConfig {
            program: self.sieve.clone(),
            program_sha256: self.sieve_sha256.clone(),
            preload: vec!["Init".into()],
            threads: 4,
            limits: self.limits.clone(),
        }
    }

    fn replay_config(&self) -> ReplayConfig {
        ReplayConfig {
            program: self.replay.clone(),
            program_sha256: self.replay_sha256.clone(),
            toolchain: self.toolchain.clone(),
            preload: vec!["Init".into()],
            proofs_per_process: NonZeroU32::new(100).unwrap(),
            limits: self.limits.clone(),
        }
    }

    fn pools(&self, center: &Center) -> (Arc<KernelPool>, Arc<ReplayPool>) {
        let (base, staging) = (self.base(), &center.staging);
        let sieve = KernelPool::start(self.sieve_config(), base.clone(), staging.clone()).unwrap();
        let official = ReplayPool::start(self.replay_config(), base, staging).unwrap();
        (Arc::new(sieve), Arc::new(official))
    }
}

fn reviewer(center: &Center, sieve: &Arc<KernelPool>, official: &Arc<ReplayPool>) -> FinalReviewer {
    // The counterexamples have no frozen statements to compare them with.
    FinalReviewer::with_kernels(
        center.config(),
        Box::new(Gate::Open),
        Box::new(Pools {
            secondary: Some(sieve.clone()),
            official: official.clone(),
        }),
        center.staging.clone(),
        Box::new(center.alert()),
    )
}

fn official_only_reviewer(center: &Center, official: &Arc<ReplayPool>) -> FinalReviewer {
    FinalReviewer::with_kernels(
        center.config(),
        Box::new(Gate::Open),
        Box::new(Pools {
            secondary: None,
            official: official.clone(),
        }),
        center.staging.clone(),
        Box::new(center.alert()),
    )
}

#[test]
fn official_only_mode_signs_passes_and_preserves_confirmation_and_lock_guards() {
    use FailureClass::{Environment, ProofRejected, ResourceLimit, Timeout};
    use KernelFailureKind as Kind;

    let center = Center::new();

    // 1. Valid proof passes guard + lock + official replay -> signed Passed receipt.
    let reviewer = center.scripted_official_only(Gate::Open, official_accepts());
    let review = reviewer.review(&center.goal(CONTROL));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(review.foreign_inductives(), ["Gap.T"]);
    let receipt = center.receipt(&review);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);
    assert!(is_staging_empty(&center));

    // 2. Official replay refusals preserve D22/D33/D40/D41 semantics:
    //    ProofRejected / NotAllowed -> Basis::Kernels + needs_confirmation + certificate_is_invalid;
    //    MissingDependency / NotChecked / Timeout / Memory -> Basis::Inconclusive;
    //    Unavailable -> Basis::Infrastructure.
    for (replay, basis, class) in [
        (
            official_refuses(Kind::ProofRejected),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            official_refuses(Kind::NotAllowed),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            official_refuses(Kind::MissingDependency),
            Basis::Inconclusive,
            Environment,
        ),
        (
            official_refuses(Kind::NotChecked),
            Basis::Inconclusive,
            Environment,
        ),
        (official_fails(Kind::Timeout), Basis::Inconclusive, Timeout),
        (
            official_fails(Kind::Memory),
            Basis::Inconclusive,
            ResourceLimit,
        ),
        (
            official_fails(Kind::Unavailable),
            Basis::Infrastructure,
            Environment,
        ),
    ] {
        let review = center
            .scripted_official_only(Gate::Open, replay)
            .review(&center.goal(CONTROL));
        let refusal = review.refusal().unwrap();
        assert_eq!(
            (refusal.basis, refusal.class),
            (basis, class),
            "{refusal:?}"
        );
        assert_eq!(review.needs_confirmation(), class == ProofRejected);
        assert_eq!(review.certificate_is_invalid(), class == ProofRejected);
        assert!(!review.kernels_disagree());
        assert_eq!(review.is_inconclusive(), basis == Basis::Inconclusive);
        if class == ProofRejected {
            assert!(matches!(
                review.sign(&center.signer, &lease("edge-1"), CANONICAL),
                Err(SignError::NeedsConfirmation)
            ));
        }
    }

    // 3. Mismatched official digest or roots is refused as Infrastructure.
    let bad_digest = "2".repeat(64);
    let review = center
        .scripted_official_only(
            Gate::Open,
            Box::new(move |_, roots| Ok(ReplayAccepted::for_test(&bad_digest, roots))),
        )
        .review(&center.goal(CONTROL));
    assert_eq!(review.refusal().unwrap().basis, Basis::Infrastructure);

    // 4. Statement lock refusal still blocks before official replay is ever called.
    let review = center
        .scripted_official_only(
            Gate::Fails(LockError::Refused("wrong theorem".into())),
            Box::new(|_, _| panic!("official replay must not run when lock fails")),
        )
        .review(&center.goal(CONTROL));
    assert_eq!(review.refusal().unwrap().basis, Basis::Statement);
    assert!(review.certificate_is_invalid());
    assert!(center.alerts.lock().unwrap().is_empty());

    // 5. Real ReplayPool + FakeKernel in official-only mode accepts CONTROL and refuses GAP!
    let toolchain = tempfile::tempdir().unwrap();
    let library = toolchain.path().join("lib").join("lean");
    fs::create_dir_all(&library).unwrap();
    fs::write(library.join("Init.olean"), "Init").unwrap();
    let replay = FakeKernel::new();
    let installation = Installation {
        sieve: PathBuf::new(),
        sieve_sha256: String::new(),
        replay: replay.program.clone(),
        replay_sha256: replay.sha256.clone(),
        toolchain: toolchain.path().into(),
        limits: limits(),
    };
    let official = Arc::new(
        ReplayPool::start(
            installation.replay_config(),
            installation.base(),
            &center.staging,
        )
        .unwrap(),
    );
    let pool_reviewer = official_only_reviewer(&center, &official);
    let ok_review = pool_reviewer.review(&center.goal(CONTROL));
    assert_eq!(center.receipt(&ok_review).outcome, Outcome::Passed);
    let gap_review = pool_reviewer.review(&center.goal(GAP));
    assert!(!gap_review.passed());
    assert_eq!(gap_review.refusal().unwrap().basis, Basis::Kernels);
    assert!(gap_review.needs_confirmation());
}

/// The fake kernels answer the counterexample of D25 like the real ones.
#[test]
fn the_known_gap_of_the_fast_kernel_is_not_signed() {
    let toolchain = tempfile::tempdir().unwrap();
    let library = toolchain.path().join("lib").join("lean");
    fs::create_dir_all(&library).unwrap();
    fs::write(library.join("Init.olean"), "Init").unwrap();
    let (sieve, replay) = (FakeKernel::new(), FakeKernel::new());
    let installation = Installation {
        sieve: sieve.program.clone(),
        sieve_sha256: sieve.sha256.clone(),
        replay: replay.program.clone(),
        replay_sha256: replay.sha256.clone(),
        toolchain: toolchain.path().into(),
        limits: limits(),
    };
    let center = Center::new();
    let (sieve, official) = installation.pools(&center);
    let reviewer = reviewer(&center, &sieve, &official);
    let review = reviewer.review(&center.goal(CONTROL));
    assert_eq!(center.receipt(&review).outcome, Outcome::Passed);
    center.assert_disagreement(&reviewer.review(&center.goal(GAP)), GAP);
}

#[test]
fn parallel_dual_kernel_overlaps_and_never_swallows_disagreements_either_direction() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    // 1. Proofs <= PARALLEL_DUAL_KERNEL_MAX_BYTES MUST execute `sieve` and `official`
    //    concurrently (verified deterministically with a 2-thread `Barrier`: serial execution
    //    would deadlock!).
    let barrier = Arc::new(Barrier::new(2));
    let b_sieve = Arc::clone(&barrier);
    let b_official = Arc::clone(&barrier);
    let center = Center::new();
    let reviewer = center.scripted(
        Gate::Open,
        Box::new(move |proof, roots| {
            b_sieve.wait();
            Ok(KernelAccepted::for_test(proof.sha256(), roots))
        }),
        Box::new(move |proof, roots| {
            b_official.wait();
            Ok(ReplayAccepted::for_test(proof.sha256(), roots))
        }),
    );
    let review = reviewer.review(&center.goal(CONTROL));
    assert!(review.passed(), "{:?}", review.refusal());

    // 2. Both disagreement directions MUST wait for both kernels, record Basis::Disagreement,
    //    fire the alert callback, and save the sample (zero short-circuiting!).
    for (sieve, replay) in [
        (
            sieve_accepts(),
            official_refuses(KernelFailureKind::ProofRejected),
        ),
        (
            sieve_fails(KernelFailureKind::ProofRejected),
            official_accepts(),
        ),
    ] {
        let c = Center::new();
        let rev = c.scripted(Gate::Open, sieve, replay);
        let res = rev.review(&c.goal(GAP));
        c.assert_disagreement(&res, GAP);
    }

    // 3. Oversized proof (> PARALLEL_DUAL_KERNEL_MAX_BYTES) MUST screen serially through `sieve`
    //    first so a non-refuting DoS timeout does NOT consume an official replay slot.
    let official_calls = Arc::new(AtomicUsize::new(0));
    let official_calls_clone = Arc::clone(&official_calls);
    let c_big = Center::new();
    let rev_big = c_big.scripted(
        Gate::Open,
        sieve_fails(KernelFailureKind::Timeout),
        Box::new(move |proof, roots| {
            official_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(ReplayAccepted::for_test(proof.sha256(), roots))
        }),
    );
    let mut oversized = CONTROL.to_vec();
    oversized.resize(PARALLEL_DUAL_KERNEL_MAX_BYTES + 1, 0);
    let big_res = rev_big.review(&c_big.goal(&oversized));
    assert_eq!(big_res.refusal().unwrap().basis, Basis::Inconclusive);
    assert_eq!(
        official_calls.load(Ordering::SeqCst),
        0,
        "oversized proof that timed out in sieve must not invoke official replay"
    );
}
