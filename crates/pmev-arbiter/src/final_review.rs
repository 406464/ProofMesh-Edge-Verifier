//! Central final review: the only place that decides whether a formal job passed.
//!
//! The text guard runs on the authoritative payload. The proof comes from an edge worker, so
//! the statement lock compares it with the frozen statements and names the exact bytes that
//! the kernel(s) then check. A passed review always requires the text guard, center statement
//! compilation + statement lock, and official Lean 4.36.0 kernel replay (`kproof-replay`),
//! plus an optional independent secondary kernel (such as `sieve`) when configured
//! (docs/DECISIONS.md D16 to D18, D46).

mod verified_locks;

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use pmev_contract::kproof_meta::dag::{Constant, ConstantKind, KproofDag, Name};
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use pmev_contract::pm_v1::{
    sanitize_detail, ExecutionLease, FailureClass, LeanPayload, Outcome, Receipt, Request,
    SignedReceipt, DRAFT_CAPABILITY,
};
use serde_json::json;

use crate::guard_v2::{guard, FrozenStatement, FrozenTarget, GuardInput, GuardedSource};
use crate::kernel_pool::{
    KProof, KProofError, KernelAccepted, KernelFailure, KernelFailureKind, KernelPool, StagedProof,
    Staging,
};
use crate::official_replay::{ReplayAccepted, ReplayFailure, ReplayPool};
use crate::receipt_signer::{receipt_worker_id, ReceiptSigner, SignerError};
use crate::statement_lock::LockError;
use verified_locks::{Candidate, VerifiedLocks};

/// Samples are up to 256 MiB each and come from strangers.
const MAX_SAVED_SAMPLES: usize = 32;
/// Proofs up to 4 MiB (100% of observed live XUPT traffic; max observed = 3.60 MiB) run
/// `sieve` and official `kproof-replay` concurrently to cut dual-kernel wall latency.
/// Oversized proofs (> 4 MiB) still screen through `sieve` serially first so an adversarial
/// DoS blob that times out or hits OOM in `sieve` does not consume an official replay slot.
const PARALLEL_DUAL_KERNEL_MAX_BYTES: usize = 4 * 1024 * 1024;

/// What the statement lock hands to the kernels.
#[derive(Debug, Clone)]
struct LockedInput {
    source_sha256: String,
    kernel: KProof,
    roots: Vec<String>,
    foreign_inductives: Arc<[String]>,
}

/// Compiles frozen statements at the center. The result is trusted, so implementations read it
/// from nowhere else: not from an edge worker and not from a cache others can write.
pub trait StatementCompiler: Send + Sync {
    /// Compiles `frozen.source` as `module`, cut off from the network, and exports it as a
    /// `.kproof`. An error says that there is no answer, never that a proof is wrong.
    fn compile(
        &self,
        environment_id: &str,
        module: &str,
        frozen: &FrozenStatement,
    ) -> Result<KProof, String>;
}

/// The locks of D16. Private, so that no caller can replace them by something weaker.
trait StatementGate: Send + Sync {
    fn lock(
        &self,
        payload: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        cache: &VerifiedLocks,
    ) -> Result<Candidate, LockError>;
}

/// Blocks while the center compiles the frozen statements.
struct CompiledStatements(Arc<dyn StatementCompiler>);

impl StatementGate for CompiledStatements {
    fn lock(
        &self,
        payload: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        cache: &VerifiedLocks,
    ) -> Result<Candidate, LockError> {
        // Anti-flood preflight (<0.5 ms) BEFORE invoking CenterCompiler (4–28 s of Lean):
        // reject malformed DAGs, axiom/unsafe/sorryAx injections, and wrong-theorem replays
        // (e.g., 466 B `1 = 1` flood payloads) with zero Lean compiler burn. Every check
        // here is a strict necessary subset of `Frozen::lock()`, guaranteeing 0% false rejects.
        preflight_check_proof(proof.bytes(), &frozen.targets)?;
        let central = self
            .0
            .compile(&payload.request.environment_id, SUBMISSION_MODULE, frozen)
            .map_err(LockError::Unconfirmed)?;
        cache.prepare(payload, frozen, proof, &central)
    }
}

/// Lightweight read-only `.kproof` DAG preflight executed before `StatementCompiler::compile`.
/// Strictly mirrors the target/declaration invariants of `statement_lock::Frozen::lock`
/// without touching any frozen file.
fn preflight_check_proof(edge: &[u8], targets: &[FrozenTarget]) -> Result<(), LockError> {
    if targets.is_empty() {
        return Err(LockError::Unconfirmed("there are no targets".into()));
    }
    let dag = KproofDag::parse(edge).map_err(|e| LockError::Refused(e.to_string()))?;
    for constant in dag.constants() {
        if constant.is_axiom() {
            return Err(LockError::Refused(format!(
                "{} is an axiom",
                dag.display(constant.name)
            )));
        }
        if !constant.is_safe() {
            return Err(LockError::Refused(format!(
                "{} is unsafe or partial",
                dag.display(constant.name)
            )));
        }
    }
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err(LockError::Refused("the file uses sorry".into()));
        }
    }
    let by_name: HashMap<u32, &Constant> = dag
        .constants()
        .iter()
        .map(|constant| (constant.name, constant))
        .collect();
    for target in targets {
        let parts: Vec<Name<'_>> = target
            .constant
            .split('.')
            .map(|part| Name::Str(0, part))
            .collect();
        let goal = dag
            .find_name(&parts)
            .and_then(|id| by_name.get(&id).copied())
            .ok_or_else(|| LockError::Refused(format!("{} is not declared", target.constant)))?;
        if !goal.is_theorem() {
            return Err(LockError::Refused(format!(
                "{} is not a theorem",
                target.constant
            )));
        }
        let expected_id = dag
            .find_name(&[
                Name::Str(0, "_private"),
                Name::Str(0, SUBMISSION_MODULE),
                Name::Num(0, &[0]),
                Name::Str(0, &target.expected_type),
            ])
            .ok_or_else(|| LockError::Refused(format!("{} is missing", target.expected_type)))?;
        let expected = by_name
            .get(&expected_id)
            .copied()
            .filter(|constant| matches!(constant.kind, ConstantKind::Definition { .. }))
            .ok_or_else(|| LockError::Refused(format!("{} is missing", target.expected_type)))?;
        let mut goal_levels = goal.level_params.clone();
        let mut expected_levels = expected.level_params.clone();
        goal_levels.sort_unstable();
        expected_levels.sort_unstable();
        if goal_levels != expected_levels {
            return Err(LockError::Refused(format!(
                "{} has other universe parameters than its statement",
                target.constant
            )));
        }
    }
    Ok(())
}

/// Official Lean kernel plus optional independent secondary kernel, so that the tests can
/// replace them. The results carry private fields, hence nobody outside this crate can make
/// one up.
trait Kernels: Send + Sync {
    /// Whether an independent secondary kernel (`sieve`) is configured.
    fn has_secondary(&self) -> bool;

    /// Optional independent secondary kernel (e.g., `sieve`). `None` means official-only mode (D46).
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>>;

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure>;
}

struct Pools {
    secondary: Option<Arc<KernelPool>>,
    official: Arc<ReplayPool>,
}

impl Kernels for Pools {
    fn has_secondary(&self) -> bool {
        self.secondary.is_some()
    }
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>> {
        let secondary = self.secondary.as_ref()?;
        Some(match secondary.check(proof, roots) {
            Err(failure)
                if failure.kind == KernelFailureKind::MissingDependency
                    && secondary.needs_oneshot(imports) =>
            {
                secondary.check_oneshot(proof, roots, imports)
            }
            other => other,
        })
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        match self.official.replay(proof, roots) {
            Err(ReplayFailure::Refused(failure))
                if failure.kind == KernelFailureKind::MissingDependency
                    && self.official.needs_oneshot(imports) =>
            {
                self.official.replay_oneshot(proof, roots, imports)
            }
            other => other,
        }
    }
}

/// One proof to review. `worker_id` is the edge worker that delivered it.
#[derive(Debug, Clone)]
pub struct ReviewJob {
    pub payload: LeanPayload,
    pub worker_id: String,
    pub kproof_path: PathBuf,
    pub kproof_sha256: String,
}

/// What a refusal rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// The authoritative source itself.
    Guard,
    /// The file of the worker is unusable.
    Evidence,
    /// The file does not prove the frozen statements.
    Statement,
    /// The configured kernel(s) refuse the bytes of the worker.
    Kernels,
    /// One kernel accepts what the other refuses.
    Disagreement,
    /// A kernel took the file and had no verdict: a missing constant, a timeout, too much
    /// memory, a crash. Or both refused it for unrelated reasons.
    Inconclusive,
    /// The review could not be finished.
    Infrastructure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub basis: Basis,
    pub class: FailureClass,
    pub detail: String,
}

impl Refusal {
    fn new(basis: Basis, class: FailureClass, detail: &str) -> Self {
        Self {
            basis,
            class,
            detail: sanitize_detail(detail).unwrap_or_else(|| "no detail".into()),
        }
    }

    fn environment(basis: Basis, detail: &str) -> Self {
        Self::new(basis, FailureClass::Environment, detail)
    }
}

/// The kernels contradict each other: one of them is wrong, so an operator has to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disagreement {
    pub request_id: String,
    pub worker_id: String,
    pub kproof_sha256: String,
    pub sieve: String,
    pub official: String,
    /// Where the bytes were kept, or why they were not.
    pub sample: Result<PathBuf, String>,
}

/// Confirmations over the exact locked bytes (guard + statement lock + official replay,
/// plus the secondary kernel whenever configured). There is no other way to a passed review.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PassedEvidence {
    kernel_sha256: String,
    // The review, signing retry and cached lock share the same audit data.
    foreign_inductives: Arc<[String]>,
}

impl PassedEvidence {
    fn new(
        guarded: &GuardedSource,
        locked: &LockedInput,
        sieve: &KernelAccepted,
        official: &ReplayAccepted,
    ) -> Option<Self> {
        let bytes = locked.kernel.sha256();
        let consistent = !guarded.target_constants.is_empty()
            && covers(&locked.roots, &guarded.target_constants)
            && sieve.sha256() == bytes
            && official.sha256() == bytes
            && sieve.roots() == locked.roots
            && official.roots() == locked.roots;
        consistent.then(|| Self {
            kernel_sha256: bytes.to_owned(),
            foreign_inductives: locked.foreign_inductives.clone(),
        })
    }

    fn new_official_only(
        guarded: &GuardedSource,
        locked: &LockedInput,
        official: &ReplayAccepted,
    ) -> Option<Self> {
        let bytes = locked.kernel.sha256();
        let consistent = !guarded.target_constants.is_empty()
            && covers(&locked.roots, &guarded.target_constants)
            && official.sha256() == bytes
            && official.roots() == locked.roots;
        consistent.then(|| Self {
            kernel_sha256: bytes.to_owned(),
            foreign_inductives: locked.foreign_inductives.clone(),
        })
    }
}

fn covers(roots: &[String], targets: &[String]) -> bool {
    targets.iter().all(|target| roots.contains(target))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Passed(PassedEvidence),
    Refused(Refusal),
}

/// The result of one review, bound to the request it was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    request: Request,
    worker_id: String,
    kproof_sha256: String,
    verdict: Verdict,
    confirmed: bool,
}

#[derive(Debug)]
pub enum SignError {
    /// The lease belongs to another request or worker.
    WrongLease,
    /// The proof of one worker does not settle that the submission is wrong. Have another
    /// worker compile it and combine both reviews with [`Review::confirm`].
    NeedsConfirmation,
    Signer(SignerError),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLease => f.write_str("the lease does not belong to this review"),
            Self::NeedsConfirmation => {
                f.write_str("a rejection needs a second review from another worker")
            }
            Self::Signer(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SignError {}

impl Review {
    fn refused(job: &ReviewJob, refusal: Refusal) -> Self {
        Self {
            request: job.payload.request.clone(),
            worker_id: job.worker_id.clone(),
            kproof_sha256: job.kproof_sha256.clone(),
            verdict: Verdict::Refused(refusal),
            confirmed: false,
        }
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    /// The edge worker whose proof was reviewed.
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }

    /// Digest submitted for this review. A pass also binds it to the reopened
    /// bytes and the statement lock. Guard refusals can precede file access.
    pub fn kproof_sha256(&self) -> &str {
        &self.kproof_sha256
    }

    pub fn passed(&self) -> bool {
        matches!(self.verdict, Verdict::Passed(_))
    }

    pub fn refusal(&self) -> Option<&Refusal> {
        match &self.verdict {
            Verdict::Passed(_) => None,
            Verdict::Refused(refusal) => Some(refusal),
        }
    }

    /// Inductive types that the proof brought along, for the audit log.
    pub fn foreign_inductives(&self) -> &[String] {
        match &self.verdict {
            Verdict::Passed(evidence) => &evidence.foreign_inductives,
            Verdict::Refused(_) => &[],
        }
    }

    /// Whether the `.kproof` itself is certainly bad, so that its member must not get this job
    /// again (D33). False for everything that a slow, small or broken center could cause, and
    /// for proofs on which only one kernel has an opinion.
    pub fn certificate_is_invalid(&self) -> bool {
        self.refusal().is_some_and(|refusal| match refusal.basis {
            Basis::Evidence | Basis::Statement => true,
            Basis::Kernels => refusal.class == FailureClass::ProofRejected,
            Basis::Guard | Basis::Disagreement | Basis::Inconclusive | Basis::Infrastructure => {
                false
            }
        })
    }

    /// Whether one kernel accepted what the other refused. The bytes are kept and an operator
    /// was told; this does not settle who is wrong.
    pub fn kernels_disagree(&self) -> bool {
        self.refusal()
            .is_some_and(|refusal| refusal.basis == Basis::Disagreement)
    }

    /// Whether the kernels looked at the proof and left the question open (D40). Another member
    /// may have a better one. A center that could not ask them at all does not count.
    pub fn is_inconclusive(&self) -> bool {
        self.refusal()
            .is_some_and(|refusal| refusal.basis == Basis::Inconclusive)
    }

    /// Whether the rejection rests on bytes that a dishonest worker could have made up.
    pub fn needs_confirmation(&self) -> bool {
        !self.confirmed
            && self.refusal().is_some_and(|refusal| {
                refusal.class == FailureClass::ProofRejected && refusal.basis != Basis::Guard
            })
    }

    /// Lets a rejection of the same request from another worker confirm this one. False, and
    /// without effect, when `other` is anything else.
    pub fn confirm(&mut self, other: &Review) -> bool {
        if self.needs_confirmation()
            && other.needs_confirmation()
            && self.request == other.request
            && self.worker_id != other.worker_id
        {
            self.confirmed = true;
            return true;
        }
        false
    }

    /// Authorizes signing a kernel-refuted rejection produced by a machine of the center
    /// without requiring a second untrusted worker to fail first (decision D41). Returns
    /// `false` when this review does not need confirmation.
    pub fn confirm_by_center(&mut self) -> bool {
        if self.needs_confirmation() {
            self.confirmed = true;
            return true;
        }
        false
    }

    /// Writes and signs the receipt. An `infra_fault` ends the job, so the caller signs one
    /// only once the attempts are used up.
    pub fn sign(
        &self,
        signer: &ReceiptSigner,
        lease: &ExecutionLease,
        canonical_worker: &str,
    ) -> Result<SignedReceipt, SignError> {
        if lease.request_id != self.request.request_id || lease.worker_id != self.worker_id {
            return Err(SignError::WrongLease);
        }
        if self.needs_confirmation() {
            return Err(SignError::NeedsConfirmation);
        }
        let (outcome, class, trusted, detail) = match &self.verdict {
            Verdict::Passed(_) => (Outcome::Passed, None, true, None),
            Verdict::Refused(refusal) => {
                let rejected = refusal.class == FailureClass::ProofRejected;
                let outcome = if rejected {
                    Outcome::Failed
                } else {
                    Outcome::InfraFault
                };
                let detail = Some(refusal.detail.clone());
                (outcome, Some(refusal.class), rejected, detail)
            }
        };
        let mut lease = lease.clone();
        lease.worker_id =
            receipt_worker_id(&self.request.capability, &lease.worker_id, canonical_worker)
                .to_owned();
        let receipt =
            Receipt::from_request_and_lease(&self.request, &lease, outcome, class, trusted, detail);
        signer.sign(&receipt).map_err(SignError::Signer)
    }
}

pub struct ReviewerConfig {
    /// The only environment these kernels and this base stand for.
    pub environment_id: String,
    /// Existing directory for proofs on which the kernels disagree.
    pub samples: PathBuf,
}

type Alert = Box<dyn Fn(&Disagreement) + Send + Sync>;

pub struct FinalReviewer {
    config: ReviewerConfig,
    gate: Box<dyn StatementGate>,
    kernels: Box<dyn Kernels>,
    verified_locks: VerifiedLocks,
    staging: Arc<Staging>,
    alert: Alert,
    saving: Mutex<()>,
}

impl FinalReviewer {
    /// Dual-kernel constructor (`sieve` + official Lean 4.36.0 `kproof-replay`).
    /// `staging` must be the one that both pools were started with. `alert` is called for
    /// every disagreement between the kernels.
    pub fn new(
        config: ReviewerConfig,
        compiler: Arc<dyn StatementCompiler>,
        sieve: Arc<KernelPool>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        alert: impl Fn(&Disagreement) + Send + Sync + 'static,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, Some(sieve), official, staging, alert)
    }

    /// Official-only constructor (decision D46): requires guard, center statement compilation,
    /// statement lock, and official Lean 4.36.0 `kproof-replay` without a secondary kernel.
    pub fn new_official_only(
        config: ReviewerConfig,
        compiler: Arc<dyn StatementCompiler>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        alert: impl Fn(&Disagreement) + Send + Sync + 'static,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, None, official, staging, alert)
    }

    /// General constructor with an optional independent secondary kernel (decision D46).
    /// Official Lean 4.36.0 `kproof-replay` is always mandatory.
    pub fn with_optional_secondary(
        config: ReviewerConfig,
        compiler: Arc<dyn StatementCompiler>,
        secondary: Option<Arc<KernelPool>>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        alert: impl Fn(&Disagreement) + Send + Sync + 'static,
    ) -> Self {
        let gate = Box::new(CompiledStatements(compiler));
        let kernels = Box::new(Pools {
            secondary,
            official,
        });
        Self::with_kernels(config, gate, kernels, staging, Box::new(alert))
    }

    fn with_kernels(
        config: ReviewerConfig,
        gate: Box<dyn StatementGate>,
        kernels: Box<dyn Kernels>,
        staging: Arc<Staging>,
        alert: Alert,
    ) -> Self {
        Self {
            config,
            gate,
            verified_locks: VerifiedLocks::new(kernels.has_secondary()),
            kernels,
            staging,
            alert,
            saving: Mutex::new(()),
        }
    }

    /// Blocks for as long as the kernels take. Use a [`ReviewService`] from async code.
    pub fn review(&self, job: &ReviewJob) -> Review {
        match self.decide(job) {
            Ok(evidence) => Review {
                request: job.payload.request.clone(),
                worker_id: job.worker_id.clone(),
                kproof_sha256: job.kproof_sha256.clone(),
                verdict: Verdict::Passed(evidence),
                confirmed: false,
            },
            Err(refusal) => Review::refused(job, refusal),
        }
    }

    fn decide(&self, job: &ReviewJob) -> Result<PassedEvidence, Refusal> {
        let infrastructure = |why: &str| Refusal::environment(Basis::Infrastructure, why);
        let payload = &job.payload;
        if let Err(err) = payload.validate() {
            return Err(infrastructure(&format!("invalid payload: {err}")));
        }
        if payload.request.capability == DRAFT_CAPABILITY {
            return Err(infrastructure("draft jobs have no final review"));
        }
        if payload.request.environment_id != self.config.environment_id {
            return Err(infrastructure("the job is for another environment"));
        }
        let guarded = guard(&GuardInput::from_payload(payload))
            .map_err(|err| Refusal::new(Basis::Guard, err.class, &err.detail))?;

        // Without frozen statements no lock could hold (D29).
        let frozen = guarded.frozen_statement().map_err(|err| {
            infrastructure(&format!("the statements cannot be frozen: {}", err.detail))
        })?;

        let proof = KProof::open(&job.kproof_path, &job.kproof_sha256).map_err(|err| {
            let basis = match err {
                KProofError::Malformed(_) => Basis::Evidence,
                // The digest was right when the worker handed the file in.
                KProofError::Io(..) | KProofError::WrongDigest => Basis::Infrastructure,
            };
            Refusal::environment(basis, &err.to_string())
        })?;
        let candidate = self
            .gate
            .lock(payload, frozen, &proof, &self.verified_locks)
            .map_err(|err| match err {
                LockError::Refused(why) => Refusal::environment(Basis::Statement, &why),
                LockError::Unconfirmed(why) => infrastructure(&why),
            })?;
        let locked = &candidate.input;
        if locked.source_sha256 != proof.sha256()
            || !covers(&locked.roots, &guarded.target_constants)
        {
            return Err(infrastructure(
                "the statement lock answered for another proof",
            ));
        }
        drop(proof);
        let staged = self
            .staging
            .stage(&locked.kernel)
            .map_err(|err| infrastructure(&format!("cannot stage the proof: {err}")))?;
        // Even a reused lock goes through fresh staging and every configured kernel.
        let accepted = self.ask_kernels(job, &guarded, locked, &staged)?;
        self.verified_locks.remember(candidate, &accepted);
        Ok(accepted)
    }

    fn ask_kernels(
        &self,
        job: &ReviewJob,
        guarded: &GuardedSource,
        locked: &LockedInput,
        staged: &StagedProof,
    ) -> Result<PassedEvidence, Refusal> {
        let inconclusive = |kernel: &str, failure: &KernelFailure| {
            let class = match failure.class() {
                FailureClass::ProofRejected => FailureClass::Environment,
                class => class,
            };
            let basis = match failure.kind {
                KernelFailureKind::Unavailable => Basis::Infrastructure,
                _ => Basis::Inconclusive,
            };
            Refusal::new(basis, class, &format!("{kernel}: {failure}"))
        };
        let refutes = |kind| {
            matches!(
                kind,
                KernelFailureKind::ProofRejected | KernelFailureKind::NotAllowed
            )
        };
        let (sieve, official) = if self.kernels.has_secondary()
            && locked.kernel.bytes().len() <= PARALLEL_DUAL_KERNEL_MAX_BYTES
        {
            let (sieve, official) = std::thread::scope(|scope| {
                let official_task =
                    scope.spawn(|| self.kernels.replay(staged, &locked.roots, &guarded.imports));
                let sieve = self.kernels.check(staged, &locked.roots, &guarded.imports);
                let official = official_task.join().unwrap_or_else(|_| {
                    Err(ReplayFailure::NotChecked(KernelFailure::new(
                        KernelFailureKind::NotChecked,
                        "official replay worker thread panicked",
                    )))
                });
                (sieve, official)
            });
            (sieve, Some(official))
        } else {
            (
                self.kernels.check(staged, &locked.roots, &guarded.imports),
                None,
            )
        };
        let Some(sieve) = sieve else {
            // Official-only mode (D46): no secondary kernel configured; guard, center statement
            // compilation, statement lock, and official Lean 4.36.0 replay decide.
            let official = official
                .unwrap_or_else(|| self.kernels.replay(staged, &locked.roots, &guarded.imports));
            return match official {
                Ok(second) => PassedEvidence::new_official_only(guarded, locked, &second)
                    .ok_or_else(|| {
                        let why = "the confirmation is about another proof";
                        Refusal::environment(Basis::Infrastructure, why)
                    }),
                Err(ReplayFailure::NotChecked(failure)) => Err(inconclusive("official", &failure)),
                Err(ReplayFailure::Refused(failure)) if refutes(failure.kind) => {
                    let detail = format!("official: {failure}");
                    Err(Refusal::new(
                        Basis::Kernels,
                        FailureClass::ProofRejected,
                        &detail,
                    ))
                }
                Err(ReplayFailure::Refused(failure)) => Err(inconclusive("official", &failure)),
            };
        };
        if let Err(failure) = &sieve {
            if !refutes(failure.kind) {
                return Err(inconclusive("sieve", failure));
            }
        }
        let official = official
            .unwrap_or_else(|| self.kernels.replay(staged, &locked.roots, &guarded.imports));
        match (&sieve, &official) {
            (_, Err(ReplayFailure::NotChecked(failure))) => Err(inconclusive("official", failure)),
            (Ok(first), Ok(second)) => PassedEvidence::new(guarded, locked, first, second)
                .ok_or_else(|| {
                    let why = "the confirmations are about different proofs";
                    Refusal::environment(Basis::Infrastructure, why)
                }),
            (Err(first), Err(ReplayFailure::Refused(second))) => {
                // Two different complaints do not confirm each other (D22).
                let (basis, class) = if first.kind == second.kind {
                    (Basis::Kernels, FailureClass::ProofRejected)
                } else {
                    (Basis::Inconclusive, FailureClass::Environment)
                };
                let detail = format!("sieve: {first}; official: {second}");
                Err(Refusal::new(basis, class, &detail))
            }
            (Ok(_), Err(ReplayFailure::Refused(second))) => {
                Err(self.disagree(job, locked, "accepted", &second.to_string()))
            }
            (Err(first), Ok(_)) => Err(self.disagree(job, locked, &first.to_string(), "accepted")),
        }
    }

    fn disagree(
        &self,
        job: &ReviewJob,
        locked: &LockedInput,
        sieve: &str,
        official: &str,
    ) -> Refusal {
        let mut report = Disagreement {
            request_id: job.payload.request.request_id.clone(),
            worker_id: job.worker_id.clone(),
            kproof_sha256: locked.kernel.sha256().to_owned(),
            sieve: sieve.to_owned(),
            official: official.to_owned(),
            sample: Err(String::new()),
        };
        report.sample = self.save(&locked.kernel, &report);
        (self.alert)(&report);
        let detail = format!("the kernels disagree; sieve: {sieve}; official: {official}");
        Refusal::environment(Basis::Disagreement, &detail)
    }

    fn save(&self, proof: &KProof, report: &Disagreement) -> Result<PathBuf, String> {
        let _turn = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self
            .config
            .samples
            .join(format!("{}.kproof", proof.sha256()));
        if let Ok(meta) = fs::symlink_metadata(&path) {
            return meta
                .is_file()
                .then_some(path)
                .ok_or_else(|| "the sample is not a regular file".into());
        }
        let kept = fs::read_dir(&self.config.samples)
            .map_err(|err| err.to_string())?
            .filter_map(Result::ok)
            .filter(|entry| Path::new(&entry.file_name()).extension() == Some("kproof".as_ref()))
            .count();
        if kept >= MAX_SAVED_SAMPLES {
            return Err("the sample directory is full".into());
        }
        let note = json!({
            "request_id": report.request_id,
            "worker_id": report.worker_id,
            "sieve": report.sieve,
            "official": report.official,
        });
        // Never follow or truncate an existing sample or its metadata. The
        // final name only ever holds the complete file.
        let note_path = path.with_extension("json");
        let partial = path.with_extension("partial");
        create_sample(&partial, proof.bytes()).map_err(|err| err.to_string())?;
        create_sample(&note_path, note.to_string().as_bytes())
            .and_then(|()| {
                fs::rename(&partial, &path).inspect_err(|_| {
                    let _ = fs::remove_file(&note_path);
                })
            })
            .map_err(|err| {
                let _ = fs::remove_file(&partial);
                err.to_string()
            })?;
        Ok(path)
    }
}

fn create_sample(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let result = file.write_all(contents);
    drop(file);
    result.inspect_err(|_| {
        let _ = fs::remove_file(path);
    })
}

/// Runs reviews on its own threads, so that no server thread waits for a kernel (D5).
///
/// A proof may bring the process down. Count the attempt in the store before [`Self::submit`],
/// or a restart runs into the same proof for ever (D33).
///
/// Jobs that are still queued when the service is dropped are not reported. They remain
/// pending in the store, which hands them out again after a restart.
pub struct ReviewService {
    queue: Option<SyncSender<ReviewJob>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl ReviewService {
    /// `done` is called once per finished job on a review thread.
    pub fn start(
        reviewer: Arc<FinalReviewer>,
        threads: usize,
        capacity: usize,
        done: impl Fn(ReviewJob, Review) + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        let (queue, jobs) = sync_channel(capacity);
        let mut service = Self {
            queue: Some(queue),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        };
        let jobs = Arc::new(Mutex::new(jobs));
        let done = Arc::new(done);
        for index in 0..threads.max(1) {
            let (reviewer, jobs, done) = (reviewer.clone(), jobs.clone(), done.clone());
            let stop = service.stop.clone();
            let thread = std::thread::Builder::new()
                .name(format!("final-review-{index}"))
                .spawn(move || work(&reviewer, &jobs, &stop, &*done))?;
            service.threads.push(thread);
        }
        Ok(service)
    }

    /// Never blocks. Gives the job back when the queue is full.
    pub fn submit(&self, job: ReviewJob) -> Result<(), Box<ReviewJob>> {
        let Some(queue) = &self.queue else {
            return Err(Box::new(job));
        };
        queue.try_send(job).map_err(|err| match err {
            TrySendError::Full(job) | TrySendError::Disconnected(job) => Box::new(job),
        })
    }
}

impl Drop for ReviewService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.queue = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

fn work(
    reviewer: &FinalReviewer,
    jobs: &Mutex<Receiver<ReviewJob>>,
    stop: &AtomicBool,
    done: &(dyn Fn(ReviewJob, Review) + Send + Sync),
) {
    loop {
        let next = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(job) = next else { return };
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // A panic must cost one job, not the thread. No state is shared between reviews
        // except the pools, which guard their own.
        let review =
            catch_unwind(AssertUnwindSafe(|| reviewer.review(&job))).unwrap_or_else(|_| {
                // The proof may be what sets it off, so the next attempt needs another one.
                let refusal = Refusal::environment(Basis::Inconclusive, "the review panicked");
                Review::refused(&job, refusal)
            });
        let _ = catch_unwind(AssertUnwindSafe(|| done(job, review)));
    }
}

#[cfg(test)]
mod tests;
