//! Jobs, leases, worker reports and final verdicts.
//!
//! ```text
//! queued -> leased -> verifying_central -> completed
//!    ^         |  \-> awaiting_quorum -> leased -> ...
//!    \---------/             exhausted (last lease expired)
//! ```
//!
//! - A claim alone costs nothing. `start` raises `authoritative_attempts` to the
//!   attempt number of the lease; escalation, an unconfirmed failure report and a
//!   quarantine give it back. So a receipt for the current lease always carries the
//!   attempt number the host sees.
//! - A lease is over when `expires_at_ms <= now_ms`, whether or not `reap_expired`
//!   has run. All worker calls check this themselves.
//! - A formal job is completed only with a signed receipt, and only from
//!   `verifying_central`. The center holds the lease in that state: its deadline
//!   detects a lost arbitration, so `complete` and `extend_verification` still work
//!   until the lease is actually reaped.
//! - Leases are fenced by ID, epoch, attempt and worker. Epochs and lease numbers
//!   never depend on the clock.
use crate::{
    canary_repo::end_canary,
    convert::{after, check, enum_text, int, parse_enum, small, uint},
    db::{Durability, Store, WriterCtx},
    error::{Result, StoreError},
    payload::{relative_path, sha256_hex, MAX_PAYLOAD_BYTES},
    quorum_repo::{self, VoteEvidence},
};
use pmev_contract::{
    edge_v2::{LeaseRef, SubmitDisposition},
    pm_v1::{
        format_lease_id, is_valid_identifier, is_valid_lease_id, is_valid_sha256_hex,
        is_valid_worker_id, DraftResult, EnqueueAck, EnqueueStatus, ExecutionLease, FailureClass,
        InternalJobState, JobState, LeanPayload, Outcome, Receipt, Request, SignedReceipt,
        StatusView, DEFAULT_MAX_ATTEMPTS, DRAFT_CAPABILITY, MAX_ATTEMPTS_LIMIT, MAX_DETAIL_LEN,
    },
    tier::MemoryTier,
};
use rusqlite::{named_params, params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Version of the canonical payload encoding: `serde_json::to_vec` of
/// [`LeanPayload`]. Raise it whenever the encoding of an existing payload changes;
/// a test pins the digest of a sample. Stored payloads of another version are
/// compared field by field instead of by digest.
pub const PAYLOAD_FORMAT: u32 = 1;

const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
const MAX_RECEIPT_BYTES: usize = 64 * 1024;
const MAX_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_CAPABILITIES: usize = 16;
const NEVER: i64 = i64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMode {
    DraftRaw,
    KproofCentral,
    QuorumDas,
}

/// Scheduling facts fixed at enqueue time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSchedule {
    /// Digest of the import closure.
    pub required_closure_id: String,
    /// Byte-weighted anchors for affinity routing.
    pub minhash: [u64; 3],
    pub min_memory_tier: MemoryTier,
    pub est_peak_ram_mb: u32,
    pub timeout_secs: u32,
    /// Higher goes first. Use it for glue jobs the host waits on.
    pub priority: u8,
    /// Whether the job may move to larger tiers or to a quorum. False for glue.
    pub escalation_allowed: bool,
    /// Once this has passed, a fault or an escalation ends the job.
    pub deadline_ms: Option<u64>,
    pub max_attempts: u32,
    /// Set only through [`Store::insert_canary`].
    pub canary_kind: Option<String>,
}

impl Default for JobSchedule {
    fn default() -> Self {
        Self {
            required_closure_id: "none".into(),
            minhash: [0; 3],
            min_memory_tier: MemoryTier::T1_16G,
            est_peak_ram_mb: 4_096,
            timeout_secs: 180,
            priority: 0,
            escalation_allowed: true,
            deadline_ms: None,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            canary_kind: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewJob {
    pub lane_id: String,
    pub payload: LeanPayload,
    /// The `request` object as received, returned unchanged by `job_status`. `None`
    /// stores its canonical encoding.
    pub request_envelope: Option<String>,
    pub schedule: JobSchedule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStatus {
    pub request_envelope: String,
    /// Internal states are already mapped to what the host understands.
    pub view: StatusView,
}

/// Internal view of a job for the center.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    pub lane_id: String,
    pub request: Request,
    pub payload_sha256: String,
    pub submitter_member_id: Option<String>,
    pub allow_sorry: bool,
    pub schedule: JobSchedule,
    pub mode: VerificationMode,
    pub quorum_required: u32,
    pub state: InternalJobState,
    pub attempts: u32,
    pub oom_escalations: u32,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFilter {
    pub lane_id: String,
    /// A registered worker. Member, tier and trust come from its record.
    pub worker_id: String,
    pub capabilities: Vec<String>,
    pub ip_prefix_16: String,
    /// Time to `start` or `renew`. Keep it short.
    pub start_ttl_ms: u64,
    /// From the configuration of the center, never from the worker.
    pub trusted: bool,
    /// Memory limit the lease gives to the sandbox. Kept with the lease.
    pub memory_cap_mb: u32,
    /// Claim exactly this job, if it is eligible. The only way to claim a canary.
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobLease {
    pub lease_id: String,
    pub request_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
}

impl JobLease {
    /// With the real request ID, as all store calls expect it. Workers know the job
    /// only by its handle; the edge translates.
    pub fn lease_ref(&self) -> LeaseRef {
        LeaseRef {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
        }
    }

    /// For building receipts. The times are milliseconds.
    pub fn execution_lease(&self) -> ExecutionLease {
        ExecutionLease {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            worker_id: self.worker_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
            acquired_at: self.acquired_at_ms,
            expires_at: self.expires_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedJob {
    pub lease: JobLease,
    /// `job.submitter_member_id == None` means self-verification could not be ruled
    /// out, not that it was.
    pub job: JobRecord,
}

/// A job the given worker could claim now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobCandidate {
    pub request_id: String,
    pub required_closure_id: String,
    pub minhash: [u64; 3],
    pub min_memory_tier: MemoryTier,
    pub est_peak_ram_mb: u32,
    pub priority: u8,
    pub created_at_ms: u64,
    job_id: i64,
    state: InternalJobState,
    attempts: u32,
    last_epoch: i64,
}

/// What a worker reports for a started lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerReport {
    /// The source does not compile. A formal job needs `confirmations` different
    /// members to say so.
    Failed {
        detail: String,
        confirmations: u32,
    },
    /// Out of memory or another resource. The scheduler has decided what follows.
    OomExceededTier {
        detail: String,
        next: ResourceDecision,
        /// Keep untrusted nodes of this member away from the job from now on.
        exclude_member: bool,
        /// State of the scheduler for this job, returned by [`Store::escalation`].
        state: String,
    },
    InfraFault {
        failure_class: FailureClass,
        detail: Option<String>,
    },
    DraftPassed {
        detail: Option<String>,
    },
    /// The certificate was received and staged for the central kernel.
    KproofUploaded {
        sha256: String,
        size_bytes: u64,
    },
    QuorumReceipt {
        evidence: VoteEvidence,
        /// Equal votes needed to pass.
        required: u32,
        /// Give up on agreement after this many votes.
        max_votes: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceDecision {
    /// Run again under the same attempt number. Neither value may be relaxed, and the
    /// tier can rise to at most one above that of the reporting worker.
    Retry {
        min_tier: MemoryTier,
        trusted_only: bool,
    },
    /// The job ends as `infra_fault/resource_limit`.
    Finish,
}

/// What must survive a restart to go on escalating a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobEscalation {
    pub min_tier: MemoryTier,
    pub escalations: u32,
    pub escalation_allowed: bool,
    pub trusted_only: bool,
    pub excluded_members: Vec<String>,
    /// As last submitted; `None` before the first resource report.
    pub state: Option<String>,
}

/// Position in the list of waiting jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitingCursor {
    priority: u8,
    created_at_ms: i64,
    job_id: i64,
}

/// A job without a lease, with everything that limits who may run it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingJob {
    /// Pass to [`Store::waiting_jobs`] to continue after this job.
    pub cursor: WaitingCursor,
    pub request_id: String,
    pub capability: String,
    pub environment_id: String,
    pub required_closure_id: String,
    pub minhash: [u64; 3],
    pub est_peak_ram_mb: u32,
    pub priority: u8,
    pub created_at_ms: u64,
    pub deadline_ms: Option<u64>,
    pub min_tier: MemoryTier,
    pub oom_escalations: u32,
    pub escalation_allowed: bool,
    pub trusted_only: bool,
    pub submitter_member_id: Option<String>,
    /// Does not apply to trusted nodes.
    pub excluded_members: Vec<String>,
    /// Reported a failure or voted already. Applies to trusted nodes too.
    pub spent_members: Vec<String>,
    /// Networks that voted already. Applies to trusted nodes too.
    pub spent_networks: Vec<String>,
    /// These workers may not have the job back yet.
    pub backing_off: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub lease: LeaseRef,
    pub worker_id: String,
    /// SHA-256 of the report as received. The same digest gets the same answer again.
    pub digest: String,
    pub report: WorkerReport,
    /// How long the center may take before the job is considered lost.
    pub settle_ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubmitOutcome {
    /// A draft is finished.
    DraftCompleted,
    Requeued {
        remaining_attempts: u32,
    },
    /// Queued again after a resource report, for `tier` or above. It may be unchanged.
    Escalated {
        tier: MemoryTier,
    },
    /// First failure report of a formal job; another member runs it again.
    AwaitingConfirmation,
    /// Check the staged certificate, then call `complete`.
    VerifyingCentral,
    AwaitingQuorum {
        votes: u32,
    },
    /// Enough equal votes. Audit if needed, then call `complete`.
    QuorumReached,
    /// Too many votes without agreement. Settle with an `infra_fault` receipt.
    QuorumSplit,
    /// The verdict stands. Sign a receipt with it and call `complete`.
    NeedsReceipt {
        outcome: Outcome,
        failure_class: FailureClass,
    },
}

impl SubmitOutcome {
    /// Answer for the worker.
    pub fn disposition(&self) -> SubmitDisposition {
        match self {
            Self::DraftCompleted | Self::NeedsReceipt { .. } | Self::AwaitingConfirmation => {
                SubmitDisposition::Accepted
            }
            Self::Requeued { .. } => SubmitDisposition::Requeued,
            Self::Escalated { .. } => SubmitDisposition::Escalated,
            Self::VerifyingCentral => SubmitDisposition::VerifyingCentral,
            Self::AwaitingQuorum { .. } | Self::QuorumReached | Self::QuorumSplit => {
                SubmitDisposition::AwaitingQuorum
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitReply {
    pub outcome: SubmitOutcome,
    /// The report had been accepted before; do not act on `outcome` again.
    pub replayed: bool,
}

/// Final verdict from the center on a formal job. Canaries take `settle_canary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The payload must be the canonical encoding of a valid receipt
    /// for this lease. The store cannot check the MAC.
    Signed(SignedReceipt),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStatus {
    Completed,
    /// The same verdict was already recorded.
    Replayed,
}

/// A job the center has to settle, listed for recovery after a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingVerification {
    pub lane_id: String,
    pub lease: JobLease,
    pub canary: bool,
    pub reported_outcome: Outcome,
    pub reported_failure_class: Option<FailureClass>,
    pub reported_detail: Option<String>,
    pub kproof_sha256: Option<String>,
    pub mode: VerificationMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapSummary {
    /// `(lane_id, request_id)` pairs.
    pub requeued: Vec<(String, String)>,
    pub exhausted: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Claimed,
    Started,
    Submitted,
    Expired,
    Declined,
    OomEscalated,
    Faulted,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub lease: JobLease,
    pub member_id: String,
    pub state: LeaseState,
    pub active: bool,
    pub reported_outcome: Option<Outcome>,
    pub reported_failure_class: Option<FailureClass>,
    pub reported_detail: Option<String>,
    pub kproof_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseLookup {
    pub lane_id: String,
    pub lease: JobLease,
    pub canary: bool,
    pub worker_tier: MemoryTier,
    pub memory_cap_mb: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueCounts {
    pub queued: u64,
    pub leased: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaneStats {
    pub formal: QueueCounts,
    pub draft: QueueCounts,
    /// Running leases per worker, formal and draft together.
    pub active_by_worker: BTreeMap<String, u64>,
}

// ------------------------------------------------------------------ helpers

const MAX_ESCALATION_STATE_BYTES: usize = 16 * 1_024;

fn check_ttl(ttl_ms: u64) -> Result<()> {
    check((1..=MAX_TTL_MS).contains(&ttl_ms), "ttl out of range")
}

fn check_detail(detail: Option<&str>) -> Result<()> {
    check(
        detail.is_none_or(|d| d.len() <= MAX_DETAIL_LEN),
        "detail too long",
    )
}

/// `LeaseRef::validate` does not fit here: it wants the opaque handle given to workers,
/// while the store works with the real request ID.
fn check_lease(lease: &LeaseRef, worker_id: &str) -> Result<()> {
    check(
        is_valid_lease_id(&lease.lease_id)
            && is_valid_identifier(&lease.request_id)
            && lease.epoch >= 1
            && lease.attempt >= 1,
        "invalid lease",
    )?;
    check(is_valid_worker_id(worker_id), "invalid worker_id")
}

fn is_infra(class: FailureClass) -> bool {
    class != FailureClass::ProofRejected
}

/// A lease joined with its job.
pub(crate) struct Held {
    job_id: i64,
    lane_id: String,
    envelope: String,
    payload_sha256: String,
    state: InternalJobState,
    mode: VerificationMode,
    canary: bool,
    attempts: u32,
    max_attempts: u32,
    min_tier: MemoryTier,
    escalation_allowed: bool,
    trusted_only: bool,
    deadline_ms: Option<i64>,
    pub lease: LeaseRef,
    pub worker_id: String,
    member_id: String,
    ip_prefix_16: String,
    worker_tier: MemoryTier,
    charged: bool,
    lease_state: LeaseState,
    pub reported_outcome: Option<Outcome>,
    submission: Option<(String, String)>,
    acquired_at_ms: i64,
    started_at_ms: Option<i64>,
    timeout_secs: u32,
    expires_at_ms: i64,
    released: bool,
}

fn tier(value: i64) -> Result<MemoryTier> {
    u8::try_from(value)
        .ok()
        .and_then(|v| MemoryTier::try_from(v).ok())
        .ok_or_else(|| StoreError::Corrupt("invalid memory tier".into()))
}

fn optional_enum<T: serde::de::DeserializeOwned>(text: Option<String>) -> Result<Option<T>> {
    text.map(parse_enum).transpose()
}

impl Held {
    pub fn load(conn: &Connection, lease_id: &str) -> Result<Option<Self>> {
        let mut stmt = conn.prepare_cached(
            "SELECT j.job_id, j.lane_id, j.request_id, j.request_envelope,
                    j.payload_sha256, j.state, j.verification_mode, j.canary_kind IS NOT NULL,
                    j.authoritative_attempts, j.max_attempts, j.min_memory_tier,
                    j.escalation_allowed, j.deadline_ms,
                    l.epoch, l.attempt_no, l.worker_id, l.member_id, l.ip_prefix_16, l.worker_tier,
                    l.charged, l.lease_state, l.reported_outcome, l.submission_sha256,
                    l.submission_reply, l.acquired_at_ms, l.expires_at_ms,
                    l.released_at_ms IS NOT NULL, l.started_at_ms, j.timeout_secs, j.trusted_only
             FROM job_leases l JOIN jobs j USING (job_id) WHERE l.lease_id = ?1",
        )?;
        let mut rows = stmt.query([lease_id])?;
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        let submission = r.get::<_, Option<String>>(22)?.zip(r.get(23)?);
        Ok(Some(Self {
            job_id: r.get(0)?,
            lane_id: r.get(1)?,
            envelope: r.get(3)?,
            payload_sha256: r.get(4)?,
            state: parse_enum(r.get(5)?)?,
            mode: parse_enum(r.get(6)?)?,
            canary: r.get(7)?,
            attempts: small(r.get(8)?),
            max_attempts: small(r.get(9)?),
            min_tier: tier(r.get(10)?)?,
            escalation_allowed: r.get(11)?,
            deadline_ms: r.get(12)?,
            lease: LeaseRef {
                lease_id: lease_id.to_owned(),
                request_id: r.get(2)?,
                epoch: uint(r.get(13)?),
                attempt: small(r.get(14)?),
            },
            worker_id: r.get(15)?,
            member_id: r.get(16)?,
            ip_prefix_16: r.get(17)?,
            worker_tier: tier(r.get(18)?)?,
            charged: r.get(19)?,
            lease_state: parse_enum(r.get(20)?)?,
            reported_outcome: optional_enum(r.get(21)?)?,
            submission,
            acquired_at_ms: r.get(24)?,
            expires_at_ms: r.get(25)?,
            released: r.get(26)?,
            started_at_ms: r.get(27)?,
            timeout_secs: small(r.get(28)?),
            trusted_only: r.get(29)?,
        }))
    }

    /// Load the lease named by a worker or the arbiter. Every field must match.
    fn fenced(conn: &Connection, lease: &LeaseRef, worker_id: &str) -> Result<Self> {
        let held =
            Self::load(conn, &lease.lease_id)?.ok_or(StoreError::StaleLease("unknown lease"))?;
        if held.lease != *lease || held.worker_id != worker_id {
            return Err(StoreError::StaleLease("lease does not match"));
        }
        Ok(held)
    }

    fn live(&self, now: i64) -> Result<()> {
        if self.released {
            return Err(StoreError::StaleLease("lease is over"));
        }
        if self.expires_at_ms <= now {
            return Err(StoreError::StaleLease("lease has expired"));
        }
        Ok(())
    }

    /// Live and still in the hands of the worker.
    fn running(&self, now: i64) -> Result<()> {
        self.live(now)?;
        match self.lease_state {
            LeaseState::Claimed | LeaseState::Started => Ok(()),
            _ => Err(StoreError::StaleLease("result already submitted")),
        }
    }

    /// Latest possible expiry of a run that began at `started_at`.
    fn run_cap(&self, started_at: i64, ctx: &WriterCtx) -> Result<i64> {
        let run_ms = u64::from(self.timeout_secs) * 1_000;
        after(uint(started_at), run_ms.saturating_add(ctx.run_grace_ms))
    }

    fn is_draft(&self) -> bool {
        self.mode == VerificationMode::DraftRaw
    }

    fn past_deadline(&self, now: i64) -> bool {
        self.deadline_ms.is_some_and(|deadline| deadline <= now)
    }

    fn key(&self) -> (String, String) {
        (self.lane_id.clone(), self.lease.request_id.clone())
    }
}

/// What happens to the attempt this lease used.
#[derive(Clone, Copy)]
enum Charge {
    /// It never started, or its count stays as it is.
    Keep,
    GiveBack,
    /// It counts, including a quorum run that `start` did not charge.
    Count,
}

#[derive(Default)]
pub(crate) struct Reported<'a> {
    outcome: Option<Outcome>,
    failure_class: Option<FailureClass>,
    detail: Option<&'a str>,
}

pub(crate) fn release_lease(
    conn: &Connection,
    held: &Held,
    state: LeaseState,
    retry_at: i64,
    reported: &Reported<'_>,
    now: i64,
) -> Result<()> {
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = ?2, released_at_ms = ?3, retry_at_ms = ?4,
                reported_outcome = ?5, reported_failure_class = ?6, reported_detail = ?7
         WHERE lease_id = ?1",
    )?
    .execute(params![
        held.lease.lease_id,
        enum_text(&state)?,
        now,
        retry_at,
        reported.outcome.as_ref().map(enum_text).transpose()?,
        reported.failure_class.as_ref().map(enum_text).transpose()?,
        reported.detail,
    ])?;
    Ok(())
}

/// Put the job back into the queue it came from. The lease is released already.
fn requeue(
    conn: &Connection,
    held: &Held,
    charge: Charge,
    min_tier: MemoryTier,
    now: i64,
) -> Result<u32> {
    let charged = u32::from(held.charged);
    let attempts = match charge {
        Charge::Keep => held.attempts,
        Charge::GiveBack => held.attempts.saturating_sub(charged),
        Charge::Count => held.attempts.saturating_add(1 - charged),
    };
    let state = if held.mode == VerificationMode::QuorumDas {
        InternalJobState::AwaitingQuorum
    } else {
        InternalJobState::Queued
    };
    let escalated = min_tier > held.min_tier;
    conn.prepare_cached(
        "UPDATE jobs SET state = ?2, authoritative_attempts = ?3, min_memory_tier = ?4,
                infra_oom_escalations = infra_oom_escalations + ?5, updated_at_ms = ?6
         WHERE job_id = ?1",
    )?
    .execute(params![
        held.job_id,
        enum_text(&state)?,
        attempts,
        min_tier.as_u8(),
        escalated,
        now
    ])?;
    Ok(held.max_attempts.saturating_sub(attempts))
}

pub(crate) fn settle(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    state: InternalJobState,
    verdict: &DraftResult,
    signed: Option<&SignedReceipt>,
    now: i64,
) -> Result<()> {
    let winner = state == InternalJobState::Completed;
    conn.prepare_cached(
        "UPDATE jobs SET state = :state, outcome = :outcome, failure_class = :class,
                trusted = :trusted, detail = :detail, winner_worker_id = :worker,
                winner_lease_id = :lease, winner_epoch = :epoch, signed_payload = :payload,
                signed_mac = :mac, signed_kid = :kid, updated_at_ms = :now
         WHERE job_id = :job",
    )?
    .execute(named_params! {
        ":job": held.job_id,
        ":state": enum_text(&state)?,
        ":outcome": enum_text(&verdict.outcome)?,
        ":class": verdict.failure_class.as_ref().map(enum_text).transpose()?,
        ":trusted": signed.is_some() && matches!(verdict.outcome, Outcome::Passed | Outcome::Failed),
        ":detail": verdict.detail,
        ":worker": winner.then_some(&verdict.worker_id),
        ":lease": winner.then_some(&held.lease.lease_id),
        ":epoch": winner.then_some(int(held.lease.epoch)?),
        ":payload": signed.map(|s| &s.payload),
        ":mac": signed.map(|s| &s.mac),
        ":kid": signed.and_then(|s| s.kid.as_ref()),
        ":now": now,
    })?;
    if !held.canary {
        ctx.unsettled = ctx.unsettled.saturating_sub(1);
    }
    Ok(())
}

/// Keep the lease, now held by the center, until `complete`. The report of a canary
/// must not get lost, so it has no deadline.
fn hand_to_center(
    conn: &Connection,
    held: &Held,
    reported: &Reported<'_>,
    kproof: Option<(&str, i64)>,
    expires_at: i64,
    now: i64,
) -> Result<()> {
    let expires_at = if held.canary { NEVER } else { expires_at };
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = 'submitted', expires_at_ms = ?2, reported_outcome = ?3,
                reported_failure_class = ?4, reported_detail = ?5, kproof_sha256 = ?6,
                kproof_size_bytes = ?7
         WHERE lease_id = ?1",
    )?
    .execute(params![
        held.lease.lease_id,
        expires_at,
        reported.outcome.as_ref().map(enum_text).transpose()?,
        reported.failure_class.as_ref().map(enum_text).transpose()?,
        reported.detail,
        kproof.map(|k| k.0),
        kproof.map(|k| k.1),
    ])?;
    conn.prepare_cached(
        "UPDATE jobs SET state = 'verifying_central', updated_at_ms = ?2 WHERE job_id = ?1",
    )?
    .execute(params![held.job_id, now])?;
    Ok(())
}

/// Mark a lease as started and charge its attempt. Quorum runs reuse the attempt
/// number of the first vote and are charged only when they fault.
fn charge_start(conn: &Connection, held: &mut Held, expires_at: i64, now: i64) -> Result<()> {
    let charged = held.mode != VerificationMode::QuorumDas;
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = 'started', charged = ?2, expires_at_ms = ?3,
                started_at_ms = ?4
         WHERE lease_id = ?1",
    )?
    .execute(params![held.lease.lease_id, charged, expires_at, now])?;
    if charged {
        conn.prepare_cached(
            "UPDATE jobs SET authoritative_attempts = ?2, updated_at_ms = ?3 WHERE job_id = ?1",
        )?
        .execute(params![held.job_id, held.lease.attempt, now])?;
        held.attempts = held.lease.attempt;
    }
    held.charged = charged;
    held.lease_state = LeaseState::Started;
    held.expires_at_ms = expires_at;
    Ok(())
}

/// End the job with this verdict: drafts settle here, formal jobs wait for a
/// signed receipt, and canaries with a result wait for their judgement.
fn conclude(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    reported: &Reported<'_>,
    settle_at: i64,
    now: i64,
) -> Result<SubmitOutcome> {
    let outcome = reported.outcome.unwrap_or(Outcome::InfraFault);
    if held.canary && outcome != Outcome::InfraFault {
        hand_to_center(conn, held, reported, None, NEVER, now)?;
        return Ok(SubmitOutcome::DraftCompleted);
    }
    if held.is_draft() || held.canary {
        release_lease(conn, held, LeaseState::Submitted, 0, reported, now)?;
        let verdict = DraftResult {
            outcome,
            failure_class: reported.failure_class,
            detail: reported.detail.map(str::to_owned),
            worker_id: held.worker_id.clone(),
        };
        settle(
            conn,
            ctx,
            held,
            InternalJobState::Completed,
            &verdict,
            None,
            now,
        )?;
        return Ok(SubmitOutcome::DraftCompleted);
    }
    hand_to_center(conn, held, reported, None, settle_at, now)?;
    Ok(SubmitOutcome::NeedsReceipt {
        outcome,
        failure_class: reported.failure_class.unwrap_or(FailureClass::Environment),
    })
}

const JOB_COLUMNS: &str = "j.lane_id, j.request_envelope, j.payload_sha256, j.submitter_member_id,
    j.allow_sorry, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
    j.min_memory_tier, j.est_peak_ram_mb, j.timeout_secs, j.priority, j.escalation_allowed,
    j.deadline_ms, j.max_attempts, j.canary_kind, j.verification_mode, j.quorum_required, j.state,
    j.authoritative_attempts, j.infra_oom_escalations, j.created_at_ms, j.updated_at_ms";

fn parse_envelope(text: &str) -> Result<Request> {
    serde_json::from_str(text).map_err(|_| StoreError::Corrupt("stored request is invalid".into()))
}

fn job_record(r: &Row<'_>) -> Result<JobRecord> {
    let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
    Ok(JobRecord {
        lane_id: r.get(0)?,
        request: parse_envelope(&r.get::<_, String>(1)?)?,
        payload_sha256: r.get(2)?,
        submitter_member_id: r.get(3)?,
        allow_sorry: r.get(4)?,
        schedule: JobSchedule {
            required_closure_id: r.get(5)?,
            minhash: [hash(6)?, hash(7)?, hash(8)?],
            min_memory_tier: tier(r.get(9)?)?,
            est_peak_ram_mb: small(r.get(10)?),
            timeout_secs: small(r.get(11)?),
            priority: r.get(12)?,
            escalation_allowed: r.get(13)?,
            deadline_ms: r.get::<_, Option<i64>>(14)?.map(uint),
            max_attempts: small(r.get(15)?),
            canary_kind: r.get(16)?,
        },
        mode: parse_enum(r.get(17)?)?,
        quorum_required: small(r.get(18)?),
        state: parse_enum(r.get(19)?)?,
        attempts: small(r.get(20)?),
        oom_escalations: small(r.get(21)?),
        created_at_ms: uint(r.get(22)?),
        updated_at_ms: uint(r.get(23)?),
    })
}

/// Lease columns in the order `lease_from_row` expects.
const LEASE_COLUMNS: &str =
    "l.lease_id, j.request_id, l.worker_id, l.epoch, l.attempt_no, l.acquired_at_ms, l.expires_at_ms";

fn lease_from_row(r: &Row<'_>) -> Result<JobLease> {
    Ok(JobLease {
        lease_id: r.get(0)?,
        request_id: r.get(1)?,
        worker_id: r.get(2)?,
        epoch: uint(r.get(3)?),
        attempt: small(r.get(4)?),
        acquired_at_ms: uint(r.get(5)?),
        expires_at_ms: uint(r.get(6)?),
    })
}

// ------------------------------------------------------------------ enqueue

pub(crate) struct PreparedJob {
    pub lane_id: String,
    pub request: Request,
    envelope: String,
    payload: LeanPayload,
    pub sha256: String,
    schedule: JobSchedule,
}

enum Existing {
    Absent,
    Same {
        job_id: i64,
    },
    Conflict,
    /// Written under another encoding; compare the stored payload itself.
    OtherFormat {
        job_id: i64,
        sha256: String,
    },
}

fn find_existing(conn: &Connection, job: &PreparedJob) -> Result<Existing> {
    let row = conn
        .prepare_cached(
            "SELECT job_id, payload_format, payload_sha256 FROM jobs
             WHERE lane_id = ?1 AND request_id = ?2",
        )?
        .query_row([&job.lane_id, &job.request.request_id], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
        })
        .optional()?;
    Ok(match row {
        None => Existing::Absent,
        Some((job_id, _, sha256)) if sha256 == job.sha256 => Existing::Same { job_id },
        Some((_, format, _)) if format == i64::from(PAYLOAD_FORMAT) => Existing::Conflict,
        Some((job_id, _, sha256)) => Existing::OtherFormat { job_id, sha256 },
    })
}

pub(crate) fn insert_job(
    conn: &Connection,
    ctx: &mut WriterCtx,
    job: &PreparedJob,
    now: i64,
) -> Result<i64> {
    let canary = job.schedule.canary_kind.is_some();
    if !canary {
        if ctx.unsettled >= ctx.max_unsettled {
            return Err(StoreError::CapacityExceeded);
        }
        ctx.unsettled += 1;
    }
    let r = &job.request;
    let s = &job.schedule;
    let mode = if r.capability == DRAFT_CAPABILITY {
        VerificationMode::DraftRaw
    } else {
        VerificationMode::KproofCentral
    };
    conn.prepare_cached(
        "INSERT INTO jobs (lane_id, request_id, schema_version, project_id, bench_id,
            manifest_version, work_id, work_version, delivery_id, capability, environment_id,
            content_sha256, request_envelope, payload_format, payload_sha256, payload_path,
            submitter_member_id, allow_sorry, canary_kind, required_closure_id, minhash_a1,
            minhash_a2, minhash_a3, priority, min_memory_tier, est_peak_ram_mb, timeout_secs,
            verification_mode, escalation_allowed, deadline_ms, max_attempts, created_at_ms,
            updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?32)",
    )?
    .execute(params![
        job.lane_id,
        r.request_id,
        r.schema_version,
        r.project_id,
        r.bench_id,
        r.manifest_version,
        r.work_id,
        r.work_version as i64,
        r.delivery_id,
        r.capability,
        r.environment_id,
        r.content_sha256,
        job.envelope,
        PAYLOAD_FORMAT,
        job.sha256,
        relative_path(&job.sha256),
        job.payload.submitter_member_id,
        job.payload.allow_sorry,
        s.canary_kind,
        s.required_closure_id,
        s.minhash[0] as i64,
        s.minhash[1] as i64,
        s.minhash[2] as i64,
        s.priority,
        s.min_memory_tier.as_u8(),
        s.est_peak_ram_mb,
        s.timeout_secs,
        enum_text(&mode)?,
        s.escalation_allowed,
        s.deadline_ms.map(int).transpose()?,
        s.max_attempts,
        now,
    ])?;
    Ok(conn.last_insert_rowid())
}

fn encode_payload(payload: &LeanPayload) -> Result<Vec<u8>> {
    serde_json::to_vec(payload).map_err(|_| StoreError::Invalid("payload is not serializable"))
}

/// Validate a job and encode its payload.
pub(crate) fn prepare_job(new: NewJob) -> Result<(PreparedJob, Vec<u8>)> {
    let NewJob {
        lane_id,
        payload,
        request_envelope,
        schedule,
    } = new;
    check(is_valid_identifier(&lane_id), "invalid lane_id")?;
    check(payload.validate().is_ok(), "invalid payload")?;
    check(
        is_valid_identifier(&schedule.required_closure_id),
        "invalid required_closure_id",
    )?;
    check(
        (1..=MAX_ATTEMPTS_LIMIT).contains(&schedule.max_attempts),
        "invalid max_attempts",
    )?;
    check(schedule.timeout_secs > 0, "invalid timeout_secs")?;
    check(
        schedule
            .canary_kind
            .as_deref()
            .is_none_or(is_valid_identifier),
        "invalid canary_kind",
    )?;
    let request = payload.request.clone();
    let envelope = match request_envelope {
        Some(text) => {
            check(
                text.len() <= MAX_ENVELOPE_BYTES
                    && serde_json::from_str::<Request>(&text).is_ok_and(|r| r == request),
                "request_envelope does not match the payload",
            )?;
            text
        }
        None => serde_json::to_string(&request)
            .map_err(|_| StoreError::Invalid("request is not serializable"))?,
    };
    let bytes = encode_payload(&payload)?;
    check(bytes.len() <= MAX_PAYLOAD_BYTES, "payload too large")?;
    let job = PreparedJob {
        sha256: sha256_hex(&bytes),
        lane_id,
        request,
        envelope,
        payload,
        schedule,
    };
    Ok((job, bytes))
}

impl Store {
    /// Add a job and return once it is on disk. Repeating the call with an equal
    /// payload answers `Replayed`; any difference in the payload is a
    /// `RequestConflict`. Lanes do not see each other's request IDs.
    pub fn enqueue(&self, new: NewJob, now_ms: u64) -> Result<EnqueueAck> {
        check(new.schedule.canary_kind.is_none(), "use insert_canary")?;
        let now = int(now_ms)?;
        let (job, bytes) = prepare_job(new)?;

        // Settle repeats without touching the payload directory.
        let existing = self.read(|conn| find_existing(conn, &job))?;
        if !matches!(existing, Existing::Absent) {
            return self.replay(&job, existing);
        }
        let _held = self.inner.payloads.hold();
        self.inner.payloads.put(&job.sha256, &bytes)?;
        let (job, existing) = self.write(Durability::Full, move |conn, ctx| {
            let existing = match find_existing(conn, &job)? {
                Existing::Absent => {
                    let job_id = insert_job(conn, ctx, &job, now)?;
                    return Ok((job, Ok(job_id)));
                }
                other => other,
            };
            Ok((job, Err(existing)))
        })?;
        match existing {
            Ok(job_id) => Ok(ack(&job, EnqueueStatus::Enqueued, job_id)),
            // Another thread was faster.
            Err(existing) => self.replay(&job, existing),
        }
    }

    fn replay(&self, job: &PreparedJob, existing: Existing) -> Result<EnqueueAck> {
        let job_id = match existing {
            Existing::Same { job_id } => job_id,
            Existing::OtherFormat { job_id, sha256 }
                if self.parse_payload(&sha256)? == job.payload =>
            {
                job_id
            }
            _ => return Err(StoreError::RequestConflict),
        };
        Ok(ack(job, EnqueueStatus::Replayed, job_id))
    }

    pub(crate) fn parse_payload(&self, sha256: &str) -> Result<LeanPayload> {
        serde_json::from_slice(&self.inner.payloads.load(sha256)?)
            .map_err(|_| StoreError::Corrupt("stored payload is invalid".into()))
    }

    /// Read a payload without a lease. For the center only; never expose it to
    /// workers, which use [`Store::leased_payload`].
    pub fn load_payload(&self, lane_id: &str, request_id: &str) -> Result<LeanPayload> {
        let sha256: Option<String> = self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT payload_sha256 FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .query_row([lane_id, request_id], |r| r.get(0))
                .optional()?)
        })?;
        self.parse_payload(&sha256.ok_or(StoreError::UnknownJob)?)
    }

    /// Payload for the holder of a running lease, without the submitter.
    pub fn leased_payload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<LeanPayload> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let sha256 = self.read(|conn| {
            let held = Held::fenced(conn, lease, worker_id)?;
            held.running(now)?;
            Ok(held.payload_sha256)
        })?;
        let mut payload = self.parse_payload(&sha256)?;
        payload.submitter_member_id = None;
        Ok(payload)
    }

    /// What the host may know about a job. Canaries and jobs of other lanes are
    /// absent. Reads only.
    pub fn job_status(&self, lane_id: &str, request_id: &str) -> Result<Option<JobStatus>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT request_envelope, state, authoritative_attempts, outcome, failure_class,
                        detail, winner_worker_id, signed_payload, signed_mac, signed_kid
                 FROM jobs WHERE lane_id = ?1 AND request_id = ?2 AND canary_kind IS NULL",
            )?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            let request_envelope: String = r.get(0)?;
            let request = parse_envelope(&request_envelope)?;
            let state = JobState::from(parse_enum::<InternalJobState>(r.get(1)?)?);
            let attempts = small(r.get(2)?);
            let view = if state != JobState::Completed {
                StatusView::unsettled(request, state, attempts)
            } else if request.capability == DRAFT_CAPABILITY {
                let result = DraftResult {
                    outcome: parse_enum(r.get(3)?)?,
                    failure_class: optional_enum(r.get(4)?)?,
                    detail: r.get(5)?,
                    worker_id: r.get(6)?,
                };
                StatusView::draft(request, attempts, result)
            } else {
                let signed = SignedReceipt {
                    payload: r.get(7)?,
                    mac: r.get(8)?,
                    kid: r.get(9)?,
                };
                StatusView::signed(request, attempts, signed)
            };
            Ok(Some(JobStatus {
                request_envelope,
                view,
            }))
        })
    }

    /// Internal view, including canaries.
    pub fn job(&self, lane_id: &str, request_id: &str) -> Result<Option<JobRecord>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.lane_id = ?1 AND j.request_id = ?2"
            ))?;
            let mut rows = stmt.query([lane_id, request_id])?;
            rows.next()?.map(job_record).transpose()
        })
    }

    /// All leases of a job, oldest first.
    pub fn lease_history(&self, lane_id: &str, request_id: &str) -> Result<Vec<LeaseRecord>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, l.member_id, l.lease_state, l.released_at_ms IS NULL,
                        l.reported_outcome, l.reported_failure_class, l.reported_detail,
                        l.kproof_sha256
                 FROM job_leases l JOIN jobs j USING (job_id)
                 WHERE j.lane_id = ?1 AND j.request_id = ?2 ORDER BY l.epoch"
            ))?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(LeaseRecord {
                    lease: lease_from_row(r)?,
                    member_id: r.get(7)?,
                    state: parse_enum(r.get(8)?)?,
                    active: r.get(9)?,
                    reported_outcome: optional_enum(r.get(10)?)?,
                    reported_failure_class: optional_enum(r.get(11)?)?,
                    reported_detail: r.get(12)?,
                    kproof_sha256: r.get(13)?,
                });
            }
            Ok(out)
        })
    }

    /// Where the escalation of a job stands. `None` for unknown jobs and canaries.
    pub fn escalation(&self, lane_id: &str, request_id: &str) -> Result<Option<JobEscalation>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT job_id, min_memory_tier, infra_oom_escalations, escalation_allowed,
                        trusted_only, escalation_state
                 FROM jobs WHERE lane_id = ?1 AND request_id = ?2 AND canary_kind IS NULL",
            )?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(JobEscalation {
                excluded_members: texts(conn, EXCLUDED_MEMBERS, [r.get::<_, i64>(0)?])?,
                min_tier: tier(r.get(1)?)?,
                escalations: small(r.get(2)?),
                escalation_allowed: r.get(3)?,
                trusted_only: r.get(4)?,
                state: r.get(5)?,
            }))
        })
    }

    /// All jobs of a lane without a lease, in dispatch order, canaries left out. Read
    /// on from the cursor of the last one, so that jobs nobody can run do not hide
    /// the rest. `claim` checks the choice again.
    pub fn waiting_jobs(
        &self,
        lane_id: &str,
        after: Option<WaitingCursor>,
        limit: u32,
        now_ms: u64,
    ) -> Result<Vec<WaitingJob>> {
        let now = int(now_ms)?;
        let after = after.unwrap_or(WaitingCursor {
            priority: u8::MAX,
            created_at_ms: -1,
            job_id: -1,
        });
        self.read(|conn| {
            // One snapshot for the jobs and what is known about each.
            let conn = conn.unchecked_transaction()?;
            let mut stmt = conn.prepare_cached(WAITING_SQL)?;
            let mut rows = stmt.query(params![
                lane_id,
                after.priority,
                after.created_at_ms,
                after.job_id,
                limit.min(1_024)
            ])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
                let job_id: i64 = r.get(0)?;
                let cursor = WaitingCursor {
                    priority: r.get(1)?,
                    created_at_ms: r.get(2)?,
                    job_id,
                };
                out.push(WaitingJob {
                    cursor,
                    request_id: r.get(3)?,
                    capability: r.get(4)?,
                    environment_id: r.get(5)?,
                    required_closure_id: r.get(6)?,
                    minhash: [hash(7)?, hash(8)?, hash(9)?],
                    est_peak_ram_mb: small(r.get(10)?),
                    priority: cursor.priority,
                    created_at_ms: uint(cursor.created_at_ms),
                    deadline_ms: r.get::<_, Option<i64>>(11)?.map(uint),
                    min_tier: tier(r.get(12)?)?,
                    oom_escalations: small(r.get(13)?),
                    escalation_allowed: r.get(14)?,
                    trusted_only: r.get(15)?,
                    submitter_member_id: r.get(16)?,
                    excluded_members: texts(&conn, EXCLUDED_MEMBERS, [job_id])?,
                    spent_members: texts(&conn, SPENT_MEMBERS, [job_id])?,
                    spent_networks: texts(&conn, SPENT_NETWORKS, [job_id])?,
                    backing_off: texts(&conn, BACKING_OFF, [job_id, now])?,
                });
            }
            Ok(out)
        })
    }

    /// Find a lease by its ID alone, also one that is over. Proves nothing about the
    /// caller: every worker call still checks the full lease and the worker.
    pub fn find_lease(&self, lease_id: &str) -> Result<Option<LeaseLookup>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, j.lane_id, j.canary_kind IS NOT NULL, l.worker_tier,
                        l.memory_cap_mb
                 FROM job_leases l JOIN jobs j USING (job_id) WHERE l.lease_id = ?1"
            ))?;
            let mut rows = stmt.query([lease_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(LeaseLookup {
                lease: lease_from_row(r)?,
                lane_id: r.get(7)?,
                canary: r.get(8)?,
                worker_tier: tier(r.get(9)?)?,
                memory_cap_mb: small(r.get(10)?),
            }))
        })
    }

    /// Leases a worker is holding now, canaries included, submitted ones not. Cheap
    /// enough for every poll.
    pub fn active_leases(&self, worker_id: &str, now_ms: u64) -> Result<u32> {
        let now = int(now_ms)?;
        self.read(|conn| {
            let count = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases
                     WHERE worker_id = ?1 AND released_at_ms IS NULL
                       AND lease_state <> 'submitted' AND expires_at_ms > ?2",
                )?
                .query_row(params![worker_id, now], |r| r.get(0))?;
            Ok(small(count))
        })
    }

    /// Counts for `GET /v1/stats`. Touches unfinished jobs only. As in the previous
    /// verifier, a job whose lease has run out counts as queued.
    pub fn lane_stats(&self, lane_id: &str, now_ms: u64) -> Result<LaneStats> {
        let now = int(now_ms)?;
        self.read(|conn| {
            let mut stats = LaneStats::default();
            let mut queued = conn.prepare_cached(
                "SELECT capability, COUNT(*) FROM jobs
                 WHERE state IN ('queued', 'awaiting_quorum') AND canary_kind IS NULL
                   AND lane_id = ?1 GROUP BY capability",
            )?;
            let mut rows = queued.query([lane_id])?;
            while let Some(r) = rows.next()? {
                stats.counts(&r.get::<_, String>(0)?).queued += uint(r.get(1)?);
            }
            let mut leased = conn.prepare_cached(
                "SELECT j.capability, l.worker_id, l.lease_state = 'submitted' OR l.expires_at_ms > ?2,
                        COUNT(*)
                 FROM job_leases l JOIN jobs j USING (job_id)
                 WHERE l.released_at_ms IS NULL AND j.canary_kind IS NULL AND j.lane_id = ?1
                 GROUP BY 1, 2, 3",
            )?;
            let mut rows = leased.query(params![lane_id, now])?;
            while let Some(r) = rows.next()? {
                let count = uint(r.get(3)?);
                let counts = stats.counts(&r.get::<_, String>(0)?);
                if r.get(2)? {
                    counts.leased += count;
                    *stats.active_by_worker.entry(r.get(1)?).or_default() += count;
                } else {
                    counts.queued += count;
                }
            }
            Ok(stats)
        })
    }
}

impl LaneStats {
    fn counts(&mut self, capability: &str) -> &mut QueueCounts {
        if capability == DRAFT_CAPABILITY {
            &mut self.draft
        } else {
            &mut self.formal
        }
    }
}

fn ack(job: &PreparedJob, status: EnqueueStatus, job_id: i64) -> EnqueueAck {
    EnqueueAck {
        status,
        request_id: job.request.request_id.clone(),
        enqueue_seq: (job.request.capability != DRAFT_CAPABILITY).then(|| uint(job_id)),
    }
}

// -------------------------------------------------------------------- claim

pub(crate) struct Claimant {
    member_id: String,
    tier: MemoryTier,
}

pub(crate) fn claimant(conn: &Connection, worker_id: &str) -> Result<Claimant> {
    let (member_id, memory_tier, trust): (String, i64, String) = conn
        .prepare_cached(
            "SELECT member_id, memory_tier, trust_state FROM workers WHERE worker_id = ?1",
        )?
        .query_row([worker_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?
        .ok_or(StoreError::UnknownWorker)?;
    if trust == "quarantined" {
        return Err(StoreError::WorkerQuarantined);
    }
    Ok(Claimant {
        member_id,
        tier: tier(memory_tier)?,
    })
}

/// Query for the eligible jobs of one state, capability and tier, in dispatch
/// order. That is one ordered range of `idx_jobs_dispatch`, or a single job when
/// `named`. The planner prefers other indexes on its own, so the index is forced;
/// being partial, it also needs its WHERE terms repeated.
fn candidate_sql(state: InternalJobState, named: bool) -> Result<String> {
    let state = enum_text(&state)?;
    let (index, scope) = if named {
        (
            "",
            "j.request_id = :request AND (j.canary_kind IS NULL OR EXISTS
                (SELECT 1 FROM canaries c WHERE c.job_id = j.job_id AND c.worker_id = :worker))",
        )
    } else {
        (
            "INDEXED BY idx_jobs_dispatch",
            "j.state IN ('queued', 'awaiting_quorum') AND j.canary_kind IS NULL
               AND :request IS NULL",
        )
    };
    Ok(format!(
        "SELECT j.request_id, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
                j.est_peak_ram_mb, j.priority, j.created_at_ms, j.job_id,
                j.authoritative_attempts, j.last_epoch
         FROM jobs j {index}
         WHERE {scope} AND j.state = '{state}' AND j.lane_id = :lane
           AND j.capability = :capability AND j.min_memory_tier = :tier
           AND (j.submitter_member_id IS NULL
                OR j.submitter_member_id <> :member COLLATE NOCASE)
           AND (:trusted OR NOT j.trusted_only)
           AND NOT EXISTS (SELECT 1 FROM job_leases l WHERE l.job_id = j.job_id AND (
                (l.worker_id = :worker AND l.retry_at_ms > :now)
                OR (l.member_id = :member COLLATE NOCASE AND (
                    l.reported_outcome = 'failed' OR (l.member_excluded AND NOT :trusted)))))
           AND NOT EXISTS (SELECT 1 FROM quorum_votes v WHERE v.job_id = j.job_id AND (
                v.member_id = :member OR v.ip_prefix_16 = :ip))
         ORDER BY j.priority DESC, j.created_at_ms, j.job_id LIMIT :limit"
    ))
}

const WAITING_SQL: &str =
    "SELECT job_id, priority, created_at_ms, request_id, capability, environment_id,
            required_closure_id, minhash_a1, minhash_a2, minhash_a3, est_peak_ram_mb, deadline_ms,
            min_memory_tier, infra_oom_escalations, escalation_allowed, trusted_only,
            submitter_member_id
     FROM jobs INDEXED BY idx_jobs_waiting
     WHERE state IN ('queued', 'awaiting_quorum') AND canary_kind IS NULL AND lane_id = ?1
       AND priority <= ?2 AND (priority < ?2 OR (created_at_ms, job_id) > (?3, ?4))
     ORDER BY priority DESC, created_at_ms, job_id LIMIT ?5";
const EXCLUDED_MEMBERS: &str =
    "SELECT DISTINCT member_id FROM job_leases WHERE job_id = ?1 AND member_excluded";
const SPENT_MEMBERS: &str =
    "SELECT member_id FROM job_leases WHERE job_id = ?1 AND reported_outcome = 'failed'
     UNION SELECT member_id FROM quorum_votes WHERE job_id = ?1";
const SPENT_NETWORKS: &str = "SELECT ip_prefix_16 FROM quorum_votes WHERE job_id = ?1";
const BACKING_OFF: &str =
    "SELECT DISTINCT worker_id FROM job_leases WHERE job_id = ?1 AND retry_at_ms > ?2";

/// First column of all rows.
fn texts<const N: usize>(conn: &Connection, sql: &str, values: [i64; N]) -> Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn find_candidates(
    conn: &Connection,
    filter: &ClaimFilter,
    who: &Claimant,
    now: i64,
    limit: u32,
) -> Result<Vec<JobCandidate>> {
    let mut found = Vec::new();
    for state in [InternalJobState::AwaitingQuorum, InternalJobState::Queued] {
        let mut stmt = conn.prepare_cached(&candidate_sql(state, filter.request_id.is_some())?)?;
        for capability in &filter.capabilities {
            for min_memory_tier in MemoryTier::ALL.into_iter().filter(|t| *t <= who.tier) {
                let mut rows = stmt.query(named_params! {
                    ":request": filter.request_id,
                    ":lane": filter.lane_id,
                    ":capability": capability,
                    ":tier": min_memory_tier.as_u8(),
                    ":member": who.member_id,
                    ":worker": filter.worker_id,
                    ":ip": filter.ip_prefix_16,
                    ":trusted": filter.trusted,
                    ":now": now,
                    ":limit": limit,
                })?;
                while let Some(r) = rows.next()? {
                    let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
                    found.push(JobCandidate {
                        request_id: r.get(0)?,
                        required_closure_id: r.get(1)?,
                        minhash: [hash(2)?, hash(3)?, hash(4)?],
                        min_memory_tier,
                        est_peak_ram_mb: small(r.get(5)?),
                        priority: r.get(6)?,
                        created_at_ms: uint(r.get(7)?),
                        job_id: r.get(8)?,
                        state,
                        attempts: small(r.get(9)?),
                        last_epoch: r.get(10)?,
                    });
                }
            }
        }
    }
    found.sort_by_key(|c| (std::cmp::Reverse(c.priority), c.created_at_ms, c.job_id));
    found.truncate(limit as usize);
    Ok(found)
}

fn check_filter(filter: &ClaimFilter) -> Result<()> {
    check(is_valid_identifier(&filter.lane_id), "invalid lane_id")?;
    check(is_valid_worker_id(&filter.worker_id), "invalid worker_id")?;
    check(
        (1..=MAX_CAPABILITIES).contains(&filter.capabilities.len())
            && filter.capabilities.iter().all(|c| is_valid_identifier(c)),
        "invalid capabilities",
    )?;
    check(
        (1..=64).contains(&filter.ip_prefix_16.len()),
        "invalid ip_prefix_16",
    )?;
    check(filter.memory_cap_mb >= 1, "invalid memory_cap_mb")?;
    check_ttl(filter.start_ttl_ms)
}

impl Store {
    /// Jobs this worker could claim now, best first. A later `claim` with the chosen
    /// `request_id` checks everything again.
    pub fn candidates(
        &self,
        filter: &ClaimFilter,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<JobCandidate>> {
        check_filter(filter)?;
        let now = int(now_ms)?;
        self.read(|conn| {
            let who = claimant(conn, &filter.worker_id)?;
            find_candidates(conn, filter, &who, now, limit.clamp(1, 1_024))
        })
    }

    /// Lease the best eligible job. Atomically rules out the submitter, members who
    /// already reported a failure or voted, workers that are backing off and, unless
    /// `trusted`, excluded members and jobs reserved for trusted nodes. Does
    /// not reap expired leases.
    pub fn claim(&self, filter: ClaimFilter, now_ms: u64) -> Result<Option<ClaimedJob>> {
        // Idle polls stay off the writer.
        if self.candidates(&filter, now_ms, 1)?.is_empty() {
            return Ok(None);
        }
        let now = int(now_ms)?;
        let expires_at = after(now_ms, filter.start_ttl_ms)?;
        self.write(Durability::Normal, move |conn, ctx| {
            let who = claimant(conn, &filter.worker_id)?;
            let Some(found) = find_candidates(conn, &filter, &who, now, 1)?.pop() else {
                return Ok(None);
            };
            let attempt = if found.state == InternalJobState::Queued {
                found.attempts + 1
            } else {
                found.attempts
            };
            let epoch = found
                .last_epoch
                .checked_add(1)
                .ok_or_else(|| StoreError::Corrupt("epoch overflow".into()))?;
            let lease_id = format_lease_id(ctx.take_lease_seq()?);
            conn.prepare_cached(
                "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                    worker_tier, epoch, attempt_no, acquired_at_ms, expires_at_ms, memory_cap_mb)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?
            .execute(params![
                lease_id,
                found.job_id,
                filter.worker_id,
                who.member_id,
                filter.ip_prefix_16,
                who.tier.as_u8(),
                epoch,
                attempt,
                now,
                expires_at,
                filter.memory_cap_mb,
            ])?;
            conn.prepare_cached(
                "UPDATE jobs SET state = 'leased', last_epoch = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![found.job_id, epoch, now])?;
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.job_id = ?1"
            ))?;
            let mut rows = stmt.query([found.job_id])?;
            let job = rows
                .next()?
                .map(job_record)
                .transpose()?
                .ok_or(StoreError::UnknownJob)?;
            Ok(Some(ClaimedJob {
                lease: JobLease {
                    lease_id,
                    request_id: found.request_id,
                    worker_id: filter.worker_id,
                    epoch: uint(epoch),
                    attempt,
                    acquired_at_ms: uint(now),
                    expires_at_ms: uint(expires_at),
                },
                job,
            }))
        })
    }

    /// Begin execution. This is what consumes the attempt. Repeating the call
    /// changes nothing. Returns the time the lease expires.
    pub fn start(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(lease_ttl_ms)?;
        let (now, expires_at) = (int(now_ms)?, after(now_ms, lease_ttl_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            if held.lease_state == LeaseState::Claimed {
                let expires_at = expires_at.min(held.run_cap(now, ctx)?);
                charge_start(conn, &mut held, expires_at, now)?;
            }
            Ok(uint(held.expires_at_ms))
        })
    }

    /// Extend a lease to `now + ttl`, but not beyond `max_unstarted_ms` after the
    /// claim or, once started, the job's timeout plus `run_grace_ms` after the start
    /// (both in [`StoreOptions`](crate::StoreOptions)). Returns the time it expires.
    pub fn renew(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(lease_ttl_ms)?;
        let (now, wanted) = (int(now_ms)?, after(now_ms, lease_ttl_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            let expires_at = if held.lease_state == LeaseState::Claimed {
                let cap = after(uint(held.acquired_at_ms), ctx.max_unstarted_ms)?;
                wanted.min(cap.max(held.expires_at_ms))
            } else {
                wanted.min(held.run_cap(held.started_at_ms.unwrap_or(held.acquired_at_ms), ctx)?)
            };
            conn.prepare_cached("UPDATE job_leases SET expires_at_ms = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, expires_at])?;
            Ok(uint(expires_at))
        })
    }

    /// Give a lease back before `start`. Costs no attempt. The worker may not claim
    /// this job again before `retry_after_ms` has passed; `None` means never.
    /// Repeating the call succeeds.
    pub fn decline(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<()> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let retry_at = match retry_after_ms {
            Some(delay) => after(now_ms, delay)?,
            None => NEVER,
        };
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, _| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.lease_state == LeaseState::Declined {
                return Ok(());
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Claimed {
                return Err(StoreError::AlreadyStarted);
            }
            let none = Reported::default();
            release_lease(conn, &held, LeaseState::Declined, retry_at, &none, now)?;
            if held.canary && retry_at == NEVER {
                // No other worker may take it.
                return end_canary(conn, held.job_id, now);
            }
            requeue(conn, &held, Charge::Keep, held.min_tier, now).map(drop)
        })
    }
}

// ------------------------------------------------------------------- submit

fn check_report(report: &WorkerReport) -> Result<()> {
    match report {
        WorkerReport::Failed {
            detail,
            confirmations,
        } => {
            check((1..=8).contains(confirmations), "invalid confirmations")?;
            check_detail(Some(detail))
        }
        WorkerReport::OomExceededTier { detail, state, .. } => {
            check(
                (1..=MAX_ESCALATION_STATE_BYTES).contains(&state.len()),
                "invalid escalation state",
            )?;
            check_detail(Some(detail))
        }
        WorkerReport::InfraFault {
            failure_class,
            detail,
        } => {
            check(is_infra(*failure_class), "invalid failure_class")?;
            check_detail(detail.as_deref())
        }
        WorkerReport::DraftPassed { detail } => check_detail(detail.as_deref()),
        WorkerReport::KproofUploaded { sha256, size_bytes } => {
            check(is_valid_sha256_hex(sha256), "invalid kproof sha256")?;
            check(*size_bytes >= 1, "invalid kproof size")?;
            int(*size_bytes).map(drop)
        }
        WorkerReport::QuorumReceipt {
            evidence,
            required,
            max_votes,
        } => {
            check(
                (2..=8).contains(required) && (*required..=8).contains(max_votes),
                "invalid quorum size",
            )?;
            evidence.validate()
        }
    }
}

impl Store {
    /// Record what a worker reports for a started lease and move the job on. The same
    /// report sent again, even after the lease ended, gets the same answer; another
    /// report for the same lease is a `StaleLease`.
    pub fn submit(&self, submission: Submission, now_ms: u64) -> Result<SubmitReply> {
        check_lease(&submission.lease, &submission.worker_id)?;
        check(
            is_valid_sha256_hex(&submission.digest),
            "invalid submission digest",
        )?;
        check_ttl(submission.settle_ttl_ms)?;
        check_report(&submission.report)?;
        let (now, settle_at) = (int(now_ms)?, after(now_ms, submission.settle_ttl_ms)?);
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &submission.lease, &submission.worker_id)?;
            if let Some((digest, reply)) = &held.submission {
                if *digest != submission.digest {
                    return Err(StoreError::StaleLease("a different result was submitted"));
                }
                let outcome = serde_json::from_str(reply)
                    .map_err(|_| StoreError::Corrupt("stored reply is invalid".into()))?;
                return Ok(SubmitReply {
                    outcome,
                    replayed: true,
                });
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Started {
                return Err(StoreError::NotStarted);
            }
            let outcome = apply_report(conn, ctx, &held, &submission.report, settle_at, now)?;
            let reply = serde_json::to_string(&outcome)
                .map_err(|_| StoreError::Invalid("reply is not serializable"))?;
            conn.prepare_cached(
                "UPDATE job_leases SET submission_sha256 = ?2, submission_reply = ?3
                 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, submission.digest, reply])?;
            Ok(SubmitReply {
                outcome,
                replayed: false,
            })
        })
    }

    /// End a job whose lease cannot be served, for example because its assignment
    /// does not encode. It is not dispatched again. A formal job then needs an
    /// `infra_fault` receipt through `complete`.
    pub fn abandon(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        failure_class: FailureClass,
        detail: &str,
        settle_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check_lease(lease, worker_id)?;
        check(is_infra(failure_class), "invalid failure_class")?;
        check_detail(Some(detail))?;
        check_ttl(settle_ttl_ms)?;
        let (now, settle_at) = (int(now_ms)?, after(now_ms, settle_ttl_ms)?);
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            if held.lease_state == LeaseState::Claimed {
                // A receipt needs an attempt number of at least one.
                charge_start(conn, &mut held, settle_at, now)?;
            }
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(failure_class),
                detail: Some(&detail),
            };
            conclude(conn, ctx, &held, &reported, settle_at, now)
        })
    }
}

fn apply_report(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    report: &WorkerReport,
    settle_at: i64,
    now: i64,
) -> Result<SubmitOutcome> {
    let backoff = after(uint(now), ctx.retry_backoff_ms)?;
    match report {
        WorkerReport::Failed {
            detail,
            confirmations,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::Failed),
                failure_class: Some(FailureClass::ProofRejected),
                detail: Some(detail),
            };
            if held.canary && *confirmations > 1 {
                conclude(conn, ctx, held, &reported, settle_at, now)?;
                return Ok(SubmitOutcome::AwaitingConfirmation);
            }
            let others: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(DISTINCT member_id COLLATE NOCASE) FROM job_leases
                     WHERE job_id = ?1 AND reported_outcome = 'failed'
                       AND member_id <> ?2 COLLATE NOCASE",
                )?
                .query_row(params![held.job_id, held.member_id], |r| r.get(0))?;
            if held.is_draft() || small(others) + 1 >= *confirmations {
                return conclude(conn, ctx, held, &reported, settle_at, now);
            }
            release_lease(conn, held, LeaseState::Submitted, 0, &reported, now)?;
            requeue(conn, held, Charge::GiveBack, held.min_tier, now)?;
            Ok(SubmitOutcome::AwaitingConfirmation)
        }
        WorkerReport::OomExceededTier {
            detail,
            next,
            exclude_member,
            state,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::ResourceLimit),
                detail: Some(detail),
            };
            let ResourceDecision::Retry {
                min_tier,
                trusted_only,
            } = *next
            else {
                return conclude(conn, ctx, held, &reported, settle_at, now);
            };
            let rises = min_tier > held.min_tier;
            let highest = held.min_tier.max(held.worker_tier).next();
            check(
                min_tier >= held.min_tier
                    && (!rises || held.escalation_allowed && highest.is_some_and(|t| min_tier <= t))
                    && (trusted_only || !held.trusted_only),
                "escalation not permitted",
            )?;
            if held.past_deadline(now) {
                return conclude(conn, ctx, held, &reported, settle_at, now);
            }
            let outcome = SubmitOutcome::Escalated { tier: min_tier };
            if held.canary {
                // Its only worker is too small or excluded now.
                conclude(conn, ctx, held, &reported, settle_at, now)?;
                return Ok(outcome);
            }
            // A larger tier keeps this worker away already.
            let retry_at = if rises { 0 } else { backoff };
            release_lease(conn, held, LeaseState::OomEscalated, retry_at, &reported, now)?;
            conn.prepare_cached("UPDATE job_leases SET member_excluded = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, exclude_member])?;
            conn.prepare_cached(
                "UPDATE jobs SET trusted_only = ?2, escalation_state = ?3 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, trusted_only, state])?;
            requeue(conn, held, Charge::GiveBack, min_tier, now)?;
            Ok(outcome)
        }
        WorkerReport::InfraFault {
            failure_class,
            detail,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(*failure_class),
                detail: detail.as_deref(),
            };
            if held.attempts >= held.max_attempts || held.past_deadline(now) {
                return conclude(conn, ctx, held, &reported, settle_at, now);
            }
            release_lease(conn, held, LeaseState::Faulted, backoff, &reported, now)?;
            let remaining_attempts = requeue(conn, held, Charge::Count, held.min_tier, now)?;
            Ok(SubmitOutcome::Requeued { remaining_attempts })
        }
        WorkerReport::DraftPassed { detail } => {
            if !held.is_draft() {
                return Err(StoreError::VerdictNotPermitted("job is not a draft"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                failure_class: None,
                detail: detail.as_deref(),
            };
            conclude(conn, ctx, held, &reported, settle_at, now)
        }
        WorkerReport::KproofUploaded { sha256, size_bytes } => {
            if held.is_draft() {
                return Err(StoreError::VerdictNotPermitted("job is a draft"));
            }
            if held.mode == VerificationMode::QuorumDas {
                return Err(StoreError::VerdictNotPermitted("job needs quorum votes"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                ..Reported::default()
            };
            let kproof = Some((sha256.as_str(), int(*size_bytes)?));
            hand_to_center(conn, held, &reported, kproof, settle_at, now)?;
            Ok(SubmitOutcome::VerifyingCentral)
        }
        WorkerReport::QuorumReceipt {
            evidence,
            required,
            max_votes,
        } => {
            if held.is_draft() || !held.escalation_allowed {
                return Err(StoreError::VerdictNotPermitted("job may not use a quorum"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                ..Reported::default()
            };
            let kproof = Some((
                evidence.kproof_sha256.as_str(),
                int(evidence.kproof_size_bytes)?,
            ));
            let tally = quorum_repo::record_vote(
                conn,
                &quorum_repo::Voter {
                    job_id: held.job_id,
                    lease_id: &held.lease.lease_id,
                    worker_id: &held.worker_id,
                    member_id: &held.member_id,
                    ip_prefix_16: &held.ip_prefix_16,
                },
                evidence,
                (*required, *max_votes),
                now,
            )?;
            if held.canary || tally.agreeing >= tally.required || tally.votes >= tally.max_votes {
                hand_to_center(conn, held, &reported, kproof, settle_at, now)?;
                return Ok(if tally.agreeing >= tally.required {
                    SubmitOutcome::QuorumReached
                } else if tally.votes >= tally.max_votes {
                    SubmitOutcome::QuorumSplit
                } else {
                    SubmitOutcome::AwaitingQuorum { votes: tally.votes }
                });
            }
            release_lease(conn, held, LeaseState::Submitted, 0, &reported, now)?;
            conn.prepare_cached(
                "UPDATE jobs SET state = 'awaiting_quorum', updated_at_ms = ?2 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, now])?;
            Ok(SubmitOutcome::AwaitingQuorum { votes: tally.votes })
        }
    }
}

// ----------------------------------------------------------- central verdict

/// Parse the signed payload and check that it is the receipt for this lease.
fn check_receipt(held: &Held, signed: &SignedReceipt) -> Result<Receipt> {
    let receipt: Receipt = serde_json::from_str(&signed.payload)
        .map_err(|_| StoreError::Invalid("signed payload is not a receipt"))?;
    // A `Value` would lose the key order if some crate enabled `preserve_order`.
    let canonical = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(&signed.payload)
        .and_then(|fields| serde_json::to_string(&fields));
    check(
        canonical.is_ok_and(|text| text == signed.payload),
        "signed payload is not canonical",
    )?;
    check(receipt.validate().is_ok(), "invalid receipt")?;
    check(
        receipt.matches_request(&parse_envelope(&held.envelope)?)
            && receipt.lease_id == held.lease.lease_id
            && receipt.epoch == held.lease.epoch
            && receipt.attempt == held.attempts,
        "receipt does not match the lease",
    )?;
    Ok(receipt)
}

impl Store {
    /// Record the final verdict of a job in `verifying_central`, together with its
    /// signed receipt, in one synced transaction. A completed job never changes; the
    /// same receipt again answers `Replayed`, another one `AlreadySettled`.
    ///
    /// `worker_id` is the worker holding the lease. The receipt may name another one,
    /// because specialized lanes report a canonical worker.
    pub fn complete(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        verdict: Verdict,
        now_ms: u64,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        let Verdict::Signed(signed) = verdict;
        check(
            signed.payload.len() <= MAX_RECEIPT_BYTES,
            "receipt too large",
        )?;
        check(is_valid_sha256_hex(&signed.mac), "invalid mac")?;
        check(
            signed.kid.as_deref().is_none_or(is_valid_identifier),
            "invalid kid",
        )?;
        let now = int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.state == InternalJobState::Completed {
                return replay_completion(conn, &held, &signed);
            }
            if held.state != InternalJobState::VerifyingCentral || held.released {
                return Err(StoreError::StaleLease("job is not awaiting a verdict"));
            }
            if held.canary {
                return Err(StoreError::VerdictNotPermitted("job is a canary"));
            }
            let receipt = check_receipt(&held, &signed)?;
            let result = DraftResult {
                outcome: receipt.outcome,
                failure_class: receipt.failure_class,
                detail: receipt.detail,
                worker_id: held.worker_id.clone(),
            };
            match result.outcome {
                Outcome::NotRun => {
                    return Err(StoreError::VerdictNotPermitted("not_run settles nothing"))
                }
                Outcome::Passed => check_pass_evidence(conn, &held)?,
                _ => {}
            }
            conn.prepare_cached("UPDATE job_leases SET released_at_ms = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, now])?;
            settle(
                conn,
                ctx,
                &held,
                InternalJobState::Completed,
                &result,
                Some(&signed),
                now,
            )?;
            Ok(CompletionStatus::Completed)
        })
    }

    /// The certificate of a job in `verifying_central` proves nothing: it is damaged,
    /// forged, or the central kernel could not process it. That does not refute the
    /// statement, so the job goes back to the queue at no cost and this worker never
    /// gets it again. A quorum vote cast with the lease is void.
    pub fn reject_evidence(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<()> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.state != InternalJobState::VerifyingCentral || held.released {
                return Err(StoreError::StaleLease("job is not awaiting a verdict"));
            }
            if held.canary {
                return Err(StoreError::VerdictNotPermitted("job is a canary"));
            }
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::Environment),
                detail: Some(&detail),
            };
            release_lease(conn, &held, LeaseState::Faulted, NEVER, &reported, now)?;
            conn.prepare_cached("DELETE FROM quorum_votes WHERE lease_id = ?1")?
                .execute([&held.lease.lease_id])?;
            requeue(conn, &held, Charge::GiveBack, held.min_tier, now).map(drop)
        })
    }

    /// Give the center more time for a job in `verifying_central`.
    pub fn extend_verification(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(ttl_ms)?;
        let expires_at = after(now_ms, ttl_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, _| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.state != InternalJobState::VerifyingCentral || held.released {
                return Err(StoreError::StaleLease("job is not awaiting a verdict"));
            }
            if held.canary {
                return Err(StoreError::VerdictNotPermitted("job is a canary"));
            }
            conn.prepare_cached("UPDATE job_leases SET expires_at_ms = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, expires_at])?;
            Ok(uint(expires_at))
        })
    }

    /// Real jobs in `verifying_central`, oldest first. After a restart, resume or extend
    /// these before the first `reap_expired`.
    pub fn pending_verifications(&self, limit: u32) -> Result<Vec<PendingVerification>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, j.lane_id, j.canary_kind IS NOT NULL, l.reported_outcome,
                        l.reported_failure_class, l.reported_detail, l.kproof_sha256,
                        j.verification_mode
                 FROM job_leases l JOIN jobs j USING (job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                   AND j.canary_kind IS NULL
                 ORDER BY l.lease_id LIMIT ?1"
            ))?;
            let mut rows = stmt.query([limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(PendingVerification {
                    lease: lease_from_row(r)?,
                    lane_id: r.get(7)?,
                    canary: r.get(8)?,
                    reported_outcome: parse_enum(r.get(9)?)?,
                    reported_failure_class: optional_enum(r.get(10)?)?,
                    reported_detail: r.get(11)?,
                    kproof_sha256: r.get(12)?,
                    mode: parse_enum(r.get(13)?)?,
                });
            }
            Ok(out)
        })
    }

    /// Return expired leases to the queue and end queued jobs whose deadline has
    /// passed, at most `limit` of each per call. An execution
    /// that had started counts as an attempt; after the last one the job is
    /// `exhausted`. A claim that never started costs the job nothing and is counted
    /// against the worker.
    pub fn reap_expired(&self, now_ms: u64, limit: u32) -> Result<ReapSummary> {
        let now = int(now_ms)?;
        let overdue = move |conn: &Connection| -> Result<Vec<(i64, String, String, bool)>> {
            let mut stmt = conn.prepare_cached(
                "SELECT job_id, lane_id, request_id, canary_kind IS NOT NULL FROM jobs
                 WHERE state IN ('queued', 'awaiting_quorum') AND deadline_ms <= ?1
                 ORDER BY deadline_ms LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now, limit], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        let find = move |conn: &Connection| -> Result<Vec<String>> {
            let mut stmt = conn.prepare_cached(
                "SELECT lease_id FROM job_leases
                 WHERE released_at_ms IS NULL AND expires_at_ms <= ?1
                 ORDER BY expires_at_ms LIMIT ?2",
            )?;
            let ids = stmt.query_map(params![now, limit], |r| r.get(0))?;
            Ok(ids.collect::<rusqlite::Result<_>>()?)
        };
        if self.read(|conn| Ok(find(conn)?.is_empty() && overdue(conn)?.is_empty()))? {
            return Ok(ReapSummary::default());
        }
        self.write(Durability::Full, move |conn, ctx| {
            let mut summary = ReapSummary::default();
            for lease_id in find(conn)? {
                let Some(held) = Held::load(conn, &lease_id)? else {
                    continue;
                };
                if expire(conn, ctx, &held, now)? {
                    summary.exhausted.push(held.key());
                } else if !held.canary {
                    summary.requeued.push(held.key());
                }
            }
            for (job_id, lane_id, request_id, canary) in overdue(conn)? {
                conn.prepare_cached(
                    "UPDATE jobs SET state = 'exhausted', outcome = 'infra_fault',
                            failure_class = 'timeout', detail = 'deadline_exceeded',
                            updated_at_ms = ?2 WHERE job_id = ?1",
                )?
                .execute([job_id, now])?;
                if !canary {
                    ctx.unsettled = ctx.unsettled.saturating_sub(1);
                    summary.exhausted.push((lane_id, request_id));
                }
            }
            Ok(summary)
        })
    }
}

/// Returns whether the job is exhausted.
fn expire(conn: &Connection, ctx: &mut WriterCtx, held: &Held, now: i64) -> Result<bool> {
    let started = held.lease_state != LeaseState::Claimed;
    let detail = match held.lease_state {
        LeaseState::Claimed => "lease_expired_before_start",
        LeaseState::Submitted => "central_verification_expired",
        _ => "lease_expired",
    };
    let reported = Reported {
        outcome: Some(Outcome::InfraFault),
        failure_class: Some(FailureClass::Timeout),
        detail: Some(detail),
    };
    let retry_at = after(uint(now), ctx.retry_backoff_ms)?;
    release_lease(conn, held, LeaseState::Expired, retry_at, &reported, now)?;
    if !started {
        conn.prepare_cached(
            "UPDATE workers SET unstarted_leases = unstarted_leases + 1 WHERE worker_id = ?1",
        )?
        .execute([&held.worker_id])?;
    }
    let out_of_attempts = started && held.attempts >= held.max_attempts;
    if out_of_attempts || held.past_deadline(now) {
        let verdict = DraftResult {
            outcome: Outcome::InfraFault,
            failure_class: Some(FailureClass::Timeout),
            detail: Some(detail.into()),
            worker_id: held.worker_id.clone(),
        };
        settle(
            conn,
            ctx,
            held,
            InternalJobState::Exhausted,
            &verdict,
            None,
            now,
        )?;
        return Ok(!held.canary);
    }
    let charge = if started { Charge::Count } else { Charge::Keep };
    requeue(conn, held, charge, held.min_tier, now)?;
    Ok(false)
}

/// Take all running leases away from a worker. The jobs lose no attempt, so a
/// quarantine can never exhaust them.
pub(crate) fn revoke_worker_leases(conn: &Connection, worker_id: &str, now: i64) -> Result<u32> {
    let ids: Vec<String> = conn
        .prepare_cached(
            "SELECT lease_id FROM job_leases WHERE worker_id = ?1 AND released_at_ms IS NULL",
        )?
        .query_map([worker_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut revoked = 0;
    for lease_id in ids {
        let Some(held) = Held::load(conn, &lease_id)? else {
            continue;
        };
        release_lease(
            conn,
            &held,
            LeaseState::Revoked,
            NEVER,
            &Reported::default(),
            now,
        )?;
        if held.canary {
            end_canary(conn, held.job_id, now)?;
        } else {
            requeue(conn, &held, Charge::GiveBack, held.min_tier, now)?;
        }
        revoked += 1;
    }
    Ok(revoked)
}

fn check_pass_evidence(conn: &Connection, held: &Held) -> Result<()> {
    if held.reported_outcome != Some(Outcome::Passed) {
        return Err(StoreError::VerdictNotPermitted(
            "no certificate was submitted",
        ));
    }
    if held.mode == VerificationMode::QuorumDas {
        let tally = quorum_repo::tally(conn, held.job_id, &held.lease.lease_id)?;
        if tally.agreeing < tally.required {
            return Err(StoreError::VerdictNotPermitted("not enough equal votes"));
        }
    }
    Ok(())
}

fn replay_completion(
    conn: &Connection,
    held: &Held,
    signed: &SignedReceipt,
) -> Result<CompletionStatus> {
    let (lease_id, payload): (Option<String>, Option<String>) = conn
        .prepare_cached("SELECT winner_lease_id, signed_payload FROM jobs WHERE job_id = ?1")?
        .query_row([held.job_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    // The MAC may differ after a key rotation; the recorded one stays.
    if lease_id.as_deref() == Some(&held.lease.lease_id)
        && payload.as_deref() == Some(&signed.payload)
    {
        Ok(CompletionStatus::Replayed)
    } else {
        Err(StoreError::AlreadySettled)
    }
}

// ---------------------------------------------------------------- retention

impl Store {
    /// Delete jobs settled before `before_ms`, oldest first, at most `limit`, with
    /// their leases, receipts and unshared payloads. Nothing is ever deleted unless
    /// this is called: the host treats an unknown request as a permanent failure.
    /// Jobs with a pending spot audit are kept.
    pub fn prune_settled(&self, before_ms: u64, limit: u32) -> Result<Vec<(String, String)>> {
        let before = int(before_ms)?;
        let pruned = self.write(Durability::Normal, move |conn, _| {
            let rows: Vec<(i64, String, String, String)> = conn
                .prepare_cached(
                    "SELECT job_id, lane_id, request_id, payload_sha256 FROM jobs j
                     WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                       AND NOT EXISTS (SELECT 1 FROM spot_audits a
                                       WHERE a.job_id = j.job_id AND a.audit_state = 'pending')
                     ORDER BY updated_at_ms LIMIT ?2",
                )?
                .query_map(params![before, limit], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for row in &rows {
                conn.prepare_cached("DELETE FROM jobs WHERE job_id = ?1")?
                    .execute([row.0])?;
            }
            Ok(rows)
        })?;
        self.remove_unused_payloads(pruned.iter().map(|row| row.3.clone()).collect())?;
        Ok(pruned.into_iter().map(|row| (row.1, row.2)).collect())
    }

    /// Remove payload files no job refers to, left behind by a crash between writing
    /// the file and committing the job. Returns how many were removed.
    pub fn sweep_payloads(&self) -> Result<usize> {
        self.remove_unused_payloads(self.inner.payloads.list()?)
    }

    fn remove_unused_payloads(&self, digests: Vec<String>) -> Result<usize> {
        let _held = self.inner.payloads.hold_exclusive();
        self.read(|conn| {
            let mut stmt = conn
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM jobs WHERE payload_sha256 = ?1)")?;
            let mut removed = 0;
            for sha256 in digests {
                if !stmt.query_row([&sha256], |r| r.get::<_, bool>(0))? {
                    self.inner.payloads.remove(&sha256)?;
                    removed += 1;
                }
            }
            Ok(removed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(conn: &Connection, sql: &str) -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let mut rows = stmt.raw_query();
        let mut out = String::new();
        while let Some(row) = rows.next().unwrap() {
            out += &row.get::<_, String>(3).unwrap();
            out.push('\n');
        }
        out
    }

    #[test]
    fn dispatch_reads_one_ordered_index_range() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        for state in [InternalJobState::Queued, InternalJobState::AwaitingQuorum] {
            let any = plan(&conn, &candidate_sql(state, false).unwrap());
            let range =
                "idx_jobs_dispatch (state=? AND lane_id=? AND capability=? AND min_memory_tier=?)";
            assert!(any.contains(range), "{any}");
            assert!(!any.contains("SCAN"), "{any}");
            assert!(!any.contains("TEMP B-TREE"), "{any}");
            let named = plan(&conn, &candidate_sql(state, true).unwrap());
            assert!(named.contains("(lane_id=? AND request_id=?)"), "{named}");
        }
    }

    #[test]
    fn waiting_jobs_are_read_in_index_order() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        let plan = plan(&conn, WAITING_SQL);
        assert!(
            plan.contains("idx_jobs_waiting (lane_id=? AND priority<?)"),
            "{plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
    }

    /// Partial indexes make SQLite compile a statement again for new parameters,
    /// unless the connection turns that off.
    #[test]
    fn new_parameters_do_not_recompile_the_dispatch_query() {
        let conn = Connection::open_in_memory().unwrap();
        crate::db::configure(&conn).unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        let sql = candidate_sql(InternalJobState::Queued, false).unwrap();
        let mut stmt = conn.prepare(&sql).unwrap();
        for round in 0..3 {
            for i in 1..=stmt.parameter_count() {
                stmt.raw_bind_parameter(i, round).unwrap();
            }
            assert!(stmt.raw_query().next().unwrap().is_none());
        }
        assert_eq!(stmt.get_status(rusqlite::StatementStatus::RePrepare), 0);
    }
}
