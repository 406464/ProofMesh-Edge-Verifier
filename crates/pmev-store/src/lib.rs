//! Durable state of the verification center on SQLite in WAL mode.
//!
//! One thread owns the only write connection and commits queued operations in
//! micro-batches; readers use a small pool of read-only connections. A call
//! returns after its batch has committed. Operations whose loss would break a
//! promise to the host or weaken security (enqueue, completion, quarantine)
//! commit with `synchronous = FULL`; the rest use `NORMAL` and may roll back to
//! an earlier consistent state after a power loss, but not after a process crash.
//!
//! All calls block. Timestamps are Unix milliseconds supplied by the caller.
//! Expiry is judged by the time given to each call, never by whether the reaper ran.
//!
//! # Calls by role
//!
//! - Host side: [`Store::enqueue`], [`Store::job_status`], [`Store::lane_stats`].
//! - Workers: [`Store::register_worker`], [`Store::touch_worker`],
//!   [`Store::active_leases`], [`Store::candidates`], [`Store::claim`],
//!   [`Store::leased_payload`], [`Store::decline`], [`Store::start`], [`Store::renew`],
//!   [`Store::submit`].
//! - Center: [`Store::load_payload`], [`Store::abandon`], [`Store::complete`],
//!   [`Store::reject_evidence`], [`Store::extend_verification`],
//!   [`Store::pending_verifications`], [`Store::job`], [`Store::lease_history`],
//!   [`Store::quorum_votes`], [`Store::open_spot_audit`], [`Store::resolve_spot_audit`],
//!   [`Store::quarantine_worker`] and the outbox calls next to it.
//! - Canaries: [`Store::insert_canary`], [`Store::ready_canaries`],
//!   [`Store::outstanding_canary`], [`Store::assign_canary`], [`Store::member_saw_work`],
//!   [`Store::reported_canaries`], [`Store::settle_canary`], [`Store::conclude_canary`],
//!   [`Store::rescind_quarantine`], [`Store::canary_origins`], [`Store::update_trust`].
//! - Housekeeping: [`Store::reap_expired`] about once a second. After a restart, resume
//!   or extend `pending_verifications` first. [`Store::prune_settled`] only by explicit
//!   configuration.
#![forbid(unsafe_code)]

mod canary_repo;
mod convert;
mod db;
mod error;
mod job_repo;
mod module_repo;
mod payload;
mod quorum_repo;
mod worker_repo;

pub use canary_repo::{NewCanary, ReportedCanary, RescindOutcome, StoredCanary};
pub use db::{Store, StoreOptions};
pub use error::{Result, StoreError};
pub use job_repo::{
    ClaimFilter, ClaimedJob, CompletionStatus, JobCandidate, JobLease, JobRecord, JobSchedule,
    JobStatus, LaneStats, LeaseLookup, LeaseRecord, LeaseState, NewJob, PendingVerification,
    QueueCounts, ReapSummary, Submission, SubmitOutcome, SubmitReply, Verdict, VerificationMode,
    WorkerReport, PAYLOAD_FORMAT,
};
pub use module_repo::ModuleArtifact;
pub use payload::MAX_PAYLOAD_BYTES;
pub use quorum_repo::{AuditState, NewSpotAudit, QuorumVote, SpotAudit, VoteEvidence};
pub use worker_repo::{
    QuarantineOrder, QuarantineReport, WorkerProfile, WorkerRecord, WorkerTrust,
};
