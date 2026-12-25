//! Turns a claimed job into the message a node executes.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::edge_v2::{
    ClaimAssignment, DeliveryMode, DependencyPlan, EdgeLease, EdgeMessage, ExecutionSpec, PackRef,
    TargetPayload, EDGE_PROTOCOL_VERSION, MAX_FSIZE_CAP_MB,
};
use pmev_contract::pm_v1::{FailureClass, LeanPayload, DRAFT_CAPABILITY};
use pmev_contract::tier::{home_sandbox_cap_mb, MemoryTier};
use pmev_store::{ClaimedJob, VerificationMode, WorkerProfile};
use serde::Deserialize;

/// Smallest cap the protocol can express.
pub const MIN_MEMORY_CAP_MB: u32 = 256;
/// Matches `-DmaxHeartbeats` in `guard_v2::LEAN_OPTIONS`.
const MAX_HEARTBEATS: u64 = 400_000;
const ZSTD_LEVEL: i32 = 3;

/// What the center knows about an environment id of the Host.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEnvironment {
    pub toolchain: String,
    /// Packs that make up the base library. Nodes accept no others for this job.
    pub base_packs: Vec<PackRef>,
}

/// Why a job cannot be handed out. Both end it, so it is not tried forever.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The central text guard rejects the submission.
    Rejected(String),
    /// The center cannot describe the job to a node.
    Fault(String),
}

/// Memory the node can spare right now, never above what its tier stands for.
pub fn memory_cap_mb(profile: &WorkerProfile, free_ram_mb: u32) -> u32 {
    let now = if profile.memory_tier == MemoryTier::T4_128G {
        // Dedicated machines do not share their memory with an owner.
        free_ram_mb
    } else {
        home_sandbox_cap_mb(profile.total_ram_mb, free_ram_mb)
    };
    now.min(profile.sandbox_cap_ram_mb)
        .min(profile.memory_tier.sandbox_ram_mb())
}

/// `handle` stands for the request id, which nodes never see.
pub fn assemble(
    claimed: &ClaimedJob,
    handle: String,
    payload: &LeanPayload,
    environment: &EdgeEnvironment,
    profile: &WorkerProfile,
    memory_cap_mb: u32,
) -> Result<Vec<u8>, Refusal> {
    if !payload.required_modules.is_empty() {
        // Project modules are not published in packs yet. Without them the compile
        // would fail on an import and look like a bad proof.
        return Err(Refusal::Fault("dependency_unavailable".into()));
    }
    let guarded = guard(&GuardInput::from_payload(payload)).map_err(|rejection| {
        if rejection.class == FailureClass::ProofRejected {
            Refusal::Rejected(rejection.detail)
        } else {
            Refusal::Fault(rejection.detail)
        }
    })?;
    let source = zstd::bulk::compress(guarded.assembled.as_bytes(), ZSTD_LEVEL)
        .map_err(|_| Refusal::Fault("assignment_not_encodable".into()))?;
    let (job, lease) = (&claimed.job, &claimed.lease);
    let draft = job.request.capability == DRAFT_CAPABILITY;
    ClaimAssignment {
        protocol_version: EDGE_PROTOCOL_VERSION,
        lease: EdgeLease {
            lease_id: lease.lease_id.clone(),
            request_id: handle,
            epoch: lease.epoch,
            attempt: lease.attempt,
            expires_at_ms: lease.expires_at_ms,
        },
        execution_spec: ExecutionSpec {
            capability: job.request.capability.clone(),
            environment_id: job.request.environment_id.clone(),
            toolchain: environment.toolchain.clone(),
            allow_sorry: job.allow_sorry,
            memory_cap_mb,
            zram_cap_mb: profile.zram_cap_mb.min(profile.memory_tier.zram_mb()),
            fsize_cap_mb: MAX_FSIZE_CAP_MB,
            timeout_secs: job.schedule.timeout_secs,
            max_heartbeats: MAX_HEARTBEATS,
            delivery_mode: match job.mode {
                _ if draft => DeliveryMode::DraftDiagnostics,
                VerificationMode::QuorumDas => DeliveryMode::QuorumReceipt,
                _ => DeliveryMode::KproofUploadUnder16Mb,
            },
        },
        dependency_plan: DependencyPlan {
            base_packs: environment.base_packs.clone(),
            ..DependencyPlan::default()
        },
        target_payload: TargetPayload {
            assembled_lean_source_zst_b64: STANDARD.encode(source),
            target_module: payload.target_module.clone(),
            target_constants: guarded.target_constants,
            frozen_type_check_snippet: Some(guarded.frozen_type_check_snippet),
        },
    }
    .encode()
    .map_err(|_| Refusal::Fault("assignment_not_encodable".into()))
}
