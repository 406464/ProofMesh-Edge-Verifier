//! Turns a claimed job into the message a node executes.

use super::strategy_b::ResolvedDependencies;
use super::{EDGE_ATTEMPT, EDGE_EPOCH};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::edge_v2::{
    ClaimAssignment, DeliveryMode, DependencyPlan, EdgeLease, EdgeMessage, ExecutionSpec, PackRef,
    TargetPayload, EDGE_PROTOCOL_VERSION, MAX_FSIZE_CAP_MB,
};
use pmev_contract::pm_v1::{FailureClass, LeanPayload, DRAFT_CAPABILITY};
use pmev_contract::tier::{home_sandbox_cap_mb, MemoryTier};
use pmev_store::{ClaimedJob, WorkerProfile};
use serde::Deserialize;

use crate::dag_driver::{DagDriver, DagDriverError};

/// Only the durable order reconstructed by the driver may supply DAG imports.
pub(super) fn dag_dependencies(
    driver: &DagDriver,
    claimed: &ClaimedJob,
    payload: &LeanPayload,
    environment: &EdgeEnvironment,
) -> Result<ResolvedDependencies, DagDriverError> {
    if claimed.job.lane_id != driver.lane_id()
        || claimed.job.request != payload.request
        || claimed.lease.request_id != payload.request.request_id
        || claimed.job.allow_sorry
        || claimed.job.schedule.canary_kind.is_some()
    {
        return Err(DagDriverError::Config("DAG job scope mismatch"));
    }
    let bundle = driver.checked_dispatch(payload, &environment.dag_scope())?;
    Ok(ResolvedDependencies {
        precompiled_modules: vec![],
        compile_from_source_modules: bundle.source_modules,
        decisions: vec![],
    })
}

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
    /// Optional signed community/project extension packs used by Strategy-B (D38).
    #[serde(default)]
    pub extension_packs: Vec<PackRef>,
}

impl EdgeEnvironment {
    /// Exclude temporary transport URLs and peers. Bind immutable content and order.
    pub fn dag_scope(&self) -> String {
        let roots: Vec<_> = self
            .base_packs
            .iter()
            .map(|pack| (&pack.pack_id, &pack.bao_root, pack.size))
            .collect();
        let bytes = serde_json::to_vec(&(&self.toolchain, roots)).expect("serializable scope");
        blake3::hash(&bytes).to_hex().to_string()
    }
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
#[allow(dead_code)]
pub fn assemble(
    claimed: &ClaimedJob,
    handle: String,
    payload: &LeanPayload,
    environment: &EdgeEnvironment,
    profile: &WorkerProfile,
    memory_cap_mb: u32,
) -> Result<Vec<u8>, Refusal> {
    assemble_with_dependencies(
        claimed,
        handle,
        payload,
        environment,
        profile,
        memory_cap_mb,
        None,
    )
}

/// Assemble and encode a [`ClaimAssignment`] with an optional Strategy-B dependency plan
/// resolved via [`super::strategy_b::plan_dependencies`].
#[allow(dead_code)]
pub fn assemble_with_dependencies(
    claimed: &ClaimedJob,
    handle: String,
    payload: &LeanPayload,
    environment: &EdgeEnvironment,
    profile: &WorkerProfile,
    memory_cap_mb: u32,
    extra_plan: Option<ResolvedDependencies>,
) -> Result<Vec<u8>, Refusal> {
    build_assignment_with_dependencies(
        claimed,
        handle,
        payload,
        environment,
        profile,
        memory_cap_mb,
        extra_plan,
    )?
    .encode()
    .map_err(|_| Refusal::Fault("assignment_not_encodable".into()))
}

/// Build an unencoded [`ClaimAssignment`] with an optional Strategy-B dependency plan
/// so callers may enrich `dependency_plan` (for example with D37 `p2p_peers`) prior to
/// validation and wire encoding.
///
/// When `payload.required_modules` is non-empty and `extra_plan` is `None`, the job
/// is refused with `dependency_unavailable` so a missing import can never masquerade
/// as a bad proof.
pub fn build_assignment_with_dependencies(
    claimed: &ClaimedJob,
    handle: String,
    payload: &LeanPayload,
    environment: &EdgeEnvironment,
    profile: &WorkerProfile,
    memory_cap_mb: u32,
    extra_plan: Option<ResolvedDependencies>,
) -> Result<ClaimAssignment, Refusal> {
    if payload.request.capability == pmev_scheduler::dag_l2::MODULE_CAPABILITY
        && (extra_plan.is_none()
            || payload.target_module.is_none()
            || !payload.required_modules.is_empty()
            || payload.allow_sorry)
    {
        return Err(Refusal::Fault("dag_dispatch_unavailable".into()));
    }
    if !payload.required_modules.is_empty() && extra_plan.is_none() {
        // Project modules cannot be satisfied without a resolved Strategy-B plan.
        // Without them the compile would fail on an import and look like a bad proof.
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
    let (precompiled_modules, compile_from_source_modules) = match extra_plan {
        Some(plan) => (plan.precompiled_modules, plan.compile_from_source_modules),
        None => (Vec::new(), Vec::new()),
    };
    let (job, lease) = (&claimed.job, &claimed.lease);
    let draft = job.request.capability == DRAFT_CAPABILITY;
    Ok(ClaimAssignment {
        protocol_version: EDGE_PROTOCOL_VERSION,
        lease: EdgeLease {
            lease_id: lease.lease_id.clone(),
            request_id: handle,
            epoch: EDGE_EPOCH,
            attempt: EDGE_ATTEMPT,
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
            delivery_mode: if draft {
                DeliveryMode::DraftDiagnostics
            } else {
                DeliveryMode::KproofUploadUnder16Mb
            },
        },
        dependency_plan: DependencyPlan {
            base_packs: environment.base_packs.clone(),
            precompiled_modules,
            compile_from_source_modules,
        },
        target_payload: TargetPayload {
            assembled_lean_source_zst_b64: STANDARD.encode(source),
            target_module: payload.target_module.clone(),
            target_constants: guarded.target_constants,
            frozen_type_check_snippet: Some(guarded.frozen_type_check_snippet),
        },
    })
}
