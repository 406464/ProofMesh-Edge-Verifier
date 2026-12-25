//! Versioned offline request, execution lease, and receipt protocol (`#1`/`#3`).
//!
//! Execution leases are strictly separate from PM user work leases. Lease IDs
//! use an opaque, fixed-width hexadecimal counter (`lease-<16 hex>`) so they
//! can never exceed identifier length limits or collide on `:` separators.

use crate::lane::{valid_module_name, valid_required_modules, LeanLane};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt};

/// Admission depends on permitted imports even when the submitted text does
/// not currently use them. Callers with missing metadata must assume Mathlib.
pub fn needs_mathlib<'a>(imports: impl IntoIterator<Item = &'a String>) -> bool {
    imports
        .into_iter()
        .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
}

pub const SCHEMA_VERSION: u8 = 1;
pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const MAX_PREVIEW_BYTES: usize = 16_384;
pub const MAX_DETAIL_LEN: usize = 4_096;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
pub const MAX_ATTEMPTS_LIMIT: u32 = 32;
pub const MAX_QUEUE_JOBS: usize = 4_096;
pub const MAX_QUEUE_RECEIPTS: usize = 4_096;
pub const MAX_QUEUE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const LEASE_ID_PREFIX: &str = "lease-";
pub const LEASE_ID_LEN: usize = 22;
/// The Host rejects larger `/v1/*` answers.
pub const MAX_RESPONSE_BYTES: usize = 262_144;
/// Limit of an encoded [`LeanPayload`], and therefore of the request body.
pub const MAX_LEAN_PAYLOAD_BYTES: usize = 2_621_440;
pub const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SIGNATURES: usize = 128;
pub const MAX_SIGNATURE_BYTES: usize = 16_384;
pub const MAX_ALLOWED_IMPORTS: usize = 256;
/// Limit of a same-host plan file, including its final newline.
pub const MAX_PLAN_BYTES: usize = 2 * 1024 * 1024;
pub const DRAFT_CAPABILITY: &str = "lean4:l1-draft";

/// Canonical capability matrix aligned with `ProofMesh-Bench-Lean4` and
/// `ProofMesh-Bench-725`.
pub const PARITY_CAPABILITIES: [&str; 7] = [
    "lean4:l1",
    "lean4:l1-glue",
    "lean4:axioms",
    "lean4:module-build",
    "lean4:l2",
    "lean4:certificate",
    "lab725:holdout-check",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub message: String,
}

impl ProtocolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProtocolError {}

/// Validate protocol identifier strings (`1..=128` ASCII bytes).
pub fn is_valid_identifier(value: &str) -> bool {
    (1..=MAX_IDENTIFIER_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
}

/// The Host additionally refuses `.` and `..` as a worker identity.
pub fn is_valid_worker_id(value: &str) -> bool {
    is_valid_identifier(value) && !matches!(value, "." | "..")
}

/// Pinned toolchain: `leanprover/lean4:v<major>.<minor>.<patch>[-rc<n>]`.
pub fn is_valid_lean_toolchain(value: &str) -> bool {
    let number =
        |part: &str| (1..=6).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    let Some(version) = value.strip_prefix("leanprover/lean4:v") else {
        return false;
    };
    let (core, rc) = match version.split_once("-rc") {
        Some((core, rc)) => (core, Some(rc)),
        None => (version, None),
    };
    core.split('.').count() == 3 && core.split('.').all(number) && rc.is_none_or(number)
}

/// Submit tokens and receipt keys: at least 32 printable ASCII characters, and not
/// a personal access token configured by mistake.
pub fn is_valid_secret(value: &str) -> bool {
    value.len() >= 32 && value.bytes().all(|b| b.is_ascii_graphic()) && !value.starts_with("pmt_")
}

/// Capabilities whose receipts may name any worker. All others must name the
/// configured canonical worker.
pub fn is_formal_l1(capability: &str) -> bool {
    matches!(capability, "lean4:l1" | "lean4:l1-glue")
}

/// Cut `detail` to [`MAX_DETAIL_LEN`] bytes without splitting a character.
pub fn truncate_detail(detail: &str) -> &str {
    if detail.len() <= MAX_DETAIL_LEN {
        return detail;
    }
    let mut end = MAX_DETAIL_LEN;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    &detail[..end]
}

/// Prepare tool output for a receipt: trim it, mask `pmt_*` access tokens and keep
/// it within [`MAX_DETAIL_LEN`]. A token cut by the limit still starts with its
/// prefix, so it is masked like a whole one.
pub fn sanitize_detail(raw: &str) -> Option<String> {
    const PREFIX: &str = "pmt_";
    let mut out = String::new();
    let mut rest = truncate_detail(raw.trim());
    while let Some((before, token)) = rest.split_once(PREFIX) {
        out.push_str(before);
        out.push_str("pmt_[REDACTED]");
        rest =
            token.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    }
    out.push_str(rest);
    let detail = truncate_detail(&out).trim_end();
    (!detail.is_empty()).then(|| detail.to_owned())
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Format an opaque, bounded lease identifier (`lease-<16 lowercase hex>`).
pub fn format_lease_id(seq: u64) -> String {
    format!("{LEASE_ID_PREFIX}{seq:016x}")
}

/// Parse and validate an opaque lease identifier, returning its sequence number.
pub fn parse_lease_id_seq(value: &str) -> Option<u64> {
    if value.len() != LEASE_ID_LEN {
        return None;
    }
    let hex = value.strip_prefix(LEASE_ID_PREFIX)?;
    if !hex
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let seq = u64::from_str_radix(hex, 16).ok()?;
    (seq >= 1).then_some(seq)
}

pub fn is_valid_lease_id(value: &str) -> bool {
    parse_lease_id_seq(value).is_some()
}

/// Versioned verification request binding project, workbench, work item,
/// delivery, capability, environment, and content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: u8,
    pub request_id: String,
    pub project_id: String,
    pub bench_id: String,
    pub manifest_version: String,
    pub work_id: String,
    pub work_version: u64,
    pub delivery_id: String,
    pub capability: String,
    pub environment_id: String,
    pub content_sha256: String,
}

impl Request {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 {
            return Err(ProtocolError::new("work_version must be >= 1"));
        }
        for (name, value) in [
            ("request_id", self.request_id.as_str()),
            ("project_id", self.project_id.as_str()),
            ("bench_id", self.bench_id.as_str()),
            ("manifest_version", self.manifest_version.as_str()),
            ("work_id", self.work_id.as_str()),
            ("delivery_id", self.delivery_id.as_str()),
            ("capability", self.capability.as_str()),
            ("environment_id", self.environment_id.as_str()),
        ] {
            if !is_valid_identifier(value) {
                return Err(ProtocolError::new(format!("invalid {name}")));
            }
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "content_sha256 must be 64 lowercase hex characters",
            ));
        }
        Ok(())
    }
}

/// Execution lease held by a verification worker, independent of PM work leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLease {
    pub lease_id: String,
    pub request_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub acquired_at: u64,
    pub expires_at: u64,
}

impl ExecutionLease {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid opaque lease_id"));
        }
        if !is_valid_identifier(&self.request_id) {
            return Err(ProtocolError::new("invalid lease request_id"));
        }
        if !is_valid_worker_id(&self.worker_id) {
            return Err(ProtocolError::new("invalid lease worker_id"));
        }
        if self.epoch == 0 {
            return Err(ProtocolError::new("lease epoch must be >= 1"));
        }
        if self.attempt == 0 {
            return Err(ProtocolError::new("lease attempt must be >= 1"));
        }
        if self.expires_at <= self.acquired_at {
            return Err(ProtocolError::new(
                "lease expires_at must be strictly greater than acquired_at",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    NotRun,
    Passed,
    Failed,
    InfraFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    ProofRejected,
    ResourceLimit,
    Timeout,
    Environment,
}

/// Verification receipt bound to all request fields plus execution lease metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u8,
    pub request_id: String,
    pub project_id: String,
    pub bench_id: String,
    pub manifest_version: String,
    pub work_id: String,
    pub work_version: u64,
    pub delivery_id: String,
    pub capability: String,
    pub environment_id: String,
    pub content_sha256: String,
    pub lease_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub outcome: Outcome,
    #[serde(default)]
    pub failure_class: Option<FailureClass>,
    pub trusted: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

impl Receipt {
    /// Construct a receipt bound to a `Request` and its active `ExecutionLease`.
    pub fn from_request_and_lease(
        req: &Request,
        lease: &ExecutionLease,
        outcome: Outcome,
        failure_class: Option<FailureClass>,
        trusted: bool,
        detail: Option<String>,
    ) -> Self {
        Self {
            schema_version: req.schema_version,
            request_id: req.request_id.clone(),
            project_id: req.project_id.clone(),
            bench_id: req.bench_id.clone(),
            manifest_version: req.manifest_version.clone(),
            work_id: req.work_id.clone(),
            work_version: req.work_version,
            delivery_id: req.delivery_id.clone(),
            capability: req.capability.clone(),
            environment_id: req.environment_id.clone(),
            content_sha256: req.content_sha256.clone(),
            lease_id: lease.lease_id.clone(),
            worker_id: lease.worker_id.clone(),
            epoch: lease.epoch,
            attempt: lease.attempt,
            outcome,
            failure_class,
            trusted,
            detail,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported receipt schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 || self.epoch == 0 || self.attempt == 0 {
            return Err(ProtocolError::new(
                "work_version, epoch, and attempt must be >= 1",
            ));
        }
        for (name, value) in [
            ("request_id", self.request_id.as_str()),
            ("project_id", self.project_id.as_str()),
            ("bench_id", self.bench_id.as_str()),
            ("manifest_version", self.manifest_version.as_str()),
            ("work_id", self.work_id.as_str()),
            ("delivery_id", self.delivery_id.as_str()),
            ("capability", self.capability.as_str()),
            ("environment_id", self.environment_id.as_str()),
        ] {
            if !is_valid_identifier(value) {
                return Err(ProtocolError::new(format!("invalid receipt {name}")));
            }
        }
        if !is_valid_worker_id(&self.worker_id) {
            return Err(ProtocolError::new("invalid receipt worker_id"));
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "receipt content_sha256 must be 64 lowercase hex characters",
            ));
        }
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid receipt opaque lease_id"));
        }
        if let Some(detail) = &self.detail {
            if detail.len() > MAX_DETAIL_LEN {
                return Err(ProtocolError::new(format!(
                    "receipt detail exceeds {MAX_DETAIL_LEN} bytes"
                )));
            }
        }
        match self.outcome {
            Outcome::NotRun => {
                if self.failure_class.is_some() {
                    return Err(ProtocolError::new(
                        "not_run receipt must not carry failure_class",
                    ));
                }
                if self.trusted {
                    return Err(ProtocolError::new(
                        "not_run receipt cannot set trusted=true",
                    ));
                }
            }
            Outcome::Passed => {
                if self.failure_class.is_some() {
                    return Err(ProtocolError::new(
                        "passed receipt must not carry failure_class",
                    ));
                }
                if !self.trusted {
                    return Err(ProtocolError::new(
                        "passed receipt must come from a trusted executor",
                    ));
                }
            }
            Outcome::Failed => {
                if self.failure_class != Some(FailureClass::ProofRejected) {
                    return Err(ProtocolError::new(
                        "failed receipt requires failure_class=proof_rejected",
                    ));
                }
                if !self.trusted {
                    return Err(ProtocolError::new(
                        "failed verdict receipt must come from a trusted executor",
                    ));
                }
            }
            Outcome::InfraFault => {
                if !matches!(
                    self.failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::Environment
                    )
                ) {
                    return Err(ProtocolError::new(
                        "infra_fault receipt requires resource_limit, timeout, or environment",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn matches_request(&self, req: &Request) -> bool {
        self.schema_version == req.schema_version
            && self.request_id == req.request_id
            && self.project_id == req.project_id
            && self.bench_id == req.bench_id
            && self.manifest_version == req.manifest_version
            && self.work_id == req.work_id
            && self.work_version == req.work_version
            && self.delivery_id == req.delivery_id
            && self.capability == req.capability
            && self.environment_id == req.environment_id
            && self.content_sha256 == req.content_sha256
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Body of `POST /v1/enqueue-lean`. Only data crosses this boundary; executable
/// and workspace paths are not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanPayload {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    /// Absent means unknown, which is not the same as empty: see
    /// [`LeanPayload::requires_mathlib`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    /// Modules the executor must have installed. Only for `lean4:l1`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
    /// Used to keep submitters from verifying their own work. Merges, replans and
    /// v4 deliveries do not carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitter_member_id: Option<String>,
}

impl LeanPayload {
    /// Unknown imports count as Mathlib, so memory is never underestimated.
    pub fn requires_mathlib(&self) -> bool {
        self.allowed_imports.as_ref().is_none_or(needs_mathlib)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.request.validate()?;
        let lane = LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            .ok_or_else(|| ProtocolError::new("unsupported capability for lean payload"))?;
        if self.allow_sorry && !lane.is_draft() {
            return Err(ProtocolError::new(
                "allow_sorry is only permitted for lean4:l1-draft",
            ));
        }
        if let Some(member) = &self.submitter_member_id {
            if !(1..=64).contains(&member.len()) || !member.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(ProtocolError::new("invalid submitter_member_id"));
            }
        }
        if self.source.is_empty()
            || self.source.len() > MAX_SOURCE_BYTES
            || self.source.as_bytes().contains(&0)
        {
            return Err(ProtocolError::new("invalid lean source"));
        }
        if hex::encode(Sha256::digest(self.source.as_bytes())) != self.request.content_sha256 {
            return Err(ProtocolError::new("source sha256 mismatch"));
        }
        if self.signatures.len() > MAX_SIGNATURES
            || self.signatures.iter().any(|sig| {
                sig.trim().is_empty()
                    || sig.len() > MAX_SIGNATURE_BYTES
                    || sig.as_bytes().contains(&0)
            })
            || !lane.valid_target(self.target_module.as_deref(), &self.signatures)
        {
            return Err(ProtocolError::new("invalid signatures"));
        }
        if self.allowed_imports.as_ref().is_some_and(|imports| {
            imports.len() > MAX_ALLOWED_IMPORTS
                || !imports.iter().all(|m| valid_module_name(m))
                || (lane.is_build() && !imports.is_empty())
        }) {
            return Err(ProtocolError::new("invalid allowed_imports"));
        }
        if !self.required_modules.is_empty()
            && (self.request.capability != "lean4:l1"
                || !valid_required_modules(&self.required_modules)
                || self
                    .allowed_imports
                    .as_ref()
                    .is_none_or(|imports| !self.required_modules.is_subset(imports)))
        {
            return Err(ProtocolError::new("invalid required_modules"));
        }
        Ok(())
    }
}

/// File name of the same-host plan of a request, relative to the plan directory.
pub fn plan_file_name(request_id: &str) -> String {
    format!(
        "{}.json",
        hex::encode(Sha256::digest(request_id.as_bytes()))
    )
}

/// Absolute path without parent components. Checked as text because the plan was
/// written by the Host and is never opened through these paths here.
fn is_safe_abs_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    let absolute = value.starts_with('/')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'));
    absolute
        && value.len() <= 4_096
        && !value.contains('\0')
        && !value.split(['/', '\\']).any(|part| part == "..")
}

const DEFAULT_PLAN_TIMEOUT_SECS: u64 = 180;
const MAX_PLAN_TIMEOUT_SECS: u64 = 600;
const DEFAULT_PLAN_MEMORY_MB: u32 = 1_024;
const MATHLIB_PLAN_MEMORY_MB: u32 = 8_192;

fn default_plan_timeout() -> u64 {
    DEFAULT_PLAN_TIMEOUT_SECS
}

/// Same-host plan written by the Host for `POST /v1/enqueue`. The toolchain paths
/// describe the Host machine and must not be forwarded to edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanPlan {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lake: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    pub lean: String,
    pub directory: String,
    pub revision: String,
    pub toolchain: String,
    pub manifest_sha256: String,
    #[serde(default = "default_plan_timeout")]
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u16>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
}

impl LeanPlan {
    /// Parse a plan file and check it against the envelope that announced it.
    pub fn parse(bytes: &[u8], expected: &Request) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_PLAN_BYTES {
            return Err(ProtocolError::new("lean plan exceeds the size limit"));
        }
        // The serde message may quote file content, so it is dropped.
        let plan: Self = serde_json::from_slice(bytes)
            .map_err(|_| ProtocolError::new("lean plan is not valid JSON of the expected shape"))?;
        plan.validate(expected)?;
        Ok(plan)
    }

    pub fn validate(&self, expected: &Request) -> Result<(), ProtocolError> {
        if self.request != *expected {
            return Err(ProtocolError::new("lean plan belongs to another request"));
        }
        self.to_payload().validate()?;
        if !is_safe_abs_path(&self.lean)
            || !is_safe_abs_path(&self.directory)
            || !self.lake.as_deref().is_none_or(is_safe_abs_path)
        {
            return Err(ProtocolError::new("lean plan paths must be absolute"));
        }
        let revision_ok = self.revision.len() == 40
            && self
                .revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !revision_ok
            || !is_valid_lean_toolchain(&self.toolchain)
            || !is_valid_sha256_hex(&self.manifest_sha256)
        {
            return Err(ProtocolError::new("invalid lean plan baseline"));
        }
        if !(1..=MAX_PLAN_TIMEOUT_SECS).contains(&self.timeout_secs)
            || !self.memory_mb.is_none_or(|mb| (256..=32_768).contains(&mb))
            || !self.threads.is_none_or(|n| (1..=64).contains(&n))
        {
            return Err(ProtocolError::new("lean plan limits are out of range"));
        }
        Ok(())
    }

    /// Requested memory, raised to what Mathlib needs when it is importable.
    pub fn effective_memory_mb(&self) -> u32 {
        let requested = self.memory_mb.unwrap_or(DEFAULT_PLAN_MEMORY_MB);
        if self.allowed_imports.as_ref().is_none_or(needs_mathlib) {
            requested.max(MATHLIB_PLAN_MEMORY_MB)
        } else {
            requested
        }
    }

    /// The part of the plan that is independent of the Host machine. Plans carry
    /// neither a submitter nor required modules.
    pub fn to_payload(&self) -> LeanPayload {
        LeanPayload {
            request: self.request.clone(),
            source: self.source.clone(),
            signatures: self.signatures.clone(),
            allowed_imports: self.allowed_imports.clone(),
            required_modules: BTreeSet::new(),
            target_module: self.target_module.clone(),
            allow_sorry: self.allow_sorry,
            submitter_member_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnqueueStatus {
    Enqueued,
    Replayed,
}

/// Successful answer of both enqueue endpoints, sent with HTTP 200.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnqueueAck {
    pub status: EnqueueStatus,
    pub request_id: String,
    /// Present for formal jobs; the Host ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enqueue_seq: Option<u64>,
}

/// Body of `POST /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    pub request_id: String,
}

/// Job states the Host understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Leased,
    Completed,
    Exhausted,
}

/// States of the job table. Convert to [`JobState`] before answering the Host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InternalJobState {
    Queued,
    Leased,
    VerifyingCentral,
    AwaitingQuorum,
    Completed,
    Exhausted,
}

impl From<InternalJobState> for JobState {
    fn from(state: InternalJobState) -> Self {
        match state {
            InternalJobState::Queued => Self::Queued,
            InternalJobState::Leased
            | InternalJobState::VerifyingCentral
            | InternalJobState::AwaitingQuorum => Self::Leased,
            InternalJobState::Completed => Self::Completed,
            InternalJobState::Exhausted => Self::Exhausted,
        }
    }
}

/// A receipt as sent to the Host. `mac` covers the bytes of `payload` exactly as
/// they are, so `payload` must never be re-serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub payload: String,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// Unsigned verdict of a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftResult {
    pub outcome: Outcome,
    pub failure_class: Option<FailureClass>,
    pub detail: Option<String>,
    pub worker_id: String,
}

impl DraftResult {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let consistent = match self.outcome {
            Outcome::Passed => self.failure_class.is_none(),
            Outcome::Failed => self.failure_class == Some(FailureClass::ProofRejected),
            Outcome::InfraFault => self
                .failure_class
                .is_some_and(|class| class != FailureClass::ProofRejected),
            Outcome::NotRun => false,
        };
        if !consistent {
            return Err(ProtocolError::new("inconsistent draft outcome"));
        }
        if self
            .detail
            .as_ref()
            .is_some_and(|d| d.len() > MAX_DETAIL_LEN)
        {
            return Err(ProtocolError::new("draft detail is too long"));
        }
        if !is_valid_worker_id(&self.worker_id) {
            return Err(ProtocolError::new("invalid draft worker_id"));
        }
        Ok(())
    }
}

/// Answer of `POST /v1/status`. Unknown fields are ignored when reading, because
/// the previous verifier adds some that the Host does not use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    pub request: Request,
    pub state: JobState,
    pub attempts: u32,
    /// Always serialized, as `null` when absent.
    pub signed: Option<SignedReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_result: Option<DraftResult>,
}

impl StatusView {
    /// A job without a verdict: queued, running or exhausted.
    pub fn unsettled(request: Request, state: JobState, attempts: u32) -> Self {
        Self {
            request,
            state,
            attempts,
            signed: None,
            draft_result: None,
        }
    }

    pub fn draft(request: Request, attempts: u32, result: DraftResult) -> Self {
        Self {
            request,
            state: JobState::Completed,
            attempts,
            signed: None,
            draft_result: Some(result),
        }
    }

    pub fn signed(request: Request, attempts: u32, signed: SignedReceipt) -> Self {
        Self {
            request,
            state: JobState::Completed,
            attempts,
            signed: Some(signed),
            draft_result: None,
        }
    }

    /// Check the invariants the Host relies on. The MAC itself needs the key and is
    /// checked by the signer.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.request.validate()?;
        let draft = self.request.capability == DRAFT_CAPABILITY;
        match (&self.signed, &self.draft_result) {
            (None, None) if self.state != JobState::Completed => Ok(()),
            (None, Some(result)) if draft && self.state == JobState::Completed => result.validate(),
            (Some(signed), None) if !draft && self.state == JobState::Completed => {
                if !is_valid_sha256_hex(&signed.mac)
                    || !signed.kid.as_deref().is_none_or(is_valid_identifier)
                {
                    return Err(ProtocolError::new("invalid receipt signature fields"));
                }
                let receipt: Receipt = serde_json::from_str(&signed.payload)
                    .map_err(|_| ProtocolError::new("signed payload is not a receipt"))?;
                receipt.validate()?;
                if !receipt.matches_request(&self.request) {
                    return Err(ProtocolError::new("receipt belongs to another request"));
                }
                if receipt.attempt != self.attempts {
                    return Err(ProtocolError::new("receipt attempt differs from attempts"));
                }
                Ok(())
            }
            _ => Err(ProtocolError::new("status fields do not fit the state")),
        }
    }

    /// Validate and serialize an answer the Host will accept.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|_| ProtocolError::new("status is not serializable"))?;
        if bytes.len() >= MAX_RESPONSE_BYTES {
            return Err(ProtocolError::new("status exceeds the response limit"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
#[path = "pm_v1_tests.rs"]
mod tests;
