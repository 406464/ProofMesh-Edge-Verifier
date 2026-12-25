//! The Host's own receipt verifier, used as the judge of `compat_pm_host_e2e`.
//!
//! Every item below the imports is copied unchanged from ProofMesh commit
//! 42f7ba38ac8bab770290655664d4553bd2bb08de,
//! rust/crates/pm-service/src/verifier/client.rs, lines
//! 20-20, 108-123, 125-127, 129-145, 147-171, 215-221, 255-263, 265-416.
//! Do not adapt it to make a test pass; replace it with a newer upstream copy instead.
//! `super::is_lean_l1_capability` and `DomainError` live in the parent file.
use super::pm_domain::DomainError;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeSet;

const SIGNING_DOMAIN: &[u8] = b"pm-verifier-v1\n";

/// 11-field request envelope matching `pm-verifier-contract::protocol::Request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierRequestEnvelope {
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

fn is_false(value: &bool) -> bool {
    !*value
}

/// Data-only Lean verification payload sent to `POST /v1/enqueue-lean` or
/// merged with local `SameHostPlanConfig` into `PM_VERIFY_PLANS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierLeanPayload {
    pub request: VerifierRequestEnvelope,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default)]
    pub allowed_imports: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitter_member_id: Option<String>,
}

/// Reconciled status of a unified `pm-verifier-server` job after HMAC and
/// 11-field binding verification (for formal jobs) or unsigned draft
/// extraction (for `lean4:l1-draft` jobs).
#[derive(Debug, Clone, PartialEq)]
pub enum TrustedJobStatus {
    Pending {
        state: String,
    },
    Completed {
        outcome: String,
        trusted: bool,
        failure_class: Option<String>,
        verified: bool,
        receipt_json: Value,
    },
    /// Unsigned draft elaboration verdict (`capability == "lean4:l1-draft"`).
    /// NEVER carries `verified = true` or HMAC signing authority.
    DraftCompleted {
        outcome: String,
        failure_class: Option<String>,
        detail: Option<String>,
        worker_id: Option<String>,
    },
    Exhausted,
}

pub fn is_valid_verifier_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

fn valid_lease_id(value: &str) -> bool {
    value.strip_prefix("lease-").is_some_and(|seq| {
        seq.len() == 16
            && seq
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && seq != "0000000000000000"
    })
}

/// Verifies a `/v1/status` response from `pm-verifier-server` against the
/// expected 11-field request, trusted worker identity, and HMAC-SHA256 signing
/// keys (primary + optional rotated fallback keys).
pub fn verify_signed_status(
    view: &Value,
    expected_request: &VerifierRequestEnvelope,
    keys: &[&str],
    expected_worker_id: &str,
) -> Result<TrustedJobStatus, DomainError> {
    let expected_val = serde_json::to_value(expected_request)
        .map_err(|err| DomainError::Internal(format!("serialize expected request: {err}")))?;
    if view["request"] != expected_val {
        return Err(DomainError::Internal(
            "external verifier status request binding mismatch".into(),
        ));
    }
    let state = view["state"]
        .as_str()
        .ok_or_else(|| DomainError::Internal("external verifier missing state".into()))?;
    match state {
        "queued" | "leased" if view["signed"].is_null() => {
            return Ok(TrustedJobStatus::Pending {
                state: state.to_owned(),
            });
        }
        "exhausted" if view["signed"].is_null() => return Ok(TrustedJobStatus::Exhausted),
        "completed" if expected_request.capability == "lean4:l1-draft" => {
            if !view["signed"].is_null() {
                return Err(DomainError::Internal(
                    "draft verification status must never carry a signed receipt".into(),
                ));
            }
            let draft = view["draft_result"].as_object().ok_or_else(|| {
                DomainError::Internal("external verifier missing draft_result".into())
            })?;
            let outcome = draft
                .get("outcome")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DomainError::Internal("external verifier draft_result missing outcome".into())
                })?
                .to_owned();
            let failure_class = draft
                .get("failure_class")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let detail = draft
                .get("detail")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let worker_id = draft
                .get("worker_id")
                .and_then(Value::as_str)
                .filter(|id| is_valid_verifier_identifier(id))
                .map(ToOwned::to_owned);
            return Ok(TrustedJobStatus::DraftCompleted {
                outcome,
                failure_class,
                detail,
                worker_id,
            });
        }
        "completed" => {}
        _ => {
            return Err(DomainError::Internal(
                "external verifier returned unexpected state".into(),
            ));
        }
    }
    let payload = view["signed"]["payload"]
        .as_str()
        .ok_or_else(|| DomainError::Internal("external verifier missing signed payload".into()))?;
    let mac_hex = view["signed"]["mac"]
        .as_str()
        .ok_or_else(|| DomainError::Internal("external verifier missing signed mac".into()))?;
    let tag = hex::decode(mac_hex)
        .map_err(|_| DomainError::Internal("external verifier returned invalid mac hex".into()))?;

    let authenticated = keys.iter().any(|key| {
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).is_ok_and(|mut mac| {
            mac.update(SIGNING_DOMAIN);
            mac.update(payload.as_bytes());
            mac.verify_slice(&tag).is_ok()
        })
    });
    if !authenticated {
        return Err(DomainError::Internal(
            "external verifier receipt HMAC authentication failed".into(),
        ));
    }

    let receipt: Value = serde_json::from_str(payload).map_err(|_| {
        DomainError::Internal("external verifier signed payload is not JSON".into())
    })?;
    let fields = expected_val
        .as_object()
        .ok_or_else(|| DomainError::Internal("expected request is not an object".into()))?;
    let worker_matches = if expected_worker_id == "*"
        && super::is_lean_l1_capability(&expected_request.capability)
    {
        receipt["worker_id"]
            .as_str()
            .is_some_and(is_valid_verifier_identifier)
    } else {
        receipt["worker_id"].as_str() == Some(expected_worker_id)
    };
    if fields.len() != 11
        || !fields.iter().all(|(k, v)| receipt.get(k) == Some(v))
        || !worker_matches
        || receipt["epoch"].as_u64().unwrap_or(0) == 0
        || !receipt["lease_id"].as_str().is_some_and(valid_lease_id)
        || !matches!(receipt["attempt"].as_u64(), Some(1..=0xffff_ffff))
        || !(receipt["failure_class"].is_null() || receipt["failure_class"].is_string())
        || receipt["attempt"] != view["attempts"]
    {
        return Err(DomainError::Internal(
            "external verifier receipt binding mismatch".into(),
        ));
    }

    let outcome = receipt["outcome"]
        .as_str()
        .ok_or_else(|| DomainError::Internal("external verifier receipt missing outcome".into()))?
        .to_owned();
    let trusted = receipt["trusted"]
        .as_bool()
        .ok_or_else(|| DomainError::Internal("external verifier receipt missing trusted".into()))?;
    let failure_class = receipt["failure_class"].as_str().map(ToOwned::to_owned);

    let verified = match (outcome.as_str(), trusted, failure_class.as_deref()) {
        // Lab Runner passes are valid experiment outcomes, not verified proofs.
        ("passed", true, None) => super::is_lean_l1_capability(&expected_request.capability),
        ("failed", true, Some("proof_rejected")) => false,
        ("not_run", false, None)
        | ("infra_fault", _, Some("resource_limit" | "timeout" | "environment")) => false,
        _ => {
            return Err(DomainError::Internal(
                "external verifier receipt has invalid outcome/trust combination".into(),
            ));
        }
    };

    Ok(TrustedJobStatus::Completed {
        outcome,
        trusted,
        failure_class,
        verified,
        receipt_json: receipt,
    })
}
