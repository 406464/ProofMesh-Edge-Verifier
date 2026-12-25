//! Votes on certificates that stay on the workers, and random recalls of them.
use crate::{
    convert::{after, check, enum_text, int, parse_enum, small, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
};
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_lease_id, is_valid_sha256_hex};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

/// What a voter claims about its local certificate. All digests are 64 lowercase
/// hex characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteEvidence {
    pub kproof_sha256: String,
    pub kproof_size_bytes: u64,
    pub bao_root_hash: String,
    pub public_olean_sha256: String,
    /// Digest of the canonical receipt summary. Not of the receipt file, which holds
    /// local paths and differs between machines, see decision D17.
    pub local_receipt_hash: String,
}

impl VoteEvidence {
    pub(crate) fn validate(&self) -> Result<()> {
        check(
            [
                &self.kproof_sha256,
                &self.bao_root_hash,
                &self.public_olean_sha256,
                &self.local_receipt_hash,
            ]
            .into_iter()
            .all(|digest| is_valid_sha256_hex(digest)),
            "invalid vote digest",
        )?;
        check(self.kproof_size_bytes >= 1, "invalid kproof size")?;
        int(self.kproof_size_bytes).map(drop)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumVote {
    pub lease_id: String,
    pub worker_id: String,
    pub member_id: String,
    pub ip_prefix_16: String,
    pub evidence: VoteEvidence,
    pub voted_at_ms: u64,
}

/// Votes count as equal when receipt and public interface agree. The certificates
/// themselves may differ between machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteTally {
    pub votes: u32,
    /// Votes equal to the one asked about, including it.
    pub agreeing: u32,
    pub required: u32,
    pub max_votes: u32,
}

pub(crate) struct Voter<'a> {
    pub job_id: i64,
    pub lease_id: &'a str,
    pub worker_id: &'a str,
    pub member_id: &'a str,
    pub ip_prefix_16: &'a str,
}

pub(crate) fn tally(conn: &Connection, job_id: i64, lease_id: &str) -> Result<VoteTally> {
    Ok(conn
        .prepare_cached(
            "SELECT (SELECT COUNT(*) FROM quorum_votes v WHERE v.job_id = j.job_id),
                    (SELECT COUNT(*) FROM quorum_votes v JOIN quorum_votes mine
                       ON mine.lease_id = ?2 AND mine.job_id = v.job_id
                      AND mine.local_receipt_hash = v.local_receipt_hash
                      AND mine.public_olean_sha256 = v.public_olean_sha256
                     WHERE v.job_id = j.job_id),
                    j.quorum_required, j.quorum_max_votes
             FROM jobs j WHERE j.job_id = ?1",
        )?
        .query_row(params![job_id, lease_id], |r| {
            Ok(VoteTally {
                votes: small(r.get(0)?),
                agreeing: small(r.get(1)?),
                required: small(r.get(2)?),
                max_votes: small(r.get(3)?),
            })
        })?)
}

/// Store a vote and turn the job into a quorum job on the first one. The quorum
/// size given with the first vote stays in force.
pub(crate) fn record_vote(
    conn: &Connection,
    voter: &Voter<'_>,
    evidence: &VoteEvidence,
    (required, max_votes): (u32, u32),
    now: i64,
) -> Result<VoteTally> {
    conn.prepare_cached(
        "UPDATE jobs SET verification_mode = 'quorum_das', quorum_required = ?2, quorum_max_votes = ?3
         WHERE job_id = ?1 AND verification_mode <> 'quorum_das'",
    )?
    .execute(params![voter.job_id, required, max_votes])?;
    conn.prepare_cached(
        "INSERT INTO quorum_votes (lease_id, job_id, worker_id, member_id, ip_prefix_16,
            kproof_sha256, local_receipt_hash, public_olean_sha256, bao_root_hash,
            kproof_size_bytes, voted_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        voter.lease_id,
        voter.job_id,
        voter.worker_id,
        voter.member_id,
        voter.ip_prefix_16,
        evidence.kproof_sha256,
        evidence.local_receipt_hash,
        evidence.public_olean_sha256,
        evidence.bao_root_hash,
        int(evidence.kproof_size_bytes)?,
        now,
    ])?;
    tally(conn, voter.job_id, voter.lease_id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditState {
    Pending,
    Passed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSpotAudit {
    pub audit_id: String,
    /// Lease of the vote being audited.
    pub lease_id: String,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub deadline_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotAudit {
    pub audit_id: String,
    pub lease_id: String,
    pub lane_id: String,
    pub request_id: String,
    pub worker_id: String,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub state: AuditState,
    pub deadline_ms: u64,
}

impl Store {
    pub fn quorum_votes(&self, lane_id: &str, request_id: &str) -> Result<Vec<QuorumVote>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT v.lease_id, v.worker_id, v.member_id, v.ip_prefix_16, v.kproof_sha256,
                        v.kproof_size_bytes, v.bao_root_hash, v.public_olean_sha256,
                        v.local_receipt_hash, v.voted_at_ms
                 FROM quorum_votes v JOIN jobs j USING (job_id)
                 WHERE j.lane_id = ?1 AND j.request_id = ?2 ORDER BY v.lease_id",
            )?;
            let rows = stmt.query_map([lane_id, request_id], |r| {
                Ok(QuorumVote {
                    lease_id: r.get(0)?,
                    worker_id: r.get(1)?,
                    member_id: r.get(2)?,
                    ip_prefix_16: r.get(3)?,
                    evidence: VoteEvidence {
                        kproof_sha256: r.get(4)?,
                        kproof_size_bytes: uint(r.get(5)?),
                        bao_root_hash: r.get(6)?,
                        public_olean_sha256: r.get(7)?,
                        local_receipt_hash: r.get(8)?,
                    },
                    voted_at_ms: uint(r.get(9)?),
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Record a request for certificate bytes from a voter. `byte_offset..+byte_len`
    /// must lie inside the certificate it claimed.
    pub fn open_spot_audit(&self, audit: NewSpotAudit, now_ms: u64) -> Result<()> {
        check(is_valid_identifier(&audit.audit_id), "invalid audit_id")?;
        check(is_valid_lease_id(&audit.lease_id), "invalid lease_id")?;
        let end = after(audit.byte_offset, audit.byte_len)?;
        let (now, deadline) = (int(now_ms)?, int(audit.deadline_ms)?);
        self.write(Durability::Full, move |conn, _| {
            let vote: Option<(i64, String, i64)> = conn
                .prepare_cached(
                    "SELECT job_id, worker_id, kproof_size_bytes FROM quorum_votes WHERE lease_id = ?1",
                )?
                .query_row([&audit.lease_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()?;
            let (job_id, worker_id, size) = vote.ok_or(StoreError::StaleLease("no such vote"))?;
            check(audit.byte_len >= 1 && end <= size, "audit range out of bounds")?;
            conn.prepare_cached(
                "INSERT INTO spot_audits (audit_id, lease_id, job_id, worker_id, byte_offset,
                    byte_len, created_at_ms, deadline_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                audit.audit_id,
                audit.lease_id,
                job_id,
                worker_id,
                int(audit.byte_offset)?,
                int(audit.byte_len)?,
                now,
                deadline,
            ])?;
            Ok(())
        })
    }

    /// Pending audits: those of one worker, or of all workers when `None`; earliest
    /// deadline first. The caller fails the ones past their deadline.
    pub fn pending_spot_audits(
        &self,
        worker_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<SpotAudit>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT a.audit_id, a.lease_id, j.lane_id, j.request_id, a.worker_id, a.byte_offset,
                        a.byte_len, a.audit_state, a.deadline_ms
                 FROM spot_audits a JOIN jobs j USING (job_id)
                 WHERE a.audit_state = 'pending' AND (?1 IS NULL OR a.worker_id = ?1)
                 ORDER BY a.deadline_ms LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![worker_id, limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(SpotAudit {
                    audit_id: r.get(0)?,
                    lease_id: r.get(1)?,
                    lane_id: r.get(2)?,
                    request_id: r.get(3)?,
                    worker_id: r.get(4)?,
                    byte_offset: uint(r.get(5)?),
                    byte_len: uint(r.get(6)?),
                    state: parse_enum(r.get(7)?)?,
                    deadline_ms: uint(r.get(8)?),
                });
            }
            Ok(out)
        })
    }

    /// Record the result of an audit and count it for the worker. A resolved audit
    /// does not change; returns false in that case.
    pub fn resolve_spot_audit(&self, audit_id: &str, passed: bool, now_ms: u64) -> Result<bool> {
        let now = int(now_ms)?;
        let audit_id = audit_id.to_owned();
        self.write(Durability::Full, move |conn, _| {
            let state = if passed {
                AuditState::Passed
            } else {
                AuditState::Failed
            };
            let worker_id: Option<String> = conn
                .prepare_cached(
                    "UPDATE spot_audits SET audit_state = ?2, resolved_at_ms = ?3
                     WHERE audit_id = ?1 AND audit_state = 'pending' RETURNING worker_id",
                )?
                .query_row(params![audit_id, enum_text(&state)?, now], |r| r.get(0))
                .optional()?;
            let Some(worker_id) = worker_id else {
                return Ok(false);
            };
            conn.prepare_cached(
                "UPDATE workers SET spot_audit_passed = spot_audit_passed + ?2,
                        spot_audit_failed = spot_audit_failed + ?3 WHERE worker_id = ?1",
            )?
            .execute(params![worker_id, passed, !passed])?;
            Ok(true)
        })
    }
}
