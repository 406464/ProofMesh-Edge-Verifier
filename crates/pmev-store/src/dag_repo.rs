//! Multi-module proofs. The center builds them: it hands the modules out as ordinary
//! jobs and keeps its progress here. The job row of the whole DAG is never dispatched.
use crate::{
    convert::{check, int, parse_enum, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{center_lease, prepare_job, take_back, JobLease, NewJob},
    payload::sha256_hex,
};
use pmev_contract::pm_v1::{
    is_valid_sha256_hex, is_valid_worker_id, EnqueueAck, InternalJobState, LeanPayload,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

pub(crate) const DAG_CAPABILITY: &str = "lean4:dag-l2";
pub(crate) const DAG_MODULE_CAPABILITY: &str = "lean4:dag-module";

const MAX_SOURCES: usize = 1_024;
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCES_BYTES: usize = 32 * 1024 * 1024;
const MAX_PROGRESS_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct NewDag {
    /// Its capability is `lean4:dag-l2` and its source the manifest.
    pub job: NewJob,
    /// Sources of the modules, in any order. Equal ones are stored once.
    pub sources: Vec<String>,
    pub progress: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRecord {
    pub payload: LeanPayload,
    /// As last saved by the caller, who owns the encoding.
    pub progress: String,
    /// Pass to [`Store::save_dag`]. Starts at 1.
    pub revision: u64,
    pub state: InternalJobState,
}

fn check_progress(progress: &str) -> Result<()> {
    check(progress.len() <= MAX_PROGRESS_BYTES, "progress too large")
}

/// Row ID and state of a DAG.
fn find_dag(conn: &Connection, lane_id: &str, request_id: &str) -> Result<(i64, InternalJobState)> {
    let found: Option<(i64, String)> = conn
        .prepare_cached(
            "SELECT job_id, state FROM dags JOIN jobs USING (job_id)
             WHERE lane_id = ?1 AND request_id = ?2",
        )?
        .query_row([lane_id, request_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (job_id, state) = found.ok_or(StoreError::UnknownJob)?;
    Ok((job_id, parse_enum(state)?))
}

fn unsettled(state: InternalJobState) -> Result<()> {
    match state {
        InternalJobState::Completed | InternalJobState::Exhausted => {
            Err(StoreError::AlreadySettled)
        }
        _ => Ok(()),
    }
}

impl Store {
    /// Add a DAG with all its sources. As for `enqueue`, an equal one answers
    /// `Replayed` and keeps its progress; other sources or another payload are a
    /// `RequestConflict`.
    pub fn enqueue_dag(&self, new: NewDag, now_ms: u64) -> Result<EnqueueAck> {
        let NewDag {
            job,
            sources,
            progress,
        } = new;
        check(
            job.payload.request.capability == DAG_CAPABILITY && job.schedule.canary_kind.is_none(),
            "not a DAG",
        )?;
        check_progress(&progress)?;
        check(
            (1..=MAX_SOURCES).contains(&sources.len())
                && sources.iter().all(|s| s.len() <= MAX_SOURCE_BYTES)
                && sources.iter().map(String::len).sum::<usize>() <= MAX_SOURCES_BYTES,
            "too many or too large sources",
        )?;
        let (lane_id, request_id) = (job.lane_id.clone(), job.payload.request.request_id.clone());
        let mut files: BTreeMap<String, Vec<u8>> = sources
            .into_iter()
            .map(|source| (sha256_hex(source.as_bytes()), source.into_bytes()))
            .collect();
        let digests: Vec<String> = files.keys().cloned().collect();
        let (job, bytes) = prepare_job(job)?;
        files.insert(job.sha256.clone(), bytes);
        let files: Vec<_> = files.into_iter().collect();
        let added = digests.clone();
        let also = move |conn: &Connection, job_id: i64| {
            conn.prepare_cached(
                "INSERT INTO dags (job_id, revision, progress) VALUES (?1, 1, ?2)",
            )?
            .execute(params![job_id, progress])?;
            for sha256 in &added {
                conn.prepare_cached(
                    "INSERT INTO dag_sources (job_id, source_sha256) VALUES (?1, ?2)",
                )?
                .execute(params![job_id, sha256])?;
            }
            Ok(())
        };
        let ack = self.enqueue_prepared(job, &files, also, int(now_ms)?)?;
        let known = self.read(|conn| {
            let (job_id, _) = find_dag(conn, &lane_id, &request_id)?;
            Ok(conn
                .prepare_cached(
                    "SELECT source_sha256 FROM dag_sources WHERE job_id = ?1 ORDER BY source_sha256",
                )?
                .query_map([job_id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?)
        })?;
        if known != digests {
            return Err(StoreError::RequestConflict);
        }
        Ok(ack)
    }

    /// One of the sources given with this DAG.
    pub fn dag_source(&self, lane_id: &str, request_id: &str, sha256: &str) -> Result<String> {
        check(is_valid_sha256_hex(sha256), "invalid sha256")?;
        self.read(|conn| {
            let (job_id, _) = find_dag(conn, lane_id, request_id)?;
            let known: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM dag_sources WHERE job_id = ?1 AND source_sha256 = ?2)",
                )?
                .query_row(params![job_id, sha256], |r| r.get(0))?;
            check(known, "the DAG has no such source")
        })?;
        String::from_utf8(self.inner.payloads.load(sha256)?)
            .map_err(|_| StoreError::Corrupt("stored source is not text".into()))
    }

    pub fn dag(&self, lane_id: &str, request_id: &str) -> Result<Option<DagRecord>> {
        let found = self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT payload_sha256, progress, revision, state FROM dags JOIN jobs USING (job_id)
                     WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .query_row([lane_id, request_id], |r| {
                    let state: String = r.get(3)?;
                    Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, state))
                })
                .optional()?)
        })?;
        let Some((sha256, progress, revision, state)) = found else {
            return Ok(None);
        };
        Ok(Some(DagRecord {
            payload: self.parse_payload(&sha256)?,
            progress,
            revision: uint(revision),
            state: parse_enum(state)?,
        }))
    }

    /// Replace the progress read at `expected_revision`, synced to disk. Returns the new
    /// revision; `RevisionConflict` means it changed in between. A settled DAG answers
    /// `AlreadySettled`.
    pub fn save_dag(
        &self,
        lane_id: &str,
        request_id: &str,
        expected_revision: u64,
        progress: String,
        now_ms: u64,
    ) -> Result<u64> {
        check_progress(&progress)?;
        let (expected, now) = (int(expected_revision)?, int(now_ms)?);
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let (job_id, state) = find_dag(conn, &lane_id, &request_id)?;
            unsettled(state)?;
            let revision: Option<i64> = conn
                .prepare_cached(
                    "UPDATE dags SET progress = ?3, revision = revision + 1
                     WHERE job_id = ?1 AND revision = ?2 RETURNING revision",
                )?
                .query_row(params![job_id, expected, progress], |r| r.get(0))
                .optional()?;
            let revision = revision.ok_or(StoreError::RevisionConflict)?;
            conn.prepare_cached("UPDATE jobs SET updated_at_ms = ?2 WHERE job_id = ?1")?
                .execute([job_id, now])?;
            Ok(uint(revision))
        })
    }

    /// Request IDs of the DAGs not settled yet, oldest first. Resume these after a
    /// restart.
    pub fn open_dags(&self, lane_id: &str, limit: u32) -> Result<Vec<String>> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT request_id FROM dags JOIN jobs USING (job_id)
                     WHERE lane_id = ?1 AND state NOT IN ('completed', 'exhausted')
                     ORDER BY job_id LIMIT ?2",
                )?
                .query_map(params![lane_id, limit], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Take the lease the final receipt of a DAG is signed for; then call `complete`,
    /// which refuses `passed` because no worker submitted a certificate. The lease does
    /// not expire. Calling again, for example after a crash, revokes the previous one
    /// and raises the epoch but not the attempt.
    pub fn settle_dag(
        &self,
        lane_id: &str,
        request_id: &str,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<JobLease> {
        check(is_valid_worker_id(worker_id), "invalid worker_id")?;
        let now = int(now_ms)?;
        let (lane_id, request_id, worker_id) = (
            lane_id.to_owned(),
            request_id.to_owned(),
            worker_id.to_owned(),
        );
        self.write(Durability::Full, move |conn, ctx| {
            let (job_id, state) = find_dag(conn, &lane_id, &request_id)?;
            unsettled(state)?;
            take_back(conn, job_id, now)?;
            Ok(center_lease(conn, ctx, job_id, &worker_id, "center", now)?.job_lease())
        })
    }
}
