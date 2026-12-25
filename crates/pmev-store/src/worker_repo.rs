//! Registered workers, their reputation counters and quarantine.
use crate::{
    convert::{check, enum_text, int, parse_enum, small, uint},
    dag_repo::DAG_MODULE_CAPABILITY,
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{revoke_worker_leases, LaneStats},
};
use pmev_contract::{
    edge_v2::{NatType, TrustState},
    pm_v1::{is_valid_identifier, is_valid_worker_id},
    tier::MemoryTier,
};
use rusqlite::{params, Connection, OptionalExtension, Row};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerProfile {
    pub worker_id: String,
    /// Authenticated member. Fixed for the life of the worker ID.
    pub member_id: String,
    pub display_name: Option<String>,
    pub memory_tier: MemoryTier,
    pub total_ram_mb: u32,
    pub sandbox_cap_ram_mb: u32,
    pub zram_cap_mb: u32,
    pub cpu_logical_cores: u16,
    pub nat_type: NatType,
    pub uplink_kbps: u32,
    pub isp_region_tag: String,
    pub iroh_node_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRecord {
    pub profile: WorkerProfile,
    pub trust_state: TrustState,
    pub canary_passed: u32,
    pub canary_failed: u32,
    pub custody_passed: u32,
    pub custody_failed: u32,
    pub spot_audit_passed: u32,
    pub spot_audit_failed: u32,
    /// Claims that ran out without a `start`.
    pub unstarted_leases: u32,
    pub canary_due: bool,
    pub quarantined_by: Option<String>,
    pub last_seen_at_ms: u64,
}

/// Contribution of a shared worker to one Host stats response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostWorker {
    pub record: WorkerRecord,
    /// Only the owner lane reports the worker's identity and idle capacity.
    pub owned: bool,
    /// Host-visible work running across the pool and in this lane, respectively.
    pub active_jobs: u64,
    pub active_here: u64,
}

/// Reputation of a worker, as the scheduler sees and changes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerTrust {
    pub state: TrustState,
    pub canary_passed: u32,
    pub canary_failed: u32,
    pub custody_passed: u32,
    pub custody_failed: u32,
    pub spot_audit_passed: u32,
    pub spot_audit_failed: u32,
    /// Chosen for a canary and no result yet. True for a new worker.
    pub canary_due: bool,
    /// Canary behind the quarantine in force. Changes to it are ignored.
    pub quarantined_by: Option<String>,
}

impl WorkerTrust {
    pub(crate) fn load(conn: &Connection, worker_id: &str) -> Result<Self> {
        let w = find_worker(conn, worker_id)?.ok_or(StoreError::UnknownWorker)?;
        Ok(Self {
            state: w.trust_state,
            canary_passed: w.canary_passed,
            canary_failed: w.canary_failed,
            custody_passed: w.custody_passed,
            custody_failed: w.custody_failed,
            spot_audit_passed: w.spot_audit_passed,
            spot_audit_failed: w.spot_audit_failed,
            canary_due: w.canary_due,
            quarantined_by: w.quarantined_by,
        })
    }

    pub(crate) fn save(&self, conn: &Connection, worker_id: &str, before: &Self) -> Result<()> {
        let barred = TrustState::Quarantined;
        check(
            (self.state == barred) == (before.state == barred),
            "quarantine needs its own call",
        )?;
        if self == before {
            return Ok(());
        }
        conn.prepare_cached(
            "UPDATE workers SET trust_state = ?2, canary_passed = ?3, canary_failed = ?4,
                    custody_passed = ?5, custody_failed = ?6, spot_audit_passed = ?7,
                    spot_audit_failed = ?8, canary_due = ?9
             WHERE worker_id = ?1",
        )?
        .execute(params![
            worker_id,
            enum_text(&self.state)?,
            self.canary_passed,
            self.canary_failed,
            self.custody_passed,
            self.custody_failed,
            self.spot_audit_passed,
            self.spot_audit_failed,
            self.canary_due,
        ])?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineOrder {
    pub worker_id: String,
    pub reason: String,
    pub canary_kind: Option<String>,
    pub sample_request_id: Option<String>,
}

/// A quarantine the host has not acknowledged yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReport {
    pub report_id: i64,
    pub worker_id: String,
    pub member_id: String,
    pub reason: String,
    pub canary_kind: Option<String>,
    pub sample_request_id: Option<String>,
    pub detected_at_ms: u64,
    /// Failed deliveries so far.
    pub attempts: u32,
}

const WORKER_COLUMNS: &str = "worker_id, member_id, display_name, memory_tier, total_ram_mb,
    sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type, uplink_kbps, isp_region_tag,
    iroh_node_id, trust_state, canary_passed, canary_failed, custody_passed, custody_failed,
    spot_audit_passed, spot_audit_failed, unstarted_leases, last_seen_at_ms, canary_due,
    quarantined_by";

fn worker_record(r: &Row<'_>) -> Result<WorkerRecord> {
    let count = |index| -> Result<u32> { Ok(small(r.get(index)?)) };
    Ok(WorkerRecord {
        profile: WorkerProfile {
            worker_id: r.get(0)?,
            member_id: r.get(1)?,
            display_name: r.get(2)?,
            memory_tier: MemoryTier::try_from(r.get::<_, u8>(3)?)
                .map_err(|_| StoreError::BadRecord("invalid memory tier".into()))?,
            total_ram_mb: count(4)?,
            sandbox_cap_ram_mb: count(5)?,
            zram_cap_mb: count(6)?,
            cpu_logical_cores: r.get(7)?,
            nat_type: parse_enum(r.get(8)?)?,
            uplink_kbps: count(9)?,
            isp_region_tag: r.get(10)?,
            iroh_node_id: r.get(11)?,
        },
        trust_state: parse_enum(r.get(12)?)?,
        canary_passed: count(13)?,
        canary_failed: count(14)?,
        custody_passed: count(15)?,
        custody_failed: count(16)?,
        spot_audit_passed: count(17)?,
        spot_audit_failed: count(18)?,
        unstarted_leases: count(19)?,
        last_seen_at_ms: uint(r.get(20)?),
        canary_due: r.get(21)?,
        quarantined_by: r.get(22)?,
    })
}

fn find_worker(conn: &Connection, worker_id: &str) -> Result<Option<WorkerRecord>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {WORKER_COLUMNS} FROM workers WHERE worker_id = ?1"
    ))?;
    let mut rows = stmt.query([worker_id])?;
    rows.next()?.map(worker_record).transpose()
}

fn trust_state(conn: &Connection, worker_id: &str) -> Result<TrustState> {
    let text: Option<String> = conn
        .prepare_cached("SELECT trust_state FROM workers WHERE worker_id = ?1")?
        .query_row([worker_id], |r| r.get(0))
        .optional()?;
    parse_enum(text.ok_or(StoreError::UnknownWorker)?)
}

pub(crate) fn check_order(order: &QuarantineOrder) -> Result<()> {
    check((1..=1_024).contains(&order.reason.len()), "invalid reason")?;
    check(
        [&order.canary_kind, &order.sample_request_id]
            .into_iter()
            .flatten()
            .all(|id| is_valid_identifier(id)),
        "invalid quarantine details",
    )
}

pub(crate) fn quarantine(
    conn: &Connection,
    order: &QuarantineOrder,
    canary_id: Option<&str>,
    now: i64,
) -> Result<u32> {
    let id = &order.worker_id;
    if trust_state(conn, id)? == TrustState::Quarantined {
        return Ok(0);
    }
    conn.execute(
        "UPDATE workers SET trust_state = 'quarantined', quarantined_by = ?2 WHERE worker_id = ?1",
        params![id, canary_id],
    )?;
    let revoked = revoke_worker_leases(conn, id, now)?;
    conn.execute(
        "INSERT INTO quarantine_outbox (worker_id, member_id, reason, canary_kind,
            sample_request_id, detected_at_ms, next_retry_at_ms)
         SELECT worker_id, member_id, ?2, ?3, ?4, ?5, ?5 FROM workers WHERE worker_id = ?1",
        params![
            id,
            order.reason,
            order.canary_kind,
            order.sample_request_id,
            now
        ],
    )?;
    Ok(revoked)
}

impl Store {
    /// Add a worker or update its profile. Reputation and quarantine are untouched, so
    /// registering again cannot clear them. An ID stays with its member.
    pub fn register_worker(&self, profile: WorkerProfile, now_ms: u64) -> Result<TrustState> {
        let text =
            |value: &str| (1..=128).contains(&value.len()) && !value.contains(char::is_control);
        check(is_valid_worker_id(&profile.worker_id), "invalid worker_id")?;
        check(text(&profile.member_id), "invalid member_id")?;
        check(
            profile.display_name.as_deref().is_none_or(text),
            "invalid display_name",
        )?;
        check(text(&profile.isp_region_tag), "invalid isp_region_tag")?;
        check(
            profile.iroh_node_id.as_deref().is_none_or(text),
            "invalid iroh_node_id",
        )?;
        let now = int(now_ms)?;
        self.write(Durability::Normal, move |conn, _| {
            let changed = conn
                .prepare_cached(
                    "INSERT INTO workers (worker_id, member_id, display_name, memory_tier,
                        total_ram_mb, sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type,
                        uplink_kbps, isp_region_tag, iroh_node_id, last_seen_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                     ON CONFLICT (worker_id) DO UPDATE SET display_name = excluded.display_name,
                        memory_tier = excluded.memory_tier, total_ram_mb = excluded.total_ram_mb,
                        sandbox_cap_ram_mb = excluded.sandbox_cap_ram_mb,
                        zram_cap_mb = excluded.zram_cap_mb,
                        cpu_logical_cores = excluded.cpu_logical_cores,
                        nat_type = excluded.nat_type, uplink_kbps = excluded.uplink_kbps,
                        isp_region_tag = excluded.isp_region_tag,
                        iroh_node_id = excluded.iroh_node_id,
                        last_seen_at_ms = excluded.last_seen_at_ms
                     WHERE workers.member_id = excluded.member_id",
                )?
                .execute(params![
                    profile.worker_id,
                    profile.member_id,
                    profile.display_name,
                    profile.memory_tier.as_u8(),
                    profile.total_ram_mb,
                    profile.sandbox_cap_ram_mb,
                    profile.zram_cap_mb,
                    profile.cpu_logical_cores,
                    enum_text(&profile.nat_type)?,
                    profile.uplink_kbps,
                    profile.isp_region_tag,
                    profile.iroh_node_id,
                    now,
                ])?;
            if changed == 0 {
                return Err(StoreError::WorkerConflict);
            }
            trust_state(conn, &profile.worker_id)
        })
    }

    /// Note that a worker is alive. Returns its trust state.
    pub fn touch_worker(&self, worker_id: &str, now_ms: u64) -> Result<TrustState> {
        let now = int(now_ms)?;
        let worker_id = worker_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            conn.prepare_cached("UPDATE workers SET last_seen_at_ms = ?2 WHERE worker_id = ?1")?
                .execute(params![worker_id, now])?;
            trust_state(conn, &worker_id)
        })
    }

    pub fn worker(&self, worker_id: &str) -> Result<Option<WorkerRecord>> {
        self.read(|conn| find_worker(conn, worker_id))
    }

    /// Workers seen at or after `seen_since_ms`, most recent first.
    pub fn list_workers(&self, seen_since_ms: u64, limit: u32) -> Result<Vec<WorkerRecord>> {
        let since = int(seen_since_ms)?;
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {WORKER_COLUMNS} FROM workers WHERE last_seen_at_ms >= ?1
                 ORDER BY last_seen_at_ms DESC LIMIT ?2"
            ))?;
            let mut rows = stmt.query(params![since, limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(worker_record(r)?);
            }
            Ok(out)
        })
    }

    /// Queue and shared worker load from one read snapshot. The first active
    /// lane by id owns the worker row, falling back to `idle_lane` when idle.
    pub fn host_stats(
        &self,
        lane_id: &str,
        idle_lane: &str,
        now_ms: u64,
        seen_since_ms: u64,
        limit: u32,
    ) -> Result<(LaneStats, Vec<HostWorker>)> {
        let now = int(now_ms)?;
        let since = int(seen_since_ms)?;
        self.read(|conn| {
            let stats = LaneStats::load(conn, lane_id, now)?;
            let mut stmt = conn.prepare_cached(&format!(
                "WITH running AS (
                     SELECT l.worker_id, MIN(j.lane_id) AS owner_lane, COUNT(*) AS active_jobs,
                            SUM(j.lane_id = ?1) AS active_here
                     FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.released_at_ms IS NULL AND l.lease_state <> 'submitted'
                       AND l.expires_at_ms > ?2 AND j.canary_kind IS NULL AND j.capability <> ?3
                     GROUP BY l.worker_id
                 )
                 SELECT {WORKER_COLUMNS}, COALESCE(owner_lane, ?4) = ?1 AS owned,
                        COALESCE(active_jobs, 0) AS active_jobs, COALESCE(active_here, 0) AS active_here
                 FROM workers LEFT JOIN running USING (worker_id)
                 WHERE last_seen_at_ms >= ?5 AND (COALESCE(owner_lane, ?4) = ?1 OR active_here > 0)
                 ORDER BY last_seen_at_ms DESC LIMIT ?6"
            ))?;
            let mut rows = stmt.query(params![
                lane_id, now, DAG_MODULE_CAPABILITY, idle_lane, since, limit
            ])?;
            let mut workers = Vec::new();
            while let Some(r) = rows.next()? {
                workers.push(HostWorker {
                    record: worker_record(r)?,
                    owned: r.get("owned")?,
                    active_jobs: uint(r.get("active_jobs")?),
                    active_here: uint(r.get("active_here")?),
                });
            }
            Ok((stats, workers))
        })
    }

    /// Read and change the reputation of a worker in one step. `change` runs on the
    /// writer thread and must not call the store. It cannot start or end a quarantine.
    /// Nothing is written if it changes nothing.
    pub fn update_trust<T, F>(&self, worker_id: &str, change: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut WorkerTrust) -> T + Send + 'static,
    {
        let worker_id = worker_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            let before = WorkerTrust::load(conn, &worker_id)?;
            let mut after = before.clone();
            let value = change(&mut after);
            after.save(conn, &worker_id, &before)?;
            Ok(value)
        })
    }

    /// In one synced transaction: bar the worker from claiming, take back its running
    /// leases without cost to the jobs, void its votes on unfinished jobs, and queue a
    /// report for the host. Returns the number of revoked leases. Does nothing if the
    /// worker is quarantined already.
    pub fn quarantine_worker(&self, order: QuarantineOrder, now_ms: u64) -> Result<u32> {
        check_order(&order)?;
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, _| {
            quarantine(conn, &order, None, now)
        })
    }

    /// Lift a quarantine. The worker starts over in probation.
    pub fn release_quarantine(&self, worker_id: &str) -> Result<bool> {
        let worker_id = worker_id.to_owned();
        self.write(Durability::Full, move |conn, _| {
            Ok(conn.execute(
                "UPDATE workers SET trust_state = 'probation', quarantined_by = NULL, canary_due = 1
                 WHERE worker_id = ?1 AND trust_state = 'quarantined'",
                [worker_id],
            )? == 1)
        })
    }

    /// Undelivered quarantine reports whose retry time has come.
    pub fn due_quarantine_reports(&self, now_ms: u64, limit: u32) -> Result<Vec<QuarantineReport>> {
        let now = int(now_ms)?;
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT report_id, worker_id, member_id, reason, canary_kind, sample_request_id,
                        detected_at_ms, attempts
                 FROM quarantine_outbox WHERE done_at_ms IS NULL AND next_retry_at_ms <= ?1
                 ORDER BY next_retry_at_ms LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now, limit], |r| {
                Ok(QuarantineReport {
                    report_id: r.get(0)?,
                    worker_id: r.get(1)?,
                    member_id: r.get(2)?,
                    reason: r.get(3)?,
                    canary_kind: r.get(4)?,
                    sample_request_id: r.get(5)?,
                    detected_at_ms: uint(r.get(6)?),
                    attempts: small(r.get(7)?),
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// The host accepted the report. Returns false if it was done already.
    pub fn quarantine_report_done(&self, report_id: i64, now_ms: u64) -> Result<bool> {
        let now = int(now_ms)?;
        self.write(Durability::Normal, move |conn, _| {
            Ok(conn.execute(
                "UPDATE quarantine_outbox SET done_at_ms = ?2
                 WHERE report_id = ?1 AND done_at_ms IS NULL",
                [report_id, now],
            )? == 1)
        })
    }

    /// Delivery failed; try again at `next_retry_at_ms`.
    pub fn quarantine_report_failed(&self, report_id: i64, next_retry_at_ms: u64) -> Result<bool> {
        let next = int(next_retry_at_ms)?;
        self.write(Durability::Normal, move |conn, _| {
            Ok(conn.execute(
                "UPDATE quarantine_outbox SET attempts = attempts + 1, next_retry_at_ms = ?2
                 WHERE report_id = ?1 AND done_at_ms IS NULL",
                [report_id, next],
            )? == 1)
        })
    }
}
