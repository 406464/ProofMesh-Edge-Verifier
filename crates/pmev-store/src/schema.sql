-- pmev-store schema, version 1. Applied once inside a transaction by `db::migrate`.
-- Released versions are immutable: later changes go into a new migration file.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Lease numbers below this value may already have been handed out. It is raised
-- in durable blocks, so a power loss can skip numbers but never reuse one.
INSERT INTO meta (key, value) VALUES ('lease_seq_reserved', 1);

-- 1. Verification jobs.
CREATE TABLE jobs (
    job_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    lane_id             TEXT NOT NULL,        -- an independent queue of the host, see decision D10
    request_id          TEXT NOT NULL,
    schema_version      INTEGER NOT NULL DEFAULT 1,
    project_id          TEXT NOT NULL,
    bench_id            TEXT NOT NULL,
    manifest_version    TEXT NOT NULL,
    work_id             TEXT NOT NULL,
    work_version        INTEGER NOT NULL,     -- u64 bit pattern
    delivery_id         TEXT NOT NULL,
    capability          TEXT NOT NULL,
    environment_id      TEXT NOT NULL,
    content_sha256      TEXT NOT NULL,
    request_envelope    TEXT NOT NULL,        -- the caller's 11-field JSON, returned byte for byte
    payload_format      INTEGER NOT NULL,     -- version of the canonical payload encoding
    payload_sha256      TEXT NOT NULL,        -- digest of the canonical payload encoding
    payload_path        TEXT NOT NULL,        -- relative to the store directory
    submitter_member_id TEXT,                 -- NULL means unknown, not "different from the worker"
    allow_sorry         INTEGER NOT NULL DEFAULT 0 CHECK (allow_sorry IN (0, 1)),
    canary_kind         TEXT,                 -- set for canaries: hidden from the host and never signed

    required_closure_id TEXT NOT NULL,
    minhash_a1          INTEGER NOT NULL,     -- u64 bit pattern
    minhash_a2          INTEGER NOT NULL,
    minhash_a3          INTEGER NOT NULL,
    priority            INTEGER NOT NULL DEFAULT 0 CHECK (priority BETWEEN 0 AND 255),  -- higher first
    min_memory_tier     INTEGER NOT NULL DEFAULT 1 CHECK (min_memory_tier BETWEEN 1 AND 4),
    preferred_tier      INTEGER NOT NULL CHECK (preferred_tier BETWEEN min_memory_tier AND 4),  -- advice for the scheduler, see decision D35
    est_peak_ram_mb     INTEGER NOT NULL DEFAULT 4096,
    timeout_secs        INTEGER NOT NULL DEFAULT 180 CHECK (timeout_secs > 0),
    verification_mode   TEXT NOT NULL DEFAULT 'kproof_central'
                        CHECK (verification_mode IN ('draft_raw', 'kproof_central')),

    state               TEXT NOT NULL DEFAULT 'queued'
                        CHECK (state IN ('queued', 'leased', 'verifying_central', 'completed', 'exhausted')),
    authoritative_attempts INTEGER NOT NULL DEFAULT 0,  -- started executions, minus escalated and revoked ones
    infra_oom_escalations  INTEGER NOT NULL DEFAULT 0,
    escalation_allowed  INTEGER NOT NULL DEFAULT 1 CHECK (escalation_allowed IN (0, 1)),
    trusted_only        INTEGER NOT NULL DEFAULT 0 CHECK (trusted_only IN (0, 1)),  -- resource reports need a trusted node now
    center_confirms     INTEGER NOT NULL DEFAULT 0 CHECK (center_confirms IN (0, 1)),  -- a machine of the center has to confirm a failure, see decision D41
    center_only         INTEGER NOT NULL DEFAULT 0 CHECK (center_only IN (0, 1)),  -- waits for that confirmation
    escalation_state    TEXT,                 -- written and read by the scheduler only
    run_budget_ms       INTEGER,              -- total time across retries and escalations
    first_started_at_ms INTEGER,
    deadline_ms         INTEGER,              -- first start plus budget; NULL before that
    give_up_at_ms       INTEGER,              -- end of all retries; NULL before the first start, so waiting never ends a job
    transient_failures  INTEGER NOT NULL DEFAULT 0,  -- troubles of the center in a row, without a start
    hold_until_ms       INTEGER NOT NULL DEFAULT 0,  -- not dispatched earlier
    isolated            INTEGER NOT NULL DEFAULT 0 CHECK (isolated IN (0, 1)),  -- waits for an operator
    max_attempts        INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 32),
    last_epoch          INTEGER NOT NULL DEFAULT 0,  -- fencing counter, one per lease of this job

    outcome             TEXT CHECK (outcome IN ('passed', 'failed', 'infra_fault')),
    failure_class       TEXT CHECK (failure_class IN ('proof_rejected', 'resource_limit', 'timeout', 'environment')),
    trusted             INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1)),
    detail              TEXT,
    winner_worker_id    TEXT,
    winner_lease_id     TEXT,
    winner_epoch        INTEGER,
    signed_payload      TEXT,
    signed_mac          TEXT,
    signed_kid          TEXT,

    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,

    UNIQUE (lane_id, request_id),
    -- May pass max_attempts: a machine of the center then runs a formal job once more.
    CHECK (authoritative_attempts >= 0),
    CHECK (isolated = 0 OR state = 'queued'),
    -- A draft never carries a signature; every other completed job always does.
    CHECK ((capability <> 'lean4:l1-draft' AND canary_kind IS NULL) OR signed_payload IS NULL),
    CHECK (state <> 'completed' OR capability = 'lean4:l1-draft' OR canary_kind IS NOT NULL OR (signed_payload IS NOT NULL AND signed_mac IS NOT NULL)),
    CHECK (state = 'completed' OR signed_payload IS NULL)
) STRICT;

CREATE INDEX idx_jobs_dispatch
    ON jobs (lane_id, capability, min_memory_tier, priority DESC, created_at_ms)
    WHERE state = 'queued' AND canary_kind IS NULL;
CREATE INDEX idx_jobs_waiting
    ON jobs (lane_id, priority DESC, created_at_ms)
    WHERE state = 'queued' AND canary_kind IS NULL;
CREATE INDEX idx_jobs_settled
    ON jobs (updated_at_ms)
    WHERE state IN ('completed', 'exhausted');
CREATE INDEX idx_jobs_deadline
    ON jobs (deadline_ms)
    WHERE state = 'queued';
CREATE INDEX idx_jobs_give_up
    ON jobs (give_up_at_ms)
    WHERE state = 'queued';
CREATE INDEX idx_jobs_isolated ON jobs (job_id) WHERE isolated = 1;
CREATE INDEX idx_jobs_payload ON jobs (payload_sha256);
CREATE INDEX idx_jobs_content ON jobs (content_sha256);
CREATE INDEX idx_jobs_work ON jobs (project_id, work_id);

CREATE TRIGGER jobs_terminal_is_immutable
BEFORE UPDATE ON jobs WHEN OLD.state IN ('completed', 'exhausted')
BEGIN
    SELECT RAISE(ABORT, 'settled job is immutable');
END;

CREATE TRIGGER jobs_binding_is_immutable
BEFORE UPDATE OF lane_id, request_id, request_envelope, payload_format, payload_sha256, content_sha256, capability, submitter_member_id, canary_kind ON jobs
BEGIN
    SELECT RAISE(ABORT, 'job binding is immutable');
END;

-- 2. Execution leases. A lease is active while released_at_ms IS NULL.
CREATE TABLE job_leases (
    lease_id            TEXT NOT NULL PRIMARY KEY,
    job_id              INTEGER NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    worker_id           TEXT NOT NULL,
    member_id           TEXT NOT NULL,
    ip_prefix_16        TEXT NOT NULL,
    worker_tier         INTEGER NOT NULL CHECK (worker_tier BETWEEN 1 AND 4),
    memory_cap_mb       INTEGER NOT NULL CHECK (memory_cap_mb >= 1),  -- limit given to the sandbox
    member_excluded     INTEGER NOT NULL DEFAULT 0 CHECK (member_excluded IN (0, 1)),  -- untrusted nodes of this member may not run the job again
    epoch               INTEGER NOT NULL CHECK (epoch >= 1),
    attempt_no          INTEGER NOT NULL CHECK (attempt_no >= 1),
    trusted             INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1)),  -- claimed by a machine of the center
    fault               INTEGER NOT NULL DEFAULT 0 CHECK (fault IN (0, 1)),  -- the node reported a fault or went silent
    hoarded             INTEGER NOT NULL DEFAULT 0 CHECK (hoarded IN (0, 1)),  -- let go unstarted, and not for the first time for this member and job
    disputed            INTEGER NOT NULL DEFAULT 0 CHECK (disputed IN (0, 1)),  -- the center could not decide about the certificate
    given_back          INTEGER NOT NULL DEFAULT 0 CHECK (given_back IN (0, 1)),  -- unstarted, ended by the center
    charged             INTEGER NOT NULL DEFAULT 0 CHECK (charged IN (0, 1)),  -- did starting it raise authoritative_attempts
    lease_state         TEXT NOT NULL DEFAULT 'claimed'
                        CHECK (lease_state IN ('claimed', 'started', 'submitted', 'expired', 'declined', 'oom_escalated', 'faulted', 'revoked')),
    reported_outcome       TEXT CHECK (reported_outcome IN ('passed', 'failed', 'not_run', 'infra_fault')),
    reported_failure_class TEXT CHECK (reported_failure_class IN ('proof_rejected', 'resource_limit', 'timeout', 'environment')),
    reported_detail        TEXT,
    submission_sha256   TEXT,                 -- digest of the accepted worker report
    submission_reply    TEXT,                 -- answer repeated when the same report arrives again
    kproof_sha256       TEXT,
    kproof_size_bytes   INTEGER,
    retry_at_ms         INTEGER NOT NULL DEFAULT 0,  -- this worker may not reclaim the job earlier
    member_retry_at_ms  INTEGER NOT NULL DEFAULT 0,  -- no worker of this member may
    central_attempts    INTEGER NOT NULL DEFAULT 0,  -- checks of the certificate begun by the center
    evidence_rejected_at_ms INTEGER,          -- the certificate was worthless
    acquired_at_ms      INTEGER NOT NULL,
    started_at_ms       INTEGER,
    upload_extension_ms INTEGER,              -- more time for one large certificate, set once
    expires_at_ms       INTEGER NOT NULL,
    released_at_ms      INTEGER,
    UNIQUE (job_id, epoch)
) STRICT;

CREATE UNIQUE INDEX idx_leases_one_active ON job_leases (job_id) WHERE released_at_ms IS NULL;
CREATE INDEX idx_leases_expiry ON job_leases (expires_at_ms) WHERE released_at_ms IS NULL;
CREATE INDEX idx_leases_worker_active ON job_leases (worker_id) WHERE released_at_ms IS NULL;

CREATE INDEX idx_leases_member_runs
    ON job_leases (member_id COLLATE NOCASE, started_at_ms)
    WHERE started_at_ms IS NOT NULL;
CREATE INDEX idx_leases_hoarded
    ON job_leases (member_id COLLATE NOCASE, released_at_ms)
    WHERE hoarded;
CREATE INDEX idx_leases_bad_evidence
    ON job_leases (member_id COLLATE NOCASE, evidence_rejected_at_ms)
    WHERE evidence_rejected_at_ms IS NOT NULL;

-- 3. Edge workers: capacity and reputation.
CREATE TABLE workers (
    worker_id           TEXT NOT NULL PRIMARY KEY,
    member_id           TEXT NOT NULL,
    display_name        TEXT,
    memory_tier         INTEGER NOT NULL CHECK (memory_tier BETWEEN 1 AND 4),
    total_ram_mb        INTEGER NOT NULL,
    sandbox_cap_ram_mb  INTEGER NOT NULL,
    zram_cap_mb         INTEGER NOT NULL,
    cpu_logical_cores   INTEGER NOT NULL,
    nat_type            TEXT NOT NULL CHECK (nat_type IN ('public_v6', 'public_v4', 'cone', 'symmetric')),
    uplink_kbps         INTEGER NOT NULL,
    isp_region_tag      TEXT NOT NULL,
    iroh_node_id        TEXT,
    trust_state         TEXT NOT NULL DEFAULT 'probation'
                        CHECK (trust_state IN ('probation', 'active', 'high_trust', 'quarantined')),
    canary_passed       INTEGER NOT NULL DEFAULT 0,
    canary_failed       INTEGER NOT NULL DEFAULT 0,
    custody_passed      INTEGER NOT NULL DEFAULT 0,
    custody_failed      INTEGER NOT NULL DEFAULT 0,
    spot_audit_passed   INTEGER NOT NULL DEFAULT 0,
    spot_audit_failed   INTEGER NOT NULL DEFAULT 0,
    unstarted_leases    INTEGER NOT NULL DEFAULT 0,  -- claims that expired without a start
    canary_due          INTEGER NOT NULL DEFAULT 1 CHECK (canary_due IN (0, 1)),  -- owes a canary result
    quarantined_by      TEXT,                 -- canary that caused the quarantine in force
    last_seen_at_ms     INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_workers_last_seen ON workers (last_seen_at_ms);

-- Canaries beside their job row. Given to at most one worker, ever.
CREATE TABLE canaries (
    canary_id           TEXT NOT NULL PRIMARY KEY,
    job_id              INTEGER NOT NULL UNIQUE REFERENCES jobs(job_id) ON DELETE CASCADE,
    record              TEXT NOT NULL,        -- opaque, owned by the scheduler
    worker_id           TEXT,
    assigned_at_ms      INTEGER
) STRICT;
CREATE INDEX idx_canaries_worker ON canaries (worker_id, job_id);

CREATE TRIGGER canaries_assigned_once
BEFORE UPDATE OF worker_id ON canaries WHEN OLD.worker_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'canary already belongs to a worker');
END;

-- 4. Compiled module profiles and their content addresses.
CREATE TABLE module_artifacts (
    module_key          TEXT NOT NULL PRIMARY KEY,
    module_name         TEXT NOT NULL,
    environment_id      TEXT NOT NULL,
    source_zst_bytes    INTEGER NOT NULL,
    public_olean_bytes  INTEGER NOT NULL,
    bao_root_hash       TEXT NOT NULL,
    packfile_id         TEXT,
    packfile_offset     INTEGER,
    r2_object_url       TEXT NOT NULL,
    median_compile_ms   INTEGER NOT NULL,
    median_peak_rss_mb  INTEGER NOT NULL,
    CHECK ((packfile_id IS NULL) = (packfile_offset IS NULL))
) STRICT;
CREATE INDEX idx_modules_name ON module_artifacts (environment_id, module_name);

-- 5. Quorums on certificates the center could not check. A quorum is open while its
-- lease is; it is kept as a record afterwards.
CREATE TABLE quorums (
    lease_id            TEXT NOT NULL PRIMARY KEY REFERENCES job_leases(lease_id) ON DELETE CASCADE,
    revision            INTEGER NOT NULL CHECK (revision >= 1),  -- raised by every change
    state               BLOB NOT NULL,        -- opaque, owned by the scheduler
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
) STRICT;

-- 6. Proofs of many modules, built by the center. Beside their job row.
CREATE TABLE dags (
    job_id              INTEGER PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    revision            INTEGER NOT NULL CHECK (revision >= 1),  -- raised by every change of progress
    progress            TEXT NOT NULL         -- opaque, owned by the caller
) STRICT;

-- Module sources, stored among the payload files.
CREATE TABLE dag_sources (
    job_id              INTEGER NOT NULL REFERENCES dags(job_id) ON DELETE CASCADE,
    source_sha256       TEXT NOT NULL,
    PRIMARY KEY (job_id, source_sha256)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_dag_sources_file ON dag_sources (source_sha256);

-- 7. Quarantine notices for the host, kept until it acknowledges them.
CREATE TABLE quarantine_outbox (
    report_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    worker_id           TEXT NOT NULL,
    member_id           TEXT NOT NULL,
    reason              TEXT NOT NULL,
    canary_kind         TEXT,
    sample_request_id   TEXT,
    detected_at_ms      INTEGER NOT NULL,
    attempts            INTEGER NOT NULL DEFAULT 0,
    next_retry_at_ms    INTEGER NOT NULL,
    done_at_ms          INTEGER
) STRICT;
CREATE INDEX idx_outbox_due ON quarantine_outbox (next_retry_at_ms) WHERE done_at_ms IS NULL;
CREATE INDEX idx_outbox_worker ON quarantine_outbox (worker_id);
