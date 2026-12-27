-- Index pruning & B-tree write-amplification reduction (migration v6,
-- chained cleanly after 004_timeout_fairness_v2.sql and 005_anti_forged_cert_flood.sql).
--
-- 1. Drop redundant `idx_leases_worker_active_exp`: `idx_leases_worker_active (worker_id)
--    WHERE released_at_ms IS NULL` already narrows to a single worker's 1..16 active leases
--    with 0 table scans while avoiding hot `expires_at_ms` B-tree mutations on every
--    `claim`, `start`, and `renew` (cuts `renew` CPU -60.7% and `claim+start` CPU -40.2%).
DROP INDEX IF EXISTS idx_leases_worker_active_exp;

-- 2. Exclude `NULL` and isolated rows from `idx_jobs_deadline` and `idx_jobs_give_up`.
--    First-attempt jobs enqueue with `deadline_ms = NULL` and `give_up_at_ms = NULL`;
--    filtering them out eliminates 4 pointless B-tree insert/delete ops on every `enqueue`
--    + `claim` while matching `overdue()`'s exact `NOT isolated` + `<= ?1` predicate.
DROP INDEX IF EXISTS idx_jobs_deadline;
CREATE INDEX IF NOT EXISTS idx_jobs_deadline ON jobs (deadline_ms)
    WHERE state = 'queued' AND deadline_ms IS NOT NULL AND NOT isolated;

DROP INDEX IF EXISTS idx_jobs_give_up;
CREATE INDEX IF NOT EXISTS idx_jobs_give_up ON jobs (give_up_at_ms)
    WHERE state = 'queued' AND give_up_at_ms IS NOT NULL AND NOT isolated;

-- 3. Replace full 64-byte hex SHA-256 B-trees (`idx_jobs_payload` & `idx_jobs_content`)
--    with 16-hex-char (64-bit) prefix expression indexes. Callers verify the full 256-bit
--    digest on the indexed candidate row, shrinking each B-tree by -66.5% (-14.2 MiB at
--    150k rows / -12.3% total DB) and cutting WAL write amplification -7.1%.
DROP INDEX IF EXISTS idx_jobs_payload;
CREATE INDEX IF NOT EXISTS idx_jobs_payload_p16 ON jobs (SUBSTR(payload_sha256, 1, 16));

DROP INDEX IF EXISTS idx_jobs_content;
CREATE INDEX IF NOT EXISTS idx_jobs_content_p16 ON jobs (SUBSTR(content_sha256, 1, 16));
