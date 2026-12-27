-- Migration v4: D33-safe member fault short-circuit & active lease covering indexes
-- (schema-aligned with Agent #6 SQLite store performance indexes via IF NOT EXISTS).
CREATE INDEX IF NOT EXISTS idx_leases_member_faults
    ON job_leases (member_id COLLATE NOCASE, started_at_ms)
    WHERE fault = 1
      AND started_at_ms IS NOT NULL
      AND reported_failure_class IS NOT 'resource_limit'
      AND ip_prefix_16 <> 'center';

CREATE INDEX IF NOT EXISTS idx_leases_worker_active_exp
    ON job_leases (worker_id, expires_at_ms)
    WHERE released_at_ms IS NULL AND lease_state <> 'submitted';
