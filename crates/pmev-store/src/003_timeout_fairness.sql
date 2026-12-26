-- Requeued timeouts move to the back of their priority band via `queue_at_ms`
-- without mutating the immutable `created_at_ms` audit timestamp.
ALTER TABLE jobs ADD COLUMN queue_at_ms INTEGER NOT NULL DEFAULT 0;
UPDATE jobs SET queue_at_ms = created_at_ms
 WHERE state NOT IN ('completed', 'exhausted');

DROP INDEX idx_jobs_dispatch;
DROP INDEX idx_jobs_waiting;
CREATE INDEX idx_jobs_dispatch
    ON jobs (lane_id, capability, min_memory_tier, priority DESC, queue_at_ms)
    WHERE state = 'queued' AND canary_kind IS NULL;
CREATE INDEX idx_jobs_waiting
    ON jobs (lane_id, priority DESC, queue_at_ms)
    WHERE state = 'queued' AND canary_kind IS NULL;
