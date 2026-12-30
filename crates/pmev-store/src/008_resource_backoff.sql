-- Freeze the runtime and worker version at claim. NULL on pre-upgrade leases
-- means no evidence, even when the current worker also omits its version.
ALTER TABLE job_leases ADD COLUMN resource_profile BLOB;

-- Newest matching verdicts first, without sorting the dispatch queue.
CREATE INDEX idx_jobs_resource_history
    ON jobs (SUBSTR(content_sha256, 1, 16), updated_at_ms DESC, job_id DESC)
    WHERE state = 'completed' AND canary_kind IS NULL
      AND (failure_class = 'resource_limit' OR outcome IN ('passed', 'failed'));
