-- Migration v5: Partial index for per-member in-flight unverified certificate cap
-- (MAX_PENDING_CERTS_PER_MEMBER = 4 in edge_api.rs::claim()).
CREATE INDEX IF NOT EXISTS idx_leases_member_pending_certs
    ON job_leases (member_id COLLATE NOCASE)
    WHERE released_at_ms IS NULL
      AND lease_state = 'submitted'
      AND kproof_sha256 IS NOT NULL;
