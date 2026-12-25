-- Recovery and periodic review page through pending reports in lease ID order.
CREATE INDEX idx_leases_pending_verifications ON job_leases (lease_id)
    WHERE released_at_ms IS NULL AND lease_state = 'submitted' AND reported_outcome IS NOT NULL;
