-- Phase 5, slice 4: customers' own backups (ADR-026). One policy per account, plan limits
-- for destinations and retention.
CREATE UNIQUE INDEX backup_policies_account_uq ON backup_policies (account_id) WHERE owner_scope = 'account' AND deleted_at IS NULL;
ALTER TABLE plans ADD CONSTRAINT plans_backup_limits
    CHECK (max_backup_destinations BETWEEN 0 AND 100 AND backup_retention_days BETWEEN 1 AND 3650);
CREATE INDEX backup_destinations_account_idx ON backup_destinations (account_id) WHERE deleted_at IS NULL;
