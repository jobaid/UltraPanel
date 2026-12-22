-- Phase 5, slice 1: the backup engine (ADR-023). The panel schedules; each run is one
-- account's backup on its node, started with RunJob and followed with GetJob.
ALTER TABLE backup_runs ADD COLUMN account_id uuid REFERENCES accounts(id) ON DELETE CASCADE;
ALTER TABLE backup_runs ADD COLUMN node_id uuid REFERENCES nodes(id);
ALTER TABLE backup_runs ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX backup_runs_open_idx ON backup_runs (status, node_id) WHERE status IN ('queued','running');
CREATE INDEX backup_runs_account_idx ON backup_runs (account_id, created_at DESC);

ALTER TABLE backup_policies ADD COLUMN enabled boolean NOT NULL DEFAULT true;
ALTER TABLE backup_policies ADD COLUMN last_run_at timestamptz;
-- schedule is a daily UTC time for now: '*-*-* HH:MM:00'
ALTER TABLE backup_policies ADD CONSTRAINT backup_policies_schedule CHECK (schedule ~ '^\*-\*-\* ([01][0-9]|2[0-3]):[0-5][0-9]:00$');
ALTER TABLE backup_policies ADD CONSTRAINT backup_policies_retention CHECK (retention_days BETWEEN 1 AND 3650);
-- one node-wide admin policy
CREATE UNIQUE INDEX backup_policies_admin_uq ON backup_policies ((true)) WHERE owner_scope = 'admin' AND deleted_at IS NULL;

ALTER TABLE backup_destinations ADD COLUMN deleted_at timestamptz;
