-- Phase 5, slice 2: restores (ADR-024). A restore is a run of kind 'restore' that points at
-- the backup it puts back, so it shares the queue: one job at a time per node, and no backup
-- of an account while its restore waits.
ALTER TABLE backup_runs ADD COLUMN kind text NOT NULL DEFAULT 'backup' CHECK (kind IN ('backup','restore'));
ALTER TABLE backup_runs ADD COLUMN restore_of uuid REFERENCES backup_runs(id) ON DELETE CASCADE;
ALTER TABLE backup_runs ADD COLUMN restore_files boolean NOT NULL DEFAULT false;
-- backup: the databases dumped; restore: the databases to put back
ALTER TABLE backup_runs ADD COLUMN databases text[] NOT NULL DEFAULT '{}';
ALTER TABLE backup_runs ADD COLUMN requested_by uuid REFERENCES principals(id);
ALTER TABLE backup_runs ADD CONSTRAINT backup_runs_restore CHECK ((kind = 'restore') = (restore_of IS NOT NULL));
