-- Phase 6, slice 5: importing accounts from other panels' backups (ADR-031).
CREATE TABLE account_imports (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    file          text NOT NULL,
    -- inspect: the node reads the backup; ready: an admin reviews what it found;
    -- load: made in the panel, and the node unpacks and loads it.
    state         text NOT NULL DEFAULT 'inspect' CHECK (state IN ('inspect','ready','load','done','failed','discarded')),
    summary       jsonb,            -- what the backup holds
    plan          jsonb,            -- what load uses: docroots, databases, their user
    secret_enc    bytea,            -- the database user's password, until the load is done
    job_id        uuid,
    error         text,
    requested_by  uuid REFERENCES principals(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
CREATE UNIQUE INDEX account_imports_open_uq ON account_imports (account_id) WHERE state IN ('inspect','ready','load');
CREATE INDEX account_imports_account_idx ON account_imports (account_id, created_at DESC);
