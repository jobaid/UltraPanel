-- Phase 6, slice 2: moving an account to another node (ADR-028).
CREATE TABLE account_moves (
    id                 uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id         uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    source_node_id     uuid NOT NULL REFERENCES nodes(id),
    target_node_id     uuid NOT NULL REFERENCES nodes(id),
    state              text NOT NULL DEFAULT 'open' CHECK (state IN
                         ('open','copy','freeze','stop','final','switch','converge','cleanup','close','done','thaw','failed')),
    prev_status        text NOT NULL CHECK (prev_status IN ('provisioning','active','suspended')),
    job_id             uuid,            -- the current step's job on its node
    error              text,
    freeze_started_at  timestamptz,
    freeze_ended_at    timestamptz,
    requested_by       uuid REFERENCES principals(id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    finished_at        timestamptz,
    CHECK (source_node_id <> target_node_id)
);
CREATE UNIQUE INDEX account_moves_open_uq ON account_moves (account_id) WHERE state NOT IN ('done','failed');
CREATE INDEX account_moves_account_idx ON account_moves (account_id, created_at DESC);

-- What the old node removes after the switch: the account's resources as the new node got
-- them, marked deleted. They go straight to the old node, not through the outbox, whose
-- per-resource order would make the new node wait for an old node that may be down.
CREATE TABLE account_move_cleanup (
    move_id      uuid NOT NULL REFERENCES account_moves(id) ON DELETE CASCADE,
    seq          integer NOT NULL,
    kind         text NOT NULL,
    resource_id  uuid NOT NULL,
    generation   bigint NOT NULL,
    payload      jsonb NOT NULL,
    done         boolean NOT NULL DEFAULT false,
    PRIMARY KEY (move_id, seq)
);
