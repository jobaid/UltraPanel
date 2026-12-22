-- Phase 6, slice 1: usage metering (ADR-027). One row per account per collection, kept 8 days.
CREATE TABLE usage_samples (
    account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    taken_at      timestamptz NOT NULL,
    node_id       uuid NOT NULL REFERENCES nodes(id),
    disk_bytes    bigint NOT NULL,
    inodes        bigint NOT NULL,
    db_bytes      bigint NOT NULL,
    memory_bytes  bigint NOT NULL,
    cpu_usec      bigint NOT NULL,   -- the slice's counter; it restarts from 0 with the slice
    PRIMARY KEY (account_id, taken_at)
);
CREATE INDEX usage_samples_taken_idx ON usage_samples (taken_at);
