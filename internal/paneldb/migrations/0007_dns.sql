-- Phase 4, slice 1: DNS. Every zone is served by one primary DNS node (the agent writes
-- BIND zone files there and lists them in a catalog zone the secondaries follow).
-- No zone could be created before this migration, so the table is empty.
ALTER TABLE dns_zones ADD COLUMN node_id uuid NOT NULL REFERENCES nodes(id);

-- A removed zone stays as a tombstone; the domain can get a new zone.
ALTER TABLE dns_zones DROP CONSTRAINT dns_zones_domain_id_key;
CREATE UNIQUE INDEX dns_zones_domain_uq ON dns_zones (domain_id) WHERE deleted_at IS NULL;
CREATE INDEX dns_zones_account_idx ON dns_zones (account_id) WHERE deleted_at IS NULL;

ALTER TABLE dns_records
    ADD CONSTRAINT dns_records_name_len CHECK (char_length(name) BETWEEN 1 AND 253),
    ADD CONSTRAINT dns_records_content_len CHECK (octet_length(content) BETWEEN 1 AND 4096),
    ADD CONSTRAINT dns_records_priority CHECK (priority BETWEEN 0 AND 65535);
