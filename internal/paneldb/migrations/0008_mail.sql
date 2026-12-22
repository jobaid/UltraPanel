-- Phase 4, slice 2: mail domains, mailboxes and aliases on mail nodes (ADR-003).
-- No mail domain could be created before this migration, so the tables are empty.

-- A removed mail domain, mailbox or alias stays as a tombstone; the name can be used again.
ALTER TABLE mail_domains DROP CONSTRAINT mail_domains_domain_id_key;
CREATE UNIQUE INDEX mail_domains_domain_uq ON mail_domains (domain_id) WHERE deleted_at IS NULL;
CREATE INDEX mail_domains_account_idx ON mail_domains (account_id) WHERE deleted_at IS NULL;
CREATE INDEX mailboxes_domain_idx ON mailboxes (mail_domain_id) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX mail_aliases_source_uq ON mail_aliases (mail_domain_id, source_local_part) WHERE deleted_at IS NULL;

ALTER TABLE mail_domains
    ADD CONSTRAINT mail_domains_selector CHECK (dkim_selector ~ '^[a-z0-9]{1,32}$'),
    ADD CONSTRAINT mail_domains_dkim_len CHECK (octet_length(dkim_public_key) BETWEEN 1 AND 1024);
ALTER TABLE mailboxes
    ADD CONSTRAINT mailboxes_quota CHECK (quota_mb BETWEEN 0 AND 1048576),
    ADD CONSTRAINT mailboxes_hash CHECK (password_hash LIKE '{ARGON2ID}$argon2id$%');
ALTER TABLE mail_aliases
    ADD CONSTRAINT mail_aliases_source CHECK (source_local_part ~ '^([a-z0-9._+-]{1,64}|\*)$');
ALTER TABLE plans
    ADD CONSTRAINT plans_mailbox_quota CHECK (mailbox_quota_mb BETWEEN 0 AND 1048576);

-- Customers need the new "mail" feature for the Mail pages. The stock feature set gets it;
-- feature sets admins made keep what they chose.
UPDATE feature_sets SET features = features || ARRAY['mail'] WHERE name = 'default' AND NOT ('mail' = ANY(features));
