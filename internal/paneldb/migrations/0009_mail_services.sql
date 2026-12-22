-- Phase 4, slice 3: mail node services. A plan's hourly send cap applies to each mailbox
-- (Rspamd counts per signed-in mailbox); 0 means no cap.
ALTER TABLE plans ADD CONSTRAINT plans_max_hourly_email CHECK (max_hourly_email BETWEEN 0 AND 1000000);
COMMENT ON COLUMN plans.max_hourly_email IS 'mail each mailbox may send per hour (0: no cap)';
COMMENT ON COLUMN mail_domains.max_hourly_email IS 'unused: the cap comes from the plan';
