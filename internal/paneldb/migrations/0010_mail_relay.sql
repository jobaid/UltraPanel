-- Phase 4, slice 4: websites' PHP mail. An account with mail has one relay login on its
-- mail node; the panel keeps only its hash (the web node gets the password once, sealed).
ALTER TABLE accounts ADD COLUMN mail_relay_hash text
    CONSTRAINT accounts_mail_relay_hash CHECK (mail_relay_hash LIKE '{ARGON2ID}$argon2id$%');
