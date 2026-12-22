-- Phase 3, slice 3: the billing provisioning API.
--
-- A billing system (FOSSBilling first) signs each request with its integration's key:
-- HMAC-SHA256 over "<unix time>\n<nonce>\n<METHOD>\n<path?query>\n<body>". The key is sealed with
-- the panel's key file (it must be readable to check signatures, unlike token hashes).
-- A billing system can only act on accounts it created (billing_services).

ALTER TABLE billing_integrations
    ADD COLUMN last_used_at   timestamptz,
    ADD COLUMN key_rotated_at timestamptz NOT NULL DEFAULT now(),
    ADD CONSTRAINT billing_integrations_name_len CHECK (char_length(name) BETWEEN 1 AND 64);

ALTER TABLE billing_services
    ADD CONSTRAINT billing_services_external_id_fmt CHECK (external_service_id ~ '^[A-Za-z0-9._-]{1,64}$');

-- Request nonces (hashed with the integration id) seen in the last 10 minutes, so a
-- captured request can't be replayed.
CREATE UNLOGGED TABLE billing_nonces (
    sig_hash    bytea PRIMARY KEY,
    expires_at  timestamptz NOT NULL
);
CREATE INDEX billing_nonces_expiry_idx ON billing_nonces (expires_at);

-- Sessions opened from a billing login link: not a fresh sign-in, so they can't change
-- sign-in methods or create API tokens until the person signs in with a password or passkey.
ALTER TABLE sessions ADD COLUMN via_link boolean NOT NULL DEFAULT false;
