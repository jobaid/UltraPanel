-- Phase 3, slice 2: API tokens.
--
-- A token is "op_<id>_<secret>": the id finds the row, the 256-bit secret is checked
-- against token_hash (SHA-256; a slow hash adds nothing for a random 256-bit secret).
-- A token stops working when it expires, is revoked, its owner is disabled, or the owner's
-- password changes (created_at < principals.password_changed_at).

ALTER TABLE api_tokens
    ADD CONSTRAINT api_tokens_name_len   CHECK (char_length(name) BETWEEN 1 AND 64),
    ADD CONSTRAINT api_tokens_hash_len   CHECK (octet_length(token_hash) = 32),
    ADD CONSTRAINT api_tokens_scopes     CHECK (scopes <@ ARRAY['domains','databases','accounts','plans']::text[]
                                               AND cardinality(scopes) > 0);
CREATE INDEX api_tokens_principal_idx ON api_tokens (principal_id) WHERE revoked_at IS NULL;

-- Customers need the new "api" feature to make tokens. The stock feature set gets it;
-- feature sets admins made keep what they chose.
UPDATE feature_sets SET features = features || ARRAY['api'] WHERE name = 'default' AND NOT ('api' = ANY(features));
