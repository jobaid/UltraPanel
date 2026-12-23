-- Edge Nginx, an Apache or Nginx origin per account, Varnish, PHP-FPM and Redis (ADR-033).

-- 'apache' is the default because it has the web application firewall, which existing sites
-- may have on.
ALTER TABLE accounts
    ADD COLUMN web_server             text    NOT NULL DEFAULT 'apache' CHECK (web_server IN ('apache', 'nginx')),
    -- Varnish for the whole account; domains.varnish_enabled says which of its sites use it.
    ADD COLUMN varnish_enabled        boolean NOT NULL DEFAULT false,
    ADD COLUMN varnish_preset         text    NOT NULL DEFAULT 'none' CHECK (varnish_preset IN ('none', 'wordpress', 'drupal11')),
    ADD COLUMN varnish_ttl_seconds    integer NOT NULL DEFAULT 300 CHECK (varnish_ttl_seconds BETWEEN 10 AND 604800),
    ADD COLUMN varnish_bypass_paths   text[]  NOT NULL DEFAULT '{}' CHECK (cardinality(varnish_bypass_paths) <= 20),
    ADD COLUMN varnish_bypass_cookies text[]  NOT NULL DEFAULT '{}' CHECK (cardinality(varnish_bypass_cookies) <= 20),
    -- The token that allows clearing the account's cache, sealed (secretbox). Made on first use.
    ADD COLUMN varnish_token_enc      bytea,
    ADD COLUMN redis_enabled          boolean NOT NULL DEFAULT false,
    ADD COLUMN redis_memory_mb        integer NOT NULL DEFAULT 64 CHECK (redis_memory_mb BETWEEN 32 AND 4096);

UPDATE accounts a SET varnish_enabled = true
 WHERE EXISTS (SELECT 1 FROM domains d WHERE d.account_id = a.id AND d.varnish_enabled AND d.deleted_at IS NULL);

-- A site's own Nginx rules, as typed. The agent parses them again and writes only what it
-- renders from the parsed form. If a node refuses them, the reason is in conditions ("Rules").
ALTER TABLE domains
    ADD COLUMN nginx_rules text NOT NULL DEFAULT '' CHECK (octet_length(nginx_rules) <= 16384);

ALTER TABLE plans
    ADD COLUMN php_max_children integer NOT NULL DEFAULT 10  CHECK (php_max_children BETWEEN 1 AND 200),
    ADD COLUMN max_upload_mb    integer NOT NULL DEFAULT 64  CHECK (max_upload_mb BETWEEN 1 AND 128),
    ADD COLUMN redis_max_mb     integer NOT NULL DEFAULT 128 CHECK (redis_max_mb BETWEEN 32 AND 4096);
