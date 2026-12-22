-- UltraPanel control-plane schema v1
-- Target: Percona Distribution for PostgreSQL 19.0 (uses built-in uuidv7(), PG >= 18)
-- Applied by internal/paneldb/migrate.go inside one transaction under an advisory lock.
--
-- Conventions
--   * Every reconciled resource carries:
--       desired_generation  bumped by the API in the same tx that writes the outbox row
--       observed_generation reported by the node agent (fenced, see statemachine.go)
--       conditions          [{type,status,reason,message,at}] from the agent
--       deleted_at          tombstone; row is hard-deleted after the tombstone is observed
--   * Enumerations are TEXT + CHECK (cheap to extend in later migrations).
--   * Numeric plan limits: 0 = unlimited.
--   * Secrets are never stored in plaintext: *_hash (Argon2id / SHA-256) or *_enc
--     (AES-256-GCM, DEK wrapped by a KEK that lives on disk, not in the DB).

-- ─────────────────────────────────────────────────────────────── infrastructure
CREATE TABLE nodes (
    id                  uuid PRIMARY KEY DEFAULT uuidv7(),
    hostname            text NOT NULL,
    roles               text[] NOT NULL CHECK (roles <@ ARRAY['web','db','mail','dns']::text[] AND cardinality(roles) > 0),
    status              text NOT NULL DEFAULT 'enrolling'
                        CHECK (status IN ('enrolling','ready','draining','offline','retired')),
    grpc_endpoint       text NOT NULL,                 -- host:7443
    public_ipv4         inet,
    public_ipv6         inet,
    agent_version       text,
    os_release          text,
    cert_serial         text,
    cert_not_after      timestamptz,
    capacity            jsonb NOT NULL DEFAULT '{}',   -- cpu, mem_mb, disk_mb reported by agent
    last_seen_at        timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX nodes_hostname_uq ON nodes (lower(hostname));

-- ─────────────────────────────────────────────────────────────── plans & features
CREATE TABLE feature_sets (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    name        text NOT NULL UNIQUE,
    features    text[] NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE plans (
    id                       uuid PRIMARY KEY DEFAULT uuidv7(),
    name                     text NOT NULL UNIQUE,
    description              text NOT NULL DEFAULT '',
    feature_set_id           uuid NOT NULL REFERENCES feature_sets(id),
    disk_mb                  bigint  NOT NULL DEFAULT 0 CHECK (disk_mb >= 0),
    inodes                   bigint  NOT NULL DEFAULT 0 CHECK (inodes >= 0),
    cpu_millicores           integer NOT NULL DEFAULT 0 CHECK (cpu_millicores >= 0),
    memory_mb                integer NOT NULL DEFAULT 0 CHECK (memory_mb >= 0),
    tasks_max                integer NOT NULL DEFAULT 0 CHECK (tasks_max >= 0),
    port_speed_mbps          integer NOT NULL DEFAULT 0 CHECK (port_speed_mbps >= 0),
    max_domains              integer NOT NULL DEFAULT 0,
    max_databases            integer NOT NULL DEFAULT 0,
    max_db_connections       integer NOT NULL DEFAULT 0,
    max_mailboxes            integer NOT NULL DEFAULT 0,
    mailbox_quota_mb         integer NOT NULL DEFAULT 0,
    max_hourly_email         integer NOT NULL DEFAULT 0,
    max_backup_destinations  integer NOT NULL DEFAULT 1,
    backup_retention_days    integer NOT NULL DEFAULT 14,
    php_versions             text[]  NOT NULL DEFAULT ARRAY['8.3','8.4','8.5'],
    created_at               timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reseller_packages (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    name              text NOT NULL UNIQUE,
    max_accounts      integer NOT NULL DEFAULT 0,
    max_disk_mb       bigint  NOT NULL DEFAULT 0,      -- soft limit
    allowed_plan_ids  uuid[]  NOT NULL DEFAULT '{}',
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────── identities
CREATE TABLE principals (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    kind                 text NOT NULL CHECK (kind IN ('admin','reseller','user')),
    username             text NOT NULL,
    email                text NOT NULL,
    password_hash        text,                          -- Argon2id PHC string; NULL = passkey-only
    totp_secret_enc      bytea,
    require_mfa          boolean NOT NULL DEFAULT false,
    reseller_package_id  uuid REFERENCES reseller_packages(id),
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active','locked','disabled')),
    password_changed_at  timestamptz NOT NULL DEFAULT now(), -- tokens issued before this are void
    created_at           timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'reseller') = (reseller_package_id IS NOT NULL))
);
CREATE UNIQUE INDEX principals_username_uq ON principals (lower(username));
CREATE INDEX principals_email_idx ON principals (lower(email));

CREATE TABLE webauthn_credentials (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    principal_id     uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    credential_id    bytea NOT NULL UNIQUE,
    public_key       bytea NOT NULL,
    sign_count       bigint NOT NULL DEFAULT 0,
    aaguid           uuid,
    transports       text[] NOT NULL DEFAULT '{}',
    backup_eligible  boolean NOT NULL DEFAULT false,
    backup_state     boolean NOT NULL DEFAULT false,
    nickname         text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_used_at     timestamptz
);
CREATE INDEX webauthn_credentials_principal_idx ON webauthn_credentials (principal_id);

CREATE TABLE api_tokens (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    principal_id  uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    name          text NOT NULL,
    token_hash    bytea NOT NULL UNIQUE,                -- SHA-256 of the secret part
    scopes        text[] NOT NULL DEFAULT '{}',          -- intersected with plan features at request time
    mode          text NOT NULL DEFAULT 'read' CHECK (mode IN ('read','modify','full')),
    expires_at    timestamptz,
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────── tenancy
CREATE TABLE accounts (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    principal_id         uuid NOT NULL UNIQUE REFERENCES principals(id),
    reseller_id          uuid REFERENCES principals(id),
    plan_id              uuid NOT NULL REFERENCES plans(id),
    node_id              uuid NOT NULL REFERENCES nodes(id),
    unix_uid             integer NOT NULL UNIQUE CHECK (unix_uid >= 100000),
    status               text NOT NULL DEFAULT 'active'
                         CHECK (status IN ('provisioning','active','suspended','moving','terminating')),
    suspended_reason     text,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE SEQUENCE account_uid_seq START 100000 MINVALUE 100000;
CREATE INDEX accounts_node_idx ON accounts (node_id);
CREATE INDEX accounts_reseller_idx ON accounts (reseller_id) WHERE reseller_id IS NOT NULL;

CREATE TABLE domains (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id           uuid NOT NULL REFERENCES accounts(id),
    name                 text NOT NULL CHECK (name = lower(name) AND name ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'),
    kind                 text NOT NULL CHECK (kind IN ('primary','addon','alias','subdomain')),
    parent_domain_id     uuid REFERENCES domains(id),
    docroot              text NOT NULL,                  -- relative to tenant root, validated by agent
    php_version          text,                           -- NULL = static site
    varnish_enabled      boolean NOT NULL DEFAULT false,
    hsts                 boolean NOT NULL DEFAULT false,
    redirect_to          text,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind IN ('alias','subdomain')) = (parent_domain_id IS NOT NULL))
);
CREATE UNIQUE INDEX domains_name_uq ON domains (name) WHERE deleted_at IS NULL;
CREATE INDEX domains_account_idx ON domains (account_id);

CREATE TABLE certificates (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    domain_id     uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    issuer        text NOT NULL DEFAULT 'letsencrypt' CHECK (issuer IN ('letsencrypt','zerossl','custom')),
    sans          text[] NOT NULL,
    not_before    timestamptz,
    not_after     timestamptz,
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','issued','failed','expired')),
    last_error    text,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX certificates_renewal_idx ON certificates (not_after) WHERE status = 'issued';

-- ─────────────────────────────────────────────────────────────── customer databases (Percona 8.4)
CREATE TABLE databases (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id           uuid NOT NULL REFERENCES accounts(id),
    name                 text NOT NULL CHECK (name ~ '^t[0-9]+_[a-z0-9_]{1,48}$'),
    charset              text NOT NULL DEFAULT 'utf8mb4',
    collation_name       text NOT NULL DEFAULT 'utf8mb4_0900_ai_ci',
    size_bytes           bigint,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX databases_name_uq ON databases (name) WHERE deleted_at IS NULL;

CREATE TABLE database_users (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id           uuid NOT NULL REFERENCES accounts(id),
    username             text NOT NULL CHECK (username ~ '^t[0-9]+_[a-z0-9_]{1,22}$'), -- MySQL max 32
    host_pattern         text NOT NULL DEFAULT 'localhost',
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX database_users_name_uq ON database_users (username, host_pattern) WHERE deleted_at IS NULL;

CREATE TABLE database_grants (
    database_user_id  uuid NOT NULL REFERENCES database_users(id) ON DELETE CASCADE,
    database_id       uuid NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
    privileges        text[] NOT NULL DEFAULT ARRAY['ALL'],
    PRIMARY KEY (database_user_id, database_id)
);

-- ─────────────────────────────────────────────────────────────── mail (dedicated mail nodes, ADR-003)
CREATE TABLE mail_domains (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id           uuid NOT NULL REFERENCES accounts(id),
    domain_id            uuid NOT NULL UNIQUE REFERENCES domains(id),
    mail_node_id         uuid NOT NULL REFERENCES nodes(id),
    dkim_selector        text NOT NULL DEFAULT 'op1',
    dkim_public_key      text,                           -- private key stays on the mail node
    max_hourly_email     integer NOT NULL DEFAULT 0,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mailboxes (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    mail_domain_id       uuid NOT NULL REFERENCES mail_domains(id),
    local_part           text NOT NULL CHECK (local_part ~ '^[a-z0-9._+-]{1,64}$'),
    password_hash        text NOT NULL,                  -- Dovecot ARGON2ID scheme string
    quota_mb             integer NOT NULL DEFAULT 0,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX mailboxes_addr_uq ON mailboxes (mail_domain_id, local_part) WHERE deleted_at IS NULL;

CREATE TABLE mail_aliases (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    mail_domain_id       uuid NOT NULL REFERENCES mail_domains(id),
    source_local_part    text NOT NULL,                  -- '*' = catch-all
    destinations         text[] NOT NULL CHECK (cardinality(destinations) BETWEEN 1 AND 50),
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────── DNS (BIND 9 catalog zones)
CREATE TABLE dns_zones (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id           uuid NOT NULL REFERENCES accounts(id),
    domain_id            uuid NOT NULL UNIQUE REFERENCES domains(id),
    serial               bigint NOT NULL DEFAULT 1,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE dns_records (
    id        uuid PRIMARY KEY DEFAULT uuidv7(),
    zone_id   uuid NOT NULL REFERENCES dns_zones(id) ON DELETE CASCADE,
    name      text NOT NULL,                             -- relative, '@' = apex
    type      text NOT NULL CHECK (type IN ('A','AAAA','CNAME','MX','TXT','SRV','CAA','NS','HTTPS','SVCB')),
    ttl       integer NOT NULL DEFAULT 3600 CHECK (ttl BETWEEN 60 AND 604800),
    priority  integer,
    content   text NOT NULL
);
CREATE INDEX dns_records_zone_idx ON dns_records (zone_id);

-- ─────────────────────────────────────────────────────────────── cron
CREATE TABLE cron_jobs (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id           uuid NOT NULL REFERENCES accounts(id),
    schedule             text NOT NULL,                  -- systemd OnCalendar expression
    command              text NOT NULL,                  -- run inside tenant container, argv-split by agent
    enabled              boolean NOT NULL DEFAULT true,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────── backups (ADR-002: admin + tenant OAuth)
CREATE TABLE backup_destinations (
    id                    uuid PRIMARY KEY DEFAULT uuidv7(),
    owner_scope           text NOT NULL CHECK (owner_scope IN ('admin','account')),
    account_id            uuid REFERENCES accounts(id) ON DELETE CASCADE,
    provider              text NOT NULL CHECK (provider IN ('gdrive','onedrive','s3','sftp')),
    display_name          text NOT NULL,
    config                jsonb NOT NULL DEFAULT '{}',   -- non-secret: folder id, bucket, endpoint
    oauth_subject         text,                          -- provider account email/id, for display
    secret_enc            bytea,                         -- refresh token / access key, AES-256-GCM
    secret_dek_wrapped    bytea,
    restic_password_enc   bytea NOT NULL,
    status                text NOT NULL DEFAULT 'active' CHECK (status IN ('active','reauth_required','disabled')),
    created_at            timestamptz NOT NULL DEFAULT now(),
    CHECK ((owner_scope = 'admin') = (account_id IS NULL))
);

CREATE TABLE backup_policies (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    owner_scope          text NOT NULL CHECK (owner_scope IN ('admin','account')),
    account_id           uuid REFERENCES accounts(id) ON DELETE CASCADE,
    node_id              uuid REFERENCES nodes(id),      -- admin node-wide policies
    schedule             text NOT NULL DEFAULT '*-*-* 03:00:00',
    retention_days       integer NOT NULL DEFAULT 14,
    include_files        boolean NOT NULL DEFAULT true,
    include_databases    boolean NOT NULL DEFAULT true,
    include_mail         boolean NOT NULL DEFAULT false,
    desired_generation   bigint NOT NULL DEFAULT 1,
    observed_generation  bigint NOT NULL DEFAULT 0,
    conditions           jsonb  NOT NULL DEFAULT '[]',
    deleted_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    CHECK ((owner_scope = 'admin') = (account_id IS NULL))
);

CREATE TABLE backup_policy_destinations (
    policy_id       uuid NOT NULL REFERENCES backup_policies(id) ON DELETE CASCADE,
    destination_id  uuid NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
    PRIMARY KEY (policy_id, destination_id)
);

CREATE TABLE backup_runs (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    policy_id       uuid NOT NULL REFERENCES backup_policies(id) ON DELETE CASCADE,
    destination_id  uuid NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
    status          text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
    snapshot_id     text,
    bytes_added     bigint,
    started_at      timestamptz,
    finished_at     timestamptz,
    error           text
);
CREATE INDEX backup_runs_policy_idx ON backup_runs (policy_id, started_at DESC);

-- ─────────────────────────────────────────────────────────────── billing (ADR-006: FOSSBilling first)
CREATE TABLE billing_integrations (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    kind        text NOT NULL CHECK (kind IN ('fossbilling','whmcs','blesta','custom')),
    name        text NOT NULL UNIQUE,
    hmac_key_enc bytea NOT NULL,
    allowed_ips cidr[] NOT NULL DEFAULT '{}',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE billing_services (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    integration_id       uuid NOT NULL REFERENCES billing_integrations(id),
    external_service_id  text NOT NULL,
    account_id           uuid NOT NULL UNIQUE REFERENCES accounts(id),
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (integration_id, external_service_id)
);

-- ─────────────────────────────────────────────────────────────── state machine plumbing
CREATE TABLE outbox (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id          uuid NOT NULL REFERENCES nodes(id),
    resource_kind    text NOT NULL,
    resource_id      uuid NOT NULL,
    generation       bigint NOT NULL,
    payload          jsonb NOT NULL,
    secret_enc       bytea,                              -- one-shot secrets (DB user password); nulled on delivery
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL DEFAULT now(),
    last_error       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    delivered_at     timestamptz,
    UNIQUE (resource_kind, resource_id, generation)
);
CREATE INDEX outbox_pending_idx ON outbox (node_id, next_attempt_at) WHERE delivered_at IS NULL;

CREATE TABLE jobs (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind          text NOT NULL,
    payload       jsonb NOT NULL DEFAULT '{}',
    status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed')),
    run_after     timestamptz NOT NULL DEFAULT now(),
    attempts      integer NOT NULL DEFAULT 0,
    max_attempts  integer NOT NULL DEFAULT 5,
    locked_by     text,
    locked_until  timestamptz,
    last_error    text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
CREATE INDEX jobs_ready_idx ON jobs (run_after) WHERE status = 'queued';

CREATE FUNCTION notify_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('outbox', NEW.node_id::text);
    RETURN NULL;
END $$;
CREATE TRIGGER outbox_notify AFTER INSERT ON outbox FOR EACH ROW EXECUTE FUNCTION notify_outbox();

CREATE FUNCTION notify_jobs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('jobs', NEW.kind);
    RETURN NULL;
END $$;
CREATE TRIGGER jobs_notify AFTER INSERT ON jobs FOR EACH ROW EXECUTE FUNCTION notify_jobs();

-- ─────────────────────────────────────────────────────────────── audit
CREATE TABLE audit_log (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at               timestamptz NOT NULL DEFAULT now(),
    actor_id         uuid REFERENCES principals(id),
    impersonator_id  uuid REFERENCES principals(id),
    via              text NOT NULL CHECK (via IN ('ui','api','billing','system','agent')),
    ip               inet,
    action           text NOT NULL,
    target_kind      text,
    target_id        uuid,
    details          jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at_brin ON audit_log USING brin (at);
CREATE INDEX audit_log_target_idx ON audit_log (target_kind, target_id);

-- ─────────────────────────────────────────────────────────────── ephemeral (UNLOGGED: no WAL, truncated on crash)
-- Losing these on crash only means users log in again / retry a challenge.
CREATE UNLOGGED TABLE sessions (
    id_hash              bytea PRIMARY KEY,              -- SHA-256(cookie value)
    principal_id         uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    impersonator_id      uuid REFERENCES principals(id) ON DELETE CASCADE,
    mfa_passed           boolean NOT NULL DEFAULT false,
    ip                   inet,
    user_agent           text,
    created_at           timestamptz NOT NULL DEFAULT now(),
    last_seen_at         timestamptz NOT NULL DEFAULT now(),
    idle_expires_at      timestamptz NOT NULL,
    absolute_expires_at  timestamptz NOT NULL
);
CREATE INDEX sessions_principal_idx ON sessions (principal_id);
CREATE INDEX sessions_expiry_idx ON sessions (idle_expires_at);

CREATE UNLOGGED TABLE webauthn_challenges (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    principal_id  uuid REFERENCES principals(id) ON DELETE CASCADE,  -- NULL for discoverable login
    purpose       text NOT NULL CHECK (purpose IN ('register','login','step_up')),
    session_data  jsonb NOT NULL,
    expires_at    timestamptz NOT NULL
);
CREATE INDEX webauthn_challenges_expiry_idx ON webauthn_challenges (expires_at);

CREATE UNLOGGED TABLE temp_links (
    token_hash    bytea PRIMARY KEY,
    purpose       text NOT NULL CHECK (purpose IN ('sso','download','password_reset','email_verify','oauth_state')),
    principal_id  uuid REFERENCES principals(id) ON DELETE CASCADE,
    target        jsonb NOT NULL DEFAULT '{}',
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz
);
CREATE INDEX temp_links_expiry_idx ON temp_links (expires_at);

CREATE UNLOGGED TABLE node_join_tokens (
    token_hash  bytea PRIMARY KEY,
    roles       text[] NOT NULL,
    created_by  uuid NOT NULL REFERENCES principals(id),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);

CREATE UNLOGGED TABLE rate_limits (
    bucket      text PRIMARY KEY,                        -- e.g. 'login:ip:203.0.113.7'
    hits        integer NOT NULL,
    window_end  timestamptz NOT NULL
);

-- ─────────────────────────────────────────────────────────────── seed
INSERT INTO feature_sets (name, features) VALUES
  ('default', ARRAY['domains','ssl','dns','php','databases','filemanager','sftp','cron','backups','account','sessions','passkeys']);
