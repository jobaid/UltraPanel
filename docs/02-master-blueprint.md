# UltraPanel — Master Blueprint

**Target OS:** EL10 (AlmaLinux 10 / Rocky Linux 10), x86_64 and aarch64
**Language:** Go 1.27 · **Control-plane DB:** Percona PostgreSQL 19.0 · **Workload DB:** Percona Server 8.4 LTS
**Decisions:** see [`03-decisions.md`](03-decisions.md) · **Prior art:** [`01-openpanel-reverse-engineering.md`](01-openpanel-reverse-engineering.md)

---

## 1. Goals

1. **VPS-grade isolation on shared hosting.** Each tenant has its own uid, rootless
   containers, cgroup slice, XFS project quota and database user.
2. **One source of truth.** Every customer-visible object lives in PG 19 on the master.
   Nodes are reconciled replicas of that state and can be rebuilt from it.
3. **Nodes survive master outages.** Sites, mail and DNS keep serving. Only changes pause.
4. **Small and boring.** Two Go binaries, two DB engines, RPM packages, systemd.
   No Docker, no Redis, no Node.js toolchain. The one exception is a socket-only Valkey
   that serves Rspamd on mail nodes (ADR-012).
5. **Secure by construction.** The control plane never touches a host filesystem. Agents
   do tenant I/O as the tenant. Shared config comes only from typed structs.

## 2. Topology

```
                  Admins / Resellers / End-users / FOSSBilling
                                   │ HTTPS (HTMX UI + /api/v1)
                ┌──────────────────▼──────────────────┐
                │ MASTER                              │
                │  panel-api (Go)                     │
                │   ├─ UI (html/template + HTMX)      │
                │   ├─ REST /api/v1 + provisioning    │
                │   ├─ WebAuthn / TOTP / sessions     │
                │   ├─ reconciler + outbox dispatcher │
                │   └─ internal CA (node certs)       │
                │  Percona PostgreSQL 19.0            │
                └───────┬───────────────┬─────────────┘
              gRPC mTLS │               │ gRPC mTLS
      ┌─────────────────▼───┐   ┌───────▼─────────────┐   ┌──────────────────┐
      │ WEB NODE (n)        │   │ MAIL NODE (m)       │   │ DNS (k)          │
      │ panel-agent         │   │ panel-agent         │   │ BIND 9 secondary │
      │ Nginx :80/:443, then│   │ Postfix · Dovecot   │   │ catalog zones    │
      │ Varnish, Nginx or   │   │ Rspamd · Roundcube  │   └──────────────────┘
      │ Apache on loopback  │   │ Valkey (socket only,│
      │ tenant PHP-FPM+Redis│   │  Rspamd state)      │
      │                     │   │ Roundcube: SQLite   │
      │  (Podman, rootless) │   └─────────────────────┘
      │ Percona Server 8.4  │
      │ XFS /srv/tenants    │──► restic + rclone ─► Drive / OneDrive / S3 / SFTP
      └─────────────────────┘
```

**Node roles** (a node may have several): `web`, `db` (dedicated Percona later), `mail`, `dns`.

## 3. Binaries

### 3.1 `cmd/panel-api` (master only)
* Owns `internal/paneldb` (pgx/v5 + sqlc). **No other binary links it.**
* HTTP: UI + `/api/v1` + `/api/v1/provisioning` (billing) + `/oauth/callback/{provider}`.
* Background workers, all in-process and coordinated by PG:
  * **Outbox dispatcher:** `LISTEN outbox` → claims rows `FOR UPDATE SKIP LOCKED` → `Apply` RPC to the node.
  * **Job runner:** backups, ACME renewals, usage collection, quota recalculation.
  * **Status ingester:** consumes the agents' `StreamEvents` and updates `observed_generation` and conditions.
  * **Janitor:** purges expired UNLOGGED rows and rotates node certs.

### 3.2 `cmd/panel-agent` (every node)
* Owns `internal/datastore/percona_mysql`. Connects to the local Percona over a unix socket.
* gRPC server on `:7443`, mTLS. **Accepts only the master's client cert.**
* Reconcilers, one per resource kind. Each is idempotent and generation-fenced:
  `Tenant`, `Site`, `PHPRuntime`, `Database`, `DatabaseUser`, `Certificate`,
  `MailDomain`, `Mailbox`, `DNSZone`, `CronJob`, `BackupPolicy`.
* Runs as root but **drops to the tenant uid** (`SysProcAttr.Credential`) for any I/O inside
  `/srv/tenants/<uid>`. Paths are opened with `os.Root` (RESOLVE_BENEATH semantics).
* Keeps a **local state cache** (`/var/lib/ultrapanel/agent/state.json`) so it can
  re-converge after a reboot while the master is down.

## 4. Resource lifecycle — desired state with generation fencing

```
UI / API / billing
   │  BEGIN
   │   UPDATE sites SET spec=$new, desired_generation = desired_generation + 1 ... RETURNING gen
   │   INSERT INTO outbox(kind,'site', id, gen, node_id, payload)
   │  COMMIT ── NOTIFY outbox
   ▼
dispatcher (SKIP LOCKED) ──Apply{kind,id,generation,spec}──► agent
                                                              │ if gen <= last_applied[id]: return STALE (no-op)
                                                              │ reconcile → persist last_applied
   observed_generation=gen, conditions ◄──ApplyResult/Event───┘
```

* **Fencing rule (agent):** apply only if `req.generation > last_applied_generation`.
  Out-of-order or duplicate deliveries are harmless.
* **Fencing rule (master):** `UPDATE … SET observed_generation=$g WHERE id=$id AND observed_generation < $g AND desired_generation >= $g`.
* **Delete** is a spec with `deleted=true` and a new generation (tombstone). The row is
  hard-deleted once it is observed.
* **Retries:** exponential backoff on `outbox.attempts`. After N attempts the resource
  condition becomes `Degraded` and an admin alert is raised.

## 5. Identity, auth and authorization

| Principal | Auth | Scope |
| --- | --- | --- |
| Master Admin | Passkey (required) + TOTP fallback | everything |
| Reseller | Passkey / password + TOTP | own accounts, allowed plans |
| End-user | Passkey / password (+ TOTP per plan policy) | own account |
| API token | `op_<id>_<secret>` (Argon2id-hashed) | scopes ∩ plan features, optional read-only, expiry |
| Billing system | HMAC-SHA256 signed requests, per-integration key | provisioning endpoints only |
| Node agent | mTLS cert, SAN `spiffe://ultrapanel/node/<uuid>` | gRPC only |

* Sessions: opaque 256-bit id in a `__Host-` cookie, stored as **SHA-256 hash** in UNLOGGED `sessions`.
  Idle and absolute TTLs. Optional IP binding.
* CSRF: synchronizer token for cookie-authenticated mutations. Bearer-only routes are exempt.
* Authorization: `plan → feature_set → features[]` checked by route middleware, and every
  query carries an `account_id` ownership predicate.
* Every mutation writes to `audit_log` (actor, impersonator, IP, action, target, diff hash).

## 6. Tenant isolation stack (web node)

| Layer | Mechanism |
| --- | --- |
| Identity | Linux user `t<uid>`, uid ≥ 100000, nologin, subuid/subgid range |
| Processes | rootless Podman (Quadlet `up-php-fpm-<ver>.container`, `up-redis.container`), an SELinux category pair per tenant, seccomp default, `--cap-drop=all`, read-only rootfs |
| Resources | systemd `user-<uid>.slice`: `CPUQuota`, `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `IOWeight` |
| Disk | XFS project quota on `/srv/tenants/<uid>` (blocks + inodes) |
| Network | per-tenant Podman network. Egress filtered by nftables (SMTP only to the mail relay) |
| Database | one Percona user per DB user, `MAX_USER_CONNECTIONS` from the plan, grants only on `t<uid>_%` schemas |
| Files | SFTP chroot (`internal-sftp`). The web file manager goes through the agent as the tenant uid |

## 7. Backups (ADR-002)

* **Admin policies:** node-wide, nightly, to admin destinations. Includes tenants, DBs
  (XtraBackup) and node config.
* **Tenant policies:** per account, to an admin destination and/or the tenant's own OAuth
  destination. Per-DB logical dumps plus restic file snapshots.
* Restore runs as a job: a restic restore to staging inside the tenant root, swapped in
  only after a verify step.
* **The panel schedules and nodes hold credentials only while a job runs** (ADR-023): the panel
  queues a run per account, starts one at a time per node with `RunJob` (credentials over mTLS)
  and polls `GetJob`. One restic repository per node per destination.
* **Customers' own backups** (ADR-026): their own Drive or OneDrive and schedule, bounded by
  the plan (`max_backup_destinations`, `backup_retention_days`); customer restore of their
  own account.
* **Google Drive and OneDrive** (ADR-025): sign-in with OAuth + PKCE; the panel refreshes
  tokens before jobs and keeps rotated ones, nodes get them only in the job's tmpfs config.
* **Restores** (ADR-024) fetch and check everything into root-only staging, copy the files in as
  the tenant, replace databases with a saved copy to fall back on, and swap the files in last.

## 8. Repository layout

```
UltraPanel/
├── api/proto/ultrapanel/agent/v1/agent.proto   # mTLS gRPC contract
├── cmd/
│   ├── panel-api/                            # master
│   └── panel-agent/                          # node
├── internal/
│   ├── config/                               # env + file config
│   ├── mtls/                                 # TLS 1.3 server/client, SPIFFE SAN check
│   ├── paneldb/                              # panel-api ONLY → PG 19
│   │   ├── pool.go  statemachine.go  ephemeral.go  migrate.go
│   │   └── migrations/0001_init.sql
│   ├── datastore/percona_mysql/              # panel-agent ONLY → Percona 8.4 + XtraBackup
│   └── storage/xfsquota/                     # XFS project quota commands (argv only)
├── integrations/fossbilling/                 # server manager adapter (Phase 3)
├── web/                                      # templates + Tailwind input (Phase 2)
└── docs/
```

## 9. Delivery phases

| Phase | Scope | Exit criteria |
| --- | --- | --- |
| **1 — Spine** *(this scaffold)* | Repo, PG 19 schema + migrator, state machine + outbox, ephemeral store, mTLS gRPC contract, agent skeleton with health, Percona datastore, XFS quota argv | `go build ./... && go vet ./... && go test ./...` green. Schema applies cleanly on PG 19 |
| **2 — Tenancy MVP** | ✅ *Slice 1: admin UI (password sign-in, sessions, CSRF, dashboard, nodes + join tokens, plans, accounts → outbox).* ✅ *Slice 2: node enrollment (internal CA, fingerprinted join token, HTTPS enroll), NodeAgent over mTLS, heartbeat, outbox dispatcher, Tenant reconciler (user, home, cgroup slice, XFS quota).* ✅ *Slice 3: sites: vhosts (since replaced, ADR-033), rootless PHP Quadlet per tenant/PHP version, Let's Encrypt HTTP-01 with renewal and status sync, Sites UI.* ✅ *Slice 4: databases: schemas, users, full grant sets, sealed one-shot passwords, plan limits, Databases UI.* ✅ *Slice 5: passkey sign-in (WebAuthn, username-less, autofill), Sign-in & security page.* ✅ *Slice 6: customer panel under `/my` (overview, own sites, databases, sign-in methods; account-scoped queries, plan feature gates, suspended = read-only).* Exit test passed on a real EL10 server (ADR-032). | Create tenant → site serves PHP over HTTPS on a fresh EL10 node |
| **3 — Commerce** | ✅ *Slice 1: account lifecycle (suspend, unsuspend, change plan, new password, terminate), editable plans and feature sets, audit log page.* ✅ *Slice 2: API tokens (read/modify/full, scopes, expiry, hashed) and the bearer JSON API.* ✅ *Slice 3: signed billing provisioning API, Billing page, FOSSBilling server manager, login links.* ✅ *Slice 4: reseller packages, reseller panel (`/r`) and API tokens.* Exit test still open | FOSSBilling order provisions, suspends and terminates end-to-end |
| **4 — Mail & DNS** | Mail node role (incl. socket-only Valkey for Rspamd), mailbox/alias/DKIM reconcilers, Roundcube SSO, BIND catalog zones | Mail send/receive passes SPF/DKIM/DMARC. Zone change reaches the secondaries within 5 s. ✅ *Slice 1: DNS zones, primary node with catalog zone. Slice 2: mail domains, mailboxes, aliases, DKIM keys, mail DNS records. Slice 3: Rspamd + Valkey, DKIM signing, send cap, mail suspension. Slice 4: website mail relay. Slice 5: webmail with sign-in from the panel.* Exit test still open |
| **5 — Backups** | restic+rclone engine, admin and tenant OAuth destinations, restore wizard | Scheduled backup to OneDrive + full restore verified. ✅ *Slice 1: backup engine (S3 and SFTP destinations, nightly admin policy, per-account restic snapshots with database dumps). Slice 2: restore of files and databases, checked before anything changes. Slice 3: Google Drive and OneDrive destinations. Slice 4: customers' own backups and restores. Exit flow passes end to end against a fake provider; not yet against real OneDrive.* |
| **6 — Operations** | Account moves between nodes, usage metering, Varnish toggle, WAF (ModSecurity + OWASP CRS), importers | Live move with < 60 s write freeze. *Slice 1: usage metering (ADR-027). Slice 2: account moves (ADR-028). Slice 3: Varnish per site (ADR-029). Slice 4: firewall per site (ADR-030). Slice 5: cPanel import (ADR-031). Afterwards the web servers were replaced (ADR-033).* All slices built; the exit test on real servers is open |

## 10. Non-functional targets

* panel-agent idle RSS **< 30 MB**. panel-api idle RSS **< 60 MB**.
* Apply latency p95 **< 2 s** for site and DB changes on a healthy node.
* Master RPO for PG 19: **≤ 5 min** (WAL archiving with pgBackRest) and a documented restore.
* No tenant-controlled byte ever reaches `sh -c`, a config template without escaping, or
  a path outside the tenant root (see the isolation test suite in `internal/...`).
