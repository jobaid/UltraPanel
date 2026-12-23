# UltraPanel: project overview

One document for the whole project: what it is, how it's built, the plan, what each slice
delivered, every package and its main functions, the HTTP routes, the settings, and how to
run and test it. The detailed reasoning lives in the other docs:

| Doc | Read it for |
| --- | --- |
| [01-openpanel-reverse-engineering.md](01-openpanel-reverse-engineering.md) | Clean-room study of OpenPanel and the license boundary (§0) |
| [02-master-blueprint.md](02-master-blueprint.md) | Topology, desired-state engine, auth, isolation, backups, phases |
| [03-decisions.md](03-decisions.md) | ADR-001 to ADR-027 |
| [../README.md](../README.md) | Quick start, node requirements, status |

Status as of this writing: **Phase 1 done, Phase 2 slices 1–6 done (admin UI, enrollment, sites, databases, passkeys, customer panel), Phase 3 slices 1–4 done (account lifecycle, plan and feature-set editing, audit log page; API tokens and the JSON API; billing API and the FOSSBilling adapter; resellers), Phase 4 slices 1–5 done (DNS; mail domains, mailboxes and aliases; Rspamd with Valkey, DKIM signing, send cap and mail suspension; the mail relay for websites; webmail with sign-in from the panel), Phase 5 done (the backup engine: S3 and SFTP destinations, a nightly policy, restic snapshots of every account; restore of files and databases; Google Drive and OneDrive destinations; customers' own backups and restores), Phase 6 done (usage metering; account moves between nodes; the Varnish cache per site; the web application firewall per site; cPanel imports).** The Phase 2 exit test passed on a real EL10 server (AlmaLinux 10.3 in a virtual machine, with a self-signed certificate; ADR-032). The Phase 3 exit test (an order inside a real FOSSBilling), the Phase 4 exit test (real mail nodes) and the Phase 5 exit test against real OneDrive are still open; Phase 5's exit flow passes end to end against a fake provider and a recording node.

---

## 1. What it is

A multi-server web hosting control panel for **EL10** (AlmaLinux 10 / Rocky Linux 10).
One **master** holds all customer-visible state. Many **nodes** run the workloads
(web, database, later mail and DNS). The master never touches a node's files directly: it
records the desired state, and the node's agent makes the host match it.

**Ground rules**

* Clean-room: no OpenPanel code, templates, strings, name or logo (OpenPanel is under a
  custom EULA plus CC BY-NC 4.0).
* Exactly two database engines (ADR-001):
  * **Percona Distribution for PostgreSQL 19.0**: the master's control-plane database, used only by `panel-api`.
  * **Percona Server for MySQL 8.4 LTS**: customer databases on nodes, used only by `panel-agent`.
* Not in the stack: Docker, Apache, Nginx, OpenResty, FTP, MySQL-type switching, customer
  PostgreSQL, MongoDB, Redis. Caching, sessions, queues and rate limits use PG UNLOGGED tables
  and LISTEN/NOTIFY.
* One exception: mail nodes run a socket-only **Valkey** for Rspamd (ADR-012).

**Confirmed choices** (from the start of the project)

| Topic | Choice |
| --- | --- |
| Backups | Both Google Drive and OneDrive, for admins and users (ADR-002) |
| Mail | Dedicated mail nodes (ADR-003) |
| Disk limits | XFS project quotas (ADR-004) |
| UI | Server-rendered HTML + HTMX (ADR-005) |
| Billing | FOSSBilling first (ADR-006) |
| Rspamd state | Valkey on mail nodes only (ADR-012) |
| Containers | Rootless Podman via Quadlet (ADR-007) |
| Web server | Nginx in front; Apache or Nginx per account behind it; Varnish in between if wanted; PHP-FPM and Redis per tenant (ADR-033) |
| DNS | BIND 9 with catalog zones (ADR-009) |
| File transfer | SFTP only, no FTP (ADR-010) |
| Sign-in | Passkeys (WebAuthn) plus passwords (ADR-013) |
| Customer panel | Same origin under `/my`, account scope in every query (ADR-014) |

---

## 2. Architecture

```
Admins / customers / FOSSBilling
              │  HTTPS (HTML + HTMX, JSON for passkey ceremonies)
              ▼
┌──────────────────────────── master ────────────────────────────┐
│ panel-api                                                       │
│   web UI (sessions, CSRF, passkeys)   POST /api/v1/enroll       │
│   nodes.Manager: heartbeat, outbox dispatcher, cert sync        │
│   janitor (expired sessions, challenges, links, rate limits)    │
│   internal CA (pki)   secret key file (secretbox KEK)           │
│                     │                                           │
│   PostgreSQL 19: state + outbox + audit + UNLOGGED ephemerals   │
└─────────────────────┬───────────────────────────────────────────┘
                      │ gRPC over mTLS 1.3
                      │ master = spiffe://ultrapanel/control-plane
                      │ node   = spiffe://ultrapanel/node/<uuid>
                      ▼
┌──────────────────────────── node ──────────────────────────────┐
│ panel-agent (NodeAgent service)                                 │
│   TenantReconciler: Linux user, home, cgroup slice, XFS quota   │
│   SiteReconciler: Nginx, Apache, Varnish, PHP-FPM, Redis        │
│   CertManager: Let's Encrypt HTTP-01 (lego), renewal            │
│   DBReconciler: Percona schemas, users, grants                  │
│   SpecStore + AppliedStore (last applied generation per item)   │
└─────────────────────────────────────────────────────────────────┘
```

### 2.1 Desired state and the outbox

Every node-side resource (tenant, domain, database, database user, and later mail, DNS,
cron, backups) has a row on the master with a `desired_generation` and an
`observed_generation`.

1. A change and an **outbox** row are written in one transaction (`paneldb.Enqueue`,
   `Bump`, `MarkDeleted`).
2. `nodes.Manager` wakes on `LISTEN/NOTIFY` (plus a 10-second sweep) and calls
   `DispatchOutbox` for each node.
3. Rows are delivered **in order per resource**: a row waits while an earlier undelivered
   row for the same resource exists. The loop keeps going while it makes progress.
4. The agent's `Apply` answers one of four ways:

   | Answer | Meaning |
   | --- | --- |
   | **APPLIED** | Observed generation recorded, conditions stored. |
   | **STALE** | The node already has a newer generation (fencing). |
   | **REJECTED** | The spec is invalid. Not retried. |
   | **Unavailable** | Transient failure. Retried with backoff. |

5. Deleted resources are hard-deleted once their deletion is observed.

### 2.2 Dry-run mode

On non-Linux hosts (and with `ULTRAPANEL_AGENT_DRYRUN=true`) the agent uses `DryRunner`,
`DryFS` and `DryEngine`. They log the commands, files and SQL they would run instead of
running them. That is how the whole system runs on Windows for development.

### 2.3 Secrets

| Secret | How it is stored |
| --- | --- |
| Admin and customer passwords | Argon2id hashes only. |
| Session cookies, join tokens, temp links | Random 256-bit values; only their SHA-256 is stored. |
| Database passwords | Generated by the panel and shown once. Sealed with **secretbox** (see below) into `outbox.secret_enc` until the node has them, then erased. The agent never logs or stores them. |
| The KEK file (`ULTRAPANEL_KEK_FILE`) and the CA directory | Never in the database. Back them up together. |

**secretbox** encryption:

* A random data key per secret encrypts the secret with AES-256-GCM.
* The data key is wrapped by the key file (KEK), also with AES-256-GCM.
* Each sealed value is bound to its outbox row (`outbox:<kind>:<id>:<gen>`), so it can't be copied onto another row.

---

## 3. Delivery plan

| Phase | Scope | Status |
| --- | --- | --- |
| **1 — Spine** | Repo, PG schema + migrator, state machine + outbox, ephemeral store, gRPC contract, agent skeleton, Percona datastore, XFS quota argv | ✅ Done |
| **2 — Tenancy MVP** | Admin UI, enrollment, tenants, sites + HTTPS, databases, passkeys, customer panel | Slices 1–6 ✅, exit test ✅ (ADR-032) |
| **3 — Commerce** | Account lifecycle, feature sets, audit log UI, API tokens, FOSSBilling adapter, resellers | Slices 1–4 ✅, exit test open |
| **4 — Mail & DNS** | Mail nodes (Postfix, Dovecot, Rspamd + Valkey), DKIM, Roundcube SSO, BIND catalog zones | Slices 1–5 ✅ (DNS, mail domains, mail node services, website mail relay, webmail), exit test open |
| **5 — Backups** | restic + rclone, Google Drive / OneDrive OAuth destinations, restore wizard | ✅ Slices 1–4 (backup engine, restore, Drive and OneDrive, customers' own backups) |
| **6 — Operations** | Account moves, usage metering, Varnish, WAF (ModSecurity + OWASP CRS), importers | All 5 slices ✅ (usage metering, account moves, Varnish, WAF, cPanel import) |

### What each Phase 2 slice delivered

| Slice | Delivered |
| --- | --- |
| **1. Admin UI** | Password sign-in (Argon2id, per-IP and per-user rate limits, equal timing for unknown users), sessions, two-layer CSRF, dashboard, nodes + one-time join tokens, plans, accounts (queued for the node). |
| **2. Enrollment** | Internal CA, join token `opj1.<secret>.<ca-fingerprint>`, `panel-agent enroll` over HTTPS, the NodeAgent gRPC service over mTLS, heartbeat (ready/offline), outbox dispatcher, tenant reconciler (user, home, cgroup limits, XFS quota). |
| **3. Sites** | Sites page: domain, www alias, PHP version or static, document root, HSTS. On the node: the web server's files, a rootless PHP container per tenant and PHP version, Let's Encrypt with placeholder certificate, renewal 30 days before expiry, status shown in the panel. (Built on OpenLiteSpeed; the web server part was replaced by ADR-033.) |
| **4. Databases** | Databases page: databases `t<uid>_name` (utf8mb4) and users `t<uid>_name@localhost` with full access to chosen databases of the same account. Plan limits. Sealed one-shot passwords, in-order delivery, full grant sets, prefix checks on the agent. The socket folder is mounted read-only into PHP containers. |
| **5. Passkeys** | Username-less passkey sign-in (button and autofill), Sign-in & security page (add up to 10, remove, new password, password off). Changes need a sign-in within 15 minutes and sign out other sessions. |
| **6. Customer panel** | Customers sign in (password or passkey) and land in `/my`: an overview of their plan, server and usage, plus their own sites, databases, database users and sign-in methods. Every query is limited to their own account; pages follow the plan's feature set; a suspended account is read-only. |

### Phase 3 slices

| Slice | Scope | Status |
| --- | --- | --- |
| **1. Account lifecycle and catalogue** | Account page with suspend (reason shown to the customer), unsuspend, change plan, new password, terminate. Plans editable (limits, PHP versions, DB connections per user) with the new limits sent to every account on the plan. Feature sets created and edited. Audit log page with filters and paging. | ✅ Done |
| **2. API tokens + JSON API** | Tokens `op_<id>_<secret>` on the Sign-in & security page (name, read/modify/full, scopes, expiry, shown once); bearer-authenticated `/api/v1` for accounts, plans, sites and databases, scopes ∩ plan features. | ✅ Done |
| **3. Billing API + FOSSBilling adapter** | `billing_integrations` with an HMAC key, signed provisioning endpoints (idempotent create by external id, suspend, unsuspend, terminate, change plan, password, single-use login link), the PHP server-manager module in `integrations/fossbilling`. Phase 3 exit test: a FOSSBilling order provisions, suspends and terminates end to end. | ✅ Done. The adapter passed its PHP test (PHP 8.4) against a live panel: a whole order, retries, refusals and a login link. The exit test inside a real FOSSBilling install is still to do. |
| **4. Resellers** | Reseller packages (account cap, allowed plans, disk to hand out), reseller sign-ins, a `/r` area with the account, site, database and security pages limited to the reseller's own accounts, reseller API tokens, admin **Resellers** pages. An account the provider suspends is frozen for its reseller. | ✅ Done |

### Phase 4 slices

| Slice | Scope | Status |
| --- | --- | --- |
| **1. DNS** | DNS zones for sites' domains (admin, reseller, customer with the `dns` feature): NS records for the provider's name servers, A/AAAA for the account's server, records A, AAAA, CNAME, MX, TXT, SRV, CAA and NS, checked on the panel and again on the node. One primary DNS node writes BIND zone files and an RFC 9432 catalog zone that secondaries follow. Zones go with their site and account. Node public addresses on the Nodes page. | ✅ Done (dry run; not yet on a real BIND) |
| **2. Mail domains and mailboxes** | Mail domains on a mail node, mailboxes and aliases; the agent renders Postfix `lmdb:` maps and the Dovecot passwd-file, makes DKIM keys and reports the public key; MX, SPF, DKIM and DMARC records added to the zone. | ✅ Done (dry run; not yet on a real Postfix/Dovecot) |
| **3. Mail node services** | Rspamd with socket-only Valkey (ADR-012): Valkey's configuration, ACL and password, Rspamd's connection; DKIM signing with the node's keys; the plan's hourly send cap per mailbox; suspension (mail keeps arriving, mailboxes can't sign in, nothing is signed). Rspamd files are checked with `rspamadm configtest` and rolled back if refused. | ✅ Done (dry run; not yet on a real Rspamd) |
| **4. Website mail relay** | An account with mail gets one relay login on its mail node (`t<uid>@relay.invalid`), which may send as any address of its mail domains and has the plan's send cap. The web node gets the password once (sealed in the outbox, like database passwords) and writes an msmtp file that every PHP container of the tenant mounts read-only. The login goes with the account's last mail domain. | ✅ Done (dry run; not yet with real Postfix and msmtp) |
| **5. Webmail** | Roundcube (SQLite) on the mail node. A mailbox's **Webmail** button asks the mail node's agent (new `CreateWebmailLogin` RPC) for a one-time token, valid for a minute, and sends the browser to `https://<mail node>/?_task=login&ultrapanel_sso=<token>`. Our Roundcube plugin uses the token once and signs in; Roundcube reaches IMAP and SMTP as a Dovecot master user with the mailbox as authorization ID, so no mailbox password is needed. Roundcube's own login form is refused. Suspended accounts get no tokens. | ✅ Done (plugin tested under PHP; not yet in a real Roundcube) |

Phase 4 exit test: mail sent and received passes SPF, DKIM and DMARC; a zone change reaches the
secondaries within 5 s. Both need real servers.

### Phase 5 slices

| Slice | Scope | Status |
| --- | --- | --- |
| **1. Backup engine** | Admin **Backups** page: S3-compatible and SFTP destinations (secrets sealed), one nightly policy (UTC time, retention, destination, on/off), **Back up now**, recent runs. The panel queues a run per account and starts one at a time per node with `RunJob`, following it with `GetJob`. The node dumps the account's databases and makes one restic snapshot of home folder and dumps, through rclone, then forgets snapshots past the retention. Credentials are on the node only in tmpfs while the job runs (ADR-023). | ✅ Done (dry run; not yet with real restic, rclone and a bucket) |
| **2. Restore** | **Restore…** on a succeeded backup: choose the files and/or databases (only those the backup holds and the account still has), type the username to confirm. The node checks the snapshot is the account's, restores with `--verify` into a root-only staging folder, checks each dump is complete and copies the files into the home folder as the tenant (so the quota applies and links can't redirect root). Then it replaces each database (saving it first and putting it back on failure) and swaps the files in. `.cache`, `.config` and `.local` stay (ADR-024). | ✅ Done (dry run; not yet with real restic, MySQL and XFS) |
| **3. OAuth destinations (admin)** | **Connect Google Drive / OneDrive** on the Backups page (when the operator set up the OAuth client): sign in at the provider with OAuth 2.0 + PKCE, the refresh token is sealed. The panel refreshes the access token before jobs and keeps rotated tokens; a refused sign-in marks the destination **sign in again**, and **Reconnect** replaces only the token, so existing snapshots stay usable (ADR-025). | ✅ Done (tested against a fake provider; not yet against Google and Microsoft) |
| **4. Tenant backups** | **Backups** in the customer panel (plan feature `backups`): connect their own Google Drive or OneDrive (up to the plan's `max_backup_destinations`), their own daily schedule (retention up to the plan's `backup_retention_days`, also capped when each job runs), **Back up now**, and restore of their own account from their backups or the provider's. Customers never see the provider's destination names or run errors. Removing the destination their schedule uses ends the schedule (ADR-026). | ✅ Done (exit flow — a scheduled backup to a customer's OneDrive and a full restore — passes end to end against a fake provider and a recording node; not yet against real OneDrive) |

Phase 5 exit test: a scheduled backup to OneDrive and a full restore, verified.

### Phase 6 slices

| Slice | What | Status |
| --- | --- | --- |
| **1. Usage metering** | The panel asks every ready node (`GetUsage`, every 15 min) what each tenant uses: disk and inodes from its XFS project, CPU time and memory from its systemd slice, database bytes from Percona. One sample per account per round, kept 8 days. Customers see disk, files, databases, CPU over 24 h and memory on their overview, admins on the account page, with meters against the plan (ADR-027). | ✅ Done (dry run with canned reports; not yet on a real XFS volume) |
| **2. Account moves** | An admin moves an account to another node from its page. The new node pulls the home with rsync over the agents' mTLS (`Pull`, allowed only to the node named in the move ticket), first while the sites are live. Then the sites freeze: the old node stops the tenant and locks its MySQL users, the new node copies what changed, the databases, the users with their password hashes and the certificates. One transaction switches the node, DNS records and mail relay password. The old node is cleaned up after an hour. A failure before the switch gives the account back (ADR-028). | ✅ Done (two agents in dry run over real mTLS: sites frozen about 0.3 s; not yet with real rsync and Percona) |
| **3. Varnish** | A cache switch per site, on the Sites page and in the API; plan feature `varnish` for customers. A node without a working Varnish serves the site directly and says so (ADR-029). | ✅ Done, then rebuilt as part of the web stack below |
| **4. WAF** | ModSecurity with the OWASP Core Rule Set per site: off, log only or block, with rules to leave out, from the Sites page and the API; plan feature `waf` for customers. Where it can't work, the site is served unprotected and the page says so (ADR-030). | ✅ Done, then rebuilt on Apache as part of the web stack below |
| **5. Importers** | An admin imports a full cPanel backup into a new account from its page: the node reads the file, the page shows its sites and databases, the admin picks, and the panel makes them and loads files and data with the tenant's own rights. Mail, DNS, cron and PostgreSQL don't come along. Other panels' formats aren't read yet (ADR-031). | ✅ Done (made-up backups, stand-in tar and mysql processes; not yet with a real cPanel backup or Percona) |

Phase 6 exit test: a live move with under 60 s of write freeze. `TestIntegrationAccountMove` passes it with two agents (recording runners, stand-in mysqldump and mysql processes); the run on real servers is still open.

### After Phase 6: the web stack

OpenLiteSpeed is replaced on every web node (ADR-033):

```
visitor ─ :80/:443 ─► edge Nginx ─┬──────────────────────────► origin Nginx  127.0.0.1:8081 ─┐
                                  └─► Varnish 127.0.0.1:6081 ─► origin Apache 127.0.0.1:8082 ─┴─► PHP-FPM socket of the tenant
```

| What | Status |
| --- | --- |
| Apache or Nginx per account, changed on the **Web server** page while its sites stay online | ✅ Done, tried on EL10 |
| Nginx rules per site (accounts on Nginx): parsed, checked against a list, written again from the parsed form | ✅ Done, tried on EL10 |
| Varnish per account and site: presets for WordPress and Drupal 11, time, folders and cookies that skip it; clearing by page, prefix, pattern, tag or everything, from the panel and from PHP | ✅ Done, tried on EL10 with small test pages, not with a real WordPress or Drupal |
| Redis per account: a cache on a unix socket, size limited by the plan, with settings to paste for WordPress and Drupal | ✅ Done, tried on EL10 with PHP's Redis extension |
| Firewall on Apache with EL10's own packages | ✅ Done, tried on EL10 |
| Move of a node from OpenLiteSpeed, and back | ✅ Done, tried on EL10 (see [the runbooks](04-runbooks.md)) |
| These settings in the JSON API | not built |

---

## 4. Binaries

### `cmd/panel-api` (master only)

| Command | What it does |
| --- | --- |
| `panel-api` / `panel-api serve` | Loads config, opens PG (and migrates if `ULTRAPANEL_AUTO_MIGRATE`), loads or creates the CA and the KEK, starts the web UI, `nodes.Manager` and the janitor. Serves `/healthz`, `/readyz`, `POST /api/v1/enroll`, the JSON API under `/api/v1`, and the UI at `/`. |
| `panel-api create-admin -username U -email E [-if-none]` | Creates an administrator and prints a generated password once. Also the recovery path when an admin loses every sign-in method. |

Main functions: `main`, `serve`, `createAdmin`, `openDB`, `janitor`.

### `cmd/panel-agent` (every node)

| Command | What it does |
| --- | --- |
| `panel-agent enroll -master URL -token opj1...` | Makes a key, sends a CSR with the join token, checks the CA fingerprint, and saves `node.key`, `node.crt`, `ca.crt` and `node.json`. |
| `panel-agent` / `serve` | Starts the mTLS gRPC server with the reconcilers for the node's roles. On db nodes it opens Percona lazily and reports serving once MySQL answers. |
| `panel-agent tunnel <move> <host> <command...>` | rsync's remote shell during a move: dials the old node named in the move's pull ticket and runs the command there over `Pull`. |

Main functions: `main`, `enrollCmd`, `tunnelCmd`, `dialer`, `serve`, `newSites`, `watchMySQL`.

---

## 5. Packages and their main functions

### `internal/config`: settings from the environment

* `LoadAPI() (API, error)`, `LoadAgent() (Agent, error)`
* Helpers `env`, `envBool`, `envDuration`.

### `internal/paneldb`: PostgreSQL control plane (panel-api only)

**Pool, migrations and transactions**

| Function | Purpose |
| --- | --- |
| `Open` | Open the pool. |
| `Close` | Close the pool. |
| `InTx` | Run a function in a transaction. |
| `Listen` | LISTEN/NOTIFY subscription. |
| `Migrate` | Apply the embedded `migrations/*.sql` in order. |

**State machine and outbox**

| Function | Purpose |
| --- | --- |
| `Kind` | Resource kinds: tenant, domain, database, database_user, mail_*, dns_zone, cron_job, backup_policy. |
| `Enqueue` | First outbox row of a new resource. |
| `Bump` | New generation of a resource. |
| `MarkDeleted` | Queue a resource's deletion. |
| `DispatchOutbox` | Deliver one node's rows, strictly in order per resource. |
| `Observe` | Record what the node applied. |
| `NodesWithPendingOutbox` | Nodes with rows still to deliver. |
| `SetConditions` | Store a resource's status conditions. |
| `MarkAccountActive` | Flip an account to active once its tenant is applied. |

**Admin data**

| Function | Purpose |
| --- | --- |
| `PrincipalByUsername`, `PrincipalByID` | Look up a principal. |
| `CreateAdmin`, `CountAdmins` | Administrators. |
| `Stats` | Dashboard counts. |
| `ListNodes`, `AddNode` | Nodes; `AddNode` also creates the join token. |
| `ListFeatureSets`, `FeatureSetByID`, `CreateFeatureSet`, `UpdateFeatureSet` | Feature sets; `Features` lists the known ones and `CleanFeatures` keeps only those, in order. |
| `ListPlans`, `PlanByID`, `CreatePlan` | Plans, with PHP versions and DB connections per user. |
| `UpdatePlan` | Saves a plan and re-sends tenant limits (and database users, if the connection cap changed) for every account on it. Refuses to drop a PHP version that sites use (`PHPInUseError`). |
| `ListAccounts`, `CreateAccount` | Accounts (scoped list); `CreateAccount` makes the principal and the account and queues the tenant. Without a node it picks the ready web node with the fewest accounts; with a `ResellerID` it checks the reseller's package first. |
| `Audit`, `RecentAudit` | Write and show recent audit entries. |
| `ListAudit` | Audit log with filters (actor, action prefix, target id) and id-based paging. |

**Account lifecycle** (`lifecycle.go`). Each call locks the account, changes it and queues the
resulting state for its node in one transaction.

| Function | Purpose |
| --- | --- |
| `SuspendAccount`, `UnsuspendAccount` | Status and reason; tenant and every site re-sent with `suspended` (sites serve the suspended page, the Linux user can't log in). `ErrState` if already in that state. |
| `ChangeAccountPlan` | New plan; tenant limits re-sent, database users too when the connection cap changes. Refused if a site uses PHP the new plan lacks. |
| `ResetAccountPassword` | New password hash for the owner, all their sessions ended. |
| `TerminateAccount` | Sites, databases (data dropped), database users and the tenant tombstoned; grants removed; owner disabled and signed out. Home-folder files stay for backups. |
| `AccountByID` | One account with plan, limits and usage (scoped). |
| `RateLimitHit`, `RateLimitReset` | Fixed-window rate limits. |

**API tokens** (`tokens.go`)

| Function | Purpose |
| --- | --- |
| `NewTokenSecret`, `FormatToken`, `ParseToken` | 32 random bytes (base64url) and their SHA-256; the token string `op_<id as 32 hex>_<secret>`. |
| `CreateToken` | Store a token (name, mode, scopes, expiry, hash); at most `MaxTokens` (20) live per principal (`ErrTooManyTokens`). |
| `ListTokens`, `RevokeToken` | A principal's live tokens (expired ones shown, voided ones not); revoke one of their own. |
| `AuthenticateToken` | Find by id, compare the hash in constant time; refuses revoked, expired, disabled owners and tokens older than the owner's last password change. Every failure is `ErrBadToken`. |
| `TouchToken` | `last_used_at`, at most once a minute. |

**Billing** (`billing.go`)

| Function | Purpose |
| --- | --- |
| `ListBillingIntegrations`, `BillingIntegrationKey` | Integrations with live account counts; one with its sealed key. |
| `CreateBillingIntegration`, `RotateBillingKey` | Store an integration with its key sealed to its id (`BillingKeyAAD`); replace the key. |
| `UpdateBillingIntegration`, `TouchBillingIntegration` | On/off and allowed addresses; last request time (once a minute). |
| `UseNonce` | Record a request nonce for 10 minutes; false = a replay. |
| `ProvisionAccount` | Idempotent create for (integration, service id): an advisory lock, the existing account if any, else plan (id or name) and node (named, or the ready web node with fewest accounts) and `createAccountTx` plus the service link in one transaction. `ErrNoNode`, `ErrNoSuchPlan`, `ErrTerminated`. |
| `BillingAccount`, `AccountBilling`, `PlanByName` | The account behind a service id (only the integration's own); the service behind an account; a plan by id or name. |

**Resellers** (`resellers.go`)

| Function | Purpose |
| --- | --- |
| `ListResellerPackages`, `ResellerPackageByID`, `CreateResellerPackage`, `UpdateResellerPackage` | Packages: account cap, disk to hand out, allowed plans (0 = no limit). Lower limits never remove accounts. |
| `ListResellers`, `ResellerByID`, `CreateReseller` | Resellers with their package, live accounts and the plan disk they have handed out. |
| `SetResellerPackage`, `SetResellerEnabled`, `ResetResellerPassword` | Change package; turn sign-in off (ends sessions, customers unaffected) or on; new password. |
| `Reseller.AllowsPlan`, `.AccountsLeft` | Package checks for the UI. |
| `resellerRoom` | In the create or plan-change transaction, with the reseller's row locked: plan allowed, account cap, disk allowance. A move to a plan with no more disk always fits. Errors: `ErrPlanNotAllowed`, `ErrResellerAccounts`, `ErrResellerDisk`, `ErrResellerOff`. |
| `notFrozen` | Refuses any reseller change to an account the provider suspended (`ErrProviderSuspended`). |

**Nodes**

| Function | Purpose |
| --- | --- |
| `EnrollNode` | Redeem a join token and sign the node's certificate. |
| `EnrolledNodes` | Nodes that have enrolled. |
| `NodeSeen` | Record a heartbeat. |
| `NodeUnreachable` | Mark a node offline. |

**Account moves** (`moves.go`, ADR-028)

| Function | Purpose |
| --- | --- |
| `StartImport`, `AccountImports`, `ConfirmImport`, `RetryImport`, `DiscardImport` | Imports (ADR-031, `imports.go`): open one for an empty account; the latest five; make the chosen sites, databases and one database user in a single transaction (`ImportItemError` names what stopped it); load again after a failure; drop one nobody confirmed. |
| `OpenImports`, `SetImportJob`, `ImportInspected`, `FinishImport` | The import driver's side: work for the nodes (`Set` once the node has the account's sites, databases and users), and results. |
| `MoveTargets`, `StartMove` | Ready nodes with the web role (and db, if the account's node has it); open a move (one at a time per account, not during an import). |
| `OpenMoves`, `SetMoveJob`, `AdvanceMove`, `FailMove`, `AccountMoves` | The driver's reads and step changes; the account page's history (`Move.Label`, `Move.Freeze`). |
| `FreezeMove`, `MoveFrozen`, `ThawMove` | Status `moving`, tenant and sites queued suspended to the old node; whether it applied them; the way back. |
| `SwitchMove` | One transaction: node and status, undelivered rows for the old node dropped, everything queued to the new node, A/AAAA records rewritten, a new relay password, the old node's cleanup saved (`account_move_cleanup`). |
| `MoveConverged`, `MoveCleanup`, `CleanedUp` | Whether the new node has it all (ends the freeze); the deletions still to send. |
| `notFrozen` | Now also refuses every change to a moving account (`ErrMoving`). |

**Sites**

| Function | Purpose |
| --- | --- |
| `CreateSite` | Checks the plan's site limit and PHP versions (scoped). |
| `SetSiteCache` | Turn a site's Varnish cache on or off, or clear it (scoped); queues only that site (`pushSite`). |
| `SetSiteFirewall` | Set a site's firewall mode and the rules it leaves out (scoped). `changeSite` is shared with `SetSiteCache`. |
| `SiteRules`, `SetSiteRules` | A site's own Nginx rules, and why a node refused them (scoped). |
| `DeleteSite`, `ListSites` | Remove or list sites, limited to a `Scope`. |
| `SyncCertificates` | Record certificate status reported by a node. |

**Web server, cache and Redis** (`webstack.go`, all scoped)

| Function | Purpose |
| --- | --- |
| `WebSettings` | An account's settings, what its plan allows, and whether the node has applied them. |
| `SetWebServer`, `SetVarnish`, `SetRedis` | Change one of them and queue the account and its sites. |
| `VarnishToken` | The account's purge token, sealed; made on first use. |

**Databases**

| Function | Purpose |
| --- | --- |
| `CreateDatabase` | Checks the plan limit and the db role (scoped). |
| `CreateDatabaseUser` | Grants only to databases of the same account; seals the password (scoped). |
| `ResetDatabaseUserPassword` | New sealed password (scoped). |
| `DeleteDatabase` | Bumps the affected users without the grant (scoped). |
| `DeleteDatabaseUser` | Remove a user (scoped). |
| `ListDatabases`, `ListDatabaseUsers` | Lists (scoped). |
| `SecretAAD` | The value a sealed password is bound to. |

**DNS** (`dns.go`)

| Function | Purpose |
| --- | --- |
| `ListDNSZones`, `DNSZoneByID` | Zones (scoped), with record count, sync state and the node's last refusal. |
| `CreateDNSZone` | Zone for a primary or addon domain, on the primary DNS node (the node that already has zones, else the oldest ready `dns` node), with NS and A/AAAA records. Errors: `ErrNoDNSNode`, `ErrNoNameservers`, `ErrConflict`. |
| `AddDNSRecord`, `DeleteDNSRecord` | Change one record; the whole zone is checked (`dnszone.Check`), the serial moves forward and the zone is queued. |
| `DeleteDNSZone` | Tombstones the zone; the node drops it and the catalog entry. `DeleteSite` and `TerminateAccount` do the same for their zones. |
| `SetNodeAddresses` | Public IPv4/IPv6 of a node, used by new zones. |

**Mail** (`mail.go`)

| Function | Purpose |
| --- | --- |
| `ListMailDomains`, `MailDomainByID` | Mail domains (scoped) with counts, sync state, the DKIM key and the zone if hosted here; the page adds mailboxes and aliases. `MailDomain.Records` gives the DNS records the domain needs. |
| `CreateMailDomain` | Mail for a primary or addon domain, on the account's mail node, else the ready `mail` node with the fewest domains (`ErrNoMailNode`). Adds MX, SPF and DMARC to the zone if hosted here, keeping an MX, SPF or DMARC the zone already has. |
| `SetDKIMKey` | Called when the node reports a domain's key: stores it and puts the DKIM record in the zone, replacing the old one. |
| `CreateMailbox`, `SetMailboxPassword`, `DeleteMailbox` | Mailboxes with `{ARGON2ID}` hashes; the plan's mailbox count (per account) and size apply; an alias of the same name is refused. |
| `CreateMailAlias`, `DeleteMailAlias` | Forwarders, `*` for a catch-all; a mailbox of the same name is refused. |
| `DeleteMailDomain` | Removes the domain with its mailboxes and aliases and exactly the records it added. `DeleteSite` and `TerminateAccount` do the same. |

**Account scope** (`scope.go`)

| Name | Purpose |
| --- | --- |
| `Scope`, `AllAccounts`, `OnlyAccount`, `OnlyReseller` | Which accounts a list or change may touch. The zero `Scope` matches nothing, so a forgotten scope fails closed. |
| `Scope.Narrow` | The same scope limited to one account (it keeps a reseller limit). |
| `AccountOfPrincipal` | A customer's own account: plan, limits, feature set, PHP versions, node roles, usage counts. |
| `CustomerAccount.Has`, `.Writable`, `.HasDBRole` | Feature check; read-only when suspended, moving or terminating. |

**Ephemeral state** (UNLOGGED tables)

| Function | Purpose |
| --- | --- |
| `CreateSession`, `TouchSession`, `DeleteSession` | Sessions. |
| `RevokeAllSessions`, `RevokeOtherSessions` | End sessions. |
| `PutChallenge`, `TakeChallenge` | Single-use WebAuthn challenges. |
| `CreateTempLink`, `ConsumeTempLink` | Single-use links. |
| `PurgeExpired` | Janitor cleanup. |

**Passkeys**

| Function | Purpose |
| --- | --- |
| `EnsureWebAuthnUserID` | Create or return the random user handle. |
| `PrincipalByWebAuthnID` | Look up a principal by user handle. |
| `ListPasskeys`, `AddPasskey` | `AddPasskey` caps at 10. |
| `RecordPasskeyUse` | Save the counter and backup state after a sign-in. |
| `DeletePasskey` | Refuses to remove the last sign-in method. |
| `DisablePassword`, `SetPassword` | Password sign-in off, or a new password. |

### `internal/nodes`: master ↔ node (panel-api only)

* `New`; `Manager.Run` starts heartbeat, the dispatcher, cert renewal and cert sync. `Manager.Kick` wakes the dispatcher.
* `BuildApply` turns an outbox row into an `ApplyRequest` (opens sealed passwords).
* Internal steps: `beat`, `dispatch`, `deliver`, `syncCerts`, `renewCert`, `backups` (queue due runs, follow running jobs with `GetJob`, start the next run per node with `RunJob`), `usage` (every `UsageEvery`, default 15 min: `GetUsage` on each ready node, then `RecordUsage`), `moves` (every `MoveEvery`, default 2 s: `moveStep` runs or follows each open move's step; a step that finishes lets the next start in the same round; `MoveFreezeWait` 2 min, `MoveGrace` 1 h), `imports` (same interval: reads a backup, and after the admin confirmed, loads it), `cleanUp` (the old node's saved deletions, sent with `Apply` outside the outbox).
* `freshToken` refreshes a Google Drive or OneDrive token that has under 15 minutes left before a job (once per round per destination), saves it, and marks the destination `reauth_required` if the provider refuses.
* `jobRequest` turns a claimed run into a `RunJobRequest` (kind `backup` or `restore`): opens the destination's credentials and restic password, builds the rclone remote and the repository path (a restore reads the repository of the node that made the backup).

### `internal/agent`: the node agent (panel-agent only)

**Service and server**

| Function | Purpose |
| --- | --- |
| `Service.GetNodeInfo` | Facts and versions. |
| `Service.Apply` | Routes by kind; fencing; per-resource lock. |
| `Service.ListApplied` | What the node has applied. |
| `Service.ListCertificates` | Certificate status. |
| `Service.RunJob`, `Service.GetJob` | Start a backup, restore or move job (web nodes), report a job's state. |
| `Service.Pull`, `Mover.Serve`, `Tunnel` | Account moves: the old node runs one allowed command for the new node (the rsync sender, `rsyncSender`, rooted at the home; `dump <db>`; `users`; `cert <name>`) and streams its stdin and stdout. |
| `Service.PurgeVarnishCache` | Clear an account's cache in Varnish: a page, a prefix, a pattern, tags or everything. |
| `Service.GetUsage`, `UsageCollector.Collect` | Measure every tenant on a web node: XFS project report, slice `cpu.stat`/`memory.current`, schema sizes. |
| `NewServer`, `SetServing` | gRPC server with health reporting. |
| `Authorize`, `PeerNode` | Only the control-plane SPIFFE ID may call, except `Pull`, which a node may open; `Mover.Serve` then checks it against the move ticket. |

**Reconcilers**

| Reconciler | What it manages |
| --- | --- |
| `TenantReconciler.Apply` | Linux user, home, cgroup slice, XFS quota. On web nodes also the tenant's msmtp file for PHP mail (`/etc/ultrapanel/relay/<uid>/msmtprc`, owner-only), kept when a later spec carries no password; the agent's spec store never holds the password. |
| `SiteReconciler` (`Apply`, `ApplyTenant`, `ConvergeAll`, `Run`, `Init`, `Reload`, `Purge`) | Everything that serves sites (ADR-033): edge and origin vhosts, `tenants.vcl`, PHP-FPM and Redis units. A change is written through a journal (`change.go`), tested, loaded, and put back if a step fails. `Run` goes through all tenants at start and every hour, one by one, and tidies what is left over. `units.go`: containers, socket folders, SELinux levels. `varnish.go`: compile, load and switch the VCL, and clear the cache. |
| `CertManager` (`Want`, `Forget`, `List`, `Run`, `RunOnce`) | Certificates. |
| `DBReconciler.ApplyDatabase`, `ApplyUser` | Tenant-prefix checks, password redaction. |
| `MailReconciler.ApplyDomain`, `ApplyMailbox`, `ApplyAlias`, `Init` | On the `mail` role: checks every spec again, renders the Postfix tables (`domains`, `mailboxes`, `aliases`, built with `postmap lmdb:`) and the Dovecot passwd-file from all stored specs; makes the domain's DKIM key (RSA 2048) and reports only the public key (condition `DKIMKey`). A mailbox waits until its domain is on the node. Writes Valkey's `valkey.conf` and ACL, Rspamd's `redis.conf`, `dkim_signing.conf`, the selector map and `ratelimit.conf`; Rspamd files go live only after `rspamadm configtest`. A suspended domain's mailboxes get `nologin`. Sets up webmail at start: the Dovecot master login (`masters`), Roundcube's `config.inc.php` and the `ultrapanel_sso` plugin. `WebmailLogin` writes one-time tokens to `/run/ultrapanel/webmail`. |
| `BackupRunner` (`Load`, `Start`, `Get`) | On web nodes: one backup job at a time. Checks the request again, writes the rclone config and restic password to tmpfs, `restic init` if the repository is new, `mysqldump` of each database, one `restic backup` of home folder and dumps (tag `uid=<uid>`), `restic forget --keep-within --prune`, then removes credentials and dumps. Backups leave out `.cache` and `.local/share/containers`. Restores (ADR-024): snapshot tag check, `restic restore --verify` to `/srv/tenants/.restore/<job>`, dump completeness check, copy into the home folder as the tenant (`setpriv`), each database saved then replaced (put back on failure), then the files swapped in by the tenant (`swapScript`). Job states in `jobs.json`; jobs cut off by a restart are failed. |
| `Importer` (`Start`, `Get`) | Import jobs on web nodes (ADR-031): `import-inspect` (read the backup, return a summary) and `import-run` (one pass over the backup: files into `tar`, each chosen dump into `mysql`, both run as the tenant's Linux user; `mysql` signs in as the tenant's own MySQL user). One load at a time. |
| `Mover` (`Start`, `Get`) | Move jobs on web nodes (ADR-028), not queued behind backups, kept in memory: `move-open` (the ticket on the old node), `move-copy` (rsync with `--rsh "<agent> tunnel <move>"`; the final copy also pipes each dump into `mysql`, imports the users with their hashes and writes the certificates), `move-stop` (`pkill -KILL -u`, lock users), `move-thaw` (unlock, drop the ticket), `move-close` (old node: `rm -rf --one-file-system` the home, `userdel`; new node: drop the ticket). |
| `DNSReconciler.Apply`, `Init` | On the `dns` role: checks every record again, `named-checkzone` before installing, the zone file, the named.conf include and the catalog zone, then `rndc reconfig` / `rndc reload`. |

**Host access and storage**

| Item | Purpose |
| --- | --- |
| `Runner` / `ExecRunner` / `DryRunner` | Run commands, or log them in dry run. |
| `HostFS` / `RealFS` / `DryFS` | Write files, or log them in dry run. |
| `DBEngine` / `DryEngine` | Run SQL, or log it in dry run. |
| `SpecStore` (`Put`, `Get`, `Delete`, `IDs`) | Specs the node has applied. |
| `AppliedStore` (`Get`, `Set`, `List`) | Last applied generation per resource. |

### `internal/datastore/percona_mysql`: Percona 8.4 (panel-agent only)

* `Open` connects over the socket with auth_socket. Also `Ping` and `ServerVersion`.
* `EnsureDatabase`, `DropDatabase`, `DatabaseSize`, `DatabaseSizes` (every `t<uid>_*` schema at once, for metering).
* `EnsureUser` (password, connection limit, revoke-all then grant), `DropUser`.
* Moves: `TenantUsers` (users with their password hashes, in hex), `ImportUsers` (`IDENTIFIED WITH … AS 0x…`), `LockUsers` (lock and disconnect, or unlock), `ValidateUserHash`. The agent's MySQL account now also needs `CONNECTION_ADMIN`.
* `ValidateDatabase`, `ValidateUser`.
* XtraBackup command lines: `BackupArgv`, `PrepareArgv`, `LowPriority`.

### `internal/webstack`: the web stack's files (pure functions)

* Validation: `ValidDomain`, `ValidDocroot`, `ValidPHP`, `ValidRedirect`, `ValidBypassPath`, `ValidPurgePattern`, `ValidCacheTags`; `Site.Validate`, `Account.Validate`. Every renderer checks its input again.
* `nginx.go`: `NginxShared`, `RenderEdge`, `RenderOriginNginx`, `PreviewRules`. `apache.go`: `ApacheShared`, `RenderOriginApache`.
* `varnish.go`: `default.vcl` (embedded), `RenderTenantsVCL`, `VCLName`. `waf.conf` (embedded), `WAFFiles`, `WAFLog`, `ValidWAFException`.
* `quadlet.go`: `RenderPHPConf`, `RenderPHPUnit`, `RenderRedisConf`, `RenderRedisUnit`, `RenderTmpfiles`, `MCSLevel` (a tenant's own pair of SELinux categories).
* `snippets.go`: the Redis settings for WordPress and Drupal shown in the panel.
* `nginxval`: customers' Nginx rules. `Validate` parses them and checks every directive and argument against a list; `Config.Render` writes them from the parsed form; `ValidateAndRender` does both. Errors name the line. Has a fuzz test.
* Paths: `Paths`, `DefaultPaths`.

### `internal/dnszone`: DNS records and BIND files (pure functions)

* `Normalize` checks one record and returns its canonical form; `Check` checks a whole zone
  (an apex NS, CNAME rules, duplicates, addresses for in-zone name servers). Errors of type
  `Error` are messages for the user.
* `Render` (zone file), `RenderCatalog` and `CatalogSerial` (RFC 9432 catalog), `RenderConf`
  (the named.conf include), `ZoneFile`, `ValidOrigin`.

### `internal/cpbackup`: reading cPanel backups (pure functions)

* `Inspect` reads a whole backup (`.tar` or `.tar.gz`, home folder as files or as `homedir.tar`) and returns a `Summary`: user, sites with folder and aliases, databases, size, and notes about what is left out.
* `Extract` reads it again: writes the home folder as a clean tar (files, folders and links; no owners, setuid, devices, `.ssh`, mail or old backups) and hands over each dump through `CleanSQL`.
* `CleanSQL` drops what a customer's MySQL user may not do (`DEFINER`, `USE`, `CREATE DATABASE`, server settings). `ValidFile`, `Suffix`.

### `internal/oauthdest`: Google Drive and OneDrive sign-in (panel-api)

* `Google`, `Microsoft`: the providers and their scopes. `Verifier`, `Challenge`: PKCE (S256).
* `Provider.AuthCodeURL`, `Exchange` (refuses tokens without a refresh token), `Refresh` (keeps the old refresh token when none comes back; `ErrRevoked` on `invalid_grant`), `Drive` (OneDrive's drive id and type).
* `Token.Rclone`, `ParseRclone`: the token as rclone stores it.

### `internal/mailcfg`: mail addresses and mail node files (pure functions)

* `ValidLocal`, `ParseAddress`, `Destinations`, `ValidSelector`, `ValidHash`, `CheckMailbox`,
  `CheckAlias`, `DKIMKey` (checks a reported public key).
* `RenderDomains`, `RenderMailboxes`, `RenderAliases`, `RenderPasswd`, `RenderSenders`
  (`smtpd_sender_login_maps`: a mailbox sends as itself, the account's relay login as any
  address of its domains). `RelayUser` / `ValidRelayUser` name relay logins.
* `RenderRoundcube` (Roundcube's `config.inc.php`) and `SSOPlugin` (the embedded
  `ultrapanel_sso.php`: claims a token file once, refuses every other login).
* `Records` (MX, SPF `v=spf1 mx ~all`, DMARC `p=quarantine`, DKIM) and `Slot` (which existing
  record a generated one would duplicate).
* `auth.HashMailPassword` makes the `{ARGON2ID}` hashes (one lane, which Dovecot's libsodium needs).
* `RenderValkey`, `RenderValkeyACL` (the password's SHA-256 only), `RenderRspamdRedis`,
  `RenderDKIMSigning`, `RenderSelectors`, `RenderRatelimit` (one rate per cap, listing the
  signed-in mailboxes it applies to).

### Other packages

| Package | Main functions |
| --- | --- |
| `internal/acme` | Let's Encrypt via lego: `New`, `Issuer.Obtain` (HTTP-01 webroot). Needs `ULTRAPANEL_ACME_ACCEPT_TOS=true`. |
| `internal/pki` | Internal CA: `LoadOrCreate`, `CA.SignNodeCSR`, `CA.IssueControlPlane`, `Fingerprint`. |
| `internal/enroll` | Server: `Handler` (`POST /api/v1/enroll`). Client: `Enroll`, `LoadState`. Tokens: `FormatToken`, `ParseToken`. |
| `internal/mtls` | TLS 1.3 with SPIFFE identities: `ServerConfig`, `ClientConfig`, `NodeID`, `SPIFFEID`, `PeerHasID`. `Reloadable` key pair (`NewReloadable`, `Reload`, `Set`). |
| `internal/secretbox` | Envelope encryption: `New`, `LoadOrCreateKEK`, `Box.Seal`, `Box.Open`. |
| `internal/billingsig` | Provisioning request signatures: `Sign`, `Verify`, `Parse`, `NewNonce` (HMAC-SHA256 over time, nonce, method, path and body; 5-minute clock window). |
| `internal/auth` | `HashPassword`, `VerifyPassword`, `VerifyDummy` (equal timing for unknown users), `GeneratePassword`. |
| `internal/storage/xfsquota` | XFS quota command lines: `SetupProjectArgv`, `LimitArgv`, `ReportArgv`. |
| `internal/version` | Build version string. |

### `internal/web`: the UI (panel-api)

**Server and plumbing**

* `New`, `Server.Handler`.
* `securityHeaders` sets a strict CSP; `http.CrossOriginProtection` wraps every request.
* Sessions: `setSessionCookie`, `clearSessionCookie`.
* Access: one `area` check behind four wrappers: `admin`, `reseller`, `customer(gate, …)` and
  `signedIn` (sign-out). It loads the session, ends it if the principal or the customer's account is gone,
  sends a signed-in user to their own home (`homeOf`) when they open the other area, checks CSRF,
  then applies the route's `gate` (a plan feature, and whether it changes hosting resources).
* `viewer` carries `Account` (customers), `Reseller` (resellers) and `Base` (`""`, `/r` or
  `/my`); `viewer.scope()` and `formAccount` make the shared handlers act on the customer's own
  account, or the reseller's accounts, only. `planChoices` offers a reseller their package's plans.
* `csrfToken`, `render` (renders the whole page before sending), `audit` (records `via` "ui" or
  "api", and the token id for API changes), `clientIP`.
* API (`api.go`): `api(apiRoute, h)` reads `Authorization: Bearer`, never cookies; it checks the
  token (`AuthenticateToken`), rate limits (600 per token per minute; 50 failed attempts per IP per
  15 min), loads the customer's account, then `viewer.apiDenied` checks mode, scope, plan
  features and account status. The handler gets a `viewer` with `via "api"`, so `scope()` and
  `actingAccount` work as in the UI.
* Shared validation: `siteRequest.check`/`siteError`, `checkDatabase`, `checkDatabaseUser`,
  `checkAccount` serve both the forms and the API.

**Handlers**

| Area | Handlers |
| --- | --- |
| Sign-in | `loginPage`, `loginSubmit`, `logout`, `passkeyLoginOptions`, `passkeyLogin` |
| Lifecycle | `accountPage`, `accountSuspend`, `accountUnsuspend`, `accountPlan`, `accountPassword`, `accountTerminate`, `accountMove`, `auditPage`; `importStart`, `importConfirm`, `importRetry`, `importDiscard` (`imports.go`, `_imports.html`) |
| Catalogue | `planPage`/`planUpdate`, `featureSetsCreate`, `featureSetPage`/`featureSetUpdate` (`catalog.go`) |
| Mail | `mailPage`/`mailCreate`, `mailDomainPage`, `mailDomainDelete`, `mailboxCreate`, `mailboxPassword`, `mailboxWebmail`, `mailboxDelete`, `aliasCreate`, `aliasDelete` (`mail.go`), for admins, resellers and customers |
| DNS | `dnsPage`/`dnsCreate`, `dnsZonePage`, `dnsZoneDelete`, `dnsRecordCreate`, `dnsRecordDelete` (`dns.go`), for admins, resellers (`/r`) and customers (`/my`) |
| Admin pages | `dashboard`, `nodesPage`/`nodesCreate`/`nodesAddresses`, `plansPage`/`plansCreate`, `accountsPage`/`accountsCreate`, `sitesPage`/`sitesCreate`/`sitesDelete`, `databasesPage`/`databasesCreate`/`databasesDelete`, `databaseUsersCreate`/`databaseUsersPassword`/`databaseUsersDelete` |
| Resellers | Admin: `resellersPage`/`resellersCreate`, `resellerPage`, `resellerSetPackage`, `resellerSetStatus`, `resellerPassword`, `packagesCreate`, `packagePage`/`packageUpdate`. Reseller: `resellerHome`; the account, site, database and security handlers, under `/r` (`resellers.go`) |
| Customer | `myOverview`; the site, database and security handlers above, under `/my` |
| Security | `securityPage`, `passkeyRegisterOptions`, `passkeyRegister`, `passkeyDelete`, `passwordDisable`, `passwordReset`, `tokensCreate`, `tokenRevoke` (`tokens.go`) |
| Billing | `billingPage`, `billingCreate`, `billingUpdate`, `billingRotate` (`billingpage.go`); provisioning `billing(h)` middleware (signature, nonce, enabled, allowed addresses, rate limits) and `provPing`, `provCreate` (with `provSite`), `provGet`, `provSuspend`, `provUnsuspend`, `provPlan`, `provPassword`, `provLoginLink`, `provTerminate` (`provisioning.go`); `loginLinkPage`, `loginLinkSubmit` (`loginlink.go`) |
| JSON API | `apiMe`; `apiSites`/`apiSiteCreate`/`apiSiteDelete`; `apiDatabases`/`apiDatabaseCreate`/`apiDatabaseDelete`; `apiDatabaseUsers`/`apiDatabaseUserCreate`/`apiDatabaseUserPassword`/`apiDatabaseUserDelete`; `apiAccounts`/`apiAccount`/`apiAccountCreate`/`apiAccountSuspend`/`apiAccountUnsuspend`/`apiAccountPlan`/`apiAccountPassword`/`apiAccountTerminate`; `apiPlans` (`api_resources.go`) |

**Helpers and assets**

* Helpers: `newRelyingParty`, `passkeyFromCredential`, `cleanNickname`, `dbPassword`, `seal`,
  `accountChoices`, `formAccount`, `blocked`, `redirect`.
* Templates: `layout`, `login`, `dashboard`, `nodes`, `plans`, `plan`, `featureset`, `accounts`,
  `account`, `audit`, `sites`, `databases`, `security`, `my` (customer overview), `billing`,
  `loginlink`, `resellers`, `reseller`, `rpackage` (admin), `rhome` (reseller overview), `blocked`
  (feature or suspension notice). `_fields.html` and `_rpackage.html` hold partials shared by every
  page (the plan, feature-set and reseller package form fields); template helpers `dict`, `has`, `statusBadge`.
* `page.URL` sets the address bar after a boosted POST on detail pages. The layout's htmx config
  swaps in 4xx and 5xx pages too, so validation errors from boosted forms are shown.
* Static files: `app.css`, `htmx.min.js`, `passkey.js`.

### `api/proto/ultrapanel/agent/v1/agent.proto`: gRPC contract

| RPC | Status |
| --- | --- |
| `GetNodeInfo`, `Apply`, `ListApplied`, `ListCertificates` | Implemented |
| `CreateWebmailLogin`, `RunJob` (kinds `backup`, `restore`, `move-*`), `GetJob`, `GetUsage`, `Pull` (node to node) | Implemented |
| `StreamEvents`, `CancelJob`, `RotateCertificate` | Defined for later phases |

Generated Go code is in `gen/`; regenerate it with `make proto`.

---

## 6. HTTP routes (panel-api)

| Method + path | Who | What |
| --- | --- | --- |
| `GET /healthz`, `GET /readyz` | anyone | liveness, DB readiness |
| `POST /api/v1/enroll` | node with join token | sign the node certificate |
| `GET /static/...` | anyone | CSS, htmx, passkey.js |
| `GET /login`, `POST /login` | anyone | password sign-in |
| `GET /login/link/{token}`, `POST /login/link` | anyone | billing login link: a button page, then the POST uses the single-use link and opens a customer session (never a "recent" sign-in) |
| `POST /login/passkey/options`, `POST /login/passkey` | anyone (JSON) | passkey sign-in |
| `POST /logout` | admin or customer | sign out |
| `GET /` | admin | dashboard |
| `GET/POST /nodes` | admin | list, add (join token) |
| `GET/POST /plans` | admin | list, add |
| `GET/POST /plans/{id}` | admin | edit a plan (limits re-sent to its accounts) |
| `POST /feature-sets`, `GET/POST /feature-sets/{id}` | admin | add, edit feature sets |
| `GET/POST /accounts` | admin | list, add (initial password shown once) |
| `GET /accounts/{id}` | admin | account page: details, recent activity, actions |
| `POST /accounts/{id}/suspend`, `.../unsuspend` | admin | suspend (with reason), lift |
| `POST /accounts/{id}/plan`, `.../password`, `.../terminate` | admin | change plan, new password (shown once), terminate (type the username) |
| `POST /accounts/{id}/imports` | admin | read a cPanel backup (`file`) from the node's import folder; the account must have no sites or databases |
| `POST /accounts/{id}/imports/{import}/confirm` | admin | import the chosen `site`s and `database`s with `php`; shows the new database user's password once |
| `POST /accounts/{id}/imports/{import}/retry`, `…/discard` | admin | load again after a failure; drop an import nobody confirmed |
| `POST /accounts/{id}/move` | admin | move the account to another node (`node`); the account page shows its progress and how long the sites were paused |
| `GET /audit` | admin | audit log; `?actor=`, `?action=` (prefix), `?target=`, `?before=` |
| `GET/POST /billing` | admin | billing integrations; create (key shown once, needs a sign-in in the last 15 min) |
| `POST /billing/{id}`, `POST /billing/{id}/rotate` | admin | on/off and allowed addresses; new key (shown once) |
| `GET/POST /sites`, `POST /sites/{id}/delete` | admin | sites |
| `POST /sites/{id}/firewall` | admin | `mode` (`off`, `detect`, `on`) and `except` (rule numbers); also under `/r`, and `/my` for customers + `waf` |
| `POST /sites/{id}/cache` | admin | `action`: `on`, `off` or `clear` the Varnish cache (also under `/r` and `/my`) |
| `GET /accounts/{id}/web` | admin | web server, cache and Redis of an account (also `/r/accounts/{id}/web` and `/my/web`) |
| `POST …/web/server`, `…/web/varnish`, `…/web/redis` | admin | change them; customers need the plan features `varnish` and `redis` to turn those on, never to turn them off |
| `POST …/web/purge` | admin | clear the cache: `kind` (`url`, `prefix`, `pattern`, `tags`, `all`), `site`, `value` |
| `GET/POST /sites/{id}/rules` | admin | a site's own Nginx rules; `action` `check` only checks, `save` saves (also under `/r` and `/my`) |
| `GET/POST /databases`, `POST /databases/{id}/delete` | admin | databases |
| `GET/POST /dns`, `GET /dns/{id}`, `POST /dns/{id}/delete` | admin | DNS zones (the same under `/r` for resellers and `/my` for customers + `dns`) |
| `POST /dns/{id}/records`, `POST /dns/{id}/records/{rid}/delete` | admin | records |
| `POST /nodes/addresses` | admin | a node's public IPv4/IPv6 |
| `GET/POST /mail`, `GET /mail/{id}`, `POST /mail/{id}/delete` | admin | mail domains (the same under `/r` and under `/my` for customers + `mail`) |
| `POST /mail/{id}/mailboxes`, `…/mailboxes/{mid}/password`, `…/mailboxes/{mid}/delete` | admin | mailboxes (password made and shown once) |
| `POST /mail/{id}/mailboxes/{mid}/webmail` | admin | open the mailbox in webmail (303 to the mail node; also under `/r` and `/my`) |
| `POST /mail/{id}/aliases`, `…/aliases/{aid}/delete` | admin | aliases |
| `GET /backups` | admin | destinations, schedule, recent runs |
| `POST /backups/destinations`, `POST /backups/destinations/{id}/delete` | admin | add an S3 or SFTP destination (secrets never shown again), remove one the policy doesn't use |
| `POST /backups/policy`, `POST /backups/run` | admin | save the nightly schedule, queue a backup of every account now |
| `POST /backups/oauth/start` | admin | start signing in to Google Drive or OneDrive (new destination, or `destination` to reconnect); answers with a page that moves on to the provider |
| `GET /backups/oauth/callback` | anyone | the provider's redirect; only bounces to `finish` from this origin (the session cookie is SameSite=Strict) |
| `GET /backups/oauth/finish` | admin or customer | use up the state (it must be the signer's own), exchange the code, save or reconnect the destination (a customer's own, within their plan) |
| `GET /my/backups` | customer (`backups`) | their runs (with Restore…), their own destinations and schedule |
| `POST /my/backups/oauth/start`, `POST /my/backups/destinations/{id}/delete` | customer | connect or reconnect their own Drive or OneDrive; remove one (ends their schedule if it used it) |
| `POST /my/backups/policy`, `POST /my/backups/run` | customer | save their own schedule, queue their own backup now |
| `GET/POST /my/backups/runs/{id}/restore` | customer | restore one of their own account's backups |
| `GET/POST /backups/runs/{id}/restore` | admin | restore a succeeded backup: files and/or databases, confirmed by typing the username |
| `POST /databases/users`, `.../users/{id}/password`, `.../users/{id}/delete` | admin | database users |
| `GET /security` | admin | passkeys, password, API tokens |
| `POST /security/tokens`, `POST /security/tokens/{id}/revoke` | admin | create (shown once; needs a sign-in in the last 15 min), revoke an API token |
| `POST /security/passkeys/options`, `POST /security/passkeys` | admin (JSON + CSRF header) | add passkey |
| `POST /security/passkeys/{id}/delete`, `POST /security/password`, `POST /security/password/disable` | admin | manage sign-in methods |
| `GET/POST /resellers`, `GET /resellers/{id}` | admin | list and add resellers (password shown once); one reseller with their accounts and history |
| `POST /resellers/{id}/package`, `.../status`, `.../password` | admin | change package, turn on or off, new password |
| `POST /reseller-packages`, `GET/POST /reseller-packages/{id}` | admin | create, edit a package |
| `GET /r` | reseller | overview: package use, plans they can sell |
| `GET/POST /r/accounts`, `GET /r/accounts/{id}`, `POST /r/accounts/{id}/suspend`, `.../unsuspend`, `.../plan`, `.../password`, `.../terminate` | reseller | their own accounts, within the package; the panel picks the node |
| `/r/sites…`, `/r/databases…`, `/r/security…` | reseller | the same routes as the admin's, for their own accounts and their own sign-in |
| `GET /my` | customer | overview: plan, server, limits, usage, setup state |
| `GET/POST /my/sites`, `POST /my/sites/{id}/delete` | customer + `domains` | own sites; PHP limited to the plan |
| `GET/POST /my/databases`, `POST /my/databases/{id}/delete` | customer + `databases` | own databases |
| `POST /my/databases/users`, `.../users/{id}/password`, `.../users/{id}/delete` | customer + `databases` | own database users |
| `GET /my/security`, `POST /my/security/password`, `POST /my/security/passkeys/{id}/delete` | customer | sign-in methods |
| `POST /my/security/passkeys/options`, `POST /my/security/passkeys`, `POST /my/security/password/disable` | customer + `passkeys` | add a passkey, passkey-only sign-in |
| `POST /my/security/tokens` | customer + `api` | create an API token (scopes limited to the plan) |
| `POST /my/security/tokens/{id}/revoke` | customer | revoke an own API token |

Signing in sends admins to `/`, resellers to `/r` and customers to `/my`. Anyone who opens another
area's page is sent to their own home and stays signed in. Routes marked with a feature
answer 403 when the plan's feature set lacks it. Changes to sites and databases answer 403 while
the account is suspended, moving or terminating; sign-in settings stay available.

Every POST needs a CSRF token (form field `csrf_token` or header `X-CSRF-Token`). Cross-site
requests are refused before routing.

### JSON API (`/api/v1`, bearer token)

Send `Authorization: Bearer op_<id>_<secret>` and, with a body, `Content-Type: application/json`
(one object, unknown fields refused). Answers are JSON; errors are `{"error": "..."}`.
Customer tokens act on their own account only: an `account` field is ignored, `?account=` doesn't
widen lists, and another account's ids answer 404. Reseller tokens act on the reseller's accounts
only: scopes marked "admins" also work for resellers, `GET /plans` lists their package's plans,
new accounts count against the package, and `node` is ignored (the panel picks it).

| Method + path | Scope | Least mode |
| --- | --- | --- |
| `GET /me` | any | read |
| `GET /sites`, `POST /sites`, `DELETE /sites/{id}` | `domains` | read / modify / full |
| `POST /sites/{id}/cache` (`{"action": "on"}`, `off` or `clear`) | `domains` | modify |
| `POST /sites/{id}/firewall` (`{"mode": "on", "exceptions": [942100]}`) | `domains` | modify |
| `GET /databases`, `POST /databases`, `DELETE /databases/{id}` | `databases` | read / modify / full |
| `GET /database-users`, `POST /database-users` (password in the reply, once) | `databases` | read / modify |
| `POST /database-users/{id}/password`, `DELETE /database-users/{id}` | `databases` | full |
| `GET /accounts`, `GET /accounts/{id}`, `POST /accounts` (initial password in the reply) | `accounts` (admins) | read / read / modify |
| `POST /accounts/{id}/suspend` (`{"reason"}`), `.../unsuspend`, `.../plan` (`{"plan"}`) | `accounts` (admins) | modify |
| `POST /accounts/{id}/password`, `DELETE /accounts/{id}` (terminate) | `accounts` (admins) | full |
| `GET /plans` | `plans` (admins) | read |

Admins may filter lists with `?account=<id>`. Status codes: 401 bad or missing token (with
`WWW-Authenticate`), 403 mode, scope, plan or suspension, 404, 409 conflict or wrong state,
415 not JSON, 422 validation, 429 rate limit (with `Retry-After`).

```sh
curl -H "Authorization: Bearer $TOKEN" https://panel.example.com/api/v1/sites
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"domain":"shop.example","php":"8.4","www":true}' https://panel.example.com/api/v1/sites
```

### Provisioning API (`/api/v1/provisioning`, signed by a billing integration)

Each request carries `X-UltraPanel-Integration: <id>` and
`X-UltraPanel-Signature: t=<unix>,n=<nonce>,v1=<hex HMAC-SHA256(key, "<t>\n<nonce>\n<METHOD>\n<path>\n<body>")>`
(package `billingsig`; [the adapter README](../integrations/fossbilling/README.md) shows a
shell example). A billing system acts only on accounts it created, named by its own service
id (`{external_id}`: 1–64 of `[A-Za-z0-9._-]`). Every call can be retried safely.

| Method + path | What |
| --- | --- |
| `GET /ping` | check the connection |
| `POST /accounts` | `{external_id, username, email, plan, password?, node?, domain?}`; 201 with `created: true` (and a generated `password` if none was sent, and a `site` result for `domain`), or 200 `created: false` for the same service again |
| `GET /accounts/{external_id}` | the account, or `status: "terminated"` |
| `POST /accounts/{external_id}/suspend` (`{"reason"}`), `.../unsuspend` | suspend (the reason is shown to the customer), lift |
| `PUT /accounts/{external_id}/plan` (`{"plan"}`), `.../password` (`{"password"}`, 8+ characters) | change plan by name or id; set the panel password (signs the customer out, voids their API tokens) |
| `POST /accounts/{external_id}/login-link` | `{url, expires_at}`: a single-use link, valid 15 minutes |
| `DELETE /accounts/{external_id}` | terminate |

Status codes: 401 unknown integration or bad signature (also a request more than 5 minutes
from the panel's clock), 403 integration off or address not allowed, 404 not this integration's
service, 409 username taken or a nonce seen before, 410 the service's account was terminated,
422 validation or unknown plan or node, 429 rate limit (600 a minute per integration; 50 failures
per IP per 15 min), 503 no web server ready.

---

## 7. Database schema (PostgreSQL 19)

Migrations live in `internal/paneldb/migrations`:

* `0001_init.sql`: the whole schema.
* `0002_node_join_token_node.sql`: ties join tokens to nodes.
* `0003_passkeys.sql`: WebAuthn user handle and credential constraints.
* `0004_api_tokens.sql`: API token name, hash and scope checks, a live-token index, and the `api`
  feature added to the stock feature set.
* `0005_billing.sql`: billing integration name check, last-used and key-rotation times, the
  service id format, the UNLOGGED `billing_nonces` table, and `sessions.via_link`.
* `0006_resellers.sql`: reseller package description and checks, `accounts.suspended_by`
  (provider or reseller), and a trigger so `accounts.reseller_id` can only name a reseller.
* `0007_dns.sql`: `dns_zones.node_id` (the primary), one live zone per domain (a removed zone
  doesn't block a new one), and length and priority checks on `dns_records`.
* `0008_mail.sql`: one live mail domain per domain and one live alias per address (removed ones
  don't block), checks on the selector, DKIM key, mailbox size, hash scheme and alias source, the
  plan's mailbox size range, and the `mail` feature added to the stock feature set.
* `0009_mail_services.sql`: range check on `plans.max_hourly_email` (mail each mailbox may send
  per hour).
* `0010_mail_relay.sql`: `accounts.mail_relay_hash`, the hash of the account's website relay
  login (null without mail).
* `0011_backups.sql`: `backup_runs.account_id`, `node_id`, `created_at`; `backup_policies.enabled`,
  `last_run_at`, a daily-time check on `schedule`, a retention range, one admin policy;
  `backup_destinations.deleted_at`.
* `0012_restores.sql`: `backup_runs.kind` (`backup` or `restore`), `restore_of`, `restore_files`,
  `databases` (dumped, or to put back), `requested_by`.
* `0013_tenant_backups.sql`: one policy per account, range checks on the plans' backup limits,
  an index on destinations by account.
* `0014_usage.sql`: `usage_samples` (account, time, node, disk, inodes, database bytes, memory,
  the CPU counter), kept 8 days.
* `0015_moves.sql`: `account_moves` (step, job, previous status, freeze start and end; one open
  move per account) and `account_move_cleanup` (the old node's deletions).
* `0016_waf.sql`: `domains.waf_mode` and `waf_exceptions`.
* `0017_imports.sql`: `account_imports` (file, step, job, what the backup holds, what gets loaded,
  the sealed database password until the load is done; one open import per account).
* `0018_web_stack.sql`: the accounts' web server, Varnish and Redis settings and sealed purge token,
  `domains.nginx_rules`, and the plans' `php_max_children`, `max_upload_mb` and `redis_max_mb`.

**Tables**

| Group | Tables |
| --- | --- |
| Infrastructure | `nodes` |
| Product | `feature_sets`, `plans`, `reseller_packages` |
| Identity | `principals`, `webauthn_credentials`, `api_tokens` |
| Tenancy | `accounts`, `domains`, `certificates`, `databases`, `database_users`, `database_grants`, `dns_zones`, `dns_records`, `mail_domains`, `mailboxes`, `mail_aliases` |
| Backups | `backup_destinations`, `backup_policies`, `backup_policy_destinations`, `backup_runs` |
| Operations | `usage_samples`, `account_moves`, `account_move_cleanup`, `account_imports` |
| Later phases (tables already exist) | `cron_jobs`, `billing_integrations`, `billing_services` |
| Engine | `outbox`, `jobs`, `audit_log` |
| Ephemeral (UNLOGGED) | `sessions`, `webauthn_challenges`, `temp_links`, `node_join_tokens`, `rate_limits` |

---

## 8. Settings (environment variables)

### panel-api

| Variable | Default | Purpose |
| --- | --- | --- |
| `ULTRAPANEL_PG_DSN` | (required) | PostgreSQL connection, TLS |
| `ULTRAPANEL_API_LISTEN` | `127.0.0.1:8080` | listen address |
| `ULTRAPANEL_AUTO_MIGRATE` | `false` | apply migrations at start |
| `ULTRAPANEL_JANITOR_INTERVAL` | `1m` | cleanup of expired ephemeral rows |
| `ULTRAPANEL_COOKIE_SECURE` | `true` | `false` only for http:// local dev |
| `ULTRAPANEL_CA_DIR` | `/etc/ultrapanel/ca` | internal CA (back it up) |
| `ULTRAPANEL_KEK_FILE` | `/etc/ultrapanel/kek` | secret-sealing key (back it up) |
| `ULTRAPANEL_PUBLIC_URL` | `http://<listen>` | how nodes reach the master |
| `ULTRAPANEL_UI_URL` | `ULTRAPANEL_PUBLIC_URL` | address people open; passkeys are bound to its host |
| `ULTRAPANEL_NAMESERVERS` | (none) | comma-separated name servers, the NS records of new zones; without them no zone can be made |
| `ULTRAPANEL_GDRIVE_CLIENT_ID`, `ULTRAPANEL_GDRIVE_CLIENT_SECRET` | (none) | Google OAuth client (type "Web application", redirect URI `<UI URL>/backups/oauth/callback`, Drive API on); without it Google Drive isn't offered |
| `ULTRAPANEL_ONEDRIVE_CLIENT_ID`, `ULTRAPANEL_ONEDRIVE_CLIENT_SECRET` | (none) | Microsoft Entra app (web platform, the same redirect URI, personal and work accounts); without it OneDrive isn't offered |

### panel-agent

| Variable | Default | Purpose |
| --- | --- | --- |
| `ULTRAPANEL_AGENT_LISTEN` | `:7443` | gRPC listen address |
| `ULTRAPANEL_AGENT_DIR` | `/etc/ultrapanel/agent` | node key, certificate, CA, node.json |
| `ULTRAPANEL_AGENT_DRYRUN` | `true` off Linux | log instead of changing the host |
| `ULTRAPANEL_PHP_ROOT` | `/var/lib/ultrapanel/php-fpm/{version}` | root folder of the PHP containers, one per version, shared read-only by every tenant (`deploy/el10/setup.sh` makes it) |
| `ULTRAPANEL_REDIS_ROOT` | `/var/lib/ultrapanel/redis/current` | root folder of the Redis containers, shared read-only |
| `ULTRAPANEL_ACME_EMAIL` | (none) | expiry notices |
| `ULTRAPANEL_ACME_DIRECTORY` | Let's Encrypt production | ACME server |
| `ULTRAPANEL_ACME_ACCEPT_TOS` | `false` | must be `true` to request certificates |
| `ULTRAPANEL_MYSQL_SOCKET` | `/var/lib/mysql/mysql.sock` | Percona socket (use a socket-only folder such as `/run/mysqld`) |
| `ULTRAPANEL_MYSQL_USER` | `ultrapanel_agent` | auth_socket user with GRANT |
| `ULTRAPANEL_TENANT_ROOT` | `/srv/tenants` | XFS prjquota mount |
| `ULTRAPANEL_STATE_DIR` | `/var/lib/ultrapanel/agent` | agent state |
| `ULTRAPANEL_DNS_ZONE_DIR` | `/var/named/ultrapanel` | zone files and the catalog (dns role) |
| `ULTRAPANEL_DNS_CONF` | `/etc/named/ultrapanel.conf` | include that declares them; named.conf must include it |
| `ULTRAPANEL_MAIL_DIR` | `/etc/ultrapanel/mail` | Postfix tables and the Dovecot passwd-file (mail role; made setgid, group `dovecot`) |
| `ULTRAPANEL_DKIM_DIR` | `/var/lib/rspamd/dkim` | DKIM private keys, `<domain>.<selector>.key` (mail role; group `_rspamd`) |
| `ULTRAPANEL_RSPAMD_DIR` | `/etc/rspamd/local.d` | Rspamd files the agent writes (mail role) |
| `ULTRAPANEL_ROUNDCUBE_DIR` | `/usr/share/roundcubemail` | Roundcube's install folder; the agent writes `config/config.inc.php` and `plugins/ultrapanel_sso/` (mail role) |
| `ULTRAPANEL_VALKEY_CONF` | `/etc/valkey/valkey.conf` | Valkey configuration the agent writes, ACL beside it (mail role); the password is kept in `ULTRAPANEL_STATE_DIR/valkey.password` |

---

## 9. Run and test

### Run on Windows (development)

```powershell
.\scripts\dev-up.ps1            # private PostgreSQL (TLS, port 55432) + build + run panel-api
.\scripts\dev-node.ps1 -Token <join token>   # a dry-run node in a second terminal
.\scripts\dev-up.ps1 -Stop      # stop the dev database
.\scripts\dev-up.ps1 -Reset     # wipe and start fresh
```

In VS Code: `Ctrl+Shift+B` runs the panel, `F5` with **Debug panel-api** debugs it (see the README).

* Open **http://localhost:8080/**: passkeys need a host name, not `127.0.0.1`.
* The first run prints the `admin` password once.

### Build and test

```sh
go build ./... && go vet ./... && go test ./...
ULTRAPANEL_TEST_PG_DSN='postgres://user@host:5432/db?sslmode=require' \
  go test -tags integration -p 1 ./internal/paneldb/ ./internal/web/ ./internal/nodes/
GOOS=linux GOARCH=amd64 go build -o bin/ ./cmd/...
```

* The integration tests wipe that database. Run them with `-p 1`, because the packages share it.
* `internal/nodes` runs enrollment → mTLS agent → dispatch end to end, and a move between two agents.
* `internal/web` uses a software authenticator (`softauthn_test.go`) for passkey ceremonies.

### Web nodes

`deploy/el10/setup.sh` sets up everything a web node needs, and `ultrapanel-check-web` checks it. Ports, files, purge
requests, what to do when something fails, and the move from OpenLiteSpeed are in [the runbooks](04-runbooks.md).

### DNS node setup (BIND 9.18 on EL10)

The agent writes the zones; BIND's own settings are set once. Not yet tried on a real server
(part of the Phase 4 exit test). On the primary (the `dns` node running panel-agent):

```
key "ultrapanel-xfr" { algorithm hmac-sha256; secret "<from tsig-keygen ultrapanel-xfr>"; };
options {
    listen-on port 53 { any; }; listen-on-v6 port 53 { any; };
    allow-query { any; }; recursion no;
    allow-transfer { key "ultrapanel-xfr"; };
    notify explicit; also-notify { <secondary IP> key "ultrapanel-xfr"; };
    // keep EL's directory, pid-file and other defaults
};
include "/etc/named/ultrapanel.conf";
```

On each secondary (any BIND 9.18+, no agent needed):

```
key "ultrapanel-xfr" { algorithm hmac-sha256; secret "<the same secret>"; };
options {
    listen-on port 53 { any; }; listen-on-v6 port 53 { any; };
    allow-query { any; }; recursion no;
    catalog-zones { zone "catalog.ultrapanel.invalid"
        default-primaries { <primary IP> key "ultrapanel-xfr"; } in-memory no zone-directory "slaves"; };
};
zone "catalog.ultrapanel.invalid" { type secondary; file "slaves/catalog.ultrapanel.invalid";
    primaries { <primary IP> key "ultrapanel-xfr"; }; };
```

`ULTRAPANEL_NAMESERVERS` on the master lists the public names of the servers that answer (the
secondaries, and the primary if it answers too).

### Backups on web nodes

Install `restic` (0.17 or later, for its exit codes) and `rclone` on every web node, and the
Percona client (`mysqldump`, `mysql`). Restores also use `setpriv` (util-linux), `cp`, `find`
and `grep`, which EL10 has by default. The agent uses `/run/ultrapanel/backup` (tmpfs) for each job's
credentials and `/var/lib/ultrapanel/backup` for database dumps while a job runs. Add a destination
and the schedule on the admin **Backups** page; each node gets its own repository under the
destination's folder.

### Importing a cPanel backup

1. Create the account in the panel with a plan that has room for its files, sites and databases.
2. Copy the full backup (`cpmove-NAME.tar.gz` or `backup-…_NAME.tar.gz`) to
   `/var/lib/ultrapanel/agent/import` on the account's node, as root. The agent makes that folder
   (root only) when it starts. Join the parts of a split backup first (`cat NAME.tar.gz.part* > NAME.tar.gz`).
3. On the account's page enter the file name under **Import a cPanel backup**, then **Refresh** and
   check the sites, their folders and the databases. Untick what you don't want, and click **Import**.
4. Change each site's own settings (`wp-config.php`, for example) to the new database, user and
   password. Then point the domains' DNS here.
5. Delete the backup from the node. The panel doesn't.

The node needs GNU `tar`, `setpriv` and the Percona client (`mysql`). Dumps with triggers or stored
functions fail with MySQL error 1419 while binary logging is on, unless Percona has
`log_bin_trust_function_creators=ON`.

### Mail node setup (Postfix and Dovecot on EL10)

The agent writes the tables; Postfix and Dovecot are set once. Not yet tried on a real server
(part of the Phase 4 exit test). Install `postfix`,
`dovecot`, `rspamd` and `valkey`, and let Rspamd reach Valkey's socket with
`usermod -a -G valkey _rspamd`; the agent writes Valkey's and Rspamd's files and restarts or
reloads them. The
node's host name is the domains' MX and the server customers' mail apps use, so it needs an A
record and a TLS certificate for that name. Postfix `main.cf`:

```
virtual_mailbox_domains = lmdb:/etc/ultrapanel/mail/domains
virtual_mailbox_maps    = lmdb:/etc/ultrapanel/mail/mailboxes
virtual_alias_maps      = lmdb:/etc/ultrapanel/mail/aliases
virtual_transport       = lmtp:unix:private/dovecot-lmtp
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
smtpd_sender_login_maps = lmdb:/etc/ultrapanel/mail/senders
smtpd_milters = inet:127.0.0.1:11332
non_smtpd_milters = $smtpd_milters
milter_default_action = accept
```

(11332 is Rspamd's milter proxy, which scans, signs and applies the send cap.)

with the `submission` (587) and `submissions` (465) services in `master.cf` turned on, using
`smtpd_sasl_auth_enable=yes` and
`smtpd_sender_restrictions=reject_sender_login_mismatch,permit_sasl_authenticated,reject`.
Dovecot (2.3 syntax; mail is stored as `vmail` under `/var/vmail`):

```
mail_location = maildir:/var/vmail/%d/%n
mail_plugins = $mail_plugins quota
# Webmail: Roundcube signs in as this master user, naming the mailbox as authorization ID.
passdb {
  driver = passwd-file
  args = scheme=ARGON2ID /etc/ultrapanel/mail/masters
  master = yes
  result_success = continue
}
passdb {
  driver = passwd-file
  args = scheme=ARGON2ID username_format=%u /etc/ultrapanel/mail/passwd
}
userdb {
  driver = passwd-file
  args = username_format=%u /etc/ultrapanel/mail/passwd
  default_fields = uid=vmail gid=vmail home=/var/vmail/%d/%n
}
plugin { quota = maildir:User quota }
service lmtp { unix_listener /var/spool/postfix/private/dovecot-lmtp { user = postfix group = postfix mode = 0600 } }
service auth { unix_listener /var/spool/postfix/private/auth { user = postfix group = postfix mode = 0660 } }
ssl = required
```

Webmail: install Roundcube (1.6 or later) from its release archive into
`/usr/share/roundcubemail` with PHP 8 (`php-pdo` with SQLite, `php-intl`, `php-mbstring`), and
serve that folder at `https://<mail node>/` with Nginx and PHP-FPM, running PHP as a `roundcube`
user and group (the agent makes `/var/lib/roundcube` and the token folder for it). Only
`public_html` needs to be reachable if your Roundcube version has it. The agent writes
Roundcube's configuration; don't run its installer.

---

## 10. Known gaps (so far)

### Test on a real EL10 server

Run on 2026-12-21 on AlmaLinux 10.3 (SELinux enforcing, 2 CPUs, 3 GB of memory) with
`deploy/el10/setup.sh`, using the panel over HTTP like an admin. Certificates were self-signed.

| Tried | Result |
| --- | --- |
| Setup on an empty server, and again on the same one | works; Percona 8.4.13, PostgreSQL 19, OpenLiteSpeed 1.9.6, PHP 8.4.29 |
| Enroll the node, create an account, add a site | static files and PHP over HTTPS; HTTP redirects; IPv4 and IPv6 |
| Isolation, from a customer's PHP | no capabilities, read-only system, sees only its own home, can't reach the panel, the agent or the web server's admin page |
| Database | made with its user; PHP signs in over the socket; no access to other schemas or files |
| Limits | 1 GB disk: writing stops at the limit. 512 MB memory: only that customer's PHP is killed, and it recovers |
| Suspend and unsuspend | PHP stops, every address shows the page with status 503, and it all comes back |
| cPanel import | a backup made by hand in cPanel's layout: files, `.htaccess`, add-on site, alias, dump with a trigger and a view; data identical |
| Terminate | sites, processes, database and user gone, login locked, files kept |
| Restart of the server, with one customer suspended | everything starts by itself; lifting the suspension revives the site |

The bugs it found are listed in ADR-032. All are fixed. These tests ran on OpenLiteSpeed.

### The new web stack on the same server

Run on 2026-12-22 on the same virtual machine: Nginx, Apache 2.4 with ModSecurity 2.9 and Core Rule Set, Varnish 7.6.1,
PHP-FPM 8.4.29 and Redis 7.4.9, with one account and one site.

| Tried | Result |
| --- | --- |
| Setup on an empty server, then node, account and site made through the panel | works; every check of `ultrapanel-check-web` passes |
| Move from OpenLiteSpeed with `setup.sh`, and setup again afterwards | works; the site was away for about 3 s at the move, and not at all during the second run |
| The way back in the runbook, then the move again | works; the site was away for about 6 s |
| Both origins: PHP, static files, clean addresses, uploads, hidden files, faked visitor addresses | the same answers from both |
| Switching Apache ↔ Nginx, and the cache on and off, with requests running | none failed |
| Nginx rules: a wrong one, then `return 410` and `deny all` | refused with its reason; the others work |
| Varnish: hits, skipped folders and cookies, clearing in all five ways, and from PHP | works; without the token, or from outside, clearing is refused |
| Varnish stopped and started with requests running | none failed |
| Redis on and off | PHP reaches it over its socket; the plan's memory limit is set |
| Firewall off, log only, block | an SQL injection passes, is logged, gets a 403; ordinary requests, uploads and JSON pass |
| Suspend and lift | 503 page, containers stopped, and back |
| Restart of the server | the site answered 18 s after the start of the system |
| Power cut right after a change | everything came back; before a fix, the agent's own records could end up empty |
| The agent's records lost | sites stay up, the agent changes nothing and says which site it doesn't know; sending the account again repairs it |
| From a customer's PHP | no capabilities, only its own home, programs can't be started; of the server's own ports only the one for clearing the cache answers |
| SELinux | enforcing all the time; nothing refused in normal use |

### Gaps

* **Only one EL10 server has been tried**: a virtual machine that was master, web and db node at
  once (see [Test on a real EL10 server](#test-on-a-real-el10-server)). Not tried there: Let's
  Encrypt, mail, DNS, backups, two servers and a live move, and aarch64.
* **Updating PHP** means building its folder again and restarting the server (ADR-032).
* **Passkeys** were tested with a software authenticator, not a real device.
* **Databases**: no remote (`%`) hosts, only full-access grants, no size reporting yet. Suspending
  an account doesn't lock its MySQL users yet (sites and the Linux user are stopped).
* **Lifecycle**: a terminated account's username stays taken; terminated accounts are hidden, not
  purged, and home folders wait for backup retention (Phase 5). Plan edits re-send every account
  on the plan in one transaction, which is fine for hundreds of accounts, not for tens of thousands.
* **Customer panel**: admins and customers share one origin (customers under `/my`); a separate
  customer hostname would isolate cookies further. Customers can't yet change PHP version, docroot,
  aliases or HSTS of an existing site, or open files, SFTP or cron.
* **Not built yet**: TOTP fallback, passkey re-authentication, impersonation ("log in as
  customer"), network and mail usage metering.
* **Backups**: tested in dry run and over mTLS with a recording runner, not yet with real
  restic, rclone and a bucket. Google Drive and OneDrive sign-in was tested against a fake
  provider, not yet against Google and Microsoft. Mail folders and
  node-level XtraBackup copies aren't backed up yet. The SFTP host key isn't pinned. A run's
  progress isn't shown, only queued, running and the outcome. Restores replace the whole home folder
  (except `.cache`, `.config`, `.local`) and whole databases. There's no restore of single files,
  a restore needs quota for a second copy of the files, and several databases aren't restored as
  one transaction.
* **DNS**: only tested in dry run (rendered files and commands checked; `named-checkzone` and
  `rndc` not run). One primary for all zones: moving them to another primary, DNSSEC, and DNS in
  the JSON API, billing or for alias/subdomain-only domains aren't built. HTTPS and SVCB records
  aren't offered. Records are added and removed, not edited. New zones point to the node's
  address at creation; changing a node's address later doesn't update existing zones.
* **Mail**: only tested in dry run (tables and Rspamd/Valkey files rendered, commands checked;
  Postfix, Dovecot, Rspamd and Valkey not run). The send cap is per mailbox, not per domain.
  Valkey's health isn't reported to the panel yet, and several mail nodes don't share Bayes.
  The website relay login can also open an (always empty) IMAP mailbox; it isn't limited to
  web nodes' addresses. If a web node loses its relay file, the tenant reports `MailRelay`
  `NoPassword` until the account's mail is turned off and on. PHP's From address must be one
  of the account's mail domains, or the mail node refuses it.
  Webmail is reached only through the panel; people who want their own password use a mail
  app. Not yet checked on a real server: that Dovecot applies `nologin` to master-user logins
  (so a webmail session left open when its account is suspended stops at its next request;
  until then it lasts at most 30 idle minutes), and that Postfix reports the mailbox, not the
  master user, as the sender login (needed for the sender check, signing and the send cap).
  Unused webmail tokens stay on the node's tmpfs until it restarts.
  Not yet built: mail in the JSON API and billing, moving domains between mail nodes, and
  mailbox usage display.
  Removed mailboxes' mail stays on the node's disk. Lowering a plan's mailbox size doesn't shrink
  existing mailboxes. Mailbox passwords are made by the panel, not chosen.
* **Web stack** (ADR-033): on the test machine some container restarts took up to two minutes. VirtualBox had frozen the machine's clock, and Linux charged the
  lost time to the tenant's CPU limit; to be watched on a real server. `.htaccess` isn't read. The firewall needs Apache and doesn't look into JSON bodies, and the
  panel doesn't show its log. Not tried: real WordPress and Drupal sites, their cache plugins, many accounts on one
  server, and load. If a node loses its records, the master doesn't send them again by itself (see the runbooks). Moving to it with several nodes hasn't been tried either. The settings aren't in the JSON API.
* **Account moves**: tested with two agents in dry run over real mTLS, not yet with real rsync,
  Percona and XFS. Node certificates issued before this slice lack the client usage a move
  needs: re-enroll those nodes (node certificate rotation isn't built yet). The freeze includes
  a full dump and load of the databases, and the XFS project walk of the new node's copy.
  There's no bandwidth limit, moves can't be cancelled, and admins can't move accounts through
  the JSON API. A node without the old node's address family keeps the old DNS records. After a
  failed move the partial copy stays on the new node.
* **Importers**: only full cPanel backups, tested with made-up ones. cPanel doesn't publish the
  format of its domain lists, so check the review page against a real backup before relying on it.
  Not imported: mailboxes, DNS records, cron jobs, PostgreSQL, SSL certificates, PHP settings,
  redirects and passwords. Sites' settings aren't rewritten to the new database names. Domains with
  an underscore are left out. An import can't be cancelled and shows no progress. An agent restart
  fails it, and it can be tried again.
* **Resellers**: billing can't create resellers yet, so FOSSBilling reseller orders are refused.
  An account can't be moved to or from a reseller. A reseller can be turned off, not deleted. No own
  branding or host name per reseller. The disk allowance counts plan sizes, not real use.
* **Billing**: the FOSSBilling adapter ran under PHP 8.4 with the stand-in classes in
  `integrations/fossbilling/tests`, against a live panel; it hasn't run inside FOSSBilling yet
  (that is the Phase 3 exit test). A terminated service's username stays taken, so FOSSBilling can't
  re-create it. Billing can't change a username or domain. No WHMCS or Blesta adapter yet.
* **API**: no pagination yet (lists return everything in scope), no OpenAPI document, no
  per-token IP allow-list, no idempotency keys on the bearer API. Changing a site's
  settings isn't in the API yet, as in the UI. Admin-only scopes are blocked twice for customers
  (scope list and plan features); the mutation test can only see one layer missing if both go.
* Module path `github.com/jobaid/UltraPanel` is a placeholder.
