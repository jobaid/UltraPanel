# Architecture Decision Records

Status key: **Accepted** = confirmed by the product owner · **Default** = chosen by
engineering and still open to change · **Open** = needs a decision.

---

## ADR-001 Two database engines only — Accepted

* **Control plane:** Percona Distribution for PostgreSQL 19.0 (`cmd/panel-api` only).
* **Customer workloads:** Percona Server for MySQL 8.4 LTS plus Percona XtraBackup 8.4
  (`cmd/panel-agent` only).
* **Removed:** Docker, OpenResty, FTP, MySQL flavor switching (MariaDB / upstream MySQL),
  customer PostgreSQL, MongoDB. Apache, Nginx and Redis were on this list until ADR-033.

### Tenant databases (implemented in Phase 2)

* **Names:** a tenant's schemas and users are `t<uid>_<name>`. The agent refuses any name,
  or any grant, outside the spec's own `t<uid>_` prefix. It also refuses privileges beyond
  schema level (no FILE, SUPER, PROCESS ...), even if the master asked for them.
* **Grants:** each delivery carries a user's complete grant set. The agent revokes everything,
  then grants exactly that. Deleting a database moves its users to a new generation without it.
* **Passwords:** the panel generates them (shown once). One sealed copy waits in
  `outbox.secret_enc`, encrypted with the envelope scheme of ADR-002 and bound to that exact
  row (`outbox:database_user:<id>:<generation>`), so it can't be replayed on another row. The
  dispatcher opens it only to build the gRPC request, and the row loses it once delivered.
  The agent uses it once and never logs or stores it, and server errors are scrubbed of it.
* **Ordering:** outbox rows of one resource go out strictly in generation order, so a later
  change can't overtake (and make "stale") a queued password change.
* **PHP access:** on combined web + db nodes the socket folder is mounted read-only into
  each PHP container, and users are `@localhost`. Remote access (`%` hosts) is not offered yet.

### Caching, sessions and queues

| Layer | Mechanism |
| --- | --- |
| Full-page HTTP cache | Varnish, per account and site, with tag invalidation for Drupal (ADR-033) |
| Opcode + userland cache | PHP OPcache + APCu inside each tenant's PHP container |
| Object cache | the tenant's own Redis, optional, a cache only (ADR-033) |
| App sessions and queues | Percona 8.4 (`SESSION_DRIVER=database`, `QUEUE_CONNECTION=database` for Laravel) |
| Control-plane ephemeral state | PG 19 **UNLOGGED** tables (WebAuthn challenges, sessions, 15-minute links) |
| Control-plane jobs | `jobs` table with `FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY` wake-ups |

> **Exception, mail nodes only:** Rspamd gets a node-local **Valkey** (see ADR-012).
> It's not a third general-purpose database: nothing outside Rspamd on the mail node uses it.

## ADR-002 Cloud backups (Google Drive / OneDrive) — Accepted: **both**

* **Admin scope:** the Master Admin sets up server-wide destinations (Drive, OneDrive,
  S3-compatible, SFTP). These are used for full-node and disaster-recovery backups and
  tenants can't see them.
* **Tenant scope:** each end-user can connect their **own** Drive or OneDrive through
  OAuth 2.0 (PKCE). Their backups go there *in addition to* the admin copies.
* OAuth refresh tokens are stored **envelope-encrypted** (AES-256-GCM, per-row DEK wrapped
  by a KEK in `/etc/ultrapanel/kek`, which never sits in the DB).
* Engine: **restic** (BSD-2: dedup, encryption, snapshots) with the **rclone** backend
  (MIT: Drive and OneDrive support). Database dumps come from XtraBackup (physical) or
  `mysqldump --single-transaction` (logical, per DB).
* The plan limits tenant destinations (`max_backup_destinations`, retention cap).

## ADR-003 Email topology — Accepted: **dedicated Mail Nodes**

* Postfix + Dovecot + Rspamd + Roundcube run **only** on nodes with role `mail`.
  Web nodes never run an MTA. Their PHP `sendmail` goes to an authenticated
  submission relay on the mail node.
* The agent on the mail node renders Postfix maps (`lmdb:`), the Dovecot passwd-file and
  DKIM keys from desired state. **No SQL lookups on the mail path.** The node keeps
  working while the master is down.
* Roundcube uses SQLite on the mail node, so no extra DB is needed.
* There are separate IP pools for mail, so a compromised website can't damage
  mail reputation.

## ADR-004 Host filesystem — Accepted: **XFS with project quotas**

* Tenant data goes on a **dedicated XFS volume** mounted at `/srv/tenants` with
  `prjquota`. A separate mount avoids the `rootflags=pquota` kernel cmdline that the
  root fs would need.
* One XFS **project id = tenant uid**, which limits both blocks and inodes.
* Snapshots for backups: restic (file level) + XtraBackup (DB). For node-to-node moves:
  restic restore or `rsync -aHAX` plus an XtraBackup stream.
* OpenZFS stays a possible later storage *driver* (`internal/storage`) but isn't planned.

## ADR-005 Frontend — Accepted: **HTMX + Tailwind**

* Go `html/template` server-rendered pages with HTMX partial swaps. No SPA build pipeline.
* Tailwind **standalone CLI** (no Node in the toolchain). The CSS bundle is compiled into
  the binary with `embed`.
* The JSON API (`/api/v1`) is a first-class peer of the HTML routes. The same handlers
  and the same authorization layer serve both.

## ADR-006 First billing integration — Accepted: **FOSSBilling**

* FOSSBilling (Apache-2.0) **server manager** adapter in `integrations/fossbilling/`,
  written in PHP and calling our `/api/v1/provisioning/*` with an HMAC-signed service token.
* Lifecycle: create, suspend, unsuspend, terminate, change package, change password,
  SSO login link (a 15-minute single-use link from UNLOGGED `temp_links`).
* The provisioning API is billing-neutral, so WHMCS, Blesta and custom adapters come later
  without core changes.

## ADR-007 Container runtime — Default: **rootless Podman via Quadlet**

"Docker removed" still leaves per-tenant containers (PHP-FPM and Redis, ADR-033). EL10 ships Podman 5 and
systemd Quadlet natively.
* Each tenant is a Linux user (uid ≥ 100000) with rootless Podman.
* Units are `.container` Quadlet files in a **root-owned** directory, so the tenant can't
  edit them.
* cgroup v2 limits sit on `user-<uid>.slice`: `CPUQuota`, `MemoryMax`, `TasksMax`, `IOWeight`.

## ADR-008 Web tier — **OpenLiteSpeed per node, Varnish sandwich** (superseded by ADR-033)

> Kept for its reasons. The rules for certificates, injection safety, tenant files and terms of
> service still hold; the rest is replaced.

* One OLS (or LSWS Enterprise) per web node terminates TLS and serves a vhost per domain.
  PHP goes over LSAPI to the tenant's lsphp container through a unix socket in the
  tenant's runtime dir.
* With Varnish on for a domain: OLS :443 → Varnish → an internal OLS listener → lsphp
  (built in Phase 6, ADR-029, on port 8090).
* ACME certificates come from the **agent** (Go `lego` library, HTTP-01 / DNS-01) and are
  written to OLS. There is no separate proxy daemon.
* Implemented in Phase 2 (HTTP-01 only):
  * **OLS config:** each site gets its own `conf/vhosts/op-<domain>/vhconf.conf`. The
    virtualhost registrations and the `:80`/`:443` listeners with their domain maps live in
    one marked block (`# BEGIN ULTRAPANEL` … `# END ULTRAPANEL`) that the agent rewrites from
    all stored site specs. Everything outside the block is left alone. Then OLS reloads
    gracefully (`lswsctrl reload`).
  * **Injection safety:** every value that reaches a config file is first checked against a
    strict charset (domain, docroot path segments, `https` redirect URL, PHP version).
  * **Tenant files:** the docroot is created **as the tenant** (`runuser`), so a symlink the
    tenant plants can't make root write outside their home.
  * **PHP:** lsphp runs as a rootless Podman Quadlet unit per tenant and PHP version, in
    root-owned `/etc/containers/systemd/users/<uid>/`, with a read-only root filesystem,
    all capabilities dropped and `NoNewPrivileges`. The tenant home is mounted at the same
    path inside, and the socket is in `/run/ultrapanel/php/<uid>/` (0750, group = OLS user).
    ADR-032 changes how the container gets its files.
    Units no site uses any more are stopped and removed.
  * **Certificates:** a site starts with a self-signed placeholder so OLS always loads it.
    The agent's certificate manager requests a Let's Encrypt certificate in the background.
    Failures back off from 5 min doubling to 6 h; renewal is 30 days before expiry, and a
    failed renewal keeps the valid certificate. Issued chains are checked to cover every
    name. The master reads the states with the `ListCertificates` RPC on each heartbeat.
    A node can only update certificates of sites on itself.
  * **Terms of service:** ACME is off until the operator sets `ULTRAPANEL_ACME_ACCEPT_TOS=true`,
    so the panel never accepts the CA's subscriber agreement on anyone's behalf.
  * **Not yet:** DNS-01, custom certificates, and
    nftables egress filtering for the lsphp containers.

## ADR-009 DNS — Default: **BIND 9 with catalog zones**

The master renders zones. Each node or DNS server is a secondary that uses **RFC 9432
catalog zones**, so adding a zone needs no config change on secondaries.

## ADR-010 FTP replacement — Default: **SFTP only**

OpenSSH `internal-sftp`, chrooted to the tenant home and bound to the tenant uid, plus the
web file manager. Plain FTP/FTPS isn't offered.

## ADR-011 Control plane ↔ node transport — Accepted (from blueprint)

* **gRPC over mTLS 1.3.** The master runs an internal CA. Node identity is in the URI SAN
  `spiffe://ultrapanel/node/<uuid>`.
* Enrollment (implemented in Phase 2): the admin adds a node and gets a join token
  `opj1.<secret>.<CA fingerprint>` (single use, 15 min, only its SHA-256 is stored, UNLOGGED).
  `panel-agent enroll` creates an ECDSA P-256 key on the node, which never leaves it, and
  sends a CSR to the master's **HTTPS** endpoint `POST /api/v1/enroll`, not a gRPC RPC: the
  agent is the one holding the credential, so it calls the master.
  * The master redeems the token and the signing in one transaction, so a failure leaves the
    token unused. It takes only the public key from the CSR and sets the subject and SAN
    itself.
  * The agent accepts the response only if the CA matches the fingerprint in the token,
    the certificate chains to that CA, carries its node ID, and matches its own key.
  * Enrollment attempts are rate-limited per IP and audited.
* The agent's gRPC port requires a client certificate from our CA at the TLS handshake
  (`RequireAndVerifyClientCert`). Every RPC also requires the **control-plane** SPIFFE ID, so
  a node's own certificate (ServerAuth only) can't call another node.
* The control-plane client certificate is issued in memory when panel-api starts (24 h,
  renewed 8 h before expiry). It is never written to disk.
* The CA is ECDSA P-256 with a name constraint that permits only `spiffe://ultrapanel` URIs and
  path length 0. Its key is a 0600 file on the master (Phase 6: HSM/TPM or offline root).
* Node certificates last 30 days and auto-rotate at 2/3 of their lifetime (the
  RotateCertificate RPC; rotation is still to do).
* **Desired-state + generation fencing:** each resource has `desired_generation`. The
  agent reports `observed_generation`. Stale or out-of-order applies are rejected. Changes
  leave the master through a **transactional outbox**.
* The agent stores its last applied generation per resource on disk, so the fencing survives
  restarts. It answers STALE for anything older and REJECTED for specs that can never apply
  (for example a uid below 100000), and the master doesn't retry those.
* The dispatcher is woken by LISTEN/NOTIFY, with a 10 s sweep as backup. It sends only to
  `ready` nodes, and failures back off exponentially up to 5 min.
* The heartbeat is GetNodeInfo every 15 s: enrolling → ready, and ready ⇄ offline.

## ADR-012 Rspamd state store — Accepted: **Valkey on mail nodes only**

Rspamd keeps Bayes statistics, greylisting, rate limits (including the per-domain hourly
send cap from `mail_domains.max_hourly_email`), fuzzy hashes and history in a Redis-protocol
store. Running without one would turn all of those off. We chose **Valkey** (BSD-3-Clause,
Linux Foundation, shipped in EL10 AppStream) over Redis 8 (AGPLv3/RSALv2/SSPL).

Scope and rules:
* Installed **only on nodes with role `mail`**. Web, db and dns nodes and the master
  never run it, and no Go binary links a Redis/Valkey client.
* `port 0` (no TCP listener), `unixsocket /run/valkey/valkey.sock`, `unixsocketperm 770`,
  socket group `_rspamd`. Only Rspamd can connect.
* Protected mode stays on. `rename-command` disables `CONFIG`, `FLUSHALL`, `FLUSHDB`, `DEBUG`
  and `MODULE`. ACL user `rspamd` with a password from a root-only file.
* `maxmemory` 256 MB (scaled to mailbox count) with `volatile-lru`, so Bayes keys without
  a TTL are never evicted. RDB snapshots on, AOF off: losing a few minutes of greylist or
  rate-limit state on a crash is acceptable.
* The panel-agent renders `valkey.conf` and Rspamd's `redis.conf` from typed structs, and
  checks health with `PING` over the socket (reported as `component_versions["valkey"]`
  and a `ServiceDown` NodeAlert).
* **Backups:** the Valkey RDB file is part of the mail node's admin backup, so Bayes
  training survives a node rebuild. It's never in tenant backups.
* Multiple mail nodes don't share Bayes in Phase 4. Shared or replicated Bayes is a
  later option (a Valkey replica per node, fed from a primary mail node).

## ADR-013 Passkey sign-in — Accepted

Admins sign in with **passkeys (WebAuthn)** through `github.com/go-webauthn/webauthn`
(BSD-3-Clause), the maintained Go implementation. We don't write our own CBOR, COSE or
attestation parsing.

* **Relying party:** the host name of `ULTRAPANEL_UI_URL`, with that exact origin. HTTPS is
  required except on `localhost`; IP addresses can't be used, so passkeys turn off with a
  clear message on the login page.
* **Registration:** discoverable credential (resident key) and user verification required,
  attestation `none` (no device allow-list, no vendor data collected). Up to 10 per principal.
  Already-registered credentials are excluded.
* **Sign-in:** username-less (discoverable). The button and the browser's autofill
  (conditional mediation) both use it. User verification is required, so the session is
  marked `mfa_passed`.
* **User handle:** 32 random bytes in `principals.webauthn_user_id`, made on first
  registration. It's never the username, email or principal id.
* **Challenges:** one row per ceremony in the UNLOGGED `webauthn_challenges` table,
  5 minutes, deleted when the reply comes back (single use). Registration challenges are tied
  to the principal that started them. Starting a sign-in is rate limited per IP. Finishing one
  shares the password sign-in's per-IP limit.
* **Counters:** a signature counter that goes backwards refuses the sign-in and is audited
  (`login.passkey_counter_regressed`). Synced passkeys that always report 0 are fine. A credential
  whose backup-eligible flag changes after registration is refused (library check).
* **Changing sign-in methods** (add or remove a passkey, new password, password off) needs a
  sign-in within the last 15 minutes, so a stolen session cookie can't add an attacker's
  passkey. Every change other than adding signs out the admin's other sessions. The last way
  to sign in can't be removed.
* **Recovery:** there is no email recovery for admins. `panel-api create-admin` on the master
  makes another administrator.

Customers got the same page in the customer panel (ADR-014).

Not done yet: passkeys for resellers, TOTP fallback,
re-authentication by passkey instead of signing in again, and a policy that requires
passkeys for every admin.

## ADR-014 Customer panel: one origin, account scope in every query — Accepted

**Context.** Customers need to manage their own sites, databases and sign-in methods. The admin
handlers already do this for any account.

**Decision.**

* **Same origin, own area.** Customers use the panel's host under `/my`; the same sign-in page
  sends admins to `/` and customers to `/my`. One `area` check serves both: wrong-area requests
  are redirected home and keep the session; a session whose principal or account is gone ends.
* **Shared handlers, scoped data.** The site, database and security handlers serve both areas.
  For a customer, `viewer.scope()` is `OnlyAccount(own)` and `formAccount` ignores any posted
  `account` field. Every list, delete and password reset in `paneldb` takes a `Scope`, written
  into the SQL `WHERE`. The zero `Scope` matches nothing, so a call that forgets it fails closed.
  Another account's id answers 404, the same as an id that doesn't exist.
* **Plan features gate routes.** `gate{feature}` checks the plan's feature set (`domains`,
  `databases`, `passkeys`); the navigation hides what the plan lacks. PHP choices are the plan's.
* **Status gates changes.** `gate{changes}` refuses POSTs while the account is suspended, moving
  or terminating. Reading and sign-in settings stay available, so a customer can still secure
  their account.

**Consequences.** One code path per feature, so admin and customer behaviour can't drift, and
customer isolation is tested at the SQL layer and over HTTP. The trade-off of one origin: an
XSS bug in either area would reach both. A separate customer hostname (its own cookie and
passkey RP ID) can come later without changing handlers.

## ADR-015 API tokens: hashed bearer secrets, the owner's rights narrowed — Accepted

**Context.** Scripts and billing systems need to manage hosting without a browser session. The
JSON API has to keep every rule the UI has: account scope, plan features, suspension.

**Decision.**

* **Format and storage.** A token is `op_<id>_<secret>`: the row id (32 hex digits) and 32
  random bytes in base64url. The database keeps only SHA-256 of the secret. A slow hash adds
  nothing for a 256-bit random secret and would cost every request. Lookup is by id, then a
  constant-time compare. The `op_` prefix lets secret scanners spot leaked tokens.
* **A token is its owner, narrowed.** It carries a mode (`read`: GET only; `modify`: also create
  and change; `full`: also delete, terminate and new passwords), scopes (`domains`, `databases`;
  `accounts`, `plans` for admins) and an expiry (30, 90, 365 days or never). Customer tokens are
  also bound by the plan: the `api` feature, the scope's feature, and no changes while the account
  is suspended, moving or terminating. Removing `api` from a plan stops its tokens at once.
* **Kill switches.** A token stops working when revoked, expired, its owner is disabled or
  terminated, or the owner's password changes (`created_at < password_changed_at`). At most 20
  live tokens per person. Making one needs a sign-in in the last 15 minutes, as for passkeys.
* **Bearer only on `/api/v1`.** The API never reads cookies and the UI never reads bearer
  tokens, so cross-site requests can't use a browser session against the API, and no CSRF token
  is needed there. Bodies must be `application/json`, one object, no unknown fields.
* **One code path.** API handlers build the same `viewer` as the UI (with `via "api"`), so
  `scope()` and `actingAccount` limit customers the same way, and they share the validation
  helpers with the forms. Audit entries record `via = api` and the token id.
* **Limits.** 600 requests per token per minute; 50 failed authentications per IP per 15 minutes.
  `last_used_at` is written at most once a minute.

**Consequences.** Billing (slice 3) can build on the same middleware with its own signed keys.
A leaked database dump doesn't reveal usable tokens. Not done yet: pagination, an OpenAPI
document, per-token IP allow-lists, and idempotency keys.

## ADR-016 Billing provisioning: signed, nonce-checked, idempotent, owner-only — Accepted

**Context.** ADR-006 picked FOSSBilling and a billing-neutral provisioning API. Billing systems
retry after timeouts, call from servers whose requests may pass through proxies and logs, and
manage money-linked state: a wrong suspension or termination is expensive.

**Decision.**

* **One integration, one key.** Each billing system gets an integration (id + 256-bit key,
  `opbk_…`). The panel must read the key to check signatures, so it is sealed with the key
  file (secretbox, bound to the integration id), not hashed. The key is shown once; rotation
  ends the old one at once. Integrations can be turned off and limited to addresses.
* **Signatures.** HMAC-SHA256 over time, nonce, method, path and body (package `billingsig`).
  Method and path are signed because several calls have empty bodies (suspend, terminate).
  Requests must be within 5 minutes of the panel's clock; each nonce is accepted once
  (UNLOGGED `billing_nonces`, 10 minutes), so a captured suspend can't be replayed after an
  unsuspend. A first version signed without a nonce; its tests showed that a quick retry of
  the same call in the same second looked like a replay, so the nonce is part of the scheme.
* **Ownership.** A billing system names accounts by its own service id (`billing_services`)
  and can't see or change accounts it didn't create, including ones admins made.
* **Idempotency.** Create takes an advisory lock on (integration, service id) and returns the
  existing account on a retry; the account and its service link commit together. Suspend,
  unsuspend and terminate succeed when the account is already in that state.
* **Login links.** `login-link` returns a single-use, 15-minute link. Opening it shows a
  button; only the POST uses it, so link scanners don't. The session it opens is marked
  `via_link` and never counts as a recent sign-in, so it can't change sign-in methods or make
  API tokens.
* **FOSSBilling specifics.** FOSSBilling's `Server_Account` has no order id, so the adapter
  uses the order's username as the service id, generates usernames UltraPanel accepts, maps
  hosting plans by name (or a custom value `ultrapanel_plan`), and refuses username, domain and
  IP changes with a clear message.

**Consequences.** Retrying is always safe for the billing system, and a leaked request log
can't be replayed. The panel's key file now also protects billing keys. WHMCS and Blesta
adapters can reuse the API unchanged.

## ADR-017 Resellers: one more scope, limits in the transaction — Accepted

**Context.** Resellers sell the provider's plans to their own customers. They need most of what
admins do, but only for their own accounts and within what they bought. The schema had packages,
reseller principals and `accounts.reseller_id` since Phase 1.

**Decision.**

* **Reuse the pages, change the scope.** `/r` serves the admin's account, site and database
  handlers with `OnlyReseller(id)` instead of `AllAccounts`. The scope is part of every query, so
  another account's id is "not found". Creating sites, databases and database users now takes a
  scope too; before, they trusted the account id from the form.
* **Packages** limit the number of accounts, the plans, and the disk handed out (the sum of the
  accounts' plan disk; 0 = no limit). They are checked inside the create or plan-change
  transaction with the reseller's row locked, so parallel requests can't exceed them. Lowering a
  package never removes accounts, and moving an account to a plan with no more disk always works.
  Admins aren't bound by a reseller's package when they change that reseller's accounts.
* **The panel picks the node** for a reseller's accounts (ready, web role, fewest accounts).
* **Suspensions record who made them.** Resellers lift their own. An account the provider
  suspended is frozen for its reseller: no change to the account, its sites or its databases, so
  an abuse case's data can't be deleted and the suspension can't be sidestepped by terminating
  and re-creating the account.
* **Turning a reseller off** ends their sessions and API access, not their customers' hosting.
* **History stays with the provider.** Resellers don't see an account's audit entries, because
  those name admins and billing systems.

**Consequences.** New per-account features get resellers for free if they use the scope, and must
call `notFrozen` when they change something. Reseller orders from billing, moving accounts
between resellers, and branding are later work.

## ADR-018 DNS: one primary node, records checked twice — Accepted

**Context.** ADR-009 chose BIND 9 with catalog zones. The schema had zones and records but
not where a zone lives, and the outbox delivers each change to one node.

**Decision.**

* **One primary.** A zone records its node. New zones go to the node that already holds
  zones, else the oldest ready node with the `dns` role, so all zones share one primary and
  one catalog. The primary needn't answer the public; secondaries (any BIND 9.18+) follow the
  RFC 9432 catalog `catalog.ultrapanel.invalid` and transfer zones with a TSIG key. Adding a
  zone needs no change on them.
* **Files, not a database, on the node.** The agent writes one zone file per zone, a
  named.conf include and the catalog, runs `named-checkzone` before a file goes live, then
  `rndc reconfig` (zones added or removed) or `rndc reload <zone>`. The spec is stored only
  after rndc succeeds, so a failed reload is redone in full on retry. Zones keep answering
  while the master is down.
* **Checked twice.** `internal/dnszone` normalizes and checks records. The panel uses it
  before saving and the agent again before writing, so a record can't inject zone-file lines
  even if the panel were wrong. HTTPS and SVCB records wait until they get the same care.
* **The zone needs name servers.** Every zone must keep an NS record at its apex; in-zone name
  servers need an address in the zone. New zones get the provider's name servers
  (`ULTRAPANEL_NAMESERVERS`) and the account's server's address.
* **Serial** `YYYYMMDDnn`, or one more than the last if that's later. The catalog's serial is
  the time, or one more than the last.
* **Zones follow their site and account**: removed with them. A zone belongs to a primary or
  addon domain; aliases and subdomains are records in it.

**Consequences.** Moving zones to another primary is a later operation (Phase 6). Mail
(slice 2) adds MX, SPF, DKIM and DMARC records through the same functions.

## ADR-019 Mail domains: files on the node, keys made on the node — Accepted

**Context.** ADR-003 puts mail on dedicated mail nodes that render Postfix and Dovecot files
from desired state. This slice decides how mailboxes, passwords, DKIM keys and DNS records flow.

**Decision.**

* **Whole files from stored specs.** Each mail domain, mailbox and alias is its own resource in
  the outbox. The agent keeps the specs it applied and renders every table from all of them:
  Postfix `domains`, `mailboxes` and `aliases` (`lmdb:`, built with `postmap`) and the Dovecot
  passwd-file. Postfix and Dovecot pick up changed files on their own. A mailbox or alias whose
  domain hasn't arrived is a transient error, retried, never written.
* **Placement.** A mail domain goes to the mail node of the account's other mail domains, else
  the ready mail node with the fewest domains.
* **Passwords.** The panel makes the password, shows it once and keeps only an `{ARGON2ID}`
  hash with one lane (Dovecot verifies with libsodium, which needs `p=1`). The hash travels in
  the spec; the node checks its form before writing it.
* **DKIM keys are made on the node** (RSA 2048, the size every receiver verifies) and never
  leave it. The agent reports the public key as a `DKIMKey` condition; the panel checks it and
  publishes it. A rebuilt node makes a new key and the record follows by itself.
* **DNS records.** When the panel hosts the domain's zone, turning mail on adds MX (the mail
  node), SPF `v=spf1 mx ~all` and DMARC `p=quarantine`, and DKIM once reported, but never a
  second MX, SPF or DMARC (two SPF records break SPF). Turning mail off removes exactly what was
  added. A zone made later gets the records too. Otherwise the page lists them to set by hand.
* **Sending as yourself only.** The mailboxes table maps each address to itself, so Postfix can
  use it as `smtpd_sender_login_maps`.
* **Mail follows its site and account**, like DNS zones.

**Consequences.** Suspension, Rspamd signing and the send cap (slice 3) build on these specs:
`MailDomainSpec` and `MailboxSpec` already carry `suspended` and the send cap. No proto change
was needed.

## ADR-020 Mail node services: signing, send cap, suspension — Accepted (amends ADR-012)

**Context.** ADR-012 put Rspamd's state in Valkey on mail nodes and named a per-domain hourly
send cap. Rspamd's documented rate limits give each key the same rate unless a Lua function
is written; per-domain rates from configuration alone aren't documented.

**Decision.**

* **The cap is per mailbox.** The plan's `max_hourly_email` is what each signed-in mailbox may
  send per hour. The agent writes one Rspamd rate per cap value, with selector
  `user.lower.in(...)` listing the mailboxes it covers. Mail without a sign-in has no user, so
  spoofed mail claiming a customer's domain can't use up that customer's cap.
* **Suspension** goes with the account's other changes (whenever the tenant is re-sent): a
  suspended domain's mailboxes get `nologin` in the Dovecot file, so they can't read or send,
  while incoming mail is still accepted and kept. The domain leaves the DKIM selector map.
* **Signing.** Rspamd signs mail from signed-in mailboxes, header-From domain, with the key the
  agent made (ADR-019), only for domains in the selector map (`try_fallback = false`).
* **Valkey** runs as ADR-012 says (no TCP, renamed commands, `volatile-lru`). The agent makes
  its password once and keeps it root-only. Valkey's ACL file holds only its SHA-256, and only
  Rspamd's `redis.conf` (mode 0600) holds the password. Rspamd reaches the socket through the
  `valkey` group, not a socket group of `_rspamd` as ADR-012 had it.
* **Rspamd files are checked before they count.** After writing them the agent runs
  `rspamadm configtest`. If it fails, the previous files are restored and the change is retried
  later, so a bad file is never what Rspamd loads on its next start.
* **Website mail** (a relay login per account on the mail node) is its own slice, because it
  needs a credential inside each tenant's PHP container.

**Consequences.** `mail_domains.max_hourly_email` is unused (the plan decides). A per-domain
cap would need Rspamd's `custom_keywords` Lua hook; that would be added only if per-mailbox caps
prove too coarse.

## ADR-021 Website mail through one relay login per account — Accepted

**Context.** PHP's `mail()` on web nodes must leave through the account's mail node, so it is
signed, capped and can't claim other people's domains. The web node can't hold mailbox
passwords, and the panel must not keep plaintext passwords.

**Decision.**

* **One relay login per account**, `t<uid>@relay.invalid`, made with the account's first mail
  domain and removed with its last. It isn't an address of any hosted domain, so no mail is
  ever delivered to it. Every mail domain of the account carries the login and its hash; the
  mail node puts it in the Dovecot file (1 MB mailbox, `nologin` when suspended), in Postfix's
  new `senders` table (`@domain` and each mailbox of the domain), and under the plan's send cap.
* **The password goes to the web node once.** The panel makes it, keeps only its hash
  (`accounts.mail_relay_hash`), and seals the password into that tenant outbox row only, like
  database passwords. The web agent writes it into the tenant's msmtp file and keeps it there
  when later specs carry none; its spec store never holds it.
* **msmtp inside the PHP container.** The file lives in `/etc/ultrapanel/relay/<uid>/`, owned by
  the tenant with mode 0600 (msmtp's rule for config files with passwords), and every lsphp
  container mounts that folder read-only. The folder always exists, so turning mail on or off
  doesn't change the container unit. PHP's From header becomes the envelope sender
  (`--read-envelope-from`), and Postfix refuses any sender outside the account's domains.
* **Submission over STARTTLS on 587**, with the mail node's public certificate.

**Consequences.** The PHP image must ship msmtp and set `sendmail_path`. A web node that loses
the file can't get the password back; turning the account's mail off and on makes a new one. The
relay login isn't limited to web nodes' addresses (Dovecot's `allow_nets` isn't documented for
SASL done for Postfix).

## ADR-022 Webmail: one-time tokens from the agent, master login in Roundcube — Accepted

**Context.** The panel must open a mailbox in Roundcube without the mailbox's password, which
nobody keeps (only hashes exist). No new key should have to be shared between the panel and
mail nodes.

**Decision.**

* **The agent makes the token.** The panel calls the mail node's new `CreateWebmailLogin` RPC
  over the existing mTLS connection. The agent checks that the mailbox is on the node and not
  suspended, writes a random 32-byte token file (address and expiry, one minute) to
  `/run/ultrapanel/webmail` (tmpfs, group `roundcube`), and returns the token. The panel checks
  scope and suspension first, logs `mailbox.webmail`, and sends the browser to the node with a
  303. The token is in the URL, but it works once and only for a minute.
* **Our plugin, `ultrapanel_sso`,** reads and deletes the token file. Whoever deletes it first
  wins, so a token works once. It then signs the address in. **Every other login is
  refused**, because Roundcube's IMAP and SMTP settings use a Dovecot master user
  (`imap_auth_cid` / `smtp_auth_cid`) with the mailbox as authorization ID. Through the login
  form, that master login would let any password in.
* **The master login** is generated once by the agent and kept in its state folder. Dovecot
  gets only its hash (`masters`, a `master = yes` passdb with `result_success = continue`), and
  Roundcube's configuration, readable by root and the `roundcube` group, holds the password.
* Roundcube uses SQLite and the node's own host name for IMAP (993) and SMTP (587), so TLS
  checks against the node's certificate. Its configuration is written by the agent.

**Consequences.** Webmail opens only from the panel. Two behaviours must be confirmed on a real
mail node (Phase 4 exit test): that `nologin` stops master logins for suspended mailboxes, and
that Postfix sees the mailbox as the sender login.

## ADR-023 Backup engine: the panel schedules, nodes hold credentials only during a job — Accepted (amends ADR-002)

**Context.** Backups need a schedule, credentials for the destination and a restic repository
password. Nodes can be rebuilt or compromised. The panel already reaches every node over mTLS.
The proto had a `BackupPolicySpec` that a node would reconcile and run on its own timer.

**Decision.**

* **The panel is the only scheduler.** A loop in panel-api (every sweep) queues one
  `backup_runs` row per account when the admin policy's daily time (UTC, `HH:MM`) has passed
  and it hasn't run since. `last_run_at` is set in the same transaction, with the policy row
  locked, so two panels or two ticks queue once. A new or re-timed policy waits for its next
  time. **Back up now** queues the same runs at once. Accounts that already have an open run
  are skipped, and terminating accounts are left out. `BackupPolicySpec` is no longer
  reconciled on nodes.
* **One backup at a time per node.** The loop claims the oldest queued run of each node with
  nothing running (`FOR UPDATE SKIP LOCKED`). It opens the destination's credentials and
  restic password and sends `RunJob{kind "backup"}`. The new `secret` field carries them over
  mTLS only. It then polls the new `GetJob` RPC. A job the node doesn't know fails at once
  (its agent state was lost). A run with no outcome after 24 hours fails.
* **The agent keeps no credentials.** For each job it writes an rclone config and a restic
  password file to tmpfs (`/run/ultrapanel/backup`, 0600) and removes both afterwards. Restic
  reaches the destination through `rclone serve restic --stdio --config <file>`. The agent
  checks every field again: the job id, a tenant uid, the repository path, the tenant's own
  database names, and an allow-list of rclone options with no line breaks. It remembers job
  states in `jobs.json` (no secrets). A job that was running when the agent restarted is
  reported as failed.
* **What a run does:** open the repository (`restic cat config`; exit 10 → `init`), then
  `mysqldump --single-transaction --routines --triggers --events` of each of the account's
  databases into a root-only folder. One `restic backup` of the home folder and the dumps
  follows, tagged `uid=<uid>`, host = node name. Then `restic forget --keep-within <N>d --prune`
  for that account on that node. Exit 3 (some files unreadable) succeeds with a warning, and
  so does a failed forget. The dumps are removed.
* **One repository per node** (`<bucket or folder>/<node id>`), so nodes never wait on each
  other's restic locks. The restic password is made by the panel per destination, sealed with
  the KEK (AAD bound to the destination id), and kept for restores.
* **Destinations in slice 1:** S3-compatible (https endpoint, bucket, optional folder, keys)
  and SFTP (host, port, user, folder, unencrypted private key). The secrets are sealed;
  forms and the audit log never show them. A destination the policy uses can't be removed.
  Removing one deletes its sealed secret, and the data at the destination is left alone.

**Consequences.** Credentials exist on a node only while its backup runs, in memory-backed
files. A panel outage delays backups but loses nothing: due runs are queued when it returns.
restic and rclone must be installed on web nodes. The SFTP host key isn't pinned yet (rclone's
default). Mail (`/var/vmail`), XtraBackup node-level copies, restore, OAuth destinations and
tenant policies are later slices.

## ADR-024 Restore: fetch and check everything first, touch the home folder only as the tenant — Accepted

**Context.** A restore replaces live data, so a failure halfway must not leave an account
worse off than before. The agent runs as root, and a tenant controls everything inside its
home folder, links included. On XFS, files can't be renamed into a project-quota folder from
outside it, and a second copy of the files must fit the account's quota.

**Decision.**

* **A restore is a run of kind `restore`** in `backup_runs`, pointing at the backup it puts
  back (`restore_of`). It shares the queue: one job at a time per node, and no backup of an
  account while its restore waits. An admin picks a succeeded backup, the files and/or the
  databases, and types the account's username to confirm. Only databases that the backup
  holds (recorded per run since this slice) **and** that the account still has are offered.
  A database deleted since isn't brought back behind the panel's back. The restore runs on
  the account's node now, reading the repository of the node the backup was made on.
* **Everything is fetched and checked before anything live changes.** The snapshot must
  carry the account's `uid=` tag. `restic restore --verify` restores into a staging folder
  under a root-only `/srv/tenants/.restore`. Each dump must end with mysqldump's completion
  line. The files are then copied **as the tenant** (`setpriv` with the tenant's uid and
  gid, no extra groups) into `.restore-new-<job>` inside the home folder. This is where the
  quota applies: if the copy doesn't fit, it's removed and nothing else happens.
* **Databases:** each is first dumped as it is now. Then it's dropped and loaded from the
  backup. If that fails, the saved copy is loaded back. If that fails too, the staging folder
  is kept and the error names the saved copy.
* **Files are swapped in last, as the tenant:** top-level entries move to
  `.restore-old-<job>` and the restored ones move in. These are renames in one folder, so
  the switch takes moments, and PHP containers see it at once because they mount the whole
  home folder. Then the old copy is removed. `.cache`, `.config` and `.local` stay as they
  are: they hold container images and tool settings that the agent and podman manage.
  Backups now leave out `.cache` and `.local/share/containers`.
* Nothing in the home folder is done as root, so links planted there can't make the agent
  write elsewhere.

**Consequences.** A restore needs free quota for a second copy of the files while it runs.
Restoring several databases isn't one transaction: if a later one fails, earlier ones are
already restored (the error says which). Databases are replaced whole, so tables made after
the backup go. A restore of single files or folders, restores by customers (slice 4) and
mail are not built yet.

## ADR-025 Google Drive and OneDrive destinations: PKCE sign-in, the panel refreshes tokens — Accepted (amends ADR-002)

**Context.** Admins want backups in Google Drive or OneDrive. Both need OAuth: a person signs
in once, and the panel keeps a refresh token. Microsoft rotates refresh tokens on use, so a
token copied to nodes would go stale. The panel's session cookie is `SameSite=Strict`, and its
CSP has `form-action 'self'`.

**Decision.**

* **The operator registers one OAuth client per provider** (`ULTRAPANEL_GDRIVE_CLIENT_ID` /
  `_SECRET`, `ULTRAPANEL_ONEDRIVE_CLIENT_ID` / `_SECRET`). The redirect URI is
  `<ULTRAPANEL_UI_URL>/backups/oauth/callback`. A provider without a client isn't offered.
  Google gets the `drive.file` scope, so the panel sees only files it creates. Microsoft
  gets `Files.ReadWrite offline_access`.
* **Authorization code flow with PKCE (S256).** **Sign in to …** stores the state (single
  use, 10 minutes, bound to the admin) with the verifier in `temp_links` (`oauth_state`).
  Because of `form-action`, it then answers with a page that moves on to the provider. The
  provider's redirect back is cross-site and arrives without the session cookie.
  `/backups/oauth/callback` is public and only bounces the browser to
  `/backups/oauth/finish` from the panel's own page. There the cookie is sent, the state is
  used up, and the code is exchanged. A token without a refresh token is refused. For
  OneDrive the panel also reads the drive's id and type (Microsoft Graph `/me/drive`), which
  rclone needs. The token is sealed like other destination secrets. Forms, pages and the
  audit log never show it.
* **The panel refreshes tokens, not the nodes.** Before a job, if the saved access token
  has less than 15 minutes left, the panel refreshes it once per round per destination and
  saves the new token (Microsoft's new refresh token too). The node gets the token with the
  panel's client id and secret in its tmpfs rclone config, so rclone can refresh during a
  long job. What rclone writes back there is discarded with the file. If the provider
  answers `invalid_grant`, the destination is marked `reauth_required`, its runs fail with
  "reconnect the destination", and the page shows **Reconnect**.
* **Reconnect** runs the same sign-in and replaces only the token. The restic password stays,
  so the repository and its snapshots stay usable. A OneDrive reconnect must reach the same
  drive.
* The agent now accepts only the rclone backends `s3`, `sftp`, `drive` and `onedrive`.
* Only the standard library is used (`internal/oauthdest`), so there's no new dependency.

**Consequences.** The panel makes outbound HTTPS calls to Google and Microsoft. Their
sign-in pages were not tried in this slice: tests use a fake provider. Customers' own Drive
or OneDrive destinations are slice 4.

## ADR-026 Customers' own backups: their Drive or OneDrive, their schedule, within the plan — Accepted

**Context.** The provider's nightly backup (ADR-023) covers every account. Some customers
want their own copy in their own cloud storage, on their own schedule, and to restore without
filing a ticket. The plan has to bound what that costs the provider: node time, and how long
a customer can keep backups.

**Decision.**

* **One owner model.** Destinations and policies belong either to the admin (node-wide) or to
  one account (`owner_scope = 'account'`, `account_id`). Every store function takes the owner
  (`""` for the admin), and every query filters on it. A customer can't see, use, reconnect or
  remove another owner's destinations, and the admin policy can't use a customer's.
* **Customers use only Google Drive or OneDrive.** They sign in with the same PKCE flow and the
  panel's OAuth clients (ADR-025). S3 and SFTP stay admin-only, so customers never hand the
  panel infrastructure credentials. The single redirect URI serves both kinds of user:
  `/backups/oauth/finish` takes any signed-in admin or customer, and the state names who
  started the sign-in.
* **Plan limits.** `max_backup_destinations` (0 = none; the plan form suggests 1) caps a customer's destinations. `backup_retention_days` caps
  their retention when the policy is saved, and again when each job is claimed, so lowering
  a plan takes effect at once. A plan without the `backups` feature has no Backups page.
* **One policy per account** (unique index). It queues only its account, to its own
  destination. The scheduler checks every enabled policy. An account can have a provider run
  and its own run open at the same time: they are separate policies. Each node still runs one
  job at a time. Removing the destination a customer's policy uses ends that policy, because
  there's nothing for it to run against.
* **Customer restore** uses the same restore as the admin (ADR-024), limited to the
  customer's own account. It works from their own backups and from the provider's. For the
  provider's runs, customers see neither the destination's name nor run errors, which can
  name buckets or paths.

**Consequences.** Customers' backups take node time from the shared one-job-per-node queue.
The plan limits bound it, but there is no per-node fairness yet. Customers' repositories are
separate (their own restic password), so the provider can't deduplicate across them.

## ADR-027 Usage metering: the panel polls, nodes measure from the kernel — Accepted

**Context.** Admins and customers need to see what an account uses against its plan. Account
moves (next slice) also need sizes to plan by. The numbers already exist on each node: XFS
project quotas count disk and inodes per tenant (project id = uid, ADR-004), each tenant's
systemd slice counts CPU time and memory, and Percona knows the size of every schema.

**Decision.**

* **A new `GetUsage` RPC.** It returns one `UsageSample` per tenant project on the node:
  * disk bytes and inodes, from `xfs_quota report -p -n -b -i -N`;
  * `cpu.stat usage_usec` and `memory.current`, from `user-<uid>.slice` (0 when the slice
    isn't running);
  * data+index bytes of each `t<uid>_*` schema.

  If Percona doesn't answer, the call fails rather than report "0 bytes of databases".
  Nodes without tenants return nothing.
* **The panel polls every 15 minutes** (`UsageEvery`), so samples have one clock: the panel's.
  This uses the existing mTLS connection, and nothing new reaches the nodes.
* **One row per account per collection**, in `usage_samples`, kept 8 days. A sample is stored
  only for accounts the reporting node hosts, so a node that still holds files of an account
  that moved away can't overwrite its numbers.
* **CPU over 24 hours** is the sum of the counter's increases between consecutive samples.
  A counter that went down was restarted with the slice, and its new value counts as what was
  used since. Peak memory is the highest of the day's samples.
* Customers see their own usage on the overview, and admins see it on the account page. Both
  use `<meter>` elements against the plan limits (inline styles are blocked by the CSP).

**Consequences.**
* Network traffic isn't measured yet, and neither are mail folder sizes on mail nodes.
* Database bytes are information_schema estimates. They count separately from the disk quota,
  because MySQL data isn't in the tenant's XFS project.
* At 15-minute samples for 8 days, 10,000 accounts make about 7.7 million rows. When history
  needs to go further back, add daily rollups.

## ADR-028 Account moves: the new node pulls over the agents' mTLS, sites freeze only for the last copy — Accepted

**Context.** An admin must be able to move an account to another node: to empty a node, or to
balance load. The exit test of Phase 6 is a live move with a write freeze under 60 seconds.
Nodes have never talked to each other: each one trusts only the control plane (ADR-005). The
panel keeps no database passwords (they reach the node once, sealed), so a move must carry the
password hashes. Opening root SSH between nodes would change every node's sshd, which we don't
own.

**Decision.**

* **The new node pulls from the old one over the agents' own mTLS.** A new streaming RPC,
  `Pull`, runs one command on the old node and pipes its stdin and stdout over the stream.
  * Node certificates now also carry the client-auth key usage, so a node can dial another
    node. Nodes enrolled earlier get it when they're enrolled again.
  * The old node takes `Pull` only from the node named in an open *move ticket*, which the
    panel's `move-open` job wrote. Every other RPC still needs the control plane.
  * Allowed commands:
    * the rsync sender (a fixed set of flags, always rooted at the tenant's home);
    * `dump <db>`, which runs mysqldump on one of the ticket's databases;
    * `users`, which returns the tenant's MySQL users with their password hashes;
    * `cert <name>`, which returns the certificate and key of one of the ticket's sites.
  * rsync reaches the stream through `panel-agent tunnel <move>`, given to rsync as its
    `--rsh`. The tunnel reads the ticket on the new node to know where to dial.
* **Steps.** The panel drives these from `account_moves`, one job at a time:
  1. `open`: write the ticket on the old node.
  2. `copy`: a first live rsync of the home.
  3. `freeze`: the account becomes `moving`. Its tenant and sites are queued to the old node
     as suspended: no logins, SFTP or cron, and the sites show the "unavailable" page (its
     text is now neutral, for suspensions too). The panel waits until the old node has
     applied them.
  4. `stop`: the old node kills what still runs as the tenant and locks its MySQL users.
  5. `final`: the new node runs a second rsync (only what changed) and pipes each database's
     dump into its Percona. Then it creates the users with their hashes and copies the site
     certificates.
  6. `switch`: one transaction does all of this:
     * moves the account to the new node and gives back its previous status;
     * queues tenant, sites, databases and users there;
     * points the account's A/AAAA records at the new node;
     * gives the mail relay a new password (only the old node had it);
     * saves the same resources, marked deleted, as the old node's cleanup.
  7. `converge`: the freeze ends when the new node has applied everything. Its length is
     stored and shown.
  8. `cleanup`, after `MoveGrace` (1 hour, about one DNS TTL): the panel sends the saved
     deletions straight to the old node, then removes its home and Linux user.
  9. `close`: the new node drops its ticket.

  Until cleanup, resolvers that still have the old address get the "unavailable" page,
  not stale data.
* **Cleanup doesn't go through the outbox.** The outbox delivers each resource's changes in
  order across all nodes, so a deletion queued for a node that's down would hold back the new
  node. The switch also drops the account's undelivered rows for the old node.
* **Failures.**
  * During `open` or `copy`, the move simply fails; the site never stopped.
  * During `freeze`, `stop` or `final`, it *thaws*: the account's status and suspension are
    restored on the old node, its MySQL users are unlocked, and then the move fails.
  * After `switch` nothing is undone. Changes reach the new node through the outbox's
    retries, and cleanup waits for the old node.
* While moving, nobody can change the account (customers, resellers or admins). Move jobs
  don't wait behind backups on the same node.

**Consequences.**
* The freeze is the final rsync plus a full dump and load of the databases. Large databases
  make it longer. Replication would keep it short; add it when an account's databases don't
  fit in the 60 seconds.
* After a failed move, the partial copy stays on the new node and a later move reuses it.
* The XFS project id of the copied files is set when the new node applies the tenant. That
  walk is inside the freeze, and it is slow for accounts with millions of files.
* The tunnel doesn't limit bandwidth, and the old node's XFS project definitions stay after
  cleanup.

## ADR-029 Varnish per site: **two vhosts, one VCL, cleared by re-applying the site** (superseded by ADR-033)

**Context.** Phase 6 needs a cache switch per site (ADR-008). It must not take a site down on
a node without Varnish, show one visitor's page to another, or let one site clear or read
another's cache.

**Decision.**
* **Two vhosts.** A cached site's public vhost ends TLS, answers ACME challenges, redirects
  HTTP to HTTPS, sends HSTS and proxies the rest to Varnish on `127.0.0.1:6081`. Varnish
  fetches from a second vhost, `op-<domain>-origin`, on a listener bound to `127.0.0.1:8090`.
  That one has the files, PHP and `.htaccess`. (Not `:8080`: panel-api listens there.)
* **One VCL** (`internal/webstack/ultrapanel.vcl`) for every site and node. The agent writes it
  to `/etc/varnish/ultrapanel.vcl` and makes it active (`vcl.load`, `vcl.use`) when it sets up a
  cached site. Its name includes a hash of its content, so a changed file gets loaded.
* **What is cached.** Varnish's built-in rules apply: only GET and HEAD without cookies or
  `Authorization`, and no answers that set a cookie or say `private`, `no-store` or
  `no-cache`. Known analytics cookies are ignored. Pages that say nothing are kept for
  2 minutes. Files of 10 MB and more aren't cached.
* **Clearing** is a new generation of the site: any change to the site, or **Clear**, makes the
  agent ban the site's names, before and after the web server reload. The VCL sets the header
  the bans match on, so a site can't pose as another. `PURGE` requests get a 405.
* **Without a working Varnish** the site is served directly, and the node reports the condition
  `Cache: false`, which the Sites page shows. **Clear** tries again.
* Suspended sites, sites being moved and redirects never go through Varnish.
* **Who can use it.** Admins and resellers always; customers with the plan feature `varnish`
  (not in the default set). Turning it off or clearing never needs the feature.

**Consequences.**
* PHP sees `HTTPS=on`, but `.htaccess` rules on `%{HTTPS}` see plain HTTP, so a rule that
  sends HTTP to HTTPS loops. The Sites page says to remove it first.
* A site that allows only some IP addresses must not use the cache: a page cached for an
  allowed visitor is shown to everyone. The Sites page says so.
* If Varnish stops later, its sites answer 503 until systemd restarts it or the site is
  applied again. The agent doesn't watch it.
* All sites on a node share Varnish's memory; there's no quota per site.
* WebSockets don't work through the cache.

## ADR-030 Firewall per site: **rules loaded once per server, mode and exceptions per site**

> The engine is Apache's ModSecurity 2.9 since ADR-033, with the Core Rule Set from EL10's
> `mod_security_crs`. Modes, exceptions, log and who may change them are as below.

**Context.** Phase 6 needs a web application firewall per site: OpenLiteSpeed's ModSecurity
module (engine 3.x) with the OWASP Core Rule Set (CRS). The rules are large, they also stop
honest requests, and the module only logs an error when a rules file is missing.

**Decision.**
* **Rules once per server.** The managed block of `httpd_config.conf` loads our
  `/etc/ultrapanel/waf/waf.conf`, which includes the CRS, with the module off. A virtual host
  copies the server's rules and may switch the module on for itself and add rules (read from
  the module's source). So a site's vhost holds only its mode, log file and exceptions.
* **Modes:** `off` (the default), `detect` (log only) and `on` (block).
* **Exceptions:** up to 50 rule numbers a site leaves out (`SecRuleRemoveById`), from 911000 to
  948999. The set-up rules (901) and the one that blocks (949) are refused, because leaving
  them out would turn the firewall off while the panel says it's on.
* **Behind Varnish** the origin vhost checks. Every request that reaches the site's code passes
  there; a page from the cache was checked when it was made.
* **Not installed:** the agent checks that the module and the CRS files exist. If not, the
  site is served without the firewall, and the node reports the condition `Firewall: false`,
  which the Sites page shows. Failing closed would take sites down and hold up moves.
* **Log:** `/var/log/ultrapanel/web/<domain>.firewall.log`, JSON, only requests that matched a
  rule, without headers or bodies (they hold cookies and passwords). Rotated daily, 14 kept.
* **Who can change it.** Admins and resellers; customers only with the plan feature `waf` (not in
  the default set). Without it they can't turn it off either, so a provider can insist on it.
* The operator installs the CRS. The panel ships no rules and downloads none.

**Consequences.**
* The log is on the node only. The panel can't show what was blocked yet.
* The CRS's default setup only allows GET, HEAD, POST and OPTIONS. A site with a REST API may
  need rule 911100 left out.
* Request bodies over 13 MB are only partly checked, or not at all. Responses aren't checked.
* The agent sees whether files exist, not whether they load. After a CRS update, check
  OpenLiteSpeed's error log for `setSecRule`.

## ADR-031 Importers: **cPanel backups, reviewed by an admin, loaded with the tenant's own rights**

**Context.** Phase 6 ends with importing accounts from other panels. A backup comes from another
server and is untrusted: its archive can hold links, devices, setuid files and paths that climb
out, and its SQL dumps can hold any statement. The agent runs as root, and its MySQL account can do
everything.

**Decision.**
* **cPanel first and only.** Its full backup is the most common one, and cPanel publishes what the
  archive holds. The reader is written from that description, with no other panel's code. The
  format of the domain lists (`addons`, `sds2`, `pds`) isn't published, so they are read leniently:
  what isn't understood is left out with a note. Another format needs a reader that returns the
  same `Summary`; it's added when someone needs it.
* **The file is put on the node by its admin**, in a root-only folder, and named in the panel. No
  uploads through the panel: backups are many gigabytes.
* **Two steps.** The node first reads the whole backup and reports what it holds (this also proves
  that the file isn't cut off). The admin picks sites and databases. Only then is anything made.
* **Only into an account without sites or databases**, checked at the start and again at the
  confirmation, so an import can't overwrite a customer's work. Making the sites, databases and
  user is one transaction: a taken domain or a plan limit leaves nothing behind.
* **The tenant's rights do the work.** `tar` and `mysql` run as the tenant's Linux user (`setpriv`,
  no new privileges, a clean environment), so links lead nowhere the tenant couldn't go and the
  disk quota counts. `mysql` signs in as the tenant's new MySQL user, which has only its own
  databases. `--binary-mode` turns off the client's commands (`\!` runs a shell, `source` reads
  files) and `--local-infile=0` keeps a dump from reading files.
* **The archive is rewritten, not passed on:** files, folders and links only, no owners or setuid.
  `.ssh`, other hidden entries at the top of the home, mail, certificates, logs and old backups stay out.
* **Cleaning dumps is for convenience, not security.** `DEFINER`, `USE`, `CREATE DATABASE` and
  server settings are dropped so that honest dumps load. The MySQL user's rights stop the others.
* **New names and one new user.** Databases become `t<uid>_…` and share one new user, whose password
  is shown once. It's kept sealed until the load succeeds, so a failed load can be tried again.

**Consequences.**
* Sites need their settings changed by hand: the old database names can't be kept.
* Mail, DNS, cron, PostgreSQL, certificates and passwords aren't imported; the page says so.
* The backup is read twice, and a load holds up other loads on that node, but not backups or moves.
* A dump that needs more rights than a customer has fails with MySQL's own message.
* An account can't move while an import is open.

## ADR-032 First real server: **one shared PHP folder instead of an image per tenant**

**Context.** The first run on a real EL10 server (AlmaLinux 10.3, SELinux enforcing) showed what dry
runs can't. The largest problem was the PHP container's files. Each tenant's rootless Podman has its
own image store, and `UserNS=keep-id` makes it change the owner of every file, so each tenant would
get a 300 MB copy that counts towards their quota. A shared extra store didn't help: its files belong
to root, so the copy failed, and any use of the store by root made it unreadable for tenants.

**Decision.**
* **`Rootfs=` with one folder per PHP version** (`/var/lib/ultrapanel/php/<version>`), owned by root and
  read-only in every container. A tenant's store takes about 150 KB, and the kernel keeps PHP's
  code in memory once. `deploy/el10` still builds it with a Containerfile and then exports it.
* **SELinux stays on.** Tenants' folders are labelled `container_file_t`. A small module
  (`ultrapanel.cil`) lets containers use MySQL's socket and nothing else. The socket folder is made by
  `systemd-tmpfiles`, which sets the label.
* **`runuser … systemctl --user` instead of `systemctl --user -M`.** `-M` passes the caller's output
  pipes over the system bus, and SELinux refuses that for a service like the agent.
* **`useradd -K UID_MAX -K GID_MAX`.** Tenant ids are above the system's maximum. Without this they
  get another group id and no subordinate ids, which rootless Podman needs.

**Also found and fixed.**
* If PHP's first start failed, the agent forgot that it was there, so suspending or removing the
  site left PHP running.
* A customer's service manager didn't come back when the server restarted during a suspension.
* OpenLiteSpeed couldn't enter tenants' homes (now 0710, group `nobody`) or write to PHP's socket
  (the unit opens it after each start; the folder around it keeps others out).
* Sites were served over IPv4 only. The suspended page was only shown for `/`, with status 200.
* The "Site ready" page came back after the customer had deleted it. It now goes only into an empty folder.
* OpenLiteSpeed's WebAdmin and sample site listened on every address, and customers' PHP could reach
  them past the firewall. Setup turns WebAdmin off and keeps the sample site on loopback.

**Consequences.**
* `ULTRAPANEL_LSPHP_IMAGE` is gone; `ULTRAPANEL_LSPHP_ROOT` replaces it (`ULTRAPANEL_PHP_ROOT` since ADR-033).
* PHP can't be updated in place: containers use the folder while they run. Build it again, then
  restart the server (or every tenant's PHP).
* LiteSpeed's PHP for EL10 needs libraries from Remi's repository, inside the container's folder only.

## ADR-033 New web stack: **Nginx in front, Apache or Nginx behind, Varnish between, PHP-FPM and Redis per tenant** — Accepted

Supersedes ADR-008, ADR-029 and the engine part of ADR-030. Amends ADR-001 (Apache, Nginx and Redis
are used again) and ADR-032 (PHP-FPM instead of lsphp, a new SELinux module). Docker, OpenResty, FTP,
MySQL flavor switching, customer PostgreSQL and MongoDB stay out. Valkey for Rspamd (ADR-012) is unchanged.

**Context.** OpenLiteSpeed's free edition reads neither Nginx nor full Apache configuration, its
restarts are its only way to load a change, and its cache can't be cleared by Drupal's cache tags.
Customers ask for Nginx rules, for a cache their CMS can clear, and for Redis.

**Decision.**

```
visitor ─ :80/:443 ─► edge Nginx ─┬─────────────────────────────► origin Nginx  127.0.0.1:8081 ─┐
          TLS, HTTP→HTTPS, ACME,  │                               origin Apache 127.0.0.1:8082 ─┼─► PHP-FPM socket
          suspended page          └─► Varnish 127.0.0.1:6081 ──► the account's origin ──────────┘   of the tenant
                                      (accounts and sites with the cache on)
```

* **One edge.** The server's Nginx is the only program on 80 and 443. It ends TLS and sets every header the
  inner servers trust (visitor's address, scheme, account, host, origin); what a visitor sends under those
  names is dropped. Origin Nginx is the same process on another port, not a second service.
* **Origin per account:** Apache (the default, and the one with the firewall) or Nginx (with rules per
  site). A switch writes the new origin, tests and loads it, moves the edge over, and removes the old one last.
* **Nginx rules are parsed, not filtered.** `internal/webstack/nginxval` reads a site's rules into a tree,
  allows a short list of directives with typed arguments, and writes the configuration again from the tree.
  The customer's text itself never reaches a file. The panel checks for quick answers, the agent checks again, and
  `nginx -t` has the last word. Everything not on the list is refused: files, upstreams, logs, variables, `if`, Lua.
  The agent adds PHP's block, the guards for hidden files and the security headers itself.
* **`.htaccess` isn't read** (`AllowOverride None`), on either origin. It is code from the customer's folder that runs in
  a server shared by all, and it costs file lookups on every request. `FallbackResource` gives
  WordPress and Drupal their clean addresses.
* **One VCL, and one generated file with the accounts** (`default.vcl`, `tenants.vcl`). Settings are typed (preset, time,
  folders, cookie names); there is no VCL from customers and inline C is off. The cache key includes the account.
  A change is compiled first (`varnishd -C`), then loaded under a name made from its content, then used. The
  two before it stay loaded for a quick way back. Varnish is never restarted for it.
* **Clearing** needs the account's token, 32 random bytes made by the panel. It is stored sealed, added
  to the change on its way to the node and never written to the outbox, the log or a page. A clear always
  carries the account's id into the ban, so a token can only ever clear its own account. The panel asks
  the agent (`PurgeVarnishCache`), which asks Varnish. PHP can do it too: containers reach
  a second Varnish listener (127.0.0.1:6083), which takes `PURGE` and `BAN` and nothing else.
* **Varnish away?** Edge Nginx goes to the origin by itself while Varnish doesn't answer. If it can't be set up at all, the
  account is served without it, and the panel says so.
* **PHP-FPM and Redis are the tenant's own**, as rootless Podman Quadlets in a root-owned folder (ADR-007). Read-only
  root, no capabilities, no new privileges, limits for memory, processes and time, and a health check that restarts them. Redis has no network and
  no password: only a unix socket that the tenant's PHP sees. Commands that change its settings or write files are removed.
* **SELinux keeps tenants apart a second time.** Every tenant has its own pair of MCS categories, computed from the uid
  so that no two can share one, on the containers, the home and the sockets. One tenant's process that reached another's file by mistake in modes would still be refused.
  `ultrapanel_web.te` adds what the servers need, and no boolean such as `httpd_can_network_connect` is turned on.
* **The group `up-web`** (Nginx's and Apache's users) may pass through homes (0710). Tenants aren't in it.
* **Every change can be undone.** The agent writes each file through a journal, tests, loads, and puts everything back when a step fails.
  Phases go in an order that keeps sites served: containers, origins, Varnish, edge, then what is no longer
  needed. At its start and every hour it goes through all tenants one by one, so one tenant's
  broken settings hold up nobody else. If it finds a site it has no record of, it changes nothing and says so.

**Different from the brief, on purpose.**
* `Rootfs=` with one read-only folder per version instead of `Image=`: an image would be copied into each tenant's
  quota (ADR-032). Images are still built from pinned digests, then exported.
* `runuser … systemctl --user` instead of `systemctl --user --machine=`: SELinux refuses the latter for a service (ADR-032).
* Homes are `0710 <tenant>:up-web` instead of `0750 <tenant>:<tenant>` with ACLs: one group, nothing to keep in step.
* Unit names carry the PHP version (`up-php-fpm-84`), because an account can use several.
* HSTS, HTTP→HTTPS, suspended pages and ACME challenges stay at the edge, so they never depend on an origin.

**Consequences.**
* Sites that relied on `.htaccess` need Nginx rules, or settings in their application. Say so before migrating customers.
* The firewall works with an Apache origin only. EL10's ModSecurity is built without JSON support, so request bodies in
  JSON aren't checked.
* Sites that limit visitors by address are never cached: the cache would show their pages to everyone.
* `return 444` in a customer's rules shows as 502, as the edge sits in between.
* Redis holds a cache only: it writes nothing to disk and starts empty.
* The bundled Redis is 7.4 (RSALv2/SSPLv1). That licence limits offering Redis itself as a service to others. Whoever sells
  hosting should have that checked, or build the image from Valkey: `REDIS_IMAGE=docker.io/valkey/valkey@sha256:… ./setup.sh`.
* Tenants' PHP can reach the internet and Varnish's clearing port, and no other port of the server's loopback.
* Changes to sites on a node go one at a time. A tenant whose containers stop slowly, because it has used up its CPU limit say, holds up the
  next change by up to two minutes. Its own site and others stay up meanwhile, except while its PHP restarts.
* One account per comparison in `tenants.vcl`: fine for hundreds of accounts on a server, to be split beyond that.
* Going back to OpenLiteSpeed is possible while its files are there: see [the runbooks](04-runbooks.md#go-back-to-openlitespeed).
