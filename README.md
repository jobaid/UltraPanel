# UltraPanel

A multi-server web hosting control plane for **EL10** (AlmaLinux 10 / Rocky Linux 10).
It has one central master and many isolated nodes, and runs on two database engines:

| Role | Engine | Used by |
| --- | --- | --- |
| Control plane | Percona Distribution for **PostgreSQL 19.0** | `cmd/panel-api` only |
| Customer workloads | Percona Server for **MySQL 8.4 LTS** + XtraBackup 8.4 | `cmd/panel-agent` only |

Not in the stack: Docker, Apache, Nginx, OpenResty, FTP, MariaDB or upstream MySQL
switching, customer PostgreSQL, MongoDB and Redis. See [ADR-001](docs/03-decisions.md).
The only exception: mail nodes run a socket-only **Valkey** (BSD-3) that holds Rspamd's spam
learning, greylisting and rate-limit state ([ADR-012](docs/03-decisions.md)).

## Documents

| Doc | What |
| --- | --- |
| [docs/00-project-overview.md](docs/00-project-overview.md) | **Start here.** The whole project in one file: architecture, plan, what each slice delivered, every package and its main functions, routes, settings, run and test |
| [docs/01-openpanel-reverse-engineering.md](docs/01-openpanel-reverse-engineering.md) | Clean-room study of OpenPanel: architecture, security model, what we adopt or change. **Read §0 (license boundary) first.** |
| [docs/02-master-blueprint.md](docs/02-master-blueprint.md) | Topology, binaries, desired-state engine, auth, isolation, backups, phases |
| [docs/03-decisions.md](docs/03-decisions.md) | ADRs: confirmed choices (cloud backups for admins and users, dedicated mail nodes, XFS project quotas, HTMX + Tailwind, FOSSBilling first) plus engineering defaults |
| [api/proto/ultrapanel/agent/v1/agent.proto](api/proto/ultrapanel/agent/v1/agent.proto) | mTLS gRPC contract between master and nodes |
| [internal/paneldb/migrations/0001_init.sql](internal/paneldb/migrations/0001_init.sql) | PG 19 control-plane schema |

## Layout

```
cmd/panel-api           master: HTTP UI/API, reconciler, outbox dispatcher, janitor
cmd/panel-agent         node: mTLS gRPC server, reconcilers, local Percona
internal/config         env configuration
internal/mtls           TLS 1.3 + SPIFFE-URI identity (spiffe://ultrapanel/...)
internal/paneldb        PG 19: pool, migrator, state machine + outbox, UNLOGGED ephemeral store
internal/datastore/percona_mysql   Percona 8.4 DB/user/grant management, XtraBackup argv
internal/storage/xfsquota          XFS project quota commands (argv only, validated)
internal/agent          NodeAgent gRPC service, authorization, tenant reconciler, dry-run runner
internal/pki            master's internal CA (node + control-plane certificates)
internal/enroll         node enrollment: POST /api/v1/enroll + the agent's client
internal/nodes          master ↔ node: mTLS connections, heartbeat, outbox dispatcher, cert sync
internal/webstack       Nginx, Apache, Varnish, PHP-FPM and Redis configuration (pure rendering); nginxval checks customers' Nginx rules
internal/cpbackup       reads cPanel account backups for the importer (untrusted input)
internal/acme           Let's Encrypt via lego (HTTP-01, webroot)
internal/secretbox      envelope encryption (AES-256-GCM) for secrets the panel must hold briefly
internal/auth           Argon2id password hashing, generated passwords
                        (passkeys: go-webauthn in internal/web/passkeys.go)
internal/web            admin UI: html/template + HTMX, sessions, CSRF, login rate limits
integrations/fossbilling           billing adapter (Phase 3)
gen/                    Go code generated from api/proto (committed; regenerate with make proto)
tools/protogen          proto → Go generator (no protoc or buf needed)
```

## Run locally (Windows dev)

```powershell
.\scripts\dev-up.ps1          # dev PostgreSQL (TLS, port 55432) + build + run panel-api
.\scripts\dev-up.ps1 -Stop    # stop the dev PostgreSQL
.\scripts\dev-up.ps1 -Reset   # wipe the dev database and start fresh
```

This uses your installed PostgreSQL's programs to start a **separate** cluster in
`%LOCALAPPDATA%\UltraPanel\dev-pg`. It doesn't touch the installed service.
The first run creates the administrator **`admin`** and prints its password **once**, so copy it.
Then open **http://localhost:8080/** and sign in. Use `localhost`, not `127.0.0.1`: passkeys
only work on a host name. To add one, open **Sign-in & security** within 15 minutes of
signing in.

Lost the admin password (or passkey)? Run `.\scripts\dev-up.ps1 -Reset`. That wipes the dev
database and creates a new admin. On a server, `panel-api create-admin` (without `-if-none`)
makes another administrator, who can then help the first one.
On PG < 18 the script adds a dev-only `uuidv7()` stand-in. Auth is `trust` on loopback: dev only.

### Run from VS Code

Open the `UltraPanel` folder in VS Code and install the **Go** extension when it asks
(`.vscode/extensions.json` recommends it).

* **Run the panel:** `Ctrl+Shift+B` (the default build task, **UltraPanel: run panel**). It does the
  same as `.\scripts\dev-up.ps1` in its own terminal; open http://localhost:8080/. Stop it with
  `Ctrl+C` in that terminal (or the trash-can icon).
* **Debug the panel:** Run and Debug (`Ctrl+Shift+D`) → **Debug panel-api** → `F5`. It first runs
  **UltraPanel: prepare database** (dev PostgreSQL + build), then starts panel-api under the
  debugger, so breakpoints work. Don't run it while the "run panel" task is running: both use port 8080.
* **Other tasks** (`Ctrl+Shift+P` → *Tasks: Run Task*): **run node agent (dry run)** asks for the
  join token (leave it empty once the node has enrolled), **stop database**, **reset database
  (deletes dev data)**, **unit tests**, and **FOSSBilling adapter check (PHP)**. **Debug panel-agent
  (dry run)** debugs an agent that has already enrolled.

The first run prints the `admin` password once in the task's terminal: copy it from there.

### Try a node (dry run, on Windows)

1. In the panel, open **Nodes** and add a node with **Agent address `127.0.0.1:7443`**
   (tick **db** too if you want to try databases).
   Copy the join token it shows.
2. In a second terminal:

   ```powershell
   .\scripts\dev-node.ps1 -Token <join token>
   ```

   The agent creates its own key, enrolls with the panel, and serves on 127.0.0.1:7443.
   Within seconds the node shows **ready**. Accounts you create on it go to **In sync**,
   and so do sites you add under **Sites** and databases and users under **Databases**.
   HTTPS stays **pending** in dry run.
3. Later, `.\scripts\dev-node.ps1` (no token) starts it again. `-Reset` forgets the enrollment.

On Windows the agent runs in **dry-run** mode: it logs the Linux commands it would run
(`useradd`, `systemctl set-property`, `xfs_quota`, ...) and changes nothing.

### On a real EL10 server

`deploy/el10/setup.sh` sets up one empty EL10 server (x86_64) as panel, web and database node. It
installs the packages, makes the XFS volume, the databases, the PHP folder, the SELinux rules, the
services and the firewall, and can be run again. It refuses a server that is already in use.

```sh
# on your computer
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o deploy/el10/ ./cmd/panel-api ./cmd/panel-agent
scp -r deploy/el10 root@server:ultrapanel
# on the server; without TENANT_DEV, customers' files go in a disk image
TENANT_DEV=/dev/disk/by-id/<empty disk> bash ultrapanel/setup.sh
```

It ends with the next steps: make an admin, add the node and enroll it. The panel listens on
`127.0.0.1:8080` only, so open it through `ssh -L 8080:127.0.0.1:8080 root@server`. What was tested is in
[Test on a real EL10 server](docs/00-project-overview.md#test-on-a-real-el10-server).

To add another node by hand:

```sh
panel-agent enroll -master https://panel.example.com -token opj1....
ULTRAPANEL_ACME_ACCEPT_TOS=true ULTRAPANEL_ACME_EMAIL=ops@example.com panel-agent serve   # normally a systemd service
```

Web nodes run Nginx on ports 80 and 443, with Nginx, Apache and Varnish on loopback behind it, and
each customer's PHP-FPM and Redis in rootless Podman containers (ADR-033). `deploy/el10/setup.sh` installs
and configures all of it on EL10, loads the SELinux rules, and also moves a node that still uses
OpenLiteSpeed. Start with the [runbooks](docs/04-runbooks.md). `ultrapanel-check-web` checks a node at any time.
`ULTRAPANEL_ACME_ACCEPT_TOS=true` means you accept Let's Encrypt's subscriber agreement.
Without it, sites keep a self-signed placeholder certificate.

Database nodes need Percona Server for MySQL 8.4 and an `auth_socket` account for the agent
(`ULTRAPANEL_MYSQL_USER`, default `ultrapanel_agent`) that may create schemas and users and grant
on them (for example `GRANT ALL ON *.* TO ultrapanel_agent@localhost WITH GRANT OPTION`).
Point `socket=` and `ULTRAPANEL_MYSQL_SOCKET` at a folder that holds only the socket, such as
`/run/mysqld/mysqld.sock`. On nodes that are also web nodes, that folder is mounted read-only
into every PHP container, so sites connect to `localhost` over the socket.

The master keeps a 32-byte key in `ULTRAPANEL_KEK_FILE` (default `/etc/ultrapanel/kek`, created on
first start, mode 0600). It encrypts database passwords while they wait to be delivered. Back it
up together with the CA, never inside the database.

Passkeys are bound to the host name of `ULTRAPANEL_UI_URL` (default `ULTRAPANEL_PUBLIC_URL`), the
address admins open, for example `https://panel.example.com`. It must be HTTPS (plain http only
on `localhost`) and a name, not an IP. **Changing that host name later makes every registered
passkey stop working** there. Admins then sign in with a password or another admin's help.

## Build and test

```sh
go build ./...
go vet ./...
go test ./...

# PG integration tests (needs a PostgreSQL with TLS; on PG < 18 the test adds a uuidv7() stand-in).
# They wipe that database. internal/nodes runs enrollment → mTLS agent → dispatch end to end.
ULTRAPANEL_TEST_PG_DSN='postgres://user@host:5432/db?sslmode=require' \
  go test -tags integration -p 1 ./internal/paneldb/ ./internal/web/ ./internal/nodes/

# Linux binaries
GOOS=linux GOARCH=amd64 go build -o bin/ ./cmd/...
```

`make proto` regenerates `gen/` from `api/proto` with the official protoc-gen-go and
protoc-gen-go-grpc plugins (pinned in `tools/protogen/go.mod`). No `protoc` or `buf` install is needed.

## Status

**Phase 1 (spine): done.**
**Phase 2, slice 1 (admin UI): done.** Password sign-in, dashboard, nodes (add + one-time
join token), plans, and accounts (create → setup queued for the node).
**Phase 2, slice 2 (node enrollment): done.** Internal CA, one-time join tokens that carry
the CA fingerprint, `panel-agent enroll`, the NodeAgent gRPC service over mTLS, heartbeat
(ready/offline), and the outbox dispatcher. A new account becomes a Linux tenant on its node:
user, home, cgroup limits and XFS quota.
**Phase 2, slice 3 (sites): done.** Sites page (add with www alias, PHP version or static,
document root, HSTS; remove). On the node: docroot created as the tenant, the web server's files
(OpenLiteSpeed at first, now the stack of ADR-033), a rootless PHP container per tenant and PHP version
(Podman Quadlet, removed when unused), and Let's Encrypt certificates
(HTTP-01) with a placeholder until issued, renewal 30 days before expiry, and status shown
in the panel.
**Phase 2, slice 4 (databases): done.** Databases page: add or delete databases
(`t<uid>_name`, utf8mb4) and users (`t<uid>_name@localhost`) with full access to chosen
databases of the same account. Passwords are generated, shown once, kept encrypted only
until the node has them, and can be replaced. Plan limits (databases, connections per user)
apply. On the node the agent converges schemas, users, limits and the complete grant set,
and never accepts a name or grant outside the tenant's own `t<uid>_` prefix.
**Phase 2, slice 5 (passkeys): done.** Sign in with a passkey (button, or picked from the
username field's suggestions) with no username to type. A **Sign-in & security** page adds up
to 10 passkeys, removes them, sets a new generated password, or turns password sign-in off.
Changes there need a sign-in from the last 15 minutes and sign out the admin's other
sessions. Passkey sign-in requires the device's PIN, fingerprint or face, so it counts as
multi-factor.
**Phase 2, slice 6 (customer panel): done.** Customers sign in on the same page (password,
or passkey once added) and land in `/my`: an overview of their plan, server, limits and usage,
and their own **Sites**, **Databases** and **Sign-in & security** pages. Every list and change
is limited to their own account; a forged account id or another account's resource id gets a
404. Pages follow the plan's feature set (no `databases` feature, no Databases page) and the
plan's PHP versions. A suspended account can look but not change sites or databases. Opening an
admin page as a customer (or `/my` as an admin) just goes back to your own home.
**Phase 3, slice 1 (account lifecycle): done.** Each account has a page with **suspend**
(with a reason the customer sees; sites show the suspended page, the Linux user can't log in),
**lift suspension**, **change plan**, **new password** (shown once, signs the customer out) and
**terminate** (type the username; sites, databases and users are removed on the node, files in
the home folder stay). Plans can be edited, and the new limits go to every account on the plan;
removing a PHP version that sites still use is refused. Feature sets can be created and edited.
An **Audit log** page lists every change with filters by who, action and target.
**Phase 3, slice 2 (API tokens and JSON API): done.** On **Sign-in & security**, admins and
customers (plan feature `api`) create **API tokens**: a name, which areas (sites, databases;
accounts and plans for admins), read-only / create-and-change / everything, and an expiry. The
token is shown once and stored only as a hash. Scripts call `/api/v1` with
`Authorization: Bearer <token>` for sites, databases, database users, and (admins) accounts and
plans. A customer token reaches only that customer's account, follows the plan's features, and
is read-only while the account is suspended. Revoking a token, or a password change, ends it at
once. API changes show up in the audit log as "api", with the token. See
[the API reference](docs/00-project-overview.md#json-api-apiv1-bearer-token).
**Phase 3, slice 3 (billing): done.** A **Billing** page connects a billing system: it
makes an integration with a key (shown once, rotatable, optionally limited to the billing
server's address). FOSSBilling uses the server manager in
[integrations/fossbilling](integrations/fossbilling/README.md): orders create accounts (with
the order's domain as the first site), and suspend, unsuspend, plan changes, new passwords,
cancellation and "log in to panel" links follow. Requests are signed and can't be replayed,
every call can be retried safely, and a billing system can only manage the accounts it created.
Account pages show which billing service an account belongs to; the audit log shows billing
changes as "billing".
**Phase 3, slice 4 (resellers): done.** On **Resellers**, admins make packages (how many
accounts, which plans, how much disk to hand out) and resellers on them. A reseller signs in to
their own panel (`/r`): they create, suspend, change, and terminate their own customers'
accounts within the package, manage those accounts' sites and databases, and can make API
tokens. They never see other accounts. An account the provider suspends is frozen for its
reseller until the provider lifts it. Turning a reseller off signs them out; their customers
keep working.
**Phase 4, slice 1 (DNS): done.** A **DNS** page (admins, resellers, and customers whose
plan has the `dns` feature) hosts a site's domain: the zone starts with the provider's name
servers (`ULTRAPANEL_NAMESERVERS`) and A/AAAA records for the account's server (set a node's
public addresses on **Nodes**), and takes A, AAAA, CNAME, MX, TXT, SRV, CAA and NS records.
Records are checked on the panel and again on the DNS node, which writes BIND zone files and a
catalog zone that secondary servers follow on their own. Removing a site or terminating an
account removes its zone. See [DNS node setup](docs/00-project-overview.md#dns-node-setup-bind-918-on-el10).

**Phase 4, slice 2 (mail domains): done.** A **Mail** page (admins, resellers, and customers
whose plan has the new `mail` feature) turns on mail for a site's domain on a mail node and
manages its mailboxes (password made and shown once, plan limits on count and size) and aliases
(forwarders and catch-all). The mail node's agent writes the Postfix tables and the Dovecot
users file from what the panel sent, so mail works while the panel is down, and makes each
domain's DKIM key there; only the public key comes back. When the domain's DNS is hosted here,
its MX, SPF, DMARC and DKIM records are added for you; otherwise the domain's page lists them.
See [Mail node setup](docs/00-project-overview.md#mail-node-setup-postfix-and-dovecot-on-el10).

**Phase 4, slice 3 (mail node services): done.** The mail node's agent sets up Valkey (Unix
socket only, ACL, password kept on the node) for Rspamd, has Rspamd DKIM-sign mail from signed-in
mailboxes with the node's keys, and caps how much each mailbox sends per hour (the plan's new
"Mail per mailbox per hour"). Suspending an account suspends its mail: mail keeps arriving, but
its mailboxes can't sign in to read or send. Rspamd's files are checked before they go live.

**Phase 4, slice 4 (website mail relay): done.** Websites' PHP `mail()` now goes through the
account's mail node. Each account with mail gets one relay login, which can send as any address
of its mail domains and counts against the plan's hourly cap. The web node receives the
password once, sealed, and mounts an msmtp file read-only into the tenant's PHP containers; the
PHP image needs `msmtp` and the `sendmail_path` shown in the overview's settings table.

**Phase 4, slice 5 (webmail): done.** Each mailbox has a **Webmail** button. The mail node
makes a one-time token, valid for a minute, and the browser takes it to the node's Roundcube,
where our plugin signs the mailbox in without its password (Roundcube uses a Dovecot master
login for the mailbox). Roundcube's own login form is turned off, and suspended accounts get no
tokens. The overview's "Mail node setup" section says how to install Roundcube.

**Phase 5, slice 1 (backup engine): done.** The admin **Backups** page adds S3-compatible and
SFTP destinations (credentials encrypted, never shown again), sets one nightly schedule with a
retention, and has **Back up now** and a list of recent runs. Each account becomes one encrypted
restic snapshot of its home folder and a dump of each database. The panel runs one backup at a
time per node, and credentials are on a node only while its backup runs (ADR-023). Web nodes
need `restic` and `rclone` installed.

**Phase 5, slice 2 (restore): done.** Each succeeded backup has **Restore…**: choose the files
and/or databases and type the account's username to confirm. The node fetches and checks
everything first (the snapshot is the account's, restic verifies the files, each dump is complete,
and the files fit the quota). Then it replaces the databases (saving each first and putting it
back if loading fails) and swaps the files in. Work inside the home folder runs as the tenant,
not root. The `.cache`, `.config` and `.local` folders stay as they are (ADR-024).

**Phase 5, slice 3 (Google Drive and OneDrive): done.** With an OAuth client set up
(`ULTRAPANEL_GDRIVE_CLIENT_ID` / `ULTRAPANEL_ONEDRIVE_CLIENT_ID` and their secrets), the Backups page
offers **Connect Google Drive** and **Connect OneDrive**. The admin signs in at the provider
(OAuth with PKCE), and the panel keeps the sign-in encrypted. The panel refreshes it before
backups, so nodes never hold it beyond a job. If the provider stops accepting it, the
destination shows **sign in again** and **Reconnect** fixes it without losing earlier backups
(ADR-025).

**Phase 5, slice 4 (customers' own backups): done.** Customers whose plan includes `backups`
get a **Backups** page. There they restore their account from any backup (theirs or the
provider's), and, if the plan allows (**Own backup destinations**, **Own backups kept up to**
on the plan form), connect their own Google Drive or OneDrive and set their own daily schedule
(ADR-026). That completes Phase 5.

**Phase 6, slice 1 (usage metering): done.** Every 15 minutes the panel asks each node what its
accounts use: disk and files (XFS quotas), CPU time and memory (systemd slices), and database
size. Customers see it on their overview and admins on the account page, against the plan's
limits (ADR-027).

**Phase 6, slice 2 (account moves): done.** On an account's page an admin picks another node
and clicks **Move account**. The files copy while the sites stay live. Then the sites pause
while what changed, the databases (with their users' passwords) and the certificates copy,
and DNS switches to the new node. The page shows how long the pause took (about 0.3 s in the
tests; the goal is under 60 s). The old node is cleaned up an hour later. Nodes enrolled before
this version must be enrolled again before they can take part (ADR-028). The exit
tests of Phases 3–6 on real servers are still open.

**Phase 6, slice 3 (Varnish per site): done.** On the **Sites** page a site's cache can be
turned on, off or cleared (also `POST /api/v1/sites/{id}/cache`). Customers need the plan
feature `varnish` to turn it on. A node without Varnish serves the site directly and the page
says so. (First built for OpenLiteSpeed, ADR-029; now part of the web stack below.)

**Phase 6, slice 4 (firewall per site): done.** On the **Sites** page each site's firewall can be
off, log only or blocking, with rules to leave out (also `POST /api/v1/sites/{id}/firewall`).
It uses Apache's ModSecurity module and the OWASP Core Rule Set, both from EL10's repositories, so it
needs an account on Apache. Where it can't work, the site is served unprotected and the page says so
(ADR-030, ADR-033). Customers need the plan feature `waf` to change it.

**Phase 6, slice 5 (importing cPanel backups): done.** Put a full cPanel backup in the node's import
folder and enter its name on a new account's page. The panel shows the sites and databases it
found, you pick, and it makes them and loads the files and data. Mail, DNS and cron jobs don't
come along, and sites need their new database name, user and password (ADR-031). See
[Importing a cPanel backup](docs/00-project-overview.md#importing-a-cpanel-backup). It hasn't been
tried with a real cPanel backup yet. This was the last planned slice.

**New web stack: done.** OpenLiteSpeed is replaced by Nginx in front and, per account, Apache or Nginx
behind it, with PHP-FPM (ADR-033). On the new **Web server** page of an account (admins, resellers and customers):
the web server, a Varnish cache with presets for WordPress and Drupal 11, clearing by page, prefix, pattern or Drupal tag, and
a Redis of its own. Sites on Nginx have a page for their own Nginx rules, checked before they are used.
`.htaccess` isn't read any more. Tested on one EL10 virtual machine, including the move from
OpenLiteSpeed and the way back: see
[what was tried](docs/00-project-overview.md#the-new-web-stack-on-the-same-server).

The Phase 2 exit test passed on a real EL10 server (ADR-032); those of the later phases are open. See
[docs/02-master-blueprint.md §9](docs/02-master-blueprint.md).
