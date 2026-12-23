# OpenPanel — Reverse-Engineering Report (clean-room)

**Subject:** https://github.com/stefanpejcic/openpanel — commit `b4dba33` (2026-12-20)
**Purpose:** Learn the architecture, feature surface and security model of a modern
container-isolated hosting panel so that **UltraPanel** can be designed independently.

---

## 0. Legal boundary — read this first

OpenPanel is **not open source in the OSI sense**:

| Component | License |
| --- | --- |
| `openpanel/` (user panel) and `openadmin/` | Custom **EULA**: personal, educational, evaluation and internal use. **Commercial hosting, resale, or a hosting business built on it or on a fork needs a paid Enterprise license.** |
| `opencli/`, `configuration/` | **CC BY-NC 4.0** (non-commercial only) |
| Name and logo | Trademarks of OpenPanel, LLC |

UltraPanel is meant to be a commercial hosting product, so we follow a **clean-room rule**:

1. This report describes **ideas, architecture, behavior and feature lists**. Those are not
   copyrightable. It contains **no OpenPanel source code, templates, CSS, strings,
   SQL or config files**.
2. Nobody copies or ports OpenPanel files into this repository, even with changes.
3. UltraPanel's code is written from our own specs (`docs/02`, `docs/03`, `api/`, `migrations/`).
4. We never use the OpenPanel name or logo, and never claim compatibility in marketing.
5. Account *importers* (for example "import from OpenPanel") may read OpenPanel's on-disk
   formats. That is interoperability, which is allowed, but the importer has to be written
   from observed formats, not copied code.

---

## 1. Repository map

| Path | What it is |
| --- | --- |
| `openpanel/` | The **user panel** (port 2083): a single Go binary (`cmd/openpanel`), about 100 feature modules, server-rendered HTML templates, static assets (Tailwind build) |
| `openpanel/internal/core/*` | Shared runtime libraries (about 40 packages) |
| `openpanel/internal/modules/*` | One package per feature (domains, mysql, backups, wordpress, waf, emails, …) |
| `openpanel/THREAT-MODEL.md` | Explicit principals, assets, attacker goals (W1–W7), surfaces (S1–S8) and invariants. **The most valuable artifact for us.** |
| `caddy/` | Custom Caddy build (the shared reverse proxy plus automatic TLS) |
| `UPDATES/<version>/UPDATE.sh` | One imperative migration shell script per release |
| `website/docs/` | Product docs (admin and user). The best source for behavior and feature semantics |
| `PODMAN_INSTALL.sh` | Host bootstrap |
| *(not in repo)* `openadmin`, `opencli` | Admin panel and root CLI live in other repos. The user panel treats them as trusted callees |

## 2. Runtime architecture (as observed)

```
                         Internet
                            │
                  ┌─────────▼─────────┐  shared, root podman
                  │  Caddy (custom)   │  TLS/ACME, per-domain WAF, bot control
                  └───┬─────────┬─────┘
          :2083 panel │         │ :80/:443 customer sites
     ┌────────────────▼──┐   ┌──▼───────────────────────────────────┐
     │ openpanel (Go)    │   │ Per-account context (rootless podman)│
     │ runs as root in a │   │  ├─ web: apache|nginx|ols|openresty  │
     │ container with    │   │  ├─ varnish (optional)               │
     │ /hostfs mounted   │   │  ├─ php-fpm per version              │
     │                   │   │  ├─ mysql|mariadb|percona            │
     │ MySQL (panel DB)  │   │  ├─ postgres, mongodb, redis …       │
     │ Redis (sessions)  │   │  └─ private network, volume, limits  │
     └───────┬───────────┘   └──────────────────────────────────────┘
             │ argv only
     ┌───────▼────────┐   shared root-podman services:
     │ opencli (root) │   mailserver, roundcube, clamav, bind9, phpmyadmin
     └────────────────┘
```

Key facts:

* **Each hosting account is a Linux user with its own rootless Podman.** Each service
  (web, php, db) is a separate container described by a per-account **compose file** in the
  account's home. Limits are set per account: CPU, RAM, disk, inodes and port speed.
* The panel process is **root inside a container** with the host filesystem at `/hostfs`.
  Root plus account-controlled files is a big risk, which is why `tenantfs`, `paths` and
  `usersocket` exist (see §5).
* **Panel metadata DB is MySQL.** Tables seen in queries: `users`, `plans`, `domains`,
  `sites`, `mcp_tokens`, `user_passkeys`, plus login-token tables. **Sessions live in Redis.**
* **Configuration is flat `key=value` files** under `/etc/openpanel/...`, with a separate
  secret key file. One secret key derives the session, JWT and CSRF keys.
* **Very light footprint**: about 20 MB RSS for the user panel and about 33 MB for admin.
  Go is used for everything except the admin.

## 3. Request pipeline (user panel)

1. `net/http` `ServeMux` with Go 1.22+ method patterns (`"GET /healthz"`).
2. Static files are served before the session and CSRF middleware, so they stay cacheable
   and get no cookie.
3. **CSRF** (gorilla/csrf) on every cookie-authenticated state change. Routes that only
   accept a bearer token are exempt.
4. **Auth guards:** `RequireLogin` (session) and `RequireAPIAny` (session, JWT or MCP token):
   * The session must exist in the store, stay under its max lifetime, optionally be bound
     to the client IP, and belong to an account that isn't suspended.
   * The JWT is HS256 with `exp` and **carries a fingerprint of the current password**, so
     changing the password revokes every token.
   * When 2FA is enforced, it gates every route except enrollment.
5. **Feature gate per route:** a route runs only if the account's *feature set* (from its
   plan) includes the route's feature. MCP tokens are narrowed further by scope and mode
   (read-only, modify without delete, full). Tokens can never mint tokens.
6. **Modules self-register.** Each module package exposes `Register(mux, app)` and
   `RegisterAPI(mux, app)`, and a central registry calls all of them. The admin can switch
   modules on and off (`enabled_modules`). `dashboard` and `websites` are always on.
7. **`App` dependency bag:** config, secret key, session store, cache, i18n, DB pool,
   enabled modules, license state. Every module receives it.

## 4. Product feature surface (to be matched or exceeded)

**Plans (packages):** name, description, disk GB, inodes, CPU cores, RAM GB, port speed
(Mbit/s), domains, websites, databases (limit per engine), email accounts, mailbox quota,
hourly email cap, FTP accounts, **feature set**. A value of `0` means unlimited.

**Feature sets:** named bundles of page/route features (for example *Varnish*, *Web
Terminal*, *Switch WebServer*, *Email filters*, *Track delivery*). The plan → feature set →
route-guard chain is a clean design that we adopt.

**Resellers:** a package limits max accounts, allowed user plans and max disk. The disk
limit is soft and recalculated by cron.

**User-side modules:** domains and SSL, DNS zone editor, redirects, HSTS, PHP version and
`php.ini` per domain, MySQL/PostgreSQL/MongoDB, WordPress manager plus about 25 app
installers, Git deploys and webhooks, cron, file manager with trash, backups and restore
wizard, WAF and bot control, IP blocker, malware scan, error logs and GoAccess, Varnish
cache, Node/Python/Ruby/Java/.NET apps, web terminal, email (filters, aliases, deliverability,
tracking, import), passkeys, 2FA, sessions, API and MCP tokens, AI assistant.

**Multi-server (Enterprise):** *federated, not centralized.* Every server stays a complete,
standalone install with its own users, domains, mail and DNS. One server is the "master"
UI and **proxies into each slave's admin panel**. Trust is set up by a **join code** that
carries the new server's certificate fingerprint, and **every request is signed**. The
master logs in on slaves as a passwordless `cluster_<admin>` identity. A slave that
doesn't answer within 10 s is dropped from aggregate views. Accounts can be moved between
servers, and settings can be synced.

**DNS cluster:** separate from multi-server. BIND9 master/slave with `allow-transfer`,
`also-notify` and `rndc` checks.

**Billing:** provisioning modules for WHMCS, FOSSBilling, Blesta, ClientExec and WISECP.

**Updates:** imperative `UPDATE.sh` per version. A server can only join a master on the
same or a newer version.

## 5. Security model — invariants worth stealing (as *ideas*)

OpenPanel's threat model lists 7 attacker goals:

| Id | Goal | Our equivalent control |
| --- | --- | --- |
| W1 | Cross-account access | Ownership predicate in **every** SQL query (`account_id = $caller`), node agent re-checks it |
| W2 | Escape to root through planted symlinks, `..`, fifos, hardlinks, git hooks | Agent opens files with `os.Root` / `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)`, refuses non-regular files, does tenant file I/O **as the tenant uid**, not root |
| W3 | Auth bypass (login, autologin, reset) | Passkeys first, single-use challenges in an UNLOGGED table, rate limit per real client IP |
| W4 | Token or feature scope bypass | Token → scopes ∩ plan features. Tokens cannot mint tokens |
| W5 | Injection into shared config (proxy, mail) | All shared config **generated from typed structs** by the agent, never string-spliced. Values validated against strict grammars |
| W6 | SSRF from panel (git remotes, URL fetch, backup hosts, IMAP import) | `safenet` dialer that checks **the IP actually dialed** (blocks loopback, RFC1918, link-local, metadata) and pins the DNS result |
| W7 | Stored XSS / CSRF | `html/template` auto-escape, CSP, CSRF on cookie auth, `SameSite=Strict` |

Concrete practices to adopt:

* User values reach shell scripts **only as positional argv**, never spliced into `sh -c`.
* Archive extraction keeps every member inside the destination and enforces a size cap.
* Heavy disk work (`du`, `find`, archive) runs at **low I/O and CPU priority**.
* Unix sockets inside tenant homes are dialed after an `O_NOFOLLOW` path walk.
* Each risky AI or MCP action needs user confirmation unless the user has always-allowed it.
* An isolation-critical package list is kept, with its own required test suite (release gate).

## 6. Weaknesses and design debts we will NOT repeat

| OpenPanel choice | Problem | UltraPanel choice |
| --- | --- | --- |
| Panel runs as **root in a container with `/hostfs`** | One bug in a file op becomes host root (W2 is the top risk) | Split **control plane** (no host access at all) from **node agent**. The agent drops to the tenant uid for tenant I/O |
| Federated multi-server, where the master proxies UIs | No single source of truth. Cross-server views are best-effort with 10 s timeouts. Moves are copy jobs | **Central control plane** (PG 19) with desired-state + generation fencing. Nodes are cattle |
| MySQL panel DB + **Redis** sessions | Two stateful daemons on every node, plus Redis licensing | **PG 19 on the master only**: UNLOGGED tables for sessions and challenges |
| Flat `key=value` config files read by many processes | No schema, no history, sync conflicts | Typed config in PG plus an audit log. Nodes get config through gRPC |
| Imperative `UPDATE.sh` per version | Hard to roll back. Drift between servers | Versioned SQL migrations + idempotent agent reconcilers + RPM packages |
| Per-account compose files in the user-writable home | The account can tamper with its own orchestration | Tenant units are **Quadlet files owned by root** outside the home. The tenant can only change allowed knobs through the API |
| Shared Caddy, 4 web server choices, 3 MySQL flavors, PG, Mongo | Huge test matrix | **One** edge (Nginx) with two origins, Apache or Nginx, generated from the same settings (ADR-033) and **one** DB engine (Percona 8.4 LTS) |
| Community capped at 3 users | n/a for us | Our own licensing |

## 7. What this means for UltraPanel

* **Adopt:** per-tenant isolation with rootless Podman and cgroup limits, plan → feature set
  → route guard, token scope model, the threat-model doc format, `safenet`-style SSRF
  guard, argv-only exec, archive and symlink hardening, light Go binaries.
* **Change:** a central control plane, PG 19 state machine, mTLS gRPC to agents,
  root-owned Quadlet units, typed config generation, migrations instead of update scripts.
* **Drop:** Docker, Apache, Nginx, OpenResty, FTP, MySQL flavor switching, customer
  PostgreSQL and MongoDB, Redis (see `docs/03-decisions.md`).
