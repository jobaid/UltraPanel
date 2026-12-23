# Runbooks: web nodes

For the web stack of ADR-033. Commands run as root on the web node unless it says otherwise.
Start with this when anything is wrong; it changes nothing:

```sh
ultrapanel-check-web
```

## Where things are

| What | Where |
| --- | --- |
| Edge Nginx | ports 80 and 443, the only public ones |
| Origin Nginx, origin Apache | `127.0.0.1:8081`, `127.0.0.1:8082` |
| Varnish | `127.0.0.1:6081` (sites), `127.0.0.1:6082` (control, needs `/etc/varnish/secret`), `127.0.0.1:6083` (clearing only, for PHP) |
| Nginx: shared files, edge vhosts, origin vhosts | `/etc/nginx/ultrapanel/*.conf`, `edge/<domain>.conf`, `origin/<domain>.conf` |
| Apache: shared files, vhosts | `/etc/httpd/ultrapanel/*.conf`, `sites/<domain>.conf` |
| Varnish: rules, accounts, memory | `/etc/varnish/default.vcl`, `/etc/varnish/tenants.vcl` (holds tokens, 0640), `/etc/ultrapanel/varnish.env` |
| Tenants' containers | `/etc/containers/systemd/users/<uid>/up-php-fpm-84.container`, `up-redis.container` |
| Their settings (hold the clearing token) | `/etc/ultrapanel/tenants/<uid>/` |
| Their sockets | `/run/ultrapanel/tenants/<uid>/php-fpm/php84.sock`, `…/redis/redis.sock` |
| PHP and Redis files | `/var/lib/ultrapanel/php-fpm/<version>`, `/var/lib/ultrapanel/redis/current` |
| Certificates | `/etc/ultrapanel/certs/<domain>/` |
| Logs | `/var/log/ultrapanel/web/` (per site), `/var/log/nginx/error.log`, `/var/log/httpd/error_log`, `journalctl -u ultrapanel-agent` |

`panel-agent` owns all of these except `varnish.env`. It overwrites edits by hand; change settings in the panel.

## Set up a new web node

1. Build the programs into `deploy/el10` and copy that folder to an empty EL10 server (see the [README](../README.md)).
2. Run `./setup.sh` as root. It builds the PHP and Redis images from pinned digests, exports them as folders, loads the
   SELinux module and starts Nginx, Apache and Varnish. SELinux has to be enforcing, and stays so.
   * `PHP_VERSIONS="8.3 8.4"` builds several PHP versions.
   * `REDIS_IMAGE=docker.io/valkey/valkey@sha256:…` builds Valkey instead of Redis 7.4 (see its licence in ADR-033).
3. Enroll the node as the script says at its end, then run `ultrapanel-check-web`.
4. Point a domain's A and AAAA records at the server, add the site, and check HTTPS once the certificate is there
   (`ULTRAPANEL_ACME_ACCEPT_TOS=true` in `/etc/ultrapanel/agent.env`; it means you accept Let's Encrypt's agreement):

```sh
curl -sI https://example.com/ | head -5
```

Varnish gets an eighth of the memory (64 MB to 2 GB). To change it, edit `/etc/ultrapanel/varnish.env` and run
`systemctl restart varnish`; sites go straight to their origin meanwhile.

**Newer PHP or Redis:** move the version's folder aside (`mv /var/lib/ultrapanel/php-fpm/8.4 /var/lib/ultrapanel/php-fpm/8.4.old`), run `setup.sh` again, then
restart the server or each tenant's containers. Running containers keep using the old folder until then. A Redis image with another
digest gets a folder of its own; `current` points to the newest.

## Move a node from OpenLiteSpeed

Before you start:

* Sites that use `.htaccess` lose those rules. Clean addresses for WordPress and Drupal work without them. List them:
  `find /srv/tenants -name .htaccess -not -path '*/node_modules/*'`.
* Take a snapshot of the server, or a backup, whatever you have.
* With several servers, move the **nodes first and the panel's server last**. An agent from before the move doesn't know
  the new settings.

Then:

1. Copy the new `deploy/el10` folder to the node and run `./setup.sh`. Everything is built and tested while OpenLiteSpeed
   serves the sites. It then keeps the old programs, the agent's state and (on the panel's server) a dump of the panel's database in
   `/var/lib/ultrapanel/before-webstack`.
2. The sites are away from the moment OpenLiteSpeed stops until the agent has set them up again, a few seconds per account.
   Files, databases and certificates aren't touched. All accounts start on Apache with the cache off, unless it was on.
3. `ultrapanel-check-web` runs at the end. Look at a few sites of customers too.
4. When you are sure you won't go back: `dnf remove openlitespeed`, then delete `/var/lib/ultrapanel/before-webstack` and
   `/var/lib/ultrapanel/php`.

### Go back to OpenLiteSpeed

Possible while `/usr/local/lsws`, `/var/lib/ultrapanel/php` and `/var/lib/ultrapanel/before-webstack` are there. It also takes the panel's
database back to the moment before the move: **accounts, sites and settings made since are lost**. Tenants' files and MySQL databases stay as they are.

```sh
OLD=/var/lib/ultrapanel/before-webstack
systemctl stop ultrapanel-agent ultrapanel-api
systemctl disable --now nginx httpd varnish
# Stop the new containers of every tenant and take their units away.
for d in /etc/containers/systemd/users/*/; do u=$(basename "$d"); rm -f "$d"up-*.container
  runuser -u "t$u" -- env XDG_RUNTIME_DIR=/run/user/$u sh -c 'cd /; systemctl --user stop "up-*.service"; systemctl --user daemon-reload'; done
# The old programs, state and rules.
install -m 0755 $OLD/panel-api $OLD/panel-agent /usr/sbin/
cp -a $OLD/ultrapanel-agent.service /etc/systemd/system/; systemctl daemon-reload
rm -f /etc/nginx/ultrapanel/{edge,origin}/*.conf /etc/httpd/ultrapanel/sites/*.conf
rm -rf /var/lib/ultrapanel/agent; rm -f /etc/tmpfiles.d/ultrapanel-tenant-*.conf; tar -xzf $OLD/agent-state.tar.gz -C /
semanage fcontext -a -t container_file_t '/run/ultrapanel/php(/.*)?'; restorecon -RF /srv/tenants /var/lib/ultrapanel/agent
# The old socket folders, homes back to OpenLiteSpeed's group, and the old PHP containers back on.
systemd-tmpfiles --create $(ls /etc/tmpfiles.d/ultrapanel-php-*.conf)
for h in /srv/tenants/[0-9]*/; do u=$(basename "$h"); chgrp nobody "$h"
  runuser -u "t$u" -- env XDG_RUNTIME_DIR=/run/user/$u sh -c 'cd /; systemctl --user daemon-reload; systemctl --user start "$@"' sh \
    $(cd /etc/containers/systemd/users/$u 2>/dev/null && ls lsphp*.container | sed 's/container$/service/'); done
# Only on the panel's server:
runuser -u postgres -- sh -c 'cd /; /usr/pgsql-19/bin/dropdb ultrapanel && /usr/pgsql-19/bin/createdb -O ultrapanel ultrapanel'
(cd /; runuser -u postgres -- /usr/pgsql-19/bin/pg_restore -d ultrapanel) < $OLD/ultrapanel.dump
systemctl enable --now lshttpd; systemctl start ultrapanel-api ultrapanel-agent
mv $OLD $OLD.$(date +%F-%H%M)   # so that the next move makes a fresh copy
```

## Clear the cache from an application

The panel clears by page, prefix, pattern, Drupal tag or everything (**Web server** page). Applications can do it themselves. PHP's
environment has these:

| Variable | Meaning |
| --- | --- |
| `ULTRAPANEL_PURGE_URL` | where to send it, `http://127.0.0.1:6081`. It works from PHP only, not from outside |
| `ULTRAPANEL_ACCOUNT` | goes into the header `X-UltraPanel-Account` |
| `ULTRAPANEL_PURGE_TOKEN` | goes into the header `X-UltraPanel-Purge`. It is a secret: don't print it or put it in a file that visitors can read |

| Request | Clears |
| --- | --- |
| `PURGE /path?query`, `Host: example.com` | one page |
| `BAN /` with `X-Ban-Url: ^/blog/`, `Host: example.com` | addresses that match |
| `BAN /` with `X-Ban-Tags: node:12 node_list` | pages with one of these tags |
| `BAN /` with neither | everything of the account |

```php
$ch = curl_init(getenv('ULTRAPANEL_PURGE_URL') . '/blog/first-post');
curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'PURGE', CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_HTTPHEADER => [
    'Host: example.com', 'X-UltraPanel-Account: ' . getenv('ULTRAPANEL_ACCOUNT'), 'X-UltraPanel-Purge: ' . getenv('ULTRAPANEL_PURGE_TOKEN')]]);
curl_exec($ch); // status 200: cleared. 403: wrong account or token. 400: the pattern or tags aren't accepted
```

**Drupal 11:** the modules *purge* and *varnish_purge* can send this: set the purger to the host and port above, the request method `BAN`,
the header `X-Ban-Tags` to the invalidation's tags, and the two headers above. Drupal must send its tags in `Cache-Tags` (*purge* does, with
its *tags header* submodule). Neither module has been tried with UltraPanel yet. **WordPress:** a plugin has to send the two headers; the usual Varnish plugins don't know them.

## WordPress and Drupal

The files are the same on both web servers: the site's folder, `index.php` for every address without a file, no PHP in upload folders.
Set these on the account's **Web server** page.

**WordPress**

* Cache: preset *WordPress*. Signed-in visitors, carts, `wp-admin`, `wp-json` and previews always go to WordPress. Clean addresses need nothing.
* Redis: turn it on, paste the lines the page shows for the site into `wp-config.php` above "That's all, stop editing", then install and enable
  the plugin *Redis Object Cache*.
* On Nginx, the site's rules page has an example that closes `xmlrpc.php`.

**Drupal 11**

* Document root: the project's `web` folder. Cache: preset *Drupal 11*. It keeps signed-in visitors' and admin pages out of the cache.
* Redis: turn it on, install and enable the module *redis*, then paste the lines the page shows into `sites/default/settings.php`.
* Leave `$settings['reverse_proxy']` off: PHP already sees the visitor's own address, and HTTPS.
* To clear pages when content changes, see the section above.

Programs can't be started from a site's PHP, so Composer, Drush and WP-CLI don't work inside it. Neither system has been installed on the test server yet;
the settings follow their documentation.

## When something is wrong

**The panel says "couldn't apply the last change yet".** The node keeps what worked before and tries again. Admins see the reason on the
account's **Web server** page; the agent's log has all of it: `journalctl -u ultrapanel-agent -g error -n 20`.

**Nginx.** `nginx -t` names the file and line. For a file in `/etc/nginx/ultrapanel/` that means a bug in UltraPanel or a missing certificate, as a tenant's
rules can't be loaded without passing this test. To serve the others at once: move that file away, `systemctl reload nginx`, then tell us what was in it.
The agent writes it again within the hour, or when it restarts.

**Apache.** `httpd -t`, then `/var/log/httpd/error_log`. `httpd -M` shows what is loaded: `security2_module` has to be there for the firewall.

**Varnish.** `varnishd -C -f /etc/varnish/default.vcl` compiles without loading. `varnishadm vcl.list` shows what is loaded; `up_…` names are the agent's.
To go one back: `varnishadm vcl.use up_<older>`; the agent goes to the newest at its next change. `curl -sI` on a site shows `X-Cache: HIT` or `MISS` for cached sites.
Is the site not cached at all? Its page may set a cookie or say `private`; `varnishlog -q 'ReqHeader:Host eq "example.com"'` shows why.

**PHP or Redis of one tenant** (`t100001` with uid 100001):

```sh
cd /; run() { runuser -u t100001 -- env XDG_RUNTIME_DIR=/run/user/100001 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/100001/bus "$@"; }
run systemctl --user status 'up-*'
run podman logs --tail 50 up-php-fpm-84-100001
/usr/libexec/podman/quadlet -dryrun -user   # what systemd makes of a unit file, or why it doesn't
run systemctl --user restart up-php-fpm-84.service
ls -laZ /run/ultrapanel/tenants/100001/php-fpm/
```

502 or 503 from one site only: its PHP isn't running or has used all its processes (`max_children` in the log). More processes are a
setting of the plan. Killed over and over: its memory limit is too small, see `journalctl -k -g oom`.

**The agent doesn't start: `unexpected end of JSON input`.** One of its state files is damaged, for example by a full disk or an older version
and a power cut. Sites stay up. Move the damaged files away and start it. The master doesn't notice by itself, so save the web server setting of every account of
this node once on its **Web server** page, which sends the account and its sites again. Until all are sent, cached sites of the others may answer 404,
and the agent's log says which site it has no record of:

```sh
cd /var/lib/ultrapanel/agent && find . -name '*.json' -size 0 -print -exec mv {} {}.damaged \;
systemctl restart ultrapanel-agent
```

**SELinux.** Never turn it off: it is one of the walls between tenants. Find what was refused:

```sh
ausearch -m AVC,USER_AVC -ts recent | tail -20
```

* `httpd_t` and `container_file_t`: a home without its label. Run `restorecon -RF /srv/tenants/<uid>` and restart the agent, which sets the tenant's own categories again.
* `httpd_t` or `varnishd_t` and a port: `semanage port -l -C` must list 8081 and 8082 as `ultrapanel_origin_port_t`, 6083 as `varnishd_port_t`. `setup.sh` sets them.
* `container_t` on both sides with different `c…` numbers: a container tried another tenant's file. That is the wall doing its job; find out why it tried.
* Module missing (`semodule -l | grep ultrapanel_web`): run `setup.sh` again.

**A site on Apache answers 403** since you turned the firewall on: its log under `/var/log/ultrapanel/web/` names the rule. Set the firewall to *Log only*, or
leave that rule out, on the Sites page.
