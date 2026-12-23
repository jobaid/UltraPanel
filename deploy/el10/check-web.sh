#!/bin/bash
# Checks the web stack of this server and changes nothing. Installed by setup.sh as
# /usr/sbin/ultrapanel-check-web. Ends with 1 if something is wrong.
bad=0
ok() { printf 'ok    %s\n' "$1"; }
no() { printf 'WRONG %s\n' "$1"; [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/      /'; bad=1; }
try() { local what=$1 out; shift; if out="$(timeout 20 "$@" 2>&1 </dev/null)"; then ok "$what"; else no "$what" "$(tail -n 8 <<<"$out")"; fi; }
# answers <what> <port> <code>: the health address
answers() {
  local code; code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$2/__ultrapanel_healthz")"
  if [ "$code" = 204 ]; then ok "$1 answers"; else no "$1 answers on 127.0.0.1:$2" "HTTP $code"; fi
}
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }

[ "$(getenforce)" = Enforcing ] && ok "SELinux is enforcing" || no "SELinux is enforcing" "$(getenforce)"
grep -qx ultrapanel_web <<<"$(semodule -l)" && ok "SELinux module ultrapanel_web" || no "SELinux module ultrapanel_web" "not loaded"
for u in nginx httpd varnish; do systemctl is-active -q $u && ok "$u runs" || no "$u runs" "$(systemctl status $u --no-pager -n 5 2>&1)"; done
try "Nginx configuration (nginx -t)" nginx -t -q
try "Apache configuration (httpd -t)" httpd -t
try "Varnish configuration" varnishd -C -f /etc/varnish/default.vcl
try "Varnish control (varnishadm ping)" varnishadm ping
answers "origin Nginx" 8081
answers "origin Apache" 8082
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:6081/__ultrapanel_healthz)"
[ "$code" != 000 ] && ok "Varnish answers" || no "Varnish answers on 127.0.0.1:6081"
curl -s -m 5 -o /dev/null http://127.0.0.1/ || [ $? = 52 ] && ok "edge Nginx answers on port 80" || no "edge Nginx answers on port 80"
open="$(ss -Hltn | awk '{print $4}' | grep -E ':(8080|8081|8082|6081|6082|6083)$' | grep -vE '^(127\.0\.0\.1|\[::1\]):' || true)"
[ -z "$open" ] && ok "inner ports are on loopback only" || no "inner ports are on loopback only" "$open"

# Tenants' containers: how Podman's own health check found them last, and whether their
# sockets answer. ("podman healthcheck run" would count here, and end a container.)
for d in /etc/containers/systemd/users/*/; do
  [ -d "$d" ] || continue
  uid="$(basename "$d")"
  user="$(id -un "$uid" 2>/dev/null)" || { no "account $uid" "no such user"; continue; }
  for q in "$d"up-*.container; do
    [ -e "$q" ] || continue
    c="$(sed -n 's/^ContainerName=//p' "$q")"
    state="$(cd / && runuser -u "$user" -- env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" podman inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$c" 2>&1 </dev/null)"
    case "$state" in "running healthy" | "running starting") ok "$c runs" ;; *) no "$c runs" "$state" ;; esac
    case "$c" in up-redis*) s=redis/redis.sock ;; *) s="php-fpm/$(sed -n 's/^up-php-fpm-\([0-9]*\)-.*/php\1/p' <<<"$c").sock" ;; esac
    rc=0; curl -s -m 5 -o /dev/null --unix-socket "/run/ultrapanel/tenants/$uid/$s" http://x/ || rc=$? # neither speaks HTTP: they hang up
    if [ $rc = 7 ] || [ $rc = 28 ]; then no "$c answers on its socket" "curl: $rc"; else ok "$c answers on its socket"; fi
  done
done
exit $bad
