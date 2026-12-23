#!/bin/bash
# Sets up one EMPTY AlmaLinux/Rocky Linux 10 server as an UltraPanel test machine: control
# panel, web node and database node together. Safe to run again after a failure, and on an
# UltraPanel server that still uses OpenLiteSpeed: it moves the sites to Nginx, Apache and
# Varnish, and keeps what is needed to go back (docs/04-runbooks.md).
#
#   ./setup.sh                        tenants' files in a disk image (default 10G)
#   TENANT_DEV=/dev/disk/by-id/... ./setup.sh   tenants' files on an empty disk (names like
#                                     /dev/sdb can change when the server restarts)
#
# Next to this file: panel-api, panel-agent, and the other files of deploy/el10.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
PHP_VERSIONS=${PHP_VERSIONS:-8.4}
TENANT_DEV=${TENANT_DEV:-}
TENANT_IMAGE_SIZE=${TENANT_IMAGE_SIZE:-10G}
PHP_ROOT=/var/lib/ultrapanel/php-fpm     # one folder for each PHP version
REDIS_ROOT=/var/lib/ultrapanel/redis     # one folder for each image, and "current"
# Redis 7.4.9. See Containerfile.redis for its licence, and for using Valkey instead.
REDIS_IMAGE=${REDIS_IMAGE:-docker.io/library/redis@sha256:6ab0b6e7381779332f97b8ca76193e45b0756f38d4c0dcda72dbb3c32061ab99}
OLD=/var/lib/ultrapanel/before-webstack  # what going back to OpenLiteSpeed needs
say() { printf '\n== %s\n' "$*"; }
die() { echo "setup: $*" >&2; exit 1; }

say "Checks"
[ "$(id -u)" = 0 ] || die "run this as root"
. /etc/os-release
[[ " $ID ${ID_LIKE:-} " == *" rhel "* && "$VERSION_ID" == 10* ]] || die "this needs EL10, not $PRETTY_NAME"
[ "$(uname -m)" = x86_64 ] || die "this needs x86_64"
[ "$(getenforce)" = Enforcing ] || die "SELinux must be enforcing: it keeps tenants apart. Set SELINUX=enforcing in /etc/selinux/config and restart"
[[ "$REDIS_IMAGE" == *@sha256:* ]] || die "REDIS_IMAGE must name an image by its digest (…@sha256:…)"
for f in panel-api panel-agent Containerfile Containerfile.redis nginx.conf httpd.conf varnish-override.conf check-web.sh \
  selinux/ultrapanel_web.te ultrapanel-api.service ultrapanel-agent.service; do [ -f "$f" ] || die "$f is missing"; done
if [ ! -e /etc/ultrapanel/.setup ]; then # not ours yet: refuse a server that is in use
  for u in httpd nginx varnish mariadb mysqld postgresql lshttpd docker; do
    ! systemctl is-active --quiet "$u" || die "$u is running here; use an empty server"
  done
  [ ! -e /var/lib/mysql/ibdata1 ] || die "/var/lib/mysql holds databases; use an empty server"
fi
install -d -m 0755 /etc/ultrapanel /var/lib/ultrapanel
touch /etc/ultrapanel/.setup
echo "$PRETTY_NAME, $(nproc) CPUs, $(free -m | awk '/^Mem/{print $2}') MB memory, SELinux $(getenforce)"

say "Packages"
dnf -y install dnf-plugins-core epel-release wget xfsprogs podman policycoreutils-python-utils \
  systemd-container util-linux tar rsync firewalld acl checkpolicy \
  nginx httpd mod_security mod_security_crs varnish logrotate curl
grep -q 'varnish-7\.' <<<"$(varnishd -V 2>&1)" || die "this needs Varnish 7"
rpm -q percona-release >/dev/null || dnf -y install https://repo.percona.com/yum/percona-release-latest.noarch.rpm
percona-release setup -y ppg19
percona-release enable ps-84-lts release
PERCONA_TELEMETRY_DISABLE=1 dnf -y install percona-server-server percona-server-client \
  percona-postgresql19-server percona-postgresql19-contrib
# It would send usage data to Percona.
! systemctl cat percona-telemetry-agent >/dev/null 2>&1 || systemctl disable --now percona-telemetry-agent

say "Tenant volume (XFS with project quotas)"
if ! mountpoint -q /srv/tenants; then
  if [ -n "$TENANT_DEV" ]; then
    [ -b "$TENANT_DEV" ] || die "$TENANT_DEV is not a disk"
    [ -z "$(wipefs -n "$TENANT_DEV")" ] && [ "$(lsblk -no NAME "$TENANT_DEV" | wc -l)" = 1 ] ||
      die "$TENANT_DEV isn't empty; nothing was changed on it"
    mkfs.xfs "$TENANT_DEV"
    src="UUID=$(blkid -s UUID -o value "$TENANT_DEV")" opts=prjquota,nodev,nosuid
  else
    src=/var/lib/ultrapanel/tenants.img opts=loop,prjquota,nodev,nosuid
    [ -e "$src" ] || { truncate -s "$TENANT_IMAGE_SIZE" "$src.new"; mkfs.xfs -q "$src.new"; mv "$src.new" "$src"; }
  fi
  install -d -m 0755 /srv/tenants
  grep -q ' /srv/tenants ' /etc/fstab || echo "$src /srv/tenants xfs $opts 0 0" >> /etc/fstab
  systemctl daemon-reload
  mount /srv/tenants
fi
[ "$(xfs_quota -x -c 'state -p' /srv/tenants | grep -c 'Enforcement: ON')" -ge 1 ] || die "project quotas are off on /srv/tenants"

say "Percona Server for MySQL"
if [ ! -d /var/lib/mysql/mysql ]; then
  [ -e /etc/my.cnf.before-ultrapanel ] || cp -a /etc/my.cnf /etc/my.cnf.before-ultrapanel 2>/dev/null || true
  # The socket gets a folder of its own, because that folder is mounted into PHP containers.
  cat > /etc/my.cnf <<'CNF'
[mysqld]
datadir=/var/lib/mysql
socket=/run/mysqld/mysqld.sock
pid-file=/var/lib/mysql/mysqld.pid
log-error=/var/log/mysqld.log
bind-address=127.0.0.1
mysqlx=OFF
log_bin_trust_function_creators=ON

[client]
socket=/run/mysqld/mysqld.sock
CNF
  install -o mysql -g mysql -m 0640 /dev/null /var/log/mysqld.log
  mysqld --initialize-insecure --user=mysql   # root without a password, for the next few lines only
  restorecon -R /var/lib/mysql /var/log/mysqld.log
fi
echo 'd /run/mysqld 0755 mysql mysql -' > /etc/tmpfiles.d/ultrapanel-mysql.conf
systemd-tmpfiles --create /etc/tmpfiles.d/ultrapanel-mysql.conf
systemctl enable --now mysqld
# Both accounts sign in only as the Linux user root over the socket: no password exists.
[ -n "$(mysql -u root -Ne "SELECT 1 FROM information_schema.plugins WHERE plugin_name = 'auth_socket'")" ] ||
  mysql -u root -e "INSTALL PLUGIN auth_socket SONAME 'auth_socket.so'"
mysql -u root <<'SQL'
ALTER USER root@localhost IDENTIFIED WITH auth_socket;
CREATE USER IF NOT EXISTS ultrapanel_agent@localhost IDENTIFIED WITH auth_socket AS 'root';
GRANT ALL ON *.* TO ultrapanel_agent@localhost WITH GRANT OPTION;
SQL

say "PostgreSQL 19"
[ -e /var/lib/pgsql/19/data/PG_VERSION ] || /usr/pgsql-19/bin/postgresql-19-setup initdb
systemctl enable --now postgresql-19
id ultrapanel >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ultrapanel-api --shell /sbin/nologin ultrapanel
pg() { runuser -u postgres -- /usr/pgsql-19/bin/psql -X -d postgres -tAc "$1"; }
# Signs in over the socket as the Linux user ultrapanel ("peer", the default for sockets).
[ -n "$(pg "SELECT 1 FROM pg_roles WHERE rolname = 'ultrapanel'")" ] || pg "CREATE ROLE ultrapanel LOGIN"
[ -n "$(pg "SELECT 1 FROM pg_database WHERE datname = 'ultrapanel'")" ] || pg "CREATE DATABASE ultrapanel OWNER ultrapanel"

say "PHP images: $PHP_VERSIONS"
# Each version becomes one folder, which every tenant's container uses read-only.
# To update PHP: remove the version's folder, run this again and restart the server.
# export_image <image> <folder>: an image's files, as a folder that isn't there until it is whole
export_image() {
  local c
  rm -rf "$2.new"; install -d -m 0755 "$2.new"
  c="$(podman create "$1" true)"
  podman export "$c" | tar -xp --numeric-owner -C "$2.new"
  podman rm "$c" >/dev/null
  rm -rf "$2.new"/run/* # Podman copies /run into memory, as the tenant: it must be readable
  mv "$2.new" "$2"
}
install -d -m 0755 "$PHP_ROOT" "$REDIS_ROOT"
for v in $PHP_VERSIONS; do
  [ ! -e "$PHP_ROOT/$v" ] || continue
  podman build --build-arg TAG="${v//./}" -t "localhost/ultrapanel/php-fpm:$v" -f Containerfile .
  export_image "localhost/ultrapanel/php-fpm:$v" "$PHP_ROOT/$v"
done

say "Redis image"
v="${REDIS_IMAGE##*:}"; v="${v:0:12}"
if [ ! -e "$REDIS_ROOT/$v" ]; then
  podman build --build-arg IMAGE="$REDIS_IMAGE" -t "localhost/ultrapanel/redis:$v" -f Containerfile.redis .
  export_image "localhost/ultrapanel/redis:$v" "$REDIS_ROOT/$v"
fi
ln -sfn "$v" "$REDIS_ROOT/current"

say "SELinux labels and rules"
label() { semanage fcontext -a -t "$1" "$2" 2>/dev/null || semanage fcontext -m -t "$1" "$2"; }
label container_file_t '/srv/tenants(/.*)?'
label container_file_t '/run/ultrapanel/tenants(/.*)?'
label container_file_t '/etc/ultrapanel/relay(/.*)?'
label container_ro_file_t '/etc/ultrapanel/tenants(/.*)?'
label container_ro_file_t "$PHP_ROOT(/.*)?"
label container_ro_file_t "$REDIS_ROOT(/.*)?"
label httpd_log_t '/var/log/ultrapanel/web(/.*)?'
# So what the agent makes in them gets the label too.
install -d -m 0755 /etc/ultrapanel/relay /etc/ultrapanel/tenants /var/log/ultrapanel
install -d -m 0750 /var/log/ultrapanel/web
restorecon -R /srv/tenants /etc/ultrapanel /var/log/ultrapanel "$PHP_ROOT" "$REDIS_ROOT"
m="$(mktemp -d)" # a module's file must be named like the module
checkmodule -M -m -o "$m/ultrapanel_web.mod" selinux/ultrapanel_web.te
semodule_package -o "$m/ultrapanel_web.pp" -m "$m/ultrapanel_web.mod"
semodule -i "$m/ultrapanel_web.pp"
rm -rf "$m"
port() { semanage port -a -t "$1" -p tcp "$2" 2>/dev/null || semanage port -m -t "$1" -p tcp "$2"; }
port ultrapanel_origin_port_t 8081 # the origin web servers: Nginx, Apache
port ultrapanel_origin_port_t 8082
port varnishd_port_t 6083          # where PHP clears the cache
[ "$(getenforce)" = Enforcing ] || die "SELinux isn't enforcing any more"

if systemctl is-enabled -q lshttpd 2>/dev/null && [ ! -e "$OLD/done" ]; then
  say "Keeping what going back to OpenLiteSpeed needs, in $OLD"
  install -d -m 0700 "$OLD"
  install -d /etc/containers/systemd/users
  cp -a /usr/sbin/panel-api /usr/sbin/panel-agent /etc/systemd/system/ultrapanel-agent.service "$OLD/"
  systemctl stop ultrapanel-agent ultrapanel-api # nothing changes between the copies; sites stay up
  # shellcheck disable=SC2046 # one word per file, and none on a server without tenants
  (cd / && tar -czf "$OLD/agent-state.tar.gz" var/lib/ultrapanel/agent etc/containers/systemd/users \
    $(ls etc/tmpfiles.d/ultrapanel-php-*.conf 2>/dev/null))
  (cd / && runuser -u postgres -- /usr/pgsql-19/bin/pg_dump -Fc ultrapanel) > "$OLD/ultrapanel.dump"
  touch "$OLD/done"
fi

say "UltraPanel"
# The agent stops first and starts last: an old one would drop settings it doesn't know.
! systemctl is-active -q ultrapanel-agent || systemctl stop ultrapanel-agent
install -m 0755 panel-api panel-agent /usr/sbin/
install -m 0755 check-web.sh /usr/sbin/ultrapanel-check-web
install -m 0644 ultrapanel-api.service ultrapanel-agent.service /etc/systemd/system/
restorecon /usr/sbin/panel-api /usr/sbin/panel-agent /usr/sbin/ultrapanel-check-web /etc/systemd/system/ultrapanel-*.service
# The panel listens on this server only; reach it through an SSH tunnel.
[ -e /etc/ultrapanel/api.env ] || cat > /etc/ultrapanel/api.env <<'ENV'
ULTRAPANEL_API_LISTEN=127.0.0.1:8080
ULTRAPANEL_PG_DSN='host=/run/postgresql user=ultrapanel dbname=ultrapanel'
ULTRAPANEL_AUTO_MIGRATE=true
ULTRAPANEL_CA_DIR=/var/lib/ultrapanel-api/ca
ULTRAPANEL_KEK_FILE=/var/lib/ultrapanel-api/kek
ULTRAPANEL_UI_URL=http://localhost:8080
ULTRAPANEL_COOKIE_SECURE=false
ENV
[ -e /etc/ultrapanel/agent.env ] || cat > /etc/ultrapanel/agent.env <<'ENV'
ULTRAPANEL_AGENT_LISTEN=127.0.0.1:7443
ULTRAPANEL_MYSQL_SOCKET=/run/mysqld/mysqld.sock
# Real certificates: uncomment to accept Let's Encrypt's subscriber agreement.
#ULTRAPANEL_ACME_ACCEPT_TOS=true
ENV
systemctl daemon-reload
systemctl enable ultrapanel-api ultrapanel-agent
systemctl restart ultrapanel-api # a new binary on a second run

say "Web servers and cache"
# Web servers get into tenants' home folders through this group. Tenants aren't in it.
getent group up-web >/dev/null || groupadd -r up-web
usermod -aG up-web nginx
usermod -aG up-web apache
own() { # own <new file> <installed file>: the package's own file is kept once
  [ -e "$2.before-ultrapanel" ] || cp -a "$2" "$2.before-ultrapanel"
  install -m 0644 "$1" "$2"; restorecon "$2"
}
own nginx.conf /etc/nginx/nginx.conf
own httpd.conf /etc/httpd/conf/httpd.conf
install -D -m 0644 varnish-override.conf /etc/systemd/system/varnish.service.d/ultrapanel.conf
[ -e /etc/ultrapanel/varnish.env ] || # an eighth of the memory, 64 MB to 2 GB
  awk '/^MemTotal/{m=int($2/1024/8); if(m<64)m=64; if(m>2048)m=2048; print "VARNISH_MEMORY=" m "m"}' /proc/meminfo > /etc/ultrapanel/varnish.env
[ -s /etc/varnish/secret ] || (umask 077; head -c 32 /dev/urandom | base64 > /etc/varnish/secret)
chown root:root /etc/varnish/secret; chmod 0600 /etc/varnish/secret
panel-agent init-web
restorecon -R /etc/nginx /etc/httpd /etc/varnish /etc/systemd/system/varnish.service.d /etc/ultrapanel /var/lib/ultrapanel/suspended
systemctl daemon-reload
nginx -t -q; httpd -t; varnishd -C -f /etc/varnish/default.vcl >/dev/null 2>&1 || varnishd -C -f /etc/varnish/default.vcl
systemctl enable nginx httpd varnish
systemctl restart varnish # nobody notices: Nginx goes past it meanwhile
systemctl reload-or-restart httpd
if [ -d /usr/local/lsws ]; then
  ! systemctl is-active -q lshttpd || echo "Sites are moving from OpenLiteSpeed: they are away until the agent has set them up below."
  systemctl disable --now lshttpd # its files stay, for going back
  # Its processes may outlive the service to finish open connections, and hold the ports.
  for i in 1 2 3 4 5 6; do
    [ -n "$(ss -Hltn '( sport = :80 or sport = :443 )')" ] || break
    if [ $i -lt 5 ]; then sleep 0.5; else pkill -KILL -x litespeed || true; sleep 0.2; fi
  done
fi
systemctl reload-or-restart nginx
if [ -e /etc/ultrapanel/agent/node.key ]; then
  systemctl restart ultrapanel-agent
  echo "The agent is setting up the sites..." # all it knows, as soon as it starts
  pid="$(systemctl show -P MainPID ultrapanel-agent)"
  for i in $(seq 300); do
    ! journalctl _PID="$pid" -o cat --no-pager | grep '"msg":"[^"]*web stack' || break
    sleep 1
  done
fi
! grep -qx ultrapanel <<<"$(semodule -l)" || semodule -r ultrapanel # the old rules, now in ultrapanel_web

say "Firewall"
# ssh is allowed by default; if sshd listens elsewhere, stop before locking anyone out.
[ "$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u | tr '\n' ' ')" = "22 " ] || die "sshd isn't on port 22; open its port in firewalld, then run this again"
systemctl enable --now firewalld
firewall-cmd -q --permanent --add-service={ssh,http,https}
firewall-cmd -q --reload

say "Done"
for i in $(seq 20); do curl -fsS http://127.0.0.1:8080/readyz && break; sleep 1; done; echo
systemctl is-active mysqld postgresql-19 nginx httpd varnish ultrapanel-api
ultrapanel-check-web || echo "Something is wrong with the web servers: see above, and docs/04-runbooks.md."
cat <<'NEXT'
Next:
  1. Make an administrator (the password is shown once):
       set -a; . /etc/ultrapanel/api.env; set +a
       runuser -u ultrapanel -- /usr/sbin/panel-api create-admin -username admin -email you@example.com
  2. In the panel, add a node with the address 127.0.0.1:7443 and the roles web and db.
  3. panel-agent enroll -insecure-http -master http://127.0.0.1:8080 -token <join token>
     systemctl start ultrapanel-agent
NEXT
