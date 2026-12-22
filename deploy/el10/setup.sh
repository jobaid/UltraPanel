#!/bin/bash
# Sets up one EMPTY AlmaLinux/Rocky Linux 10 server as an UltraPanel test machine: control
# panel, web node and database node together. Safe to run again after a failure.
#
#   ./setup.sh                        tenants' files in a disk image (default 10G)
#   TENANT_DEV=/dev/disk/by-id/... ./setup.sh   tenants' files on an empty disk (names like
#                                     /dev/sdb can change when the server restarts)
#
# Next to this file: panel-api, panel-agent, Containerfile, ultrapanel.cil and the two .service files.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
PHP_VERSIONS=${PHP_VERSIONS:-8.4}
TENANT_DEV=${TENANT_DEV:-}
TENANT_IMAGE_SIZE=${TENANT_IMAGE_SIZE:-10G}
PHP_ROOT=/var/lib/ultrapanel/php         # one folder for each PHP version
say() { printf '\n== %s\n' "$*"; }
die() { echo "setup: $*" >&2; exit 1; }

say "Checks"
[ "$(id -u)" = 0 ] || die "run this as root"
. /etc/os-release
[[ " $ID ${ID_LIKE:-} " == *" rhel "* && "$VERSION_ID" == 10* ]] || die "this needs EL10, not $PRETTY_NAME"
[ "$(uname -m)" = x86_64 ] || die "this needs x86_64"
for f in panel-api panel-agent Containerfile ultrapanel-api.service ultrapanel-agent.service; do [ -f "$f" ] || die "$f is missing"; done
if [ ! -e /etc/ultrapanel/.setup ]; then # not ours yet: refuse a server that is in use
  for u in httpd nginx mariadb mysqld postgresql lshttpd docker; do
    ! systemctl is-active --quiet "$u" || die "$u is running here; use an empty server"
  done
  [ ! -e /var/lib/mysql/ibdata1 ] || die "/var/lib/mysql holds databases; use an empty server"
fi
install -d -m 0755 /etc/ultrapanel /var/lib/ultrapanel
touch /etc/ultrapanel/.setup
echo "$PRETTY_NAME, $(nproc) CPUs, $(free -m | awk '/^Mem/{print $2}') MB memory, SELinux $(getenforce)"

say "Packages"
dnf -y install dnf-plugins-core epel-release wget xfsprogs podman policycoreutils-python-utils \
  systemd-container util-linux tar rsync firewalld acl
rpm -q percona-release >/dev/null || dnf -y install https://repo.percona.com/yum/percona-release-latest.noarch.rpm
percona-release setup -y ppg19
percona-release enable ps-84-lts release
if [ ! -e /etc/yum.repos.d/litespeed.repo ]; then
  wget -qO /root/litespeed-repo.sh https://repo.litespeed.sh
  bash /root/litespeed-repo.sh
fi
PERCONA_TELEMETRY_DISABLE=1 dnf -y install percona-server-server percona-server-client \
  percona-postgresql19-server percona-postgresql19-contrib openlitespeed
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
cp /etc/yum.repos.d/litespeed.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-litespeed .
install -d -m 0755 "$PHP_ROOT"
for v in $PHP_VERSIONS; do
  [ ! -e "$PHP_ROOT/$v" ] || continue
  podman build --build-arg TAG="${v//./}" -t "localhost/ultrapanel/lsphp:$v" -f Containerfile .
  rm -rf "$PHP_ROOT/$v.new"; install -d -m 0755 "$PHP_ROOT/$v.new"
  c="$(podman create "localhost/ultrapanel/lsphp:$v" true)"
  podman export "$c" | tar -xp --numeric-owner -C "$PHP_ROOT/$v.new"
  podman rm "$c" >/dev/null
  rm -rf "$PHP_ROOT/$v.new"/run/* # Podman copies /run into memory, as the tenant: it must be readable
  mv "$PHP_ROOT/$v.new" "$PHP_ROOT/$v"
done

say "SELinux labels"
label() { semanage fcontext -a -t "$1" "$2" 2>/dev/null || semanage fcontext -m -t "$1" "$2"; }
label container_file_t '/srv/tenants(/.*)?'
label container_file_t '/run/ultrapanel/php(/.*)?'
label container_file_t '/etc/ultrapanel/relay(/.*)?'
label container_ro_file_t "$PHP_ROOT(/.*)?"
install -d -m 0755 /etc/ultrapanel/relay # so what the agent makes in it gets the label too
restorecon -R /srv/tenants /etc/ultrapanel "$PHP_ROOT"
semodule -i ultrapanel.cil

say "UltraPanel"
install -m 0755 panel-api panel-agent /usr/sbin/
install -m 0644 ultrapanel-api.service ultrapanel-agent.service /etc/systemd/system/
restorecon /usr/sbin/panel-api /usr/sbin/panel-agent /etc/systemd/system/ultrapanel-*.service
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
# Not used, and tenants' PHP could reach them: the web server's own admin page and sample site.
sed -i -e 's/^disableWebAdmin .*/disableWebAdmin 1/' -e 's/^\( *address  *\)\*:8088/\1127.0.0.1:8088/' /usr/local/lsws/conf/httpd_config.conf
grep -q '^disableWebAdmin 1' /usr/local/lsws/conf/httpd_config.conf || die "couldn't turn off OpenLiteSpeed's WebAdmin"
systemctl daemon-reload
systemctl enable --now lshttpd ultrapanel-api
systemctl restart lshttpd
systemctl restart ultrapanel-api # a new binary on a second run
systemctl enable ultrapanel-agent
if [ -e /etc/ultrapanel/agent/node.key ]; then systemctl restart ultrapanel-agent; fi

say "Firewall"
# ssh is allowed by default; if sshd listens elsewhere, stop before locking anyone out.
[ "$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u | tr '\n' ' ')" = "22 " ] || die "sshd isn't on port 22; open its port in firewalld, then run this again"
systemctl enable --now firewalld
firewall-cmd -q --permanent --add-service={ssh,http,https}
firewall-cmd -q --reload

say "Done"
for i in $(seq 20); do curl -fsS http://127.0.0.1:8080/readyz && break; sleep 1; done; echo
systemctl is-active mysqld postgresql-19 lshttpd ultrapanel-api
cat <<'NEXT'
Next:
  1. Make an administrator (the password is shown once):
       set -a; . /etc/ultrapanel/api.env; set +a
       runuser -u ultrapanel -- /usr/sbin/panel-api create-admin -username admin -email you@example.com
  2. In the panel, add a node with the address 127.0.0.1:7443 and the roles web and db.
  3. panel-agent enroll -insecure-http -master http://127.0.0.1:8080 -token <join token>
     systemctl start ultrapanel-agent
NEXT
