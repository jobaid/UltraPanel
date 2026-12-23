package webstack

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"path"
	"strings"
	"text/template"
)

// Units of a tenant's containers.
const RedisUnit = "up-redis"

// PHPUnit is the systemd service base name for a PHP version ("up-php-fpm-84").
func PHPUnit(version string) string { return "up-php-fpm-" + PHPTag(version) }

func (p Paths) QuadletFile(uid uint32, unit string) string {
	return path.Join(p.QuadletDir, fmt.Sprint(uid), unit+".container")
}

// PHPConfFile is the PHP-FPM configuration of one tenant and PHP version.
func (p Paths) PHPConfFile(uid uint32, version string) string {
	return path.Join(p.TenantConf(uid), "php-fpm-"+PHPTag(version)+".conf")
}

// TmpfilesFile tells systemd-tmpfiles to make the tenant's socket folders, also after a restart.
func (p Paths) TmpfilesFile(uid uint32) string {
	return fmt.Sprintf("/etc/tmpfiles.d/ultrapanel-tenant-%d.conf", uid)
}

// ── SELinux categories

const (
	mcsCategories = 1024
	// MaxTenants is how many pairs of two different categories there are.
	MaxTenants = mcsCategories * (mcsCategories - 1) / 2 // 523,776
)

// MCSLevel is the tenant's own SELinux level, a pair of categories that no other tenant
// has: a container of one tenant can't touch another's files even if it got to see them.
// It is computed from the user id, so it never has to be stored and never changes.
func MCSLevel(uid uint32) (string, error) {
	if uid < MinUID || uid-MinUID >= MaxTenants {
		return "", invalid("unix_uid %d has no SELinux level", uid)
	}
	n := int(uid - MinUID)
	// Pairs in the order (0,1) (0,2) (1,2) (0,3) …: b*(b-1)/2 of them come before the first with b.
	b := int((1 + math.Sqrt(float64(1+8*n))) / 2)
	for b*(b-1)/2 > n { // the root may be rounded up or down
		b--
	}
	for b*(b+1)/2 <= n {
		b++
	}
	return fmt.Sprintf("s0:c%d,c%d", n-b*(b-1)/2, b), nil
}

// RenderTmpfiles makes the folders for the tenant's sockets. The web servers (group up-web)
// can pass into the one with PHP's socket; Redis's is for the tenant alone.
func (p Paths) RenderTmpfiles(uid uint32) ([]byte, error) {
	level, err := MCSLevel(uid)
	if err != nil {
		return nil, err
	}
	run := p.TenantRun(uid)
	return fmt.Appendf(nil, `%[1]sd %[2]s 0711 root root -
d %[2]s/php-fpm 0710 %[3]d up-web -
d %[2]s/redis 0700 %[3]d %[3]d -
t %[2]s/php-fpm - - - - security.selinux=system_u:object_r:container_file_t:%[4]s
t %[2]s/redis - - - - security.selinux=system_u:object_r:container_file_t:%[4]s
`, managed, run, uid, level), nil
}

// ── PHP-FPM

var phpConfTmpl = template.Must(template.New("php-fpm").Parse(`; Managed by panel-agent. Local edits are overwritten.
[global]
error_log = /proc/self/fd/2
daemonize = no

; No user or group: PHP-FPM already runs as the tenant and couldn't change to anyone else.
[www]
listen = /run/php-fpm/php{{.Tag}}.sock
; Open to all, because the folder around the socket isn't: only the tenant and the web
; servers (group up-web) can pass into it.
listen.mode = 0666
listen.backlog = 256

pm = ondemand
pm.max_children = {{.Children}}
pm.process_idle_timeout = 30s
pm.max_requests = 500
request_terminate_timeout = 300s
security.limit_extensions = .php

clear_env = yes
catch_workers_output = yes
decorate_workers_output = no
env[HOME] = {{.Home}}
env[TMPDIR] = {{.Home}}/.php/tmp
env[ULTRAPANEL_ACCOUNT] = {{.Account}}
{{- if .Token}}
; For the site's own cache plugin. It can only clear this account's pages.
env[ULTRAPANEL_PURGE_URL] = http://127.0.0.1:6081
env[ULTRAPANEL_PURGE_TOKEN] = {{.Token}}
{{- end}}

php_admin_value[open_basedir] = {{.Home}}/:/tmp/:/run/redis/{{if .MySQLDir}}:{{.MySQLDir}}/{{end}}
; In the home folder, so they count towards the tenant's disk space.
php_admin_value[session.save_path] = {{.Home}}/.php/sessions
php_admin_value[upload_tmp_dir] = {{.Home}}/.php/tmp
php_admin_value[sys_temp_dir] = {{.Home}}/.php/tmp
php_admin_value[memory_limit] = {{.MemoryMB}}M
php_admin_value[upload_max_filesize] = {{.UploadMB}}M
php_admin_value[post_max_size] = {{.PostMB}}M
php_value[max_execution_time] = 120
php_admin_value[sendmail_path] = "/usr/bin/msmtp -C /etc/ultrapanel/relay/msmtprc -t -i --read-envelope-from"
; Starting other programs. WordPress and Drupal don't need it; Composer, Drush, WP-CLI and
; ImageMagick's command line do, and don't work inside a site.
php_admin_value[disable_functions] = exec,shell_exec,system,passthru,popen,proc_open,proc_nice,pcntl_exec,pcntl_fork,pcntl_alarm,pcntl_signal,pcntl_waitpid,pcntl_wait,pcntl_setpriority,pcntl_unshare,dl
`))

// RenderPHPConf renders the PHP-FPM configuration for one tenant and PHP version.
func (p Paths) RenderPHPConf(a Account, version string) ([]byte, error) {
	a = a.withDefaults()
	if err := p.checkUnit(a, version); err != nil {
		return nil, err
	}
	memory := 256
	if a.MemoryMB > 0 {
		memory = max(64, min(memory, a.MemoryMB/2))
	}
	var b bytes.Buffer
	err := phpConfTmpl.Execute(&b, map[string]any{
		"Tag": PHPTag(version), "Children": a.PHPChildren, "Home": p.Home(a.UID), "Account": a.ID, "Token": a.Varnish.PurgeToken,
		"MySQLDir": p.MySQLSocketDir, "MemoryMB": memory, "UploadMB": a.UploadMB, "PostMB": a.UploadMB + 1,
	})
	return b.Bytes(), err
}

func (p Paths) checkUnit(a Account, version string) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if !ValidPHP(version) {
		return invalid("php_version %q", version)
	}
	dirs := []string{p.TenantRoot, p.TenantConfDir, p.TenantRunDir, p.RelayDir, strings.ReplaceAll(p.PHPRoot, "{version}", version)}
	if p.MySQLSocketDir != "" {
		dirs = append(dirs, p.MySQLSocketDir)
	}
	for _, d := range dirs {
		if !validHostPath(d) {
			return invalid("path %q in the agent's settings", d)
		}
	}
	return nil
}

var phpUnitTmpl = template.Must(template.New("php-unit").Parse(managed + `# Root's: the tenant can't change it. Configuration {{.Hash}}
[Unit]
Description=UltraPanel PHP {{.Version}} for account {{.Account}} (t{{.UID}})
# No limit: a few changed settings in a row must not leave it down. It retries ever slower.
StartLimitIntervalSec=0
{{- if .Redis}}
# Wanted, not required: a site without its cache is slow, a site without PHP is down.
Wants=` + RedisUnit + `.service
After=` + RedisUnit + `.service
{{- end}}

[Container]
# One read-only folder for every tenant. An image would be copied into each tenant's home:
# rootless Podman has to change its files' owner.
Rootfs={{.Root}}
ContainerName={{.Unit}}-{{.UID}}
Exec=php-fpm --nodaemonize --fpm-config /etc/ultrapanel/php-fpm.conf
UserNS=keep-id
# The internet, but not this server's own ports, except the one for clearing the cache.
Network=pasta:--no-map-gw,-T,6081:6083
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
SecurityLabelType=container_t
SecurityLabelLevel={{.Level}}
PidsLimit={{.Pids}}
Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777
Tmpfs=/run/php:rw,noexec,nosuid,nodev,size=1m,mode=1777
# Same path inside and outside, so the script names the web server sends are right.
# The folder above it is made in memory, as the root is read-only.
Tmpfs={{.TenantRoot}}:rw,noexec,nosuid,nodev,size=64k,mode=0755
Volume={{.Home}}:{{.Home}}:rw,nosuid,nodev
Volume={{.Conf}}:/etc/ultrapanel/php-fpm.conf:ro
Volume={{.RelayDir}}:/etc/ultrapanel/relay:ro
{{- if .MySQLDir}}
Volume={{.MySQLDir}}:{{.MySQLDir}}:ro
{{- end}}
Volume={{.Run}}/php-fpm:/run/php-fpm:rw,noexec,nosuid,nodev
{{- if .Redis}}
Volume={{.Run}}/redis:/run/redis:rw,noexec,nosuid,nodev
{{- end}}
HealthCmd=test -S /run/php-fpm/php{{.Tag}}.sock
HealthInterval=5m
HealthTimeout=10s
HealthRetries=2
HealthOnFailure=kill

[Service]
ExecStartPre=/usr/bin/rm -f {{.Run}}/php-fpm/php{{.Tag}}.sock
Restart=always
RestartSec=2
RestartSteps=6
RestartMaxDelaySec=60
TimeoutStartSec=120
TasksMax={{.Pids}}
{{- if .MemoryMB}}
MemoryHigh={{.HighMB}}M
MemoryMax={{.MemoryMB}}M
{{- end}}
{{- if .CPU}}
CPUQuota={{.CPU}}%
{{- end}}

[Install]
WantedBy=default.target
`))

func confHash(conf []byte) string { return fmt.Sprintf("%x", sha256.Sum256(conf))[:16] }

// RenderPHPUnit renders the rootless container unit for one tenant and PHP version. conf is
// its RenderPHPConf: the unit names its content, so a changed configuration changes the
// unit and the container is started again.
func (p Paths) RenderPHPUnit(a Account, version string, conf []byte) ([]byte, error) {
	a = a.withDefaults()
	if err := p.checkUnit(a, version); err != nil {
		return nil, err
	}
	level, err := MCSLevel(a.UID)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = phpUnitTmpl.Execute(&b, map[string]any{
		"Hash": confHash(conf), "Version": version, "Tag": PHPTag(version), "Account": a.ID, "UID": a.UID,
		"Unit": PHPUnit(version), "Root": strings.ReplaceAll(p.PHPRoot, "{version}", version), "Level": level,
		"TenantRoot": p.TenantRoot, "Home": p.Home(a.UID), "Conf": p.PHPConfFile(a.UID, version), "RelayDir": p.RelayTenantDir(a.UID),
		"MySQLDir": p.MySQLSocketDir, "Run": p.TenantRun(a.UID), "Redis": a.RedisMB > 0,
		"Pids":     2*a.PHPChildren + 32, // each PHP process may start msmtp to send a mail
		"MemoryMB": a.MemoryMB, "HighMB": a.MemoryMB * 9 / 10, "CPU": (a.CPUMillicores + 9) / 10,
	})
	return b.Bytes(), err
}

// ── Redis

// redisDisabled are commands no site needs and that could reach out of the cache: changing
// settings, loading code, writing files, copying from elsewhere, stopping the server.
var redisDisabled = []string{"CONFIG", "DEBUG", "MODULE", "SAVE", "BGSAVE", "BGREWRITEAOF", "SHUTDOWN", "SLAVEOF", "REPLICAOF", "ACL"}

// RedisConfFile is the configuration of one tenant's Redis.
func (p Paths) RedisConfFile(uid uint32) string { return path.Join(p.TenantConf(uid), "redis.conf") }

// RenderRedisConf renders the account's Redis configuration. It is a file and not a list of
// arguments because Quadlet drops everything after an empty one (save "").
func (p Paths) RenderRedisConf(a Account) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if a.RedisMB == 0 {
		return nil, invalid("redis is off")
	}
	b := fmt.Appendf(nil, `%s# A cache, reached through its socket only: no port, nothing written to disk.
port 0
unixsocket /run/redis/redis.sock
unixsocketperm 700
save ""
appendonly no
maxmemory %dmb
maxmemory-policy allkeys-lru
maxclients 256
timeout 300
daemonize no
logfile ""
`, managed, a.RedisMB)
	for _, c := range redisDisabled {
		b = fmt.Appendf(b, "rename-command %s \"\"\n", c)
	}
	return b, nil
}

var redisUnitTmpl = template.Must(template.New("redis-unit").Parse(managed + `# Root's: the tenant can't change it. Configuration {{.Hash}}
[Unit]
Description=UltraPanel Redis for account {{.Account}} (t{{.UID}})
# No limit: a few changed settings in a row must not leave it down. It retries ever slower.
StartLimitIntervalSec=0

[Container]
Rootfs={{.Root}}
ContainerName=` + RedisUnit + `-{{.UID}}
Exec=redis-server /etc/ultrapanel/redis.conf
UserNS=keep-id
Network=none
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
SecurityLabelType=container_t
SecurityLabelLevel={{.Level}}
PidsLimit=32
Volume={{.Conf}}:/etc/ultrapanel/redis.conf:ro
Volume={{.Run}}/redis:/run/redis:rw,noexec,nosuid,nodev
HealthCmd=redis-cli -s /run/redis/redis.sock ping
HealthInterval=5m
HealthTimeout=10s
HealthRetries=2
HealthOnFailure=kill

[Service]
Restart=always
RestartSec=2
RestartSteps=6
RestartMaxDelaySec=60
TimeoutStartSec=60
TasksMax=32
MemoryHigh={{.HighMB}}M
MemoryMax={{.LimitMB}}M
CPUQuota=100%

[Install]
WantedBy=default.target
`))

// RenderRedisUnit renders the account's Redis container unit; conf is its RenderRedisConf.
func (p Paths) RenderRedisUnit(a Account, conf []byte) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if a.RedisMB == 0 {
		return nil, invalid("redis is off")
	}
	for _, d := range []string{p.RedisRoot, p.TenantRunDir, p.TenantConfDir} {
		if !validHostPath(d) {
			return nil, invalid("path %q in the agent's settings", d)
		}
	}
	level, err := MCSLevel(a.UID)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = redisUnitTmpl.Execute(&b, map[string]any{
		"Account": a.ID, "UID": a.UID, "Root": p.RedisRoot, "Level": level, "Run": p.TenantRun(a.UID),
		"Conf": p.RedisConfFile(a.UID), "Hash": confHash(conf),
		// Redis counts its data; its own bookkeeping and fragmentation come on top.
		"HighMB": a.RedisMB*5/4 + 32, "LimitMB": a.RedisMB*3/2 + 64,
	})
	return b.Bytes(), err
}
