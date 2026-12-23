// Package config loads process configuration from the environment.
//
// Phase 1 keeps configuration in env vars (set by the systemd unit's EnvironmentFile).
// Tunable product settings live in PG on the master, not here.
package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// API is the configuration of cmd/panel-api (master).
type API struct {
	ListenAddr      string        // ULTRAPANEL_API_LISTEN
	DatabaseURL     string        // ULTRAPANEL_PG_DSN (sslmode=verify-full, or a unix socket host)
	AutoMigrate     bool          // ULTRAPANEL_AUTO_MIGRATE
	JanitorInterval time.Duration // ULTRAPANEL_JANITOR_INTERVAL
	CookieSecure    bool          // ULTRAPANEL_COOKIE_SECURE (false only for http:// local dev)
	CADir           string        // ULTRAPANEL_CA_DIR: internal CA (ca.key never leaves the master)
	PublicURL       string        // ULTRAPANEL_PUBLIC_URL: how nodes reach the master, e.g. https://panel.example.com
	UIURL           string        // ULTRAPANEL_UI_URL: the address admins open (passkeys are bound to its host); default PublicURL
	KEKFile         string        // ULTRAPANEL_KEK_FILE: key that seals secrets in the database (0600, never in the DB)
	Nameservers     []string      // ULTRAPANEL_NAMESERVERS: comma-separated, the NS records of new DNS zones
	// OAuth clients for backup destinations (ADR-025), registered with redirect URI
	// <ULTRAPANEL_UI_URL>/backups/oauth/callback. Empty: that provider isn't offered.
	GDriveClientID, GDriveClientSecret     string // ULTRAPANEL_GDRIVE_CLIENT_ID, ULTRAPANEL_GDRIVE_CLIENT_SECRET
	OneDriveClientID, OneDriveClientSecret string // ULTRAPANEL_ONEDRIVE_CLIENT_ID, ULTRAPANEL_ONEDRIVE_CLIENT_SECRET
}

var reNameserver = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Agent is the configuration of cmd/panel-agent (every node).
type Agent struct {
	ListenAddr   string // ULTRAPANEL_AGENT_LISTEN
	IdentityDir  string // ULTRAPANEL_AGENT_DIR: node.key, node.crt, ca.crt, node.json (written by enroll)
	DryRun       bool   // ULTRAPANEL_AGENT_DRYRUN: plan host changes without running them (default on non-Linux)
	PHPRoot      string // ULTRAPANEL_PHP_ROOT: root folder of the PHP containers ("{version}" is replaced, e.g. 8.4)
	RedisRoot    string // ULTRAPANEL_REDIS_ROOT: root folder of the Redis containers
	ACMEEmail    string // ULTRAPANEL_ACME_EMAIL (optional expiry notices)
	ACMEDir      string // ULTRAPANEL_ACME_DIRECTORY (default Let's Encrypt production)
	ACMETOS      bool   // ULTRAPANEL_ACME_ACCEPT_TOS: the operator accepts the CA's subscriber agreement
	MySQLSocket  string // ULTRAPANEL_MYSQL_SOCKET
	MySQLUser    string // ULTRAPANEL_MYSQL_USER (auth_socket user, no password)
	TenantRoot   string // ULTRAPANEL_TENANT_ROOT (XFS prjquota mount)
	StateDir     string // ULTRAPANEL_STATE_DIR
	DNSZoneDir   string // ULTRAPANEL_DNS_ZONE_DIR: zone files of the dns role (named must read it)
	DNSConf      string // ULTRAPANEL_DNS_CONF: include for named.conf, declaring the zones
	MailDir      string // ULTRAPANEL_MAIL_DIR: Postfix tables and the Dovecot passwd-file (mail role)
	DKIMDir      string // ULTRAPANEL_DKIM_DIR: DKIM private keys, read by Rspamd (mail role)
	RspamdDir    string // ULTRAPANEL_RSPAMD_DIR: Rspamd's local.d (mail role)
	ValkeyConf   string // ULTRAPANEL_VALKEY_CONF: valkey.conf, written by the agent (mail role)
	RoundcubeDir string // ULTRAPANEL_ROUNDCUBE_DIR: Roundcube's install folder (mail role)
}

func LoadAPI() (API, error) {
	c := API{
		ListenAddr:      env("ULTRAPANEL_API_LISTEN", "127.0.0.1:8080"),
		DatabaseURL:     os.Getenv("ULTRAPANEL_PG_DSN"),
		AutoMigrate:     envBool("ULTRAPANEL_AUTO_MIGRATE", false),
		JanitorInterval: envDuration("ULTRAPANEL_JANITOR_INTERVAL", time.Minute),
		CookieSecure:    envBool("ULTRAPANEL_COOKIE_SECURE", true),
		CADir:           env("ULTRAPANEL_CA_DIR", "/etc/ultrapanel/ca"),
		KEKFile:         env("ULTRAPANEL_KEK_FILE", "/etc/ultrapanel/kek"),
	}
	c.PublicURL = env("ULTRAPANEL_PUBLIC_URL", "http://"+c.ListenAddr)
	c.UIURL = env("ULTRAPANEL_UI_URL", c.PublicURL)
	c.GDriveClientID, c.GDriveClientSecret = env("ULTRAPANEL_GDRIVE_CLIENT_ID", ""), env("ULTRAPANEL_GDRIVE_CLIENT_SECRET", "")
	c.OneDriveClientID, c.OneDriveClientSecret = env("ULTRAPANEL_ONEDRIVE_CLIENT_ID", ""), env("ULTRAPANEL_ONEDRIVE_CLIENT_SECRET", "")
	if c.DatabaseURL == "" {
		return c, errors.New("ULTRAPANEL_PG_DSN is required")
	}
	for _, ns := range strings.Split(os.Getenv("ULTRAPANEL_NAMESERVERS"), ",") {
		ns = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns)), ".")
		if ns == "" {
			continue
		}
		if !reNameserver.MatchString(ns) || len(ns) > 253 {
			return c, fmt.Errorf("ULTRAPANEL_NAMESERVERS: %q is not a host name", ns)
		}
		c.Nameservers = append(c.Nameservers, ns)
	}
	return c, nil
}

func LoadAgent() (Agent, error) {
	c := Agent{
		ListenAddr:   env("ULTRAPANEL_AGENT_LISTEN", ":7443"),
		IdentityDir:  env("ULTRAPANEL_AGENT_DIR", "/etc/ultrapanel/agent"),
		DryRun:       envBool("ULTRAPANEL_AGENT_DRYRUN", runtime.GOOS != "linux"),
		PHPRoot:      env("ULTRAPANEL_PHP_ROOT", "/var/lib/ultrapanel/php-fpm/{version}"),
		RedisRoot:    env("ULTRAPANEL_REDIS_ROOT", "/var/lib/ultrapanel/redis/current"),
		ACMEEmail:    os.Getenv("ULTRAPANEL_ACME_EMAIL"),
		ACMEDir:      os.Getenv("ULTRAPANEL_ACME_DIRECTORY"),
		ACMETOS:      envBool("ULTRAPANEL_ACME_ACCEPT_TOS", false),
		MySQLSocket:  env("ULTRAPANEL_MYSQL_SOCKET", "/var/lib/mysql/mysql.sock"),
		MySQLUser:    env("ULTRAPANEL_MYSQL_USER", "ultrapanel_agent"),
		TenantRoot:   env("ULTRAPANEL_TENANT_ROOT", "/srv/tenants"),
		StateDir:     env("ULTRAPANEL_STATE_DIR", "/var/lib/ultrapanel/agent"),
		DNSZoneDir:   env("ULTRAPANEL_DNS_ZONE_DIR", "/var/named/ultrapanel"),
		DNSConf:      env("ULTRAPANEL_DNS_CONF", "/etc/named/ultrapanel.conf"),
		MailDir:      env("ULTRAPANEL_MAIL_DIR", "/etc/ultrapanel/mail"),
		DKIMDir:      env("ULTRAPANEL_DKIM_DIR", "/var/lib/rspamd/dkim"),
		RspamdDir:    env("ULTRAPANEL_RSPAMD_DIR", "/etc/rspamd/local.d"),
		ValkeyConf:   env("ULTRAPANEL_VALKEY_CONF", "/etc/valkey/valkey.conf"),
		RoundcubeDir: env("ULTRAPANEL_ROUNDCUBE_DIR", "/usr/share/roundcubemail"),
	}
	return c, nil
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		panic(fmt.Sprintf("config: %s: %v", key, err))
	}
	return b
}

func envDuration(key string, def time.Duration) time.Duration {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		panic(fmt.Sprintf("config: %s: %v", key, err))
	}
	return d
}
