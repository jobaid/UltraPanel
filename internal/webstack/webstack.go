// Package webstack renders the web-node configuration (ADR-033):
//
//   - the edge: an Nginx vhost per site that ends TLS and passes requests on (nginx.go)
//   - the origin: per site an Nginx or Apache vhost on a loopback port, with the site's
//     files and PHP (nginx.go, apache.go)
//   - Varnish between the two, for accounts that want it (varnish.go)
//   - rootless Podman Quadlet units per tenant: PHP-FPM and Redis (quadlet.go)
//
// Everything here is pure (values in, text out). Every value that reaches a config file is
// first checked against a strict charset, so a spec can't inject directives.
package webstack

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Who listens where. Only the edge is public. panel-api has 8080, panel-agent 7443.
const (
	VarnishAddr      = "127.0.0.1:6081" // the edge sends cached sites here
	VarnishAdminAddr = "127.0.0.1:6082"
	// VarnishPurgeAddr accepts PURGE and BAN only. PHP containers reach it, as their own
	// 127.0.0.1:6081, and nothing else on this server's loopback.
	VarnishPurgeAddr = "127.0.0.1:6083"
	OriginNginxAddr  = "127.0.0.1:8081"
	OriginApacheAddr = "127.0.0.1:8082"

	HealthPath = "/__ultrapanel_healthz" // answered with 204 by both origins
)

// Web servers an account can choose for its origin.
const (
	Apache = "apache"
	Nginx  = "nginx"
)

// MinUID is the first tenant's user id. Tenants' SELinux categories count from it.
const MinUID = 100000

// Paths are the host locations the renderers use. Defaults suit EL10's own packages.
type Paths struct {
	TenantRoot    string // /srv/tenants
	CertDir       string // /etc/ultrapanel/certs
	ACMEWebroot   string // /var/lib/ultrapanel/acme-webroot (served at /.well-known/acme-challenge/)
	NginxDir      string // /etc/nginx/ultrapanel, included by nginx.conf
	ApacheDir     string // /etc/httpd/ultrapanel, included by httpd.conf
	VarnishDir    string // /etc/varnish
	TenantConfDir string // /etc/ultrapanel/tenants: one folder per tenant (root's, readable by the tenant)
	TenantRunDir  string // /run/ultrapanel/tenants: one folder per tenant with its sockets
	QuadletDir    string // /etc/containers/systemd/users (root's; rootless units per uid)
	LogDir        string // /var/log/ultrapanel/web
	SuspendedDir  string // static page served for suspended sites
	PHPRoot       string // root folder of the PHP containers; "{version}" is replaced with e.g. "8.4"
	RedisRoot     string // root folder of the Redis containers
	// RelayDir holds one folder per tenant with its msmtp file for PHP mail, mounted
	// read-only at /etc/ultrapanel/relay in the tenant's PHP containers.
	RelayDir string
	// MySQLSocketDir, when set (nodes with the db role), is mounted read-only at the same
	// path in every PHP container, so PHP reaches the local Percona over its unix socket.
	// Use a directory that holds only the socket, e.g. /run/mysqld.
	MySQLSocketDir string
	// ModSecurity for Apache and the OWASP Core Rule Set, as EL10 packages them.
	WAFModule, CRSSetup, CRSRules string
}

func DefaultPaths() Paths {
	return Paths{
		TenantRoot: "/srv/tenants", CertDir: "/etc/ultrapanel/certs", ACMEWebroot: "/var/lib/ultrapanel/acme-webroot",
		NginxDir: "/etc/nginx/ultrapanel", ApacheDir: "/etc/httpd/ultrapanel", VarnishDir: "/etc/varnish",
		TenantConfDir: "/etc/ultrapanel/tenants", TenantRunDir: "/run/ultrapanel/tenants",
		QuadletDir: "/etc/containers/systemd/users", LogDir: "/var/log/ultrapanel/web",
		SuspendedDir: "/var/lib/ultrapanel/suspended", PHPRoot: "/var/lib/ultrapanel/php-fpm/{version}",
		RedisRoot: "/var/lib/ultrapanel/redis/current", RelayDir: "/etc/ultrapanel/relay",
		WAFModule: "/usr/lib64/httpd/modules/mod_security2.so",
		CRSSetup:  "/etc/httpd/modsecurity.d/crs-setup.conf", CRSRules: "/usr/share/mod_modsecurity_crs/rules",
	}
}

func (p Paths) Home(uid uint32) string { return path.Join(p.TenantRoot, fmt.Sprint(uid)) }

// Docroot is the site's folder on this server.
func (p Paths) Docroot(s Site) string { return path.Join(p.Home(s.UID), s.Docroot) }

func (p Paths) EdgeFile(domain string) string { return path.Join(p.NginxDir, "edge", domain+".conf") }

// OriginFile is the site's vhost behind the edge, for one of the web servers.
func (p Paths) OriginFile(server, domain string) string {
	if server == Nginx {
		return path.Join(p.NginxDir, "origin", domain+".conf")
	}
	return path.Join(p.ApacheDir, "sites", domain+".conf")
}

func (p Paths) CertFiles(domain string) (cert, key string) {
	d := path.Join(p.CertDir, domain)
	return path.Join(d, "fullchain.pem"), path.Join(d, "privkey.pem")
}

func (p Paths) RelayTenantDir(uid uint32) string { return path.Join(p.RelayDir, fmt.Sprint(uid)) }
func (p Paths) TenantConf(uid uint32) string     { return path.Join(p.TenantConfDir, fmt.Sprint(uid)) }
func (p Paths) TenantRun(uid uint32) string      { return path.Join(p.TenantRunDir, fmt.Sprint(uid)) }

// PHPSocket is where the web server reaches a tenant's PHP.
func (p Paths) PHPSocket(uid uint32, version string) string {
	return path.Join(p.TenantRun(uid), "php-fpm", "php"+PHPTag(version)+".sock")
}

// WAFFiles are what the firewall needs on the server (packages mod_security and
// mod_security_crs). All must be there.
func (p Paths) WAFFiles() []string {
	return []string{p.WAFModule, p.CRSSetup, path.Join(p.CRSRules, "REQUEST-901-INITIALIZATION.conf"),
		path.Join(p.CRSRules, "REQUEST-949-BLOCKING-EVALUATION.conf")}
}

// WAFLog is where a site's matched requests are logged.
func (p Paths) WAFLog(domain string) string { return path.Join(p.LogDir, domain+".firewall.log") }

// Site is the validated subset of a DomainSpec the renderers need.
type Site struct {
	ID         string
	UID        uint32
	Name       string
	Aliases    []string
	Docroot    string // relative to the tenant home
	PHPVersion string // "" = static
	HSTS       bool
	RedirectTo string
	Suspended  bool
	Varnish    bool     // use the account's cache
	WAF        string   // "" or "off", "detect", "on"
	WAFExcept  []uint32 // Core Rule Set rules left out
	NginxRules string   // the customer's own rules, as typed; only for Nginx origins
}

// Account is what the renderers need to know about a site's account.
type Account struct {
	ID        string
	UID       uint32
	WebServer string // Apache or Nginx
	Suspended bool
	Varnish   VarnishSettings
	RedisMB   int // 0: off
	// PHP and limits, from the plan. 0 means the default (PHP) or no limit (the others).
	PHPChildren, UploadMB   int
	MemoryMB, CPUMillicores int
}

// Names are all host names of the site, the primary one first.
func (s Site) Names() []string { return append([]string{s.Name}, s.Aliases...) }

// Served reports whether the site has content of its own. The suspended page and a redirect
// come from the edge alone.
func (s Site) Served() bool { return !s.Suspended && s.RedirectTo == "" }

// Firewalled reports whether requests to the site need checking.
func (s Site) Firewalled() bool { return (s.WAF == "detect" || s.WAF == "on") && s.Served() }

// ValidWAFException: rules that look at requests. Leaving out the set-up rules (901) or the
// one that blocks (949) would quietly turn the firewall off.
func ValidWAFException(id uint32) bool { return id >= 911000 && id <= 948999 }

var (
	reDomain   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reSegment  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`) // no leading dot: no "..", no hidden dirs
	reRedirect = regexp.MustCompile(`^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/%-]*)?$`)
	rePHP      = regexp.MustCompile(`^[78]\.[0-9]$`)
	reID       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHostPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("webstack: invalid")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// ValidDomain reports whether name is a lowercase FQDN we accept.
func ValidDomain(name string) bool { return len(name) <= 253 && reDomain.MatchString(name) }

// ValidDocroot reports whether p is a safe path relative to the tenant home.
func ValidDocroot(p string) bool {
	if p == "" || len(p) > 255 || strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if !reSegment.MatchString(seg) {
			return false
		}
	}
	return true
}

// ValidPHP reports whether v looks like a PHP version we can run ("8.4").
func ValidPHP(v string) bool { return rePHP.MatchString(v) }

// ValidRedirect reports whether u is an absolute https URL with a plain charset.
func ValidRedirect(u string) bool {
	if len(u) > 500 || !reRedirect.MatchString(u) {
		return false
	}
	p, err := url.Parse(u)
	return err == nil && ValidDomain(p.Hostname())
}

// validHostPath: panel-owned paths come from the agent's settings; they end up in many
// files, so they are held to plain names.
func validHostPath(p string) bool { return reHostPath.MatchString(p) && path.Clean(p) == p }

// Validate checks a site before anything is rendered. Its Nginx rules are checked when
// they are rendered.
func (s Site) Validate() error {
	switch {
	case !reID.MatchString(s.ID):
		return invalid("resource id")
	case s.UID < MinUID:
		return invalid("unix_uid %d below the tenant range", s.UID)
	case !ValidDomain(s.Name):
		return invalid("domain %q", s.Name)
	case !ValidDocroot(s.Docroot):
		return invalid("docroot %q", s.Docroot)
	case s.PHPVersion != "" && !ValidPHP(s.PHPVersion):
		return invalid("php_version %q", s.PHPVersion)
	case s.RedirectTo != "" && !ValidRedirect(s.RedirectTo):
		return invalid("redirect_to %q", s.RedirectTo)
	case len(s.Aliases) > 50:
		return invalid("too many aliases")
	case !slices.Contains([]string{"", "off", "detect", "on"}, s.WAF):
		return invalid("waf %q", s.WAF)
	case len(s.WAFExcept) > 50 || slices.ContainsFunc(s.WAFExcept, func(id uint32) bool { return !ValidWAFException(id) }):
		return invalid("waf_exceptions %v", s.WAFExcept)
	}
	for _, a := range s.Aliases {
		if !ValidDomain(a) || a == s.Name {
			return invalid("alias %q", a)
		}
	}
	return nil
}

// Limits of what an account may be set to.
const (
	MinRedisMB, MaxRedisMB = 32, 4096
	MaxPHPChildren         = 200
	MaxUploadMB            = 128

	defaultPHPChildren = 10
	defaultUploadMB    = 64
)

// withDefaults fills in what older panels don't send.
func (a Account) withDefaults() Account {
	if a.WebServer == "" {
		a.WebServer = Apache
	}
	if a.PHPChildren == 0 {
		a.PHPChildren = defaultPHPChildren
	}
	if a.UploadMB == 0 {
		a.UploadMB = defaultUploadMB
	}
	return a
}

// Validate checks an account before anything is rendered.
func (a Account) Validate() error {
	a = a.withDefaults()
	switch {
	case !reID.MatchString(a.ID):
		return invalid("account id")
	case a.UID < MinUID:
		return invalid("unix_uid %d below the tenant range", a.UID)
	case a.WebServer != Apache && a.WebServer != Nginx:
		return invalid("web_server %q", a.WebServer)
	case a.RedisMB != 0 && (a.RedisMB < MinRedisMB || a.RedisMB > MaxRedisMB):
		return invalid("redis max_memory_mb %d", a.RedisMB)
	case a.PHPChildren < 1 || a.PHPChildren > MaxPHPChildren:
		return invalid("php max_children %d", a.PHPChildren)
	case a.UploadMB < 1 || a.UploadMB > MaxUploadMB:
		return invalid("php max_upload_mb %d", a.UploadMB)
	case a.MemoryMB < 0 || a.CPUMillicores < 0:
		return invalid("limits")
	}
	if _, err := MCSLevel(a.UID); err != nil {
		return err
	}
	return a.Varnish.Validate()
}

// PHPTag turns "8.4" into "84".
func PHPTag(v string) string { return strings.ReplaceAll(v, ".", "") }

var reRelayPassword = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

// ValidRelayPassword: the panel makes them; nothing that could break the msmtp file.
func ValidRelayPassword(s string) bool { return reRelayPassword.MatchString(s) }

// RenderMSMTP is a tenant's msmtp file: PHP mail goes to the mail node's submission port
// over STARTTLS with the account's relay login. The caller validates host and user.
func RenderMSMTP(host, user, password string) ([]byte, error) {
	if !ValidDomain(host) || strings.ContainsAny(user, " \t\r\n") || !ValidRelayPassword(password) {
		return nil, invalid("msmtp relay %q %q", host, user)
	}
	return fmt.Appendf(nil, `# Managed by panel-agent. Local edits are overwritten.
account relay
host %s
port 587
tls on
tls_starttls on
tls_trust_file system
auth on
user %s
password %s
account default : relay
`, host, user, password), nil
}

const managed = "# Managed by panel-agent. Local edits are overwritten.\n"
