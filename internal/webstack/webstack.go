// Package webstack renders the web-node configuration for a site (ADR-007, ADR-008):
//
//   - an OpenLiteSpeed vhost (vhconf.conf) per domain
//   - the panel-managed section of OLS httpd_config.conf: vhost registrations and the
//     :80/:443 listeners with their domain maps
//   - for cached sites, a second "origin" vhost on a loopback listener, which Varnish
//     fetches from, and the VCL (ADR-029)
//   - a rootless Podman Quadlet unit per tenant and PHP version (lsphp over a unix socket)
//
// Everything here is pure (strings in, strings out). Every value that reaches a config
// file is first checked against a strict charset, so a spec can't inject directives.
package webstack

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"text/template"
)

// Paths are the host locations the renderers use. Defaults suit EL10 + OLS from the
// LiteSpeed repository.
type Paths struct {
	OLSRoot      string // /usr/local/lsws
	TenantRoot   string // /srv/tenants
	CertDir      string // /etc/ultrapanel/certs
	ACMEWebroot  string // /var/lib/ultrapanel/acme-webroot (served at /.well-known/acme-challenge/)
	PHPRunDir    string // /run/ultrapanel/php (one 0750 dir per tenant, group = OLS group)
	QuadletDir   string // /etc/containers/systemd/users (root-owned; rootless units per uid)
	LogDir       string // /var/log/ultrapanel/web
	SuspendedDir string // static page served for suspended sites
	LSPHPRoot    string // root folder of the PHP containers; "{version}" is replaced with e.g. "8.4"
	// RelayDir holds one folder per tenant with its msmtp file for PHP mail, mounted
	// read-only at /etc/ultrapanel/relay in the tenant's PHP containers.
	RelayDir string
	// MySQLSocketDir, when set (nodes with the db role), is mounted read-only at the same
	// path in every lsphp container, so PHP reaches the local Percona over its unix socket.
	// Use a directory that holds only the socket, e.g. /run/mysqld.
	MySQLSocketDir string
	VCLFile        string // /etc/varnish/ultrapanel.vcl
	WAFDir         string // /etc/ultrapanel/waf: our waf.conf, and the Core Rule Set in crs/
}

const (
	varnishAddr = "127.0.0.1:6081"
	originAddr  = "127.0.0.1:8090" // also the backend in ultrapanel.vcl
)

// VCL is Varnish's configuration, the same for every node and site.
//
//go:embed ultrapanel.vcl
var VCL []byte

// WAFConf is the firewall's server-wide configuration. It includes the Core Rule Set.
//
//go:embed waf.conf
var WAFConf []byte

func (p Paths) WAFConfFile() string { return path.Join(p.WAFDir, "waf.conf") }

// WAFFiles are what the operator installs for the firewall. All must be there.
func (p Paths) WAFFiles() []string {
	crs := path.Join(p.WAFDir, "crs")
	return []string{path.Join(p.OLSRoot, "modules/mod_security.so"), path.Join(crs, "crs-setup.conf"),
		path.Join(crs, "rules/REQUEST-901-INITIALIZATION.conf"), path.Join(crs, "rules/REQUEST-949-BLOCKING-EVALUATION.conf")}
}

// WAFLog is where a site's matched requests are logged.
func (p Paths) WAFLog(domain string) string { return path.Join(p.LogDir, domain+".firewall.log") }

// VCLName names VCL inside Varnish, so a changed file gets loaded under a new name.
func VCLName() string { return fmt.Sprintf("ultrapanel-%x", sha256.Sum256(VCL))[:23] }

func DefaultPaths() Paths {
	return Paths{
		OLSRoot: "/usr/local/lsws", TenantRoot: "/srv/tenants", CertDir: "/etc/ultrapanel/certs",
		ACMEWebroot: "/var/lib/ultrapanel/acme-webroot", PHPRunDir: "/run/ultrapanel/php",
		QuadletDir: "/etc/containers/systemd/users", LogDir: "/var/log/ultrapanel/web",
		SuspendedDir: "/var/lib/ultrapanel/suspended", LSPHPRoot: "/var/lib/ultrapanel/php/{version}",
		RelayDir: "/etc/ultrapanel/relay", VCLFile: "/etc/varnish/ultrapanel.vcl",
		WAFDir: "/etc/ultrapanel/waf",
	}
}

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
	Varnish    bool
	WAF        string   // "" or "off", "detect", "on"
	WAFExcept  []uint32 // Core Rule Set rules left out
}

// Firewalled reports whether requests to the site need checking. The suspended page and a
// redirect have nothing to protect.
func (s Site) Firewalled() bool {
	return (s.WAF == "detect" || s.WAF == "on") && !s.Suspended && s.RedirectTo == ""
}

// ValidWAFException: rules that look at requests. Leaving out the set-up rules (901) or the
// one that blocks (949) would quietly turn the firewall off.
func ValidWAFException(id uint32) bool { return id >= 911000 && id <= 948999 }

// Cached reports whether the site has pages for Varnish to cache. The suspended page and
// a redirect are served directly.
func (s Site) Cached() bool { return s.Varnish && !s.Suspended && s.RedirectTo == "" }

var (
	reDomain   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reSegment  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`) // no leading dot: no "..", no hidden dirs
	reRedirect = regexp.MustCompile(`^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/%-]*)?$`)
	rePHP      = regexp.MustCompile(`^[78]\.[0-9]$`)
	reID       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("webstack: invalid site")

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

// Validate checks a site before anything is rendered.
func (s Site) Validate() error {
	switch {
	case !reID.MatchString(s.ID):
		return invalid("resource id")
	case s.UID < 100000:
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

// PHPTag turns "8.4" into "84".
func PHPTag(v string) string { return strings.ReplaceAll(v, ".", "") }

// VhostName is the OLS virtual host name for a domain.
func VhostName(domain string) string { return "op-" + domain }

func (p Paths) Home(uid uint32) string { return path.Join(p.TenantRoot, fmt.Sprint(uid)) }
func (p Paths) VhconfDir(domain string) string {
	return path.Join(p.OLSRoot, "conf/vhosts", VhostName(domain))
}
func (p Paths) VhconfFile(domain string) string {
	return path.Join(p.VhconfDir(domain), "vhconf.conf")
}

// OriginConfFile is the vhost Varnish fetches a cached site from.
func (p Paths) OriginConfFile(domain string) string {
	return path.Join(p.VhconfDir(domain), "origin.conf")
}
func (p Paths) CertFiles(domain string) (cert, key string) {
	d := path.Join(p.CertDir, domain)
	return path.Join(d, "fullchain.pem"), path.Join(d, "privkey.pem")
}
func (p Paths) DefaultCertFiles() (cert, key string) { return p.CertFiles("_default") }
func (p Paths) HTTPDConfig() string                  { return path.Join(p.OLSRoot, "conf/httpd_config.conf") }
func (p Paths) PHPSocketDir(uid uint32) string       { return path.Join(p.PHPRunDir, fmt.Sprint(uid)) }
func (p Paths) PHPSocket(uid uint32, version string) string {
	return path.Join(p.PHPSocketDir(uid), "lsphp"+PHPTag(version)+".sock")
}
func (p Paths) QuadletFile(uid uint32, version string) string {
	return path.Join(p.QuadletDir, fmt.Sprint(uid), LSPHPUnit(version)+".container")
}

func (p Paths) RelayTenantDir(uid uint32) string { return path.Join(p.RelayDir, fmt.Sprint(uid)) }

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

// LSPHPUnit is the systemd service base name for a PHP version ("lsphp84").
func LSPHPUnit(version string) string { return "lsphp" + PHPTag(version) }

// ── vhconf.conf

var vhconfTmpl = template.Must(template.New("vhconf").Parse(`# Managed by panel-agent. Local edits are overwritten.
docRoot                   {{.DocRoot}}
enableGzip                1
enableBr                  1

errorlog {{.Log}}.error.log {
  useServer               0
  logLevel                WARN
  rollingSize             10M
}

{{- if not .Origin}}

accesslog {{.Log}}.access.log {
  useServer               0
  rollingSize             10M
  keepDays                14
}
{{- end}}

index  {
  useServer               0
  indexFiles              {{if .PHP}}index.php, {{end}}index.html
}
{{- if .PHP}}

extprocessor {{.Handler}} {
  type                    lsapi
  address                 uds:/{{.Socket}}
  maxConns                10
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
  autoStart               0
}

scripthandler  {
  add                     lsapi:{{.Handler}} php
}
{{- end}}

{{- if .WAF}}

module mod_security {
  modsecurity             on
  modsecurity_rules       ` + "`" + `
SecRuleEngine {{if eq .WAF "on"}}On{{else}}DetectionOnly{{end}}
SecAuditLog {{.WAFLog}}
{{- range .WAFExcept}}
SecRuleRemoveById {{.}}
{{- end}}
  ` + "`" + `
  ls_enabled              1
}
{{- end}}
{{- if .Proxy}}

extprocessor op-varnish {
  type                    proxy
  address                 {{.Varnish}}
  maxConns                200
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
}
{{- end}}
{{- if not .Origin}}

context /.well-known/acme-challenge/ {
  location                {{.ACME}}/.well-known/acme-challenge/
  allowBrowse             1
}
{{- end}}
{{- if or .HSTS .Proxy}}

context / {
{{- if .Proxy}}
  type                    proxy
  handler                 op-varnish
  addDefaultCharset       off
{{- else}}
  location                $DOC_ROOT/
  allowBrowse             1
{{- end}}
{{- if .HSTS}}
  extraHeaders            <<<END_extraHeaders
Strict-Transport-Security: max-age=31536000
  END_extraHeaders
{{- end}}
}
{{- end}}
{{- if .Suspended}}

# Every address shows the page, and 503 keeps search engines from dropping the site.
errorpage 503 {
  url                     /index.html
}
{{- end}}

rewrite  {
  enable                  1
  autoLoadHtaccess        {{if or .Suspended .Proxy}}0{{else}}1{{end}}
  rules                   <<<END_rules
{{- if .Origin}}
RewriteRule .* - [E=HTTPS:on]
{{- else}}
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteCond %{HTTPS} !on
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
{{- if .Redirect}}
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteRule ^(.*)$ {{.Redirect}} [R=301,L]
{{- end}}
{{- if .Suspended}}
RewriteCond %{REQUEST_URI} !^/(\.well-known/acme-challenge/|index\.html$)
RewriteRule .* - [R=503,L]
{{- end}}
{{- end}}
  END_rules
}
{{- if not .Origin}}

vhssl  {
  keyFile                 {{.Key}}
  certFile                {{.Cert}}
  certChain               1
}
{{- end}}
`))

// RenderVhconf renders the public vhost of one site. With viaVarnish it only ends TLS and
// passes requests on to Varnish; the site itself is then served by its origin vhost.
func (p Paths) RenderVhconf(s Site, viaVarnish bool) ([]byte, error) {
	return p.renderVhost(s, viaVarnish && s.Cached(), false)
}

// RenderOrigin renders the vhost behind Varnish: files, PHP and .htaccess, no TLS.
func (p Paths) RenderOrigin(s Site) ([]byte, error) { return p.renderVhost(s, false, true) }

func (p Paths) renderVhost(s Site, proxy, origin bool) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	cert, key := p.CertFiles(s.Name)
	data := map[string]any{
		"DocRoot": "$VH_ROOT/" + s.Docroot, "Log": path.Join(p.LogDir, s.Name),
		"PHP": s.PHPVersion != "" && !s.Suspended && !proxy, "Handler": fmt.Sprintf("lsphp%s-t%d", PHPTag(s.PHPVersion), s.UID),
		"Socket": p.PHPSocket(s.UID, s.PHPVersion), "ACME": p.ACMEWebroot,
		"HSTS": s.HSTS && !s.Suspended && !origin, "Redirect": s.RedirectTo, "Suspended": s.Suspended,
		"Cert": cert, "Key": key, "Proxy": proxy, "Origin": origin, "Varnish": varnishAddr,
	}
	if s.Firewalled() && !proxy { // behind Varnish the origin checks: it sees every request the site does
		data["WAF"], data["WAFLog"], data["WAFExcept"] = s.WAF, p.WAFLog(s.Name), s.WAFExcept
	}
	if origin {
		data["Log"] = path.Join(p.LogDir, s.Name+".origin")
	}
	if s.Suspended {
		data["DocRoot"], data["Redirect"] = p.SuspendedDir, ""
	}
	var b bytes.Buffer
	err := vhconfTmpl.Execute(&b, data)
	return b.Bytes(), err
}

// ── httpd_config.conf managed section

const (
	BeginMarker = "# BEGIN ULTRAPANEL (managed by panel-agent; do not edit inside this block)"
	EndMarker   = "# END ULTRAPANEL"
)

var managedTmpl = template.Must(template.New("managed").Parse(BeginMarker + `
{{- if .WAF}}
module mod_security {
  modsecurity             off
  modsecurity_rules_file  {{.WAF}}
  ls_enabled              1
}
{{- end}}
{{- range .Sites}}
virtualhost {{.Vhost}} {
  vhRoot                  {{.Home}}
  configFile              {{.Conf}}
  allowSymbolLink         2
  enableScript            1
  restrained              1
  setUIDMode              0
}
{{- if .Origin}}
virtualhost {{.Vhost}}-origin {
  vhRoot                  {{.Home}}
  configFile              {{.Origin}}
  allowSymbolLink         2
  enableScript            1
  restrained              1
  setUIDMode              0
}
{{- end}}
{{- end}}

listener ultrapanel-http {
  address                 [ANY]:80
  secure                  0
{{- range .Sites}}
  map                     {{.Vhost}} {{.Names}}
{{- end}}
}

listener ultrapanel-https {
  address                 [ANY]:443
  secure                  1
  keyFile                 {{.DefaultKey}}
  certFile                {{.DefaultCert}}
  certChain               1
{{- range .Sites}}
  map                     {{.Vhost}} {{.Names}}
{{- end}}
}
{{- if .Cached}}

listener ultrapanel-origin {
  address                 {{.OriginAddr}}
  secure                  0
{{- range .Sites}}
{{- if .Origin}}
  map                     {{.Vhost}}-origin {{.Names}}
{{- end}}
{{- end}}
}
{{- end}}
` + EndMarker + "\n"))

// RenderManaged renders the panel-managed section for all sites on the node, sorted
// by domain so the output is stable.
func (p Paths) RenderManaged(sites []Site) ([]byte, error) {
	sorted := slices.Clone(sites)
	slices.SortFunc(sorted, func(a, b Site) int { return strings.Compare(a.Name, b.Name) })
	type row struct{ Vhost, Home, Conf, Names, Origin string }
	var rows []row
	cached, waf := false, ""
	for _, s := range sorted {
		if err := s.Validate(); err != nil {
			return nil, err
		}
		if s.Firewalled() {
			waf = p.WAFConfFile()
		}
		origin := ""
		if s.Cached() {
			origin, cached = p.OriginConfFile(s.Name), true
		}
		rows = append(rows, row{
			Origin: origin,
			Vhost:  VhostName(s.Name), Home: p.Home(s.UID), Conf: p.VhconfFile(s.Name),
			Names: strings.Join(append([]string{s.Name}, s.Aliases...), ", "),
		})
	}
	cert, key := p.DefaultCertFiles()
	var b bytes.Buffer
	err := managedTmpl.Execute(&b, map[string]any{"Sites": rows, "DefaultCert": cert, "DefaultKey": key,
		"WAF": waf, "Cached": cached, "OriginAddr": originAddr})
	return b.Bytes(), err
}

// SpliceManaged replaces the managed block inside an existing httpd_config.conf, or
// appends it if the file has none yet. Everything outside the markers is kept as is.
func SpliceManaged(existing, managed []byte) ([]byte, error) {
	s := string(existing)
	start := strings.Index(s, BeginMarker)
	if start < 0 {
		if s != "" && !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		return []byte(s + "\n" + string(managed)), nil
	}
	rel := strings.Index(s[start:], EndMarker)
	if rel < 0 {
		return nil, errors.New("webstack: httpd_config.conf has a BEGIN ULTRAPANEL marker without its END marker; fix the file by hand")
	}
	end := start + rel + len(EndMarker)
	if end < len(s) && s[end] == '\n' {
		end++
	}
	return []byte(s[:start] + string(managed) + s[end:]), nil
}

// ── lsphp Quadlet unit

var quadletTmpl = template.Must(template.New("quadlet").Parse(`# Managed by panel-agent. Root-owned: the tenant can't change it.
[Unit]
Description=UltraPanel lsphp {{.Version}} for tenant t{{.UID}}

[Container]
# One read-only folder for every tenant. An image would be copied into each tenant's home:
# rootless Podman has to change its files' owner.
Rootfs={{.Root}}
ContainerName={{.Unit}}
Exec=lsphp -b /run/php/{{.Unit}}.sock
# Same path inside and outside, so SCRIPT_FILENAME from OpenLiteSpeed resolves.
# The folder above it is made in memory, as the root is read-only.
Tmpfs={{.TenantRoot}}:rw,size=64k,mode=0755
Volume={{.Home}}:{{.Home}}:rw
Volume={{.SocketDir}}:/run/php:rw
# PHP's sendmail_path is msmtp -C /etc/ultrapanel/relay/msmtprc (the mail relay login).
Volume={{.RelayDir}}:/etc/ultrapanel/relay:ro
{{- if .MySQLDir}}
Volume={{.MySQLDir}}:{{.MySQLDir}}:ro
{{- end}}
UserNS=keep-id
ReadOnly=true
Tmpfs=/tmp:rw,size=256m,mode=1777
DropCapability=all
NoNewPrivileges=true
Environment=PHP_LSAPI_CHILDREN=10
Environment=LSAPI_AVOID_FORK=200M

[Service]
# lsphp makes its socket writable for its own user only. The folder around it lets nobody but
# the web server in, so the socket itself can be open. This waits until PHP is listening.
ExecStartPre=/usr/bin/rm -f {{.SocketDir}}/{{.Unit}}.sock
ExecStartPost=/usr/bin/sh -c 'until chmod 0777 {{.SocketDir}}/{{.Unit}}.sock 2>/dev/null; do sleep 0.1; done'
Restart=always
TimeoutStartSec=120

[Install]
WantedBy=default.target
`))

// RenderLSPHPQuadlet renders the rootless container unit for one tenant and PHP version.
func (p Paths) RenderLSPHPQuadlet(uid uint32, version string) ([]byte, error) {
	if uid < 100000 || !ValidPHP(version) {
		return nil, invalid("quadlet uid %d version %q", uid, version)
	}
	if d := p.MySQLSocketDir; d != "" && (!path.IsAbs(d) || path.Clean(d) != d || strings.ContainsAny(d, " \n\t:\"'")) {
		return nil, invalid("mysql socket dir %q", d)
	}
	root := strings.ReplaceAll(p.LSPHPRoot, "{version}", version)
	if !path.IsAbs(root) || path.Clean(root) != root || strings.ContainsAny(root, " \n\t:\"'%") {
		return nil, invalid("PHP root folder %q", root)
	}
	var b bytes.Buffer
	err := quadletTmpl.Execute(&b, map[string]any{
		"UID": uid, "Version": version, "Unit": LSPHPUnit(version),
		"Root": root, "TenantRoot": p.TenantRoot,
		"Home": p.Home(uid), "SocketDir": p.PHPSocketDir(uid), "MySQLDir": p.MySQLSocketDir,
		"RelayDir": p.RelayTenantDir(uid),
	})
	return b.Bytes(), err
}
