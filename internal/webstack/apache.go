package webstack

import (
	"bytes"
	"strings"
	"text/template"
)

// ApacheShared are the files every Apache vhost relies on, included by httpd.conf.
func (p Paths) ApacheShared() map[string][]byte {
	waf := strings.NewReplacer("{setup}", p.CRSSetup, "{rules}", p.CRSRules).Replace(WAFConf)
	return map[string][]byte{
		p.ApacheDir + "/main.conf": []byte(managed + apacheMain),
		p.ApacheDir + "/waf.conf":  []byte(waf),
	}
}

const apacheMain = `
Listen ` + OriginApacheAddr + `
ServerTokens Prod
ServerSignature Off
TraceEnable Off
UseCanonicalName Off
FileETag MTime Size
ProxyTimeout 305
LimitRequestBody 135266304

# Only this server's own Nginx and Varnish connect here, and they say who the visitor is.
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy 127.0.0.1
RequestHeader unset Proxy early
RequestHeader unset X-UltraPanel-Purge early
SetEnvIf X-Forwarded-Proto "^https$" HTTPS=on

# Nothing on this server is served unless a site's vhost says so. .htaccess files are never
# read: on a web server that all accounts share, they can read other accounts' files.
<Directory "/">
    AllowOverride None
    Options None
    Require all denied
</Directory>

# Names no site here has, and Varnish's health check.
<VirtualHost ` + OriginApacheAddr + `>
    ServerName ultrapanel.invalid
    RedirectMatch 204 "^` + HealthPath + `$"
    RedirectMatch 503 "^(?!` + HealthPath + `$)"
</VirtualHost>
`

var apacheTmpl = template.Must(template.New("apache").Parse(managed + `<VirtualHost ` + OriginApacheAddr + `>
    # https: what visitors use, so what redirects made here must say.
    ServerName https://{{.Name}}:443
{{- range .Aliases}}
    ServerAlias {{.}}
{{- end}}
    DocumentRoot "{{.Docroot}}"
    ErrorLog "{{.Log}}.origin.error.log"
    LogLevel warn

    <Directory "{{.Docroot}}">
        Require all granted
        AllowOverride None
        # A link to something that isn't the tenant's own leads nowhere.
        Options SymLinksIfOwnerMatch
{{- if .Socket}}
        DirectoryIndex index.php index.html
        FallbackResource /index.php
        CGIPassAuth On
{{- else}}
        DirectoryIndex index.html
{{- end}}
    </Directory>

    RedirectMatch 404 "(^|/)\.(?!well-known/)"
{{- if .Socket}}
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:{{.Socket}}|fcgi://localhost/"
    </FilesMatch>
    <FilesMatch "(?i)\.(php[0-9s]|phtml|phar)$">
        Require all denied
    </FilesMatch>
{{- else}}
    <FilesMatch "(?i)\.(php[0-9s]?|phtml|phar)$">
        Require all denied
    </FilesMatch>
{{- end}}
    # Uploads: a PHP file here is an attack, not a page.
    <LocationMatch "(?i)(^|/)` + noPHPDirs + `/.*\.(php[0-9s]?|phtml|phar)(/|$)">
        Require all denied
    </LocationMatch>
{{- if .WAF}}

    <IfModule security2_module>
        SecRuleEngine {{if eq .WAF "on"}}On{{else}}DetectionOnly{{end}}
        SecAuditLog "{{.WAFLog}}"
{{- range .WAFExcept}}
        SecRuleRemoveById {{.}}
{{- end}}
    </IfModule>
{{- end}}
</VirtualHost>
`))

// RenderOriginApache renders the vhost with the site's files, PHP and firewall.
func (p Paths) RenderOriginApache(s Site, a Account) ([]byte, error) {
	if err := p.check(s, a); err != nil {
		return nil, err
	}
	data := map[string]any{
		"Name": s.Name, "Aliases": s.Aliases, "Docroot": p.Docroot(s), "Log": p.LogDir + "/" + s.Name, "Socket": "", "WAF": "",
	}
	if s.PHPVersion != "" {
		data["Socket"] = p.PHPSocket(s.UID, s.PHPVersion)
	}
	if s.Firewalled() {
		data["WAF"], data["WAFLog"], data["WAFExcept"] = s.WAF, p.WAFLog(s.Name), s.WAFExcept
	}
	var b bytes.Buffer
	err := apacheTmpl.Execute(&b, data)
	return b.Bytes(), err
}

// RenderOrigin renders the vhost for the web server the account chose.
func (p Paths) RenderOrigin(s Site, a Account) ([]byte, error) {
	if a.WebServer == Nginx {
		return p.RenderOriginNginx(s, a)
	}
	return p.RenderOriginApache(s, a)
}
