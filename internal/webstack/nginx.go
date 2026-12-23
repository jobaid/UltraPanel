package webstack

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"

	"github.com/jobaid/UltraPanel/internal/webstack/nginxval"
)

// ErrRules wraps ErrInvalid: the customer's own Nginx rules were refused.
var ErrRules = fmt.Errorf("%w Nginx rules", ErrInvalid)

// RulesPolicy is what the account's plan allows in Nginx rules.
func RulesPolicy(uploadMB int) nginxval.Policy {
	if uploadMB <= 0 || uploadMB > MaxUploadMB {
		uploadMB = defaultUploadMB
	}
	return nginxval.Policy{MaxBodyBytes: int64(uploadMB) << 20}
}

// ── files shared by all sites

// NginxShared are the files every vhost relies on: http.conf goes into nginx.conf's http
// block, fastcgi.conf into every PHP location.
func (p Paths) NginxShared() map[string][]byte {
	return map[string][]byte{
		p.NginxDir + "/http.conf":    []byte(managed + nginxHTTP),
		p.NginxDir + "/fastcgi.conf": []byte(managed + nginxFastCGI),
	}
}

const nginxHTTP = `
server_tokens off;
server_names_hash_bucket_size 512;
server_names_hash_max_size 8192;
types_hash_max_size 4096;
index index.php index.html;

# Each site's edge vhost sets its plan's limit; this is the largest there is.
client_max_body_size 129m;

ssl_protocols TLSv1.2 TLSv1.3;
ssl_session_cache shared:ultrapanel:20m;
ssl_session_timeout 1d;
ssl_session_tickets off;

gzip on;
gzip_vary on;
gzip_proxied any;
gzip_min_length 1024;
gzip_types text/plain text/css text/xml application/json application/javascript text/javascript application/xml application/rss+xml application/atom+xml image/svg+xml application/manifest+json;

# Room for the long cache tag headers of Drupal.
proxy_buffer_size 64k;
proxy_buffers 8 64k;
proxy_busy_buffers_size 128k;
proxy_connect_timeout 10s;
proxy_read_timeout 310s;
fastcgi_buffer_size 64k;
fastcgi_buffers 8 64k;
fastcgi_busy_buffers_size 128k;
fastcgi_read_timeout 305s;

# What sites send must not steer the edge, and what software they run is nobody's business.
proxy_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Buffering X-Accel-Charset;
fastcgi_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Buffering X-Accel-Charset;
proxy_hide_header X-Accel-Redirect;
proxy_hide_header X-Powered-By;
proxy_hide_header X-Generator;
proxy_hide_header X-Varnish;
proxy_hide_header Via;
proxy_hide_header Cache-Tags;
proxy_hide_header X-Drupal-Cache-Tags;
proxy_hide_header X-Drupal-Cache-Contexts;
proxy_hide_header X-Drupal-Cache-Max-Age;

# The origin speaks plain HTTP; the edge says how the visitor came.
map $http_x_forwarded_proto $ultrapanel_https {
    default "";
    https on;
}
map $http_x_forwarded_proto $ultrapanel_scheme {
    default http;
    https https;
}

# Names no site on this server has.
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    access_log off;
    location = ` + HealthPath + ` {
        return 204;
    }
    location / {
        return 404;
    }
}
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
}
server {
    listen ` + OriginNginxAddr + ` default_server;
    server_name _;
    access_log off;
    location = ` + HealthPath + ` {
        return 204;
    }
    # 503 and not 404: a site can be asked for in the moment before a reload has taken
    # effect, and Varnish keeps a 404.
    location / {
        return 503;
    }
}

# Varnish, or the account's web server itself while Varnish is down.
upstream ultrapanel_cached_nginx {
    server ` + VarnishAddr + ` max_fails=1 fail_timeout=5s;
    server ` + OriginNginxAddr + ` backup;
}
upstream ultrapanel_cached_apache {
    server ` + VarnishAddr + ` max_fails=1 fail_timeout=5s;
    server ` + OriginApacheAddr + ` backup;
}
# Only when the connection fails: a slow page must not run twice.
proxy_next_upstream error;
`

const nginxFastCGI = `
fastcgi_param QUERY_STRING $query_string;
fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param CONTENT_TYPE $content_type;
fastcgi_param CONTENT_LENGTH $content_length;
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
fastcgi_param SCRIPT_NAME $fastcgi_script_name;
fastcgi_param REQUEST_URI $request_uri;
fastcgi_param DOCUMENT_URI $document_uri;
fastcgi_param DOCUMENT_ROOT $document_root;
fastcgi_param SERVER_PROTOCOL $server_protocol;
fastcgi_param REQUEST_SCHEME $ultrapanel_scheme;
fastcgi_param HTTPS $ultrapanel_https if_not_empty;
fastcgi_param GATEWAY_INTERFACE CGI/1.1;
fastcgi_param SERVER_SOFTWARE nginx;
fastcgi_param REMOTE_ADDR $remote_addr;
fastcgi_param REMOTE_PORT $remote_port;
fastcgi_param SERVER_ADDR $server_addr;
fastcgi_param SERVER_PORT 443;
fastcgi_param SERVER_NAME $host;
fastcgi_param REDIRECT_STATUS 200;
# A visitor's Proxy header must not become PHP's HTTP_PROXY setting.
fastcgi_param HTTP_PROXY "";
`

// ── the edge

var edgeTmpl = template.Must(template.New("edge").Parse(managed + `
{{- define "acme"}}
    # Certificates: always answered here, never by the site.
    location ^~ /.well-known/acme-challenge/ {
        root {{.ACME}};
        default_type text/plain;
        try_files $uri =404;
    }
{{- end}}
server {
    listen 80;
    listen [::]:80;
    server_name {{.Names}};
    access_log {{.Log}}.access.log combined;
    error_log {{.Log}}.error.log warn;
{{- template "acme" .}}
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name {{.Names}};
    ssl_certificate {{.Cert}};
    ssl_certificate_key {{.Key}};
    access_log {{.Log}}.access.log combined;
    error_log {{.Log}}.error.log warn;
{{- if .HSTS}}
    add_header Strict-Transport-Security "max-age=31536000" always;
{{- end}}
{{- template "acme" .}}
{{- if .Suspended}}

    # Every address shows the page, and 503 keeps search engines from dropping the site.
    root {{.SuspendedDir}};
    error_page 503 /index.html;
    location = /index.html {
        internal;
    }
    location / {
        return 503;
    }
{{- else if .Redirect}}

    location / {
        return 301 {{.Redirect}};
    }
{{- else}}

    client_max_body_size {{.BodyMB}}m;
    location / {
        proxy_pass http://{{.Upstream}};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        # Whatever a visitor sends in these headers is replaced: the servers behind this one
        # trust them.
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header Forwarded "";
        proxy_set_header Proxy "";
        proxy_set_header X-UltraPanel-Account "{{.Account}}";
        proxy_set_header X-UltraPanel-Purge "";
    }
{{- end}}
}
`))

// RenderEdge renders the public vhost of one site: TLS, certificate checks, and passing
// requests on to Varnish (viaVarnish) or straight to the account's web server.
func (p Paths) RenderEdge(s Site, a Account, viaVarnish bool) ([]byte, error) {
	a = a.withDefaults()
	if err := p.check(s, a); err != nil {
		return nil, err
	}
	upstream := map[string]string{Nginx: OriginNginxAddr, Apache: OriginApacheAddr}[a.WebServer]
	if viaVarnish {
		upstream = "ultrapanel_cached_" + a.WebServer
	}
	cert, key := p.CertFiles(s.Name)
	var b bytes.Buffer
	err := edgeTmpl.Execute(&b, map[string]any{
		"Names": strings.Join(s.Names(), " "), "Log": p.LogDir + "/" + s.Name, "ACME": p.ACMEWebroot,
		"Cert": cert, "Key": key, "HSTS": s.HSTS && !s.Suspended, "Suspended": s.Suspended, "SuspendedDir": p.SuspendedDir,
		"Redirect": s.RedirectTo, "Upstream": upstream, "Account": a.ID,
		"BodyMB": a.UploadMB + 1, // PHP's limit is on the file; the form around it needs room too
	})
	return b.Bytes(), err
}

func (p Paths) check(s Site, a Account) error {
	if err := errors.Join(s.Validate(), a.Validate()); err != nil {
		return err
	}
	if s.UID != a.UID {
		return invalid("the site isn't this account's")
	}
	for _, d := range []string{p.TenantRoot, p.CertDir, p.ACMEWebroot, p.NginxDir, p.ApacheDir, p.TenantRunDir, p.LogDir, p.SuspendedDir} {
		if !validHostPath(d) {
			return invalid("path %q in the agent's settings", d)
		}
	}
	return nil
}

// ── Nginx as the origin

// noPHPDirs is where uploads go. A PHP file there is an attack, not a page.
const noPHPDirs = `(wp-content/uploads|sites/[^/]+/(files|private))`

var originNginxTmpl = template.Must(template.New("origin-nginx").Parse(managed + `server {
    listen ` + OriginNginxAddr + `;
    server_name {{.Names}};
    root {{.Docroot}};
    access_log off;
    error_log {{.Log}}.origin.error.log warn;
    # Only this server's own Nginx and Varnish connect here, and they say who the visitor is.
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Real-IP;
    absolute_redirect off;
    # A link to something that isn't the tenant's own leads nowhere.
    disable_symlinks if_not_owner from={{.Home}};

    # The panel's own rules. Nginx takes the first regular expression that matches, so these
    # come before the site's rules, which can't get PHP or hidden files into their hands.
{{range .Guards}}    {{.}}
{{end}}
{{- if .Rules}}
    # The site's own rules, checked and written again by the panel.
{{.Rules}}
{{- end}}
{{- if .Root}}
    location / {
        {{.Fallback}}
    }
{{- end}}
}
`))

// guards are the locations that decide about PHP and hidden files. They stand at the top of
// the vhost, and again inside each ^~ location of the site's rules, because Nginx doesn't
// look at the outer ones there.
func (p Paths) guards(s Site) []string {
	out := []string{
		`location ~ (^|/)\.(?!well-known/) {`,
		`    return 404;`,
		`}`,
		`location ~* (^|/)` + noPHPDirs + `/.*\.(php[0-9s]?|phtml|phar)(/|$) {`,
		`    return 403;`,
		`}`,
	}
	if s.PHPVersion != "" {
		out = append(out,
			`location ~ \.php(/|$) {`,
			`    fastcgi_split_path_info ^(.+?\.php)(/.*)?$;`,
			`    set $ultrapanel_path_info $fastcgi_path_info;`,
			`    try_files $fastcgi_script_name =404;`,
			`    include `+p.NginxDir+`/fastcgi.conf;`,
			`    fastcgi_param PATH_INFO $ultrapanel_path_info;`,
			`    fastcgi_pass unix:`+p.PHPSocket(s.UID, s.PHPVersion)+`;`,
			`}`)
	}
	return append(out,
		`location ~* \.(php[0-9s]?|phtml|phar)(/|$) {`,
		`    return 403;`,
		`}`)
}

// RenderOriginNginx renders the vhost with the site's files, PHP and own rules.
// errors.Is(err, ErrRules) is true when the rules are what is wrong.
func (p Paths) RenderOriginNginx(s Site, a Account) ([]byte, error) {
	a = a.withDefaults()
	if err := p.check(s, a); err != nil {
		return nil, err
	}
	rules, err := nginxval.Validate(s.NginxRules, RulesPolicy(a.UploadMB))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRules, err)
	}
	guards := p.guards(s)
	fallback := "try_files $uri $uri/ =404;"
	if s.PHPVersion != "" {
		fallback = "try_files $uri $uri/ /index.php$is_args$args;" // how WordPress, Drupal and others get their addresses
	}
	text := rules.Render(1, func(l nginxval.Location) []string {
		var add []string
		if l.Path == "/" && l.Modifier != "=" && !l.Has("try_files") && !l.Has("return") && !l.Has("rewrite") {
			add = append(add, fallback)
		}
		switch {
		case l.Modifier == "^~":
			add = append(add, guards...)
		case l.Modifier == "=" && strings.HasSuffix(l.Path, ".php"):
			if s.PHPVersion == "" {
				return append(add, "return 403;")
			}
			add = append(add, "include "+p.NginxDir+"/fastcgi.conf;", "fastcgi_pass unix:"+p.PHPSocket(s.UID, s.PHPVersion)+";")
		}
		return add
	})
	// The edge ends TLS, so $scheme is always http here.
	text = strings.ReplaceAll(text, "$scheme", "$ultrapanel_scheme")
	var b bytes.Buffer
	err = originNginxTmpl.Execute(&b, map[string]any{
		"Names": strings.Join(s.Names(), " "), "Docroot": p.Docroot(s), "Home": p.Home(s.UID), "Log": p.LogDir + "/" + s.Name,
		"Guards": guards, "Rules": text, "Fallback": fallback,
		"Root": !rules.HasLocation("/") && !rules.Has("try_files"),
	})
	return b.Bytes(), err
}

// LimitsByAddress reports whether the site's rules let only some addresses in. Varnish
// would answer before those rules are looked at, so such a site isn't cached.
func (s Site) LimitsByAddress(a Account) bool {
	if a.WebServer != Nginx || s.NginxRules == "" {
		return false
	}
	rules, err := nginxval.Validate(s.NginxRules, RulesPolicy(a.withDefaults().UploadMB))
	return err == nil && rules.LimitsByAddress()
}

// PreviewRules renders rules as they will be written, for the panel.
func PreviewRules(raw string, uploadMB int) (string, error) {
	return nginxval.ValidateAndRender(raw, RulesPolicy(uploadMB))
}
