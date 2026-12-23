package webstack

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/webstack/nginxval"
)

const (
	id1  = "0190aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee"
	id2  = "0190aaaa-bbbb-7ccc-8ddd-ffffffffffff"
	acct = "0190cccc-bbbb-7ccc-8ddd-eeeeeeeeeeee"
)

var token = strings.Repeat("0123456789abcdef", 4)

func site() Site {
	return Site{ID: id1, UID: 100001, Name: "example.com", Aliases: []string{"www.example.com"},
		Docroot: "public_html", PHPVersion: "8.4", HSTS: true}
}

func account() Account { return Account{ID: acct, UID: 100001, WebServer: Nginx, UploadMB: 64} }

func text(t *testing.T) func([]byte, error) string {
	return func(b []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

func check(t *testing.T, name, conf string, has, lacks []string) {
	t.Helper()
	for _, w := range has {
		if !strings.Contains(conf, w) {
			t.Errorf("%s lacks %q\n%s", name, w, conf)
		}
	}
	for _, w := range lacks {
		if strings.Contains(conf, w) {
			t.Errorf("%s has %q\n%s", name, w, conf)
		}
	}
}

func TestValidation(t *testing.T) {
	if err := errors.Join(site().Validate(), account().Validate(), Account{ID: acct, UID: MinUID}.Validate()); err != nil {
		t.Fatal(err)
	}
	badSites := []func(*Site){
		func(s *Site) { s.UID = 0 },
		func(s *Site) { s.Name = "Example.com" },
		func(s *Site) { s.Name = "example.com\n}" },
		func(s *Site) { s.Docroot = "../etc" },
		func(s *Site) { s.Docroot = "public_html/../../etc" },
		func(s *Site) { s.Docroot = "/etc" },
		func(s *Site) { s.Docroot = "a/.ssh" },
		func(s *Site) { s.Docroot = "a b" },
		func(s *Site) { s.PHPVersion = "8.4 }" },
		func(s *Site) { s.RedirectTo = "http://plain.example" },
		func(s *Site) { s.RedirectTo = "https://x.example/a b" },
		func(s *Site) { s.RedirectTo = "https://x.example/$uri" },
		func(s *Site) { s.RedirectTo = "https://x.example/;}" },
		func(s *Site) { s.Aliases = []string{"example.com"} },
		func(s *Site) { s.Aliases = []string{"bad_alias.com"} },
		func(s *Site) { s.ID = "x" },
		func(s *Site) { s.WAF = "On" },
		func(s *Site) { s.WAFExcept = []uint32{901100} },
		func(s *Site) { s.WAFExcept = []uint32{949110} },
		func(s *Site) { s.WAFExcept = slices.Repeat([]uint32{942100}, 51) },
	}
	p := DefaultPaths()
	for i, mutate := range badSites {
		s := site()
		mutate(&s)
		for _, render := range []func(Site, Account) ([]byte, error){p.RenderOriginNginx, p.RenderOriginApache,
			func(s Site, a Account) ([]byte, error) { return p.RenderEdge(s, a, false) }} {
			if _, err := render(s, account()); !errors.Is(err, ErrInvalid) {
				t.Errorf("site case %d accepted: %+v", i, s)
			}
		}
	}
	badAccounts := []func(*Account){
		func(a *Account) { a.ID = "x" },
		func(a *Account) { a.UID = 99999 },
		func(a *Account) { a.UID = MinUID + MaxTenants },
		func(a *Account) { a.WebServer = "caddy" },
		func(a *Account) { a.RedisMB = 31 },
		func(a *Account) { a.RedisMB = 4097 },
		func(a *Account) { a.PHPChildren = 201 },
		func(a *Account) { a.PHPChildren = -1 },
		func(a *Account) { a.UploadMB = 129 },
		func(a *Account) { a.MemoryMB = -1 },
		func(a *Account) { a.Varnish.Preset = "joomla" },
	}
	for i, mutate := range badAccounts {
		a := account()
		mutate(&a)
		if a.Validate() == nil {
			t.Errorf("account case %d accepted: %+v", i, a)
		}
		if _, err := p.RenderPHPConf(a, "8.4"); !errors.Is(err, ErrInvalid) {
			t.Errorf("account case %d rendered", i)
		}
	}
	other := account()
	other.UID = 100002
	if _, err := p.RenderEdge(site(), other, false); err == nil {
		t.Error("a site rendered for another account")
	}
	for _, ok := range []string{"public_html", "sites/shop.example.com/public", "app/web"} {
		if !ValidDocroot(ok) {
			t.Errorf("rejected docroot %q", ok)
		}
	}
	if !ValidRedirect("https://new.example.com/path/x-y") {
		t.Error("rejected a good redirect")
	}
}

func TestEdge(t *testing.T) {
	p, get := DefaultPaths(), text(t)
	a := account()
	direct := get(p.RenderEdge(site(), a, false))
	common := []string{
		"server_name example.com www.example.com;", "http2 on;",
		"ssl_certificate_key /etc/ultrapanel/certs/example.com/privkey.pem;",
		`add_header Strict-Transport-Security "max-age=31536000" always;`,
		"return 301 https://$host$request_uri;",
		"client_max_body_size 65m;",
		"proxy_set_header Host $host;",
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		`proxy_set_header X-UltraPanel-Account "` + acct + `";`,
		`proxy_set_header X-UltraPanel-Purge "";`,
	}
	check(t, "direct edge", direct, append(common, "proxy_pass http://127.0.0.1:8081;"), []string{"cached", "8082", "fastcgi", token})
	if strings.Count(direct, "location ^~ /.well-known/acme-challenge/ {") != 2 {
		t.Error("certificate checks must be answered on both ports")
	}
	check(t, "cached edge", get(p.RenderEdge(site(), a, true)), append(common, "proxy_pass http://ultrapanel_cached_nginx;"), []string{"8081", "8082"})
	a.WebServer = Apache
	check(t, "Apache edge", get(p.RenderEdge(site(), a, false)), append(common, "proxy_pass http://127.0.0.1:8082;"), []string{"cached", "8081"})

	// A site's rules never reach the edge.
	ruled := site()
	ruled.NginxRules = "autoindex on;"
	if get(p.RenderEdge(ruled, account(), false)) != direct {
		t.Error("rules changed the edge")
	}

	sus, red := site(), site()
	sus.Suspended, sus.RedirectTo = true, "https://other.example.com/"
	check(t, "suspended", get(p.RenderEdge(sus, a, false)), []string{"root /var/lib/ultrapanel/suspended;", "return 503;", "acme-challenge"},
		[]string{"proxy_pass", "other.example.com", "Strict-Transport"})
	red.RedirectTo = "https://other.example.com/"
	check(t, "redirect", get(p.RenderEdge(red, a, false)), []string{"return 301 https://other.example.com/;", "acme-challenge"}, []string{"proxy_pass"})
}

func TestOriginNginx(t *testing.T) {
	p, get := DefaultPaths(), text(t)
	s := site()
	s.NginxRules = "location ~* \\.css$ { expires 30d; }\nreturn 301 $scheme://x.example/; # why\n"
	conf := get(p.RenderOriginNginx(s, account()))
	check(t, "origin", conf, []string{
		"listen 127.0.0.1:8081;", "root /srv/tenants/100001/public_html;", "real_ip_header X-Real-IP;", "set_real_ip_from 127.0.0.1;",
		"disable_symlinks if_not_owner from=/srv/tenants/100001;",
		"fastcgi_pass unix:/run/ultrapanel/tenants/100001/php-fpm/php84.sock;",
		"try_files $uri $uri/ /index.php$is_args$args;",
		"return 301 $ultrapanel_scheme://x.example/;",
	}, []string{"# why", "ssl", "listen 80"})
	// The order is what keeps PHP and hidden files out of a site's rules' reach.
	order := []string{`location ~ (^|/)\.(?!well-known/)`, `location ~ \.php(/|$)`, `location ~* \.(php[0-9s]?|phtml|phar)(/|$)`, `location ~* \.css$`, "location / {"}
	last := -1
	for _, l := range order {
		i := strings.Index(conf, l)
		if i <= last {
			t.Fatalf("%s is in the wrong place (%d after %d):\n%s", l, i, last, conf)
		}
		last = i
	}

	// ^~ and = locations are chosen before any regular expression, so the panel's go inside.
	s.NginxRules = "location ^~ /blog/ { deny all; }\nlocation = /x.php { allow 10.0.0.1; deny all; }\nlocation / { expires 1h; }\nlocation = /y { etag on; }"
	conf = get(p.RenderOriginNginx(s, account()))
	blog := conf[strings.Index(conf, "location ^~ /blog/"):strings.Index(conf, "location = /x.php")]
	check(t, "^~ location", blog, []string{"deny all;", `location ~ (^|/)\.(?!well-known/)`, `location ~ \.php(/|$)`, "fastcgi_pass"}, nil)
	x := conf[strings.Index(conf, "location = /x.php"):strings.Index(conf, "location / {")]
	check(t, "= location of a script", x, []string{"allow 10.0.0.1;", "fastcgi_pass"}, nil)
	root := conf[strings.Index(conf, "location / {"):strings.Index(conf, "location = /y")]
	check(t, "location /", root, []string{"expires 1h;", "try_files $uri $uri/ /index.php"}, nil)
	if strings.Count(conf, "location / {") != 1 || strings.Contains(conf[strings.Index(conf, "location = /y"):], "fastcgi") {
		t.Errorf("rules:\n%s", conf)
	}

	static := s
	static.PHPVersion = ""
	conf = get(p.RenderOriginNginx(static, account()))
	check(t, "static", conf, []string{"try_files $uri $uri/ =404;"}, []string{"fastcgi", "index.php"})
	if x := conf[strings.Index(conf, "location = /x.php"):]; !strings.Contains(x[:strings.Index(x, "}")], "return 403;") {
		t.Error("a static site would show a script's source")
	}

	s.NginxRules = "etag on;\nalias /etc;"
	_, err := p.RenderOriginNginx(s, account())
	var lines nginxval.Errors
	if !errors.Is(err, ErrRules) || !errors.Is(err, ErrInvalid) || !errors.As(err, &lines) || lines[0].Line != 2 {
		t.Errorf("bad rules: %v", err)
	}
	small := account()
	small.UploadMB = 10
	s.NginxRules = "client_max_body_size 20m;"
	if _, err := p.RenderOriginNginx(s, small); !errors.Is(err, ErrRules) {
		t.Errorf("over the plan's upload size: %v", err)
	}

	s.NginxRules = "location /admin { allow 10.0.0.1; deny all; }"
	if !s.LimitsByAddress(account()) {
		t.Error("a site that lets only some addresses in must not be cached")
	}
	a := account()
	a.WebServer = Apache
	if s.LimitsByAddress(a) {
		t.Error("the rules aren't used on Apache")
	}
}

func TestSharedFiles(t *testing.T) {
	p := DefaultPaths()
	h := string(p.NginxShared()["/etc/nginx/ultrapanel/http.conf"])
	check(t, "http.conf", h, []string{"listen 127.0.0.1:8081 default_server;", "ssl_reject_handshake on;", "location = /__ultrapanel_healthz {",
		"ssl_protocols TLSv1.2 TLSv1.3;", "proxy_ignore_headers X-Accel-Redirect",
		"upstream ultrapanel_cached_apache {\n    server 127.0.0.1:6081 max_fails=1 fail_timeout=5s;\n    server 127.0.0.1:8082 backup;\n}"}, nil)
	check(t, "fastcgi.conf", string(p.NginxShared()["/etc/nginx/ultrapanel/fastcgi.conf"]), []string{`fastcgi_param HTTP_PROXY "";`, "$ultrapanel_https"}, nil)
	m := string(p.ApacheShared()["/etc/httpd/ultrapanel/main.conf"])
	check(t, "main.conf", m, []string{"Listen 127.0.0.1:8082\n", "RemoteIPInternalProxy 127.0.0.1\n", "AllowOverride None", "Require all denied",
		`RedirectMatch 204 "^/__ultrapanel_healthz$"`}, []string{"Listen 80", "RemoteIPTrustedProxy"})
	check(t, "waf.conf", string(p.ApacheShared()["/etc/httpd/ultrapanel/waf.conf"]),
		[]string{"\nSecRuleEngine Off\n", "\nInclude /etc/httpd/modsecurity.d/crs-setup.conf\nInclude /usr/share/mod_modsecurity_crs/rules/*.conf\n", "\nSecAuditLogParts AHZ\n"}, []string{"{setup}", "{rules}"})
}

func TestOriginApache(t *testing.T) {
	p, get := DefaultPaths(), text(t)
	s, a := site(), account()
	a.WebServer = Apache
	s.WAF, s.WAFExcept = "on", []uint32{942100, 911100}
	conf := get(p.RenderOrigin(s, a))
	check(t, "vhost", conf, []string{
		"<VirtualHost 127.0.0.1:8082>", "ServerName https://example.com:443\n", "ServerAlias www.example.com\n",
		`DocumentRoot "/srv/tenants/100001/public_html"`, "AllowOverride None", "Options SymLinksIfOwnerMatch", "FallbackResource /index.php",
		`SetHandler "proxy:unix:/run/ultrapanel/tenants/100001/php-fpm/php84.sock|fcgi://localhost/"`,
		`RedirectMatch 404 "(^|/)\.(?!well-known/)"`,
		"SecRuleEngine On\n        SecAuditLog \"/var/log/ultrapanel/web/example.com.firewall.log\"\n        SecRuleRemoveById 942100\n        SecRuleRemoveById 911100\n",
	}, []string{"Indexes", "FollowSymLinks", "AllowOverride All"})
	s.WAF = "detect"
	check(t, "detect", get(p.RenderOrigin(s, a)), []string{"SecRuleEngine DetectionOnly"}, nil)
	s.WAF, s.PHPVersion = "off", ""
	check(t, "static", get(p.RenderOrigin(s, a)), []string{"DirectoryIndex index.html\n", `(php[0-9s]?|phtml|phar)$">`},
		[]string{"SetHandler", "FallbackResource", "security2"})
	if s.WAF, s.Suspended = "on", true; s.Firewalled() {
		t.Error("the suspended page has nothing to protect")
	}
}

func varnishAccount(id string) AccountVarnishConfig {
	return AccountVarnishConfig{AccountID: id, WebServer: Nginx, VarnishSettings: VarnishSettings{Enabled: true, PurgeToken: token}}
}

func TestTenantsVCL(t *testing.T) {
	get := text(t)
	empty := get(RenderTenantsVCL(nil))
	check(t, "no accounts", empty, []string{
		"sub ultrapanel_route_account {\n\treturn (synth(404, \"Not found\"));\n}", "sub ultrapanel_verify_purge_token {\n\n}", "sub ultrapanel_account_ttl {\n\n}",
	}, []string{"Authorized"})

	b, c := varnishAccount("bbb"), varnishAccount("ccc")
	a := varnishAccount("aaa")
	a.WebServer, a.Preset, a.DefaultTTLSeconds = Apache, PresetWordPress, 600
	a.CustomBypassPaths, a.CustomBypassCookies = []string{"/api.v1/", "/app"}, []string{"my.cart", "x"}
	b.Preset = PresetDrupal11
	c.Enabled = false
	want := `sub ultrapanel_route_account {
	if (req.http.X-UltraPanel-Account == "aaa") {
		set req.backend_hint = origin_apache;
		set req.http.X-UltraPanel-Preset = "wordpress";
		if (req.url ~ "^(/api\.v1|/app)(/|\?|$)") {
			return (pass);
		}
		if (req.http.Cookie ~ "(^|;\s*)(my\.cart|x)=") {
			return (pass);
		}
	} else if (req.http.X-UltraPanel-Account == "bbb") {
		set req.backend_hint = origin_nginx;
		set req.http.X-UltraPanel-Preset = "drupal11";
	} else if (req.http.X-UltraPanel-Account == "ccc") {
		set req.backend_hint = origin_nginx;
		return (pass);
	} else {
		return (synth(404, "Not found"));
	}
}

sub ultrapanel_verify_purge_token {
	if (req.http.X-UltraPanel-Account == "aaa" && req.http.X-UltraPanel-Purge == "` + token + `") {
		set req.http.X-UltraPanel-Authorized = "yes";
	} else if (req.http.X-UltraPanel-Account == "bbb" && req.http.X-UltraPanel-Purge == "` + token + `") {
		set req.http.X-UltraPanel-Authorized = "yes";
	}
}

sub ultrapanel_account_ttl {
	if (bereq.http.X-UltraPanel-Account == "aaa") {
		set beresp.ttl = 600s;
	} else if (bereq.http.X-UltraPanel-Account == "bbb") {
		set beresp.ttl = 300s;
	}
}
`
	out := get(RenderTenantsVCL([]AccountVarnishConfig{c, a, b}))
	if !strings.HasSuffix(out, want) {
		t.Errorf("tenants.vcl:\n%s", out)
	}
	if out != get(RenderTenantsVCL([]AccountVarnishConfig{b, c, a})) {
		t.Error("the order of the accounts shows")
	}
	if VCLName([]byte(out)) == VCLName([]byte(empty)) || !strings.HasPrefix(VCLName(nil), VCLPrefix) {
		t.Error("names")
	}

	many := func(s string) []string { return slices.Repeat([]string{s}, 21) }
	for name, mutate := range map[string]func(*AccountVarnishConfig){
		"account":      func(a *AccountVarnishConfig) { a.AccountID = `a" || true` },
		"short id":     func(a *AccountVarnishConfig) { a.AccountID = "ab" },
		"web server":   func(a *AccountVarnishConfig) { a.WebServer = "caddy" },
		"token":        func(a *AccountVarnishConfig) { a.PurgeToken = strings.Repeat("z", 64) },
		"token length": func(a *AccountVarnishConfig) { a.PurgeToken = "abcd" },
		"TTL low":      func(a *AccountVarnishConfig) { a.DefaultTTLSeconds = 9 },
		"TTL high":     func(a *AccountVarnishConfig) { a.DefaultTTLSeconds = 604801 },
		"preset":       func(a *AccountVarnishConfig) { a.Preset = "none\"" },
		"path quote":   func(a *AccountVarnishConfig) { a.CustomBypassPaths = []string{`/a") { return (hash); }`} },
		"path up":      func(a *AccountVarnishConfig) { a.CustomBypassPaths = []string{"/a/../b"} },
		"path query":   func(a *AccountVarnishConfig) { a.CustomBypassPaths = []string{"/a?b"} },
		"path line":    func(a *AccountVarnishConfig) { a.CustomBypassPaths = []string{"/a\n"} },
		"path bare":    func(a *AccountVarnishConfig) { a.CustomBypassPaths = []string{"a"} },
		"paths":        func(a *AccountVarnishConfig) { a.CustomBypassPaths = many("/a") },
		"cookie":       func(a *AccountVarnishConfig) { a.CustomBypassCookies = []string{`a=b"`} },
		"cookie space": func(a *AccountVarnishConfig) { a.CustomBypassCookies = []string{"a b"} },
		"cookies":      func(a *AccountVarnishConfig) { a.CustomBypassCookies = many("a") },
	} {
		x := varnishAccount("aaa")
		mutate(&x)
		if _, err := RenderTenantsVCL([]AccountVarnishConfig{x}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted", name)
		} else if strings.HasPrefix(name, "token") && strings.Contains(err.Error(), x.PurgeToken) {
			t.Errorf("%s: the error shows the token", name)
		}
	}
	if _, err := RenderTenantsVCL([]AccountVarnishConfig{b, a, b}); !errors.Is(err, ErrInvalid) {
		t.Error("an account twice")
	}
}

func TestMasterVCL(t *testing.T) {
	v := string(VCL)
	check(t, "default.vcl", v, []string{
		"vcl 4.1;", `.port = "` + strings.TrimPrefix(OriginNginxAddr, "127.0.0.1:") + `"`, `.port = "` + strings.TrimPrefix(OriginApacheAddr, "127.0.0.1:") + `"`,
		`include "/etc/varnish/tenants.vcl";`, `"GET ` + HealthPath + ` HTTP/1.1"`,
		"hash_data(req.http.X-UltraPanel-Account);", "unset resp.http.X-Account;", "unset resp.http.X-Cache-Tags;",
	}, []string{"C{"})
	// Every internal header is dropped before a request is routed.
	recv := v[strings.Index(v, "sub vcl_recv {"):]
	if strings.Index(recv, "unset req.http.X-UltraPanel-Authorized;") > strings.Index(recv, "call ultrapanel_verify_purge_token;") {
		t.Error("a visitor could claim to be authorized")
	}
}

func TestPurgeInputs(t *testing.T) {
	for in, ok := range map[string]bool{"/": true, "/a/b?x=1&y=2": true, "": false, "a": false, "/a b": false, "/a\n": false, `/a"`: false, "/é": false} {
		if ValidPurgeURL(in) != ok {
			t.Errorf("url %q", in)
		}
	}
	for in, ok := range map[string]bool{"^/blog/": true, `^/a(b|c)\.html$`: true, "^/a && obj.http.X-Account ~ .": false, "/blog": false, "^/(": false, "^/a\t": false, "": false} {
		if ValidPurgePattern(in) != ok {
			t.Errorf("pattern %q", in)
		}
	}
	if !ValidPurgePattern(PurgePrefix("/blog/a.b/")) || PurgePrefix("/a.b") != `^/a\.b` {
		t.Error("prefix")
	}
	if !ValidCacheTags([]string{"node:12", "config:system.site", "4xx-response"}) || ValidCacheTags(nil) || ValidCacheTags([]string{"a|b"}) ||
		ValidCacheTags([]string{"a b"}) || ValidCacheTags([]string{".*)"}) || ValidCacheTags(slices.Repeat([]string{"a"}, 101)) {
		t.Error("tags")
	}
}

func TestMCSLevel(t *testing.T) {
	for uid, want := range map[uint32]string{
		100000: "s0:c0,c1", 100001: "s0:c0,c2", 100002: "s0:c1,c2", 100003: "s0:c0,c3",
		MinUID + MaxTenants - 1: "s0:c1022,c1023",
	} {
		if got, err := MCSLevel(uid); err != nil || got != want {
			t.Errorf("%d: %s %v, want %s", uid, got, err, want)
		}
	}
	for _, uid := range []uint32{0, MinUID - 1, MinUID + MaxTenants, 1<<32 - 1} {
		if got, err := MCSLevel(uid); err == nil {
			t.Errorf("%d got %s", uid, got)
		}
	}
	seen := make(map[string]bool, MaxTenants)
	for n := uint32(0); n < MaxTenants; n++ {
		l, err := MCSLevel(MinUID + n)
		var a, b int
		fmt.Sscanf(l, "s0:c%d,c%d", &a, &b)
		if err != nil || seen[l] || a >= b || a < 0 || b > 1023 {
			t.Fatalf("%d: %q %v", n, l, err)
		}
		seen[l] = true
	}
}

func TestPHP(t *testing.T) {
	p, get := DefaultPaths(), text(t)
	p.MySQLSocketDir = "/run/mysqld"
	a := account()
	a.RedisMB, a.PHPChildren, a.MemoryMB, a.CPUMillicores = 64, 12, 1024, 1500
	a.Varnish = VarnishSettings{Enabled: true, PurgeToken: token}
	conf := get(p.RenderPHPConf(a, "8.4"))
	check(t, "php-fpm.conf", conf, []string{
		"listen = /run/php-fpm/php84.sock\n", "listen.mode = 0666\n", "pm = ondemand\n", "pm.max_children = 12\n", "clear_env = yes\n", "catch_workers_output = yes\n",
		"php_admin_value[open_basedir] = /srv/tenants/100001/:/tmp/:/run/redis/:/run/mysqld/\n",
		"php_admin_value[memory_limit] = 256M\n", "php_admin_value[upload_max_filesize] = 64M\n", "php_admin_value[post_max_size] = 65M\n",
		"msmtp -C /etc/ultrapanel/relay/msmtprc", "shell_exec", "proc_open", "pcntl_exec", "env[ULTRAPANEL_PURGE_TOKEN] = " + token + "\n",
	}, []string{"\nuser =", "\ngroup =", "<no value>"})
	unit := get(p.RenderPHPUnit(a, "8.4", []byte(conf)))
	level, _ := MCSLevel(a.UID)
	check(t, "PHP unit", unit, []string{
		"Description=UltraPanel PHP 8.4 for account " + acct, "Rootfs=/var/lib/ultrapanel/php-fpm/8.4\n", "Wants=up-redis.service\nAfter=up-redis.service\n",
		"UserNS=keep-id\n", "Network=pasta:--no-map-gw,", "ReadOnly=true\n", "NoNewPrivileges=true\n", "DropCapability=all\n",
		"SecurityLabelType=container_t\nSecurityLabelLevel=" + level + "\n", "PidsLimit=56\n", "TasksMax=56\n",
		"Volume=/srv/tenants/100001:/srv/tenants/100001:rw,nosuid,nodev\n",
		"Volume=/etc/ultrapanel/tenants/100001/php-fpm-84.conf:/etc/ultrapanel/php-fpm.conf:ro\n",
		"Volume=/etc/ultrapanel/relay/100001:/etc/ultrapanel/relay:ro\n", "Volume=/run/mysqld:/run/mysqld:ro\n",
		"Volume=/run/ultrapanel/tenants/100001/php-fpm:/run/php-fpm:rw,noexec,nosuid,nodev\n",
		"Volume=/run/ultrapanel/tenants/100001/redis:/run/redis:rw,noexec,nosuid,nodev\n",
		"HealthCmd=test -S /run/php-fpm/php84.sock\n", "StartLimitIntervalSec=0\n", "RestartMaxDelaySec=60\n", "MemoryMax=1024M\n", "MemoryHigh=921M\n", "CPUQuota=150%\n",
	}, []string{":Z", ":z", token, "Requires="})
	if unit == get(p.RenderPHPUnit(a, "8.4", []byte(conf+"x"))) {
		t.Error("a changed configuration must change the unit")
	}

	a.Varnish.Enabled = false
	if conf != get(p.RenderPHPConf(a, "8.4")) {
		t.Error("turning the cache on or off must not restart PHP")
	}
	a.RedisMB, a.MemoryMB, a.CPUMillicores = 0, 0, 0
	check(t, "without Redis or limits", get(p.RenderPHPUnit(a, "8.4", nil)), nil, []string{"redis", "MemoryMax", "CPUQuota"})
	a.MemoryMB = 256
	check(t, "a small plan", get(p.RenderPHPConf(a, "8.4")), []string{"[memory_limit] = 128M"}, nil)

	for _, v := range []string{"", "8", "8.4\n", "../8.4"} {
		if _, err := p.RenderPHPUnit(a, v, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("version %q accepted", v)
		}
	}
	for _, bad := range []string{"relative", "/a b", "/a/../b", "/a\nExec=x", "/a%h"} {
		q := p
		q.PHPRoot = bad
		if _, err := q.RenderPHPUnit(a, "8.4", nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("PHP root %q accepted", bad)
		}
		q = p
		q.MySQLSocketDir = bad
		if _, err := q.RenderPHPConf(a, "8.4"); !errors.Is(err, ErrInvalid) {
			t.Errorf("socket folder %q accepted", bad)
		}
	}
	if p.QuadletFile(100001, PHPUnit("8.4")) != "/etc/containers/systemd/users/100001/up-php-fpm-84.container" {
		t.Error(p.QuadletFile(100001, PHPUnit("8.4")))
	}
}

func TestRedis(t *testing.T) {
	p, get := DefaultPaths(), text(t)
	a := account()
	if _, err := p.RenderRedisConf(a); !errors.Is(err, ErrInvalid) {
		t.Error("rendered while off")
	}
	a.RedisMB = 64
	conf := get(p.RenderRedisConf(a))
	unit := get(p.RenderRedisUnit(a, []byte(conf)))
	check(t, "redis.conf", conf, []string{
		"port 0\n", "unixsocket /run/redis/redis.sock\n", "unixsocketperm 700\n", "save \"\"\n", "appendonly no\n", "maxmemory 64mb\n",
		"maxmemory-policy allkeys-lru\n", "maxclients 256\n", "timeout 300\n",
	}, nil)
	if unit == get(p.RenderRedisUnit(a, nil)) {
		t.Error("a changed configuration must change the unit")
	}
	level, _ := MCSLevel(a.UID)
	check(t, "Redis unit", unit, []string{
		"for account " + acct, "Rootfs=/var/lib/ultrapanel/redis/current\n", "Network=none\n", "UserNS=keep-id\n", "ReadOnly=true\n", "NoNewPrivileges=true\n",
		"DropCapability=all\n", "SecurityLabelLevel=" + level + "\n", "PidsLimit=32\n",
		"Exec=redis-server /etc/ultrapanel/redis.conf\n", "Volume=/etc/ultrapanel/tenants/100001/redis.conf:/etc/ultrapanel/redis.conf:ro\n",
		"Volume=/run/ultrapanel/tenants/100001/redis:/run/redis:rw,noexec,nosuid,nodev\n", "HealthCmd=redis-cli -s /run/redis/redis.sock ping\n",
		"MemoryHigh=112M\n", "MemoryMax=160M\n", "CPUQuota=100%\n", "TasksMax=32\n", "WantedBy=default.target\n",
	}, []string{":Z"})
	for _, c := range []string{"CONFIG", "DEBUG", "MODULE", "SAVE", "BGSAVE", "BGREWRITEAOF", "SHUTDOWN", "SLAVEOF", "REPLICAOF", "ACL"} {
		if !strings.Contains(conf, "\nrename-command "+c+` ""`+"\n") {
			t.Errorf("%s isn't disabled", c)
		}
	}
	if strings.Count(unit, "Volume=") != 2 {
		t.Error("Redis sees more than its socket")
	}
	tmp := get(p.RenderTmpfiles(100001))
	check(t, "tmpfiles", tmp, []string{"d /run/ultrapanel/tenants/100001/php-fpm 0710 100001 up-web -\n", "d /run/ultrapanel/tenants/100001/redis 0700 100001 100001 -\n",
		"container_file_t:" + level + "\n"}, nil)
}

func TestSnippets(t *testing.T) {
	check(t, "WordPress", WordPressRedis("My-Shop.example.com"), []string{
		"define('WP_REDIS_SCHEME', 'unix');\n", "define('WP_REDIS_PATH', '/run/redis/redis.sock');\n", "define('WP_REDIS_PREFIX', 'wp_my_shop_example_com:');\n"}, nil)
	check(t, "Drupal", DrupalRedis("shop.example.com"), []string{
		"$settings['redis.connection']['host'] = '/run/redis/redis.sock';\n", "$settings['cache_prefix'] = 'd11_shop_example_com_';\n",
		"$settings['cache']['bins']['config'] = 'cache.backend.chainedfast';\n"}, nil)
	if s := SiteSlug(`x'); evil('`); s != "x_evil" {
		t.Errorf("slug %q", s)
	}
	for _, r := range []string{WordPressRules, DrupalRules} {
		if _, err := PreviewRules(r, 64); err != nil {
			t.Errorf("the panel's own example is refused: %v", err)
		}
	}
}

func TestMSMTP(t *testing.T) {
	const pw = "Rel4y-password_0123456789abcdef"
	b, err := RenderMSMTP("mail1.example.net", "t100001@relay.invalid", pw)
	if err != nil || !strings.Contains(string(b), "\nhost mail1.example.net\nport 587\ntls on\ntls_starttls on\n") ||
		!strings.Contains(string(b), "\npassword "+pw+"\naccount default : relay\n") {
		t.Fatalf("%v\n%s", err, b)
	}
	for _, bad := range [][3]string{{"bad host", "u", pw}, {"m.example.net", "u\nhost x", pw}, {"m.example.net", "u", "short"}, {"m.example.net", "u", pw + " x"}} {
		if _, err := RenderMSMTP(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
