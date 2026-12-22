package webstack

import (
	"errors"
	"strings"
	"testing"
)

const id1 = "0190aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee"

func site() Site {
	return Site{ID: id1, UID: 100001, Name: "example.com", Aliases: []string{"www.example.com"},
		Docroot: "public_html", PHPVersion: "8.4", HSTS: true}
}

func TestValidation(t *testing.T) {
	good := site()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*Site){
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
		func(s *Site) { s.RedirectTo = "https://x.example/\nRewriteRule" },
		func(s *Site) { s.Aliases = []string{"example.com"} },
		func(s *Site) { s.Aliases = []string{"bad_alias.com"} },
		func(s *Site) { s.ID = "x" },
	}
	for i, mutate := range bad {
		s := site()
		mutate(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d accepted: %+v", i, s)
		}
		if _, err := DefaultPaths().RenderVhconf(s, false); err == nil {
			t.Errorf("case %d rendered", i)
		}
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

func TestRenderVhconf(t *testing.T) {
	p := DefaultPaths()
	b, err := p.RenderVhconf(site(), false)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(b)
	for _, want := range []string{
		"docRoot                   $VH_ROOT/public_html",
		"address                 uds://run/ultrapanel/php/100001/lsphp84.sock",
		"add                     lsapi:lsphp84-t100001 php",
		"location                /var/lib/ultrapanel/acme-webroot/.well-known/acme-challenge/",
		"Strict-Transport-Security: max-age=31536000",
		"keyFile                 /etc/ultrapanel/certs/example.com/privkey.pem",
		"indexFiles              index.php, index.html",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("vhconf lacks %q\n%s", want, conf)
		}
	}

	static := site()
	static.PHPVersion, static.HSTS = "", false
	b, _ = p.RenderVhconf(static, false)
	if strings.Contains(string(b), "lsapi") || strings.Contains(string(b), "Strict-Transport") {
		t.Errorf("static site has PHP or HSTS:\n%s", b)
	}

	sus := site()
	sus.Suspended, sus.RedirectTo = true, "https://other.example.com/"
	b, _ = p.RenderVhconf(sus, false)
	if !strings.Contains(string(b), "docRoot                   /var/lib/ultrapanel/suspended") ||
		strings.Contains(string(b), "lsapi") || strings.Contains(string(b), "other.example.com") {
		t.Errorf("suspended site:\n%s", b)
	}

	red := site()
	red.RedirectTo = "https://other.example.com/"
	b, _ = p.RenderVhconf(red, false)
	if !strings.Contains(string(b), "RewriteRule ^(.*)$ https://other.example.com/ [R=301,L]") {
		t.Errorf("redirect missing:\n%s", b)
	}
}

func TestManagedSection(t *testing.T) {
	p := DefaultPaths()
	b := site()
	a := Site{ID: id1, UID: 100002, Name: "alpha.example", Docroot: "public_html"}
	managed, err := p.RenderManaged([]Site{b, a})
	if err != nil {
		t.Fatal(err)
	}
	m := string(managed)
	if !strings.HasPrefix(m, BeginMarker) || !strings.HasSuffix(m, EndMarker+"\n") {
		t.Fatalf("markers:\n%s", m)
	}
	if strings.Index(m, "virtualhost op-alpha.example") > strings.Index(m, "virtualhost op-example.com") {
		t.Error("not sorted")
	}
	if strings.Count(m, "map                     op-example.com example.com, www.example.com") != 2 {
		t.Errorf("maps:\n%s", m)
	}

	orig := "serverName x\n\nlistener Default {\n  address *:8088\n}\n"
	once, err := SpliceManaged([]byte(orig), managed)
	if err != nil || !strings.HasPrefix(string(once), orig) {
		t.Fatalf("append: %v\n%s", err, once)
	}
	again, _ := p.RenderManaged([]Site{a})
	twice, err := SpliceManaged(once, again)
	if err != nil || strings.Count(string(twice), BeginMarker) != 1 || strings.Contains(string(twice), "op-example.com") ||
		!strings.HasPrefix(string(twice), orig) {
		t.Fatalf("replace: %v\n%s", err, twice)
	}
	if _, err := SpliceManaged([]byte(BeginMarker+"\nbroken"), managed); err == nil {
		t.Fatal("accepted a block without END marker")
	}
	empty, _ := p.RenderManaged(nil)
	if !strings.Contains(string(empty), "listener ultrapanel-https") {
		t.Fatal("no listeners without sites")
	}
}

func TestQuadlet(t *testing.T) {
	p := DefaultPaths()
	b, err := p.RenderLSPHPQuadlet(100001, "8.4")
	if err != nil {
		t.Fatal(err)
	}
	q := string(b)
	for _, want := range []string{
		"Rootfs=/var/lib/ultrapanel/php/8.4", "Tmpfs=/srv/tenants:rw,",
		"ExecStartPre=/usr/bin/rm -f /run/ultrapanel/php/100001/lsphp84.sock\n", "chmod 0777 /run/ultrapanel/php/100001/lsphp84.sock ", "Exec=lsphp -b /run/php/lsphp84.sock",
		"Volume=/srv/tenants/100001:/srv/tenants/100001:rw", "Volume=/run/ultrapanel/php/100001:/run/php:rw",
		"DropCapability=all", "ReadOnly=true", "NoNewPrivileges=true", "Volume=/etc/ultrapanel/relay/100001:/etc/ultrapanel/relay:ro",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("quadlet lacks %q", want)
		}
	}
	if p.QuadletFile(100001, "8.4") != "/etc/containers/systemd/users/100001/lsphp84.container" {
		t.Error(p.QuadletFile(100001, "8.4"))
	}
	if _, err := p.RenderLSPHPQuadlet(0, "8.4"); err == nil {
		t.Error("uid 0 accepted")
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

func TestCachedSite(t *testing.T) {
	p := DefaultPaths()
	s := site()
	s.Varnish = true
	render := func(b []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	front, origin := render(p.RenderVhconf(s, true)), render(p.RenderOrigin(s))
	check := func(name, conf string, has, lacks []string) {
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
	check("front", front, []string{"address                 127.0.0.1:6081", "handler                 op-varnish", "Strict-Transport-Security",
		"RewriteCond %{HTTPS} !on", "acme-challenge/ {", "vhssl", "autoLoadHtaccess        0"}, []string{"lsapi", "HTTPS:on"})
	check("origin", origin, []string{"lsapi:lsphp84-t100001 php", "[E=HTTPS:on]", "autoLoadHtaccess        1", "example.com.origin.error.log"},
		[]string{"op-varnish", "Strict-Transport", "R=301", "vhssl", "acme-challenge", "accesslog"})

	direct := s
	direct.Varnish = false
	want := render(p.RenderVhconf(direct, false))
	if render(p.RenderVhconf(s, false)) != want || render(p.RenderVhconf(direct, true)) != want {
		t.Error("a site served without Varnish differs from one with the cache off")
	}
	sus, red := s, s
	sus.Suspended, red.RedirectTo = true, "https://other.example.com/"
	for _, x := range []Site{sus, red} {
		if x.Cached() || strings.Contains(render(p.RenderVhconf(x, true)), "op-varnish") {
			t.Errorf("proxied: %+v", x)
		}
	}

	m := render(p.RenderManaged([]Site{s, {ID: id1, UID: 100002, Name: "alpha.example", Docroot: "public_html"}}))
	check("managed", m, []string{"virtualhost op-example.com-origin {", "address                 127.0.0.1:8090",
		"map                     op-example.com-origin example.com, www.example.com"}, []string{"op-alpha.example-origin"})
	if m := render(p.RenderManaged([]Site{direct, sus})); strings.Contains(m, "origin") {
		t.Errorf("origin listener without a cached site:\n%s", m)
	}
	if !strings.Contains(string(VCL), `.port = "`+strings.TrimPrefix(originAddr, "127.0.0.1:")+`"`) {
		t.Error("the VCL's backend isn't the origin listener")
	}
}

func TestFirewall(t *testing.T) {
	p := DefaultPaths()
	s := site()
	s.WAF, s.WAFExcept = "on", []uint32{942100, 911100}
	render := func(b []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	on := render(p.RenderVhconf(s, false))
	want := "module mod_security {\n  modsecurity             on\n  modsecurity_rules       `\nSecRuleEngine On\n" +
		"SecAuditLog /var/log/ultrapanel/web/example.com.firewall.log\nSecRuleRemoveById 942100\nSecRuleRemoveById 911100\n  `\n"
	if !strings.Contains(on, want) {
		t.Errorf("vhconf lacks the firewall:\n%s", on)
	}
	s.WAF = "detect"
	if c := render(p.RenderVhconf(s, false)); !strings.Contains(c, "SecRuleEngine DetectionOnly") {
		t.Errorf("detect:\n%s", c)
	}
	managed := render(p.RenderManaged([]Site{s}))
	if !strings.Contains(managed, "modsecurity             off\n  modsecurity_rules_file  /etc/ultrapanel/waf/waf.conf") {
		t.Errorf("managed:\n%s", managed)
	}

	// Behind Varnish only the origin checks.
	s.Varnish = true
	if strings.Contains(render(p.RenderVhconf(s, true)), "mod_security") || !strings.Contains(render(p.RenderOrigin(s)), "mod_security") {
		t.Error("the firewall belongs on the origin vhost of a cached site")
	}

	off, sus, red := s, s, s
	off.WAF, sus.Suspended, red.RedirectTo = "off", true, "https://other.example.com/"
	for _, x := range []Site{off, sus, red} {
		if strings.Contains(render(p.RenderVhconf(x, false)), "mod_security") || strings.Contains(render(p.RenderManaged([]Site{x})), "mod_security") {
			t.Errorf("firewall on %+v", x)
		}
	}
	for _, bad := range []func(*Site){
		func(s *Site) { s.WAF = "On" },
		func(s *Site) { s.WAFExcept = []uint32{901100} },
		func(s *Site) { s.WAFExcept = []uint32{949110} },
		func(s *Site) {
			s.WAFExcept = make([]uint32, 51)
			for i := range s.WAFExcept {
				s.WAFExcept[i] = 942100
			}
		},
	} {
		x := s
		bad(&x)
		if x.Validate() == nil {
			t.Errorf("accepted %+v", x)
		}
	}
	for _, w := range []string{"\nSecRuleEngine Off\n", "\nInclude " + p.WAFDir + "/crs/crs-setup.conf\nInclude " + p.WAFDir + "/crs/rules/*.conf\n", "\nSecAuditLogParts AHZ\n"} {
		if !strings.Contains(string(WAFConf), w) {
			t.Errorf("waf.conf lacks %q", w)
		}
	}
}
