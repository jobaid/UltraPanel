package agent

import (
	"context"
	"strings"
	"testing"
)

func TestSiteFirewall(t *testing.T) {
	h := newHarness(t)
	h.addTenant(t, 100001)
	p := h.r.Paths
	conf := func(f string) string { b, _ := h.fs.ReadFile(f); return string(b) }
	if !strings.Contains(conf(p.WAFConfFile()), "SecRuleEngine Off") || !strings.Contains(conf("/etc/logrotate.d/ultrapanel-firewall"), "/var/log/ultrapanel/web/*.firewall.log {\n\tsu nobody nobody") {
		t.Fatal("firewall files not written")
	}
	apply := func() (missing bool) {
		t.Helper()
		h.run.Ran = nil
		d := domain("example.com", "8.4")
		d.Waf, d.WafExceptions = "on", []uint32{942100}
		cs, err := h.r.Apply(context.Background(), siteA, d, false)
		if err != nil || cs[0].Type != "Ready" || !cs[0].Status {
			t.Fatalf("%v %v", cs, err)
		}
		return len(cs) == 2 && cs[1].Type == "Firewall" && !cs[1].Status
	}
	touch := []string{"runuser", "-u", "nobody", "--", "touch", "--", "/var/log/ultrapanel/web/example.com.firewall.log"}
	active := func() bool {
		a, b := strings.Contains(conf(p.VhconfFile("example.com")), "SecRuleRemoveById 942100"), strings.Contains(conf(p.HTTPDConfig()), "mod_security")
		if a != b || a != h.ran(touch...) {
			t.Fatalf("half set up: vhost %v, server %v, log %v", a, b, h.ran(touch...))
		}
		return a
	}

	// Every file is needed; without one the site is served and says it isn't protected.
	files := p.WAFFiles()
	for i := range files {
		if !apply() || active() {
			t.Fatalf("with %d of %d files: not reported, or half on", i, len(files))
		}
		h.fs.WriteFile(files[i], nil, 0o644)
	}
	if apply() || !active() {
		t.Fatal("installed, but not on")
	}
}
