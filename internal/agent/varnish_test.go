package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/webstack"
)

// fakeVarnish answers varnishadm and records every command.
type fakeVarnish struct {
	ran  []string
	list string // vcl.list output
	down bool
}

func (f *fakeVarnish) Run(_ context.Context, argv []string) (string, error) {
	f.ran = append(f.ran, strings.Join(argv, " "))
	if argv[0] != "varnishadm" {
		return "", nil
	}
	if f.down {
		return "", errors.New("no running Varnish")
	}
	if argv[1] == "vcl.list" {
		return f.list, nil
	}
	return "", nil
}

func (f *fakeVarnish) count(cmd string) (n int) {
	for _, r := range f.ran {
		if r == cmd {
			n++
		}
	}
	return n
}

func TestSiteCache(t *testing.T) {
	h := newHarness(t)
	h.addTenant(t, 100001)
	name := webstack.VCLName()
	v := &fakeVarnish{list: "active auto warm 0 boot"}
	h.r.Runner = v
	p := h.r.Paths
	conf := func(f string) string { b, _ := h.fs.ReadFile(f); return string(b) }
	apply := func(cache, suspended bool) (noCache bool) {
		t.Helper()
		v.ran = nil
		d := domain("example.com", "8.4", "www.example.com")
		d.Varnish, d.Suspended = cache, suspended
		cs, err := h.r.Apply(context.Background(), siteA, d, false)
		if err != nil || !cs[0].Status || cs[0].Type != "Ready" {
			t.Fatalf("%v %v", cs, err)
		}
		return len(cs) == 2 && cs[1].Type == "Cache" && !cs[1].Status
	}
	const ban, alias = "varnishadm ban obj.http.X-Cache-Host == example.com", "varnishadm ban obj.http.X-Cache-Host == www.example.com"
	load, use := "varnishadm vcl.load "+name+" /etc/varnish/ultrapanel.vcl", "varnishadm vcl.use "+name

	if conf(p.VCLFile) != string(webstack.VCL) {
		t.Fatal("VCL not written")
	}

	// On: our VCL replaces the one Varnish booted with; the cache is cleared before and after the reload.
	if apply(true, false) {
		t.Fatal("reported as unavailable")
	}
	if v.count(load) != 1 || v.count(use) != 1 || v.count(ban) != 2 || v.count(alias) != 2 {
		t.Fatalf("ran %q", v.ran)
	}
	reload := slices.Index(v.ran, "/usr/local/lsws/bin/lswsctrl reload")
	if i := slices.Index(v.ran, ban); i > reload || slices.Index(v.ran[reload:], ban) < 0 {
		t.Fatalf("order %q", v.ran)
	}
	if !strings.Contains(conf(p.VhconfFile("example.com")), "op-varnish") || !strings.Contains(conf(p.OriginConfFile("example.com")), "lsapi") ||
		!strings.Contains(conf(p.HTTPDConfig()), "listener ultrapanel-origin") {
		t.Fatal("not routed through Varnish")
	}

	// Loaded but not active: only used. Active: neither.
	v.list = "active auto warm 0 boot\navailable auto warm 0 " + name
	apply(true, false)
	if v.count(load) != 0 || v.count(use) != 1 {
		t.Fatalf("ran %q", v.ran)
	}
	v.list = "available auto cold 0 boot\nactive auto warm 0 " + name
	apply(true, false)
	if v.count(load) != 0 || v.count(use) != 0 {
		t.Fatalf("ran %q", v.ran)
	}

	// Varnish gone: the site is served directly and says so.
	v.down = true
	if !apply(true, false) || strings.Contains(conf(p.VhconfFile("example.com")), "op-varnish") {
		t.Fatal("still routed to a dead Varnish")
	}
	// Suspended or off: Varnish isn't involved, whatever its state.
	for _, c := range [][2]bool{{true, true}, {false, false}} {
		if apply(c[0], c[1]) || slices.ContainsFunc(v.ran, func(s string) bool { return strings.HasPrefix(s, "varnishadm") }) ||
			h.fs.Exists(p.OriginConfFile("example.com")) || strings.Contains(conf(p.HTTPDConfig()), "origin") {
			t.Fatalf("%v left traces: %q", c, v.ran)
		}
	}
}
