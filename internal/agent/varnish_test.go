package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
)

// TestOldVCLs: the two newest configurations stay loaded for a quick way back. What the
// agent didn't load is never discarded.
func TestOldVCLs(t *testing.T) {
	h := newHarness(t)
	h.tenant(t, tenantID, tenant(100001, withVarnish))
	h.site(t, siteA, domain("example.com", ""))
	var used []string
	for ttl := uint32(100); ttl < 106; ttl++ {
		s := tenant(100001, withVarnish)
		s.Varnish.DefaultTtlSeconds = ttl
		h.tenant(t, tenantID, s)
		used = append(used, h.host.active)
	}
	if want := append([]string{"boot"}, used[3:]...); !slices.Equal(h.host.vcls, want) {
		t.Fatalf("loaded %v, want %v", h.host.vcls, want)
	}
	// Back to an earlier one: it is used again, not loaded twice.
	s := tenant(100001, withVarnish)
	s.Varnish.DefaultTtlSeconds = 104
	h.tenant(t, tenantID, s)
	if h.host.active != used[4] || h.ran("varnishadm vcl.load "+used[4]+" /etc/varnish/default.vcl") {
		t.Fatalf("active %s, ran %q", h.host.active, h.host.ran)
	}
	// Varnish was restarted: it runs the same content under another name.
	h.host.vcls, h.host.active = []string{"boot"}, "boot"
	h.tenant(t, tenantID, s)
	if h.host.active != used[4] {
		t.Fatalf("after a restart: %s", h.host.active)
	}
}

func TestPurge(t *testing.T) {
	h := newHarness(t)
	var got []string
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-UltraPanel-Account") != tenantID || q.Header.Get("X-UltraPanel-Purge") != token {
			t.Errorf("headers %v", q.Header)
		}
		line := q.Method + " " + q.RequestURI + " host=" + q.Host
		for _, k := range []string{"X-Ban-Url", "X-Ban-Tags", "X-Ban-Host"} {
			if v := q.Header.Get(k); v != "" {
				line += " " + k + "=" + v
			}
		}
		got = append(got, strings.ReplaceAll(line, q.Context().Value(http.LocalAddrContextKey).(fmt.Stringer).String(), "varnish"))
		w.WriteHeader(code)
	}))
	defer srv.Close()
	h.r.VarnishURL = srv.URL
	svc := &Service{Roles: []string{"web"}, Sites: h.r, Log: quiet}
	h.tenant(t, tenantID, tenant(100001, withVarnish))
	h.tenant(t, otherID, tenant(100002))
	h.site(t, siteA, domain("example.com", "", "www.example.com"))

	req := func(host string) *agentv1.PurgeVarnishCacheRequest {
		return &agentv1.PurgeVarnishCacheRequest{TenantResourceId: tenantID, Host: host}
	}
	url := func(host, u string) *agentv1.PurgeVarnishCacheRequest {
		r := req(host)
		r.Target = &agentv1.PurgeVarnishCacheRequest_Url{Url: u}
		return r
	}
	pattern := func(host, p string) *agentv1.PurgeVarnishCacheRequest {
		r := req(host)
		r.Target = &agentv1.PurgeVarnishCacheRequest_UrlPattern{UrlPattern: p}
		return r
	}
	tags := func(tags ...string) *agentv1.PurgeVarnishCacheRequest {
		r := req("")
		r.Target = &agentv1.PurgeVarnishCacheRequest_Tags{Tags: &agentv1.CacheTags{Tags: tags}}
		return r
	}
	all := func(host string, on bool) *agentv1.PurgeVarnishCacheRequest {
		r := req(host)
		r.Target = &agentv1.PurgeVarnishCacheRequest_Everything{Everything: on}
		return r
	}
	ctx := context.Background()
	for _, c := range []struct {
		req  *agentv1.PurgeVarnishCacheRequest
		want []string
	}{
		{url("example.com", "/a/b?x=1&y=%20"), []string{"PURGE /a/b?x=1&y=%20 host=example.com", "PURGE /a/b?x=1&y=%20 host=www.example.com"}},
		{pattern("www.example.com", "^/blog/"), []string{"BAN / host=example.com X-Ban-Url=^/blog/", "BAN / host=www.example.com X-Ban-Url=^/blog/"}},
		{tags("node:12", "node_list"), []string{"BAN / host=varnish X-Ban-Tags=node:12 node_list"}},
		{all("", true), []string{"BAN / host=varnish"}},
		{all("example.com", true), []string{"BAN / host=example.com X-Ban-Host=example.com", "BAN / host=www.example.com X-Ban-Host=www.example.com"}},
	} {
		got = nil
		if _, err := svc.PurgeVarnishCache(ctx, c.req); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%v: %v\n got %q\nwant %q", c.req, err, got, c.want)
		}
	}

	got = nil
	for name, r := range map[string]*agentv1.PurgeVarnishCacheRequest{
		"someone else's site": url("other.example.net", "/"), "no site": url("", "/"), "pattern without a site": pattern("", "^/"),
		"space": url("example.com", "/a b"), "line": url("example.com", "/a\r\nX: y"), "relative": url("example.com", "a"),
		"open pattern": pattern("example.com", ".*"), "second ban": pattern("example.com", "^/ && x"), "tag": tags("a|b"), "no tags": tags(),
		"nothing": req("example.com"), "not everything": all("", false),
	} {
		if _, err := svc.PurgeVarnishCache(ctx, r); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	off := all("", true)
	off.TenantResourceId = otherID
	if _, err := svc.PurgeVarnishCache(ctx, off); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("cache off: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("refused, but Varnish got %q", got)
	}
	code = http.StatusForbidden
	if _, err := svc.PurgeVarnishCache(ctx, all("", true)); status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), token) {
		t.Errorf("Varnish refused: %v", err)
	}
	if _, err := h.r.Purge(ctx, &agentv1.PurgeVarnishCacheRequest{TenantResourceId: siteC}); !errors.Is(err, ErrNoCache) {
		t.Errorf("unknown tenant: %v", err)
	}
}
