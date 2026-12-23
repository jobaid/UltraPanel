//go:build integration

package web

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

func TestIntegrationWebStack(t *testing.T) {
	var purges []*agentv1.PurgeVarnishCacheRequest
	var purgeErr error
	testPurge = func(_ context.Context, _ string, req *agentv1.PurgeVarnishCacheRequest) error {
		purges = append(purges, req)
		return purgeErr
	}
	defer func() { testPurge = nil }()
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const pass = "stack-test-pass-0123"
	hash, _ := auth.HashPassword(pass)
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, adminID, 0)
	must(err)
	var plan string
	must(db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
		SELECT 'Std', id, 10240, 1000, 1024, 5, 5 FROM feature_sets WHERE name = 'default' RETURNING id::text`).Scan(&plan))
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = array_remove(array_remove(features, 'varnish'), 'redis') WHERE name = 'default'`)
	must(err)
	account := func(user string) (id, site string) {
		id, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: user, Email: user + "@example.org", PasswordHash: hash, PlanID: plan, NodeID: node})
		must(err)
		site, err = db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: id, Name: user + ".example", Aliases: []string{"www." + user + ".example"}, PHPVersion: "8.4"})
		must(err)
		return id, site
	}
	alice, aliceSite := account("alice")
	bob, bobSite := account("bob")
	signIn := func(user, page string) (*client, string) {
		c := newClient(t, srv.URL)
		c.post("/login", url.Values{"username": {user}, "password": {pass}}, nil)
		_, body := c.get(page)
		return c, first(t, reCSRF, body)
	}
	ac, csrf := signIn("alice", "/my/web")
	post := func(path string, kv ...string) (int, string) {
		t.Helper()
		f := url.Values{"csrf_token": {csrf}}
		for i := 0; i < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		return ac.post(path, f, nil)
	}
	want := func(code, wantCode int, body, text string) {
		t.Helper()
		if code != wantCode || !strings.Contains(body, text) {
			if _, main, ok := strings.Cut(body, "<main"); ok {
				body = main[:min(len(main), 1500)]
			}
			t.Fatalf("got %d, want %d with %q in:\n%s", code, wantCode, text, body)
		}
	}
	settings := func(id string) paneldb.WebSettings {
		t.Helper()
		w, err := db.WebSettings(ctx, paneldb.AllAccounts, id)
		must(err)
		return w
	}
	bobBefore := settings(bob)

	// The web server. A foreign account in the form or the address changes nothing.
	code, body := post("/my/web/server", "server", "nginx", "account", bob, "id", bob)
	want(code, 200, body, "moving to Nginx")
	if settings(alice).WebServer != "nginx" || settings(bob).WebServer != "apache" {
		t.Fatal("wrong account switched")
	}
	code, body = post("/my/web/server", "server", "lighttpd")
	want(code, 422, body, "Choose Apache or Nginx")
	if code, _ := ac.post("/my/web/server", url.Values{"server": {"apache"}}, nil); code != 403 {
		t.Fatalf("no CSRF token → %d", code)
	}

	// The cache and Redis need the plan's feature to turn on, never to turn off.
	varnish := func(kv ...string) (int, string) {
		return post("/my/web/varnish", append([]string{"varnish", "on", "preset", "drupal11", "ttl", "600", "paths", "/shop\r\n/members", "cookies", "vip"}, kv...)...)
	}
	code, body = varnish()
	want(code, 403, body, "include the Varnish cache")
	code, body = post("/my/web/redis", "redis", "on", "memory", "64")
	want(code, 403, body, "include Redis")
	code, _ = varnish("varnish", "")
	want(code, 200, "", "")
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = features || ARRAY['varnish','redis'] WHERE name = 'default'`)
	must(err)
	for _, c := range [][]string{
		{"ttl", "5", "10 to 604800"}, {"ttl", "x", "10 to 604800"}, {"preset", "joomla", "what the sites run"}, {"paths", "../etc", "be left out of the cache"},
		{"paths", "/a\"; }", "be left out of the cache"}, {"cookies", "a|b", "the name of a cookie"}, {"paths", strings.Repeat("/a ", 21), "At most 20"},
	} {
		code, body = varnish(c[0], c[1])
		want(code, 422, body, c[2])
	}
	code, body = varnish()
	want(code, 200, body, "being applied")
	if w := settings(alice); !w.Varnish.Enabled || w.Varnish.Preset != "drupal11" || w.Varnish.TTL != 600 || len(w.Varnish.BypassPaths) != 2 || len(w.Varnish.BypassCookies) != 1 {
		t.Fatalf("saved %+v", w.Varnish)
	}
	code, body = post("/my/web/redis", "redis", "on", "memory", "4096")
	want(code, 422, body, "than the plan allows")
	code, body = post("/my/web/redis", "redis", "on", "memory", "1")
	want(code, 422, body, "at least 32")
	code, body = post("/my/web/redis", "redis", "on", "memory", "96")
	want(code, 200, body, "/run/redis/redis.sock")
	for _, s := range []string{"wp_alice_example:", "d11_alice_example_", `data-copy="wp-0"`, `data-copy="d11-0"`} {
		if !strings.Contains(body, s) {
			t.Errorf("no %q on the page", s)
		}
	}

	// Clearing: what the node gets, and what never reaches it.
	for _, c := range []struct{ kind, value, want string }{
		{"url", "https://WWW.alice.example/a%20b?x=1#top", `host:"alice.example" url:"/a%20b?x=1"`},
		{"url", "/", `host:"alice.example" url:"/"`},
		{"prefix", "/blog/v1.0", `host:"alice.example" url_pattern:"^/blog/v1\\.0"`},
		{"pattern", "^/blog/[0-9]+", `host:"alice.example" url_pattern:"^/blog/[0-9]+"`},
		{"tags", "node:12, config:system.site", `tags:{tags:"node:12" tags:"config:system.site"}`},
		{"all", "", `everything:true`},
	} {
		purges = nil
		code, body = post("/my/web/purge", "kind", c.kind, "site", aliceSite, "value", c.value)
		want(code, 200, body, "leared")
		if len(purges) != 1 || purges[0].TenantResourceId != alice {
			t.Fatalf("%s: %v", c.kind, purges)
		}
		got := strings.ReplaceAll(strings.ReplaceAll(purges[0].String(), "  ", " "), `tenant_resource_id:"`+alice+`" `, "")
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.kind, got, c.want)
		}
	}
	purges = nil
	for _, c := range [][3]string{
		{"url", bobSite, "/"}, {"url", aliceSite, "https://bob.example/"}, {"url", aliceSite, "/a b"}, {"pattern", aliceSite, ".*"},
		{"prefix", aliceSite, "blog"}, {"tags", aliceSite, "a|b"}, {"tags", aliceSite, ""}, {"everything", aliceSite, ""},
	} {
		if code, _ := post("/my/web/purge", "kind", c[0], "site", c[1], "value", c[2]); code != 422 {
			t.Errorf("%v → %d", c, code)
		}
	}
	if len(purges) != 0 {
		t.Fatalf("reached the node: %v", purges)
	}
	purgeErr = errors.New("the node is away")
	code, body = post("/my/web/purge", "kind", "all")
	want(code, 502, body, "the node is away")
	purgeErr = nil

	// Rules: errors name their line, checking stores nothing, and what is stored is what was checked.
	rules := "/my/sites/" + aliceSite + "/rules"
	stored := func() string {
		r, err := db.SiteRules(ctx, paneldb.AllAccounts, aliceSite)
		must(err)
		return r.Rules
	}
	code, body = post(rules, "action", "save", "rules", "etag on;\r\nalias /etc/;\r\n<script>;")
	want(code, 422, body, "Line 2:")
	if stored() != "" || !strings.Contains(body, "<code>alias /etc/;</code>") || !strings.Contains(body, `aria-invalid="true"`) || strings.Contains(body, "<script>\n") {
		t.Fatalf("bad rules stored, or shown badly:\n%s", body)
	}
	const good = "location /old { return 410; }"
	code, body = post(rules, "action", "check", "rules", good)
	want(code, 200, body, "What Nginx gets")
	if stored() != "" {
		t.Fatal("checking stored the rules")
	}
	code, body = post(rules, "action", "save", "rules", good)
	want(code, 200, body, "being applied")
	if stored() != good+"\n" {
		t.Fatalf("stored %q", stored())
	}
	if code, _ := post("/my/sites/"+bobSite+"/rules", "action", "save", "rules", good); code != 404 {
		t.Fatalf("another customer's rules → %d", code)
	}
	if code, _ := ac.get("/my/sites/" + bobSite + "/rules"); code != 404 {
		t.Fatalf("reading another customer's rules → %d", code)
	}
	for _, p := range []string{"/accounts/" + bob + "/web", "/r/accounts/" + bob + "/web"} {
		if code, body := ac.get(p); code == 200 && strings.Contains(body, "Web server of") {
			t.Errorf("a customer sees %s", p)
		}
	}
	for _, p := range []string{"server", "varnish", "redis", "purge"} {
		post("/accounts/"+bob+"/web/"+p, "server", "nginx", "varnish", "on", "preset", "none", "ttl", "60", "redis", "on", "memory", "64", "kind", "all")
	}
	if w := settings(bob); w.WebServer != "apache" || w.Varnish.Enabled || w.Redis.Enabled || w.Desired != bobBefore.Desired || len(purges) != 1 {
		t.Fatalf("a customer changed another's account: %+v", w)
	}

	// What the node says is shown: in full to the provider, in words to the customer. No
	// page shows a token, however it got into a message's way.
	sealed, err := db.VarnishToken(ctx, alice, func(p, _ []byte) ([]byte, error) { return append([]byte("sealed:"), p...), nil })
	must(err)
	token := strings.TrimPrefix(string(sealed), "sealed:")
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET conditions = '[{"type":"Redis","status":false,"message":"redis did not start"}]' WHERE id = $1`, alice)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE outbox SET last_error = 'httpd said no in /etc/httpd/x' WHERE resource_id = $1 AND delivered_at IS NULL`, alice)
	must(err)
	_, body = ac.get("/my/web")
	want(200, 200, body, "redis did not start")
	if !strings.Contains(body, "tries again by itself") || strings.Contains(body, "/etc/httpd") || strings.Contains(body, token) {
		t.Fatalf("the customer's page:\n%s", body)
	}
	admin, acsrf := signIn("admin", "/accounts/"+alice+"/web")
	_, body = admin.get("/accounts/" + alice + "/web")
	want(200, 200, body, "httpd said no in /etc/httpd/x")
	if strings.Contains(body, token) {
		t.Fatal("the admin's page shows the purge token")
	}
	if code, _ := admin.post("/accounts/"+alice+"/web/server", url.Values{"csrf_token": {acsrf}, "server": {"apache"}}, nil); code != 200 || settings(alice).WebServer != "apache" {
		t.Fatalf("admin → %d", code)
	}
	_, body = admin.get("/sites/" + aliceSite + "/rules")
	want(200, 200, body, "start working")
	if code, _ := admin.get("/accounts/not-an-id/web"); code != 404 {
		t.Fatalf("bad id → %d", code)
	}
	var events, leaks int
	must(db.Pool.QueryRow(ctx, `SELECT count(DISTINCT action), count(*) FILTER (WHERE details::text LIKE '%'||$1||'%') FROM audit_log
		WHERE action IN ('account.web_server_changed','account.varnish_changed','account.redis_changed','account.cache_cleared','site.rules_changed')`, token).Scan(&events, &leaks))
	if events != 5 || leaks != 0 {
		t.Fatalf("audit: %d kinds, %d with the token", events, leaks)
	}

	// Suspended: a customer changes nothing.
	must(db.SuspendAccount(ctx, paneldb.AllAccounts, alice, "test"))
	if code, _ := post("/my/web/server", "server", "nginx"); code == 200 || settings(alice).WebServer != "apache" {
		t.Fatalf("changed while suspended → %d", code)
	}
}
