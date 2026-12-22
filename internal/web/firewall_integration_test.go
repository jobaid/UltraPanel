//go:build integration

package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

func TestIntegrationSiteFirewall(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("waf-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, adminID, 0)
	must(err)
	var plan string
	must(db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
		SELECT 'Std', id, 10240, 1000, 1024, 5, 5 FROM feature_sets WHERE name = 'default' RETURNING id::text`).Scan(&plan))
	site := func(user string) (account, id string) {
		account, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: user, Email: user + "@example.org", PasswordHash: hash, PlanID: plan, NodeID: node})
		must(err)
		id, err = db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: account, Name: user + ".example"})
		must(err)
		return account, id
	}
	alice, shop := site("alice")
	_, bobs := site("bob")
	want := func(id, state string) {
		t.Helper()
		var got string
		must(db.Pool.QueryRow(ctx, `SELECT concat_ws(' ', waf_mode, waf_exceptions::text, desired_generation, (SELECT concat(payload->>'waf', payload->>'waf_exceptions')
			FROM outbox WHERE resource_id = d.id ORDER BY generation DESC LIMIT 1)) FROM domains d WHERE id = $1`, id).Scan(&got))
		if got != state {
			t.Fatalf("site is %q, want %q", got, state)
		}
	}
	signIn := func(user, page string) (*client, string) {
		c := newClient(t, srv.URL)
		c.post("/login", url.Values{"username": {user}, "password": {"waf-test-pass-0123"}}, nil)
		_, body := c.get(page)
		return c, first(t, reCSRF, body)
	}
	set := func(c *client, base, csrf, id, mode, except string) (int, string) {
		return c.post(base+"/sites/"+id+"/firewall", url.Values{"csrf_token": {csrf}, "mode": {mode}, "except": {except}}, nil)
	}

	admin, csrf := signIn("admin", "/sites")
	want(shop, "off {} 1 ")
	if code, body := set(admin, "", csrf, shop, "on", "942100, 911100 942100"); code != 200 || !strings.Contains(body, `value="911100, 942100"`) {
		t.Fatalf("on → %d", code)
	}
	want(shop, "on {911100,942100} 2 on[911100, 942100]")
	want(bobs, "off {} 1 ")
	for _, bad := range [][2]string{{"maybe", ""}, {"on", "949110"}, {"on", "abc"}, {"on", "4294967296"}, {"on", "-1"}} {
		if code, _ := set(admin, "", csrf, shop, bad[0], bad[1]); code != 422 {
			t.Fatalf("%v → %d", bad, code)
		}
	}
	_, err = db.Pool.Exec(ctx, `UPDATE domains SET conditions = '[{"type":"Firewall","status":false,"message":"no firewall here"}]' WHERE id = $1`, shop)
	must(err)
	if _, body := admin.get("/sites"); !strings.Contains(body, "no firewall here") {
		t.Fatal("the node's problem isn't shown")
	}

	// Without the plan feature a customer can't change it, not even to off.
	ac, acsrf := signIn("alice", "/my/sites")
	if _, body := ac.get("/my/sites"); strings.Contains(body, "/firewall") {
		t.Fatal("offers the firewall outside the plan")
	}
	if code, _ := set(ac, "/my", acsrf, shop, "off", ""); code != 403 {
		t.Fatalf("off without the feature → %d", code)
	}
	want(shop, "on {911100,942100} 2 on[911100, 942100]")
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = features || ARRAY['waf','api'] WHERE name = 'default'`)
	must(err)
	if code, _ := set(ac, "/my", acsrf, shop, "detect", ""); code != 200 {
		t.Fatalf("detect with the feature → %d", code)
	}
	want(shop, "detect {} 3 detect")
	if code, _ := set(ac, "/my", acsrf, bobs, "on", ""); code != 404 {
		t.Fatalf("another customer's site → %d", code)
	}
	want(bobs, "off {} 1 ")

	token := func(c *client, page, csrf string) apiClient {
		_, body := c.post(page, url.Values{"csrf_token": {csrf}, "name": {"t"}, "mode": {"modify"}, "expires": {"90"}, "scope": {"domains"}}, nil)
		return apiClient{t, srv.URL, first(t, reSecret, body)}
	}
	api := token(admin, "/security/tokens", csrf)
	api.want(202, "POST", "/sites/"+bobs+"/firewall", map[string]any{"mode": "on", "exceptions": []int{920420}})
	want(bobs, "on {920420} 2 on[920420]")
	api.want(422, "POST", "/sites/"+bobs+"/firewall", map[string]any{"mode": "on", "exceptions": []int{1}})
	mine := token(ac, "/my/security/tokens", acsrf)
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = array_remove(features, 'waf') WHERE name = 'default'`)
	must(err)
	mine.want(403, "POST", "/sites/"+shop+"/firewall", map[string]any{"mode": "off"})

	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'moving' WHERE id = $1`, alice)
	must(err)
	if code, _ := set(admin, "", csrf, shop, "on", ""); code != 409 {
		t.Fatalf("while moving → %d", code)
	}
	// Suspended and lifted again, the site keeps its firewall.
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'active' WHERE id = $1`, alice)
	must(err)
	must(db.SuspendAccount(ctx, paneldb.AllAccounts, alice, ""))
	want(shop, "detect {} 4 detect")
}
