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

func TestIntegrationSiteCache(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("cache-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, adminID, 0)
	must(err)
	var plan string
	must(db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
		SELECT 'Std', id, 10240, 1000, 1024, 5, 5 FROM feature_sets WHERE name = 'default' RETURNING id::text`).Scan(&plan))
	account := func(user string) string {
		id, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: user, Email: user + "@example.org", PasswordHash: hash, PlanID: plan, NodeID: node})
		must(err)
		return id
	}
	alice, bob := account("alice"), account("bob")
	shop, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: alice, Name: "shop.example"})
	must(err)
	other, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: alice, Name: "other.example"})
	must(err)
	bobs, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: bob, Name: "bob.example"})
	must(err)
	// queued returns the site's cache flag, its generation, and the newest payload's flag.
	queued := func(id string) (on bool, gen int, sent bool) {
		must(db.Pool.QueryRow(ctx, `SELECT varnish_enabled, desired_generation,
			(SELECT (payload->>'varnish')::bool FROM outbox WHERE resource_id = d.id ORDER BY generation DESC LIMIT 1)
			FROM domains d WHERE id = $1`, id).Scan(&on, &gen, &sent))
		return
	}
	signIn := func(user, page string) (*client, string) {
		c := newClient(t, srv.URL)
		c.post("/login", url.Values{"username": {user}, "password": {"cache-test-pass-0123"}}, nil)
		_, body := c.get(page)
		return c, first(t, reCSRF, body)
	}

	admin, csrf := signIn("admin", "/sites")
	act := func(c *client, base, csrf, id, action string) (int, string) {
		return c.post(base+"/sites/"+id+"/cache", url.Values{"csrf_token": {csrf}, "action": {action}}, nil)
	}
	if code, body := act(admin, "", csrf, shop, "on"); code != 200 || !strings.Contains(body, "is being turned on") || !strings.Contains(body, `value="clear"`) {
		t.Fatalf("on → %d", code)
	}
	if on, gen, sent := queued(shop); !on || gen != 2 || !sent {
		t.Fatalf("after on: %v %d %v", on, gen, sent)
	}
	if on, gen, _ := queued(other); on || gen != 1 {
		t.Fatal("the account's other site was touched")
	}
	if code, _ := act(admin, "", csrf, shop, "clear"); code != 200 {
		t.Fatalf("clear → %d", code)
	}
	if on, gen, sent := queued(shop); !on || gen != 3 || !sent {
		t.Fatalf("after clear: %v %d %v", on, gen, sent)
	}
	if code, _ := act(admin, "", csrf, shop, "purge"); code != 404 {
		t.Fatalf("unknown action → %d", code)
	}
	_, err = db.Pool.Exec(ctx, `UPDATE domains SET conditions = '[{"type":"Ready","status":true},{"type":"Cache","status":false,"message":"no varnish here"}]' WHERE id = $1`, shop)
	must(err)
	if _, body := admin.get("/sites"); !strings.Contains(body, "no varnish here") {
		t.Fatal("the node's problem isn't shown")
	}

	// A customer needs the feature to turn it on, not to clear or turn off, and only on their own sites.
	ac, acsrf := signIn("alice", "/my/sites")
	if _, body := ac.get("/my/sites"); strings.Contains(body, `value="on" aria-label="Turn on the cache`) {
		t.Fatal("offers the cache outside the plan")
	}
	if code, _ := act(ac, "/my", acsrf, other, "on"); code != 403 {
		t.Fatalf("on without the feature → %d", code)
	}
	if code, _ := act(ac, "/my", acsrf, shop, "off"); code != 200 {
		t.Fatalf("off without the feature → %d", code)
	}
	if on, _, sent := queued(shop); on || sent {
		t.Fatal("still on")
	}
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = features || ARRAY['varnish','api'] WHERE name = 'default'`)
	must(err)
	if code, _ := act(ac, "/my", acsrf, other, "on"); code != 200 {
		t.Fatalf("on with the feature → %d", code)
	}
	if code, _ := act(ac, "/my", acsrf, bobs, "on"); code != 404 {
		t.Fatalf("another customer's site → %d", code)
	}
	if on, gen, _ := queued(bobs); on || gen != 1 {
		t.Fatal("changed another customer's site")
	}

	// The API does the same.
	_, body := admin.get("/security")
	_, body = admin.post("/security/tokens", url.Values{"csrf_token": {first(t, reCSRF, body)}, "name": {"t"}, "mode": {"modify"},
		"expires": {"90"}, "scope": {"domains"}}, nil)
	api := apiClient{t, srv.URL, first(t, reSecret, body)}
	api.want(202, "POST", "/sites/"+bobs+"/cache", map[string]string{"action": "on"})
	api.want(422, "POST", "/sites/"+bobs+"/cache", map[string]string{"action": "x"})
	if on, _, sent := queued(bobs); !on || !sent {
		t.Fatal("API on didn't work")
	}

	// Moving accounts can't change.
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'moving' WHERE id = $1`, alice)
	must(err)
	if code, _ := act(admin, "", csrf, shop, "on"); code != 409 {
		t.Fatalf("while moving → %d", code)
	}
}
