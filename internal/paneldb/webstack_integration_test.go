//go:build integration

package paneldb

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jobaid/UltraPanel/internal/secretbox"
)

// TestIntegrationWebStack: an account's web server, cache and Redis settings, a site's
// rules, what each queues for the node, and the purge token.
func TestIntegrationWebStack(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.Migrate(ctx)
	must(err)
	box, err := secretbox.New(make([]byte, 32))
	must(err)
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs, MaxDomains: 9, RedisMaxMB: 256})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, admin, 0)
	must(err)
	acct := func(name string) string {
		id, _, err := db.CreateAccount(ctx, AccountInput{Username: name, Email: name + "@example.net", PasswordHash: "x", PlanID: plan, NodeID: node})
		must(err)
		return id
	}
	alice, bob := acct("alice"), acct("bob")
	site := func(account, name string) string {
		id, err := db.CreateSite(ctx, AllAccounts, SiteInput{AccountID: account, Name: name})
		must(err)
		return id
	}
	shop, blog := site(alice, "shop.example"), site(alice, "blog.example")
	tenant := func(id string) (p TenantPayload) {
		t.Helper()
		var b []byte
		must(db.Pool.QueryRow(ctx, `SELECT payload FROM outbox WHERE resource_id = $1 ORDER BY generation DESC LIMIT 1`, id).Scan(&b))
		if bytes.Contains(b, []byte("token")) {
			t.Fatalf("a purge token in the outbox: %s", b)
		}
		must(json.Unmarshal(b, &p))
		return p
	}
	domain := func(id string) (p DomainPayload) {
		t.Helper()
		var b []byte
		must(db.Pool.QueryRow(ctx, `SELECT payload FROM outbox WHERE resource_id = $1 ORDER BY generation DESC LIMIT 1`, id).Scan(&b))
		must(json.Unmarshal(b, &p))
		return p
	}

	// Defaults, and what a new account's node is told.
	w, err := db.WebSettings(ctx, OnlyAccount(alice), alice)
	must(err)
	if w.WebServer != "apache" || w.Varnish.Enabled || w.Varnish.Preset != "none" || w.Varnish.TTL != 300 || w.Redis.Enabled || w.RedisMaxMB != 256 || w.NodeID != node {
		t.Fatalf("defaults: %+v", w)
	}
	if p := tenant(alice); p.WebServer != "apache" || p.PHP.MaxChildren != 10 || p.PHP.UploadMB != 64 || p.Redis.MemoryMB != 64 {
		t.Fatalf("payload: %+v", p)
	}

	// Another account's settings can't be read or changed.
	if _, err := db.WebSettings(ctx, OnlyAccount(bob), alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob reads alice's: %v", err)
	}
	for _, err := range []error{
		db.SetWebServer(ctx, OnlyAccount(bob), alice, "nginx"),
		db.SetVarnish(ctx, OnlyAccount(bob), alice, VarnishPayload{Enabled: true, Preset: "none", TTL: 300}),
		db.SetRedis(ctx, OnlyAccount(bob), alice, RedisPayload{Enabled: true, MemoryMB: 64}),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("bob changes alice's: %v", err)
		}
	}
	if _, err := db.SetSiteRules(ctx, OnlyAccount(bob), shop, "autoindex on;"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob changes alice's rules: %v", err)
	}
	if _, err := db.SiteRules(ctx, OnlyAccount(bob), shop); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob reads alice's rules: %v", err)
	}

	must(db.SetWebServer(ctx, OnlyAccount(alice), alice, "nginx"))
	if tenant(alice).WebServer != "nginx" {
		t.Fatal("web server not queued")
	}
	if err := db.SetWebServer(ctx, AllAccounts, alice, "caddy"); err == nil {
		t.Fatal("the database took an unknown web server")
	}

	// The account's switch turns the cache on for all its sites, once.
	v := VarnishPayload{Enabled: true, Preset: "wordpress", TTL: 600, BypassPaths: []string{"/api"}, BypassCookies: []string{"cart"}}
	must(db.SetVarnish(ctx, AllAccounts, alice, v))
	if p := tenant(alice); !p.Varnish.Enabled || p.Varnish.Preset != "wordpress" || p.Varnish.TTL != 600 || len(p.Varnish.BypassPaths) != 1 {
		t.Fatalf("cache: %+v", p.Varnish)
	}
	if !domain(shop).Varnish || !domain(blog).Varnish {
		t.Fatal("the sites don't use the cache")
	}
	off := false
	_, err = db.SetSiteCache(ctx, AllAccounts, blog, &off)
	must(err)
	v.TTL = 900
	must(db.SetVarnish(ctx, AllAccounts, alice, v))
	if domain(blog).Varnish {
		t.Fatal("saving the settings turned a site's cache back on")
	}
	v.Enabled = false
	must(db.SetVarnish(ctx, AllAccounts, alice, v))
	if list, err := db.ListSites(ctx, OnlyAccount(alice)); err != nil || len(list) != 2 || list[0].Varnish || list[1].Varnish || list[0].WebServer != "nginx" {
		t.Fatalf("sites: %+v %v", list, err)
	}
	// A site's own switch turns the account's on again.
	on := true
	_, err = db.SetSiteCache(ctx, AllAccounts, shop, &on)
	must(err)
	if !tenant(alice).Varnish.Enabled {
		t.Fatal("the account's cache stayed off")
	}
	v.TTL = 5
	if db.SetVarnish(ctx, AllAccounts, alice, v) == nil {
		t.Fatal("the database took a TTL of 5 seconds")
	}

	// Redis stays within the plan, also when the plan shrinks.
	if err := db.SetRedis(ctx, AllAccounts, alice, RedisPayload{Enabled: true, MemoryMB: 512}); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("over the plan: %v", err)
	}
	must(db.SetRedis(ctx, AllAccounts, alice, RedisPayload{Enabled: true, MemoryMB: 256}))
	_, err = db.UpdatePlan(ctx, plan, PlanInput{Name: "P", FeatureSetID: fs, MaxDomains: 9, RedisMaxMB: 128, PHPMaxChildren: 7, MaxUploadMB: 32})
	must(err)
	if p := tenant(alice); !p.Redis.Enabled || p.Redis.MemoryMB != 128 || p.PHP.MaxChildren != 7 || p.PHP.UploadMB != 32 {
		t.Fatalf("after the plan change: %+v", p)
	}

	_, err = db.SetSiteRules(ctx, OnlyAccount(alice), shop, "autoindex off;\n")
	must(err)
	if domain(shop).NginxRules != "autoindex off;\n" || domain(blog).NginxRules != "" {
		t.Fatal("rules not queued")
	}
	_, err = db.Pool.Exec(ctx, `UPDATE domains SET conditions = '[{"type":"Rules","status":false,"message":"line 1: no"}]' WHERE id = $1`, shop)
	must(err)
	if r, err := db.SiteRules(ctx, OnlyAccount(alice), shop); err != nil || r.Problem != "line 1: no" || r.WebServer != "nginx" || r.PHP || r.UploadMB != 32 {
		t.Fatalf("rules: %+v %v", r, err)
	}

	// The token: 32 random bytes, made once, sealed for this account only.
	enc, err := db.VarnishToken(ctx, alice, box.Seal)
	must(err)
	tok, err := box.Open(enc, VarnishTokenAAD(alice))
	must(err)
	if raw, err := hex.DecodeString(string(tok)); err != nil || len(raw) != 32 {
		t.Fatalf("token: %d bytes, %v", len(raw), err)
	}
	if again, err := db.VarnishToken(ctx, alice, box.Seal); err != nil || !bytes.Equal(again, enc) {
		t.Fatalf("a second token: %v", err)
	}
	if _, err := box.Open(enc, VarnishTokenAAD(bob)); err == nil {
		t.Fatal("opens for another account")
	}

	// The migration queues everything again, so nodes learn the new settings.
	before := tenantGen(t, db, bob)
	must(db.InTx(ctx, func(tx pgx.Tx) error { return pushEveryAccount(ctx, tx) }))
	if tenantGen(t, db, bob) != before+1 {
		t.Fatal("bob wasn't queued")
	}
}

func tenantGen(t *testing.T, db *DB, id string) (gen int64) {
	t.Helper()
	if err := db.Pool.QueryRow(context.Background(), `SELECT max(generation) FROM outbox WHERE resource_id = $1`, id).Scan(&gen); err != nil {
		t.Fatal(err)
	}
	return gen
}
