//go:build integration

package web

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

var reH1 = regexp.MustCompile(`<h1>([^<]+)</h1>`)

func TestIntegrationCustomerPanel(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		must(db.Pool.QueryRow(ctx, q, args...).Scan(&n))
		return n
	}
	hash, _ := auth.HashPassword("customer-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)

	// Two plans: Basic has everything (default feature set) but only PHP 8.4 and 2 sites;
	// Lite has sites only.
	var fullFS, liteFS string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fullFS))
	must(db.Pool.QueryRow(ctx, `INSERT INTO feature_sets (name, features) VALUES ('lite', ARRAY['domains','php','account'])
		RETURNING id::text`).Scan(&liteFS))
	basic, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Basic", FeatureSetID: fullFS, MaxDomains: 2, MaxDatabases: 2})
	must(err)
	lite, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Lite", FeatureSetID: liteFS, MaxDomains: 1})
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE plans SET php_versions = ARRAY['8.4'], max_db_connections = 15 WHERE id = $1`, basic)
	must(err)
	nodeID, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)
	newAccount := func(name, plan string) (id string, uid int) {
		id, uid, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: name, Email: name + "@example.net",
			PasswordHash: hash, PlanID: plan, NodeID: nodeID})
		must(err)
		return id, uid
	}
	aliceAcct, aliceUID := newAccount("alice", basic)
	bobAcct, _ := newAccount("bob", basic)
	newAccount("carol", lite)

	signIn := func(user string) *client {
		t.Helper()
		c := newClient(t, srv.URL)
		code, body := c.post("/login", url.Values{"username": {user}, "password": {"customer-pass-0123"}}, nil)
		if code != 200 {
			t.Fatalf("%s sign-in → %d", user, code)
		}
		if user != "admin" && !strings.Contains(body, "<h1>Overview</h1>") {
			t.Fatalf("%s should land on the overview, got %q", user, first(t, reH1, body))
		}
		return c
	}
	heading := func(body string) string { return first(t, reH1, body) }

	// ── sign-in lands customers in their own area, with their own navigation
	alice := signIn("alice")
	code, body := alice.get("/my")
	if code != 200 || !strings.Contains(body, "Basic") || !strings.Contains(body, "web1.example.net") ||
		!strings.Contains(body, `href="/my/sites"`) || !strings.Contains(body, `href="/my/databases"`) ||
		!strings.Contains(body, ">t"+strconv.Itoa(aliceUID)+"<") || strings.Contains(body, `href="/nodes"`) || strings.Contains(body, `href="/accounts"`) {
		t.Fatalf("/my → %d\n%s", code, body)
	}
	csrf := first(t, reCSRF, body)

	// The admin area sends a customer home and keeps them signed in, for pages and for changes.
	for _, path := range []string{"/", "/nodes", "/accounts", "/sites", "/databases", "/security"} {
		if code, body := alice.get(path); code != 200 || heading(body) != "Overview" {
			t.Fatalf("customer GET %s → %d %q", path, code, heading(body))
		}
	}
	plans := count(`SELECT count(*) FROM plans`)
	alice.post("/plans", url.Values{"csrf_token": {csrf}, "name": {"Mine"}, "feature_set": {fullFS}}, nil)
	alice.post("/accounts", url.Values{"csrf_token": {csrf}, "username": {"mallory"}, "email": {"m@example.net"}, "plan": {basic}, "node": {nodeID}}, nil)
	if count(`SELECT count(*) FROM plans`) != plans || count(`SELECT count(*) FROM principals WHERE username = 'mallory'`) != 0 {
		t.Fatal("a customer changed admin data")
	}
	// And the customer area sends an admin home.
	admin := signIn("admin")
	if _, body := admin.get("/my/sites"); heading(body) != "Dashboard" {
		t.Fatalf("admin GET /my/sites → %q", heading(body))
	}

	// ── sites: own account only, the plan's PHP versions only
	_, body = alice.get("/my/sites")
	if !strings.Contains(body, `<option value="8.4"`) || strings.Contains(body, `<option value="8.5"`) || strings.Contains(body, `name="account"`) {
		t.Fatal("site form: wrong PHP choices or an account picker")
	}
	site := func(c *client, domain, php string, extra url.Values) (int, string) {
		_, page := c.get("/my")
		v := url.Values{"csrf_token": {first(t, reCSRF, page)}, "domain": {domain}, "php": {php}, "www": {"on"}}
		for k, x := range extra {
			v[k] = x
		}
		return c.post("/my/sites", v, nil)
	}
	if code, body := site(alice, "alice.example", "8.5", nil); code != 422 || !strings.Contains(body, "include PHP 8.5") {
		t.Fatalf("PHP outside the plan → %d", code)
	}
	// A forged account field is ignored: the site still belongs to alice.
	if code, body := site(alice, "alice.example", "8.4", url.Values{"account": {bobAcct}}); code != 200 || !strings.Contains(body, "Site alice.example added") {
		t.Fatalf("add site → %d\n%s", code, body)
	}
	if n := count(`SELECT count(*) FROM domains WHERE name = 'alice.example' AND account_id = $1`, aliceAcct); n != 1 {
		t.Fatal("site was not created on alice's account")
	}
	bob := signIn("bob")
	_, body = bob.get("/my/sites")
	if code, _ := site(bob, "bob.example", "8.4", nil); code != 200 {
		t.Fatalf("bob add site → %d", code)
	}
	var bobSite string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM domains WHERE name = 'bob.example'`).Scan(&bobSite))
	_, body = alice.get("/my/sites")
	if strings.Contains(body, "bob.example") || !strings.Contains(body, "alice.example") || strings.Contains(body, "<th>Account</th>") {
		t.Fatal("alice's site list shows another account's site or the account column")
	}
	if code, _ := alice.post("/my/sites/"+bobSite+"/delete", url.Values{"csrf_token": {csrf}}, nil); code != 404 {
		t.Fatalf("alice deleting bob's site → %d", code)
	}
	if count(`SELECT count(*) FROM domains WHERE id = $1 AND deleted_at IS NULL`, bobSite) != 1 {
		t.Fatal("bob's site was deleted by alice")
	}
	if _, body := admin.get("/sites"); !strings.Contains(body, "alice.example") || !strings.Contains(body, "bob.example") {
		t.Fatal("the admin should see every site")
	}
	if n := count(`SELECT count(*) FROM audit_log l JOIN principals p ON p.id = l.actor_id
		WHERE l.action = 'site.created' AND p.username = 'alice'`); n != 1 {
		t.Fatalf("site.created by alice audited %d times", n)
	}

	// ── databases: own account only
	_, body = bob.get("/my/databases")
	bobCSRF := first(t, reCSRF, body)
	if code, _ := bob.post("/my/databases", url.Values{"csrf_token": {bobCSRF}, "name": {"bobdb"}}, nil); code != 200 {
		t.Fatalf("bob add database → %d", code)
	}
	var bobDB, bobUser string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM databases WHERE account_id = $1`, bobAcct).Scan(&bobDB))
	if code, _ := bob.post("/my/databases/users", url.Values{"csrf_token": {bobCSRF}, "user": {"app"}, "databases": {bobDB}}, nil); code != 200 {
		t.Fatalf("bob add user → %d", code)
	}
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM database_users WHERE account_id = $1`, bobAcct).Scan(&bobUser))

	if code, body := alice.post("/my/databases", url.Values{"csrf_token": {csrf}, "name": {"shop"}, "account": {bobAcct}}, nil); code != 200 ||
		!strings.Contains(body, "t"+strconv.Itoa(aliceUID)+"_shop") {
		t.Fatalf("alice add database → %d", code)
	}
	code, body = alice.post("/my/databases/users", url.Values{"csrf_token": {csrf}, "user": {"app"}, "databases": {bobDB}}, nil)
	if code != 422 || count(`SELECT count(*) FROM database_users WHERE account_id = $1`, aliceAcct) != 0 {
		t.Fatalf("alice granting herself bob's database → %d", code)
	}
	for _, path := range []string{"/my/databases/" + bobDB + "/delete", "/my/databases/users/" + bobUser + "/password", "/my/databases/users/" + bobUser + "/delete"} {
		if code, _ := alice.post(path, url.Values{"csrf_token": {csrf}}, nil); code != 404 {
			t.Fatalf("alice POST %s → %d, want 404", path, code)
		}
	}
	if count(`SELECT count(*) FROM databases WHERE id = $1 AND deleted_at IS NULL`, bobDB) != 1 ||
		count(`SELECT count(*) FROM database_users WHERE id = $1 AND deleted_at IS NULL`, bobUser) != 1 ||
		count(`SELECT count(*) FROM outbox WHERE resource_id = $1`, bobUser) != 1 {
		t.Fatal("alice changed bob's database or user")
	}
	_, body = alice.get("/my/databases")
	if strings.Contains(body, "bobdb") || strings.Contains(body, bobDB) || !strings.Contains(body, "_shop") {
		t.Fatal("alice's database page shows bob's database")
	}

	// ── plan features gate pages and routes
	carol := signIn("carol")
	_, body = carol.get("/my")
	if strings.Contains(body, `href="/my/databases"`) || !strings.Contains(body, `href="/my/sites"`) {
		t.Fatal("carol's navigation should have sites but no databases")
	}
	if code, body := carol.get("/my/databases"); code != 403 || !strings.Contains(body, "plan doesn") {
		t.Fatalf("carol GET /my/databases → %d", code)
	}
	carolCSRF := first(t, reCSRF, body)
	if code, r := carol.postJSON("/my/security/passkeys/options", map[string]any{}, carolCSRF); code != 403 || !strings.Contains(r.Error, "plan doesn") {
		t.Fatalf("carol passkey options → %d %+v", code, r)
	}
	if _, body := carol.get("/my/security"); !strings.Contains(body, "Your plan doesn") || strings.Contains(body, `id="add-passkey"`) {
		t.Fatal("carol's security page should not offer passkeys")
	}

	// ── customer passkeys work like the admin's, inside /my
	_, body = bob.get("/my/security")
	dataCSRF := first(t, reDataCSRF, body)
	if !strings.Contains(body, `data-options-url="/my/security/passkeys/options"`) {
		t.Fatal("passkey form posts outside /my")
	}
	code, start := bob.postJSON("/my/security/passkeys/options", map[string]any{}, dataCSRF)
	if code != 200 {
		t.Fatalf("bob passkey options → %d", code)
	}
	key := newSoftKey(t, "panel.test", "https://panel.test")
	if code, done := bob.postJSON("/my/security/passkeys", map[string]any{"id": start.ID, "credential": key.create(start.PublicKey)}, dataCSRF); code != 200 ||
		done.Redirect != "/my/security?added=1" {
		t.Fatalf("bob add passkey → %d %+v", code, done)
	}
	pk := newClient(t, srv.URL)
	_, start = pk.postJSON("/login/passkey/options", map[string]any{}, "")
	if code, r := pk.postJSON("/login/passkey", map[string]any{"id": start.ID, "credential": key.get(start.PublicKey)}, ""); code != 200 || r.Redirect != "/my" {
		t.Fatalf("bob passkey sign-in → %d %+v", code, r)
	}
	if _, body := pk.get("/my"); heading(body) != "Overview" || !strings.Contains(body, "bob") {
		t.Fatal("bob's passkey session doesn't reach his overview")
	}

	// ── a suspended account is read-only, but its owner can still manage sign-in
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'suspended', suspended_reason = 'unpaid invoice' WHERE id = $1`, aliceAcct)
	must(err)
	if _, body := alice.get("/my"); !strings.Contains(body, "suspended") || !strings.Contains(body, "unpaid invoice") {
		t.Fatal("suspension notice missing")
	}
	if code, _ := alice.get("/my/sites"); code != 200 {
		t.Fatalf("suspended GET /my/sites → %d", code)
	}
	if code, body := site(alice, "more.example", "8.4", nil); code != 403 || !strings.Contains(body, "changes are paused") {
		t.Fatalf("suspended add site → %d", code)
	}
	if code, _ := alice.post("/my/databases", url.Values{"csrf_token": {csrf}, "name": {"blog"}}, nil); code != 403 {
		t.Fatalf("suspended add database → %d", code)
	}
	if code, body := alice.post("/my/security/password", url.Values{"csrf_token": {csrf}}, nil); code != 200 || !strings.Contains(body, "Password changed") {
		t.Fatalf("suspended password change → %d", code)
	}

	// ── a deleted account ends its owner's sessions
	bobCookie := cookieOf(t, bob, srv.URL)
	if bobCookie == "" {
		t.Fatal("no session cookie for bob")
	}
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET deleted_at = now() WHERE id = $1`, bobAcct)
	must(err)
	if _, body := bob.get("/my"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("bob still signed in after his account was deleted")
	}
	if n := count(`SELECT count(*) FROM sessions s JOIN principals p ON p.id = s.principal_id
		WHERE p.username = 'bob' AND s.id_hash = sha256(convert_to($1, 'UTF8'))`, bobCookie); n != 0 {
		t.Fatal("bob's session row survived")
	}

	// ── sign-out works for customers
	_, body = carol.get("/my")
	if code, body := carol.post("/logout", url.Values{"csrf_token": {first(t, reCSRF, body)}}, nil); code != 200 || !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatalf("customer sign-out → %d", code)
	}
}

// cookieOf returns the client's session cookie value ("" when it has none).
func cookieOf(t *testing.T, c *client, base string) string {
	t.Helper()
	u, _ := url.Parse(base)
	for _, ck := range c.c.Jar.Cookies(u) {
		if ck.Name == "op_session" {
			return ck.Value
		}
	}
	return ""
}
