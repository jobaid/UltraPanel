//go:build integration

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ourpanel/ourpanel/internal/auth"
)

// apiClient calls the JSON API with a bearer token (and no cookies).
type apiClient struct {
	t     *testing.T
	base  string
	token string
}

func (a apiClient) call(method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, a.base+"/api/v1"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		a.t.Fatalf("%s %s: content type %q", method, path, ct)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, out
}

func (a apiClient) want(code int, method, path string, body any) map[string]any {
	a.t.Helper()
	got, out := a.call(method, path, body)
	if got != code {
		a.t.Fatalf("%s %s → %d %v, want %d", method, path, got, out, code)
	}
	return out
}

func TestIntegrationAPI(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("api-admin-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	nodeID, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)
	var planID string
	must(db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
		SELECT 'Std', id, 10240, 1000, 1024, 2, 5 FROM feature_sets WHERE name = 'default' RETURNING id::text`).Scan(&planID))

	admin := newClient(t, srv.URL)
	if code, _ := admin.post("/login", url.Values{"username": {"admin"}, "password": {"api-admin-pass-0123"}}, nil); code != 200 {
		t.Fatalf("admin sign-in → %d", code)
	}
	_, body := admin.get("/security")
	csrf := first(t, reCSRF, body)
	if !strings.Contains(body, "Create an API token") {
		t.Fatal("no token form on the security page")
	}
	makeToken := func(c *client, base, csrf, name, mode string, scopes ...string) string {
		t.Helper()
		code, body := c.post(base+"/security/tokens", url.Values{"csrf_token": {csrf}, "name": {name}, "mode": {mode},
			"expires": {"90"}, "scope": scopes}, nil)
		if code != 200 {
			t.Fatalf("create token %s → %d", name, code)
		}
		return first(t, reSecret, body)
	}

	// ── token form validation
	for _, f := range []url.Values{
		{"name": {""}, "mode": {"read"}, "expires": {"90"}, "scope": {"domains"}},
		{"name": {"x"}, "mode": {"root"}, "expires": {"90"}, "scope": {"domains"}},
		{"name": {"x"}, "mode": {"read"}, "expires": {"7"}, "scope": {"domains"}},
		{"name": {"x"}, "mode": {"read"}, "expires": {"90"}},
		{"name": {"x"}, "mode": {"read"}, "expires": {"90"}, "scope": {"shell"}},
	} {
		f.Set("csrf_token", csrf)
		if code, _ := admin.post("/security/tokens", f, nil); code != 422 {
			t.Fatalf("bad token form %v → %d", f, code)
		}
	}

	full := apiClient{t, srv.URL, makeToken(admin, "", csrf, "Billing", "full", "domains", "databases", "accounts", "plans")}
	reader := apiClient{t, srv.URL, makeToken(admin, "", csrf, "Reader", "read", "accounts", "plans")}
	var stored []byte
	must(db.Pool.QueryRow(ctx, `SELECT token_hash FROM api_tokens WHERE name = 'Billing'`).Scan(&stored))
	if bytes.Contains(stored, []byte(full.token)) || len(stored) != 32 {
		t.Fatal("token stored in the clear")
	}

	// ── authentication
	anon := apiClient{t, srv.URL, ""}
	anon.want(401, "GET", "/me", nil)
	apiClient{t, srv.URL, full.token[:len(full.token)-1] + "x"}.want(401, "GET", "/me", nil)
	apiClient{t, srv.URL, "op_" + strings.Repeat("0", 32) + "_" + strings.Repeat("A", 43)}.want(401, "GET", "/me", nil)
	// A session cookie is not an API credential.
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/me", nil)
	for _, c := range admin.c.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 401 {
		t.Fatalf("cookie on the API → %v %v, want 401", resp.StatusCode, err)
	}
	me := full.want(200, "GET", "/me", nil)
	if me["kind"] != "admin" || me["username"] != "admin" || me["account"] != nil {
		t.Fatalf("me = %v", me)
	}
	anon.want(404, "GET", "/nothing-here", nil)

	// ── accounts and plans
	plans := reader.want(200, "GET", "/plans", nil)["plans"].([]any)
	if len(plans) != 1 || plans[0].(map[string]any)["name"] != "Std" {
		t.Fatalf("plans = %v", plans)
	}
	reader.want(403, "POST", "/accounts", map[string]string{"username": "carol"})
	reader.want(403, "GET", "/sites", nil) // no domains scope
	full.want(422, "POST", "/accounts", map[string]string{"username": "Carol!", "email": "c@example.net", "plan": planID, "node": nodeID})
	full.want(422, "POST", "/accounts", map[string]string{"username": "carol", "email": "c@example.net",
		"plan": "00000000-0000-0000-0000-000000000000", "node": nodeID})
	full.want(400, "POST", "/accounts", map[string]any{"username": "carol", "extra": 1})
	created := full.want(201, "POST", "/accounts", map[string]string{"username": "carol", "email": "carol@example.net", "plan": planID, "node": nodeID})
	carolID, carolPW := created["id"].(string), created["password"].(string)
	if carolPW == "" || !strings.HasPrefix(created["unix_user"].(string), "t") {
		t.Fatalf("created = %v", created)
	}
	full.want(409, "POST", "/accounts", map[string]string{"username": "carol", "email": "carol@example.net", "plan": planID, "node": nodeID})
	if got := reader.want(200, "GET", "/accounts/"+carolID, nil); got["username"] != "carol" || got["status"] != "provisioning" {
		t.Fatalf("account = %v", got)
	}
	reader.want(404, "GET", "/accounts/not-a-uuid", nil)
	if n := len(reader.want(200, "GET", "/accounts", nil)["accounts"].([]any)); n != 1 {
		t.Fatalf("%d accounts", n)
	}

	// ── sites and databases on carol's account, as the admin
	site := full.want(201, "POST", "/sites", map[string]any{"account": carolID, "domain": "Carol.Example.", "php": "8.4", "www": true})
	if site["domain"] != "carol.example" || site["aliases"].([]any)[0] != "www.carol.example" {
		t.Fatalf("site = %v", site)
	}
	full.want(409, "POST", "/sites", map[string]any{"account": carolID, "domain": "www.carol.example"})
	full.want(422, "POST", "/sites", map[string]any{"account": carolID, "domain": "../etc"})
	dbase := full.want(201, "POST", "/databases", map[string]string{"account": carolID, "name": "shop"})
	user := full.want(201, "POST", "/database-users", map[string]any{"account": carolID, "user": "app", "databases": []string{dbase["id"].(string)}})
	if user["password"] == "" {
		t.Fatal("no database user password")
	}
	users := full.want(200, "GET", "/database-users?account="+carolID, nil)["database_users"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["password"] != nil {
		t.Fatalf("users = %v (password must not be listed)", users)
	}
	full.want(400, "GET", "/sites?account=nope", nil)

	// ── a customer token: own account only
	carol := newClient(t, srv.URL)
	if code, _ := carol.post("/login", url.Values{"username": {"carol"}, "password": {carolPW}}, nil); code != 200 {
		t.Fatal("carol sign-in failed")
	}
	_, body = carol.get("/my/security")
	ccsrf := first(t, reCSRF, body)
	if strings.Contains(body, `value="accounts"`) {
		t.Fatal("customer offered the accounts scope")
	}
	if code, _ := carol.post("/my/security/tokens", url.Values{"csrf_token": {ccsrf}, "name": {"x"}, "mode": {"full"},
		"expires": {"30"}, "scope": {"accounts"}}, nil); code != 422 {
		t.Fatalf("customer token with accounts scope → %d", code)
	}
	ctok := apiClient{t, srv.URL, makeToken(carol, "/my", ccsrf, "Deploy", "modify", "domains", "databases")}
	if me := ctok.want(200, "GET", "/me", nil); me["kind"] != "customer" || me["account"].(map[string]any)["id"] != carolID {
		t.Fatalf("customer me = %v", me)
	}
	ctok.want(403, "GET", "/accounts", nil)
	ctok.want(403, "GET", "/plans", nil)
	ctok.want(403, "DELETE", "/sites/"+site["id"].(string), nil) // modify can't delete
	// The "account" field is ignored: the site lands on carol's account.
	other := full.want(201, "POST", "/accounts", map[string]string{"username": "dave", "email": "dave@example.net", "plan": planID, "node": nodeID})
	s2 := ctok.want(201, "POST", "/sites", map[string]any{"account": other["id"], "domain": "carol2.example"})
	if s2["account_id"] != carolID {
		t.Fatalf("customer site landed on %v", s2["account_id"])
	}
	ctok.want(422, "POST", "/sites", map[string]any{"domain": "carol3.example"}) // plan allows 2 sites
	daveSite := full.want(201, "POST", "/sites", map[string]any{"account": other["id"], "domain": "dave.example"})
	if sites := ctok.want(200, "GET", "/sites?account="+other["id"].(string), nil)["sites"].([]any); len(sites) != 2 {
		t.Fatalf("customer sees %d sites, want own 2", len(sites))
	}
	// Full-mode customer token still can't touch dave's site.
	cfull := apiClient{t, srv.URL, makeToken(carol, "/my", ccsrf, "Cleanup", "full", "domains")}
	cfull.want(404, "DELETE", "/sites/"+daveSite["id"].(string), nil)
	cfull.want(403, "GET", "/databases", nil) // token lacks the databases scope

	// ── suspension: reads work, changes don't
	full.want(200, "POST", "/accounts/"+carolID+"/suspend", map[string]string{"reason": "Unpaid"})
	ctok.want(200, "GET", "/sites", nil)
	ctok.want(403, "POST", "/databases", map[string]string{"name": "more"})
	if got := full.want(200, "POST", "/accounts/"+carolID+"/unsuspend", nil); got["status"] != "provisioning" {
		t.Fatalf("unsuspend = %v", got)
	}
	ctok.want(201, "POST", "/databases", map[string]string{"name": "more"})

	// ── the plan's api feature switches customer tokens off
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = array_remove(features, 'api') WHERE name = 'default'`)
	must(err)
	ctok.want(403, "GET", "/me", nil)
	_, err = db.Pool.Exec(ctx, `UPDATE feature_sets SET features = features || ARRAY['api'] WHERE name = 'default'`)
	must(err)
	ctok.want(200, "GET", "/me", nil)

	// ── audit: API changes say via api and name the token
	var via, details string
	must(db.Pool.QueryRow(ctx, `SELECT via, details::text FROM audit_log WHERE action = 'site.created' AND details->>'domain' = 'carol2.example'`).Scan(&via, &details))
	if via != "api" || !strings.Contains(details, `"token"`) {
		t.Fatalf("audit via=%s details=%s", via, details)
	}

	// ── revoke and password change end tokens
	var readerID string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM api_tokens WHERE name = 'Reader'`).Scan(&readerID))
	if code, body := admin.post("/security/tokens/"+readerID+"/revoke", url.Values{"csrf_token": {csrf}}, nil); code != 200 || !strings.Contains(body, "Reader revoked") {
		t.Fatalf("revoke → %d", code)
	}
	reader.want(401, "GET", "/plans", nil)
	var billingID string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM api_tokens WHERE name = 'Billing'`).Scan(&billingID))
	if code, _ := carol.post("/my/security/tokens/"+billingID+"/revoke", url.Values{"csrf_token": {ccsrf}}, nil); code != 404 {
		t.Fatalf("customer revoking the admin's token → %d, want 404", code)
	}
	full.want(200, "GET", "/me", nil)
	full.want(200, "POST", "/accounts/"+carolID+"/password", nil)
	ctok.want(401, "GET", "/me", nil) // carol's password changed: her tokens are void
	cfull.want(401, "GET", "/me", nil)
	full.want(200, "GET", "/me", nil) // the admin's token is unaffected

	// ── terminate needs full mode
	full.want(200, "DELETE", "/accounts/"+other["id"].(string), nil)
	full.want(404, "POST", "/accounts/"+other["id"].(string)+"/suspend", nil) // gone, as in the UI
	full.want(404, "GET", "/accounts/"+other["id"].(string), nil)
	var lastUsed bool
	must(db.Pool.QueryRow(ctx, `SELECT last_used_at IS NOT NULL FROM api_tokens WHERE name = 'Billing'`).Scan(&lastUsed))
	if !lastUsed {
		t.Fatal("last_used_at not recorded")
	}
}
