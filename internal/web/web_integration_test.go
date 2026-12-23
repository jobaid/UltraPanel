//go:build integration

// End-to-end UI tests against a real PostgreSQL (the database is wiped):
//
//	ULTRAPANEL_TEST_PG_DSN='postgres://op@127.0.0.1:55432/ultrapanel_test?sslmode=require' \
//	  go test -tags integration ./internal/web/
package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

func setup(t *testing.T) (*paneldb.DB, *httptest.Server) {
	t.Helper()
	dsn := os.Getenv("ULTRAPANEL_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ULTRAPANEL_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	db, err := paneldb.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	var ver int
	db.Pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&ver)
	if _, err := db.Pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if ver < 180000 {
		db.Pool.Exec(ctx, `CREATE FUNCTION uuidv7() RETURNS uuid LANGUAGE sql AS 'SELECT gen_random_uuid()'`)
	}
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New(testKEK)
	if err != nil {
		t.Fatal(err)
	}
	ui, err := New(db, Options{CookieSecure: false, PublicURL: "https://panel.test", Secrets: box,
		Nameservers: []string{"ns1.host.test", "ns2.host.test"}, OAuth: testOAuth,
		JoinToken:  func(secret string) string { return "opj1." + secret + ".FP" },
		PurgeCache: testPurge,
		Webmail: func(ctx context.Context, nodeID, address string) (string, error) {
			if testWebmail == nil {
				return "", errors.New("no mail servers in this test")
			}
			return testWebmail(ctx, nodeID, address)
		}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ui.Handler())
	t.Cleanup(srv.Close)
	return db, srv
}

type client struct {
	t    *testing.T
	c    *http.Client
	base string
}

func newClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, c: &http.Client{Jar: jar}, base: base}
}

var testKEK = bytes.Repeat([]byte{42}, 32)

// testWebmail stands in for the mail node's webmail RPC (set by a test, then reset).
var testWebmail func(ctx context.Context, nodeID, address string) (string, error)

// testPurge stands in for the node's purge RPC (set before setup, then reset).
var testPurge purgeFunc

// testOAuth: the backup destination providers setup gives the server (nil: none).
var testOAuth map[string]oauthdest.Provider

func (c *client) do(req *http.Request) (int, string) {
	c.t.Helper()
	resp, err := c.c.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (c *client) get(path string) (int, string) {
	req, _ := http.NewRequest("GET", c.base+path, nil)
	return c.do(req)
}

func (c *client) post(path string, form url.Values, hdr map[string]string) (int, string) {
	req, _ := http.NewRequest("POST", c.base+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return c.do(req)
}

var (
	reCSRF   = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	reOption = regexp.MustCompile(`<option value="([0-9a-f-]{36})"`)
)

func first(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("pattern %s not found in:\n%s", re, body)
	}
	return m[1]
}

func TestIntegrationAdminUI(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("s3cret-pass-for-tests")
	if _, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.URL)

	// ── anonymous → login page
	if code, body := c.get("/"); code != 200 || !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatalf("anonymous / → %d", code)
	}

	// ── bad password
	if code, body := c.post("/login", url.Values{"username": {"admin"}, "password": {"nope"}}, nil); code != 401 ||
		!strings.Contains(body, "Wrong username or password") {
		t.Fatalf("bad login → %d", code)
	}
	// unknown user gets the identical message
	if code, body := c.post("/login", url.Values{"username": {"ghost"}, "password": {"nope"}}, nil); code != 401 ||
		!strings.Contains(body, "Wrong username or password") {
		t.Fatalf("unknown user → %d", code)
	}

	// ── good login lands on the dashboard
	code, body := c.post("/login", url.Values{"username": {"admin"}, "password": {"s3cret-pass-for-tests"}}, nil)
	if code != 200 || !strings.Contains(body, "<h1>Dashboard</h1>") || !strings.Contains(body, "login.succeeded") {
		t.Fatalf("login → %d\n%s", code, body)
	}

	// ── plans: CSRF and cross-origin protection
	_, body = c.get("/plans")
	csrf := first(t, reCSRF, body)
	fsID := first(t, reOption, body)
	plan := url.Values{"name": {"Starter"}, "feature_set": {fsID}, "disk_gb": {"10"}, "inodes": {"250000"},
		"cpu": {"1.5"}, "memory_gb": {"2"}, "max_domains": {"5"}, "max_databases": {"5"}, "max_mailboxes": {"0"}, "max_db_connections": {"0"}, "php": {"8.3", "8.4", "8.5"}}
	if code, _ := c.post("/plans", plan, nil); code != 403 {
		t.Fatalf("POST without CSRF token → %d, want 403", code)
	}
	plan.Set("csrf_token", csrf)
	if code, _ := c.post("/plans", plan, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}); code != 403 {
		t.Fatalf("cross-site POST → %d, want 403", code)
	}
	code, body = c.post("/plans", plan, nil)
	if code != 200 || !strings.Contains(body, "Plan Starter created") || !strings.Contains(body, "1.5") {
		t.Fatalf("create plan → %d\n%s", code, body)
	}
	if code, body := c.post("/plans", plan, nil); code != 422 || !strings.Contains(body, "already exists") {
		t.Fatalf("duplicate plan → %d", code)
	}

	// ── output escaping
	xss := url.Values{"name": {`<script>alert(1)</script>`}, "feature_set": {fsID}, "csrf_token": {csrf},
		"disk_gb": {"1"}, "inodes": {"0"}, "cpu": {"0"}, "memory_gb": {"0"}, "max_domains": {"0"}, "max_databases": {"0"}, "max_mailboxes": {"0"}, "max_db_connections": {"0"}}
	_, body = c.post("/plans", xss, nil)
	if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("plan name was not HTML-escaped")
	}

	// ── nodes: validation + one-time join token
	if code, _ := c.post("/nodes", url.Values{"csrf_token": {csrf}, "hostname": {"not a host"}, "roles": {"web"}}, nil); code != 422 {
		t.Fatalf("bad hostname → %d", code)
	}
	code, body = c.post("/nodes", url.Values{"csrf_token": {csrf}, "hostname": {"web1.example.net"}, "roles": {"web", "db"}}, nil)
	if code != 200 || !strings.Contains(body, "opj1.") || !strings.Contains(body, "panel-agent enroll -master https://panel.test -token opj1.") || !strings.Contains(body, "web1.example.net:7443") {
		t.Fatalf("add node → %d\n%s", code, body)
	}

	// ── accounts: create → generated password shown once, outbox gen 1 queued
	_, body = c.get("/accounts")
	opts := reOption.FindAllStringSubmatch(body, -1)
	if len(opts) < 2 {
		t.Fatalf("expected plan and node options:\n%s", body)
	}
	var planID, nodeID string
	db.Pool.QueryRow(ctx, `SELECT id::text FROM plans WHERE name = 'Starter'`).Scan(&planID)
	db.Pool.QueryRow(ctx, `SELECT id::text FROM nodes WHERE hostname = 'web1.example.net'`).Scan(&nodeID)
	acct := url.Values{"csrf_token": {csrf}, "username": {"alice"}, "email": {"alice@example.net"}, "plan": {planID}, "node": {nodeID}}
	code, body = c.post("/accounts", acct, nil)
	if code != 200 || !strings.Contains(body, "Initial password for alice") || !strings.Contains(body, "Waiting for server") {
		t.Fatalf("create account → %d\n%s", code, body)
	}
	var outbox int
	var payload string
	db.Pool.QueryRow(ctx, `SELECT count(*), max(payload::text) FROM outbox WHERE resource_kind = 'tenant'`).Scan(&outbox, &payload)
	if outbox != 1 || !strings.Contains(payload, `"cpu_millicores": 1500`) {
		t.Fatalf("outbox rows=%d payload=%s", outbox, payload)
	}
	if code, _ := c.post("/accounts", acct, nil); code != 409 {
		t.Fatalf("duplicate username → %d", code)
	}
	acct.Set("plan", "'; DROP TABLE plans; --")
	if code, _ := c.post("/accounts", acct, nil); code != 422 {
		t.Fatalf("tampered plan id → %d", code)
	}

	// ── sites
	var accountID string
	db.Pool.QueryRow(ctx, `SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id WHERE p.username = 'alice'`).Scan(&accountID)
	if code, body := c.get("/sites"); code != 200 || !strings.Contains(body, "Add a site") || !strings.Contains(body, accountID) {
		t.Fatalf("sites page → %d", code)
	}
	site := func(domain, php, docroot string, www bool) url.Values {
		v := url.Values{"csrf_token": {csrf}, "account": {accountID}, "domain": {domain}, "php": {php}, "docroot": {docroot}}
		if www {
			v.Set("www", "on")
		}
		return v
	}
	for _, bad := range []url.Values{
		site("not a domain", "8.4", "", true),
		site("example.org\nfoo", "8.4", "", true),
		site("example.org", "8.4", "../etc", true),
		site("example.org", "8.4", "public_html/../../root", true),
		site("example.org", "7.0", "", true),
		func() url.Values { v := site("example.org", "8.4", "", true); v.Set("account", "nope"); return v }(),
	} {
		if code, _ := c.post("/sites", bad, nil); code != 422 {
			t.Fatalf("bad site %v → %d", bad, code)
		}
	}
	noCSRF := site("example.org", "8.4", "", true)
	noCSRF.Del("csrf_token")
	if code, _ := c.post("/sites", noCSRF, nil); code != 403 {
		t.Fatalf("site without CSRF → %d", code)
	}
	code, body = c.post("/sites", site("Example.org.", "8.4", "", true), nil)
	if code != 200 || !strings.Contains(body, "Site example.org added") || !strings.Contains(body, "www.example.org") {
		t.Fatalf("create site → %d\n%s", code, body)
	}
	db.Pool.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE resource_kind = 'domain' ORDER BY id DESC LIMIT 1`).Scan(&payload)
	for _, want := range []string{`"name": "example.org"`, `"aliases": ["www.example.org"]`, `"docroot": "public_html"`,
		`"php_version": "8.4"`, `"tls": "TLS_MODE_ACME_HTTP01"`, `"tenant_resource_id": "` + accountID + `"`} {
		if !strings.Contains(payload, want) {
			t.Fatalf("domain payload lacks %s: %s", want, payload)
		}
	}
	var sans string
	db.Pool.QueryRow(ctx, `SELECT array_to_string(sans, ',') || ':' || status FROM certificates`).Scan(&sans)
	if sans != "example.org,www.example.org:pending" {
		t.Fatalf("certificate row %q", sans)
	}
	if code, _ := c.post("/sites", site("example.org", "8.4", "", false), nil); code != 409 {
		t.Fatalf("duplicate domain → %d", code)
	}
	if code, _ := c.post("/sites", site("www.example.org", "", "", false), nil); code != 409 {
		t.Fatalf("domain taken as alias → %d", code)
	}
	code, _ = c.post("/sites", site("shop.example.org", "", "", false), nil)
	var docroot string
	db.Pool.QueryRow(ctx, `SELECT docroot FROM domains WHERE name = 'shop.example.org'`).Scan(&docroot)
	if code != 200 || docroot != "sites/shop.example.org/public" {
		t.Fatalf("addon site → %d docroot %q", code, docroot)
	}
	db.Pool.Exec(ctx, `UPDATE plans SET php_versions = '{8.3}', max_domains = 3 WHERE id = $1`, planID)
	if code, body := c.post("/sites", site("blog.example.org", "8.4", "", false), nil); code != 422 || !strings.Contains(body, "include PHP 8.4") {
		t.Fatalf("php not in plan → %d", code)
	}
	if code, _ := c.post("/sites", site("blog.example.org", "8.3", "", false), nil); code != 200 {
		t.Fatalf("third site → %d", code)
	}
	if code, body := c.post("/sites", site("four.example.org", "", "", false), nil); code != 422 || !strings.Contains(body, "doesn") {
		t.Fatalf("over the plan limit → %d", code)
	}

	// Certificates: a node can only report on its own sites.
	var siteID string
	db.Pool.QueryRow(ctx, `SELECT id::text FROM domains WHERE name = 'example.org'`).Scan(&siteID)
	na := time.Now().Add(90 * 24 * time.Hour)
	db.SyncCertificates(ctx, "00000000-0000-7000-8000-000000000000", []paneldb.CertReport{{DomainID: siteID, State: "issued", NotAfter: &na}})
	db.SyncCertificates(ctx, nodeID, []paneldb.CertReport{{DomainID: "not-a-uuid", State: "issued"}})
	if _, body := c.get("/sites"); strings.Contains(body, "badge-ready\">valid") {
		t.Fatal("another node's report was accepted")
	}
	db.SyncCertificates(ctx, nodeID, []paneldb.CertReport{{DomainID: siteID, State: "issued", Issuer: "letsencrypt", NotBefore: &na, NotAfter: &na}})
	if _, body := c.get("/sites"); !strings.Contains(body, "badge-ready\">valid") {
		t.Fatal("certificate state not shown")
	}

	// Remove: tombstone at generation 2, aliases freed.
	if code, _ := c.post("/sites/"+siteID+"/delete", url.Values{}, nil); code != 403 {
		t.Fatalf("delete without CSRF → %d", code)
	}
	if code, _ := c.post("/sites/not-a-uuid/delete", url.Values{"csrf_token": {csrf}}, nil); code != 404 {
		t.Fatalf("delete bad id → %d", code)
	}
	code, body = c.post("/sites/"+siteID+"/delete", url.Values{"csrf_token": {csrf}}, nil)
	if code != 200 || !strings.Contains(body, "Site example.org removed") {
		t.Fatalf("delete site → %d", code)
	}
	var gen int
	db.Pool.QueryRow(ctx, `SELECT generation, payload::text FROM outbox WHERE resource_id = $1 ORDER BY id DESC LIMIT 1`, siteID).Scan(&gen, &payload)
	if gen != 2 || !strings.Contains(payload, `"deleted": true`) || !strings.Contains(payload, "www.example.org") {
		t.Fatalf("delete outbox gen=%d payload=%s", gen, payload)
	}
	if code, _ := c.post("/sites/"+siteID+"/delete", url.Values{"csrf_token": {csrf}}, nil); code != 404 {
		t.Fatalf("double delete → %d", code)
	}
	if code, _ := c.post("/sites", site("www.example.org", "", "", false), nil); code != 200 {
		t.Fatalf("alias name not freed after delete → %d", code)
	}

	// ── databases
	db.Pool.Exec(ctx, `UPDATE plans SET max_databases = 2`)
	if code, body := c.get("/databases"); code != 200 || !strings.Contains(body, "Add a database") {
		t.Fatalf("databases page → %d", code)
	}
	newDB := func(account, name string) (int, string) {
		return c.post("/databases", url.Values{"csrf_token": {csrf}, "account": {account}, "name": {name}}, nil)
	}
	for _, name := range []string{"", "shop!", "a-b", "x;drop", "ünï", strings.Repeat("a", 49)} {
		if code, _ := newDB(accountID, name); code != 422 {
			t.Fatalf("database name %q → %d", name, code)
		}
	}
	if code, _ := c.post("/databases", url.Values{"account": {accountID}, "name": {"shop"}}, nil); code != 403 {
		t.Fatalf("database without CSRF → %d", code)
	}
	var uid int
	db.Pool.QueryRow(ctx, `SELECT unix_uid FROM accounts WHERE id = $1`, accountID).Scan(&uid)
	shopName := fmt.Sprintf("t%d_shop", uid)
	if code, body := newDB(accountID, "shop"); code != 200 || !strings.Contains(body, "Database "+shopName+" added") {
		t.Fatalf("create database → %d", code)
	}
	if code, _ := newDB(accountID, "shop"); code != 409 {
		t.Fatalf("duplicate database → %d", code)
	}
	newDB(accountID, "blog")
	if code, body := newDB(accountID, "third"); code != 422 || !strings.Contains(body, "plan doesn") {
		t.Fatalf("plan database limit → %d", code)
	}
	var shopID, blogID string
	db.Pool.QueryRow(ctx, `SELECT id::text FROM databases WHERE name = $1`, shopName).Scan(&shopID)
	db.Pool.QueryRow(ctx, `SELECT id::text FROM databases WHERE name = $1`, fmt.Sprintf("t%d_blog", uid)).Scan(&blogID)
	db.Pool.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE resource_id = $1`, shopID).Scan(&payload)
	if !strings.Contains(payload, `"name": "`+shopName+`"`) || !strings.Contains(payload, `"collation": "utf8mb4_0900_ai_ci"`) {
		t.Fatalf("database payload: %s", payload)
	}

	// A user: password generated, shown once, sealed for its outbox row only, never in the payload.
	newUser := func(account, name string, dbs ...string) (int, string) {
		return c.post("/databases/users", url.Values{"csrf_token": {csrf}, "account": {account}, "user": {name}, "databases": dbs}, nil)
	}
	if code, _ := newUser(accountID, "app", "not-a-uuid"); code != 422 {
		t.Fatalf("bad database id → %d", code)
	}
	code, body = newUser(accountID, "app", shopID)
	m := regexp.MustCompile(`<code class="secret-value">([^<]+)</code>`).FindStringSubmatch(body)
	if code != 200 || m == nil || len(m[1]) != 21 {
		t.Fatalf("create user → %d\n%s", code, body)
	}
	password := m[1]
	var userID, userPayload string
	var sealed []byte
	db.Pool.QueryRow(ctx, `SELECT o.resource_id::text, o.payload::text, o.secret_enc FROM outbox o
		JOIN database_users u ON u.id = o.resource_id WHERE u.username = $1`, fmt.Sprintf("t%d_app", uid)).Scan(&userID, &userPayload, &sealed)
	if strings.Contains(userPayload, password) || bytes.Contains(sealed, []byte(password)) ||
		!strings.Contains(userPayload, `"database": "`+shopName+`"`) || !strings.Contains(userPayload, `"max_user_connections"`) {
		t.Fatalf("user payload: %s", userPayload)
	}
	box, _ := secretbox.New(testKEK)
	if pt, err := box.Open(sealed, paneldb.SecretAAD(paneldb.KindDatabaseUser, userID, 1)); err != nil || string(pt) != password {
		t.Fatalf("sealed password: %q %v", pt, err)
	}
	if _, err := box.Open(sealed, paneldb.SecretAAD(paneldb.KindDatabaseUser, userID, 2)); err == nil {
		t.Fatal("sealed password opened for another generation")
	}
	var audit string
	db.Pool.QueryRow(ctx, `SELECT string_agg(action || ' ' || details::text, ' ') FROM audit_log`).Scan(&audit)
	if strings.Contains(audit, password) || !strings.Contains(audit, "database_user.created") {
		t.Fatalf("audit log: %s", audit)
	}
	if code, _ := newUser(accountID, "app"); code != 409 {
		t.Fatalf("duplicate user → %d", code)
	}

	// Another account can't be granted alice's database, and nothing is left half-created.
	c.post("/accounts", url.Values{"csrf_token": {csrf}, "username": {"bob"}, "email": {"bob@example.net"}, "plan": {planID}, "node": {nodeID}}, nil)
	var bobID string
	db.Pool.QueryRow(ctx, `SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id WHERE p.username = 'bob'`).Scan(&bobID)
	if code, _ := newUser(bobID, "thief", shopID); code != 422 {
		t.Fatalf("cross-account grant → %d", code)
	}
	var n int
	db.Pool.QueryRow(ctx, `SELECT count(*) FROM database_users WHERE username LIKE '%\_thief'`).Scan(&n)
	if n != 0 {
		t.Fatal("user row left behind after a refused grant")
	}

	// A node without the db role takes no databases.
	c.post("/nodes", url.Values{"csrf_token": {csrf}, "hostname": {"web2.example.net"}, "roles": {"web"}}, nil)
	var web2 string
	db.Pool.QueryRow(ctx, `SELECT id::text FROM nodes WHERE hostname = 'web2.example.net'`).Scan(&web2)
	c.post("/accounts", url.Values{"csrf_token": {csrf}, "username": {"carol"}, "email": {"carol@example.net"}, "plan": {planID}, "node": {web2}}, nil)
	var carolID string
	db.Pool.QueryRow(ctx, `SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id WHERE p.username = 'carol'`).Scan(&carolID)
	if code, body := newDB(carolID, "shop"); code != 422 || !strings.Contains(body, "no db role") {
		t.Fatalf("database on web-only node → %d", code)
	}

	// Delivery erases the sealed password; a new password is sealed for the next generation.
	db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready'`)
	db.DispatchOutbox(ctx, nodeID, 100, func(context.Context, paneldb.OutboxItem) error { return nil })
	var left int
	db.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE secret_enc IS NOT NULL`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d sealed secrets left after delivery", left)
	}
	code, body = c.post("/databases/users/"+userID+"/password", url.Values{"csrf_token": {csrf}}, nil)
	m = regexp.MustCompile(`<code class="secret-value">([^<]+)</code>`).FindStringSubmatch(body)
	if code != 200 || m == nil || m[1] == password {
		t.Fatalf("new password → %d", code)
	}
	db.Pool.QueryRow(ctx, `SELECT secret_enc FROM outbox WHERE resource_id = $1 AND generation = 2`, userID).Scan(&sealed)
	if pt, err := box.Open(sealed, paneldb.SecretAAD(paneldb.KindDatabaseUser, userID, 2)); err != nil || string(pt) != m[1] {
		t.Fatalf("new sealed password: %v", err)
	}

	// Deleting a database drops it from its users' grants (users move to a new generation).
	if code, body := c.post("/databases/"+shopID+"/delete", url.Values{"csrf_token": {csrf}}, nil); code != 200 || !strings.Contains(body, "deleted, with its data") {
		t.Fatalf("delete database → %d", code)
	}
	db.Pool.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE resource_id = $1 ORDER BY id DESC LIMIT 1`, shopID).Scan(&payload)
	if !strings.Contains(payload, `"deleted": true`) {
		t.Fatalf("database tombstone: %s", payload)
	}
	var ugen int
	var usealed []byte
	db.Pool.QueryRow(ctx, `SELECT generation, payload::text, secret_enc FROM outbox WHERE resource_id = $1 ORDER BY id DESC LIMIT 1`, userID).Scan(&ugen, &userPayload, &usealed)
	if ugen != 3 || !strings.Contains(userPayload, `"grants": []`) || usealed != nil {
		t.Fatalf("user after database delete: gen=%d sealed=%v %s", ugen, usealed != nil, userPayload)
	}
	if code, _ := c.post("/databases/users/"+userID+"/delete", url.Values{"csrf_token": {csrf}}, nil); code != 200 {
		t.Fatalf("delete user → %d", code)
	}
	if code, _ := c.post("/databases/users/"+userID+"/password", url.Values{"csrf_token": {csrf}}, nil); code != 404 {
		t.Fatalf("password for deleted user → %d", code)
	}
	if code, _ := newDB(accountID, "shop"); code != 200 {
		t.Fatalf("database name not freed after delete → %d", code)
	}
	_ = blogID

	// ── logout ends the session server-side
	if code, _ := c.post("/logout", url.Values{"csrf_token": {csrf}}, nil); code != 200 {
		t.Fatalf("logout → %d", code)
	}
	if _, body := c.get("/"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("still signed in after logout")
	}

	// ── per-username rate limit
	other := newClient(t, srv.URL)
	var last int
	for range loginLimit + 1 {
		last, _ = other.post("/login", url.Values{"username": {"admin"}, "password": {"wrong"}}, nil)
	}
	if last != 429 {
		t.Fatalf("after %d failures got %d, want 429", loginLimit+1, last)
	}
}
