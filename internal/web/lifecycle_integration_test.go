//go:build integration

package web

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

func TestIntegrationAccountLifecycle(t *testing.T) {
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
	// latest returns the newest outbox payload for a resource.
	latest := func(kind paneldb.Kind, id string) string {
		t.Helper()
		var p string
		must(db.Pool.QueryRow(ctx, `SELECT payload::text FROM outbox WHERE resource_kind = $1 AND resource_id = $2
			ORDER BY generation DESC LIMIT 1`, string(kind), id).Scan(&p))
		return p
	}
	hash, _ := auth.HashPassword("lifecycle-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	nodeID, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)

	admin := newClient(t, srv.URL)
	if code, _ := admin.post("/login", url.Values{"username": {"admin"}, "password": {"lifecycle-pass-0123"}}, nil); code != 200 {
		t.Fatalf("admin sign-in → %d", code)
	}
	_, body := admin.get("/plans")
	csrf := first(t, reCSRF, body)
	var defaultFS string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&defaultFS))
	plan := func(name string, php []string, conns string) url.Values {
		return url.Values{"csrf_token": {csrf}, "name": {name}, "feature_set": {defaultFS}, "disk_gb": {"10"},
			"inodes": {"0"}, "cpu": {"1"}, "memory_gb": {"1"}, "max_domains": {"5"}, "max_databases": {"5"},
			"max_mailboxes": {"0"}, "max_db_connections": {conns}, "php": php}
	}

	// ── feature sets: create, validation
	if code, _ := admin.post("/feature-sets", url.Values{"csrf_token": {csrf}, "name": {"Bad"}, "feature": {"domains", "root-shell"}}, nil); code != 422 {
		t.Fatalf("unknown feature → %d", code)
	}
	if code, body := admin.post("/feature-sets", url.Values{"csrf_token": {csrf}, "name": {"Sites only"}, "feature": {"php", "domains", "domains"}}, nil); code != 200 || !strings.Contains(body, "Feature set Sites only created") {
		t.Fatalf("create feature set → %d", code)
	}
	var liteFS string
	var liteFeatures []string
	must(db.Pool.QueryRow(ctx, `SELECT id::text, features FROM feature_sets WHERE name = 'Sites only'`).Scan(&liteFS, &liteFeatures))
	if strings.Join(liteFeatures, ",") != "domains,php" {
		t.Fatalf("features stored as %v, want canonical order without duplicates", liteFeatures)
	}

	// ── plans: create with PHP versions and a connection limit
	if code, _ := admin.post("/plans", plan("Basic", []string{"8.3", "8.4"}, "10"), nil); code != 200 {
		t.Fatalf("create Basic → %d", code)
	}
	if code, _ := admin.post("/plans", plan("Pro", []string{"8.4", "8.5", "9.9"}, "25"), nil); code != 200 {
		t.Fatalf("create Pro → %d", code)
	}
	var basicID, proID string
	var proPHP []string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM plans WHERE name = 'Basic'`).Scan(&basicID))
	must(db.Pool.QueryRow(ctx, `SELECT id::text, php_versions FROM plans WHERE name = 'Pro'`).Scan(&proID, &proPHP))
	if strings.Join(proPHP, ",") != "8.4,8.5" {
		t.Fatalf("Pro PHP = %v, unknown versions should be dropped", proPHP)
	}

	// ── an account on Basic with a PHP 8.3 site and a database user
	code, body := admin.post("/accounts", url.Values{"csrf_token": {csrf}, "username": {"alice"}, "email": {"alice@example.net"},
		"plan": {basicID}, "node": {nodeID}}, nil)
	if code != 200 {
		t.Fatalf("create account → %d", code)
	}
	alicePW := first(t, reSecret, body)
	var acct string
	must(db.Pool.QueryRow(ctx, `SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id WHERE p.username = 'alice'`).Scan(&acct))
	if code, _ := admin.post("/sites", url.Values{"csrf_token": {csrf}, "account": {acct}, "domain": {"alice.example"}, "php": {"8.3"}}, nil); code != 200 {
		t.Fatalf("add site → %d", code)
	}
	if code, _ := admin.post("/databases", url.Values{"csrf_token": {csrf}, "account": {acct}, "name": {"shop"}}, nil); code != 200 {
		t.Fatalf("add database → %d", code)
	}
	var dbID, siteID, userID string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM databases WHERE account_id = $1`, acct).Scan(&dbID))
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM domains WHERE account_id = $1`, acct).Scan(&siteID))
	if code, _ := admin.post("/databases/users", url.Values{"csrf_token": {csrf}, "account": {acct}, "user": {"app"}, "databases": {dbID}}, nil); code != 200 {
		t.Fatalf("add db user → %d", code)
	}
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM database_users WHERE account_id = $1`, acct).Scan(&userID))
	if p := latest(paneldb.KindDatabaseUser, userID); !strings.Contains(p, `"max_user_connections": 10`) {
		t.Fatalf("user payload %s", p)
	}

	customer := newClient(t, srv.URL)
	if code, _ := customer.post("/login", url.Values{"username": {"alice"}, "password": {alicePW}}, nil); code != 200 {
		t.Fatalf("alice sign-in → %d", code)
	}

	// ── the account page
	if code, body := admin.get("/accounts/" + acct); code != 200 || !strings.Contains(body, "alice@example.net") ||
		!strings.Contains(body, "account.created") || !strings.Contains(body, `action="/accounts/`+acct+`/suspend"`) {
		t.Fatalf("account page → %d", code)
	}
	if _, body := admin.get("/accounts"); !strings.Contains(body, `href="/accounts/`+acct+`"`) {
		t.Fatal("accounts list doesn't link to the account page")
	}
	for _, path := range []string{"/accounts/00000000-0000-0000-0000-000000000000", "/accounts/not-a-uuid", "/plans/not-a-uuid", "/feature-sets/x"} {
		if code, _ := admin.get(path); code != 404 {
			t.Fatalf("GET %s → %d, want 404", path, code)
		}
	}
	if code, body := customer.get("/accounts/" + acct); code != 200 || !strings.Contains(body, "<h1>Overview</h1>") {
		t.Fatal("a customer reached the admin account page")
	}

	// ── suspend → node gets suspended tenant and site; customer is read-only
	code, body = admin.post("/accounts/"+acct+"/suspend", url.Values{"csrf_token": {csrf}, "reason": {"Unpaid\x00 invoice\u202e #42"}}, map[string]string{"HX-Request": "true"})
	if code != 200 || !strings.Contains(body, "Account suspended") {
		t.Fatalf("suspend → %d", code)
	}
	var status, reason string
	must(db.Pool.QueryRow(ctx, `SELECT status, suspended_reason FROM accounts WHERE id = $1`, acct).Scan(&status, &reason))
	if status != "suspended" || reason != "Unpaid invoice #42" {
		t.Fatalf("status %q reason %q", status, reason)
	}
	if p := latest(paneldb.KindTenant, acct); !strings.Contains(p, `"suspended": true`) {
		t.Fatalf("tenant payload %s", p)
	}
	if p := latest(paneldb.KindDomain, siteID); !strings.Contains(p, `"suspended": true`) || !strings.Contains(p, `"php_version": "8.3"`) {
		t.Fatalf("site payload %s", p)
	}
	if code, _ := admin.post("/accounts/"+acct+"/suspend", url.Values{"csrf_token": {csrf}}, nil); code != 409 {
		t.Fatalf("suspend twice → %d", code)
	}
	if _, body := customer.get("/my"); !strings.Contains(body, "Unpaid invoice #42") {
		t.Fatal("customer doesn't see the suspension reason")
	}
	if code, _ := customer.post("/my/databases", url.Values{"csrf_token": {first(t, reCSRF, body)}, "name": {"blog"}}, nil); code != 403 {
		t.Fatalf("suspended customer add database → %d", code)
	}

	// ── unsuspend: never converged, so back to provisioning
	if code, _ := admin.post("/accounts/"+acct+"/unsuspend", url.Values{"csrf_token": {csrf}}, nil); code != 200 {
		t.Fatalf("unsuspend → %d", code)
	}
	must(db.Pool.QueryRow(ctx, `SELECT status FROM accounts WHERE id = $1`, acct).Scan(&status))
	if status != "provisioning" || !strings.Contains(latest(paneldb.KindTenant, acct), `"suspended": false`) ||
		!strings.Contains(latest(paneldb.KindDomain, siteID), `"suspended": false`) {
		t.Fatalf("after unsuspend: status %q", status)
	}
	if code, _ := admin.post("/accounts/"+acct+"/unsuspend", url.Values{"csrf_token": {csrf}}, nil); code != 409 {
		t.Fatalf("unsuspend twice → %d", code)
	}

	// ── change plan: refused while a site uses PHP the new plan lacks
	if code, body := admin.post("/accounts/"+acct+"/plan", url.Values{"csrf_token": {csrf}, "plan": {proID}}, nil); code != 422 || !strings.Contains(body, "PHP 8.3") {
		t.Fatalf("plan change with PHP in use → %d", code)
	}
	if code, _ := admin.post("/accounts/"+acct+"/plan", url.Values{"csrf_token": {csrf}, "plan": {"00000000-0000-0000-0000-000000000000"}}, nil); code != 422 {
		t.Fatalf("plan change to unknown plan → %d", code)
	}
	// Editing Basic can't drop PHP 8.3 either.
	edit := plan("Basic", []string{"8.4"}, "10")
	if code, body := admin.post("/plans/"+basicID, edit, nil); code != 422 || !strings.Contains(body, "PHP 8.3") {
		t.Fatalf("plan edit dropping PHP in use → %d", code)
	}
	// Give Pro PHP 8.3, then the move works and sends new limits and connection caps.
	tenantGens := count(`SELECT count(*) FROM outbox WHERE resource_id = $1`, acct)
	if code, body := admin.post("/plans/"+proID, plan("Pro", []string{"8.3", "8.4", "8.5"}, "25"), nil); code != 200 || !strings.Contains(body, "Plan Pro saved") {
		t.Fatalf("edit Pro → %d", code)
	}
	if count(`SELECT count(*) FROM outbox WHERE resource_id = $1`, acct) != tenantGens {
		t.Fatal("editing a plan the account isn't on touched the account")
	}
	if code, body := admin.post("/accounts/"+acct+"/plan", url.Values{"csrf_token": {csrf}, "plan": {proID}}, nil); code != 200 || !strings.Contains(body, "Moved from Basic to Pro") {
		t.Fatalf("plan change → %d", code)
	}
	if p := latest(paneldb.KindDatabaseUser, userID); !strings.Contains(p, `"max_user_connections": 25`) {
		t.Fatalf("user payload after plan change %s", p)
	}
	if p := latest(paneldb.KindTenant, acct); !strings.Contains(p, `"max_db_connections": 25`) {
		t.Fatalf("tenant payload after plan change %s", p)
	}

	// ── editing the account's plan re-sends its limits
	more := plan("Pro", []string{"8.3", "8.4", "8.5"}, "25")
	more.Set("memory_gb", "3")
	if code, body := admin.post("/plans/"+proID, more, map[string]string{"HX-Request": "true"}); code != 200 || !strings.Contains(body, "queued for 1 account.") {
		t.Fatalf("edit Pro memory → %d", code)
	}
	if p := latest(paneldb.KindTenant, acct); !strings.Contains(p, `"memory_bytes": 3221225472`) {
		t.Fatalf("tenant payload after plan edit %s", p)
	}

	// ── the feature set decides the customer's pages
	pro := plan("Pro", []string{"8.3", "8.4", "8.5"}, "25")
	pro.Set("feature_set", liteFS)
	pro.Set("memory_gb", "3")
	if code, _ := admin.post("/plans/"+proID, pro, nil); code != 200 {
		t.Fatalf("switch Pro to Sites only → %d", code)
	}
	if code, _ := customer.get("/my/databases"); code != 403 {
		t.Fatalf("customer databases after feature removal → %d", code)
	}
	if code, _ := admin.post("/feature-sets/"+liteFS, url.Values{"csrf_token": {csrf}, "name": {"Sites only"}, "feature": {"domains", "php", "databases"}}, nil); code != 200 {
		t.Fatalf("edit feature set → %d", code)
	}
	if code, _ := customer.get("/my/databases"); code != 200 {
		t.Fatalf("customer databases after feature added back → %d", code)
	}

	// ── new password: customer signed out, old password refused, new one works
	code, body = admin.post("/accounts/"+acct+"/password", url.Values{"csrf_token": {csrf}}, nil)
	if code != 200 || !strings.Contains(body, "New password for alice") {
		t.Fatalf("password reset → %d", code)
	}
	newPW := first(t, reSecret, body)
	if _, body := customer.get("/my"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("customer still signed in after the password reset")
	}
	if code, _ := customer.post("/login", url.Values{"username": {"alice"}, "password": {alicePW}}, nil); code == 200 {
		if _, body := customer.get("/my"); strings.Contains(body, "<h1>Overview</h1>") {
			t.Fatal("old password still works")
		}
	}
	if _, body := customer.post("/login", url.Values{"username": {"alice"}, "password": {newPW}}, nil); !strings.Contains(body, "<h1>Overview</h1>") {
		t.Fatal("new password doesn't work")
	}

	// ── terminate
	if code, _ := admin.post("/accounts/"+acct+"/terminate", url.Values{"csrf_token": {csrf}, "confirm": {"bob"}}, nil); code != 422 {
		t.Fatalf("terminate with wrong confirmation → %d", code)
	}
	code, body = admin.post("/accounts/"+acct+"/terminate", url.Values{"csrf_token": {csrf}, "confirm": {"alice"}}, map[string]string{"HX-Request": "true"})
	if code != 200 || !strings.Contains(body, "Account alice terminated") || strings.Contains(body, `href="/accounts/`+acct+`"`) {
		t.Fatalf("terminate → %d", code)
	}
	for kind, id := range map[paneldb.Kind]string{paneldb.KindTenant: acct, paneldb.KindDomain: siteID, paneldb.KindDatabase: dbID, paneldb.KindDatabaseUser: userID} {
		if p := latest(kind, id); !strings.Contains(p, `"deleted": true`) {
			t.Fatalf("%s payload after terminate: %s", kind, p)
		}
	}
	if p := latest(paneldb.KindTenant, acct); !regexp.MustCompile(`"unix_uid": \d+`).MatchString(p) {
		t.Fatalf("tenant tombstone lacks the uid the node needs: %s", p)
	}
	if count(`SELECT count(*) FROM database_grants g JOIN databases d ON d.id = g.database_id WHERE d.account_id = $1`, acct) != 0 ||
		count(`SELECT count(*) FROM principals WHERE username = 'alice' AND status = 'disabled'`) != 1 ||
		count(`SELECT count(*) FROM sessions s JOIN principals p ON p.id = s.principal_id WHERE p.username = 'alice'`) != 0 {
		t.Fatal("terminate left grants, an enabled principal or sessions")
	}
	if _, body := customer.get("/my"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("customer still signed in after termination")
	}
	if _, body := customer.post("/login", url.Values{"username": {"alice"}, "password": {newPW}}, nil); strings.Contains(body, "<h1>Overview</h1>") {
		t.Fatal("terminated customer signed in")
	}
	if code, _ := admin.get("/accounts/" + acct); code != 404 {
		t.Fatalf("terminated account page → %d", code)
	}
	if code, _ := admin.post("/accounts/"+acct+"/suspend", url.Values{"csrf_token": {csrf}}, nil); code != 404 {
		t.Fatalf("suspend a terminated account → %d", code)
	}

	// ── audit log page: filters
	code, body = admin.get("/audit?action=account.")
	for _, want := range []string{"account.created", "account.suspended", "account.unsuspended", "account.plan_changed",
		"account.password_reset", "account.terminated"} {
		if !strings.Contains(body, want) {
			t.Fatalf("audit page lacks %s (code %d)", want, code)
		}
	}
	if strings.Contains(body, "plan.updated") || strings.Contains(body, "login.succeeded") {
		t.Fatal("action filter let other actions through")
	}
	if _, body := admin.get("/audit?target=" + acct); strings.Contains(body, "plan.created") || !strings.Contains(body, "account.terminated") {
		t.Fatal("target filter")
	}
	if _, body := admin.get("/audit?actor=alice"); !strings.Contains(body, "login.succeeded") || strings.Contains(body, "account.created") {
		t.Fatal("actor filter")
	}
	if _, body := admin.get("/audit?target=not-a-uuid&actor=%3Cscript%3E"); !strings.Contains(body, "No matching entries") || strings.Contains(body, "<script>") {
		t.Fatal("bad filters should match nothing and be escaped")
	}
	if code, _ := customer.get("/audit"); code != 200 {
		t.Fatalf("signed-out GET /audit → %d", code)
	}
}

func TestIntegrationAuditPaging(t *testing.T) {
	db, _ := setup(t)
	ctx := context.Background()
	for i := 0; i < 7; i++ {
		if err := db.Audit(ctx, paneldb.AuditEntry{Via: "system", Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	page1, err := db.ListAudit(ctx, paneldb.AuditFilter{Action: "test.", Limit: 4})
	if err != nil || len(page1) != 4 {
		t.Fatalf("page 1: %d %v", len(page1), err)
	}
	page2, err := db.ListAudit(ctx, paneldb.AuditFilter{Action: "test.", Limit: 4, Before: page1[3].ID})
	if err != nil || len(page2) != 3 || page2[0].ID >= page1[3].ID {
		t.Fatalf("page 2: %d %v", len(page2), err)
	}
}
