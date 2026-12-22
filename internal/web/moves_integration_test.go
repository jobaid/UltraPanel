//go:build integration

package web

import (
	"context"
	"html"
	"net/url"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// TestIntegrationMovePage: an admin starts a move from the account page and follows it;
// while it runs, nobody can change the account.
func TestIntegrationMovePage(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	has := func(what, body, want string) {
		t.Helper()
		if !strings.Contains(html.UnescapeString(body), want) {
			t.Fatalf("%s lacks %q", what, want)
		}
	}
	hash, _ := auth.HashPassword("move-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node := func(name string) string {
		id, _, err := db.AddNode(ctx, name, name+":7443", []string{"web", "db"}, adminID, 0)
		must(err)
		_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready', cert_serial = 'x' WHERE id = $1`, id)
		must(err)
		return id
	}
	web1, web2 := node("web1.example.net"), node("web2.example.net")
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "P", FeatureSetID: fs})
	must(err)
	alice, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "alice", Email: "alice@example.net", PasswordHash: hash, PlanID: plan, NodeID: web1})
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'active' WHERE id = $1`, alice)
	must(err)
	signIn := func(user, page string) (*client, string) {
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"move-test-pass-0123"}}, nil); code != 200 {
			t.Fatalf("%s sign-in", user)
		}
		_, body := c.get(page)
		return c, first(t, reCSRF, body)
	}

	admin, csrf := signIn("admin", "/accounts/"+alice)
	_, body := admin.get("/accounts/" + alice)
	has("account page", body, `<option value="`+web2+`">web2.example.net</option>`)
	if strings.Contains(body, `<option value="`+web1+`">`) {
		t.Fatal("offers the account's own node")
	}
	if code, body := admin.post("/accounts/"+alice+"/move", url.Values{"csrf_token": {csrf}, "node": {web1}}, nil); code != 422 || !strings.Contains(body, "Choose a ready node") {
		t.Fatalf("move to its own node → %d", code)
	}
	code, body := admin.post("/accounts/"+alice+"/move", url.Values{"csrf_token": {csrf}, "node": {web2}}, nil)
	if code != 200 {
		t.Fatalf("move → %d", code)
	}
	has("after start", body, "Move started.")
	has("after start", body, "web1.example.net → web2.example.net")
	has("after start", body, "Preparing")
	if strings.Contains(body, `action="/accounts/`+alice+`/move"`) {
		t.Fatal("offers a second move while one runs")
	}
	var audits int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'account.move_started' AND target_id = $1`, alice).Scan(&audits))
	if audits != 1 {
		t.Fatal("move not audited")
	}

	// Frozen: the customer and the admin are told why they can't change anything.
	ms, err := db.OpenMoves(ctx)
	must(err)
	_, err = db.AdvanceMove(ctx, ms[0].ID, "open", "copy")
	must(err)
	must(db.FreezeMove(ctx, ms[0].ID))
	if code, body := admin.post("/accounts/"+alice+"/suspend", url.Values{"csrf_token": {csrf}}, nil); code != 409 || !strings.Contains(body, "moving to another server") {
		t.Fatalf("suspend while moving → %d", code)
	}
	ac, acsrf := signIn("alice", "/my/databases")
	if code, _ := ac.post("/my/databases", url.Values{"csrf_token": {acsrf}, "name": {"shop"}}, nil); code < 400 {
		t.Fatalf("customer change while moving → %d", code)
	}
	_, body = admin.get("/accounts/" + alice)
	has("frozen", body, "Freezing the sites")
	has("frozen", body, "nobody can change the account")

	// The move route is the admin's: a customer is sent to their own panel.
	_, body = ac.post("/accounts/"+alice+"/move", url.Values{"csrf_token": {acsrf}, "node": {web2}}, nil)
	var moves int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM account_moves`).Scan(&moves))
	if moves != 1 || strings.Contains(body, "Move started") {
		t.Fatalf("a customer started a move (%d moves)", moves)
	}
}
