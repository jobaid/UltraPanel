//go:build integration

package web

import (
	"context"
	"html"
	"net/url"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/cpbackup"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// TestIntegrationImportPage: an admin has a backup read, reviews it and imports it; a taken
// domain imports nothing, and nobody else gets in.
func TestIntegrationImportPage(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("import-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "P", FeatureSetID: fs, PHPVersions: []string{"8.3", "8.4"}, DiskMB: 1, MaxDatabases: 1})
	must(err)
	account := func(name string) string {
		id, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: name, Email: name + "@example.net", PasswordHash: hash, PlanID: plan, NodeID: node})
		must(err)
		_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'active' WHERE id = $1`, id)
		must(err)
		return id
	}
	alice, bob := account("alice"), account("bob")
	_, err = db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: bob, Name: "taken.example"})
	must(err)
	signIn := func(user, page string) (*client, string) {
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"import-test-pass-0123"}}, nil); code != 200 {
			t.Fatalf("%s sign-in", user)
		}
		_, body := c.get(page)
		return c, first(t, reCSRF, body)
	}
	admin, csrf := signIn("admin", "/accounts/"+alice)
	post := func(path string, want int, text string, form url.Values) string {
		t.Helper()
		form.Set("csrf_token", csrf)
		code, body := admin.post("/accounts/"+path, form, nil)
		body = html.UnescapeString(body)
		if code != want || !strings.Contains(body, text) {
			t.Fatalf("%s → %d, wanted %d and %q", path, code, want, text)
		}
		return body
	}
	imports := func() int {
		var n int
		must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM account_imports`).Scan(&n))
		return n
	}

	if _, body := admin.get("/accounts/" + bob); strings.Contains(body, "Import a cPanel backup") {
		t.Fatal("offers an import into an account with a site")
	}
	post(bob+"/imports", 409, "already has sites", url.Values{"file": {"cpmove-a.tar.gz"}})
	post(alice+"/imports", 422, "without a folder", url.Values{"file": {"../etc/x.tar"}})

	customer, ccsrf := signIn("alice", "/my/databases")
	customer.post("/accounts/"+alice+"/imports", url.Values{"csrf_token": {ccsrf}, "file": {"cpmove-a.tar.gz"}}, nil)
	if imports() != 0 {
		t.Fatal("a refused import was stored")
	}

	post(alice+"/imports", 200, "Reading the backup", url.Values{"file": {" cpmove-a.tar.gz "}})
	post(alice+"/imports", 409, "one is already open", url.Values{"file": {"cpmove-a.tar.gz"}})
	list, err := db.AccountImports(ctx, alice)
	must(err)
	id := list[0].ID
	post(alice+"/imports/"+id+"/confirm", 409, "isn't waiting", url.Values{})
	must(db.ImportInspected(ctx, id, &cpbackup.Summary{User: "a", Files: 3, Bytes: 5 << 20, Notes: []string{"Cron jobs aren't imported."},
		Sites:     []cpbackup.Site{{Name: "a.example", Docroot: "public_html", Aliases: []string{"a.test"}}, {Name: "taken.example", Docroot: "taken"}},
		Databases: []cpbackup.Database{{Name: "a_wp", Suffix: "wp", Bytes: 2048}, {Name: "a_old", Suffix: "old"}}}))
	_, body := admin.get("/accounts/" + alice)
	body = html.UnescapeString(body)
	for _, want := range []string{`value="a.example" checked`, "a.test", `value="a_wp" checked`, "_wp", "2.0 KiB", "more than the plan's disk", "Cron jobs aren't", "PHP 8.3"} {
		if !strings.Contains(body, want) {
			t.Fatalf("review lacks %q", want)
		}
	}

	confirm := alice + "/imports/" + id + "/confirm"
	post(confirm, 409, "taken.example: That domain", url.Values{"site": {"a.example", "taken.example"}, "php": {"8.4"}})
	post(confirm, 422, "doesn't include PHP 7.4", url.Values{"site": {"a.example"}, "php": {"7.4"}})
	post(confirm, 422, "a_old: The plan doesn't allow more databases", url.Values{"site": {"a.example"}, "database": {"a_wp", "a_old"}, "php": {"8.4"}})
	var sites int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM domains WHERE account_id = $1`, alice).Scan(&sites))
	if sites != 0 {
		t.Fatalf("%d domains left behind", sites)
	}
	// An import of another account's isn't this account's.
	post(bob+"/imports/"+id+"/discard", 409, "isn't waiting", url.Values{})
	post(bob+"/imports/"+id+"/confirm", 409, "isn't waiting", url.Values{})

	body = post(confirm, 200, "Import started", url.Values{"site": {"a.example"}, "database": {"a_wp"}, "php": {"8.4"}})
	if !strings.Contains(body, "Password for t") || !strings.Contains(body, "wp-config.php") || !strings.Contains(body, "a_wp</td>") {
		t.Fatal("the new database, user and password aren't shown")
	}
	if _, body = admin.get("/accounts/" + alice); strings.Contains(body, "Password for t") {
		t.Fatal("the password is shown again")
	}
	post(alice+"/imports/"+id+"/discard", 409, "isn't waiting", url.Values{})
	post(alice+"/imports/"+id+"/retry", 409, "can't be tried again", url.Values{})
	must(db.FinishImport(ctx, id, "the disk is full"))
	if _, body = admin.get("/accounts/" + alice); !strings.Contains(body, "the disk is full") || !strings.Contains(body, "Try again") {
		t.Fatal("a failed import can't be retried")
	}
	post(alice+"/imports/"+id+"/retry", 200, "Importing", url.Values{})

	// Discarding an import nobody confirmed leaves the way free for another.
	carol := account("carol")
	post(carol+"/imports", 200, "Reading the backup", url.Values{"file": {"c.tgz"}})
	list, _ = db.AccountImports(ctx, carol)
	must(db.ImportInspected(ctx, list[0].ID, &cpbackup.Summary{User: "c"}))
	post(carol+"/imports/"+list[0].ID+"/discard", 200, "Import discarded", url.Values{})
	post(carol+"/imports", 200, "Reading the backup", url.Values{"file": {"c.tgz"}})
	var audits int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'account.import_%'`).Scan(&audits))
	if audits != 6 {
		t.Fatalf("%d audit entries", audits)
	}
}
