//go:build integration

package web

import (
	"context"
	"html"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/ourpanel/ourpanel/internal/auth"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

func TestIntegrationBackupsPage(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what string, code int, body string, wantCode int, wantText string) {
		t.Helper()
		if code != wantCode || !strings.Contains(html.UnescapeString(body), wantText) {
			t.Fatalf("%s → %d, want %d with %q", what, code, wantCode, wantText)
		}
	}
	hash, _ := auth.HashPassword("backup-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	web1, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Basic", FeatureSetID: fs})
	must(err)
	for _, n := range []string{"alice", "bob"} {
		_, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: n, Email: n + "@example.net", PasswordHash: hash, PlanID: plan, NodeID: web1})
		must(err)
	}
	signIn := func(user, security string) (*client, string) {
		t.Helper()
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"backup-test-pass-0123"}}, nil); code != 200 {
			t.Fatalf("%s sign-in → %d", user, code)
		}
		_, body := c.get(security)
		return c, first(t, reCSRF, body)
	}
	admin, csrf := signIn("admin", "/security")

	var n int
	code, body := admin.get("/backups")
	expect("empty page", code, body, 200, "Add a destination first.")
	code, body = admin.post("/backups/run", url.Values{"csrf_token": {csrf}}, nil)
	expect("back up with nothing set", code, body, 409, "Nothing to back up")

	s3 := url.Values{"csrf_token": {csrf}, "provider": {"s3"}, "name": {"Offsite"}, "s3_endpoint": {"http://s3.example.com"}, "s3_bucket": {"bk"},
		"s3_access_key_id": {"AKIDEXAMPLE"}, "s3_secret_access_key": {"very-secret-key-value"}}
	code, body = admin.post("/backups/destinations", s3, nil)
	expect("plain http endpoint", code, body, 422, "must start with https://")
	if strings.Contains(body, "very-secret-key-value") || !strings.Contains(body, `value="bk"`) {
		t.Fatal("a refused form keeps its settings but never echoes the secret")
	}
	s3.Set("s3_endpoint", "https://s3.example.com")
	code, body = admin.post("/backups/destinations", s3, nil)
	expect("add destination", code, body, 200, "Destination Offsite added.")
	var dest string
	var secret []byte
	must(db.Pool.QueryRow(ctx, `SELECT id::text, secret_enc FROM backup_destinations WHERE display_name = 'Offsite'`).Scan(&dest, &secret))
	if strings.Contains(string(secret), "very-secret-key-value") {
		t.Fatal("the secret must be sealed")
	}

	code, body = admin.post("/backups/policy", url.Values{"csrf_token": {csrf}, "time": {"02:30"}, "retention_days": {"30"}, "destination": {dest}, "enabled": {"on"}}, nil)
	expect("save policy", code, body, 200, "Backups run every day at 02:30 UTC.")
	expect("destination in use", code, body, 200, "used by the policy")
	code, body = admin.post("/backups/destinations/"+dest+"/delete", url.Values{"csrf_token": {csrf}}, nil)
	expect("delete in use", code, body, 409, "The backup policy uses that destination")

	code, body = admin.post("/backups/run", url.Values{"csrf_token": {csrf}}, nil)
	expect("back up now", code, body, 200, "2 account backups queued.")
	expect("runs listed", code, body, 200, "alice")
	expect("runs listed", code, body, 200, "queued")

	// ── restore: alice's backup succeeded with one database in it.
	var aliceID, aliceRun string
	must(db.Pool.QueryRow(ctx, `SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id WHERE p.username = 'alice'`).Scan(&aliceID))
	var aliceUID int
	must(db.Pool.QueryRow(ctx, `SELECT unix_uid FROM accounts WHERE id = $1`, aliceID).Scan(&aliceUID))
	shop := "t" + strconv.Itoa(aliceUID) + "_shop"
	_, err = db.Pool.Exec(ctx, `INSERT INTO databases (account_id, name) VALUES ($1, $2)`, aliceID, shop)
	must(err)
	must(db.Pool.QueryRow(ctx, `
		UPDATE backup_runs SET status = 'succeeded', snapshot_id = '4f3c2b1a9d8e', databases = ARRAY[$2], started_at = now(), finished_at = now()
		 WHERE account_id = $1 RETURNING id::text`, aliceID, shop).Scan(&aliceRun))
	_, err = db.Pool.Exec(ctx, `UPDATE backup_runs SET status = 'failed', error = 'x' WHERE account_id <> $1`, aliceID)
	must(err)
	code, body = admin.get("/backups")
	expect("restore link", code, body, 200, "/backups/runs/"+aliceRun+"/restore")
	if strings.Count(body, "Restore…") != 1 {
		t.Fatal("only succeeded backups can be restored")
	}
	code, body = admin.get("/backups/runs/" + aliceRun + "/restore")
	expect("restore page", code, body, 200, "Restore alice")
	expect("restore page database", code, body, 200, `value="`+shop+`"`)
	restoreURL := "/backups/runs/" + aliceRun + "/restore"
	code, body = admin.post(restoreURL, url.Values{"csrf_token": {csrf}, "files": {"on"}, "database": {shop}, "confirm": {"bob"}}, nil)
	expect("wrong confirmation", code, body, 422, "Type the account's username to confirm.")
	code, body = admin.post(restoreURL, url.Values{"csrf_token": {csrf}, "confirm": {"alice"}}, nil)
	expect("nothing chosen", code, body, 422, "choose the files, a database, or both")
	code, body = admin.post(restoreURL, url.Values{"csrf_token": {csrf}, "database": {"t1_other"}, "confirm": {"alice"}}, nil)
	expect("foreign database", code, body, 422, "has no database t1_other")
	code, body = admin.post(restoreURL, url.Values{"csrf_token": {csrf}, "files": {"on"}, "database": {shop}, "confirm": {"alice"}}, nil)
	expect("restore", code, body, 200, "Restore of alice queued.")
	expect("restore listed", code, body, 200, "Restore · files · "+shop)
	var files bool
	var dbs []string
	must(db.Pool.QueryRow(ctx, `SELECT restore_files, databases FROM backup_runs WHERE kind = 'restore' AND restore_of = $1`, aliceRun).Scan(&files, &dbs))
	if !files || len(dbs) != 1 || dbs[0] != shop {
		t.Fatalf("restore row: %v %v", files, dbs)
	}
	code, body = admin.post(restoreURL, url.Values{"csrf_token": {csrf}, "files": {"on"}, "confirm": {"alice"}}, nil)
	expect("second restore", code, body, 409, "already has a backup or restore waiting")
	code, body = admin.get("/backups/runs/0190aaaa-0000-7000-8000-000000000000/restore")
	expect("unknown run", code, body, 404, "can't be restored")
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'backup.restore_requested' AND target_id = $1`, aliceID).Scan(&n))
	if n != 1 {
		t.Fatalf("restore audit entries: %d", n)
	}

	// Only admins see backups: customers are sent to their own panel.
	alice, aliceCSRF := signIn("alice", "/my/security")
	if _, body := alice.get("/backups"); strings.Contains(body, "Offsite") || strings.Contains(body, "Recent backups") {
		t.Fatal("customers must not see /backups")
	}
	if _, body := alice.get(restoreURL); strings.Contains(body, "Type <strong") {
		t.Fatal("customers must not see the restore page")
	}
	alice.post(restoreURL, url.Values{"csrf_token": {aliceCSRF}, "files": {"on"}, "confirm": {"alice"}}, nil)
	_, err = db.Pool.Exec(ctx, `UPDATE backup_runs SET status = 'succeeded'`)
	must(err)
	alice.post("/backups/run", url.Values{"csrf_token": {aliceCSRF}}, nil)
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM backup_runs`).Scan(&n))
	if n != 3 {
		t.Fatal("customers must not start backups")
	}

	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('backup_destination.created','backup_policy.updated','backup.started')`).Scan(&n))
	if n != 3 {
		t.Fatalf("audit entries: %d", n)
	}
	var details string
	must(db.Pool.QueryRow(ctx, `SELECT details::text FROM audit_log WHERE action = 'backup_destination.created'`).Scan(&details))
	if strings.Contains(details, "very-secret") || strings.Contains(details, "AKIDEXAMPLE") {
		t.Fatalf("audit must not hold credentials: %s", details)
	}
}
