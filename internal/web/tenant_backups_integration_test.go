//go:build integration

package web

import (
	"context"
	"html"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ourpanel/ourpanel/internal/auth"
	"github.com/ourpanel/ourpanel/internal/oauthdest"
	"github.com/ourpanel/ourpanel/internal/paneldb"
	"github.com/ourpanel/ourpanel/internal/secretbox"
)

// TestIntegrationCustomerBackups: a customer connects their own Drive, schedules backups
// within the plan's limits, and restores only their own account.
func TestIntegrationCustomerBackups(t *testing.T) {
	fake := &fakeProvider{challenges: map[string]string{}, drive: "b!drive-1"}
	prov := httptest.NewServer(fake)
	defer prov.Close()
	g := oauthdest.Google("gcid", "gcs")
	g.AuthURL, g.TokenURL = prov.URL+"/auth", prov.URL+"/token"
	testOAuth = map[string]oauthdest.Provider{"gdrive": g}
	t.Cleanup(func() { testOAuth = nil })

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
	next := func(body string) string {
		t.Helper()
		m := reRefresh.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no onward link: %s", body)
		}
		return html.UnescapeString(m[1])
	}
	hash, _ := auth.HashPassword("tenant-backup-pass-01")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	web1, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, adminID, 0)
	must(err)
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Own", FeatureSetID: fs, MaxBackupDestinations: 1, BackupRetentionDays: 7})
	must(err)
	basic, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Basic", FeatureSetID: fs})
	must(err)
	ids := map[string]string{}
	for n, p := range map[string]string{"alice": plan, "bob": plan, "carol": basic} {
		id, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: n, Email: n + "@example.net", PasswordHash: hash, PlanID: p, NodeID: web1})
		must(err)
		ids[n] = id
	}
	signIn := func(user string) (*client, string) {
		t.Helper()
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"tenant-backup-pass-01"}}, nil); code != 200 {
			t.Fatalf("%s sign-in → %d", user, code)
		}
		_, body := c.get("/my/security")
		return c, first(t, reCSRF, body)
	}
	alice, csrf := signIn("alice")

	code, body := alice.get("/my/backups")
	expect("page", code, body, 200, "Connect Google Drive")
	expect("nav", code, body, 200, `href="/my/backups" aria-current="page"`)
	if strings.Contains(body, "S3-compatible") || strings.Contains(body, "SFTP") {
		t.Fatal("customers connect only Google Drive or OneDrive")
	}

	// Connect: the shared callback bounces to finish, which works with alice's session.
	code, body = alice.post("/my/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "name": {"Mine"}, "path": {"site-backups"}}, nil)
	if code != 200 {
		t.Fatalf("start → %d", code)
	}
	finish := next(newClient(t, srv.URL).getBody(fake.authorize(t, next(body), "code-a")))
	code, body = alice.get(finish)
	expect("finish", code, body, 200, "Destination Mine connected to Google Drive.")
	var dest, owner string
	must(db.Pool.QueryRow(ctx, `SELECT id::text, account_id::text FROM backup_destinations WHERE display_name = 'Mine'`).Scan(&dest, &owner))
	if owner != ids["alice"] {
		t.Fatal("the destination is alice's")
	}
	if strings.Contains(body, "Connect Google Drive") {
		t.Fatal("the plan allows one destination")
	}

	// Schedule within the plan's retention, back up now once.
	code, body = alice.post("/my/backups/policy", url.Values{"csrf_token": {csrf}, "time": {"04:00"}, "retention_days": {"8"}, "destination": {dest}, "enabled": {"on"}}, nil)
	expect("too long", code, body, 422, "your plan keeps backups for up to 7 days")
	code, body = alice.post("/my/backups/policy", url.Values{"csrf_token": {csrf}, "time": {"04:00"}, "retention_days": {"7"}, "destination": {dest}, "enabled": {"on"}}, nil)
	expect("schedule", code, body, 200, "Backups run every day at 04:00 UTC.")
	code, body = alice.post("/my/backups/run", url.Values{"csrf_token": {csrf}}, nil)
	expect("back up now", code, body, 200, "Backup queued.")
	code, body = alice.post("/my/backups/run", url.Values{"csrf_token": {csrf}}, nil)
	expect("again", code, body, 409, "a backup is already waiting")

	// The provider's backups show up too, without the provider's details.
	box, err := secretbox.New(testKEK)
	must(err)
	adminDest, err := db.CreateBackupDestination(ctx, paneldb.BackupDestinationInput{Provider: "s3", Name: "Provider Bucket",
		Config: map[string]string{"endpoint": "https://s3.example.com", "bucket": "bk"}, Secret: map[string]string{"access_key_id": "a", "secret_access_key": "s"}}, box.Seal)
	must(err)
	must(db.SaveBackupPolicy(ctx, "", paneldb.BackupPolicy{Time: "02:00", RetentionDays: 30, DestinationID: adminDest, Enabled: true}))
	_, err = db.BackUpNow(ctx, "", time.Now())
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE backup_runs SET status = 'failed', error = 'repository s3:bk/internal-path is locked' WHERE destination_id = $1 AND account_id = $2`, adminDest, ids["alice"])
	must(err)
	var aliceRun, bobRun string
	must(db.Pool.QueryRow(ctx, `UPDATE backup_runs SET status = 'succeeded', snapshot_id = '4f3c2b1a9d8e', started_at = now(), finished_at = now()
		WHERE destination_id = $1 RETURNING id::text`, dest).Scan(&aliceRun))
	must(db.Pool.QueryRow(ctx, `UPDATE backup_runs SET status = 'succeeded', snapshot_id = '0a0b0c0d' , started_at = now(), finished_at = now()
		WHERE account_id = $1 RETURNING id::text`, ids["bob"]).Scan(&bobRun))
	code, body = alice.get("/my/backups")
	expect("provider's run", code, body, 200, "your hosting provider")
	if strings.Contains(body, "internal-path") || strings.Contains(body, "Provider Bucket") || strings.Contains(body, "bob") {
		t.Fatal("alice sees only her runs, and not the provider's details")
	}
	expect("restore link", code, body, 200, "/my/backups/runs/"+aliceRun+"/restore")

	// Restore: only her own account.
	code, body = alice.get("/my/backups/runs/" + bobRun + "/restore")
	expect("bob's backup", code, body, 404, "can't be restored")
	code, _ = alice.post("/my/backups/runs/"+bobRun+"/restore", url.Values{"csrf_token": {csrf}, "files": {"on"}, "confirm": {"bob"}}, nil)
	if code != 404 {
		t.Fatalf("restoring bob's backup → %d", code)
	}
	code, body = alice.post("/my/backups/runs/"+aliceRun+"/restore", url.Values{"csrf_token": {csrf}, "files": {"on"}, "confirm": {"alice"}}, nil)
	expect("restore", code, body, 200, "Restore of alice queued.")

	// Bob can't touch alice's destination.
	bob, bobCSRF := signIn("bob")
	bob.post("/my/backups/destinations/"+dest+"/delete", url.Values{"csrf_token": {bobCSRF}}, nil)
	code, body = bob.post("/my/backups/oauth/start", url.Values{"csrf_token": {bobCSRF}, "provider": {"gdrive"}, "destination": {dest}}, nil)
	code, body = bob.get(next(newClient(t, srv.URL).getBody(fake.authorize(t, next(body), "code-b"))))
	expect("bob reconnecting alice's", code, body, 404, "no longer exists")

	// Alice reconnects her own.
	code, body = alice.post("/my/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "destination": {dest}}, nil)
	code, body = alice.get(next(newClient(t, srv.URL).getBody(fake.authorize(t, next(body), "code-c"))))
	expect("alice reconnecting", code, body, 200, "Mine is connected again.")

	// The admin page stays the admin's.
	admin := newClient(t, srv.URL)
	admin.post("/login", url.Values{"username": {"admin"}, "password": {"tenant-backup-pass-01"}}, nil)
	if _, body := admin.get("/backups"); strings.Contains(body, "/backups/destinations/"+dest+"/delete") || strings.Contains(body, `value="`+dest+`"`) {
		t.Fatal("customers' destinations aren't the admin's")
	}
	// Removing her destination ends her schedule.
	code, body = alice.post("/my/backups/destinations/"+dest+"/delete", url.Values{"csrf_token": {csrf}}, nil)
	expect("remove", code, body, 200, "Destination Mine removed.")
	if p, _ := db.BackupPolicyOf(ctx, ids["alice"]); p != nil {
		t.Fatal("the schedule ends with its destination")
	}

	// A plan without own destinations: restore only.
	carol, _ := signIn("carol")
	code, body = carol.get("/my/backups")
	expect("carol", code, body, 200, "Your plan doesn't include backups to your own Google Drive or OneDrive.")
	if strings.Contains(body, "Connect Google Drive") || strings.Contains(body, "<h2>Schedule</h2>") {
		t.Fatal("nothing to connect on carol's plan")
	}
	// A plan without the backups feature: no page, and no finishing a sign-in either.
	var nobk string
	must(db.Pool.QueryRow(ctx, `INSERT INTO feature_sets (name, features) VALUES ('nobk', ARRAY['domains','account']) RETURNING id::text`).Scan(&nobk))
	nobkPlan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "No backups", FeatureSetID: nobk, MaxBackupDestinations: 1})
	must(err)
	_, _, err = db.CreateAccount(ctx, paneldb.AccountInput{Username: "dave", Email: "dave@example.net", PasswordHash: hash, PlanID: nobkPlan, NodeID: web1})
	must(err)
	dave, _ := signIn("dave")
	if code, _ := dave.get("/my/backups"); code != 403 {
		t.Fatalf("dave's backups page → %d", code)
	}
	code, body = dave.get("/backups/oauth/finish?state=x&code=y")
	expect("dave finishing", code, body, 403, "doesn't allow backup destinations")

	// The plan form sets the limits.
	_, body = admin.get("/security")
	acsrf := first(t, reCSRF, body)
	form := url.Values{"csrf_token": {acsrf}, "name": {"Formed"}, "feature_set": {fs}, "disk_gb": {"1"}, "inodes": {"1000"}, "cpu": {"1"}, "memory_gb": {"1"},
		"max_domains": {"1"}, "max_databases": {"1"}, "max_mailboxes": {"1"}, "max_db_connections": {"0"},
		"max_backup_destinations": {"2"}, "backup_retention_days": {"0"}}
	code, body = admin.post("/plans", form, nil)
	expect("retention 0", code, body, 422, "kept 1 to 3650 days")
	form.Set("backup_retention_days", "30")
	if code, _ = admin.post("/plans", form, nil); code != 200 {
		t.Fatalf("plan → %d", code)
	}
	var formed string
	var maxDest, days int
	must(db.Pool.QueryRow(ctx, `SELECT id::text, max_backup_destinations, backup_retention_days FROM plans WHERE name = 'Formed'`).Scan(&formed, &maxDest, &days))
	if maxDest != 2 || days != 30 {
		t.Fatalf("plan limits %d %d", maxDest, days)
	}
	form.Set("max_backup_destinations", "0")
	form.Set("backup_retention_days", "60")
	if code, _ = admin.post("/plans/"+formed, form, nil); code != 200 {
		t.Fatalf("plan update → %d", code)
	}
	must(db.Pool.QueryRow(ctx, `SELECT max_backup_destinations, backup_retention_days FROM plans WHERE id = $1`, formed).Scan(&maxDest, &days))
	if maxDest != 0 || days != 60 {
		t.Fatalf("updated plan limits %d %d", maxDest, days)
	}

	var n int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('backup_destination.created','backup_policy.updated','backup.started','backup.restore_requested','backup_destination.deleted') AND actor_id IS NOT NULL`).Scan(&n))
	if n != 5 {
		t.Fatalf("audit entries: %d", n)
	}
}
