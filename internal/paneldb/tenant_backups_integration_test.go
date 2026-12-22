//go:build integration

package paneldb

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/ourpanel/ourpanel/internal/secretbox"
)

// TestIntegrationTenantBackups: customers' own destinations and policy stay theirs, within
// the plan's limits, and queue only their account.
func TestIntegrationTenantBackups(t *testing.T) {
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
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs, MaxBackupDestinations: 1, BackupRetentionDays: 7})
	must(err)
	none, err := db.CreatePlan(ctx, PlanInput{Name: "None", FeatureSetID: fs})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, admin, 0)
	must(err)
	acct := func(name, p string) string {
		id, _, err := db.CreateAccount(ctx, AccountInput{Username: name, Email: name + "@example.net", PasswordHash: "x", PlanID: p, NodeID: node})
		must(err)
		return id
	}
	alice, bob, carol := acct("alice", plan), acct("bob", plan), acct("carol", none)
	drive := func(owner, name string) (string, error) {
		return db.CreateBackupDestination(ctx, BackupDestinationInput{AccountID: owner, Provider: "gdrive", Name: name,
			Config: map[string]string{"path": "bk"}, Secret: map[string]string{"token": `{"access_token":"a","refresh_token":"r"}`}}, box.Seal)
	}
	var be BackupError
	if _, err := db.CreateBackupDestination(ctx, BackupDestinationInput{AccountID: alice, Provider: "s3", Name: "x",
		Config: map[string]string{"endpoint": "https://s3", "bucket": "b"}, Secret: map[string]string{"access_key_id": "a", "secret_access_key": "s"}}, box.Seal); !errors.As(err, &be) {
		t.Fatalf("customer S3: %v", err)
	}
	ad, err := drive(alice, "Alice's Drive")
	must(err)
	if _, err := drive(alice, "Second"); !errors.As(err, &be) {
		t.Fatalf("over the plan's limit: %v", err)
	}
	if _, err := drive(carol, "Carol's"); !errors.As(err, &be) {
		t.Fatalf("a plan without own destinations: %v", err)
	}
	bd, err := drive(bob, "Bob's Drive")
	must(err)
	adminDest, err := drive("", "Admin Drive")
	must(err)
	if ds, _ := db.ListBackupDestinations(ctx, alice); len(ds) != 1 || ds[0].ID != ad {
		t.Fatalf("alice sees %v", ds)
	}
	if ds, _ := db.ListBackupDestinations(ctx, ""); len(ds) != 1 || ds[0].ID != adminDest {
		t.Fatalf("the admin's list holds only theirs: %v", ds)
	}

	// Policy: only one's own destination, within the plan's retention.
	if err := db.SaveBackupPolicy(ctx, alice, BackupPolicy{Time: "04:00", RetentionDays: 8, DestinationID: ad, Enabled: true}); !errors.As(err, &be) {
		t.Fatalf("over the plan's retention: %v", err)
	}
	for _, d := range []string{bd, adminDest} {
		if err := db.SaveBackupPolicy(ctx, alice, BackupPolicy{Time: "04:00", RetentionDays: 7, DestinationID: d, Enabled: true}); !errors.As(err, &be) {
			t.Fatalf("someone else's destination: %v", err)
		}
	}
	if err := db.SaveBackupPolicy(ctx, "", BackupPolicy{Time: "04:00", RetentionDays: 7, DestinationID: ad, Enabled: true}); !errors.As(err, &be) {
		t.Fatalf("the admin policy can't use a customer's destination: %v", err)
	}
	must(db.SaveBackupPolicy(ctx, alice, BackupPolicy{Time: "04:00", RetentionDays: 7, DestinationID: ad, Enabled: true}))
	must(db.SaveBackupPolicy(ctx, "", BackupPolicy{Time: "02:00", RetentionDays: 30, DestinationID: adminDest, Enabled: true}))
	if p, _ := db.BackupPolicyOf(ctx, alice); p == nil || p.DestinationID != ad || p.RetentionDays != 7 {
		t.Fatalf("alice's policy: %+v", p)
	}
	if p, _ := db.BackupPolicyOf(ctx, bob); p != nil {
		t.Fatal("bob has no policy")
	}

	// Due tomorrow: the admin's queues everyone, alice's queues alice to her Drive.
	tomorrow := time.Now().UTC().Add(24 * time.Hour).Truncate(24 * time.Hour).Add(5 * time.Hour)
	n, err := db.QueueBackups(ctx, tomorrow)
	must(err)
	if n != 4 {
		t.Fatalf("queued %d, want 3 (admin) + 1 (alice)", n)
	}
	if n, _ := db.QueueBackups(ctx, tomorrow.Add(time.Hour)); n != 0 {
		t.Fatal("once a day")
	}
	if n, _ := db.BackUpNow(ctx, alice, tomorrow); n != 0 {
		t.Fatal("alice's backup is already waiting")
	}
	if n, _ := db.BackUpNow(ctx, bob, tomorrow); n != 0 {
		t.Fatal("bob has no policy")
	}
	runs, err := db.ListBackupRuns(ctx, OnlyAccount(alice), 50)
	must(err)
	own := 0
	for _, r := range runs {
		if r.Account != "alice" {
			t.Fatalf("alice sees %s's run", r.Account)
		}
		if r.Own {
			own++
		}
	}
	if len(runs) != 2 || own != 1 {
		t.Fatalf("alice's runs: %d, own %d", len(runs), own)
	}

	// The plan caps retention at claim time too (it was lowered after the policy was saved).
	_, err = db.Pool.Exec(ctx, `UPDATE plans SET backup_retention_days = 3 WHERE id = $1`, plan)
	must(err)
	days := map[string]int{}
	for i := 0; i < 4; i++ {
		jobs, err := db.ClaimBackupRuns(ctx)
		must(err)
		for _, j := range jobs {
			days[j.DestinationID+"/"+strconv.Itoa(j.UID)] = j.RetentionDays
			must(db.FinishBackupRun(ctx, j.RunID, "succeeded", "abcdef01", nil, ""))
		}
	}
	got3, got30 := 0, 0
	for _, d := range days {
		switch d {
		case 3:
			got3++
		case 30:
			got30++
		}
	}
	if got3 != 1 || got30 != 3 {
		t.Fatalf("retention per job: %v", days)
	}
	if n, _ := db.QueueBackups(ctx, tomorrow.Add(2*time.Hour)); n != 0 {
		t.Fatal("all done, but each policy runs once a day")
	}

	// Reconnect and remove only one's own; removing it ends the schedule.
	if _, err := db.ReconnectBackupDestination(ctx, bob, ad, `{"access_token":"a","refresh_token":"r2"}`, "", box.Seal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob reconnecting alice's: %v", err)
	}
	if _, err := db.DeleteBackupDestination(ctx, bob, ad); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob removing alice's: %v", err)
	}
	if _, err := db.DeleteBackupDestination(ctx, alice, adminDest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alice removing the admin's: %v", err)
	}
	if name, err := db.DeleteBackupDestination(ctx, alice, ad); err != nil || name != "Alice's Drive" {
		t.Fatalf("alice removing hers: %q %v", name, err)
	}
	if p, _ := db.BackupPolicyOf(ctx, alice); p != nil {
		t.Fatal("alice's schedule ends with its destination")
	}
	if _, err := drive(alice, "New Drive"); err != nil {
		t.Fatalf("a removed destination frees its place: %v", err)
	}
	if n, _ := db.QueueBackups(ctx, tomorrow.Add(24*time.Hour)); n != 3 {
		t.Fatalf("next day: %d, want only the admin's 3", n)
	}
}
