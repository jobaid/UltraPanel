//go:build integration

package paneldb

import (
	"context"
	"testing"
	"time"
)

// TestIntegrationUsage: samples go to the account the reporting node hosts; CPU time is
// summed across counter restarts; old samples are pruned; scopes apply.
func TestIntegrationUsage(t *testing.T) {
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
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	n1, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, admin, 0)
	must(err)
	n2, _, err := db.AddNode(ctx, "web2.example.net", "web2.example.net:7443", []string{"web"}, admin, 0)
	must(err)
	acct := func(name, node string) (string, uint32) {
		id, uid, err := db.CreateAccount(ctx, AccountInput{Username: name, Email: name + "@example.net", PasswordHash: "x", PlanID: plan, NodeID: node})
		must(err)
		return id, uint32(uid)
	}
	alice, aUID := acct("alice", n1)
	bob, bUID := acct("bob", n2)
	gone, gUID := acct("gone", n1)
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET deleted_at = now() WHERE id = $1`, gone)
	must(err)

	if u, err := db.AccountUsage(ctx, AllAccounts, alice); err != nil || u != nil {
		t.Fatalf("not measured yet: %v %v", u, err)
	}
	t0 := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Hour)
	at := func(h float64) time.Time { return t0.Add(time.Duration(h * float64(time.Hour))) }
	// web1 reports alice, bob (who lives on web2: stale, ignored), a deleted account and a stranger.
	n, err := db.RecordUsage(ctx, n1, at(0), []UsageReport{
		{UID: aUID, Disk: 1 << 30, Inodes: 100, DB: 5 << 20, Memory: 100 << 20, CPUUsecTotal: 10e6},
		{UID: bUID, Disk: 9}, {UID: gUID, Disk: 9}, {UID: 999999, Disk: 9}})
	must(err)
	if n != 1 {
		t.Fatalf("stored %d, want only alice's", n)
	}
	// 10 s more CPU, then the slice restarted (counter at 4 s), then 3 s more; memory peaks at 300 MiB.
	for _, s := range []struct {
		h        float64
		cpu, mem uint64
	}{{1, 20e6, 300 << 20}, {2, 4e6, 50 << 20}, {3, 7e6, 80 << 20}} {
		if _, err := db.RecordUsage(ctx, n1, at(s.h), []UsageReport{{UID: aUID, Disk: 2 << 30, Inodes: 120, DB: 6 << 20, Memory: s.mem, CPUUsecTotal: s.cpu}}); err != nil {
			t.Fatal(err)
		}
	}
	_, err = db.RecordUsage(ctx, n2, at(3), []UsageReport{{UID: bUID, Disk: 1, CPUUsecTotal: 1}})
	must(err)

	u, err := db.AccountUsage(ctx, AllAccounts, alice)
	must(err)
	if u == nil || !u.At.Equal(at(3)) || u.DiskBytes != 2<<30 || u.Inodes != 120 || u.DBBytes != 6<<20 || u.Memory != 80<<20 {
		t.Fatalf("latest: %+v", u)
	}
	if u.CPUSeconds24h != 10+4+3 || u.PeakMemory24h != 300<<20 {
		t.Fatalf("24h: cpu %v peak %d", u.CPUSeconds24h, u.PeakMemory24h)
	}
	if u, _ := db.AccountUsage(ctx, OnlyAccount(bob), alice); u != nil {
		t.Fatal("bob can't see alice's usage")
	}
	if u, _ := db.AccountUsage(ctx, OnlyAccount(alice), alice); u == nil {
		t.Fatal("alice sees her own")
	}

	// A sample more than a day before the latest doesn't count toward the 24 hours.
	_, err = db.RecordUsage(ctx, n1, at(30), []UsageReport{{UID: aUID, Memory: 1, CPUUsecTotal: 9e6}})
	must(err)
	if u, _ := db.AccountUsage(ctx, AllAccounts, alice); u.CPUSeconds24h != 0 || u.PeakMemory24h != 1 {
		t.Fatalf("a lone sample: %+v", u)
	}
	// Old samples go.
	_, err = db.RecordUsage(ctx, n1, at(3).Add(UsageKeep+time.Hour), nil)
	must(err)
	var left int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM usage_samples`).Scan(&left))
	if left != 1 {
		t.Fatalf("after pruning: %d samples, want the one from hour 30", left)
	}
}
