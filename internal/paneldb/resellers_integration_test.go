//go:build integration

package paneldb

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// TestIntegrationResellerLimits: package limits hold when requests race, and reseller
// scopes see only their own accounts, also when narrowed.
func TestIntegrationResellerLimits(t *testing.T) {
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
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs, DiskMB: 1024})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, admin, 0)
	must(err)
	pkg, err := db.CreateResellerPackage(ctx, ResellerPackageInput{Name: "Four", MaxAccounts: 4, PlanIDs: []string{plan}})
	must(err)
	r1, err := db.CreateReseller(ctx, "resone", "one@example.net", "x", pkg)
	must(err)
	r2, err := db.CreateReseller(ctx, "restwo", "two@example.net", "x", pkg)
	must(err)

	// Ten requests at once for four places: exactly four succeed.
	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := range errs {
		wg.Go(func() {
			name := "race" + string(rune('a'+i))
			_, _, errs[i] = db.CreateAccount(ctx, AccountInput{Username: name, Email: name + "@example.net", PasswordHash: "x",
				PlanID: plan, NodeID: node, ResellerID: r1})
		})
	}
	wg.Wait()
	made := 0
	for _, err := range errs {
		switch {
		case err == nil:
			made++
		case !errors.Is(err, ErrResellerAccounts):
			t.Fatal(err)
		}
	}
	if made != 4 {
		t.Fatalf("%d accounts made, the package allows 4", made)
	}

	other, _, err := db.CreateAccount(ctx, AccountInput{Username: "elsewhere", Email: "e@example.net", PasswordHash: "x", PlanID: plan, NodeID: node, ResellerID: r2})
	must(err)
	n := func(sc Scope) int {
		t.Helper()
		l, err := db.ListAccounts(ctx, sc)
		must(err)
		return len(l)
	}
	if n(AllAccounts) != 5 || n(OnlyReseller(r1)) != 4 || n(OnlyReseller(r2)) != 1 || n(OnlyReseller("")) != 0 {
		t.Fatalf("all=%d r1=%d r2=%d empty=%d", n(AllAccounts), n(OnlyReseller(r1)), n(OnlyReseller(r2)), n(OnlyReseller("")))
	}
	if n(OnlyReseller(r1).Narrow(other)) != 0 || n(OnlyReseller(r2).Narrow(other)) != 1 || n(AllAccounts.Narrow(other)) != 1 {
		t.Fatal("Narrow must keep the reseller limit")
	}

	// The database itself refuses an account under someone who isn't a reseller.
	if _, _, err := db.CreateAccount(ctx, AccountInput{Username: "under", Email: "u@example.net", PasswordHash: "x", PlanID: plan, NodeID: node, ResellerID: admin}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("account under an admin: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE accounts SET reseller_id = $1 WHERE id = $2`, admin, other); err == nil {
		t.Fatal("reseller_id accepted an admin")
	}
}
