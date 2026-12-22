//go:build integration

package web

import (
	"context"
	"html"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// TestIntegrationUsagePages: customers see their own usage on the overview, admins on the
// account page.
func TestIntegrationUsagePages(t *testing.T) {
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
	hash, _ := auth.HashPassword("usage-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web"}, adminID, 0)
	must(err)
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "P", FeatureSetID: fs, DiskMB: 10240, Inodes: 1000, MemoryMB: 1024})
	must(err)
	alice, aUID, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "alice", Email: "alice@example.net", PasswordHash: hash, PlanID: plan, NodeID: node})
	must(err)
	_, _, err = db.CreateAccount(ctx, paneldb.AccountInput{Username: "bob", Email: "bob@example.net", PasswordHash: hash, PlanID: plan, NodeID: node})
	must(err)
	signIn := func(user string) *client {
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"usage-test-pass-0123"}}, nil); code != 200 {
			t.Fatalf("%s sign-in", user)
		}
		return c
	}
	ac := signIn("alice")
	_, body := ac.get("/my")
	has("unmeasured overview", body, "Not measured yet")

	now := time.Now().UTC()
	for i, cpu := range []uint64{1e6, 18e6} {
		_, err := db.RecordUsage(ctx, node, now.Add(time.Duration(i-1)*time.Hour), []paneldb.UsageReport{
			{UID: uint32(aUID), Disk: 2 << 30, Inodes: 950, DB: 3 << 20, Memory: 200 << 20, CPUUsecTotal: cpu}})
		must(err)
	}
	_, body = ac.get("/my")
	has("overview", body, "2.0 GiB of 10 GB")
	has("overview", body, `<meter min="0" max="`+strconv.Itoa(10240<<20)+`" high="`+strconv.Itoa(10240<<20*90/100)+`" value="`+strconv.Itoa(2<<30)+`"`)
	has("overview", body, `950 of 1000`)
	has("overview", body, "3.0 MiB")
	has("overview", body, "17 s")
	has("overview", body, "200.0 MiB now")

	if _, body := signIn("bob").get("/my"); !strings.Contains(body, "Not measured yet") || strings.Contains(body, "2.0 GiB") {
		t.Fatal("bob sees only his own usage")
	}
	admin := signIn("admin")
	_, body = admin.get("/accounts/" + alice)
	has("account page", body, "2.0 GiB of 10 GB")
	has("account page", body, "17 s")
}
