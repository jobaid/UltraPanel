//go:build integration

package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestIntegrationMoves: who can move where, the freeze and thaw, and the switch: node,
// outbox, DNS, relay password and the old node's cleanup.
func TestIntegrationMoves(t *testing.T) {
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
	one := func(q string, args ...any) (s string) {
		t.Helper()
		must(db.Pool.QueryRow(ctx, q, args...).Scan(&s))
		return s
	}
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs, MaxDomains: 5})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node := func(name, v4 string, ready bool, roles ...string) string {
		id, _, err := db.AddNode(ctx, name, name+":7443", roles, admin, 0)
		must(err)
		if ready {
			_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready', cert_serial = 'x', public_ipv4 = $2::inet WHERE id = $1`, id, v4)
			must(err)
		}
		return id
	}
	web1 := node("web1.example.net", "192.0.2.1", true, "web", "db")
	web2 := node("web2.example.net", "192.0.2.2", true, "web", "db")
	webOnly := node("web3.example.net", "192.0.2.3", true, "web")
	cold := node("web4.example.net", "192.0.2.4", false, "web", "db")
	dns1 := node("dns1.example.net", "192.0.2.53", true, "dns")
	node("mail1.example.net", "192.0.2.25", true, "mail")

	alice, uid, err := db.CreateAccount(ctx, AccountInput{Username: "alice", Email: "a@example.net", PasswordHash: "x", PlanID: plan, NodeID: web1})
	must(err)
	site, err := db.CreateSite(ctx, AllAccounts, SiteInput{AccountID: alice, Name: "alice.example", Aliases: []string{"www.alice.example"}})
	must(err)
	_, _, err = db.CreateDatabase(ctx, AllAccounts, DatabaseInput{AccountID: alice, Suffix: "wp"})
	must(err)
	dbID := one(`SELECT id::text FROM databases WHERE account_id = $1`, alice)
	seal := func(pt, aad []byte) ([]byte, error) { return append([]byte("sealed:"), pt...), nil }
	_, _, err = db.CreateDatabaseUser(ctx, AllAccounts, DatabaseUserInput{AccountID: alice, Suffix: "wp", Password: "pw-0123456789", DatabaseIDs: []string{dbID}}, seal)
	must(err)
	zone, _, err := db.CreateDNSZone(ctx, AllAccounts, site, []string{"ns1.host.test"})
	must(err)
	_, _, err = db.CreateMailDomain(ctx, AllAccounts, site, seal)
	must(err)
	oldHash := one(`SELECT mail_relay_hash FROM accounts WHERE id = $1`, alice)
	// Everything so far reached web1 (and the DNS and mail nodes).
	_, err = db.Pool.Exec(ctx, `UPDATE outbox SET delivered_at = now()`)
	must(err)
	for _, tb := range []string{"accounts", "domains", "databases", "database_users", "dns_zones", "mail_domains"} {
		_, err = db.Pool.Exec(ctx, `UPDATE `+tb+` SET observed_generation = desired_generation`)
		must(err)
	}

	// ── where it can go
	targets, err := db.MoveTargets(ctx, alice)
	must(err)
	if len(targets) != 1 || targets[0].ID != web2 {
		t.Fatalf("targets %v: want only web2 (not itself, web-only, not ready, dns)", targets)
	}
	for _, bad := range []string{web1, webOnly, cold, dns1, "nope"} {
		if _, err := db.StartMove(ctx, alice, bad, admin); !errors.Is(err, ErrNoMoveTarget) {
			t.Errorf("move to %s: %v", bad, err)
		}
	}
	move, err := db.StartMove(ctx, alice, web2, admin)
	must(err)
	if _, err := db.StartMove(ctx, alice, web2, admin); !errors.Is(err, ErrState) {
		t.Fatalf("a second move: %v", err)
	}
	work := func() MoveWork {
		t.Helper()
		ms, err := db.OpenMoves(ctx)
		must(err)
		for _, m := range ms {
			if m.ID == move {
				return m
			}
		}
		t.Fatal("move not open")
		return MoveWork{}
	}
	if w := work(); w.State != "open" || w.UID != uint32(uid) || w.Source != web1 || w.Target != web2 ||
		!slices.Equal(w.Databases, []string{"t" + strconv.Itoa(uid) + "_wp"}) || !slices.Equal(w.Sites, []string{"alice.example"}) {
		t.Fatalf("work %+v", w)
	}
	must(db.SetMoveJob(ctx, move, "open", "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"))
	if w := work(); w.JobID == "" {
		t.Fatal("job not recorded")
	}
	if ok, err := db.AdvanceMove(ctx, move, "open", "copy"); !ok || err != nil {
		t.Fatalf("advance: %v %v", ok, err)
	}
	if ok, _ := db.AdvanceMove(ctx, move, "open", "copy"); ok || work().JobID != "" {
		t.Fatal("advanced twice, or kept the old job")
	}

	// ── freeze: suspended on web1, nobody can change the account
	must(db.FreezeMove(ctx, move))
	if s := one(`SELECT status FROM accounts WHERE id = $1`, alice); s != "moving" {
		t.Fatalf("status %s", s)
	}
	latest := func(kind, id string) (node string, payload map[string]any) {
		t.Helper()
		var raw []byte
		must(db.Pool.QueryRow(ctx, `SELECT node_id::text, payload FROM outbox WHERE resource_kind = $1 AND resource_id = $2 ORDER BY id DESC LIMIT 1`, kind, id).Scan(&node, &raw))
		must(json.Unmarshal(raw, &payload))
		return node, payload
	}
	if n, p := latest("tenant", alice); n != web1 || p["suspended"] != true {
		t.Fatalf("tenant to %s: %v", n, p)
	}
	if n, p := latest("domain", site); n != web1 || p["suspended"] != true {
		t.Fatalf("site to %s: %v", n, p)
	}
	if frozen, _ := db.MoveFrozen(ctx, alice); frozen {
		t.Fatal("frozen before web1 applied it")
	}
	if err := db.SuspendAccount(ctx, AllAccounts, alice, ""); !errors.Is(err, ErrMoving) {
		t.Fatalf("admin suspend while moving: %v", err)
	}
	if _, _, err := db.CreateDatabase(ctx, OnlyAccount(alice), DatabaseInput{AccountID: alice, Suffix: "x"}); !errors.Is(err, ErrMoving) {
		t.Fatalf("customer change while moving: %v", err)
	}
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET observed_generation = desired_generation WHERE id = $1;`, alice)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE domains SET observed_generation = desired_generation WHERE account_id = $1`, alice)
	must(err)
	if frozen, _ := db.MoveFrozen(ctx, alice); !frozen {
		t.Fatal("not frozen after web1 applied it")
	}

	// ── to the final copy
	_, err = db.AdvanceMove(ctx, move, "freeze", "stop")
	must(err)
	_, err = db.AdvanceMove(ctx, move, "stop", "final")
	must(err)
	// A change queued for web1 that web1 never got (it would hold the new node back).
	_, err = db.Pool.Exec(ctx, `INSERT INTO outbox (node_id, resource_kind, resource_id, generation, payload) VALUES ($1, 'domain', $2, 99, '{}')`, web1, site)
	must(err)

	// ── switch
	must(db.SwitchMove(ctx, move, seal))
	if n, s := one(`SELECT node_id::text FROM accounts WHERE id = $1`, alice), one(`SELECT status FROM accounts WHERE id = $1`, alice); n != web2 || s != "provisioning" {
		t.Fatalf("after switch: node %s status %s", n, s)
	}
	if n := one(`SELECT count(*)::text FROM outbox WHERE node_id = $1 AND delivered_at IS NULL`, web1); n != "0" {
		t.Fatalf("%s undelivered rows still wait for web1", n)
	}
	if _, p := latest("tenant", alice); p["suspended"] != false && p["suspended"] != nil {
		t.Fatalf("tenant on web2 suspended: %v", p)
	}
	for kind, id := range map[string]string{"tenant": alice, "domain": site, "database": dbID, "database_user": one(`SELECT id::text FROM database_users WHERE account_id = $1`, alice)} {
		if n, _ := latest(kind, id); n != web2 {
			t.Errorf("%s queued for %s, want web2", kind, n)
		}
	}
	// A new relay password, sealed for web2, and its hash for the mail node.
	if h := one(`SELECT mail_relay_hash FROM accounts WHERE id = $1`, alice); h == oldHash {
		t.Fatal("relay password not changed")
	}
	if s := one(`SELECT coalesce(encode(secret_enc, 'escape'), '') FROM outbox WHERE resource_kind = 'tenant' AND resource_id = $1 ORDER BY id DESC LIMIT 1`, alice); !strings.HasPrefix(s, "sealed:") {
		t.Fatalf("relay secret %q", s)
	}
	if _, p := latest("mail_domain", one(`SELECT id::text FROM mail_domains WHERE account_id = $1`, alice)); p["relay_password_hash"] != one(`SELECT mail_relay_hash FROM accounts WHERE id = $1`, alice) {
		t.Fatalf("mail node has the old relay hash: %v", p)
	}
	// DNS points at web2.
	if c := one(`SELECT string_agg(name || '=' || content, ',' ORDER BY name) FROM dns_records WHERE zone_id = $1 AND type = 'A'`, zone); c != "@=192.0.2.2,www=192.0.2.2" {
		t.Fatalf("A records %s", c)
	}
	if n, _ := latest("dns_zone", zone); n != dns1 {
		t.Fatalf("zone queued for %s", n)
	}
	// The old node's cleanup: sites first, the tenant last, all marked deleted, at the
	// generations web2 got.
	items, err := db.MoveCleanup(ctx, move)
	must(err)
	var kinds []string
	for _, it := range items {
		kinds = append(kinds, string(it.Kind))
		var p map[string]any
		must(json.Unmarshal(it.Payload, &p))
		desired := one(`SELECT desired_generation::text FROM `+kindTables[it.Kind]+` WHERE id = $1`, it.ResourceID)
		if p["deleted"] != true || strconv.FormatInt(it.Generation, 10) != desired {
			t.Errorf("cleanup %s: gen %d (desired %s) %v", it.Kind, it.Generation, desired, p)
		}
	}
	if !slices.Equal(kinds, []string{"domain", "database_user", "database", "tenant"}) {
		t.Fatalf("cleanup order %v", kinds)
	}
	must(db.CleanedUp(ctx, move, items[0].ID))
	if left, _ := db.MoveCleanup(ctx, move); len(left) != 3 {
		t.Fatalf("%d left", len(left))
	}
	if w := work(); w.State != "converge" {
		t.Fatalf("state %s", w.State)
	}
	if done, _ := db.MoveConverged(ctx, alice); done {
		t.Fatal("converged before web2 applied anything")
	}
	for _, tb := range []string{"accounts", "domains", "databases", "dns_zones", "database_users"} {
		if done, _ := db.MoveConverged(ctx, alice); done {
			t.Fatalf("converged before web2 applied %s", tb)
		}
		_, err = db.Pool.Exec(ctx, `UPDATE `+tb+` SET observed_generation = desired_generation`)
		must(err)
	}
	if done, _ := db.MoveConverged(ctx, alice); !done {
		t.Fatal("not converged")
	}
	_, err = db.AdvanceMove(ctx, move, "converge", "cleanup")
	must(err)
	if ms, _ := db.AccountMoves(ctx, alice); len(ms) != 1 || ms[0].FreezeEnded == nil || ms[0].Freeze() <= 0 || ms[0].TargetHost != "web2.example.net" {
		t.Fatalf("moves %+v", ms)
	}
	_, _ = db.AdvanceMove(ctx, move, "cleanup", "close")
	_, _ = db.AdvanceMove(ctx, move, "close", "done")
	if ms, _ := db.AccountMoves(ctx, alice); ms[0].Open() || ms[0].Finished == nil || ms[0].Label() != "Moved" {
		t.Fatalf("done %+v", ms[0])
	}

	// ── a move that fails after the freeze gives the account back
	back, err := db.StartMove(ctx, alice, web1, admin)
	must(err)
	_, _ = db.AdvanceMove(ctx, back, "open", "copy")
	must(db.FreezeMove(ctx, back))
	_, _ = db.AdvanceMove(ctx, back, "freeze", "stop")
	must(db.ThawMove(ctx, back, "stop", "copy failed"))
	if s := one(`SELECT status FROM accounts WHERE id = $1`, alice); s != "provisioning" {
		t.Fatalf("thawed status %s", s)
	}
	if n, p := latest("domain", site); n != web2 || p["suspended"] != false && p["suspended"] != nil {
		t.Fatalf("thawed site to %s: %v", n, p)
	}
	must(db.FailMove(ctx, back, ""))
	must(db.FailMove(ctx, back, "late")) // already failed: unchanged
	if ms, _ := db.AccountMoves(ctx, alice); ms[0].State != "failed" || ms[0].Error != "copy failed" {
		t.Fatalf("failed move %+v", ms[0])
	}
	if _, err := db.StartMove(ctx, alice, web1, admin); err != nil {
		t.Fatalf("a new move after a failed one: %v", err)
	}
}
