//go:build integration

// Integration tests against a real PostgreSQL. Run with:
//
//	ULTRAPANEL_TEST_PG_DSN='postgres://op@127.0.0.1:55432/ultrapanel_test?sslmode=require' \
//	  go test -tags integration ./internal/paneldb/
//
// The database is wiped first. On PG < 18 a stand-in uuidv7() is created.
package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("ULTRAPANEL_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ULTRAPANEL_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	db, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	var ver int
	if err := db.Pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if ver < 180000 {
		if _, err := db.Pool.Exec(ctx, `CREATE FUNCTION uuidv7() RETURNS uuid LANGUAGE sql AS 'SELECT gen_random_uuid()'`); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestIntegrationControlPlane(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	// ── migrations apply once, then are a no-op
	applied, err := db.Migrate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) < 2 || applied[0] != "0001_init.sql" {
		t.Fatalf("applied %v", applied)
	}
	if again, err := db.Migrate(ctx); err != nil || len(again) != 0 {
		t.Fatalf("second migrate: %v %v", again, err)
	}

	// ── LISTEN outbox
	notified := make(chan string, 4)
	lctx, lcancel := context.WithCancel(ctx)
	defer lcancel()
	go db.Listen(lctx, ChannelOutbox, func(p string) { notified <- p })
	time.Sleep(300 * time.Millisecond) // let LISTEN register

	// ── fixtures
	var nodeID, fsID, planID, principalID, accountID string
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Pool.QueryRow(ctx, `INSERT INTO nodes (hostname, roles, grpc_endpoint) VALUES ('web1.example.net', '{web}', 'web1:7443') RETURNING id::text`).Scan(&nodeID))
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fsID))
	must(db.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id) VALUES ('Starter', $1) RETURNING id::text`, fsID).Scan(&planID))
	must(db.Pool.QueryRow(ctx, `INSERT INTO principals (kind, username, email) VALUES ('user', 'alice', 'alice@example.net') RETURNING id::text`).Scan(&principalID))

	// tenant row + outbox gen 1 in one tx
	must(db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO accounts (principal_id, plan_id, node_id, unix_uid)
			VALUES ($1, $2, $3, nextval('account_uid_seq')) RETURNING id::text`,
			principalID, planID, nodeID).Scan(&accountID); err != nil {
			return err
		}
		return Enqueue(ctx, tx, Change{Kind: KindTenant, ID: accountID, NodeID: nodeID, Payload: map[string]any{"unix_uid": 100000}}, 1)
	}))

	select {
	case p := <-notified:
		if p != nodeID {
			t.Fatalf("notify payload %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no NOTIFY for outbox insert")
	}

	// bump → gen 2
	var gen int64
	must(db.InTx(ctx, func(tx pgx.Tx) error {
		var err error
		gen, err = Bump(ctx, tx, Change{Kind: KindTenant, ID: accountID, NodeID: nodeID, Payload: map[string]any{"suspended": true}})
		return err
	}))
	if gen != 2 {
		t.Fatalf("gen = %d", gen)
	}

	// ── dispatch, strictly in order per resource: gen 2 waits until gen 1 is through
	var seen []int64
	deliver := func(_ context.Context, it OutboxItem) error {
		seen = append(seen, it.Generation)
		if it.Generation == 2 {
			return errors.New("node unreachable")
		}
		return nil
	}
	n, err := db.DispatchOutbox(ctx, nodeID, 10, deliver)
	must(err)
	if n != 1 || len(seen) != 1 || seen[0] != 1 {
		t.Fatalf("dispatch round 1 n=%d seen=%v", n, seen)
	}
	// gen 2's delivery fails (backoff); nothing is redelivered immediately
	n, err = db.DispatchOutbox(ctx, nodeID, 10, deliver)
	must(err)
	if n != 0 || len(seen) != 2 || seen[1] != 2 {
		t.Fatalf("dispatch round 2 n=%d seen=%v", n, seen)
	}
	var attempts int
	var lastErr string
	must(db.Pool.QueryRow(ctx, `SELECT attempts, last_error FROM outbox WHERE generation = 2`).Scan(&attempts, &lastErr))
	if attempts != 1 || lastErr != "node unreachable" {
		t.Fatalf("attempts=%d err=%q", attempts, lastErr)
	}
	n, err = db.DispatchOutbox(ctx, nodeID, 10, func(context.Context, OutboxItem) error { return nil })
	must(err)
	if n != 0 {
		t.Fatalf("backed-off row was redelivered early (n=%d)", n)
	}

	// ── generation fencing on observe
	cond := json.RawMessage(`[{"type":"Ready","status":true}]`)
	if ok, err := db.Observe(ctx, KindTenant, accountID, 3, cond); err != nil || ok {
		t.Fatalf("observed a generation beyond desired: ok=%v err=%v", ok, err)
	}
	if ok, err := db.Observe(ctx, KindTenant, accountID, 2, cond); err != nil || !ok {
		t.Fatalf("observe 2: ok=%v err=%v", ok, err)
	}
	if ok, err := db.Observe(ctx, KindTenant, accountID, 1, cond); err != nil || ok {
		t.Fatalf("stale observe accepted: ok=%v err=%v", ok, err)
	}
	if _, err := db.Observe(ctx, Kind("accounts; DROP TABLE x"), accountID, 9, nil); err == nil {
		t.Fatal("unknown kind accepted")
	}

	// ── WebAuthn challenge is single-use
	cid, err := db.PutChallenge(ctx, principalID, "login", json.RawMessage(`{"challenge":"abc"}`), time.Minute)
	must(err)
	if pid, data, err := db.TakeChallenge(ctx, cid, "login"); err != nil || pid != principalID || string(data) == "" {
		t.Fatalf("take: %q %s %v", pid, data, err)
	}
	if _, _, err := db.TakeChallenge(ctx, cid, "login"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("challenge reused: %v", err)
	}

	// ── temp link is single-use and purpose-bound
	tok, err := db.CreateTempLink(ctx, "sso", principalID, map[string]string{"to": "/dashboard"}, 15*time.Minute)
	must(err)
	if _, _, err := db.ConsumeTempLink(ctx, tok, "password_reset"); !errors.Is(err, ErrNotFound) {
		t.Fatal("link usable for another purpose")
	}
	if _, _, err := db.ConsumeTempLink(ctx, tok, "sso"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.ConsumeTempLink(ctx, tok, "sso"); !errors.Is(err, ErrNotFound) {
		t.Fatal("link reused")
	}

	// ── sessions: create, touch, expire
	stok, err := db.CreateSession(ctx, principalID, SessionOpts{Idle: time.Hour, Absolute: 12 * time.Hour, UserAgent: "test"})
	must(err)
	s, err := db.TouchSession(ctx, stok, time.Hour)
	if err != nil || s.PrincipalID != principalID {
		t.Fatalf("touch: %+v %v", s, err)
	}
	if _, err := db.TouchSession(ctx, stok+"x", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal("forged session accepted")
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE sessions SET idle_expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TouchSession(ctx, stok, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired session accepted")
	}
	purged, err := db.PurgeExpired(ctx)
	must(err)
	if purged < 1 {
		t.Fatalf("purged %d", purged)
	}

	// ── schema guards
	if _, err := db.Pool.Exec(ctx, `INSERT INTO domains (account_id, name, kind, docroot) VALUES ($1, 'Bad Domain', 'primary', 'x')`, accountID); err == nil {
		t.Fatal("invalid domain name accepted")
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO databases (account_id, name) VALUES ($1, 'wordpress')`, accountID); err == nil {
		t.Fatal("database without tenant prefix accepted")
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO backup_destinations (owner_scope, provider, display_name, restic_password_enc) VALUES ('account', 'gdrive', 'x', '\x00')`); err == nil {
		t.Fatal("account-scope destination without account accepted")
	}
}

// TestIntegrationScope: account scopes on lists and deletes. The zero Scope matches
// nothing, so code that forgets to set one fails closed.
func TestIntegrationScope(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var fs string
	if err := db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs); err != nil {
		t.Fatal(err)
	}
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	if err != nil {
		t.Fatal(err)
	}
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, admin, 0)
	if err != nil {
		t.Fatal(err)
	}
	acct := func(name string) string {
		id, _, err := db.CreateAccount(ctx, AccountInput{Username: name, Email: name + "@example.net", PasswordHash: "x", PlanID: plan, NodeID: node})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := acct("alice"), acct("bob")
	site := func(account, name string) string {
		id, err := db.CreateSite(ctx, AllAccounts, SiteInput{AccountID: account, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	site(a, "alice.example")
	bobSite := site(b, "bob.example")

	n := func(sc Scope) int {
		s, err := db.ListSites(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		return len(s)
	}
	if n(AllAccounts) != 2 || n(OnlyAccount(a)) != 1 || n(OnlyAccount(b)) != 1 || n(Scope{}) != 0 {
		t.Fatalf("site counts: all=%d alice=%d bob=%d zero=%d", n(AllAccounts), n(OnlyAccount(a)), n(OnlyAccount(b)), n(Scope{}))
	}
	if _, err := db.DeleteSite(ctx, Scope{}, bobSite); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zero scope delete: %v", err)
	}
	if _, err := db.DeleteSite(ctx, OnlyAccount(a), bobSite); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other account's delete: %v", err)
	}
	if _, err := db.DeleteSite(ctx, OnlyAccount(b), bobSite); err != nil {
		t.Fatalf("own delete: %v", err)
	}
	ca, err := db.AccountOfPrincipal(ctx, "00000000-0000-0000-0000-000000000000")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown principal: %+v %v", ca, err)
	}
}
