//go:build integration

package nodes

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jobaid/UltraPanel/internal/enroll"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/pki"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

// TestIntegrationImport takes a cPanel backup from the node's folder to a working account:
// read, reviewed, made in the panel, loaded; and a load that fails is tried again.
func TestIntegrationImport(t *testing.T) {
	db := openDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ca, err := pki.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	must(err)
	master := httptest.NewServer(enroll.Handler(db, ca, log))
	defer master.Close()
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.test", "x")
	must(err)
	web := startNode(t, ctx, db, ca, master.URL, adminID, "web1.example.test", log)
	web2 := startNode(t, ctx, db, ca, master.URL, adminID, "web2.example.test", log)

	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range [][2]string{{"cp/shop", "DNS=shop.example"}, {"pds", "shop.test\n"}, {"homedir/public_html/index.html", "hi"},
		{"mysql/shop_wp.sql", "USE `shop_wp`;\nSELECT 1;\n"}, {"mysql/shop_old.sql", "SELECT 2;\n"}} {
		w.WriteHeader(&tar.Header{Name: "cpmove-shop/" + f[0], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f[1]))})
		io.WriteString(w, f[1])
	}
	must(w.Close())
	must(os.WriteFile(filepath.Join(web.imports, "cpmove-shop.tar"), b.Bytes(), 0o600))

	var fsID string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fsID))
	planID, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Starter", FeatureSetID: fsID, PHPVersions: []string{"8.4"}, MaxDomains: 5, MaxDatabases: 1})
	must(err)
	shop, uid, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "shop", Email: "shop@example.test", PasswordHash: "x", PlanID: planID, NodeID: web.id})
	must(err)
	box, _ := secretbox.New(make([]byte, 32))
	mgr, err := New(db, ca, log, Options{HeartbeatEvery: 100 * time.Millisecond, SweepEvery: 100 * time.Millisecond, CallTimeout: 5 * time.Second,
		MoveEvery: 50 * time.Millisecond, Secrets: box})
	must(err)
	go mgr.Run(ctx)
	state := func(want string) paneldb.Import {
		t.Helper()
		var im paneldb.Import
		waitFor(t, "import "+want, func() bool {
			l, err := db.AccountImports(ctx, shop)
			must(err)
			im = l[0]
			if im.State == "failed" && want != "failed" {
				t.Fatalf("import failed: %s", im.Error)
			}
			return im.State == want
		})
		return im
	}
	count := func(q string) (n int) {
		t.Helper()
		must(db.Pool.QueryRow(ctx, q, shop).Scan(&n))
		return n
	}

	// A file that isn't there.
	_, err = db.StartImport(ctx, shop, "none.tar", adminID)
	must(err)
	if im := state("failed"); im.Retryable() || im.Error == "" {
		t.Fatalf("%+v", im)
	}

	id, err := db.StartImport(ctx, shop, "cpmove-shop.tar", adminID)
	must(err)
	if _, err := db.StartImport(ctx, shop, "cpmove-shop.tar", adminID); !errors.Is(err, paneldb.ErrState) {
		t.Fatalf("a second import: %v", err)
	}
	im := state("ready")
	if im.ID != id || len(im.Summary.Sites) != 1 || len(im.Summary.Databases) != 2 {
		t.Fatalf("%+v", im.Summary)
	}
	if _, err := db.StartMove(ctx, shop, web2.id, adminID); !errors.Is(err, paneldb.ErrState) {
		t.Fatalf("moved while importing: %v", err)
	}

	// Two databases are more than the plan has: nothing is made.
	choice := paneldb.ImportChoice{Sites: []string{"shop.example"}, Databases: []string{"shop_wp", "shop_old"}, PHP: "8.4", Password: "pw-0123456789abc"}
	var item *paneldb.ImportItemError
	if _, err := db.ConfirmImport(ctx, shop, id, choice, box.Seal); !errors.Is(err, paneldb.ErrPlanLimit) || !errors.As(err, &item) || item.Database != "shop_old" {
		t.Fatalf("over the plan: %v", err)
	}
	if n := count(`SELECT count(*) FROM domains WHERE account_id = $1`); n != 0 {
		t.Fatalf("%d domains left behind", n)
	}

	choice.Databases = choice.Databases[:1]
	user, err := db.ConfirmImport(ctx, shop, id, choice, box.Seal)
	must(err)
	if user != fmt.Sprintf("t%d_shop", uid) {
		t.Fatalf("user %q", user)
	}
	im = state("done")
	name := fmt.Sprintf("t%d_wp", uid)
	if im.Plan.Databases["shop_wp"] != name || im.Finished == nil {
		t.Fatalf("%+v", im)
	}
	if got, _ := os.ReadFile(web.sink); string(got) != fmt.Sprintf("--user=%s %s pw-0123456789abc\nSELECT 1;\n", user, name) {
		t.Fatalf("loaded %q", got)
	}
	if l := web.mysql.log(); !slices.Contains(l, "ensure-user "+user) {
		t.Fatalf("loaded before the user was there: %v", l)
	}
	if n := count(`SELECT count(*) FROM domains WHERE account_id = $1 AND name IN ('shop.example','shop.test','www.shop.example')`); n != 3 {
		t.Fatalf("%d domains", n)
	}
	if n := count(`SELECT count(*) FROM account_imports WHERE account_id = $1 AND secret_enc IS NOT NULL`); n != 0 {
		t.Fatal("the password was kept")
	}
	if _, err := db.StartImport(ctx, shop, "cpmove-shop.tar", adminID); !errors.Is(err, paneldb.ErrNotEmpty) {
		t.Fatalf("import over a live account: %v", err)
	}
	if err := db.RetryImport(ctx, shop, id); !errors.Is(err, paneldb.ErrState) {
		t.Fatalf("retried a finished import: %v", err)
	}
}

// TestIntegrationImportRetry: a load that fails keeps its password for another try, and
// waits for the node to have the account's databases and users.
func TestIntegrationImportRetry(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.test", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.test", "127.0.0.1:1", []string{"web", "db"}, adminID, time.Minute)
	must(err)
	var fsID string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fsID))
	planID, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Starter", FeatureSetID: fsID})
	must(err)
	shop, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "shop", Email: "shop@example.test", PasswordHash: "x", PlanID: planID, NodeID: node})
	must(err)
	box, _ := secretbox.New(make([]byte, 32))
	id, err := db.StartImport(ctx, shop, "a.tar", adminID)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE account_imports SET state = 'ready', summary = '{"user":"shop","sites":[{"name":"shop.example","docroot":"public_html"}],"databases":[{"name":"shop_wp","suffix":"wp"}]}' WHERE id = $1`, id)
	must(err)
	_, err = db.ConfirmImport(ctx, shop, id, paneldb.ImportChoice{Sites: []string{"shop.example"}, Databases: []string{"shop_wp"}, Password: "pw-1"}, box.Seal)
	must(err)

	work := func() paneldb.ImportWork {
		t.Helper()
		l, err := db.OpenImports(ctx)
		must(err)
		if len(l) != 1 {
			t.Fatalf("%d open imports", len(l))
		}
		return l[0]
	}
	m := &Manager{opt: Options{Secrets: box}}
	tables := []string{"accounts", "domains", "databases", "database_users"}
	observed := func(table, gen string) {
		t.Helper()
		_, err := db.Pool.Exec(ctx, `UPDATE `+table+` SET observed_generation = `+gen)
		must(err)
	}
	for _, table := range tables {
		observed(table, "desired_generation")
	}
	for _, table := range tables {
		observed(table, "desired_generation - 1")
		if req, err := m.importRequest(work()); err != nil || req != nil {
			t.Fatalf("load started before the node has %s: %v %v", table, req, err)
		}
		observed(table, "desired_generation")
	}
	for range 2 {
		req, err := m.importRequest(work())
		must(err)
		if req.Kind != "import-run" || string(req.Secret) != "pw-1" || req.Params["databases"] == "" || req.Params["db_user"] == "" {
			t.Fatalf("%v", req)
		}
		must(db.FinishImport(ctx, id, "disk full"))
		must(db.RetryImport(ctx, shop, id))
	}
}
