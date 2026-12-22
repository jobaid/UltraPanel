//go:build integration

package nodes

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/agent"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
	"github.com/jobaid/UltraPanel/internal/enroll"
	"github.com/jobaid/UltraPanel/internal/mtls"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/pki"
	"github.com/jobaid/UltraPanel/internal/secretbox"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

// TestMoveHelperProcess stands in for mysqldump and mysql in the move test.
func TestMoveHelperProcess(t *testing.T) {
	if os.Getenv("ULTRAPANEL_MOVE_HELPER") != "1" {
		return
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	switch args[0] {
	case "mysqldump":
		io.WriteString(os.Stdout, "-- dump of "+args[len(args)-1]+"\n")
	case "mysql":
		b, _ := io.ReadAll(os.Stdin)
		f, _ := os.OpenFile(os.Getenv("ULTRAPANEL_MOVE_SINK"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		f.Write(b)
		f.Close()
	case "setpriv": // an import's tar and mysql, run as the tenant
		b, _ := io.ReadAll(os.Stdin)
		if slices.Contains(args, "mysql") {
			f, _ := os.OpenFile(os.Getenv("ULTRAPANEL_MOVE_SINK"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			fmt.Fprintf(f, "%s %s %s\n%s", args[len(args)-2], args[len(args)-1], os.Getenv("MYSQL_PWD"), b)
			f.Close()
		}
	case "fail":
		io.WriteString(os.Stderr, "ERROR 1045: access denied")
		os.Exit(1)
	}
	os.Exit(0)
}

// moveDB stands in for the Percona part of a move.
type moveDB struct {
	mu       sync.Mutex
	users    []perconamysql.UserHash
	imported []perconamysql.UserHash
	locks    []bool
}

func (d *moveDB) TenantUsers(context.Context, uint32) ([]perconamysql.UserHash, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.users), nil
}
func (d *moveDB) ImportUsers(_ context.Context, us []perconamysql.UserHash) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.imported = append(d.imported, us...)
	return nil
}
func (d *moveDB) LockUsers(_ context.Context, _ uint32, lock bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.locks = append(d.locks, lock)
	return nil
}
func (d *moveDB) locked() []bool { d.mu.Lock(); defer d.mu.Unlock(); return slices.Clone(d.locks) }

// testNode is one enrolled, serving agent (dry run, recording runners).
type testNode struct {
	id, host string
	run      *agent.DryRunner
	mysql    *recordingEngine
	moveDB   *moveDB
	mover    *agent.Mover
	imports  string // the folder for backups to import
	fs       *agent.DryFS
	sink     string
	fail     map[string]bool // commands that fail (by name)
	mu       sync.Mutex
}

func (n *testNode) failing(name string, on bool) { n.mu.Lock(); n.fail[name] = on; n.mu.Unlock() }

func (n *testNode) ran(prefix ...string) bool {
	for _, argv := range slices.Clone(n.run.Ran) {
		if len(argv) >= len(prefix) && slices.Equal(argv[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

func startNode(t *testing.T, ctx context.Context, db *paneldb.DB, ca *pki.CA, master, adminID, host string, log *slog.Logger) *testNode {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	id, secret, err := db.AddNode(ctx, host, lis.Addr().String(), []string{"web", "db"}, adminID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	idDir := filepath.Join(t.TempDir(), "id")
	if _, err := enroll.Enroll(ctx, enroll.ClientOptions{MasterURL: master, Token: enroll.FormatToken(secret, ca.Fingerprint()), Dir: idDir, AllowHTTP: true}); err != nil {
		t.Fatal(err)
	}
	kp, err := mtls.NewReloadable(filepath.Join(idDir, enroll.CertFile), filepath.Join(idDir, enroll.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := mtls.LoadCAPool(filepath.Join(idDir, enroll.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	applied, _ := agent.OpenAppliedStore(stateDir)
	specs, _ := agent.OpenSpecStore(filepath.Join(stateDir, "specs"))
	n := &testNode{id: id, host: host, run: &agent.DryRunner{}, mysql: &recordingEngine{}, fs: &agent.DryFS{},
		sink: filepath.Join(t.TempDir(), "loaded.sql"), fail: map[string]bool{}, imports: t.TempDir(),
		moveDB: &moveDB{users: []perconamysql.UserHash{{User: "", Host: "localhost", Plugin: "caching_sha2_password", Hash: "24412430"}}}}
	paths := webstack.DefaultPaths()
	certs := &agent.CertManager{StateFile: filepath.Join(stateDir, "certs.json"), CertFiles: paths.CertFiles, FS: n.fs, Log: log, Disabled: "dry run"}
	certs.Load()
	sites := &agent.SiteReconciler{Paths: paths, Runner: n.run, FS: n.fs, Specs: specs, Applied: applied, Certs: certs,
		StateDir: stateDir, OLSUser: "nobody", OLSGroup: "nobody", DryRun: true, Log: log}
	if err := sites.Init(); err != nil {
		t.Fatal(err)
	}
	n.mover = &agent.Mover{Root: "/srv/tenants", Dir: "/var/lib/ultrapanel/moves", Self: "/usr/sbin/panel-agent",
		CertFiles: paths.CertFiles, DB: n.moveDB, Runner: n.run, FS: n.fs, Log: log,
		Dial: func(nodeID, endpoint string) (agentv1.NodeAgentClient, error) {
			return dial(t, endpoint, mtls.ClientConfig(kp, pool, nodeID)), nil
		},
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			n.mu.Lock()
			if n.fail[name] {
				name = "fail"
			}
			n.mu.Unlock()
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=TestMoveHelperProcess", "--", name}, args...)...)
			cmd.Env = append(os.Environ(), "ULTRAPANEL_MOVE_HELPER=1", "ULTRAPANEL_MOVE_SINK="+n.sink)
			return cmd
		}}
	svc := &agent.Service{NodeID: id, Hostname: host, Roles: []string{"web", "db"}, Applied: applied, Specs: specs, Sites: sites, Log: log,
		DBs:     &agent.DBReconciler{Engine: n.mysql},
		Tenants: &agent.TenantReconciler{Root: "/srv/tenants", Runner: n.run, DryRun: true},
		Moves:   n.mover,
		Imports: &agent.Importer{Root: "/srv/tenants", Dir: n.imports, MySQLSocket: "/run/mysqld/mysqld.sock", Command: n.mover.Command}}
	srv := agent.NewServer(mtls.ServerConfig(kp, pool), svc)
	srv.SetServing(true)
	go srv.GRPC.Serve(lis)
	t.Cleanup(srv.GRPC.Stop)
	return n
}

// TestIntegrationAccountMove is the Phase 6 exit test: a live move between two nodes, with
// the sites frozen for under 60 seconds, the old node cleaned up afterwards, and a failed
// move that gives the account back.
func TestIntegrationAccountMove(t *testing.T) {
	db := openDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	ca, err := pki.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	master := httptest.NewServer(enroll.Handler(db, ca, log))
	defer master.Close()
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.test", "x")
	if err != nil {
		t.Fatal(err)
	}
	web1 := startNode(t, ctx, db, ca, master.URL, adminID, "web1.example.test", log)
	web2 := startNode(t, ctx, db, ca, master.URL, adminID, "web2.example.test", log)

	var fsID string
	db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fsID)
	planID, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Starter", FeatureSetID: fsID, MaxDomains: 5})
	if err != nil {
		t.Fatal(err)
	}
	alice, uid, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "alice", Email: "alice@example.test", PasswordHash: "x", PlanID: planID, NodeID: web1.id})
	if err != nil {
		t.Fatal(err)
	}
	user := fmt.Sprintf("t%d_wp", uid)
	for _, n := range []*testNode{web1, web2} {
		n.moveDB.users[0].User = user
	}
	box, _ := secretbox.New(make([]byte, 32))
	mgr, err := New(db, ca, log, Options{HeartbeatEvery: 100 * time.Millisecond, SweepEvery: 100 * time.Millisecond, CallTimeout: 5 * time.Second,
		MoveEvery: 50 * time.Millisecond, MoveGrace: 1500 * time.Millisecond, Secrets: box})
	if err != nil {
		t.Fatal(err)
	}
	go mgr.Run(ctx)

	one := func(q string, args ...any) (s string) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	waitFor(t, "account active on web1", func() bool { return one(`SELECT status FROM accounts WHERE id = $1`, alice) == "active" })
	site, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: alice, Name: "alice.example"})
	if err != nil {
		t.Fatal(err)
	}
	dbID, _, err := db.CreateDatabase(ctx, paneldb.AllAccounts, paneldb.DatabaseInput{AccountID: alice, Suffix: "wp"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateDatabaseUser(ctx, paneldb.AllAccounts, paneldb.DatabaseUserInput{AccountID: alice, Suffix: "wp", Password: "pw-0123456789abc", DatabaseIDs: []string{dbID}}, box.Seal); err != nil {
		t.Fatal(err)
	}
	converged := func() bool { ok, _ := db.MoveConverged(ctx, alice); return ok }
	waitFor(t, "web1 has the site, database and user", converged)

	// ── the move
	moveID, err := db.StartMove(ctx, alice, web2.id, adminID)
	if err != nil {
		t.Fatal(err)
	}
	var move paneldb.Move
	// The old node keeps the account frozen through the grace period, then is cleaned up.
	waitFor(t, "move switched", func() bool {
		ms, _ := db.AccountMoves(ctx, alice)
		return len(ms) > 0 && (ms[0].State == "cleanup" || ms[0].State == "failed")
	})
	if left, _ := db.MoveCleanup(ctx, moveID); len(left) != 4 || web1.ran("rm") {
		t.Fatalf("cleaned up during the grace period: %d deletions left, %q", len(left), web1.run.Ran)
	}
	waitFor(t, "move done", func() bool {
		ms, _ := db.AccountMoves(ctx, alice)
		if len(ms) > 0 && ms[0].State == "failed" {
			t.Fatalf("move failed: %s", ms[0].Error)
		}
		move = ms[0]
		return move.State == "done"
	})
	if move.ID != moveID || move.Freeze() <= 0 || move.Freeze() >= 60*time.Second {
		t.Fatalf("freeze %v (move %+v)", move.Freeze(), move)
	}
	t.Logf("sites were frozen for %v", move.Freeze())
	if n, s := one(`SELECT node_id::text FROM accounts WHERE id = $1`, alice), one(`SELECT status FROM accounts WHERE id = $1`, alice); n != web2.id || s != "active" {
		t.Fatalf("after the move: node %s, status %s", n, s)
	}

	// web2 pulled the home, loaded the database, took the user with its hash, and
	// converged the account.
	if !web2.ran("rsync", "-aHAX", "--numeric-ids", "--delete", "--rsh=/usr/sbin/panel-agent tunnel "+moveID, "source:./") {
		t.Fatalf("web2 didn't rsync: %q", web2.run.Ran)
	}
	if b, _ := os.ReadFile(web2.sink); string(b) != fmt.Sprintf("-- dump of t%d_wp\n", uid) {
		t.Fatalf("web2 loaded %q", b)
	}
	if len(web2.moveDB.imported) != 1 || web2.moveDB.imported[0].User != user {
		t.Fatalf("web2 imported %v", web2.moveDB.imported)
	}
	if !slices.Contains(web2.mysql.log(), "ensure-user "+user) || !web2.ran("useradd") {
		t.Fatalf("web2 converged: %v / %q", web2.mysql.log(), web2.run.Ran)
	}
	// web1 froze (sites suspended, processes killed, users locked), then was cleaned up.
	if !web1.ran("pkill", "-KILL", "-u") || !slices.Equal(web1.moveDB.locked(), []bool{true}) {
		t.Fatalf("web1 stop: %q %v", web1.run.Ran, web1.moveDB.locked())
	}
	if l := web1.mysql.log(); !slices.Contains(l, "drop-db "+fmt.Sprintf("t%d_wp", uid)) || !slices.Contains(l, "drop-user "+user+"@localhost") {
		t.Fatalf("web1 kept the database: %v", l)
	}
	if !web1.ran("rm", "-rf", "--one-file-system", fmt.Sprintf("/srv/tenants/%d", uid)) || !web1.ran("userdel", fmt.Sprintf("t%d", uid)) {
		t.Fatalf("web1 kept the home: %q", web1.run.Ran)
	}
	if left, _ := db.MoveCleanup(ctx, moveID); len(left) != 0 {
		t.Fatalf("%d deletions not sent", len(left))
	}
	for _, n := range []*testNode{web1, web2} {
		for p := range n.fs.Files {
			if strings.HasPrefix(p, "/var/lib/ultrapanel/moves/") {
				t.Errorf("%s kept ticket %s", n.host, p)
			}
		}
	}
	if s := one(`SELECT (observed_generation >= desired_generation)::text FROM domains WHERE id = $1`, site); s != "true" {
		t.Fatal("site not converged on web2")
	}

	// ── a move back that fails in the final copy: thawed, the account stays on web2
	web1.failing("mysql", true)
	back, err := db.StartMove(ctx, alice, web1.id, adminID)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "move back failed", func() bool {
		ms, _ := db.AccountMoves(ctx, alice)
		move = ms[0]
		return move.State == "failed"
	})
	if move.ID != back || !strings.Contains(move.Error, "access denied") {
		t.Fatalf("failed move %+v", move)
	}
	if n, s := one(`SELECT node_id::text FROM accounts WHERE id = $1`, alice), one(`SELECT status FROM accounts WHERE id = $1`, alice); n != web2.id || s != "active" {
		t.Fatalf("after the failed move: node %s, status %s", n, s)
	}
	if !slices.Equal(web2.moveDB.locked(), []bool{true, false}) {
		t.Fatalf("web2 users locked/unlocked: %v", web2.moveDB.locked())
	}
	waitFor(t, "web2 serves the sites again", func() bool {
		return one(`SELECT (observed_generation >= desired_generation)::text FROM domains WHERE id = $1`, site) == "true"
	})
	for p := range web2.fs.Files {
		if strings.HasSuffix(p, back+".open.json") {
			t.Errorf("web2 kept the failed move's ticket")
		}
	}
}
