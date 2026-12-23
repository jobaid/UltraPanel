//go:build integration

// End-to-end: admin adds a node → agent enrolls over HTTP → agent serves mTLS gRPC
// (dry-run) → master heartbeat marks it ready → an account's outbox change is
// delivered with Apply → account becomes active. Plus the negative paths.
//
//	ULTRAPANEL_TEST_PG_DSN='postgres://op@127.0.0.1:55433/ultrapanel_test?sslmode=require' \
//	  go test -tags integration ./internal/nodes/
package nodes

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/agent"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
	"github.com/jobaid/UltraPanel/internal/enroll"
	"github.com/jobaid/UltraPanel/internal/mtls"
	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/pki"
	"github.com/jobaid/UltraPanel/internal/secretbox"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

func openDB(t *testing.T) *paneldb.DB {
	t.Helper()
	dsn := os.Getenv("ULTRAPANEL_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ULTRAPANEL_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	db, err := paneldb.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	var ver int
	db.Pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&ver)
	if _, err := db.Pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if ver < 180000 {
		db.Pool.Exec(ctx, `CREATE FUNCTION uuidv7() RETURNS uuid LANGUAGE sql AS 'SELECT gen_random_uuid()'`)
	}
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return db
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestIntegrationEnrollAndDispatch(t *testing.T) {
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

	// The agent's port must be known before the node is registered.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.test", "x")
	if err != nil {
		t.Fatal(err)
	}
	nodeID, secret, err := db.AddNode(ctx, "web1.example.test", lis.Addr().String(), []string{"web", "db"}, adminID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	token := enroll.FormatToken(secret, ca.Fingerprint())

	// ── enrollment: wrong master, plain http without opt-in, then success, then replay
	idDir := filepath.Join(t.TempDir(), "agent")
	opts := enroll.ClientOptions{MasterURL: master.URL, Token: token, Dir: idDir, AgentVersion: "test"}
	if _, err := enroll.Enroll(ctx, opts); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("http:// without opt-in: %v", err)
	}
	opts.AllowHTTP = true
	otherFP := enroll.FormatToken(secret, strings.Repeat("A", 43))
	if _, err := enroll.Enroll(ctx, enroll.ClientOptions{MasterURL: master.URL, Token: otherFP, Dir: idDir, AllowHTTP: true}); err == nil ||
		!strings.Contains(err.Error(), "different UltraPanel master") {
		t.Fatalf("token for another CA: %v", err)
	}
	st, err := enroll.Enroll(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if st.NodeID != nodeID || st.Hostname != "web1.example.test" || !slices.Equal(st.Roles, []string{"web", "db"}) {
		t.Fatalf("state %+v", st)
	}
	opts.Dir = filepath.Join(t.TempDir(), "agent2")
	if _, err := enroll.Enroll(ctx, opts); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("token replay: %v", err)
	}
	var status string
	var serial *string
	db.Pool.QueryRow(ctx, `SELECT status, cert_serial FROM nodes WHERE id = $1`, nodeID).Scan(&status, &serial)
	if status != "enrolling" || serial == nil {
		t.Fatalf("after enroll: status=%s serial=%v", status, serial)
	}

	// ── start the agent (dry run) on the reserved listener
	kp, err := mtls.NewReloadable(filepath.Join(idDir, enroll.CertFile), filepath.Join(idDir, enroll.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	agentCA, err := mtls.LoadCAPool(filepath.Join(idDir, enroll.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	applied, err := agent.OpenAppliedStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dry := &agent.DryRunner{}
	stateDir := t.TempDir()
	specs, err := agent.OpenSpecStore(filepath.Join(stateDir, "specs"))
	if err != nil {
		t.Fatal(err)
	}
	paths := webstack.DefaultPaths()
	dryFS := &agent.DryFS{}
	certs := &agent.CertManager{StateFile: filepath.Join(stateDir, "certs.json"), CertFiles: paths.CertFiles, FS: dryFS, Log: log,
		Disabled: "dry run: ACME not attempted"}
	certs.Load()
	sites := &agent.SiteReconciler{Paths: paths, Runner: dry, FS: dryFS, Specs: specs, Applied: applied, Certs: certs,
		StateDir: stateDir, DryRun: true, Log: log}
	if err := sites.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	mysql := &recordingEngine{}
	svc := &agent.Service{NodeID: st.NodeID, Hostname: st.Hostname, Roles: st.Roles, Applied: applied, Specs: specs, Sites: sites, Log: log,
		DBs:     &agent.DBReconciler{Engine: mysql},
		Tenants: &agent.TenantReconciler{Root: "/srv/tenants", Runner: dry, DryRun: true}}
	backupRun := &agent.DryRunner{}
	svc.Backups = &agent.BackupRunner{Root: "/srv/tenants", WorkDir: "/var/lib/ultrapanel/backup", SecretDir: "/run/ultrapanel/backup", Host: st.Hostname,
		StateFile: filepath.Join(stateDir, "jobs.json"), DryRun: true, Runner: backupRun, FS: dryFS, Log: log}
	if err := svc.Backups.Load(); err != nil {
		t.Fatal(err)
	}
	quota := &quotaRunner{}
	svc.Usage = &agent.UsageCollector{Root: "/srv/tenants", Cgroup: "/sys/fs/cgroup/user.slice", Runner: quota, FS: dryFS,
		DBSizes: func(context.Context) (map[string]int64, error) {
			quota.mu.Lock()
			defer quota.mu.Unlock()
			return quota.dbs, nil
		}}
	srv := agent.NewServer(mtls.ServerConfig(kp, agentCA), svc)
	srv.SetServing(true)
	go srv.GRPC.Serve(lis)
	defer srv.GRPC.Stop()

	// ── a plan + account queues tenant generation 1 for the node
	var fsID string
	db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fsID)
	planID, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Starter", FeatureSetID: fsID, DiskMB: 10240, Inodes: 250000, CPUMillicores: 1500, MemoryMB: 2048})
	if err != nil {
		t.Fatal(err)
	}
	accountID, uid, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "alice", Email: "alice@example.test", PasswordHash: "x", PlanID: planID, NodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	quota.set(fmt.Sprintf("#%d  2048  0  0  00 [--------]  33  0  0  00 [--------]\n", uid),
		map[string]int64{fmt.Sprintf("t%d_shop", uid): 4096, fmt.Sprintf("t%d_blog", uid): 1024})
	dryFS.WriteFile(fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/memory.current", uid), []byte("1048576\n"), 0o644)

	// ── run the manager: heartbeat → ready → dispatch → active
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	// A fake Google token endpoint: refreshes until told the sign-in was revoked.
	var refreshes atomic.Int32
	var revoked atomic.Bool
	fakeGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		refreshes.Add(1)
		if revoked.Load() || r.PostForm.Get("refresh_token") != "rt-1" || r.PostForm.Get("client_id") != "gcid" {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`))
			return
		}
		w.Write([]byte(`{"access_token":"at-new","token_type":"Bearer","expires_in":3600}`))
	}))
	defer fakeGoogle.Close()
	google := oauthdest.Google("gcid", "gcs")
	google.TokenURL = fakeGoogle.URL
	mgr, err := New(db, ca, log, Options{HeartbeatEvery: 200 * time.Millisecond, SweepEvery: 200 * time.Millisecond, CallTimeout: 5 * time.Second, UsageEvery: 200 * time.Millisecond,
		Secrets: box, OAuth: map[string]oauthdest.Provider{"gdrive": google, "onedrive": oauthdest.Microsoft("mcid", "")}})
	if err != nil {
		t.Fatal(err)
	}
	go mgr.Run(ctx)

	waitFor(t, "node ready", func() bool {
		db.Pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&status)
		return status == "ready"
	})
	var accStatus, conds string
	var observed int64
	waitFor(t, "account active", func() bool {
		db.Pool.QueryRow(ctx, `SELECT status, observed_generation, conditions::text FROM accounts WHERE id = $1`, accountID).
			Scan(&accStatus, &observed, &conds)
		return accStatus == "active"
	})
	if observed != 1 || !strings.Contains(conds, `"DryRun"`) {
		t.Fatalf("observed=%d conditions=%s", observed, conds)
	}
	// The status is stored during delivery; delivered_at commits just after, with the batch.
	waitFor(t, "outbox row delivered", func() bool {
		var delivered int
		db.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE resource_id = $1 AND delivered_at IS NOT NULL`, accountID).Scan(&delivered)
		return delivered == 1
	})
	username := "t" + strconv.Itoa(uid)
	var sawUseradd, sawSlice bool
	for _, argv := range dry.Ran {
		if argv[0] == "useradd" && argv[len(argv)-1] == username {
			sawUseradd = true
		}
		if argv[0] == "systemctl" && slices.Contains(argv, "CPUQuota=150%") && slices.Contains(argv, "MemoryMax=2147483648") {
			sawSlice = true
		}
	}
	if !sawUseradd || !sawSlice {
		t.Fatalf("agent commands: %q", dry.Ran)
	}
	var facts string
	db.Pool.QueryRow(ctx, `SELECT capacity::text FROM nodes WHERE id = $1`, nodeID).Scan(&facts)
	if !strings.Contains(facts, "cpu_cores") {
		t.Fatalf("capacity = %s", facts)
	}

	// ── a site: delivered, vhosts + PHP container planned, certificate state synced back
	siteID, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: accountID, Name: "shop.example.test",
		Aliases: []string{"www.shop.example.test"}, PHPVersion: "8.4", HSTS: true})
	if err != nil {
		t.Fatal(err)
	}
	var siteObserved int64
	waitFor(t, "site applied", func() bool {
		db.Pool.QueryRow(ctx, `SELECT observed_generation FROM domains WHERE id = $1`, siteID).Scan(&siteObserved)
		return siteObserved == 1
	})
	var certState, certErr string
	waitFor(t, "certificate state synced", func() bool {
		db.Pool.QueryRow(ctx, `SELECT status, coalesce(last_error, '') FROM certificates WHERE domain_id = $1`, siteID).Scan(&certState, &certErr)
		return strings.Contains(certErr, "dry run")
	})
	if certState != "pending" {
		t.Fatalf("certificate %s: %s", certState, certErr)
	}
	vh, err := dryFS.ReadFile(paths.EdgeFile("shop.example.test"))
	if err != nil || !strings.Contains(string(vh), "server_name shop.example.test www.shop.example.test;") ||
		!strings.Contains(string(vh), "Strict-Transport-Security") {
		t.Fatalf("edge: %v\n%s", err, vh)
	}
	vh, err = dryFS.ReadFile(paths.OriginFile("apache", "shop.example.test"))
	if err != nil || !strings.Contains(string(vh), "/run/ultrapanel/tenants/"+strconv.Itoa(uid)+"/php-fpm/php84.sock") {
		t.Fatalf("origin: %v\n%s", err, vh)
	}
	if !slices.ContainsFunc(dry.Ran, func(a []string) bool {
		return a[0] == "runuser" && a[2] == username && slices.Equal(a[len(a)-4:], []string{"systemctl", "--user", "start", "up-php-fpm-84.service"})
	}) {
		t.Fatalf("PHP not started: %q", dry.Ran)
	}
	// ── the web stack: Nginx with rules of the site's own, Varnish, Redis
	purge := &agentv1.PurgeVarnishCacheRequest{TenantResourceId: accountID, Target: &agentv1.PurgeVarnishCacheRequest_Everything{Everything: true}}
	if err := mgr.PurgeCache(ctx, nodeID, purge); err == nil || !strings.Contains(err.Error(), "cache is off") {
		t.Fatalf("cleared a cache that is off: %v", err)
	}
	if err := errors.Join(
		db.SetWebServer(ctx, paneldb.AllAccounts, accountID, "nginx"),
		db.SetVarnish(ctx, paneldb.AllAccounts, accountID, paneldb.VarnishPayload{Enabled: true, Preset: "wordpress", TTL: 600, BypassPaths: []string{"/api"}}),
		db.SetRedis(ctx, paneldb.AllAccounts, accountID, paneldb.RedisPayload{Enabled: true, MemoryMB: 64})); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetSiteRules(ctx, paneldb.AllAccounts, siteID, "location /old { return 410; }"); err != nil {
		t.Fatal(err)
	}
	synced := func(table, id string) (ok bool) {
		db.Pool.QueryRow(ctx, `SELECT observed_generation = desired_generation FROM `+table+` WHERE id = $1`, id).Scan(&ok)
		return ok
	}
	waitFor(t, "web stack applied", func() bool { return synced("accounts", accountID) && synced("domains", siteID) })
	if vh, _ = dryFS.ReadFile(paths.OriginFile("nginx", "shop.example.test")); !strings.Contains(string(vh), "return 410;") {
		t.Fatalf("Nginx origin:\n%s", vh)
	}
	if vh, _ = dryFS.ReadFile(paths.EdgeFile("shop.example.test")); !strings.Contains(string(vh), "ultrapanel_cached_nginx") {
		t.Fatalf("edge:\n%s", vh)
	}
	// The purge token reached the node with the delivery, and is nowhere in the outbox.
	var tenant agentv1.TenantSpec
	if ok, err := specs.Get("tenant", accountID, &tenant); !ok || err != nil || len(tenant.GetVarnish().GetPurgeToken()) != 64 || tenant.GetRedis().GetMaxMemoryMb() != 64 {
		t.Fatalf("stored tenant: %v %v", err, &tenant)
	}
	var leaked int
	db.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox o WHERE o::text LIKE '%'||$1||'%' OR o::text LIKE '%purge_token%'`, tenant.GetVarnish().GetPurgeToken()).Scan(&leaked)
	if leaked != 0 {
		t.Fatal("the purge token is in the outbox")
	}
	if err := mgr.PurgeCache(ctx, nodeID, purge); err != nil {
		t.Fatal(err)
	}
	if err := mgr.PurgeCache(ctx, nodeID, &agentv1.PurgeVarnishCacheRequest{TenantResourceId: accountID, Host: "bob.example.test",
		Target: &agentv1.PurgeVarnishCacheRequest_Url{Url: "/"}}); err == nil {
		t.Fatal("cleared a page of a site that isn't the account's")
	}

	if _, err := db.DeleteSite(ctx, paneldb.AllAccounts, siteID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "site removed", func() bool { return synced("domains", siteID) })
	if _, err := dryFS.ReadFile(paths.EdgeFile("shop.example.test")); err == nil {
		t.Fatal("vhost still present after delete")
	}

	// ── a database and a user: the password reaches Percona once and is erased on the master
	dbID, dbName, err := db.CreateDatabase(ctx, paneldb.AllAccounts, paneldb.DatabaseInput{AccountID: accountID, Suffix: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	userID, userName, err := db.CreateDatabaseUser(ctx, paneldb.AllAccounts, paneldb.DatabaseUserInput{AccountID: accountID, Suffix: "app",
		Password: "First-password-0123456", DatabaseIDs: []string{dbID}}, box.Seal)
	if err != nil {
		t.Fatal(err)
	}
	obsGen := func(table, id string) (gen int64) {
		db.Pool.QueryRow(ctx, `SELECT observed_generation FROM `+table+` WHERE id = $1`, id).Scan(&gen)
		return gen
	}
	waitFor(t, "database and user applied", func() bool { return obsGen("databases", dbID) == 1 && obsGen("database_users", userID) == 1 })
	if got := mysql.get(userName); got.Password == nil || *got.Password != "First-password-0123456" || len(got.Grants[dbName]) != 1 {
		t.Fatalf("user on node: %+v", got)
	}
	var sealedLeft int
	db.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE secret_enc IS NOT NULL`).Scan(&sealedLeft)
	if sealedLeft != 0 {
		t.Fatal("sealed password kept after delivery")
	}
	// A new password, then (before it can matter) a grant change: both arrive, in order.
	if _, err := db.ResetDatabaseUserPassword(ctx, paneldb.AllAccounts, userID, "Second-password-0123456", box.Seal); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeleteDatabase(ctx, paneldb.AllAccounts, dbID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "password + grant change applied", func() bool { return obsGen("database_users", userID) == 3 && obsGen("databases", dbID) == 2 })
	if got := mysql.get(userName); len(got.Grants) != 0 || !slices.Contains(mysql.passwords(userName), "Second-password-0123456") {
		t.Fatalf("after reset + delete: %+v %q", got, mysql.passwords(userName))
	}
	if !slices.Contains(mysql.log(), "drop-db "+dbName) {
		t.Fatalf("database not dropped: %q", mysql.log())
	}
	if _, err := db.DeleteDatabaseUser(ctx, paneldb.AllAccounts, userID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "user dropped", func() bool { return obsGen("database_users", userID) == 4 })

	// ── re-delivery of the same generation is STALE (fencing on the agent)
	cpCert, _, _ := ca.IssueControlPlane()
	good := dial(t, lis.Addr().String(), mtls.ClientConfig(mtls.NewStatic(cpCert), ca.Pool(), nodeID))
	resp, err := good.Apply(ctx, &agentv1.ApplyRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_TENANT, ResourceId: accountID, Generation: 1,
		Spec: &agentv1.ApplyRequest_Tenant{Tenant: &agentv1.TenantSpec{UnixUid: uint32(uid), Username: username}}})
	if err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_STALE || resp.GetObservedGeneration() != obsGen("accounts", accountID) {
		t.Fatalf("replay gen 1: %v %v", resp, err)
	}
	// An invalid spec is REJECTED (not retried); the DB state is untouched by direct calls.
	resp, err = good.Apply(ctx, &agentv1.ApplyRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_TENANT, ResourceId: "x", Generation: 1,
		Spec: &agentv1.ApplyRequest_Tenant{Tenant: &agentv1.TenantSpec{UnixUid: 0, Username: "root"}}})
	if err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_REJECTED {
		t.Fatalf("root spec: %v %v", resp, err)
	}
	list, err := good.ListApplied(ctx, &agentv1.ListAppliedRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_TENANT})
	if err != nil || len(list.GetEntries()) != 1 || list.GetEntries()[0].GetResourceId() != accountID {
		t.Fatalf("ListApplied: %v %v", list, err)
	}

	// ── the node's own certificate can't call the agent (not the control plane)
	nodeKP, _ := tls.LoadX509KeyPair(filepath.Join(idDir, enroll.CertFile), filepath.Join(idDir, enroll.KeyFile))
	asNode := dial(t, lis.Addr().String(), mtls.ClientConfig(mtls.NewStatic(nodeKP), ca.Pool(), nodeID))
	if _, err := asNode.GetNodeInfo(ctx, &agentv1.GetNodeInfoRequest{}); err == nil {
		t.Fatal("node certificate was accepted as a control-plane client")
	}
	// ── a control-plane certificate from a different CA is refused at the handshake
	other, _ := pki.LoadOrCreate(filepath.Join(t.TempDir(), "evil"))
	evilCert, _, _ := other.IssueControlPlane()
	evil := dial(t, lis.Addr().String(), mtls.ClientConfig(mtls.NewStatic(evilCert), ca.Pool(), nodeID))
	if _, err := evil.GetNodeInfo(ctx, &agentv1.GetNodeInfoRequest{}); err == nil {
		t.Fatal("foreign-CA control-plane certificate accepted")
	}

	// ── account lifecycle reaches the node: suspend, unsuspend, plan change, terminate
	bobID, bobUID, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: "bob", Email: "bob@example.test", PasswordHash: "x", PlanID: planID, NodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	bobUser := "t" + strconv.Itoa(bobUID)
	bobSite, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: bobID, Name: "bob.example.test", PHPVersion: "8.4"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "bob provisioned", func() bool { return obsGen("accounts", bobID) == 1 && obsGen("domains", bobSite) == 1 })
	ran := func(argv ...string) bool {
		return slices.ContainsFunc(dry.Ran, func(a []string) bool { return slices.Equal(a, argv) })
	}
	if err := db.SuspendAccount(ctx, paneldb.AllAccounts, bobID, "test"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "suspension applied", func() bool { return obsGen("accounts", bobID) == 2 && obsGen("domains", bobSite) == 2 })
	vh, _ = dryFS.ReadFile(paths.EdgeFile("bob.example.test"))
	if !ran("usermod", "--expiredate", "1", bobUser) || !strings.Contains(string(vh), paths.SuspendedDir) {
		t.Fatalf("suspension on node: ran=%v\n%s", ran("usermod", "--expiredate", "1", bobUser), vh)
	}
	if err := db.UnsuspendAccount(ctx, paneldb.AllAccounts, bobID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "unsuspension applied", func() bool { return obsGen("accounts", bobID) == 3 && obsGen("domains", bobSite) == 3 })
	vh, _ = dryFS.ReadFile(paths.EdgeFile("bob.example.test"))
	if !ran("usermod", "--expiredate", "", bobUser) || strings.Contains(string(vh), paths.SuspendedDir) {
		t.Fatalf("unsuspension on node:\n%s", vh)
	}
	var bobStatus string
	db.Pool.QueryRow(ctx, `SELECT status FROM accounts WHERE id = $1`, bobID).Scan(&bobStatus)
	if bobStatus != "active" {
		t.Fatalf("bob status after unsuspend: %s", bobStatus)
	}
	bigger, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Bigger", FeatureSetID: fsID, MemoryMB: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.ChangeAccountPlan(ctx, paneldb.AllAccounts, bobID, bigger); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "plan change applied", func() bool { return obsGen("accounts", bobID) == 4 })
	if !slices.ContainsFunc(dry.Ran, func(a []string) bool {
		return len(a) > 3 && a[2] == "user-"+strconv.Itoa(bobUID)+".slice" && slices.Contains(a, "MemoryMax=4294967296")
	}) {
		t.Fatal("new memory limit not applied to the tenant slice")
	}
	if _, err := db.TerminateAccount(ctx, paneldb.AllAccounts, bobID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "termination applied", func() bool { return obsGen("accounts", bobID) == 5 && obsGen("domains", bobSite) == 4 })
	if _, err := dryFS.ReadFile(paths.EdgeFile("bob.example.test")); err == nil {
		t.Fatal("terminated account's vhost still present")
	}
	if !ran("loginctl", "disable-linger", bobUser) {
		t.Fatal("terminated tenant still lingers")
	}

	// ── usage: the panel asks the node and stores a sample for alice
	waitFor(t, "usage sampled", func() bool {
		u, err := db.AccountUsage(ctx, paneldb.AllAccounts, accountID)
		return err == nil && u != nil && u.DiskBytes == 2048*1024 && u.Inodes == 33 && u.DBBytes == 5120 && u.Memory == 1<<20
	})

	// ── backups: the panel queues a run per account, the node runs it, the panel records it
	dest, err := db.CreateBackupDestination(ctx, paneldb.BackupDestinationInput{Provider: "s3", Name: "Offsite",
		Config: map[string]string{"endpoint": "https://s3.example.test", "bucket": "bk"}, Secret: map[string]string{"access_key_id": "AKID", "secret_access_key": "SK"}}, box.Seal)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveBackupPolicy(ctx, "", paneldb.BackupPolicy{Time: "03:00", RetentionDays: 7, DestinationID: dest, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	queued, err := db.BackUpNow(ctx, "", time.Now())
	if err != nil || queued == 0 {
		t.Fatalf("queue: %d %v", queued, err)
	}
	waitFor(t, "backups finished", func() bool {
		var open int
		db.Pool.QueryRow(ctx, `SELECT count(*) FROM backup_runs WHERE status IN ('queued','running')`).Scan(&open)
		return open == 0
	})
	var failed string
	db.Pool.QueryRow(ctx, `SELECT coalesce(string_agg(error, '; '), '') FROM backup_runs WHERE status <> 'succeeded'`).Scan(&failed)
	if failed != "" {
		t.Fatalf("backups failed: %s", failed)
	}
	aliceTag := "uid=" + strconv.Itoa(uid)
	if !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "restic" && slices.Contains(a, "backup") && slices.Contains(a, aliceTag) && slices.Contains(a, "rclone:dest:bk/"+nodeID)
	}) {
		t.Fatalf("no restic backup of alice: %q", backupRun.Ran)
	}
	// ── restore alice's backup (dry run: no snapshot id comes back, so give it one)
	var aliceRun string
	if err := db.Pool.QueryRow(ctx, `UPDATE backup_runs SET snapshot_id = '4f3c2b1a' WHERE account_id = $1 AND kind = 'backup' RETURNING id::text`, accountID).Scan(&aliceRun); err != nil {
		t.Fatal(err)
	}
	restoreID, err := db.RequestRestore(ctx, aliceRun, true, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var restoreStatus, restoreErr string
	waitFor(t, "restore finished", func() bool {
		db.Pool.QueryRow(ctx, `SELECT status, coalesce(error, '') FROM backup_runs WHERE id = $1`, restoreID).Scan(&restoreStatus, &restoreErr)
		return restoreStatus == "succeeded" || restoreStatus == "failed"
	})
	if restoreStatus != "succeeded" {
		t.Fatalf("restore: %s %s", restoreStatus, restoreErr)
	}
	if !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "restic" && slices.Contains(a, "restore") && slices.Contains(a, "4f3c2b1a") && slices.Contains(a, "--verify")
	}) || !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "setpriv" && slices.Contains(a, "--reuid="+strconv.Itoa(uid)) && slices.Contains(a, "sh")
	}) {
		t.Fatalf("no restore of alice: %q", backupRun.Ran)
	}

	// A run the node doesn't know (its agent state was lost) fails instead of waiting a day.
	var lost string
	if err := db.Pool.QueryRow(ctx, `
		INSERT INTO backup_runs (policy_id, destination_id, account_id, node_id, status, started_at)
		SELECT policy_id, destination_id, account_id, node_id, 'running', now() FROM backup_runs WHERE kind = 'backup' LIMIT 1 RETURNING id::text`).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	var lostErr string
	waitFor(t, "unknown run failed", func() bool {
		db.Pool.QueryRow(ctx, `SELECT coalesce(error, '') FROM backup_runs WHERE id = $1 AND status = 'failed'`, lost).Scan(&lostErr)
		return strings.Contains(lostErr, "no longer knows")
	})

	// ── Google Drive: the panel refreshes an expiring token before the job and keeps the new one
	expired := `{"access_token":"old","token_type":"Bearer","refresh_token":"rt-1","expiry":"2020-01-01T00:00:00Z"}`
	gdest, err := db.CreateBackupDestination(ctx, paneldb.BackupDestinationInput{Provider: "gdrive", Name: "Drive",
		Config: map[string]string{"path": "ultrapanel-backups"}, Secret: map[string]string{"token": expired}}, box.Seal)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveBackupPolicy(ctx, "", paneldb.BackupPolicy{Time: "03:00", RetentionDays: 7, DestinationID: gdest, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	driveRuns := func() (ok, failed int, errs string) {
		t.Helper()
		if _, err := db.BackUpNow(ctx, "", time.Now()); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "drive backups finished", func() bool {
			var open int
			db.Pool.QueryRow(ctx, `SELECT count(*) FROM backup_runs WHERE status IN ('queued','running')`).Scan(&open)
			return open == 0
		})
		db.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'succeeded'), count(*) FILTER (WHERE status = 'failed'),
			coalesce(string_agg(error, '; ') FILTER (WHERE status = 'failed'), '') FROM backup_runs WHERE destination_id = $1`, gdest).Scan(&ok, &failed, &errs)
		return
	}
	if ok, failed, errs := driveRuns(); ok == 0 || failed != 0 {
		t.Fatalf("drive backups: %d ok, %d failed: %s", ok, failed, errs)
	}
	driveRuns()
	if n := refreshes.Load(); n != 1 {
		t.Fatalf("refreshed %d times, want once (then the token is fresh)", n)
	}
	var enc []byte
	db.Pool.QueryRow(ctx, `SELECT secret_enc FROM backup_destinations WHERE id = $1`, gdest).Scan(&enc)
	raw, err := box.Open(enc, paneldb.BackupSecretAAD(gdest, "secret"))
	if err != nil || !strings.Contains(string(raw), "at-new") || !strings.Contains(string(raw), "rt-1") {
		t.Fatalf("saved token: %s %v", raw, err)
	}
	if !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "restic" && slices.Contains(a, "rclone:dest:ultrapanel-backups/"+nodeID)
	}) {
		t.Fatal("no backup to the Drive folder")
	}
	// The sign-in is revoked: runs fail and the destination asks to be reconnected.
	revoked.Store(true)
	if err := db.SaveBackupSecret(ctx, gdest, mustSeal(t, box, `{"token":`+strconv.Quote(expired)+`}`, paneldb.BackupSecretAAD(gdest, "secret"))); err != nil {
		t.Fatal(err)
	}
	if _, failed, errs := driveRuns(); failed == 0 || !strings.Contains(errs, "reconnect the destination") {
		t.Fatalf("revoked sign-in: %d failed: %s", failed, errs)
	}
	var destStatus string
	db.Pool.QueryRow(ctx, `SELECT status FROM backup_destinations WHERE id = $1`, gdest).Scan(&destStatus)
	if destStatus != "reauth_required" {
		t.Fatalf("destination status %q", destStatus)
	}

	// ── Phase 5 exit: alice's own OneDrive, backed up on her schedule, then fully restored
	if _, err := db.Pool.Exec(ctx, `UPDATE plans SET max_backup_destinations = 1, backup_retention_days = 10
		WHERE id = (SELECT plan_id FROM accounts WHERE id = $1)`, accountID); err != nil {
		t.Fatal(err)
	}
	fresh := `{"access_token":"at-o","token_type":"Bearer","refresh_token":"rt-o","expiry":"2999-01-01T00:00:00Z"}`
	odest, err := db.CreateBackupDestination(ctx, paneldb.BackupDestinationInput{AccountID: accountID, Provider: "onedrive", Name: "Alice's OneDrive",
		Config: map[string]string{"path": "site-backups", "drive_id": "b!alice", "drive_type": "personal"}, Secret: map[string]string{"token": fresh}}, box.Seal)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveBackupPolicy(ctx, accountID, paneldb.BackupPolicy{Time: "00:00", RetentionDays: 10, DestinationID: odest, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Saved just now, it first runs tomorrow; pretend it last ran two days ago so the
	// panel's scheduler picks it up on its next sweep.
	if _, err := db.Pool.Exec(ctx, `UPDATE backup_policies SET last_run_at = now() - interval '2 days' WHERE account_id = $1`, accountID); err != nil {
		t.Fatal(err)
	}
	var ownRun, ownStatus, ownErr string
	waitFor(t, "scheduled OneDrive backup", func() bool {
		db.Pool.QueryRow(ctx, `SELECT id::text, status, coalesce(error, '') FROM backup_runs WHERE destination_id = $1 AND kind = 'backup'`, odest).Scan(&ownRun, &ownStatus, &ownErr)
		return ownStatus == "succeeded" || ownStatus == "failed"
	})
	if ownStatus != "succeeded" {
		t.Fatalf("OneDrive backup: %s %s", ownStatus, ownErr)
	}
	if !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "restic" && slices.Contains(a, "backup") && slices.Contains(a, aliceTag) && slices.Contains(a, "rclone:dest:site-backups/"+nodeID)
	}) || !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "restic" && slices.Contains(a, "forget") && slices.Contains(a, "10d") && slices.Contains(a, "rclone:dest:site-backups/"+nodeID)
	}) {
		t.Fatalf("no OneDrive backup of alice: %q", backupRun.Ran)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE backup_runs SET snapshot_id = '9e8d7c6b' WHERE id = $1`, ownRun); err != nil {
		t.Fatal(err)
	}
	rs, err := db.RestorableRun(ctx, ownRun)
	if err != nil {
		t.Fatal(err)
	}
	ownRestore, err := db.RequestRestore(ctx, ownRun, true, rs.Databases, "")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "OneDrive restore finished", func() bool {
		db.Pool.QueryRow(ctx, `SELECT status, coalesce(error, '') FROM backup_runs WHERE id = $1`, ownRestore).Scan(&ownStatus, &ownErr)
		return ownStatus == "succeeded" || ownStatus == "failed"
	})
	if ownStatus != "succeeded" {
		t.Fatalf("OneDrive restore: %s %s", ownStatus, ownErr)
	}
	if !slices.ContainsFunc(backupRun.Ran, func(a []string) bool {
		return a[0] == "restic" && slices.Contains(a, "restore") && slices.Contains(a, "9e8d7c6b") && slices.Contains(a, "rclone:dest:site-backups/"+nodeID)
	}) {
		t.Fatalf("no restore from alice's OneDrive: %q", backupRun.Ran)
	}

	// ── agent goes away → node offline
	srv.GRPC.Stop()
	waitFor(t, "node offline", func() bool {
		db.Pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&status)
		return status == "offline"
	})
	var audits []string
	rows, _ := db.Pool.Query(ctx, `SELECT action FROM audit_log ORDER BY id`)
	for rows.Next() {
		var a string
		rows.Scan(&a)
		audits = append(audits, a)
	}
	for _, want := range []string{"node.enroll_rejected", "node.enrolled", "node.ready", "account.provisioned", "node.offline"} {
		if !slices.Contains(audits, want) {
			t.Errorf("audit log lacks %s: %v", want, audits)
		}
	}
}

func dial(t *testing.T, addr string, cfg *tls.Config) agentv1.NodeAgentClient {
	t.Helper()
	cc, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return agentv1.NewNodeAgentClient(cc)
}

// recordingEngine stands in for Percona: it records every call (passwords included,
// to check what the node received).
type recordingEngine struct {
	mu    sync.Mutex
	ops   []string
	users map[string]perconamysql.UserSpec
	pws   map[string][]string
}

func (e *recordingEngine) add(op string) { e.mu.Lock(); e.ops = append(e.ops, op); e.mu.Unlock() }
func (e *recordingEngine) EnsureDatabase(_ context.Context, name, _, _ string) error {
	e.add("ensure-db " + name)
	return nil
}
func (e *recordingEngine) DropDatabase(_ context.Context, name string) error {
	e.add("drop-db " + name)
	return nil
}
func (e *recordingEngine) DropUser(_ context.Context, name, host string) error {
	e.add("drop-user " + name + "@" + host)
	return nil
}
func (e *recordingEngine) EnsureUser(_ context.Context, u perconamysql.UserSpec) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.users == nil {
		e.users, e.pws = map[string]perconamysql.UserSpec{}, map[string][]string{}
	}
	e.users[u.Username] = u
	if u.Password != nil {
		e.pws[u.Username] = append(e.pws[u.Username], *u.Password)
	}
	e.ops = append(e.ops, "ensure-user "+u.Username)
	return nil
}
func (e *recordingEngine) get(user string) perconamysql.UserSpec {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.users[user]
}
func (e *recordingEngine) passwords(user string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.pws[user])
}
func (e *recordingEngine) log() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.ops)
}

func mustSeal(t *testing.T, box *secretbox.Box, v string, aad []byte) []byte {
	t.Helper()
	b, err := box.Seal([]byte(v), aad)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// quotaRunner answers xfs_quota with a report the test sets.
type quotaRunner struct {
	mu     sync.Mutex
	report string
	dbs    map[string]int64
}

func (q *quotaRunner) set(report string, dbs map[string]int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.report, q.dbs = report, dbs
}

func (q *quotaRunner) Run(_ context.Context, argv []string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if argv[0] != "xfs_quota" {
		return "", fmt.Errorf("unexpected %q", argv)
	}
	return q.report, nil
}
