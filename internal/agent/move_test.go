package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
	"github.com/jobaid/UltraPanel/internal/mtls"
	"github.com/jobaid/UltraPanel/internal/pki"
)

const (
	moveID   = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	srcNode  = "0190a1b2-c3d4-7e5f-8a9b-00000000000a"
	dstNode  = "0190a1b2-c3d4-7e5f-8a9b-00000000000b"
	evilNode = "0190a1b2-c3d4-7e5f-8a9b-00000000000c"
)

func TestRsyncSender(t *testing.T) {
	ok := []string{"rsync", "--server", "--sender", "-logDtprHAXe.iLsfxCIvu", "--numeric-ids", ".", "./"}
	got, err := rsyncSender(ok, "/srv/tenants/100001")
	if err != nil || got[len(got)-1] != "/srv/tenants/100001/" || got[len(got)-2] != "." || len(got) != len(ok) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{
		{"rsync", "--server", "-logDtpr", ".", "./"},                                      // receiver: would write
		{"rsync", "--server", "--sender", "-logDtprL", ".", "./"},                         // follows symlinks out of home
		{"rsync", "--server", "--sender", "-logDtprk", ".", "./"},                         // follows dir symlinks
		{"rsync", "--server", "--sender", "-M", "-x", ".", "./"},                          // remote options
		{"rsync", "--server", "--sender", "--copy-links", ".", "./"},                      // long option not allowed
		{"rsync", "--server", "--sender", "-logDtpr", ".", "/etc/"},                       // another path
		{"rsync", "--server", "--sender", "-logDtpr", ".", "../100002/"},                  // another home
		{"rsync", "--server", "--sender", "-logDtpr", ".", "./", "./x"},                   // two paths
		{"sh", "--server", "--sender", "-logDtpr", ".", "./"},                             // not rsync
		{"rsync", "--server", "--sender", "--rsync-path=sh -c id", "-logDtpr", ".", "./"}, // runs a command
	} {
		if _, err := rsyncSender(bad, "/srv/tenants/100001"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMoverStartChecks(t *testing.T) {
	m := &Mover{Dir: "/state/moves", FS: &DryFS{}, Runner: &DryRunner{}}
	req := func(kind string, uid uint32, p map[string]string) *agentv1.RunJobRequest {
		if p["move_id"] == "" {
			p["move_id"] = moveID
		}
		return &agentv1.RunJobRequest{JobId: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c", Kind: kind, UnixUid: uid, Params: p}
	}
	for name, r := range map[string]*agentv1.RunJobRequest{
		"low uid":         req("move-open", 1000, map[string]string{"target_node": dstNode}),
		"foreign db":      req("move-open", 100001, map[string]string{"target_node": dstNode, "databases": "t100002_app"}),
		"bad site":        req("move-open", 100001, map[string]string{"target_node": dstNode, "domains": "../etc"}),
		"bad target":      req("move-open", 100001, map[string]string{"target_node": "x"}),
		"bad endpoint":    req("move-copy", 100001, map[string]string{"source_node": srcNode, "source_endpoint": "a b"}),
		"bad move id":     req("move-stop", 100001, map[string]string{"move_id": "../x"}),
		"unknown kind":    req("move-wipe", 100001, map[string]string{}),
		"bad close side":  req("move-close", 100001, map[string]string{"side": "both"}),
		"stop, no ticket": req("move-stop", 100001, map[string]string{}),
	} {
		err := m.Start(r)
		if name == "bad close side" || name == "stop, no ticket" { // checked when the job runs
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			j := waitMove(t, m, r.GetJobId())
			if j.GetState() != agentv1.JobProgress_FAILED {
				t.Errorf("%s: %v", name, j)
			}
			m.jobs = nil
			continue
		}
		if !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func waitMove(t *testing.T, m *Mover, id string) *agentv1.JobProgress {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if j, ok := m.Get(id); ok && j.GetState() != agentv1.JobProgress_RUNNING {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job %s still running", id)
	return nil
}

// TestMoveHelperProcess stands in for rsync, mysqldump and mysql in TestMovePull.
func TestMoveHelperProcess(t *testing.T) {
	if os.Getenv("ULTRAPANEL_MOVE_HELPER") != "1" {
		return
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	switch args[0] {
	case "mysqldump":
		io.WriteString(os.Stdout, "-- dump of "+args[len(args)-1]+"\n")
	case "mysql": // the load: keep what arrived
		b, _ := io.ReadAll(os.Stdin)
		f, _ := os.OpenFile(os.Getenv("ULTRAPANEL_MOVE_SINK"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		f.Write(b)
		f.Close()
	case "rsync": // the sender: answer what the receiver says, then name the folder it serves
		b, _ := io.ReadAll(os.Stdin)
		io.WriteString(os.Stdout, strings.ToUpper(string(b))+" from "+args[len(args)-1])
	case "fail":
		io.WriteString(os.Stderr, "boom")
		os.Exit(2)
	}
	os.Exit(0)
}

func helper(sink string, fail map[string]bool) func(ctx context.Context, name string, args ...string) *exec.Cmd {
	return func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if fail[name] {
			name = "fail"
		}
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=TestMoveHelperProcess", "--", name}, args...)...)
		cmd.Env = append(os.Environ(), "ULTRAPANEL_MOVE_HELPER=1", "ULTRAPANEL_MOVE_SINK="+sink)
		return cmd
	}
}

type fakeMoveDB struct {
	mu       sync.Mutex
	users    []perconamysql.UserHash
	imported []perconamysql.UserHash
	locked   []bool
}

func (f *fakeMoveDB) TenantUsers(context.Context, uint32) ([]perconamysql.UserHash, error) {
	return f.users, nil
}

func (f *fakeMoveDB) ImportUsers(_ context.Context, us []perconamysql.UserHash) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imported = append(f.imported, us...)
	return nil
}

func (f *fakeMoveDB) LockUsers(_ context.Context, _ uint32, lock bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locked = append(f.locked, lock)
	return nil
}

// nodeCert issues a node certificate from a fresh CA.
func nodeCert(t *testing.T, ca *pki.CA, node string) *mtls.Reloadable {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	sc, err := ca.SignNodeCSR(csr, node)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(sc.DER)
	return mtls.NewStatic(tls.Certificate{Certificate: [][]byte{sc.DER}, PrivateKey: key, Leaf: leaf})
}

func TestMovePull(t *testing.T) {
	ca, err := pki.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	sink := filepath.Join(t.TempDir(), "loaded.sql")
	srcFS := &DryFS{Files: map[string][]byte{
		"/certs/example.test/fullchain.pem": []byte("CHAIN"), "/certs/example.test/privkey.pem": []byte("KEY"),
	}}
	certFiles := func(n string) (string, string) {
		return "/certs/" + n + "/fullchain.pem", "/certs/" + n + "/privkey.pem"
	}
	srcDB := &fakeMoveDB{users: []perconamysql.UserHash{{User: "t100001_app", Host: "localhost", Plugin: "caching_sha2_password", Hash: "2441"}}}
	srcRun := &DryRunner{}
	src := &Mover{Root: "/srv/tenants", Dir: "/state/moves", FS: srcFS, Runner: srcRun, DB: srcDB, CertFiles: certFiles,
		Command: helper(sink, nil)}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(mtls.ServerConfig(nodeCert(t, ca, srcNode), ca.Pool()), &Service{Moves: src})
	go srv.GRPC.Serve(lis)
	defer srv.GRPC.Stop()
	dialAs := func(node string) func(string, string) (agentv1.NodeAgentClient, error) {
		kp := nodeCert(t, ca, node)
		return func(nodeID, endpoint string) (agentv1.NodeAgentClient, error) {
			cc, err := grpc.NewClient("passthrough:///"+endpoint, grpc.WithTransportCredentials(credentials.NewTLS(mtls.ClientConfig(kp, ca.Pool(), nodeID))))
			return agentv1.NewNodeAgentClient(cc), err
		}
	}
	ctx := context.Background()
	dstCl, _ := dialAs(dstNode)(srcNode, lis.Addr().String())
	evilCl, _ := dialAs(evilNode)(srcNode, lis.Addr().String())

	// No ticket yet: nobody may pull.
	var out strings.Builder
	if err := Tunnel(ctx, dstCl, moveID, []string{"users"}, nil, &out); err == nil || !strings.Contains(err.Error(), "no open move") {
		t.Fatalf("pull without a ticket: %v", err)
	}
	// The other RPCs stay closed to nodes.
	if _, err := dstCl.GetUsage(ctx, &agentv1.GetUsageRequest{}); err == nil || !strings.Contains(err.Error(), "control-plane") {
		t.Fatalf("a node called GetUsage: %v", err)
	}
	if st, err := dstCl.StreamEvents(ctx, &agentv1.StreamEventsRequest{}); err == nil {
		if _, err := st.Recv(); err == nil || !strings.Contains(err.Error(), "control-plane") {
			t.Fatalf("a node opened StreamEvents: %v", err)
		}
	}

	job := func(m *Mover, kind string, p map[string]string) *agentv1.JobProgress {
		t.Helper()
		id := "0190a1b2-c3d4-7e5f-8a9b-" + strings.Repeat("0", 11) + string(rune('1'+len(m.jobs)))
		p["move_id"] = moveID
		if err := m.Start(&agentv1.RunJobRequest{JobId: id, Kind: kind, UnixUid: 100001, Params: p}); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		return waitMove(t, m, id)
	}
	if j := job(src, "move-open", map[string]string{"target_node": dstNode, "databases": "t100001_app,t100001_wp", "domains": "example.test"}); j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatal(j)
	}

	// Only the target node gets in, and only for the ticket's databases and sites.
	if err := Tunnel(ctx, evilCl, moveID, []string{"users"}, nil, &out); err == nil || !strings.Contains(err.Error(), "no open move") {
		t.Fatalf("another node pulled: %v", err)
	}
	for _, argv := range [][]string{{"dump", "t100002_x"}, {"cert", "other.test"}, {"sh", "-c", "id"}, {"rsync", "--server", "--sender", "-L", ".", "/"}} {
		if err := Tunnel(ctx, dstCl, moveID, argv, nil, &out); err == nil {
			t.Errorf("served %q", argv)
		}
	}

	// The rsync sender runs on the tenant's home, with the receiver's stdin.
	out.Reset()
	if err := Tunnel(ctx, dstCl, moveID, []string{"rsync", "--server", "--sender", "-logDtpr", ".", "./"}, strings.NewReader("checksums"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "CHECKSUMS from /srv/tenants/100001/" {
		t.Fatalf("rsync sender said %q", out.String())
	}

	// The final copy on the target: files, each database into the local Percona, users
	// with their hashes, and the certificate.
	dstFS, dstDB, dstRun := &DryFS{}, &fakeMoveDB{}, &DryRunner{}
	dst := &Mover{Root: "/srv/tenants", Dir: "/state/moves", Self: "/usr/sbin/panel-agent", FS: dstFS, Runner: dstRun, DB: dstDB,
		CertFiles: certFiles, Dial: dialAs(dstNode), Command: helper(sink, nil)}
	params := map[string]string{"source_node": srcNode, "source_endpoint": lis.Addr().String(), "final": "1",
		"databases": "t100001_app,t100001_wp", "domains": "example.test"}
	if j := job(dst, "move-copy", params); j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatal(j)
	}
	want := []string{"rsync", "-aHAX", "--numeric-ids", "--delete", "--rsh=/usr/sbin/panel-agent tunnel " + moveID, "source:./", "/srv/tenants/100001/"}
	if len(dstRun.Ran) != 1 || !slices.Equal(dstRun.Ran[0], want) {
		t.Fatalf("target ran %q", dstRun.Ran)
	}
	if b, _ := os.ReadFile(sink); string(b) != "-- dump of t100001_app\n-- dump of t100001_wp\n" {
		t.Fatalf("loaded %q", b)
	}
	if !slices.Equal(dstDB.imported, srcDB.users) {
		t.Fatalf("imported %v", dstDB.imported)
	}
	if b, _ := dstFS.ReadFile("/certs/example.test/privkey.pem"); string(b) != "KEY" {
		t.Fatalf("certificate key %q", b)
	}
	if source, endpoint, err := ReadPullTicket(dstFS, "/state/moves", moveID); err != nil || source != srcNode || endpoint != lis.Addr().String() {
		t.Fatalf("pull ticket %s %s %v", source, endpoint, err)
	}

	// A user of another tenant on the old node is refused.
	srcDB.users = append(srcDB.users, perconamysql.UserHash{User: "t100002_x", Host: "localhost", Plugin: "caching_sha2_password", Hash: "2441"})
	if j := job(dst, "move-copy", params); j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "not the tenant's") {
		t.Fatal(j)
	}
	srcDB.users = srcDB.users[:1]
	// A failed dump fails the copy with its error.
	dst.Command = helper(sink, map[string]bool{"mysql": true})
	if j := job(dst, "move-copy", params); j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "boom") {
		t.Fatal(j)
	}

	// The ticket is for one account: another uid can't use it.
	for _, kind := range []string{"move-stop", "move-close"} {
		id := "0190a1b2-c3d4-7e5f-8a9b-" + strings.Repeat("9", 11) + string(rune('0'+len(kind)%10))
		p := map[string]string{"move_id": moveID, "side": "source"}
		if err := src.Start(&agentv1.RunJobRequest{JobId: id, Kind: kind, UnixUid: 100002, Params: p}); err != nil {
			t.Fatal(err)
		}
		if j := waitMove(t, src, id); j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "another account") {
			t.Fatalf("%s for another uid: %v", kind, j)
		}
	}
	if len(srcRun.Ran) != 0 {
		t.Fatalf("ran for another uid: %q", srcRun.Ran)
	}

	// Freeze, thaw, and close on the old node.
	if j := job(src, "move-stop", map[string]string{}); j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatal(j)
	}
	if !slices.Equal(srcRun.Ran[0], []string{"pkill", "-KILL", "-u", "100001"}) || !slices.Equal(srcDB.locked, []bool{true}) {
		t.Fatalf("stop ran %q, locked %v", srcRun.Ran, srcDB.locked)
	}
	if j := job(src, "move-close", map[string]string{"side": "source"}); j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatal(j)
	}
	if !slices.Equal(srcRun.Ran[1], []string{"rm", "-rf", "--one-file-system", "/srv/tenants/100001"}) || srcRun.Ran[2][0] != "userdel" {
		t.Fatalf("close ran %q", srcRun.Ran)
	}
	if err := Tunnel(ctx, dstCl, moveID, []string{"users"}, nil, &out); err == nil {
		t.Fatal("the ticket outlived the close")
	}
	if j := job(src, "move-thaw", map[string]string{}); j.GetState() != agentv1.JobProgress_FAILED {
		t.Fatalf("thaw after close: %v", j)
	}
	if j := job(dst, "move-close", map[string]string{"side": "target"}); j.GetState() != agentv1.JobProgress_SUCCEEDED || dstFS.Exists("/state/moves/"+moveID+".pull.json") {
		t.Fatal(j)
	}
}
