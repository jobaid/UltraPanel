package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

const (
	tenantID = "0190aaaa-0000-7000-8000-000000000001"
	siteA    = "0190aaaa-0000-7000-8000-00000000000a"
	siteB    = "0190aaaa-0000-7000-8000-00000000000b"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type harness struct {
	r   *SiteReconciler
	fs  *DryFS
	run *DryRunner
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	specs, _ := OpenSpecStore(filepath.Join(dir, "specs"))
	applied, _ := OpenAppliedStore(dir)
	fs := &DryFS{}
	p := webstack.DefaultPaths()
	fs.WriteFile(p.HTTPDConfig(), []byte("serverName node1\n"), 0o644)
	certs := &CertManager{StateFile: filepath.Join(dir, "certs.json"), CertFiles: p.CertFiles, FS: fs, Log: quiet, Disabled: "ACME off in test"}
	certs.Load()
	run := &DryRunner{}
	r := &SiteReconciler{Paths: p, Runner: run, FS: fs, Specs: specs, Applied: applied, Certs: certs,
		StateDir: dir, OLSUser: "nobody", OLSGroup: "nobody", Log: quiet}
	if err := r.Init(); err != nil {
		t.Fatal(err)
	}
	return &harness{r, fs, run}
}

func (h *harness) addTenant(t *testing.T, uid uint32) {
	t.Helper()
	h.r.Specs.Put(kindTenant, tenantID, &agentv1.TenantSpec{UnixUid: uid, Username: "t" + itoa(uid)})
	h.r.Applied.Set(kindTenant, tenantID, Applied{Generation: 1})
}

func itoa(n uint32) string { return big.NewInt(int64(n)).String() }

func domain(name, php string, aliases ...string) *agentv1.DomainSpec {
	return &agentv1.DomainSpec{TenantResourceId: tenantID, UnixUid: 100001, Name: name, Aliases: aliases,
		Docroot: "public_html", PhpVersion: php, Tls: agentv1.TLSMode_TLS_MODE_ACME_HTTP01}
}

func (h *harness) ran(argv ...string) bool {
	for _, a := range h.run.Ran {
		if slices.Equal(a, argv) {
			return true
		}
	}
	return false
}

func TestSiteLifecycle(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.r.Paths

	if _, err := h.r.Apply(ctx, siteA, domain("example.com", "8.4", "www.example.com"), false); !errors.Is(err, errTenantPending) {
		t.Fatalf("before tenant: %v", err)
	}
	h.addTenant(t, 100001)

	conds, err := h.r.Apply(ctx, siteA, domain("example.com", "8.4", "www.example.com"), false)
	if err != nil {
		t.Fatal(err)
	}
	if conds[0].Type != "Ready" || !conds[0].Status {
		t.Fatalf("conditions %v", conds)
	}
	for _, f := range []string{p.VhconfFile("example.com"), p.QuadletFile(100001, "8.4"),
		"/etc/ultrapanel/certs/example.com/fullchain.pem", "/etc/ultrapanel/certs/example.com/privkey.pem",
		"/etc/ultrapanel/certs/_default/fullchain.pem", "/etc/tmpfiles.d/ultrapanel-php-100001.conf"} {
		if !h.fs.Exists(f) {
			t.Errorf("missing %s", f)
		}
	}
	httpd, _ := h.fs.ReadFile(p.HTTPDConfig())
	if !strings.HasPrefix(string(httpd), "serverName node1\n") || !strings.Contains(string(httpd), "map                     op-example.com example.com, www.example.com") {
		t.Fatalf("httpd_config:\n%s", httpd)
	}
	for _, want := range [][]string{
		{"runuser", "-u", "t100001", "--", "mkdir", "-p", "--", "/srv/tenants/100001/public_html"},
		{"runuser", "-u", "t100001", "--", "env", "XDG_RUNTIME_DIR=/run/user/100001", "systemctl", "--user", "daemon-reload"},
		{"runuser", "-u", "t100001", "--", "env", "XDG_RUNTIME_DIR=/run/user/100001", "systemctl", "--user", "start", "lsphp84.service"},
		{"/usr/local/lsws/bin/lswsctrl", "reload"},
	} {
		if !h.ran(want...) {
			t.Errorf("did not run %q", want)
		}
	}
	certs := h.r.Certs.List()
	if len(certs) != 1 || certs[0].State != "pending" || !slices.Equal(certs[0].Sans, []string{"example.com", "www.example.com"}) ||
		certs[0].LastError != "ACME off in test" {
		t.Fatalf("certs %v", certs)
	}

	// A second, static site of the same tenant adds no container.
	h.run.Ran = nil
	if _, err := h.r.Apply(ctx, siteB, domain("static.example.org", ""), false); err != nil {
		t.Fatal(err)
	}
	if h.ran("runuser", "-u", "t100001", "--", "env", "XDG_RUNTIME_DIR=/run/user/100001", "systemctl", "--user", "daemon-reload") {
		t.Error("static site reloaded the user's units")
	}

	// Names already served by another site are refused.
	if _, err := h.r.Apply(ctx, siteB, domain("static.example.org", "", "www.example.com"), false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("alias conflict: %v", err)
	}
	// uid must match the tenant.
	bad := domain("other.example.org", "")
	bad.UnixUid = 100002
	if _, err := h.r.Apply(ctx, siteB, bad, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("uid mismatch: %v", err)
	}
	if _, err := h.r.Apply(ctx, siteB, &agentv1.DomainSpec{TenantResourceId: tenantID, UnixUid: 100001, Name: "x.example", Docroot: "../../etc"}, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("docroot traversal: %v", err)
	}

	// Removing the PHP site stops and removes its container and drops the vhost.
	h.run.Ran = nil
	if _, err := h.r.Apply(ctx, siteA, domain("example.com", "8.4", "www.example.com"), true); err != nil {
		t.Fatal(err)
	}
	if h.fs.Exists(p.VhconfFile("example.com")) || h.fs.Exists(p.QuadletFile(100001, "8.4")) || h.fs.Exists("/etc/ultrapanel/certs/example.com/fullchain.pem") {
		t.Error("files left after delete")
	}
	if !h.ran("runuser", "-u", "t100001", "--", "env", "XDG_RUNTIME_DIR=/run/user/100001", "systemctl", "--user", "stop", "lsphp84.service") {
		t.Errorf("lsphp not stopped: %q", h.run.Ran)
	}
	httpd, _ = h.fs.ReadFile(p.HTTPDConfig())
	if strings.Contains(string(httpd), "op-example.com") || !strings.Contains(string(httpd), "op-static.example.org") {
		t.Fatalf("httpd after delete:\n%s", httpd)
	}
	if len(h.r.Certs.List()) != 1 {
		t.Fatal("certificate state not forgotten")
	}
}

// failRunner is a DryRunner whose service starts fail while fail is set.
type failRunner struct {
	*DryRunner
	fail bool
}

func (f *failRunner) Run(ctx context.Context, argv []string) (string, error) {
	out, err := f.DryRunner.Run(ctx, argv)
	if f.fail && (slices.Contains(argv, "start") || slices.Contains(argv, "restart")) {
		return "", errors.New("start failed")
	}
	return out, err
}

func TestPHPStartFails(t *testing.T) {
	h := newHarness(t)
	h.addTenant(t, 100001)
	ctx, run := context.Background(), &failRunner{DryRunner: h.run, fail: true}
	h.r.Runner = run
	user := func(args ...string) []string { return append(userSystemctl(100001), args...) }
	site := domain("example.com", "8.4")

	if _, err := h.r.Apply(ctx, siteA, site, false); err == nil {
		t.Fatal("a failed start wasn't reported")
	}
	// Suspended before it ever started cleanly: PHP may still run, so it must be stopped.
	h.run.Ran, run.fail = nil, false
	site.Suspended = true
	if _, err := h.r.Apply(ctx, siteA, site, false); err != nil {
		t.Fatal(err)
	}
	if !h.ran(user("stop", "lsphp84.service")...) {
		t.Fatalf("suspended, but PHP not stopped: %q", h.run.Ran)
	}

	// A changed unit whose restart fails is loaded and restarted by the next try.
	site.Suspended = false
	if _, err := h.r.Apply(ctx, siteA, site, false); err != nil {
		t.Fatal(err)
	}
	h.r.Paths.MySQLSocketDir, run.fail = "/run/mysqld", true
	if _, err := h.r.Apply(ctx, siteA, site, false); err == nil {
		t.Fatal("a failed restart wasn't reported")
	}
	h.run.Ran, run.fail = nil, false
	if _, err := h.r.Apply(ctx, siteA, site, false); err != nil {
		t.Fatal(err)
	}
	if !h.ran(user("daemon-reload")...) || !h.ran(user("restart", "lsphp84.service")...) {
		t.Fatalf("the changed unit wasn't restarted: %q", h.run.Ran)
	}
}

// ── certificate manager

type fakeIssuer struct {
	err   error
	names []string // override the names put in the certificate
	calls int
}

func (f *fakeIssuer) Name() string { return "letsencrypt" }

func (f *fakeIssuer) Obtain(_ context.Context, sans []string) ([]byte, []byte, error) {
	f.calls++
	if f.err != nil {
		return nil, nil, f.err
	}
	names := sans
	if f.names != nil {
		names = f.names
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

func TestCertManager(t *testing.T) {
	fs := &DryFS{}
	iss := &fakeIssuer{err: errors.New("connection refused")}
	now := time.Now()
	reloads := 0
	m := &CertManager{StateFile: filepath.Join(t.TempDir(), "certs.json"), CertFiles: webstack.DefaultPaths().CertFiles,
		FS: fs, Issuer: iss, Log: quiet, Now: func() time.Time { return now }, OnIssued: func() { reloads++ }}
	m.Load()
	ctx := context.Background()

	if err := m.Want(siteA, "example.com", []string{"example.com", "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	placeholder, _ := fs.ReadFile("/etc/ultrapanel/certs/example.com/fullchain.pem")

	m.RunOnce(ctx) // fails → backoff 5 min
	st := m.List()[0]
	if st.State != "failed" || st.LastError != "connection refused" || st.NextAttempt.AsTime().Sub(now) != 5*time.Minute {
		t.Fatalf("after failure: %v", st)
	}
	m.RunOnce(ctx) // not due yet
	if iss.calls != 1 {
		t.Fatalf("retried before the backoff: %d calls", iss.calls)
	}
	now = now.Add(5 * time.Minute)
	m.RunOnce(ctx)
	if st := m.List()[0]; st.NextAttempt.AsTime().Sub(now) != 10*time.Minute {
		t.Fatalf("second backoff: %v", st.NextAttempt.AsTime().Sub(now))
	}

	// A certificate that doesn't cover every name is refused.
	now = now.Add(10 * time.Minute)
	iss.err, iss.names = nil, []string{"example.com"}
	m.RunOnce(ctx)
	if st := m.List()[0]; st.State != "failed" || !strings.Contains(st.LastError, "does not cover www.example.com") {
		t.Fatalf("partial cert: %v", st)
	}

	now = now.Add(time.Hour)
	iss.names = nil
	m.RunOnce(ctx)
	st = m.List()[0]
	if st.State != "issued" || st.LastError != "" || reloads != 1 || st.NotAfter == nil {
		t.Fatalf("after success: %v reloads=%d", st, reloads)
	}
	if renew := st.NotAfter.AsTime().Sub(st.NextAttempt.AsTime()); renew != 30*24*time.Hour {
		t.Fatalf("renewal scheduled %v before expiry", renew)
	}
	real, _ := fs.ReadFile("/etc/ultrapanel/certs/example.com/fullchain.pem")
	if string(real) == string(placeholder) {
		t.Fatal("placeholder not replaced")
	}

	// Persisted across restarts; the same Want is a no-op.
	m2 := &CertManager{StateFile: m.StateFile, CertFiles: m.CertFiles, FS: fs, Log: quiet}
	m2.Load()
	m2.Want(siteA, "example.com", []string{"example.com", "www.example.com"})
	if st := m2.List()[0]; st.State != "issued" {
		t.Fatalf("after reload: %v", st)
	}
}
