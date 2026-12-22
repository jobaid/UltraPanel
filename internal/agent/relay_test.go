package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/auth"
)

const relayPW = "Rel4y-password_0123456789abcdef"

func relaySpec(pw *string) *agentv1.TenantSpec {
	s := spec()
	s.MailRelayHost, s.MailRelayUser, s.MailRelayPassword = "mail1.example.net", "t100001@relay.invalid", pw
	return s
}

func TestTenantRelay(t *testing.T) {
	ctx := context.Background()
	fs, run := &DryFS{}, &scriptRunner{fail: map[string]error{}}
	r := &TenantReconciler{Root: "/srv/tenants", Runner: run, FS: fs, RelayDir: "/etc/ultrapanel/relay"}
	const file = "/etc/ultrapanel/relay/100001/msmtprc"
	read := func() string { b, _ := fs.ReadFile(file); return string(b) }

	// No mail: the folder (mounted in every PHP container) exists, the file doesn't.
	if _, err := r.Apply(ctx, spec(), false); err != nil || !run.took("install", "-d", "-m", "0755", "/etc/ultrapanel/relay/100001") || fs.Exists(file) {
		t.Fatalf("no relay: %v %v", err, run.ran)
	}
	conds, err := r.Apply(ctx, relaySpec(proto.String(relayPW)), false)
	if err != nil || !strings.Contains(read(), "\nhost mail1.example.net\nport 587\n") || !strings.Contains(read(), "\nuser t100001@relay.invalid\npassword "+relayPW+"\n") ||
		!strings.Contains(read(), "\ntls_starttls on\n") || !run.took("chown", "100001:100001", file) || conds[0].GetType() != "MailRelay" || !conds[0].GetStatus() {
		t.Fatalf("relay: %v %v\n%s", err, conds, read())
	}
	// Later generations carry no password: the file keeps it, even when the host moves.
	moved := relaySpec(nil)
	moved.MailRelayHost = "mail2.example.net"
	if _, err := r.Apply(ctx, moved, false); err != nil || !strings.Contains(read(), "password "+relayPW+"\n") || !strings.Contains(read(), "host mail2.example.net\n") {
		t.Fatalf("kept password: %v\n%s", err, read())
	}
	if _, err := r.Apply(ctx, spec(), false); err != nil || fs.Exists(file) {
		t.Fatal("mail off should remove the relay file")
	}
	// Lost file and no password sent: reported, not invented.
	if conds, err := r.Apply(ctx, relaySpec(nil), false); err != nil || conds[0].GetReason() != "NoPassword" || fs.Exists(file) {
		t.Fatalf("lost password: %v %v", err, conds)
	}
	r.Apply(ctx, relaySpec(proto.String(relayPW)), false)
	if _, err := r.Apply(ctx, spec(), true); err != nil || fs.Exists(file) {
		t.Fatal("a removed tenant should lose its relay folder")
	}
	for _, bad := range []*agentv1.TenantSpec{
		relaySpec(proto.String("short")),
		relaySpec(proto.String(relayPW + "\nhost evil.example")),
		func() *agentv1.TenantSpec { s := relaySpec(nil); s.MailRelayUser = "info@example.net"; return s }(),
		func() *agentv1.TenantSpec { s := relaySpec(nil); s.MailRelayHost = "bad host"; return s }(),
	} {
		if _, err := r.Apply(ctx, bad, false); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("accepted %v: %v", bad, err)
		}
	}
}

// The agent never keeps the relay password in its spec store.
func TestServiceTenantNoStoredPassword(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	applied, _ := OpenAppliedStore(dir)
	specs, _ := OpenSpecStore(filepath.Join(dir, "specs"))
	svc := &Service{Roles: []string{"web"}, Applied: applied, Specs: specs, Log: quiet,
		Tenants: &TenantReconciler{Root: "/srv/tenants", Runner: &DryRunner{}, DryRun: true, FS: &DryFS{}, RelayDir: "/etc/ultrapanel/relay"}}
	const id = "0190cccc-0000-7000-8000-0000000000aa"
	resp, err := svc.Apply(ctx, &agentv1.ApplyRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_TENANT, ResourceId: id, Generation: 1,
		Spec: &agentv1.ApplyRequest_Tenant{Tenant: relaySpec(proto.String(relayPW))}})
	if err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_APPLIED {
		t.Fatalf("%v %v", resp, err)
	}
	var stored agentv1.TenantSpec
	if ok, _ := specs.Get(kindTenant, id, &stored); !ok || stored.MailRelayPassword != nil || stored.GetMailRelayHost() == "" {
		t.Fatalf("stored spec: %v", &stored)
	}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if b, _ := os.ReadFile(p); !d.IsDir() && strings.Contains(string(b), relayPW) {
			t.Errorf("%s holds the relay password", p)
		}
		return nil
	})
}

func TestMailRelay(t *testing.T) {
	ctx := context.Background()
	specs, _ := OpenSpecStore(filepath.Join(t.TempDir(), "specs"))
	fs, run := &DryFS{}, &scriptRunner{fail: map[string]error{}}
	r := &MailReconciler{Dir: "/m", DKIMDir: "/k", RspamdDir: "/r", ValkeyConf: "/v/valkey.conf", StateDir: "/s", RoundcubeDir: "/rc", Host: "mail1.example.net", Runner: run, FS: fs, Specs: specs}
	file := func(p string) string { b, _ := fs.ReadFile(p); return string(b) }
	hash, _ := auth.HashMailPassword(relayPW)
	const user = "t100001@relay.invalid"
	dom := func(name string, suspended bool) *agentv1.MailDomainSpec {
		return &agentv1.MailDomainSpec{Domain: name, DkimSelector: "op1", MaxHourlyEmail: 40, Suspended: suspended, RelayUser: user, RelayPasswordHash: hash}
	}
	const a, b, box = "0190cccc-0000-7000-8000-0000000000b1", "0190cccc-0000-7000-8000-0000000000b2", "0190cccc-0000-7000-8000-0000000000b3"
	for id, name := range map[string]string{a: "example.com", b: "example.org"} {
		if _, err := r.ApplyDomain(ctx, id, dom(name, false), false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.ApplyMailbox(ctx, box, &agentv1.MailboxSpec{Address: "info@example.com", PasswordHash: hash}, false); err != nil {
		t.Fatal(err)
	}
	// One login for both domains; it may send as any of their addresses, mailboxes included.
	pw, senders := file("/m/passwd"), file("/m/senders")
	if strings.Count(pw, user+":") != 1 || !strings.Contains(senders, "\n@example.com "+user+"\n") || !strings.Contains(senders, "\n@example.org "+user+"\n") ||
		!strings.Contains(senders, "\ninfo@example.com info@example.com,"+user+"\n") || !run.took("postmap", "lmdb:/m/senders") ||
		strings.Contains(file("/m/mailboxes")+file("/m/domains"), "relay.invalid") {
		t.Fatalf("relay tables:\n%s\n%s", pw, senders)
	}
	if !strings.Contains(file("/r/ratelimit.conf"), user) {
		t.Fatalf("the relay should have the send cap:\n%s", file("/r/ratelimit.conf"))
	}
	for id, name := range map[string]string{a: "example.com", b: "example.org"} {
		r.ApplyDomain(ctx, id, dom(name, true), false)
	}
	if !strings.Contains(file("/m/passwd"), user+":"+hash+"::::::userdb_quota_rule=*:storage=1M nologin=y") || strings.Contains(file("/r/ratelimit.conf"), user) {
		t.Fatalf("a suspended account's relay can't sign in:\n%s", file("/m/passwd"))
	}
	bad := dom("example.net", false)
	bad.RelayPasswordHash = "plain"
	if _, err := r.ApplyDomain(ctx, "0190cccc-0000-7000-8000-0000000000b4", bad, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("bad relay hash: %v", err)
	}
	bad = dom("example.net", false)
	bad.RelayUser = "info@example.net"
	if _, err := r.ApplyDomain(ctx, "0190cccc-0000-7000-8000-0000000000b4", bad, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("relay as a mailbox address: %v", err)
	}
}
