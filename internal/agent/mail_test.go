package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/mailcfg"
)

func TestMailReconciler(t *testing.T) {
	ctx := context.Background()
	specs, _ := OpenSpecStore(filepath.Join(t.TempDir(), "specs"))
	fs, run := &DryFS{}, &scriptRunner{fail: map[string]error{}}
	const dir, dkim, rsp, valkey, pwFile = "/etc/ultrapanel/mail", "/var/lib/rspamd/dkim", "/etc/rspamd/local.d", "/etc/valkey/valkey.conf", "/var/lib/ultrapanel/agent/valkey.password"
	const domA, domB, box, box2, alias = "0190cccc-0000-7000-8000-00000000000a", "0190cccc-0000-7000-8000-00000000000b",
		"0190cccc-0000-7000-8000-00000000001a", "0190cccc-0000-7000-8000-00000000001b", "0190cccc-0000-7000-8000-00000000002a"
	r := &MailReconciler{Dir: dir, DKIMDir: dkim, RspamdDir: rsp, ValkeyConf: valkey, StateDir: "/var/lib/ultrapanel/agent", RoundcubeDir: "/usr/share/roundcubemail", Host: "mail1.example.net", Runner: run, FS: fs, Specs: specs}
	file := func(p string) string { b, _ := fs.ReadFile(p); return string(b) }
	hash, _ := auth.HashMailPassword("a long mailbox password")

	if err := r.Init(ctx); err != nil || !run.took("install", "-d", "-m", "2750", "-g", "dovecot", dir) ||
		!run.took("install", "-d", "-m", "2750", "-g", "_rspamd", dkim) || !run.took("postmap", "lmdb:"+dir+"/aliases") || !fs.Exists(dir+"/passwd") {
		t.Fatalf("Init: %v %v", err, run.ran)
	}
	// Valkey for Rspamd: a password kept root-only, never in the files Valkey reads.
	pw := file(pwFile)
	if len(pw) < 32 || !strings.Contains(file(valkey), "\nport 0\n") || strings.Contains(file(valkey)+file("/etc/valkey/users.acl"), pw) ||
		!strings.Contains(file(rsp+"/redis.conf"), pw) || !run.took("systemctl", "restart", "valkey") || !run.took("rspamadm", "configtest") ||
		!run.took("systemctl", "reload", "rspamd") {
		t.Fatalf("services: %v", run.ran)
	}
	run.ran = nil
	if err := r.Init(ctx); err != nil || run.took("systemctl", "restart", "valkey") || run.took("systemctl", "reload", "rspamd") || file(pwFile) != pw {
		t.Fatalf("a second Init should change nothing: %v %v", err, run.ran)
	}

	// A mailbox whose domain hasn't arrived waits (transient), it isn't refused.
	mb := &agentv1.MailboxSpec{Address: "info@example.com", PasswordHash: hash, QuotaBytes: 1024 << 20}
	if _, err := r.ApplyMailbox(ctx, box, mb, false); err == nil || errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("mailbox before its domain: %v", err)
	}

	conds, err := r.ApplyDomain(ctx, domA, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1", MaxHourlyEmail: 100}, false)
	if err != nil || len(conds) != 2 || conds[1].GetType() != "DKIMKey" || mailcfg.DKIMKey(conds[1].GetMessage()) != nil {
		t.Fatalf("domain: %v %v", conds, err)
	}
	key := conds[1].GetMessage()
	if !strings.Contains(file(dkim+"/example.com.op1.key"), "BEGIN PRIVATE KEY") || !strings.Contains(file(dir+"/domains"), "\nexample.com OK\n") {
		t.Fatal("key file or domains table missing")
	}
	if strings.Contains(conds[0].GetMessage()+conds[1].GetMessage(), "PRIVATE") {
		t.Fatal("private key in a condition")
	}
	if !strings.Contains(file(rsp+"/ultrapanel_selectors.map"), "\nexample.com op1\n") || !strings.Contains(file(rsp+"/dkim_signing.conf"), dkim+"/$domain.$selector.key") {
		t.Fatal("Rspamd should sign for example.com with the agent's key")
	}
	if again, err := r.ApplyDomain(ctx, domA, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1", MaxHourlyEmail: 100}, false); err != nil || again[1].GetMessage() != key {
		t.Fatal("the DKIM key changed on re-apply")
	}
	if _, err := r.ApplyDomain(ctx, domB, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1"}, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("a second spec for the same domain: %v", err)
	}
	for _, bad := range []*agentv1.MailDomainSpec{{Domain: "Example.org", DkimSelector: "op1"}, {Domain: "x.org", DkimSelector: "../x"}, {Domain: "a b.org", DkimSelector: "op1"}} {
		if _, err := r.ApplyDomain(ctx, domB, bad, false); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("domain %v: %v", bad, err)
		}
	}

	if _, err := r.ApplyMailbox(ctx, box, mb, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file(dir+"/passwd"), "\ninfo@example.com:"+hash+"::::::userdb_quota_rule=*:storage=1024M\n") ||
		!strings.Contains(file(dir+"/mailboxes"), "\ninfo@example.com info@example.com\n") {
		t.Fatalf("tables:\n%s\n%s", file(dir+"/passwd"), file(dir+"/mailboxes"))
	}
	if rl := file(rsp + "/ratelimit.conf"); !strings.Contains(rl, "user.lower.in('info@example.com')") || !strings.Contains(rl, `rate = "100 / 1h"`) {
		t.Fatalf("send cap:\n%s", rl)
	}

	// A suspended domain: mail still arrives, but its mailboxes can't sign in, aren't
	// signed for and have no cap (nothing can send).
	if _, err := r.ApplyDomain(ctx, domA, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1", MaxHourlyEmail: 100, Suspended: true}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file(dir+"/passwd"), "storage=1024M nologin=y reason=Account_suspended\n") || !strings.Contains(file(dir+"/mailboxes"), "info@example.com") ||
		strings.Contains(file(rsp+"/ultrapanel_selectors.map"), "example.com") || strings.Contains(file(rsp+"/ratelimit.conf"), "info@") {
		t.Fatalf("suspended:\n%s", file(dir+"/passwd"))
	}
	if _, err := r.ApplyDomain(ctx, domA, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1", MaxHourlyEmail: 100}, false); err != nil ||
		strings.Contains(file(dir+"/passwd"), "nologin") {
		t.Fatalf("unsuspend: %v", err)
	}

	// Rspamd refusing the configuration: the old files come back, nothing is reloaded,
	// and the change is retried (spec not stored).
	before := file(rsp + "/ratelimit.conf")
	run.fail["rspamadm"], run.ran = errors.New("exit 1"), nil
	if _, err := r.ApplyMailbox(ctx, box2, &agentv1.MailboxSpec{Address: "sales@example.com", PasswordHash: hash}, false); err == nil || errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("configtest failure: %v", err)
	}
	if file(rsp+"/ratelimit.conf") != before || run.took("systemctl", "reload", "rspamd") {
		t.Fatal("a refused configuration must be rolled back and not loaded")
	}
	if ok, _ := specs.Get(kindMailbox, box2, &agentv1.MailboxSpec{}); ok {
		t.Fatal("spec stored although Rspamd refused the configuration")
	}
	delete(run.fail, "rspamadm")
	for _, bad := range []*agentv1.MailboxSpec{
		{Address: "Info@example.com", PasswordHash: hash}, {Address: "x@example.com", PasswordHash: "plain"},
		{Address: "x@example.com", PasswordHash: hash + "\nevil@example.com:" + hash}, {Address: "x@example.com", PasswordHash: hash, QuotaBytes: 1000},
		{Address: "info@example.com", PasswordHash: hash},
	} {
		if _, err := r.ApplyMailbox(ctx, box2, bad, false); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("mailbox %v: %v", bad.GetAddress(), err)
		}
	}

	if _, err := r.ApplyAlias(ctx, alias, &agentv1.MailAliasSpec{Source: "*@example.com", Destinations: []string{"info@example.com", "me@other.org"}}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file(dir+"/aliases"), "\n@example.com info@example.com,me@other.org\n") {
		t.Fatalf("aliases:\n%s", file(dir+"/aliases"))
	}
	if _, err := r.ApplyAlias(ctx, alias, &agentv1.MailAliasSpec{Source: "x@example.com", Destinations: []string{"a@b.org c@d.org"}}, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("bad destination: %v", err)
	}

	// postmap failing is transient, and the spec isn't stored until the tables are built.
	run.fail["postmap"] = errors.New("exit 1")
	if _, err := r.ApplyMailbox(ctx, box2, &agentv1.MailboxSpec{Address: "sales@example.com", PasswordHash: hash}, false); err == nil || errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("postmap failure: %v", err)
	}
	if ok, _ := specs.Get(kindMailbox, box2, &agentv1.MailboxSpec{}); ok {
		t.Fatal("spec stored although postmap failed")
	}
	delete(run.fail, "postmap")

	if _, err := r.ApplyMailbox(ctx, box, mb, true); err != nil || strings.Contains(file(dir+"/passwd"), "info@") {
		t.Fatalf("mailbox delete: %v", err)
	}
	if _, err := r.ApplyDomain(ctx, domA, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1"}, true); err != nil {
		t.Fatal(err)
	}
	if fs.Exists(dkim+"/example.com.op1.key") || strings.Contains(file(dir+"/domains"), "example.com") || strings.Contains(file(dir+"/aliases"), "@example.com") {
		t.Fatal("domain delete left the key, the domain or its alias behind")
	}
}

func TestServiceMailRouting(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	applied, _ := OpenAppliedStore(dir)
	specs, _ := OpenSpecStore(filepath.Join(dir, "specs"))
	req := &agentv1.ApplyRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN, ResourceId: "0190cccc-0000-7000-8000-00000000000c",
		Generation: 1, Spec: &agentv1.ApplyRequest_MailDomain{MailDomain: &agentv1.MailDomainSpec{Domain: "example.net", DkimSelector: "op1"}}}

	// The role decides, even where a reconciler happens to be set.
	web := &Service{Roles: []string{"web"}, Applied: applied, Specs: specs, Log: quiet,
		Mail: &MailReconciler{Dir: "/m", DKIMDir: "/k", Runner: &DryRunner{}, FS: &DryFS{}, Specs: specs, DryRun: true}}
	if resp, err := web.Apply(ctx, req); err != nil || resp.GetConditions()[0].GetReason() != "NoMailRole" {
		t.Fatalf("a node without the mail role: %v %v", resp, err)
	}
	mail := &Service{Roles: []string{"mail"}, Applied: applied, Specs: specs, Log: quiet,
		Mail: &MailReconciler{Dir: "/m", DKIMDir: "/k", Runner: &DryRunner{}, FS: &DryFS{}, Specs: specs, DryRun: true}}
	wrong := &agentv1.ApplyRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_MAILBOX, ResourceId: req.ResourceId, Generation: 1, Spec: req.Spec}
	if resp, err := mail.Apply(ctx, wrong); err != nil || resp.GetConditions()[0].GetReason() != "MissingSpec" {
		t.Fatalf("kind and spec differ: %v %v", resp, err)
	}
	resp, err := mail.Apply(ctx, req)
	if err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || resp.GetConditions()[0].GetReason() != "DryRun" {
		t.Fatalf("mail node: %v %v", resp, err)
	}
	list, _ := mail.ListApplied(ctx, &agentv1.ListAppliedRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN})
	if len(list.GetEntries()) != 1 {
		t.Fatalf("ListApplied: %v", list)
	}
}
