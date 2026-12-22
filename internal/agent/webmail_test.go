package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/mailcfg"
)

func TestWebmail(t *testing.T) {
	ctx := context.Background()
	specs, _ := OpenSpecStore(filepath.Join(t.TempDir(), "specs"))
	fs, run := &DryFS{}, &scriptRunner{fail: map[string]error{}}
	r := &MailReconciler{Dir: "/m", DKIMDir: "/k", RspamdDir: "/r", ValkeyConf: "/v/valkey.conf", StateDir: "/s", RoundcubeDir: "/rc",
		Host: "mail1.example.net", Runner: run, FS: fs, Specs: specs}
	file := func(p string) string { b, _ := fs.ReadFile(p); return string(b) }
	if err := r.Init(ctx); err != nil {
		t.Fatal(err)
	}
	// The master login: its password only in Roundcube's config (group roundcube) and the
	// agent's state; Dovecot gets the hash.
	pw, conf, masters := file("/s/webmail.password"), file("/rc/config/config.inc.php"), file("/m/masters")
	hash := strings.TrimSuffix(strings.TrimPrefix(masters[strings.Index(masters, "\nroundcube:")+len("\nroundcube:"):], ""), "::::::\n")
	if ok, _ := auth.VerifyPassword(pw, strings.TrimPrefix(hash, "{ARGON2ID}")); !ok || strings.Contains(masters, pw) ||
		!strings.Contains(conf, "'imap_auth_pw'] = '"+pw+"'") || !run.took("chgrp", "roundcube", "/rc/config/config.inc.php") ||
		file("/rc/plugins/ultrapanel_sso/ultrapanel_sso.php") != string(mailcfg.SSOPlugin) || len(file("/s/webmail.des_key")) != 24 ||
		!run.took("install", "-d", "-m", "2770", "-g", "roundcube", webmailTokens) {
		t.Fatalf("webmail setup:\n%s\n%s\n%v", masters, conf, run.ran)
	}
	run.ran = nil
	if err := r.Init(ctx); err != nil || file("/m/masters") != masters || run.took("chgrp", "roundcube", "/rc/config/config.inc.php") {
		t.Fatal("a second Init should keep the master login and config")
	}

	h, _ := auth.HashMailPassword("a long mailbox password")
	const dom, box = "0190cccc-0000-7000-8000-0000000000d1", "0190cccc-0000-7000-8000-0000000000d2"
	r.ApplyDomain(ctx, dom, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1"}, false)
	r.ApplyMailbox(ctx, box, &agentv1.MailboxSpec{Address: "info@example.com", PasswordHash: h}, false)
	tok, err := r.WebmailLogin("info@example.com")
	if err != nil || len(tok) != 43 || !strings.HasPrefix(file(webmailTokens+"/"+tok), "info@example.com\n") {
		t.Fatalf("token: %v %q", err, file(webmailTokens+"/"+tok))
	}
	if again, _ := r.WebmailLogin("info@example.com"); again == tok {
		t.Fatal("tokens must differ")
	}
	if _, err := r.WebmailLogin("nobody@example.com"); !errors.Is(err, ErrNoMailbox) {
		t.Fatalf("unknown mailbox: %v", err)
	}
	r.ApplyDomain(ctx, dom, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1", Suspended: true}, false)
	if _, err := r.WebmailLogin("info@example.com"); !errors.Is(err, ErrMailboxDisabled) {
		t.Fatalf("suspended: %v", err)
	}

	svc := &Service{Roles: []string{"web"}, Mail: r, Log: quiet}
	if _, err := svc.CreateWebmailLogin(ctx, &agentv1.CreateWebmailLoginRequest{Address: "info@example.com"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no mail role: %v", err)
	}
	svc.Roles = []string{"mail"}
	if _, err := svc.CreateWebmailLogin(ctx, &agentv1.CreateWebmailLoginRequest{Address: "info@example.com"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("suspended over RPC: %v", err)
	}
	r.ApplyDomain(ctx, dom, &agentv1.MailDomainSpec{Domain: "example.com", DkimSelector: "op1"}, false)
	if resp, err := svc.CreateWebmailLogin(ctx, &agentv1.CreateWebmailLoginRequest{Address: "info@example.com"}); err != nil || len(resp.GetToken()) != 43 {
		t.Fatalf("RPC: %v %v", resp, err)
	}
	if _, err := svc.CreateWebmailLogin(ctx, &agentv1.CreateWebmailLoginRequest{Address: "x@example.org"}); status.Code(err) != codes.NotFound {
		t.Fatalf("unknown over RPC: %v", err)
	}
}
