package mailcfg

import (
	"strings"
	"testing"
)

func TestServices(t *testing.T) {
	v := string(RenderValkey("/etc/valkey/users.acl", 256))
	for _, want := range []string{"\nport 0\n", "unixsocket /run/valkey/valkey.sock\n", "unixsocketperm 770\n", "protected-mode yes\n",
		"aclfile /etc/valkey/users.acl\n", "maxmemory-policy volatile-lru\n", "appendonly no\n", `rename-command CONFIG ""`, `rename-command FLUSHALL ""`,
		`rename-command FLUSHDB ""`, `rename-command DEBUG ""`, `rename-command MODULE ""`} {
		if !strings.Contains(v, want) {
			t.Errorf("valkey.conf lacks %q", want)
		}
	}
	const pw = "0123456789abcdef0123456789abcdef0123456789abcdef"
	acl := string(RenderValkeyACL(pw))
	if strings.Contains(acl, pw) || !strings.HasPrefix(acl, "user default off\nuser rspamd on #") || !strings.Contains(acl, "-@admin") {
		t.Errorf("ACL:\n%s", acl)
	}
	if r := string(RenderRspamdRedis(pw)); !strings.Contains(r, `servers = "/run/valkey/valkey.sock";`) || !strings.Contains(r, `password = "`+pw+`";`) {
		t.Errorf("redis.conf:\n%s", r)
	}
	d := string(RenderDKIMSigning("/var/lib/rspamd/dkim", "/etc/rspamd/local.d/ultrapanel_selectors.map"))
	for _, want := range []string{`path = "/var/lib/rspamd/dkim/$domain.$selector.key";`, "try_fallback = false;", "allow_username_mismatch = false;", "sign_authenticated = true;"} {
		if !strings.Contains(d, want) {
			t.Errorf("dkim_signing.conf lacks %q", want)
		}
	}
	if s := string(RenderSelectors(map[string]string{"b.org": "op1", "a.com": "op1"})); !strings.HasSuffix(s, "\na.com op1\nb.org op1\n") {
		t.Errorf("selectors:\n%s", s)
	}
}

func TestRatelimit(t *testing.T) {
	got := string(RenderRatelimit(map[string]int{"b@x.com": 100, "a@x.com": 100, "c@y.org": 20, "free@z.net": 0}))
	want := "rates {\n" +
		"  ultrapanel_20 = {\n    selector = \"user.lower.in('c@y.org')\";\n    bucket = { burst = 20; rate = \"20 / 1h\"; };\n  }\n" +
		"  ultrapanel_100 = {\n    selector = \"user.lower.in('a@x.com','b@x.com')\";\n    bucket = { burst = 100; rate = \"100 / 1h\"; };\n  }\n}\n"
	if !strings.HasSuffix(got, want) || strings.Contains(got, "free@") {
		t.Errorf("ratelimit.conf:\n%s", got)
	}
	if got := string(RenderRatelimit(nil)); !strings.HasSuffix(got, "rates {\n}\n") {
		t.Errorf("empty ratelimit.conf:\n%s", got)
	}
}

func TestPasswdSuspended(t *testing.T) {
	const h = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	got := string(RenderPasswd([]Mailbox{{Address: "a@x.com", Hash: h, QuotaMB: 10, Disabled: true}, {Address: "b@x.com", Hash: h, Disabled: true}}))
	if !strings.Contains(got, "\na@x.com:"+h+"::::::userdb_quota_rule=*:storage=10M nologin=y reason=Account_suspended\n") ||
		!strings.Contains(got, "\nb@x.com:"+h+"::::::nologin=y reason=Account_suspended\n") {
		t.Errorf("passwd:\n%s", got)
	}
}

func TestRelaySenders(t *testing.T) {
	u := RelayUser(100001)
	if u != "t100001@relay.invalid" || !ValidRelayUser(u) || ValidRelayUser("info@example.com") || ValidRelayUser("t1@relay.invalid") {
		t.Fatal(u)
	}
	got := string(RenderSenders([]Mailbox{{Address: "info@a.com"}, {Address: "x@b.org"}}, map[string]string{"a.com": u}))
	if !strings.HasSuffix(got, "\n@a.com "+u+"\ninfo@a.com info@a.com,"+u+"\nx@b.org x@b.org\n") {
		t.Errorf("senders:\n%s", got)
	}
}
