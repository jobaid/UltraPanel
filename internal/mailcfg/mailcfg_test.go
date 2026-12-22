package mailcfg

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/dnszone"
)

func TestAddresses(t *testing.T) {
	for _, s := range []string{"a", "info", "first.last", "a+tag", "x_y-z", "0"} {
		if !ValidLocal(s) {
			t.Errorf("ValidLocal(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".a", "a.", "a..b", "-a", "A", "a b", "a:b", "a\nb", "a,b", "*", strings.Repeat("a", 65)} {
		if ValidLocal(s) {
			t.Errorf("ValidLocal(%q) = true", s)
		}
	}
	if l, d, err := ParseAddress(" Info@Example.COM "); err != nil || l != "info" || d != "example.com" {
		t.Errorf("ParseAddress: %q %q %v", l, d, err)
	}
	for _, s := range []string{"info", "@example.com", "info@", "info@bad_domain", "a@b@example.com", "i:x@example.com"} {
		if _, _, err := ParseAddress(s); err == nil {
			t.Errorf("ParseAddress(%q) accepted", s)
		}
	}
	ds, err := Destinations("a@x.com, b@y.org\nA@X.com")
	if err != nil || strings.Join(ds, ",") != "a@x.com,b@y.org" {
		t.Errorf("Destinations: %v %v", ds, err)
	}
	if _, err := Destinations(" , "); err == nil {
		t.Error("empty destinations accepted")
	}
	if _, err := Destinations(strings.Repeat("u@x.com ", 51)); err != nil {
		t.Errorf("duplicates should collapse: %v", err)
	}
	var many []string
	for i := range 51 {
		many = append(many, string(rune('a'+i%26))+strings.Repeat("x", i/26)+"@x.com")
	}
	if _, err := Destinations(strings.Join(many, ",")); err == nil {
		t.Error("51 destinations accepted")
	}
}

func TestRender(t *testing.T) {
	h, err := auth.HashMailPassword("correct horse")
	if err != nil || !ValidHash(h) {
		t.Fatalf("HashMailPassword gave %q (%v), which ValidHash refuses", h, err)
	}
	if ok, _ := auth.VerifyPassword("correct horse", strings.TrimPrefix(h, "{ARGON2ID}")); !ok {
		t.Fatal("the mail hash doesn't verify")
	}
	for _, bad := range []string{"", "plain", strings.Replace(h, "p=1", "p=2", 1), h + ":x", h + "\nevil@x.com:" + h, strings.TrimPrefix(h, "{ARGON2ID}")} {
		if ValidHash(bad) {
			t.Errorf("ValidHash(%q) = true", bad)
		}
	}
	ms := []Mailbox{{Address: "b@example.com", Hash: h, QuotaMB: 1024}, {Address: "a@example.com", Hash: h}}
	passwd := string(RenderPasswd(ms))
	if !strings.Contains(passwd, "\na@example.com:"+h+"::::::\nb@example.com:"+h+"::::::userdb_quota_rule=*:storage=1024M\n") {
		t.Errorf("passwd:\n%s", passwd)
	}
	if got := string(RenderMailboxes(ms)); !strings.HasSuffix(got, "\na@example.com a@example.com\nb@example.com b@example.com\n") {
		t.Errorf("mailboxes:\n%s", got)
	}
	if got := string(RenderDomains([]string{"example.com"})); !strings.HasSuffix(got, "\nexample.com OK\n") {
		t.Errorf("domains:\n%s", got)
	}
	as := []Alias{{Source: "*@example.com", Destinations: []string{"a@example.com"}}, {Source: "sales@example.com", Destinations: []string{"a@example.com", "x@y.org"}}}
	if got := string(RenderAliases(as)); !strings.HasSuffix(got, "\n@example.com a@example.com\nsales@example.com a@example.com,x@y.org\n") {
		t.Errorf("aliases:\n%s", got)
	}
	for _, m := range []Mailbox{{Address: "A@example.com", Hash: h}, {Address: "a@example.com", Hash: "x"}, {Address: "a@example.com", Hash: h, QuotaMB: -1}, {Address: "a b@example.com", Hash: h}} {
		if CheckMailbox(m) == nil {
			t.Errorf("CheckMailbox(%+v) accepted", m)
		}
	}
	if CheckMailbox(ms[0]) != nil || CheckAlias(as[0]) != nil || CheckAlias(as[1]) != nil {
		t.Error("good values refused")
	}
	for _, a := range []Alias{{Source: "*", Destinations: []string{"a@x.com"}}, {Source: "a@example.com"}, {Source: "a@example.com", Destinations: []string{"A@x.com"}},
		{Source: "a@example.com", Destinations: []string{"a@x.com b@x.com"}}, {Source: "a,b@example.com", Destinations: []string{"a@x.com"}}} {
		if CheckAlias(a) == nil {
			t.Errorf("CheckAlias(%+v) accepted", a)
		}
	}
}

func TestRecords(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	key := base64.StdEncoding.EncodeToString(der)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	sder, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	if DKIMKey(key) != nil || DKIMKey(base64.StdEncoding.EncodeToString(sder)) == nil || DKIMKey("x y") == nil || DKIMKey("AAAA") == nil {
		t.Error("DKIMKey")
	}
	rs := Records("mail1.host.net", Selector, key)
	if len(rs) != 4 || rs[3].Name != "op1._domainkey" {
		t.Fatalf("records: %+v", rs)
	}
	zone := []dnszone.Record{{Name: "@", Type: "NS", Content: "ns1.host.net"}}
	for _, r := range rs {
		n, err := dnszone.Normalize("example.com", r)
		if err != nil {
			t.Fatalf("%s %s: %v", r.Name, r.Type, err)
		}
		zone = append(zone, n)
	}
	if err := dnszone.Check("example.com", zone); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dnszone.Render("example.com", 1, zone)), "op1._domainkey") {
		t.Error("DKIM record not rendered")
	}
	if len(Records("mail1.host.net", Selector, "")) != 3 {
		t.Error("no key should leave DKIM out")
	}
	spf, other := dnszone.Record{Name: "@", Type: "TXT", Content: "V=SPF1 a -all"}, dnszone.Record{Name: "@", Type: "TXT", Content: "google-site-verification=x"}
	if !Slot(rs[1])(spf) || Slot(rs[1])(other) || !Slot(rs[0])(dnszone.Record{Name: "@", Type: "MX"}) || Slot(rs[0])(dnszone.Record{Name: "sub", Type: "MX"}) ||
		!Slot(rs[2])(dnszone.Record{Name: "_dmarc", Type: "TXT"}) {
		t.Error("Slot")
	}
}
