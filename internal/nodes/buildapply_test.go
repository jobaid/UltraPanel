package nodes

import (
	"encoding/json"
	"testing"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/dnszone"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

// The panel's zone payload must arrive as the agent's DNSZoneSpec, field by field.
func TestBuildApplyDNSZone(t *testing.T) {
	payload, _ := json.Marshal(paneldb.DNSZonePayload{Origin: "example.com.", Serial: 2026122105, Records: []dnszone.Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"},
		{Name: "@", Type: "MX", TTL: 300, Priority: 10, Content: "mail.example.com"},
	}, Deleted: true})
	req, err := BuildApply(paneldb.OutboxItem{ID: 9, Kind: paneldb.KindDNSZone, ResourceID: "z1", Generation: 3, Payload: payload}, nil)
	if err != nil {
		t.Fatal(err)
	}
	z := req.GetDnsZone()
	if req.GetKind() != agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE || !req.GetDeleted() || req.GetGeneration() != 3 ||
		z.GetOrigin() != "example.com." || z.GetSerial() != 2026122105 || len(z.GetRecords()) != 2 {
		t.Fatalf("request: %v", req)
	}
	mx := z.GetRecords()[1]
	if mx.GetName() != "@" || mx.GetType() != "MX" || mx.GetTtl() != 300 || mx.GetPriority() != 10 || mx.GetContent() != "mail.example.com" {
		t.Fatalf("record: %v", mx)
	}
}

// Mail payloads arrive as the agent's specs: the hash and byte quota intact, tombstones marked.
func TestBuildApplyMail(t *testing.T) {
	const hash = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	for _, tc := range []struct {
		kind    paneldb.Kind
		payload any
		check   func(*agentv1.ApplyRequest) bool
	}{
		{paneldb.KindMailDomain, paneldb.MailDomainPayload{Domain: "example.com", DKIMSelector: "op1"}, func(r *agentv1.ApplyRequest) bool {
			return r.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN && r.GetMailDomain().GetDkimSelector() == "op1" && !r.GetDeleted()
		}},
		{paneldb.KindMailbox, paneldb.MailboxPayload{Address: "a@example.com", PasswordHash: hash, QuotaBytes: 5 << 30, Deleted: true}, func(r *agentv1.ApplyRequest) bool {
			return r.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAILBOX && r.GetMailbox().GetPasswordHash() == hash &&
				r.GetMailbox().GetQuotaBytes() == 5<<30 && r.GetDeleted()
		}},
		{paneldb.KindMailAlias, paneldb.MailAliasPayload{Source: "*@example.com", Destinations: []string{"a@x.org", "b@y.org"}}, func(r *agentv1.ApplyRequest) bool {
			return r.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAIL_ALIAS && r.GetMailAlias().GetSource() == "*@example.com" && len(r.GetMailAlias().GetDestinations()) == 2
		}},
	} {
		payload, _ := json.Marshal(tc.payload)
		req, err := BuildApply(paneldb.OutboxItem{ID: 1, Kind: tc.kind, ResourceID: "x", Generation: 1, Payload: payload}, nil)
		if err != nil || !tc.check(req) {
			t.Errorf("%s: %v %v", tc.kind, req, err)
		}
	}
}

// A tenant's new relay password travels sealed beside the payload and reaches the web
// node only in the spec; mail domains carry the relay login and hash.
func TestBuildApplyRelay(t *testing.T) {
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	const id = "0190cccc-0000-7000-8000-0000000000c1"
	payload, _ := json.Marshal(paneldb.TenantPayload{UnixUID: 100001, Username: "t100001", Limits: map[string]any{}, PHPVersions: []string{},
		MailRelayHost: "mail1.example.net", MailRelayUser: "t100001@relay.invalid"})
	sealed, _ := box.Seal([]byte("relay-secret"), paneldb.SecretAAD(paneldb.KindTenant, id, 4))
	it := paneldb.OutboxItem{Kind: paneldb.KindTenant, ResourceID: id, Generation: 4, Payload: payload, SecretEnc: sealed}
	req, err := BuildApply(it, box)
	if s := req.GetTenant(); err != nil || s.GetMailRelayHost() != "mail1.example.net" || s.GetMailRelayUser() != "t100001@relay.invalid" || s.GetMailRelayPassword() != "relay-secret" {
		t.Fatalf("%v %v", req, err)
	}
	it.SecretEnc = nil
	if req, err := BuildApply(it, box); err != nil || req.GetTenant().MailRelayPassword != nil {
		t.Fatalf("no secret: %v %v", req, err)
	}
	it.SecretEnc, it.Generation = sealed, 5 // sealed for another generation
	if _, err := BuildApply(it, box); err == nil {
		t.Fatal("a secret sealed for another row must not open")
	}
	payload, _ = json.Marshal(paneldb.MailDomainPayload{Domain: "example.com", DKIMSelector: "op1", RelayUser: "t100001@relay.invalid", RelayPasswordHash: "{ARGON2ID}x"})
	req, err = BuildApply(paneldb.OutboxItem{Kind: paneldb.KindMailDomain, ResourceID: id, Generation: 1, Payload: payload}, nil)
	if d := req.GetMailDomain(); err != nil || d.GetRelayUser() != "t100001@relay.invalid" || d.GetRelayPasswordHash() != "{ARGON2ID}x" {
		t.Fatalf("mail domain: %v %v", req, err)
	}
}
