//go:build integration

package web

import (
	"context"
	"errors"
	"html"
	"net/url"
	"strings"
	"testing"

	"github.com/ourpanel/ourpanel/internal/auth"
	"github.com/ourpanel/ourpanel/internal/dnszone"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

func TestIntegrationDNS(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	one := func(q string, args ...any) string {
		t.Helper()
		var s string
		must(db.Pool.QueryRow(ctx, q, args...).Scan(&s))
		return s
	}
	expect := func(what string, code int, body string, wantCode int, wantText string) {
		t.Helper()
		if code != wantCode || !strings.Contains(html.UnescapeString(body), wantText) {
			t.Fatalf("%s → %d, want %d with %q", what, code, wantCode, wantText)
		}
	}
	zoneOf := func(domain string) string {
		t.Helper()
		return one(`SELECT z.id::text FROM dns_zones z JOIN domains d ON d.id = z.domain_id WHERE d.name = $1 AND z.deleted_at IS NULL`, domain)
	}
	records := func(zone string) string {
		t.Helper()
		return one(`SELECT coalesce(string_agg(name || ' ' || type || ' ' || content, ', ' ORDER BY name, type, content), '') FROM dns_records WHERE zone_id = $1`, zone)
	}

	hash, _ := auth.HashPassword("dns-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	web1, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)
	dns1, _, err := db.AddNode(ctx, "dns1.example.net", "dns1.example.net:7443", []string{"dns"}, adminID, 0)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, web1)
	must(err)
	full := one(`SELECT id::text FROM feature_sets WHERE name = 'default'`)
	lite := one(`INSERT INTO feature_sets (name, features) VALUES ('lite', ARRAY['domains','php','account']) RETURNING id::text`)
	basic, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Basic", FeatureSetID: full, MaxDomains: 3})
	must(err)
	litePlan, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Lite", FeatureSetID: lite, MaxDomains: 1})
	must(err)
	pkg, err := db.CreateResellerPackage(ctx, paneldb.ResellerPackageInput{Name: "R", PlanIDs: []string{basic}})
	must(err)
	hostco, err := db.CreateReseller(ctx, "hostco", "ops@hostco.example", hash, pkg)
	must(err)
	newAccount := func(name, plan, reseller string) string {
		id, _, err := db.CreateAccount(ctx, paneldb.AccountInput{Username: name, Email: name + "@example.net",
			PasswordHash: hash, PlanID: plan, NodeID: web1, ResellerID: reseller})
		must(err)
		return id
	}
	alice, bob, dave := newAccount("alice", basic, ""), newAccount("bob", basic, ""), newAccount("dave", basic, hostco)
	newAccount("carol", litePlan, "")
	site := func(account, domain string) string {
		id, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: account, Name: domain, Aliases: []string{"www." + domain}})
		must(err)
		return id
	}
	aliceSite, bobSite, daveSite := site(alice, "alice.example"), site(bob, "bob.example"), site(dave, "dave.example")
	aliceShop := site(alice, "shop.example")

	signIn := func(user string) (*client, string) {
		t.Helper()
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"dns-test-pass-0123"}}, nil); code != 200 {
			t.Fatalf("%s sign-in → %d", user, code)
		}
		security := map[string]string{"admin": "/security", "hostco": "/r/security"}[user]
		if security == "" {
			security = "/my/security"
		}
		_, body := c.get(security)
		return c, first(t, reCSRF, body)
	}
	admin, csrf := signIn("admin")

	// ── node addresses: validated, then used for the default A records
	code, body := admin.post("/nodes/addresses", url.Values{"csrf_token": {csrf}, "node": {web1}, "ipv4": {"2001:db8::1"}}, nil)
	expect("IPv6 as IPv4", code, body, 422, "Public IPv4 must be")
	code, body = admin.post("/nodes/addresses", url.Values{"csrf_token": {csrf}, "node": {web1}, "ipv4": {"192.0.2.10"}, "ipv6": {"2001:DB8::10"}}, nil)
	expect("node addresses", code, body, 200, "Addresses saved")
	if !strings.Contains(body, "192.0.2.10") || !strings.Contains(body, "2001:db8::10") {
		t.Fatal("the node list should show the addresses")
	}

	// ── creating a zone needs a ready dns node
	code, body = admin.post("/dns", url.Values{"csrf_token": {csrf}, "domain": {aliceSite}}, nil)
	expect("no dns node", code, body, 422, "No DNS server is ready")
	_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, dns1)
	must(err)
	code, body = admin.post("/dns", url.Values{"csrf_token": {csrf}, "domain": {aliceSite}}, nil)
	expect("create zone", code, body, 200, "Zone alice.example added")
	if !strings.Contains(body, "ns1.host.test, ns2.host.test") {
		t.Fatal("the zone page should name the name servers")
	}
	az := zoneOf("alice.example")
	if got := records(az); got != "@ A 192.0.2.10, @ AAAA 2001:db8::10, @ NS ns1.host.test, @ NS ns2.host.test, www A 192.0.2.10, www AAAA 2001:db8::10" {
		t.Fatalf("default records: %s", got)
	}
	if n := one(`SELECT node_id::text FROM dns_zones WHERE id = $1`, az); n != dns1 {
		t.Fatal("the zone should live on the dns node")
	}
	if p := one(`SELECT payload::text FROM outbox WHERE resource_id = $1 AND generation = 1`, az); !strings.Contains(p, `"origin": "alice.example."`) ||
		strings.Count(p, `"type"`) != 6 {
		t.Fatalf("outbox payload: %s", p)
	}
	code, body = admin.post("/dns", url.Values{"csrf_token": {csrf}, "domain": {aliceSite}}, nil)
	expect("zone twice", code, body, 409, "already has a DNS zone")

	// ── the customer: own zones only, records checked
	aliceC, aliceCSRF := signIn("alice")
	code, body = aliceC.get("/my/dns")
	if code != 200 || !strings.Contains(body, "alice.example") || strings.Contains(body, "bob.example") || !strings.Contains(body, `href="/my/dns"`) {
		t.Fatalf("alice's DNS page → %d", code)
	}
	serial := one(`SELECT serial::text FROM dns_zones WHERE id = $1`, az)
	rec := func(c *client, base, token, zone string, kv ...string) (int, string) {
		form := url.Values{"csrf_token": {token}}
		for i := 0; i < len(kv); i += 2 {
			form.Set(kv[i], kv[i+1])
		}
		return c.post(base+"/dns/"+zone+"/records", form, nil)
	}
	code, body = rec(aliceC, "/my", aliceCSRF, az, "name", "@", "type", "MX", "priority", "10", "content", "mail")
	expect("MX record", code, body, 200, "@ MX added")
	if !strings.Contains(records(az), "@ MX mail.alice.example") || one(`SELECT serial::text FROM dns_zones WHERE id = $1`, az) <= serial {
		t.Fatal("the MX record wasn't stored, or the serial didn't move")
	}
	for what, kv := range map[string][]string{
		"bad address":      {"name", "x", "type", "A", "content", "300.1.1.1"},
		"injected newline": {"name", "x", "type", "TXT", "content", "a\n@ IN NS evil.example."},
		"CNAME clash":      {"name", "www", "type", "CNAME", "content", "alice.example"},
		"bad TTL":          {"name", "x", "type", "A", "ttl", "soon", "content", "192.0.2.1"},
		"unknown type":     {"name", "x", "type", "HINFO", "content", "x"},
	} {
		if code, _ := rec(aliceC, "/my", aliceCSRF, az, kv...); code != 422 {
			t.Fatalf("%s → %d, want 422", what, code)
		}
	}
	if !strings.Contains(records(az), "www A") || strings.Contains(records(az), "evil") {
		t.Fatal("a refused record was stored")
	}

	// the zone keeps a name server
	ns := func(content string) string {
		return one(`SELECT id::text FROM dns_records WHERE zone_id = $1 AND type = 'NS' AND content = $2`, az, content)
	}
	del := func(c *client, base, token, zone, record string) (int, string) {
		return c.post(base+"/dns/"+zone+"/records/"+record+"/delete", url.Values{"csrf_token": {token}}, nil)
	}
	code, body = del(aliceC, "/my", aliceCSRF, az, ns("ns2.host.test"))
	expect("remove one NS", code, body, 200, "removed")
	code, body = del(aliceC, "/my", aliceCSRF, az, ns("ns1.host.test"))
	expect("remove the last NS", code, body, 422, "at least one NS record")

	// ── other accounts' zones are invisible
	bz := ""
	code, body = admin.post("/dns", url.Values{"csrf_token": {csrf}, "domain": {bobSite}}, nil)
	expect("bob's zone", code, body, 200, "Zone bob.example added")
	bz = zoneOf("bob.example")
	bobNS := one(`SELECT id::text FROM dns_records WHERE zone_id = $1 AND type = 'NS' LIMIT 1`, bz)
	if _, body := aliceC.get("/my/dns"); strings.Contains(body, "bob.example") {
		t.Fatal("alice's zone list shows bob's zone")
	}
	if code, _ := aliceC.get("/my/dns/" + bz); code != 404 {
		t.Fatalf("alice opens bob's zone → %d", code)
	}
	code, _ = rec(aliceC, "/my", aliceCSRF, bz, "name", "x", "type", "A", "content", "192.0.2.66")
	code2, _ := del(aliceC, "/my", aliceCSRF, bz, bobNS)
	code3, _ := aliceC.post("/my/dns/"+bz+"/delete", url.Values{"csrf_token": {aliceCSRF}}, nil)
	code4, _ := del(aliceC, "/my", aliceCSRF, az, bobNS) // her zone, his record
	if code != 404 || code2 != 404 || code3 != 404 || code4 != 404 {
		t.Fatalf("alice changes bob's zone → %d %d %d %d", code, code2, code3, code4)
	}
	code, body = aliceC.post("/my/dns", url.Values{"csrf_token": {aliceCSRF}, "domain": {bobSite}}, nil)
	expect("alice adds a zone for bob's site", code, body, 422, "Choose one of the sites")
	if got := records(bz); strings.Contains(got, "192.0.2.66") || !strings.Contains(got, "@ NS") {
		t.Fatalf("bob's zone changed: %s", got)
	}

	// ── the plan decides; suspension blocks changes
	carolC, _ := signIn("carol")
	if code, _ := carolC.get("/my/dns"); code != 403 {
		t.Fatalf("a plan without dns → %d", code)
	}
	must(db.SuspendAccount(ctx, paneldb.AllAccounts, alice, "Unpaid"))
	if code, _ := rec(aliceC, "/my", aliceCSRF, az, "name", "y", "type", "A", "content", "192.0.2.7"); code != 403 {
		t.Fatalf("suspended customer adds a record → %d", code)
	}
	must(db.UnsuspendAccount(ctx, paneldb.AllAccounts, alice))

	// ── resellers: their accounts' zones; frozen when the provider suspended the account
	hostcoC, hostcoCSRF := signIn("hostco")
	code, body = hostcoC.post("/r/dns", url.Values{"csrf_token": {hostcoCSRF}, "domain": {daveSite}}, nil)
	expect("reseller adds a zone", code, body, 200, "Zone dave.example added")
	dz := zoneOf("dave.example")
	if code, _ := hostcoC.get("/r/dns/" + az); code != 404 {
		t.Fatalf("reseller opens a provider customer's zone → %d", code)
	}
	must(db.SuspendAccount(ctx, paneldb.AllAccounts, dave, "Abuse"))
	code, body = rec(hostcoC, "/r", hostcoCSRF, dz, "name", "x", "type", "A", "content", "192.0.2.8")
	expect("reseller changes a frozen account's zone", code, body, 409, "only they can change it")
	if _, err := db.DeleteDNSZone(ctx, paneldb.OnlyReseller(hostco), dz); !errors.Is(err, paneldb.ErrProviderSuspended) {
		t.Fatalf("reseller deletes a frozen zone: %v", err)
	}

	// ── zones follow their site and account
	if _, err := db.DeleteSite(ctx, paneldb.AllAccounts, aliceSite); err != nil {
		t.Fatal(err)
	}
	if one(`SELECT (deleted_at IS NOT NULL)::text FROM dns_zones WHERE id = $1`, az) != "true" ||
		!strings.Contains(one(`SELECT payload::text FROM outbox WHERE resource_id = $1 ORDER BY generation DESC LIMIT 1`, az), `"deleted": true`) {
		t.Fatal("deleting the site should remove its zone")
	}
	if _, err := db.TerminateAccount(ctx, paneldb.AllAccounts, bob); err != nil {
		t.Fatal(err)
	}
	if one(`SELECT (deleted_at IS NOT NULL)::text FROM dns_zones WHERE id = $1`, bz) != "true" {
		t.Fatal("terminating the account should remove its zone")
	}

	// ── removing a zone, then adding it again
	code, body = aliceC.post("/my/dns", url.Values{"csrf_token": {aliceCSRF}, "domain": {aliceShop}}, nil)
	expect("alice adds a zone", code, body, 200, "Zone shop.example added")
	sz := zoneOf("shop.example")
	code, body = aliceC.post("/my/dns/"+sz+"/delete", url.Values{"csrf_token": {aliceCSRF}}, nil)
	expect("alice removes it", code, body, 200, "Zone shop.example removed")
	code, body = aliceC.post("/my/dns", url.Values{"csrf_token": {aliceCSRF}, "domain": {aliceShop}}, nil)
	expect("and adds it again", code, body, 200, "Zone shop.example added")
	var audits int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'dns_%'`).Scan(&audits))
	if audits != 8 { // zones: 5 created, 1 removed; records: 1 added, 1 removed (refusals aren't logged)
		t.Fatalf("audit entries: %d", audits)
	}

	// the store refuses what the form would
	if _, err := db.AddDNSRecord(ctx, paneldb.AllAccounts, zoneOf("shop.example"), dnszone.Record{Name: "@", Type: "CNAME", Content: "x.example"}); !errors.As(err, new(dnszone.Error)) {
		t.Fatalf("CNAME at the apex: %v", err)
	}
}
