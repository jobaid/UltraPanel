//go:build integration

package web

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/dnszone"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

func TestIntegrationMail(t *testing.T) {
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
	records := func(domain string) string {
		t.Helper()
		return one(`SELECT coalesce(string_agg(r.name || ' ' || r.type || ' ' || r.content, ', ' ORDER BY r.name, r.type, r.content), '')
			FROM dns_records r JOIN dns_zones z ON z.id = r.zone_id JOIN domains d ON d.id = z.domain_id
			WHERE d.name = $1 AND z.deleted_at IS NULL AND r.type <> 'NS' AND r.type NOT LIKE 'A%'`, domain)
	}
	mailOf := func(domain string) string {
		t.Helper()
		return one(`SELECT m.id::text FROM mail_domains m JOIN domains d ON d.id = m.domain_id WHERE d.name = $1 AND m.deleted_at IS NULL`, domain)
	}
	lastPayload := func(id string) string {
		t.Helper()
		return one(`SELECT payload::text FROM outbox WHERE resource_id = $1 ORDER BY generation DESC LIMIT 1`, id)
	}
	// relaySecret opens the sealed relay password queued with the account's latest tenant
	// change ("" when none was queued).
	secrets, _ := secretbox.New(testKEK)
	relaySecret := func(account string) string {
		t.Helper()
		var sealed []byte
		var gen int64
		must(db.Pool.QueryRow(ctx, `SELECT secret_enc, generation FROM outbox WHERE resource_id = $1 ORDER BY generation DESC LIMIT 1`, account).Scan(&sealed, &gen))
		if sealed == nil {
			return ""
		}
		pw, err := secrets.Open(sealed, paneldb.SecretAAD(paneldb.KindTenant, account, gen))
		must(err)
		return string(pw)
	}

	hash, _ := auth.HashPassword("mail-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	node := func(name string, roles ...string) string {
		id, _, err := db.AddNode(ctx, name, name+":7443", roles, adminID, 0)
		must(err)
		return id
	}
	ready := func(id string) {
		_, err := db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, id)
		must(err)
	}
	web1, dns1, mail1 := node("web1.example.net", "web", "db"), node("dns1.example.net", "dns"), node("mail1.example.net", "mail")
	ready(web1)
	ready(dns1)
	full := one(`SELECT id::text FROM feature_sets WHERE name = 'default'`)
	lite := one(`INSERT INTO feature_sets (name, features) VALUES ('lite', ARRAY['domains','php','account']) RETURNING id::text`)
	basic, err := db.CreatePlan(ctx, paneldb.PlanInput{Name: "Basic", FeatureSetID: full, MaxDomains: 5, MaxMailboxes: 3, MailboxQuotaMB: 1024, MaxHourlyEmail: 50})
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
		id, err := db.CreateSite(ctx, paneldb.AllAccounts, paneldb.SiteInput{AccountID: account, Name: domain})
		must(err)
		return id
	}
	aliceSite, aliceShop, bobSite, daveSite := site(alice, "alice.example"), site(alice, "shop.example"), site(bob, "bob.example"), site(dave, "dave.example")
	ns := []string{"ns1.host.test"}
	_, _, err = db.CreateDNSZone(ctx, paneldb.AllAccounts, aliceSite, ns)
	must(err)
	bobZone, _, err := db.CreateDNSZone(ctx, paneldb.AllAccounts, bobSite, ns)
	must(err)
	_, err = db.AddDNSRecord(ctx, paneldb.AllAccounts, bobZone, dnszone.Record{Name: "@", Type: "TXT", Content: "v=spf1 a -all"})
	must(err)

	signIn := func(user string) (*client, string) {
		t.Helper()
		c := newClient(t, srv.URL)
		if code, _ := c.post("/login", url.Values{"username": {user}, "password": {"mail-test-pass-0123"}}, nil); code != 200 {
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

	// ── the plan form sets the mailbox size
	plan := url.Values{"csrf_token": {csrf}, "name": {"Mailer"}, "feature_set": {full}, "disk_gb": {"1"}, "inodes": {"0"}, "cpu": {"0"},
		"memory_gb": {"0"}, "max_domains": {"0"}, "max_databases": {"0"}, "max_mailboxes": {"10"}, "max_db_connections": {"0"}, "mailbox_quota_mb": {"-1"}, "max_hourly_email": {"300"}}
	code, body := admin.post("/plans", plan, nil)
	expect("negative mailbox size", code, body, 422, "Limits must be numbers")
	plan.Set("mailbox_quota_mb", "512")
	code, body = admin.post("/plans", plan, nil)
	expect("plan with mailbox size", code, body, 200, "Plan Mailer created")
	if one(`SELECT mailbox_quota_mb::text || ' ' || max_hourly_email FROM plans WHERE name = 'Mailer'`) != "512 300" {
		t.Fatal("the mailbox size and hourly mail weren't saved")
	}
	mailer := one(`SELECT id::text FROM plans WHERE name = 'Mailer'`)

	// ── a mail domain needs a ready mail node
	code, body = admin.post("/mail", url.Values{"csrf_token": {csrf}, "domain": {aliceSite}}, nil)
	expect("no mail node", code, body, 422, "No mail server is ready")
	ready(mail1)
	code, body = admin.post("/mail", url.Values{"csrf_token": {csrf}, "domain": {aliceSite}}, nil)
	expect("turn on mail", code, body, 200, "Mail turned on for alice.example")
	am := mailOf("alice.example")
	if p := lastPayload(am); !strings.Contains(p, `"domain": "alice.example"`) || !strings.Contains(p, `"dkim_selector": "op1"`) ||
		!strings.Contains(p, `"max_hourly_email": 50`) || strings.Contains(p, "suspended") ||
		one(`SELECT node_id::text FROM outbox WHERE resource_id = $1`, am) != mail1 {
		t.Fatalf("mail domain payload: %s", p)
	}
	if got := records("alice.example"); got != "@ MX mail1.example.net, @ TXT v=spf1 mx ~all, _dmarc TXT v=DMARC1; p=quarantine; adkim=r; aspf=r" {
		t.Fatalf("zone records: %s", got)
	}
	// ── websites' mail: the account's first mail domain makes its relay login. The web node
	// gets the password once (sealed); the mail node and the panel keep only its hash.
	relayUser := "t" + one(`SELECT unix_uid::text FROM accounts WHERE id = $1`, alice) + "@relay.invalid"
	relayPW, relayHash := relaySecret(alice), one(`SELECT mail_relay_hash FROM accounts WHERE id = $1`, alice)
	if ok, _ := auth.VerifyPassword(relayPW, strings.TrimPrefix(relayHash, "{ARGON2ID}")); !ok || len(relayPW) < 24 {
		t.Fatal("the relay hash should match the sealed password")
	}
	if p := lastPayload(alice); !strings.Contains(p, `"mail_relay_host": "mail1.example.net"`) || !strings.Contains(p, `"mail_relay_user": "`+relayUser+`"`) ||
		strings.Contains(p, relayPW) || one(`SELECT node_id::text FROM outbox WHERE resource_id = $1 ORDER BY generation DESC LIMIT 1`, alice) != web1 {
		t.Fatalf("tenant payload: %s", p)
	}
	if p := lastPayload(am); !strings.Contains(p, `"relay_user": "`+relayUser+`"`) || !strings.Contains(p, relayHash) {
		t.Fatalf("mail domain relay: %s", p)
	}
	tenantGen := one(`SELECT desired_generation::text FROM accounts WHERE id = $1`, alice)
	code, body = admin.post("/mail", url.Values{"csrf_token": {csrf}, "domain": {aliceSite}}, nil)
	expect("mail twice", code, body, 409, "already has mail")

	// ── the node reports the DKIM key; the zone gets it, a new key replaces it, a bad one is ignored
	key := func() string {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return base64.StdEncoding.EncodeToString(der)
	}
	k1, k2 := key(), key()
	must(db.SetDKIMKey(ctx, am, k1))
	if got := records("alice.example"); !strings.Contains(got, "op1._domainkey TXT v=DKIM1; k=rsa; p="+k1) {
		t.Fatalf("DKIM record: %s", got)
	}
	must(db.SetDKIMKey(ctx, am, k2))
	if got := records("alice.example"); strings.Contains(got, k1) || strings.Count(got, "_domainkey") != 1 || !strings.Contains(got, k2) {
		t.Fatalf("DKIM replacement: %s", got)
	}
	if db.SetDKIMKey(ctx, am, "bm90IGEga2V5") == nil || !strings.Contains(records("alice.example"), k2) {
		t.Fatal("a bad key should be refused and leave the record")
	}

	// ── alice's second domain stays on her mail node, though an empty one is ready; without a
	// zone the page lists the records
	mail2 := node("mail2.example.net", "mail")
	ready(mail2)
	aliceC, aliceCSRF := signIn("alice")
	code, body = aliceC.post("/my/mail", url.Values{"csrf_token": {aliceCSRF}, "domain": {aliceShop}}, nil)
	expect("shop mail", code, body, 200, "Add these records at the domain's DNS provider")
	if !strings.Contains(body, "mail1.example.net") {
		t.Fatal("shop.example should be on alice's mail node")
	}
	sm := mailOf("shop.example")
	if one(`SELECT desired_generation::text FROM accounts WHERE id = $1`, alice) != tenantGen ||
		one(`SELECT mail_relay_hash FROM accounts WHERE id = $1`, alice) != relayHash || !strings.Contains(lastPayload(sm), relayHash) {
		t.Fatal("a second mail domain keeps the account's relay login")
	}

	// ── a new account goes to the least used mail node; a zone that already has SPF keeps it
	// (two SPF records break SPF)
	bobC, bobCSRF := signIn("bob")
	code, body = bobC.post("/my/mail", url.Values{"csrf_token": {bobCSRF}, "domain": {aliceShop}}, nil)
	expect("bob on alice's site", code, body, 422, "Choose one of the sites")
	code, body = bobC.post("/my/mail", url.Values{"csrf_token": {bobCSRF}, "domain": {bobSite}}, nil)
	expect("bob's mail", code, body, 200, "Mail turned on for bob.example")
	if got := records("bob.example"); got != "@ MX mail2.example.net, @ TXT v=spf1 a -all, _dmarc TXT v=DMARC1; p=quarantine; adkim=r; aspf=r" {
		t.Fatalf("bob's zone: %s", got)
	}
	bm := mailOf("bob.example")
	_, body = aliceC.get("/my/mail")
	if !strings.Contains(body, "alice.example") || strings.Contains(body, "bob.example") {
		t.Fatal("alice's mail list should show hers only")
	}
	// A zone made later gets the mail records.
	_, _, err = db.CreateDNSZone(ctx, paneldb.AllAccounts, aliceShop, ns)
	must(err)
	if got := records("shop.example"); !strings.Contains(got, "@ MX mail1.example.net") || !strings.Contains(got, "_dmarc TXT") {
		t.Fatalf("shop zone: %s", got)
	}

	// ── mailboxes
	box := func(c *client, base, token, md string, kv ...string) (int, string) {
		v := url.Values{"csrf_token": {token}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return c.post(base+"/mail/"+md+"/mailboxes", v, nil)
	}
	code, body = box(aliceC, "/my", aliceCSRF, am, "local", "Info")
	expect("mailbox", code, body, 200, "Mailbox info@alice.example added")
	password := first(t, reSecret, body)
	stored := one(`SELECT password_hash FROM mailboxes WHERE local_part = 'info'`)
	if ok, _ := auth.VerifyPassword(password, strings.TrimPrefix(stored, "{ARGON2ID}")); !ok || !strings.Contains(stored, "p=1$") {
		t.Fatal("the shown password should match the stored {ARGON2ID} hash")
	}
	info := one(`SELECT id::text FROM mailboxes WHERE local_part = 'info'`)
	if p := lastPayload(info); !strings.Contains(p, `"address": "info@alice.example"`) || !strings.Contains(p, `"quota_bytes": 1073741824`) ||
		!strings.Contains(p, stored[:30]) || strings.Contains(p, password) {
		t.Fatalf("mailbox payload: %s", p)
	}
	code, body = box(aliceC, "/my", aliceCSRF, am, "local", "big", "quota", "2048")
	expect("too big", code, body, 422, "at most 1024 MB")
	code, body = box(aliceC, "/my", aliceCSRF, am, "local", "a b")
	expect("bad name", code, body, 422, "lowercase letters")
	code, body = box(aliceC, "/my", aliceCSRF, am, "local", "info")
	expect("duplicate", code, body, 409, "already exists")

	// ── aliases, and their clashes with mailboxes
	alias := func(local, dests string) (int, string) {
		return aliceC.post("/my/mail/"+am+"/aliases", url.Values{"csrf_token": {aliceCSRF}, "source": {local}, "destinations": {dests}}, nil)
	}
	code, body = alias("info", "x@other.org")
	expect("alias on a mailbox", code, body, 422, "A mailbox already has that address")
	code, body = alias("sales", "x@other.org, info@alice.example\nX@OTHER.org")
	expect("alias", code, body, 200, "sales@alice.example now forwards to x@other.org, info@alice.example")
	code, body = alias("*", "info@alice.example")
	expect("catch-all", code, body, 200, "*@alice.example now forwards")
	code, body = alias("x", "not an address")
	expect("bad destination", code, body, 422, "is not an address")
	code, body = box(aliceC, "/my", aliceCSRF, am, "local", "sales")
	expect("mailbox on an alias", code, body, 422, "An alias already uses that address")
	sales := one(`SELECT id::text FROM mail_aliases WHERE source_local_part = 'sales'`)
	if p := lastPayload(sales); !strings.Contains(p, `"source": "sales@alice.example"`) || !strings.Contains(p, `"destinations": ["x@other.org", "info@alice.example"]`) {
		t.Fatalf("alias payload: %s", p)
	}

	// ── the plan's mailbox count covers the account's domains together
	code, body = box(aliceC, "/my", aliceCSRF, am, "local", "billing")
	expect("second mailbox", code, body, 200, "billing@alice.example added")
	code, body = box(aliceC, "/my", aliceCSRF, sm, "local", "orders")
	expect("third mailbox", code, body, 200, "orders@shop.example added")
	code, body = box(aliceC, "/my", aliceCSRF, sm, "local", "fourth")
	expect("over the plan", code, body, 422, "no more mailboxes")

	// ── other accounts can't see or touch alice's mail
	if code, _ := bobC.get("/my/mail/" + am); code != 404 {
		t.Fatalf("bob opening alice's mail domain → %d", code)
	}
	if code, _ := box(bobC, "/my", bobCSRF, am, "local", "x"); code != 404 {
		t.Fatalf("bob adding to alice's domain → %d", code)
	}
	if code, _ := bobC.post("/my/mail/"+bm+"/mailboxes/"+info+"/delete", url.Values{"csrf_token": {bobCSRF}}, nil); code != 404 {
		t.Fatalf("bob removing alice's mailbox through his own domain → %d", code)
	}
	if code, _ := bobC.post("/my/mail/"+bm+"/mailboxes/"+info+"/password", url.Values{"csrf_token": {bobCSRF}}, nil); code != 404 {
		t.Fatalf("bob resetting alice's mailbox → %d", code)
	}
	if code, _ := bobC.post("/my/mail/"+am+"/delete", url.Values{"csrf_token": {bobCSRF}}, nil); code != 404 {
		t.Fatalf("bob turning off alice's mail → %d", code)
	}
	carolC, _ := signIn("carol")
	if code, _ := carolC.get("/my/mail"); code != 403 {
		t.Fatalf("a plan without mail → %d", code)
	}

	// ── webmail: the mail node makes a one-time token and the browser takes it there
	var asked []string
	tok := strings.Repeat("T", 43)
	testWebmail = func(_ context.Context, nodeID, address string) (string, error) {
		asked = append(asked, nodeID+" "+address)
		return tok, nil
	}
	t.Cleanup(func() { testWebmail = nil })
	webmail := func(c *client, base, csrf, md, mid string) (int, string) {
		t.Helper()
		saved := c.c.CheckRedirect
		c.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		defer func() { c.c.CheckRedirect = saved }()
		req, _ := http.NewRequest("POST", c.base+base+"/mail/"+md+"/mailboxes/"+mid+"/webmail", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.c.Do(req)
		must(err)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if loc := resp.Header.Get("Location"); loc != "" {
			return resp.StatusCode, loc
		}
		return resp.StatusCode, html.UnescapeString(string(b))
	}
	if code, loc := webmail(aliceC, "/my", aliceCSRF, am, info); code != 303 || loc != "https://mail1.example.net/?_task=login&ultrapanel_sso="+tok ||
		len(asked) != 1 || asked[0] != mail1+" info@alice.example" {
		t.Fatalf("webmail → %d %s %v", code, loc, asked)
	}
	if code, _ := webmail(bobC, "/my", bobCSRF, bm, info); code != 404 || len(asked) != 1 {
		t.Fatalf("bob opening alice's mailbox through his domain → %d", code)
	}
	if code, _ := webmail(bobC, "/my", bobCSRF, am, info); code != 404 || len(asked) != 1 {
		t.Fatalf("bob opening alice's mailbox → %d", code)
	}
	tok = "../../evil"
	if code, body := webmail(aliceC, "/my", aliceCSRF, am, info); code != 502 || !strings.Contains(body, "malformed token") {
		t.Fatalf("malformed token → %d", code)
	}
	testWebmail = func(context.Context, string, string) (string, error) {
		return "", errors.New("the mailbox isn't on this mail server yet")
	}
	if code, body := webmail(aliceC, "/my", aliceCSRF, am, info); code != 502 || !strings.Contains(body, "isn't on this mail server yet") {
		t.Fatalf("node error → %d", code)
	}
	tok = strings.Repeat("T", 43)
	testWebmail = func(context.Context, string, string) (string, error) { return tok, nil }

	// ── new password, remove a mailbox
	code, body = aliceC.post("/my/mail/"+am+"/mailboxes/"+info+"/password", url.Values{"csrf_token": {aliceCSRF}}, nil)
	expect("new password", code, body, 200, "New password for info@alice.example")
	if p2 := first(t, reSecret, body); p2 == password || one(`SELECT password_hash FROM mailboxes WHERE id = $1`, info) == stored ||
		one(`SELECT max(generation)::text FROM outbox WHERE resource_id = $1`, info) != "2" {
		t.Fatal("the new password wasn't stored and queued")
	}
	code, body = aliceC.post("/my/mail/"+am+"/mailboxes/"+info+"/delete", url.Values{"csrf_token": {aliceCSRF}}, nil)
	expect("remove mailbox", code, body, 200, "Mailbox info@alice.example removed")
	if !strings.Contains(lastPayload(info), `"deleted": true`) {
		t.Fatal("the mailbox removal wasn't queued")
	}

	// ── suspended customers can't change mail; a reseller manages its own and is frozen by the provider
	must(db.SuspendAccount(ctx, paneldb.AllAccounts, alice, "Unpaid"))
	if code, _ := box(aliceC, "/my", aliceCSRF, am, "local", "late"); code != 403 {
		t.Fatalf("suspended customer → %d", code)
	}
	billing := one(`SELECT id::text FROM mailboxes WHERE local_part = 'billing' AND deleted_at IS NULL`)
	if code, _ := webmail(aliceC, "/my", aliceCSRF, am, billing); code != 403 {
		t.Fatalf("suspended customer's webmail → %d", code)
	}
	if code, body := webmail(admin, "", csrf, am, billing); code != 409 || !strings.Contains(body, "can't sign in") {
		t.Fatalf("webmail for a suspended account, even for the admin → %d", code)
	}
	// Every mail domain of the account goes to its node suspended, and back.
	if !strings.Contains(lastPayload(am), `"suspended": true`) || !strings.Contains(lastPayload(sm), `"suspended": true`) {
		t.Fatal("suspending the account should suspend its mail domains on the node")
	}
	if relaySecret(alice) != "" || !strings.Contains(lastPayload(alice), `"mail_relay_host": "mail1.example.net"`) {
		t.Fatal("re-sending the tenant keeps the relay without sending the password again")
	}
	must(db.UnsuspendAccount(ctx, paneldb.AllAccounts, alice))
	if strings.Contains(lastPayload(am), "suspended") {
		t.Fatal("unsuspending the account should lift it on the node")
	}
	// The plan's hourly cap follows a plan change.
	_, _, err = db.ChangeAccountPlan(ctx, paneldb.AllAccounts, alice, mailer)
	must(err)
	if !strings.Contains(lastPayload(am), `"max_hourly_email": 300`) {
		t.Fatalf("plan change: %s", lastPayload(am))
	}
	_, _, err = db.ChangeAccountPlan(ctx, paneldb.AllAccounts, alice, basic)
	must(err)
	hostcoC, hostcoCSRF := signIn("hostco")
	code, body = hostcoC.post("/r/mail", url.Values{"csrf_token": {hostcoCSRF}, "domain": {daveSite}}, nil)
	expect("reseller mail", code, body, 200, "Mail turned on for dave.example")
	dm := mailOf("dave.example")
	if code, _ := hostcoC.get("/r/mail/" + am); code != 404 {
		t.Fatalf("reseller opening alice's mail → %d", code)
	}
	if _, body := hostcoC.get("/r/mail"); strings.Contains(body, "alice.example") || !strings.Contains(body, "dave.example") {
		t.Fatal("the reseller's list should show its accounts only")
	}
	must(db.SuspendAccount(ctx, paneldb.AllAccounts, dave, "Abuse"))
	code, body = box(hostcoC, "/r", hostcoCSRF, dm, "local", "x")
	expect("frozen", code, body, 409, providerSuspended)

	// ── turning mail off removes mailboxes, aliases and exactly the records it added
	code, body = admin.post("/mail/"+bm+"/delete", url.Values{"csrf_token": {csrf}}, nil)
	expect("turn off bob's mail", code, body, 200, "Mail turned off for bob.example")
	if got := records("bob.example"); got != "@ TXT v=spf1 a -all" {
		t.Fatalf("bob's zone after: %s", got)
	}
	code, body = aliceC.post("/my/mail/"+am+"/delete", url.Values{"csrf_token": {aliceCSRF}}, nil)
	expect("turn off alice's mail", code, body, 200, "Mail turned off for alice.example")
	if got := records("alice.example"); got != "" {
		t.Fatalf("alice's zone after: %s", got)
	}
	if n := one(`SELECT count(*)::text FROM mail_aliases WHERE mail_domain_id = $1 AND deleted_at IS NULL`, am); n != "0" ||
		!strings.Contains(lastPayload(sales), `"deleted": true`) || !strings.Contains(lastPayload(am), `"deleted": true`) {
		t.Fatal("aliases and the domain should be removed and queued")
	}
	if one(`SELECT coalesce(mail_relay_hash, 'none') FROM accounts WHERE id = $1`, alice) == "none" {
		t.Fatal("shop.example still has mail: the relay stays")
	}
	code, body = aliceC.post("/my/mail", url.Values{"csrf_token": {aliceCSRF}, "domain": {aliceSite}}, nil)
	expect("mail again", code, body, 200, "Mail turned on for alice.example")

	// ── mail goes with its site and its account
	if _, err := db.DeleteSite(ctx, paneldb.AllAccounts, aliceShop); err != nil {
		t.Fatal(err)
	}
	if one(`SELECT (deleted_at IS NOT NULL)::text FROM mail_domains WHERE id = $1`, sm) != "true" ||
		one(`SELECT count(*)::text FROM mailboxes WHERE mail_domain_id = $1 AND deleted_at IS NULL`, sm) != "0" {
		t.Fatal("removing the site should remove its mail")
	}
	// alice.example still has mail; bob has none left, so his relay is gone from both sides.
	if one(`SELECT coalesce(mail_relay_hash, 'none') FROM accounts WHERE id = $1`, bob) != "none" || strings.Contains(lastPayload(bob), "mail_relay") ||
		!strings.Contains(lastPayload(alice), "mail_relay_host") {
		t.Fatal("the last mail domain off should turn the relay off")
	}
	must(db.UnsuspendAccount(ctx, paneldb.AllAccounts, dave))
	if _, err := db.TerminateAccount(ctx, paneldb.AllAccounts, dave); err != nil {
		t.Fatal(err)
	}
	if one(`SELECT (deleted_at IS NOT NULL)::text FROM mail_domains WHERE id = $1`, dm) != "true" {
		t.Fatal("terminating the account should remove its mail")
	}

	var audits int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'mail%'`).Scan(&audits))
	// domains: 5 on, 2 off; mailboxes: 3 added, 1 password, 1 removed, 1 webmail; aliases: 2 added
	// (refusals aren't logged)
	if audits != 15 {
		t.Fatalf("audit entries: %d", audits)
	}
}
