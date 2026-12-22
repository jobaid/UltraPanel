//go:build integration

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/billingsig"
)

// billClient signs provisioning requests like the FOSSBilling adapter does.
type billClient struct {
	t        *testing.T
	base, id string
	key      string
	at       func() time.Time // signing clock; time.Now by default
}

func (b billClient) raw(method, path string, body []byte, hdr map[string]string) (int, map[string]any, string) {
	b.t.Helper()
	uri := "/api/v1/provisioning" + path
	req, _ := http.NewRequest(method, b.base+uri, bytes.NewReader(body))
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	now := time.Now()
	if b.at != nil {
		now = b.at()
	}
	sig := billingsig.Sign([]byte(b.key), now, billingsig.NewNonce(), method, uri, body)
	req.Header.Set(billingsig.HeaderIntegration, b.id)
	req.Header.Set(billingsig.HeaderSignature, sig)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, out, sig
}

func (b billClient) want(code int, method, path string, body any) map[string]any {
	b.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	got, out, _ := b.raw(method, path, raw, nil)
	if got != code {
		b.t.Fatalf("%s %s → %d %v, want %d", method, path, got, out, code)
	}
	return out
}

var reBillingKey = regexp.MustCompile(`(opbk_[A-Za-z0-9_-]{43})`)
var reLinkURL = regexp.MustCompile(`^https://panel\.test/login/link/([A-Za-z0-9_-]{43})$`)
var reIntegrationID = regexp.MustCompile(`Username \(integration id\): ([0-9a-f-]{36})`)

func TestIntegrationBilling(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("billing-admin-pass-0")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	for _, n := range []string{"web1.example.net", "web2.example.net"} {
		_, _, err := db.AddNode(ctx, n, n+":7443", []string{"web", "db"}, adminID, 0)
		must(err)
	}
	var defaultFS string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&defaultFS))
	for _, p := range []string{"Std", "Pro"} {
		_, err := db.Pool.Exec(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, cpu_millicores, memory_mb, max_domains, max_databases)
			VALUES ($1, $2, 10240, 1000, 1024, 3, 5)`, p, defaultFS)
		must(err)
	}

	admin := newClient(t, srv.URL)
	if code, _ := admin.post("/login", url.Values{"username": {"admin"}, "password": {"billing-admin-pass-0"}}, nil); code != 200 {
		t.Fatal("admin sign-in failed")
	}
	_, body := admin.get("/billing")
	csrf := first(t, reCSRF, body)
	if !strings.Contains(body, "Connect a billing system") {
		t.Fatal("no billing form")
	}

	// ── the Billing page
	for _, f := range []url.Values{
		{"name": {""}, "kind": {"fossbilling"}},
		{"name": {"x"}, "kind": {"whmcs"}},
		{"name": {"x"}, "kind": {"fossbilling"}, "allowed_ips": {"not-an-ip"}},
	} {
		f.Set("csrf_token", csrf)
		if code, _ := admin.post("/billing", f, nil); code != 422 {
			t.Fatalf("bad billing form %v → %d", f, code)
		}
	}
	code, body := admin.post("/billing", url.Values{"csrf_token": {csrf}, "name": {"FOSSBilling"}, "kind": {"fossbilling"}}, nil)
	if code != 200 {
		t.Fatalf("create integration → %d", code)
	}
	fb := billClient{t: t, base: srv.URL, id: first(t, reIntegrationID, body), key: first(t, reBillingKey, body)}
	if code, _ := admin.post("/billing", url.Values{"csrf_token": {csrf}, "name": {"FOSSBilling"}, "kind": {"fossbilling"}}, nil); code != 409 {
		t.Fatalf("duplicate name → %d", code)
	}
	var sealed []byte
	must(db.Pool.QueryRow(ctx, `SELECT hmac_key_enc FROM billing_integrations WHERE id = $1`, fb.id).Scan(&sealed))
	if bytes.Contains(sealed, []byte(fb.key[5:])) {
		t.Fatal("billing key stored in the clear")
	}
	_, body = admin.post("/billing", url.Values{"csrf_token": {csrf}, "name": {"Other"}, "kind": {"custom"}}, nil)
	other := billClient{t: t, base: srv.URL, id: first(t, reIntegrationID, body), key: first(t, reBillingKey, body)}

	// ── signatures
	if got := fb.want(200, "GET", "/ping", nil); got["integration"] != "FOSSBilling" {
		t.Fatalf("ping = %v", got)
	}
	billClient{t: t, base: srv.URL, id: fb.id, key: other.key}.want(401, "GET", "/ping", nil)
	billClient{t: t, base: srv.URL, id: "00000000-0000-0000-0000-000000000000", key: fb.key}.want(401, "GET", "/ping", nil)
	stale := fb
	stale.at = func() time.Time { return time.Now().Add(-6 * time.Minute) }
	if _, out, _ := stale.raw("GET", "/ping", nil, nil); !strings.Contains(out["error"].(string), "clock") {
		t.Fatalf("stale request: %v", out)
	}
	// A signature for one endpoint doesn't work on another.
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/provisioning/accounts/x", nil)
	req.Header.Set(billingsig.HeaderIntegration, fb.id)
	req.Header.Set(billingsig.HeaderSignature, billingsig.Sign([]byte(fb.key), time.Now(), billingsig.NewNonce(), "GET", "/api/v1/provisioning/ping", nil))
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("signature for another path → %d", resp.StatusCode)
	}
	// A replayed request is refused.
	_, _, sig := fb.raw("GET", "/ping", nil, nil)
	req, _ = http.NewRequest("GET", srv.URL+"/api/v1/provisioning/ping", nil)
	req.Header.Set(billingsig.HeaderIntegration, fb.id)
	req.Header.Set(billingsig.HeaderSignature, sig)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 409 {
		t.Fatalf("replay → %d, want 409", resp.StatusCode)
	}
	// Bearer tokens and cookies aren't billing credentials.
	req, _ = http.NewRequest("GET", srv.URL+"/api/v1/provisioning/ping", nil)
	for _, c := range admin.c.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("cookie on the billing API → %d", resp.StatusCode)
	}

	// ── create: validation, idempotency, node choice, first site
	fb.want(422, "POST", "/accounts", map[string]string{"external_id": "a b", "username": "shop1", "email": "s@example.net", "plan": "Std"})
	fb.want(422, "POST", "/accounts", map[string]string{"external_id": "o1", "username": "shop1", "email": "s@example.net", "plan": "Gold"})
	fb.want(422, "POST", "/accounts", map[string]string{"external_id": "o1", "username": "shop1", "email": "s@example.net", "plan": "Std", "password": "short"})
	fb.want(503, "POST", "/accounts", map[string]string{"external_id": "o1", "username": "shop1", "email": "s@example.net", "plan": "Std"})
	_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready'`)
	must(err)
	fb.want(422, "POST", "/accounts", map[string]string{"external_id": "o1", "username": "shop1", "email": "s@example.net", "plan": "Std", "node": "web9.example.net"})
	order := map[string]string{"external_id": "o1", "username": "shop1", "email": "s@example.net", "plan": "std",
		"password": "Billing-Pass-123", "domain": "Shop1.Example"}
	created := fb.want(201, "POST", "/accounts", order)
	acct := created["account"].(map[string]any)
	if created["created"] != true || acct["status"] != "provisioning" || acct["plan"] != "Std" || created["password"] != nil {
		t.Fatalf("created = %v", created)
	}
	if site := created["site"].(map[string]any); site["status"] != "created" || site["domain"] != "shop1.example" {
		t.Fatalf("site = %v", site)
	}
	again := fb.want(200, "POST", "/accounts", order)
	if again["created"] != false || again["account"].(map[string]any)["id"] != acct["id"] {
		t.Fatalf("retry = %v", again)
	}
	fb.want(409, "POST", "/accounts", map[string]string{"external_id": "o1", "username": "shop9", "email": "s@example.net", "plan": "Std"})
	var accounts, links int
	must(db.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM accounts), (SELECT count(*) FROM billing_services)`).Scan(&accounts, &links))
	if accounts != 1 || links != 1 {
		t.Fatalf("%d accounts, %d links after a retry", accounts, links)
	}
	// The second account goes to the emptier node; a generated password is returned.
	second := fb.want(201, "POST", "/accounts", map[string]string{"external_id": "o2", "username": "shop2", "email": "t@example.net", "plan": "Pro"})
	if second["account"].(map[string]any)["node"] == acct["node"] || second["password"] == nil {
		t.Fatalf("second = %v (want the other node and a generated password)", second)
	}
	fb.want(409, "POST", "/accounts", map[string]string{"external_id": "o3", "username": "shop1", "email": "u@example.net", "plan": "Std"})

	// ── one integration can't see another's services
	other.want(404, "GET", "/accounts/o1", nil)
	other.want(404, "POST", "/accounts/o1/suspend", nil)
	other.want(404, "DELETE", "/accounts/o1", nil)

	// ── lifecycle, each call twice
	if got := fb.want(200, "POST", "/accounts/o1/suspend", map[string]string{"reason": "Invoice #7 unpaid"}); got["account"].(map[string]any)["status"] != "suspended" {
		t.Fatalf("suspend = %v", got)
	}
	fb.want(200, "POST", "/accounts/o1/suspend", nil)
	if got := fb.want(200, "GET", "/accounts/o1", nil)["account"].(map[string]any); got["suspended_reason"] != "Invoice #7 unpaid" {
		t.Fatalf("get = %v", got)
	}
	fb.want(200, "POST", "/accounts/o1/unsuspend", nil)
	fb.want(200, "POST", "/accounts/o1/unsuspend", nil)
	if got := fb.want(200, "PUT", "/accounts/o1/plan", map[string]string{"plan": "Pro"}); got["account"].(map[string]any)["plan"] != "Pro" {
		t.Fatalf("plan = %v", got)
	}
	fb.want(422, "PUT", "/accounts/o1/plan", map[string]string{"plan": "Gold"})

	// The customer signs in with the billing password; a new one signs them out.
	customer := newClient(t, srv.URL)
	if code, body := customer.post("/login", url.Values{"username": {"shop1"}, "password": {"Billing-Pass-123"}}, nil); code != 200 || !strings.Contains(body, "Overview") {
		t.Fatalf("customer sign-in → %d", code)
	}
	fb.want(200, "PUT", "/accounts/o1/password", map[string]string{"password": "New-Billing-Pass-4"})
	if _, body := customer.get("/my"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("customer still signed in after billing changed the password")
	}

	// ── login link: GET doesn't use it, POST signs in once, link sessions aren't "recent"
	link := fb.want(200, "POST", "/accounts/o1/login-link", nil)["url"].(string)
	token := first(t, reLinkURL, link)
	visitor := newClient(t, srv.URL)
	for range 2 { // a mail scanner opening the link doesn't spend it
		if code, body := visitor.get("/login/link/" + token); code != 200 || !strings.Contains(body, "Continue to your panel") {
			t.Fatalf("link page → %d", code)
		}
	}
	code, body = visitor.post("/login/link", url.Values{"token": {token}}, nil)
	if code != 200 || !strings.Contains(body, "Overview") {
		t.Fatalf("follow link → %d", code)
	}
	if code, _ := newClient(t, srv.URL).post("/login/link", url.Values{"token": {token}}, nil); code != 410 {
		t.Fatalf("second use → %d, want 410", code)
	}
	_, body = visitor.get("/my/security")
	vcsrf := first(t, reCSRF, body)
	if !strings.Contains(body, "You opened the panel from your billing account") {
		t.Fatal("link session not marked on the security page")
	}
	if code, _ := visitor.post("/my/security/tokens", url.Values{"csrf_token": {vcsrf}, "name": {"x"}, "mode": {"read"},
		"expires": {"30"}, "scope": {"domains"}}, nil); code != 403 {
		t.Fatalf("token from a link session → %d, want 403", code)
	}
	// A link for a suspended account still signs in (to read); after termination it doesn't.
	stale2 := first(t, reLinkURL, fb.want(200, "POST", "/accounts/o1/login-link", nil)["url"].(string))

	// ── allowed addresses and turning an integration off
	if code, _ := admin.post("/billing/"+fb.id, url.Values{"csrf_token": {csrf}, "enabled": {"on"}, "allowed_ips": {"192.0.2.0/24"}}, nil); code != 200 {
		t.Fatal("save allowed addresses failed")
	}
	fb.want(403, "GET", "/ping", nil)
	admin.post("/billing/"+fb.id, url.Values{"csrf_token": {csrf}, "enabled": {"on"}, "allowed_ips": {"127.0.0.1, ::1"}}, nil)
	fb.want(200, "GET", "/ping", nil)
	admin.post("/billing/"+fb.id, url.Values{"csrf_token": {csrf}, "allowed_ips": {""}}, nil)
	fb.want(403, "GET", "/ping", nil)
	admin.post("/billing/"+fb.id, url.Values{"csrf_token": {csrf}, "enabled": {"on"}}, nil)

	// ── rotation: the old key stops working
	_, body = admin.post("/billing/"+fb.id+"/rotate", url.Values{"csrf_token": {csrf}}, nil)
	newKey := first(t, reBillingKey, body)
	fb.want(401, "GET", "/ping", nil)
	fb.key = newKey
	fb.want(200, "GET", "/ping", nil)

	// ── terminate, twice; then nothing else works on it
	if got := fb.want(200, "DELETE", "/accounts/o1", nil); got["account"].(map[string]any)["status"] != "terminated" {
		t.Fatalf("terminate = %v", got)
	}
	fb.want(200, "DELETE", "/accounts/o1", nil)
	if got := fb.want(200, "GET", "/accounts/o1", nil); got["account"].(map[string]any)["status"] != "terminated" {
		t.Fatalf("get after terminate = %v", got)
	}
	fb.want(410, "POST", "/accounts/o1/suspend", nil)
	fb.want(410, "POST", "/accounts/o1/login-link", nil)
	fb.want(410, "POST", "/accounts", order)
	if code, _ := newClient(t, srv.URL).post("/login/link", url.Values{"token": {stale2}}, nil); code != 410 {
		t.Fatalf("link after termination → %d", code)
	}

	// ── audit: via billing, naming the integration; the account page names the service
	var via, details string
	must(db.Pool.QueryRow(ctx, `SELECT via, details::text FROM audit_log WHERE action = 'account.suspended'`).Scan(&via, &details))
	if via != "billing" || !strings.Contains(details, `"integration": "FOSSBilling"`) || !strings.Contains(details, `"external_id": "o1"`) {
		t.Fatalf("audit via=%s details=%s", via, details)
	}
	if _, body := admin.get("/accounts/" + second["account"].(map[string]any)["id"].(string)); !strings.Contains(body, "FOSSBilling, service o2") {
		t.Fatal("account page doesn't name the billing service")
	}
	if _, body := admin.get("/billing"); !strings.Contains(body, "1 account ·") {
		t.Fatal("billing page doesn't count live accounts")
	}
}
