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

	"github.com/ourpanel/ourpanel/internal/auth"
)

var (
	reDataCSRF = regexp.MustCompile(`data-csrf="([^"]+)"`)
	reSecret   = regexp.MustCompile(`<code class="secret-value">([^<]+)</code>`)
)

type jsonReply struct {
	ID        string          `json:"id"`
	PublicKey json.RawMessage `json:"publicKey"`
	Redirect  string          `json:"redirect"`
	Error     string          `json:"error"`
}

func (c *client) postJSON(path string, body any, csrf string) (int, jsonReply) {
	c.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", c.base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	code, text := c.do(req)
	var r jsonReply
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		c.t.Fatalf("POST %s → %d, not JSON: %.300s", path, code, text)
	}
	return code, r
}

func TestIntegrationPasskeys(t *testing.T) {
	db, srv := setup(t) // UI at https://panel.test → RP ID panel.test
	ctx := context.Background()
	hash, _ := auth.HashPassword("s3cret-pass-for-tests")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	if err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	audited := func(action string) int {
		return count(`SELECT count(*) FROM audit_log WHERE action = $1`, action)
	}

	// The login page offers passkeys and turns on autofill.
	anon := newClient(t, srv.URL)
	if code, body := anon.get("/login"); code != 200 || !strings.Contains(body, "Sign in with a passkey") ||
		!strings.Contains(body, `autocomplete="username webauthn"`) || !strings.Contains(body, "/static/passkey.js") {
		t.Fatalf("login page → %d", code)
	}

	// ── sign in with the password, then add a passkey
	pw := newClient(t, srv.URL)
	if code, _ := pw.post("/login", url.Values{"username": {"admin"}, "password": {"s3cret-pass-for-tests"}}, nil); code != 200 {
		t.Fatalf("password login → %d", code)
	}
	code, body := pw.get("/security")
	if code != 200 || !strings.Contains(body, "You have no passkeys yet") || strings.Contains(body, "more than 15 minutes") {
		t.Fatalf("/security → %d", code)
	}
	csrf := first(t, reDataCSRF, body)

	if code, _ := pw.post("/security/passkeys/options", url.Values{}, map[string]string{"Content-Type": "application/json"}); code != 403 {
		t.Fatalf("options without CSRF → %d", code)
	}
	if code, _ := pw.post("/security/passkeys", url.Values{"csrf_token": {csrf}}, nil); code != 415 {
		t.Fatalf("form-encoded finish → %d, want 415", code)
	}
	code, start := pw.postJSON("/security/passkeys/options", map[string]any{}, csrf)
	if code != 200 || start.ID == "" {
		t.Fatalf("options → %d %+v", code, start)
	}
	var reg struct {
		RP                     struct{ ID, Name string }
		User                   struct{ ID, Name string }
		AuthenticatorSelection struct {
			ResidentKey, UserVerification string
		}
		Attestation string
	}
	json.Unmarshal(start.PublicKey, &reg)
	if reg.RP.ID != "panel.test" || reg.User.Name != "admin" || reg.AuthenticatorSelection.ResidentKey != "required" ||
		reg.AuthenticatorSelection.UserVerification != "required" || reg.Attestation != "none" {
		t.Fatalf("registration options: %s", start.PublicKey)
	}
	if strings.Contains(string(start.PublicKey), adminID) {
		t.Fatal("the user handle must not be the principal id")
	}

	key := newSoftKey(t, "panel.test", "https://panel.test")
	key.synced = true
	finish := map[string]any{"id": start.ID, "nickname": "  Work\u202e laptop ", "credential": key.create(start.PublicKey)}
	code, done := pw.postJSON("/security/passkeys", finish, csrf)
	if code != 200 || done.Redirect != "/security?added=1" {
		t.Fatalf("register → %d %+v", code, done)
	}
	var nickname string
	var handleLen int
	db.Pool.QueryRow(ctx, `SELECT nickname FROM webauthn_credentials WHERE principal_id = $1`, adminID).Scan(&nickname)
	db.Pool.QueryRow(ctx, `SELECT length(webauthn_user_id) FROM principals WHERE id = $1`, adminID).Scan(&handleLen)
	if nickname != "Work laptop" || handleLen != 32 || audited("passkey.added") != 1 {
		t.Fatalf("stored: nickname=%q handle=%d audit=%d", nickname, handleLen, audited("passkey.added"))
	}
	if n := count(`SELECT count(*) FROM webauthn_challenges`); n != 0 {
		t.Fatalf("%d challenges left after registration", n)
	}
	// The same reply again: the challenge is gone.
	if code, r := pw.postJSON("/security/passkeys", finish, csrf); code != 400 || !strings.Contains(r.Error, "expired") {
		t.Fatalf("replayed registration → %d %+v", code, r)
	}
	// The same authenticator again: excluded in the options, refused if it answers anyway.
	_, start = pw.postJSON("/security/passkeys/options", map[string]any{}, csrf)
	if !strings.Contains(string(start.PublicKey), b64.EncodeToString(key.credID)) {
		t.Fatal("excludeCredentials misses the registered passkey")
	}
	if code, r := pw.postJSON("/security/passkeys", map[string]any{"id": start.ID, "credential": key.create(start.PublicKey)}, csrf); code != 409 {
		t.Fatalf("duplicate passkey → %d %+v", code, r)
	}
	if code, body := pw.get("/security?added=1"); !strings.Contains(body, "Passkey added") || !strings.Contains(body, "Work laptop") ||
		!strings.Contains(body, "Synced") || code != 200 {
		t.Fatalf("/security after add → %d", code)
	}

	// ── sign in with the passkey
	login := func(c *client, k *softKey) (int, jsonReply) {
		t.Helper()
		code, start := c.postJSON("/login/passkey/options", map[string]any{}, "")
		if code != 200 {
			t.Fatalf("login options → %d %+v", code, start)
		}
		if strings.Contains(string(start.PublicKey), "allowCredentials") {
			t.Fatal("discoverable login must not list credentials")
		}
		return c.postJSON("/login/passkey", map[string]any{"id": start.ID, "credential": k.get(start.PublicKey)}, "")
	}
	pk := newClient(t, srv.URL)
	if code, r := login(pk, key); code != 200 || r.Redirect != "/" {
		t.Fatalf("passkey login → %d %+v", code, r)
	}
	if code, body := pk.get("/"); code != 200 || !strings.Contains(body, "Signed in as") {
		t.Fatalf("dashboard after passkey login → %d", code)
	}
	if n := count(`SELECT count(*) FROM sessions WHERE principal_id = $1 AND mfa_passed`, adminID); n != 1 {
		t.Fatalf("passkey session should count as MFA, got %d", n)
	}
	if n := count(`SELECT count(*) FROM webauthn_credentials WHERE sign_count = 1 AND last_used_at IS NOT NULL AND backup_state`); n != 1 {
		t.Fatal("sign count / last use not recorded")
	}
	if n := count(`SELECT count(*) FROM audit_log WHERE action = 'login.succeeded' AND details->>'method' = 'passkey'`); n != 1 {
		t.Fatalf("login audit: %d", n)
	}

	// Replay, bad ids, a reply to another challenge, a copied key: all refused.
	_, s1 := anon.postJSON("/login/passkey/options", map[string]any{}, "")
	_, s2 := anon.postJSON("/login/passkey/options", map[string]any{}, "")
	answer := key.get(s2.PublicKey)
	if code, r := anon.postJSON("/login/passkey", map[string]any{"id": s1.ID, "credential": answer}, ""); code != 401 ||
		r.Error != genericPasskey {
		t.Fatalf("reply to another challenge → %d %+v", code, r)
	}
	if code, r := anon.postJSON("/login/passkey", map[string]any{"id": s2.ID, "credential": answer}, ""); code != 200 {
		t.Fatalf("matching reply → %d %+v", code, r)
	}
	if code, r := anon.postJSON("/login/passkey", map[string]any{"id": s2.ID, "credential": answer}, ""); code != 400 ||
		!strings.Contains(r.Error, "expired") {
		t.Fatalf("replayed login → %d %+v", code, r)
	}
	for _, id := range []string{"", "nope", "'; DROP TABLE sessions; --", "00000000-0000-0000-0000-000000000000"} {
		if code, r := anon.postJSON("/login/passkey", map[string]any{"id": id, "credential": answer}, ""); code != 400 {
			t.Fatalf("challenge id %q → %d %+v", id, code, r)
		}
	}
	if code, _ := anon.postJSON("/login/passkey", map[string]any{"id": s2.ID, "credential": answer, "extra": 1}, ""); code != 400 {
		t.Fatalf("unknown field → %d", code)
	}
	key.counter = 0 // a clone that has signed less often than the original
	if code, r := login(anon, key); code != 401 || !strings.Contains(r.Error, "counter went backwards") {
		t.Fatalf("counter regression → %d %+v", code, r)
	}
	if audited("login.passkey_counter_regressed") != 1 || count(`SELECT count(*) FROM audit_log WHERE action = 'login.failed'`) < 2 {
		t.Fatal("failed passkey sign-ins not audited")
	}
	key.counter = 100

	// ── changing sign-in methods needs a recent sign-in
	db.Pool.Exec(ctx, `UPDATE sessions SET created_at = now() - interval '20 minutes' WHERE NOT mfa_passed`)
	if code, r := pw.postJSON("/security/passkeys/options", map[string]any{}, csrf); code != 403 || r.Error != needRecent {
		t.Fatalf("stale session add → %d %+v", code, r)
	}
	if code, body := pw.post("/security/password/disable", url.Values{"csrf_token": {csrf}}, nil); code != 403 ||
		!strings.Contains(body, "sign out and sign in again") {
		t.Fatalf("stale session disable password → %d", code)
	}
	if _, body := pw.get("/security"); !strings.Contains(body, "more than 15 minutes") {
		t.Fatal("stale session hint missing")
	}

	// ── passkey-only: turn the password off from the passkey session
	_, body = pk.get("/security")
	pkCSRF := first(t, reCSRF, body)
	code, body = pk.post("/security/password/disable", url.Values{"csrf_token": {pkCSRF}}, nil)
	if code != 200 || !strings.Contains(body, "Password sign-in is off") || !strings.Contains(body, "Signed out 2 other session(s)") {
		t.Fatalf("disable password → %d\n%s", code, body)
	}
	if code, _ := pw.get("/security"); code != 200 { // redirected to the login page
		t.Fatalf("revoked session → %d", code)
	}
	if code, body := pw.get("/security"); strings.Contains(body, "Signed in as") {
		t.Fatalf("revoked session still works (%d)", code)
	}
	if code, _ := newClient(t, srv.URL).post("/login", url.Values{"username": {"admin"}, "password": {"s3cret-pass-for-tests"}}, nil); code != 401 {
		t.Fatalf("password login after disabling → %d", code)
	}
	passkeyID := ""
	db.Pool.QueryRow(ctx, `SELECT id::text FROM webauthn_credentials`).Scan(&passkeyID)
	code, body = pk.post("/security/passkeys/"+passkeyID+"/delete", url.Values{"csrf_token": {pkCSRF}}, nil)
	if code != 409 || !strings.Contains(body, "only way to sign in") || count(`SELECT count(*) FROM webauthn_credentials`) != 1 {
		t.Fatalf("removing the last sign-in method → %d", code)
	}

	// ── turn the password back on (generated, shown once), then remove the passkey
	code, body = pk.post("/security/password", url.Values{"csrf_token": {pkCSRF}}, map[string]string{"HX-Request": "true"})
	if code != 200 || !strings.Contains(body, "Password changed") {
		t.Fatalf("new password → %d", code)
	}
	newPassword := first(t, reSecret, body)
	if n := count(`SELECT count(*) FROM principals p WHERE p::text LIKE '%' || $1 || '%'`, newPassword); n != 0 {
		t.Fatal("password stored in the clear")
	}
	if code, _ := newClient(t, srv.URL).post("/login", url.Values{"username": {"admin"}, "password": {newPassword}}, nil); code != 200 {
		t.Fatalf("login with the new password → %d", code)
	}
	if code, body := pk.post("/security/passkeys/"+passkeyID+"/delete", url.Values{"csrf_token": {pkCSRF}}, nil); code != 200 ||
		!strings.Contains(body, `Passkey &#34;Work laptop&#34; removed`) {
		t.Fatalf("remove passkey → %d\n%s", code, body)
	}
	if code, r := login(anon, key); code != 401 || r.Error != genericPasskey {
		t.Fatalf("login with a removed passkey → %d %+v", code, r)
	}
	if code, body := pk.post("/security/passkeys/"+passkeyID+"/delete", url.Values{"csrf_token": {pkCSRF}}, nil); code != 404 ||
		!strings.Contains(body, "That passkey doesn") {
		t.Fatalf("remove twice → %d", code)
	}
	for _, a := range []string{"passkey.removed", "password.disabled", "password.changed"} {
		if audited(a) != 1 {
			t.Fatalf("audit %s: %d", a, audited(a))
		}
	}
	if n := count(`SELECT count(*) FROM audit_log WHERE details::text ILIKE '%' || $1 || '%'`, newPassword); n != 0 {
		t.Fatal("password in the audit log")
	}

	// ── a non-admin can't sign in with a passkey (the UI is admin-only for now)
	other := newSoftKey(t, "panel.test", "https://panel.test")
	_, body = pk.get("/security")
	_, start = pk.postJSON("/security/passkeys/options", map[string]any{}, first(t, reDataCSRF, body))
	if code, r := pk.postJSON("/security/passkeys", map[string]any{"id": start.ID, "credential": other.create(start.PublicKey)}, first(t, reDataCSRF, body)); code != 200 {
		t.Fatalf("second passkey → %d %+v", code, r)
	}
	db.Pool.Exec(ctx, `UPDATE principals SET status = 'disabled' WHERE id = $1`, adminID)
	if code, r := login(anon, other); code != 401 || r.Error != genericPasskey {
		t.Fatalf("disabled admin passkey login → %d %+v", code, r)
	}
	db.Pool.Exec(ctx, `UPDATE principals SET status = 'active' WHERE id = $1`, adminID)

	// ── starting ceremonies is rate limited per IP
	limited := false
	for i := 0; i < passkeyBegins+1; i++ {
		if code, _ := anon.postJSON("/login/passkey/options", map[string]any{}, ""); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("passkey options are not rate limited")
	}
}
