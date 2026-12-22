//go:build integration

package web

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

// fakeProvider is an OAuth server: it remembers the challenge of each code it hands out
// and gives tokens only for the matching verifier.
type fakeProvider struct {
	mu         sync.Mutex
	challenges map[string]string // code → challenge
	drive      string
}

func (f *fakeProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/token":
		r.ParseForm()
		ch, ok := f.challenges[r.PostForm.Get("code")]
		delete(f.challenges, r.PostForm.Get("code"))
		if !ok || oauthdest.Challenge(r.PostForm.Get("code_verifier")) != ch || r.PostForm.Get("redirect_uri") != "https://panel.test/backups/oauth/callback" {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Write([]byte(`{"access_token":"at-` + r.PostForm.Get("code") + `","token_type":"Bearer","refresh_token":"rt-` + r.PostForm.Get("code") + `","expires_in":3600}`))
	case "/drive":
		w.Write([]byte(`{"id":"` + f.drive + `","driveType":"personal"}`))
	}
}

// authorize plays the provider's consent page: it takes the URL the panel sent the browser
// to and returns the callback the provider would redirect to.
func (f *fakeProvider) authorize(t *testing.T, authURL, code string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "https://panel.test/backups/oauth/callback" {
		t.Fatalf("auth request: %s", authURL)
	}
	f.mu.Lock()
	f.challenges[code] = q.Get("code_challenge")
	f.mu.Unlock()
	return "/backups/oauth/callback?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

var reRefresh = regexp.MustCompile(`http-equiv="refresh" content="0; url=([^"]+)"`)

func TestIntegrationOAuthDestinations(t *testing.T) {
	fake := &fakeProvider{challenges: map[string]string{}, drive: "b!drive-1"}
	prov := httptest.NewServer(fake)
	defer prov.Close()
	g, m := oauthdest.Google("gcid", "gcs"), oauthdest.Microsoft("mcid", "")
	g.AuthURL, g.TokenURL = prov.URL+"/auth", prov.URL+"/token"
	m.AuthURL, m.TokenURL, m.DriveURL = prov.URL+"/auth", prov.URL+"/token", prov.URL+"/drive"
	testOAuth = map[string]oauthdest.Provider{"gdrive": g, "onedrive": m}
	t.Cleanup(func() { testOAuth = nil })

	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what string, code int, body string, wantCode int, wantText string) {
		t.Helper()
		if code != wantCode || !strings.Contains(html.UnescapeString(body), wantText) {
			t.Fatalf("%s → %d, want %d with %q", what, code, wantCode, wantText)
		}
	}
	next := func(body string) string {
		t.Helper()
		m := reRefresh.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no onward link: %s", body)
		}
		return html.UnescapeString(m[1])
	}
	hash, _ := auth.HashPassword("oauth-test-pass-0123")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	c := newClient(t, srv.URL)
	if code, _ := c.post("/login", url.Values{"username": {"admin"}, "password": {"oauth-test-pass-0123"}}, nil); code != 200 {
		t.Fatal("sign-in")
	}
	_, body := c.get("/security")
	csrf := first(t, reCSRF, body)

	code, body := c.get("/backups")
	expect("offered", code, body, 200, "Connect Google Drive")
	expect("offered", code, body, 200, "Connect OneDrive")
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "name": {"Drive"}, "path": {"../x"}}, nil)
	expect("bad folder", code, body, 422, "without .. or a leading /")

	// Start → provider → callback (bounces, no session needed) → finish.
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "name": {"Drive"}, "path": {"ultrapanel-backups"}}, nil)
	if code != 200 || !strings.HasPrefix(next(body), prov.URL+"/auth?") {
		t.Fatalf("start → %d %s", code, body)
	}
	callback := fake.authorize(t, next(body), "code-1")
	stranger := newClient(t, srv.URL)
	code, body = stranger.get(callback)
	finish := next(body)
	if code != 200 || !strings.HasPrefix(finish, "/backups/oauth/finish?") || !strings.Contains(finish, "code=code-1") {
		t.Fatalf("callback → %d %s", code, body)
	}
	if _, body := stranger.get(finish); strings.Contains(body, "connected to") {
		t.Fatal("finishing needs the admin's session")
	}
	code, body = c.get(finish)
	expect("finish", code, body, 200, "Destination Drive connected to Google Drive.")
	var gdest, provider string
	var enc []byte
	must(db.Pool.QueryRow(ctx, `SELECT id::text, provider, secret_enc FROM backup_destinations WHERE display_name = 'Drive'`).Scan(&gdest, &provider, &enc))
	box, err := secretbox.New(testKEK)
	must(err)
	raw, err := box.Open(enc, paneldb.BackupSecretAAD(gdest, "secret"))
	if err != nil || provider != "gdrive" || !strings.Contains(string(raw), `rt-code-1`) {
		t.Fatalf("saved: %s %s %v", provider, raw, err)
	}
	// The state works once.
	code, body = c.get(finish)
	expect("replayed state", code, body, 400, "expired or was already used")

	// A state made for another admin doesn't work for this one.
	other, err := db.CreateAdmin(ctx, "other", "other@example.net", hash)
	must(err)
	st, err := db.CreateTempLink(ctx, "oauth_state", other, map[string]string{"Provider": "gdrive", "Name": "Theirs", "Path": "x", "Verifier": "v"}, 600e9)
	must(err)
	code, body = c.get("/backups/oauth/finish?" + url.Values{"state": {st}, "code": {"code-x"}}.Encode())
	expect("other admin's state", code, body, 400, "expired or was already used")

	// The provider refused (the admin clicked Cancel).
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "name": {"Drive 2"}, "path": {"x"}}, nil)
	state := mustQuery(t, next(body), "state")
	code, body = c.get("/backups/oauth/finish?" + url.Values{"state": {state}, "error": {"access_denied"}}.Encode())
	expect("denied", code, body, 400, "Google Drive didn't give access (access_denied)")
	// A wrong verifier (someone else's code) is refused by the provider.
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "name": {"Drive 3"}, "path": {"x"}}, nil)
	state = mustQuery(t, next(body), "state")
	fake.mu.Lock()
	fake.challenges["stolen"] = oauthdest.Challenge("someone-else")
	fake.mu.Unlock()
	code, body = c.get("/backups/oauth/finish?" + url.Values{"state": {state}, "code": {"stolen"}}.Encode())
	expect("wrong verifier", code, body, 502, "Signing in to Google Drive didn't work")

	// OneDrive records the drive.
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"onedrive"}, "name": {"One"}, "path": {"ultrapanel-backups"}}, nil)
	code, body = c.get(next(stranger.getBody(fake.authorize(t, next(body), "code-2"))))
	expect("onedrive", code, body, 200, "Destination One connected to OneDrive.")
	var odest, driveID string
	must(db.Pool.QueryRow(ctx, `SELECT id::text, config->>'drive_id' FROM backup_destinations WHERE display_name = 'One'`).Scan(&odest, &driveID))
	if driveID != "b!drive-1" {
		t.Fatalf("drive id %q", driveID)
	}

	// Reconnect after the provider refused the saved sign-in.
	must(db.NeedsReauth(ctx, gdest))
	code, body = c.get("/backups")
	expect("needs sign-in", code, body, 200, "sign in again")
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "destination": {gdest}}, nil)
	code, body = c.get(next(stranger.getBody(fake.authorize(t, next(body), "code-3"))))
	expect("reconnect", code, body, 200, "Drive is connected again.")
	var status string
	must(db.Pool.QueryRow(ctx, `SELECT status, secret_enc FROM backup_destinations WHERE id = $1`, gdest).Scan(&status, &enc))
	raw, _ = box.Open(enc, paneldb.BackupSecretAAD(gdest, "secret"))
	if status != "active" || !strings.Contains(string(raw), "rt-code-3") {
		t.Fatalf("after reconnect: %s %s", status, raw)
	}
	// A OneDrive reconnect must be to the same drive.
	fake.drive = "b!drive-2"
	code, body = c.post("/backups/oauth/start", url.Values{"csrf_token": {csrf}, "provider": {"onedrive"}, "destination": {odest}}, nil)
	code, body = c.get(next(stranger.getBody(fake.authorize(t, next(body), "code-4"))))
	expect("other drive", code, body, 422, "that's a different OneDrive")

	// OAuth destinations can't be made from the plain form.
	code, body = c.post("/backups/destinations", url.Values{"csrf_token": {csrf}, "provider": {"gdrive"}, "name": {"Fake"}, "gdrive_path": {"x"}}, nil)
	expect("form gdrive", code, body, 422, "Choose S3-compatible or SFTP.")

	var n int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('backup_destination.created','backup_destination.reconnected')`).Scan(&n))
	if n != 3 {
		t.Fatalf("audit entries: %d", n)
	}
	var details string
	must(db.Pool.QueryRow(ctx, `SELECT string_agg(details::text, ' ') FROM audit_log WHERE action LIKE 'backup_destination.%'`).Scan(&details))
	if strings.Contains(details, "rt-code") || strings.Contains(details, "at-code") {
		t.Fatal("the audit log must not hold tokens")
	}
	_ = adminID
}

func mustQuery(t *testing.T, u, key string) string {
	t.Helper()
	p, err := url.Parse(u)
	if err != nil || p.Query().Get(key) == "" {
		t.Fatalf("no %s in %s", key, u)
	}
	return p.Query().Get(key)
}

func (c *client) getBody(path string) string {
	_, body := c.get(path)
	return body
}
