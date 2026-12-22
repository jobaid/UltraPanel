package oauthdest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestChallenge(t *testing.T) {
	// RFC 7636 appendix B
	if got := Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge: %s", got)
	}
	if v := Verifier(); len(v) != 43 || v == Verifier() {
		t.Fatal("verifiers must be 43 random characters")
	}
}

func TestAuthCodeURL(t *testing.T) {
	p := Google("cid", "csecret")
	u, err := url.Parse(p.AuthCodeURL("https://panel.test/backups/oauth/callback", "st", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "accounts.google.com" || q.Get("client_id") != "cid" || q.Get("state") != "st" || q.Get("response_type") != "code" ||
		q.Get("code_challenge") != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" || q.Get("code_challenge_method") != "S256" ||
		q.Get("scope") != "https://www.googleapis.com/auth/drive.file" || q.Get("access_type") != "offline" || q.Get("prompt") != "consent" ||
		q.Get("redirect_uri") != "https://panel.test/backups/oauth/callback" || q.Has("client_secret") {
		t.Fatalf("auth url: %s", u)
	}
	if m := Microsoft("cid", ""); !strings.Contains(m.Scope, "offline_access") || !strings.Contains(m.AuthURL, "login.microsoftonline.com") {
		t.Fatal("microsoft")
	}
}

func TestTokens(t *testing.T) {
	var form url.Values
	reply, status := "", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			r.ParseForm()
			form = r.PostForm
			w.WriteHeader(status)
			w.Write([]byte(reply))
		case "/drive":
			if r.Header.Get("Authorization") != "Bearer at-1" {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"id":"not-yours"}`))
				return
			}
			w.Write([]byte(`{"id":"b!abc-1","driveType":"business"}`))
		}
	}))
	defer srv.Close()
	p := Provider{Name: "Test", TokenURL: srv.URL + "/token", DriveURL: srv.URL + "/drive", ClientID: "cid", ClientSecret: "cs"}
	ctx := context.Background()

	reply = `{"access_token":"at-1","token_type":"Bearer","refresh_token":"rt-1","expires_in":3600}`
	tok, err := p.Exchange(ctx, "the-code", "the-verifier", "https://panel.test/cb")
	if err != nil {
		t.Fatal(err)
	}
	if form.Get("grant_type") != "authorization_code" || form.Get("code") != "the-code" || form.Get("code_verifier") != "the-verifier" ||
		form.Get("redirect_uri") != "https://panel.test/cb" || form.Get("client_id") != "cid" || form.Get("client_secret") != "cs" {
		t.Fatalf("exchange form: %v", form)
	}
	if tok.AccessToken != "at-1" || tok.RefreshToken != "rt-1" || time.Until(tok.Expiry) < 59*time.Minute || time.Until(tok.Expiry) > time.Hour {
		t.Fatalf("token: %+v", tok)
	}
	back, err := ParseRclone(tok.Rclone())
	if err != nil || back != tok || !strings.Contains(tok.Rclone(), `"expiry":"`) {
		t.Fatalf("rclone round trip: %v %s", err, tok.Rclone())
	}
	if _, err := ParseRclone(`{"access_token":"x"}`); err == nil {
		t.Fatal("a token without a refresh token isn't usable")
	}

	// No refresh token: backups couldn't run later.
	reply = `{"access_token":"at-1","expires_in":3600}`
	if _, err := p.Exchange(ctx, "c", "v", "r"); err == nil || !strings.Contains(err.Error(), "no refresh token") {
		t.Fatalf("exchange without refresh token: %v", err)
	}
	// Refresh: the old refresh token is kept when none comes back; a new one replaces it.
	if tok, err = p.Refresh(ctx, "rt-1"); err != nil || tok.RefreshToken != "rt-1" || form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "rt-1" {
		t.Fatalf("refresh: %+v %v %v", tok, err, form)
	}
	reply = `{"access_token":"at-2","refresh_token":"rt-2","expires_in":3600}`
	if tok, _ = p.Refresh(ctx, "rt-1"); tok.RefreshToken != "rt-2" || tok.TokenType != "Bearer" {
		t.Fatalf("rotated refresh: %+v", tok)
	}
	// Refused: revoked sign-ins are told apart from other failures.
	reply, status = `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`, http.StatusBadRequest
	if _, err := p.Refresh(ctx, "rt-1"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	reply = `{"error":"invalid_client"}`
	if _, err := p.Refresh(ctx, "rt-1"); err == nil || errors.Is(err, ErrRevoked) {
		t.Fatalf("other refusal: %v", err)
	}
	reply, status = `{"access_token":"at-x","expires_in":3600}`, http.StatusInternalServerError
	if _, err := p.Refresh(ctx, "rt-1"); err == nil {
		t.Fatal("an error status isn't a token, whatever the body says")
	}
	reply, status = `<html>oops</html>`, http.StatusBadGateway
	if _, err := p.Refresh(ctx, "rt-1"); err == nil {
		t.Fatal("not a token")
	}

	id, typ, err := p.Drive(ctx, "at-1")
	if err != nil || id != "b!abc-1" || typ != "business" {
		t.Fatalf("drive: %s %s %v", id, typ, err)
	}
	if _, _, err := p.Drive(ctx, "wrong"); err == nil {
		t.Fatal("drive without access")
	}
}
