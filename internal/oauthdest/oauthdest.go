// Package oauthdest signs the panel in to Google Drive and OneDrive for backup destinations
// (ADR-025): the OAuth 2.0 authorization code flow with PKCE (RFC 7636), the refresh of
// tokens, and the token format rclone stores. Only the standard library is used.
package oauthdest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Provider is one OAuth provider as the panel's operator registered it.
type Provider struct {
	ID, Name               string // "gdrive" / "Google Drive", "onedrive" / "OneDrive"
	AuthURL, TokenURL      string
	DriveURL               string // OneDrive: Microsoft Graph's /me/drive
	ClientID, ClientSecret string
	Scope                  string
	AuthParams             map[string]string
	HTTP                   *http.Client // nil: a client with a 30 s timeout
}

// Google asks only for files the panel creates (drive.file), and for a refresh token.
func Google(clientID, clientSecret string) Provider {
	return Provider{ID: "gdrive", Name: "Google Drive", ClientID: clientID, ClientSecret: clientSecret,
		AuthURL: "https://accounts.google.com/o/oauth2/v2/auth", TokenURL: "https://oauth2.googleapis.com/token",
		Scope: "https://www.googleapis.com/auth/drive.file", AuthParams: map[string]string{"access_type": "offline", "prompt": "consent"}}
}

// Microsoft asks for the user's own files and offline access (a refresh token).
func Microsoft(clientID, clientSecret string) Provider {
	return Provider{ID: "onedrive", Name: "OneDrive", ClientID: clientID, ClientSecret: clientSecret,
		AuthURL:  "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		TokenURL: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
		DriveURL: "https://graph.microsoft.com/v1.0/me/drive",
		Scope:    "Files.ReadWrite offline_access", AuthParams: map[string]string{"prompt": "select_account"}}
}

// Verifier is a new PKCE code verifier (43 characters).
func Verifier() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Challenge is the S256 code challenge of a verifier.
func Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// AuthCodeURL is where the browser goes to sign in and consent.
func (p Provider) AuthCodeURL(redirect, state, verifier string) string {
	v := url.Values{"response_type": {"code"}, "client_id": {p.ClientID}, "redirect_uri": {redirect}, "scope": {p.Scope},
		"state": {state}, "code_challenge": {Challenge(verifier)}, "code_challenge_method": {"S256"}}
	for k, x := range p.AuthParams {
		v.Set(k, x)
	}
	return p.AuthURL + "?" + v.Encode()
}

// Token is what the provider issued.
type Token struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type"`
	RefreshToken string    `json:"refresh_token"`
	Expiry       time.Time `json:"expiry"`
}

// Rclone is the token as rclone keeps it in its config (one line of JSON).
func (t Token) Rclone() string {
	b, _ := json.Marshal(t)
	return string(b)
}

// ParseRclone reads a token kept with Rclone.
func ParseRclone(s string) (Token, error) {
	var t Token
	if err := json.Unmarshal([]byte(s), &t); err != nil || t.RefreshToken == "" {
		return Token{}, errors.New("oauthdest: no usable token saved")
	}
	return t, nil
}

// ErrRevoked: the provider refused the refresh token (revoked, expired, or the password
// changed). Someone has to sign in again.
var ErrRevoked = errors.New("oauthdest: the provider refused the saved sign-in")

func (p Provider) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (p Provider) token(ctx context.Context, form url.Values) (Token, error) {
	form.Set("client_id", p.ClientID)
	if p.ClientSecret != "" {
		form.Set("client_secret", p.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client().Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("%s: %w", p.Name, err)
	}
	defer resp.Body.Close()
	var r struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
		Description  string `json:"error_description"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(body, &r); err != nil {
		return Token{}, fmt.Errorf("%s answered %s with something that isn't a token", p.Name, resp.Status)
	}
	if r.Error == "invalid_grant" {
		return Token{}, fmt.Errorf("%w: %s", ErrRevoked, r.Description)
	}
	if resp.StatusCode != http.StatusOK || r.Error != "" || r.AccessToken == "" {
		return Token{}, fmt.Errorf("%s refused: %s %s", p.Name, r.Error, r.Description)
	}
	if r.TokenType == "" {
		r.TokenType = "Bearer"
	}
	return Token{AccessToken: r.AccessToken, TokenType: r.TokenType, RefreshToken: r.RefreshToken,
		Expiry: time.Now().Add(time.Duration(r.ExpiresIn) * time.Second).UTC().Truncate(time.Second)}, nil
}

// Exchange trades the code from the callback for tokens. A token without a refresh token
// is refused: backups run when nobody is signed in.
func (p Provider) Exchange(ctx context.Context, code, verifier, redirect string) (Token, error) {
	t, err := p.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}})
	if err == nil && t.RefreshToken == "" {
		err = fmt.Errorf("%s gave no refresh token, so backups couldn't run later; remove the panel's access in your account settings and connect again", p.Name)
	}
	return t, err
}

// Refresh gets a new access token. Providers that don't send a new refresh token keep the
// old one.
func (p Provider) Refresh(ctx context.Context, refreshToken string) (Token, error) {
	t, err := p.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
	if err == nil && t.RefreshToken == "" {
		t.RefreshToken = refreshToken
	}
	return t, err
}

// Drive is the signed-in user's OneDrive: its id and type (personal, business), which
// rclone needs.
func (p Provider) Drive(ctx context.Context, accessToken string) (id, driveType string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.DriveURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := p.client().Do(req)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", p.Name, err)
	}
	defer resp.Body.Close()
	var d struct {
		ID        string `json:"id"`
		DriveType string `json:"driveType"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil || resp.StatusCode != http.StatusOK || d.ID == "" {
		return "", "", fmt.Errorf("%s didn't say which drive is yours (%s)", p.Name, resp.Status)
	}
	return d.ID, d.DriveType, nil
}
