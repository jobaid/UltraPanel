package web

// API tokens on the Sign-in & security page: make one (shown once), revoke one.

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ourpanel/ourpanel/internal/paneldb"
)

// tokenLifetimes are the expiry choices, in days ("never" = no expiry).
var tokenLifetimes = []string{"30", "90", "365", "never"}

// tokenScopesFor lists the scopes the viewer may give a token: every scope for admins and
// resellers (whose tokens act on their own accounts and plans only); for customers the
// ones their plan includes, never the admin-only ones.
func tokenScopesFor(v *viewer) []string {
	if v.Account == nil {
		return paneldb.TokenScopes
	}
	var out []string
	for _, sc := range paneldb.TokenScopes {
		if !slices.Contains(paneldb.AdminOnlyScopes, sc) && v.Account.Has(sc) {
			out = append(out, sc)
		}
	}
	return out
}

// apiBase is the address API clients use, for the example command.
func (s *Server) apiBase() string { return s.uiBase() + "/api/v1" }

func (s *Server) tokensCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	_ = r.ParseForm()
	name := cleanReason(r.PostFormValue("name"))
	mode, lifetime := r.PostFormValue("mode"), r.PostFormValue("expires")
	allowed := tokenScopesFor(v)
	var scopes []string
	for _, sc := range paneldb.TokenScopes { // canonical order
		if slices.Contains(r.PostForm["scope"], sc) {
			scopes = append(scopes, sc)
		}
	}
	bad := func(msg string) { s.renderSecurity(w, r, http.StatusUnprocessableEntity, page{Error: msg}) }
	switch {
	case name == "" || len([]rune(name)) > 64:
		bad("Give the token a name (up to 64 characters), like the app that uses it.")
		return
	case !slices.Contains(paneldb.TokenModes, mode):
		bad("Choose what the token may do.")
		return
	case !slices.Contains(tokenLifetimes, lifetime):
		bad("Choose when the token expires.")
		return
	case len(scopes) == 0:
		bad("Choose at least one area the token may use.")
		return
	}
	for _, sc := range r.PostForm["scope"] {
		if !slices.Contains(allowed, sc) {
			bad("You can't give a token that area.")
			return
		}
	}
	var expires *time.Time
	if lifetime != "never" {
		days := map[string]int{"30": 30, "90": 90, "365": 365}[lifetime]
		t := time.Now().Add(time.Duration(days) * 24 * time.Hour).Truncate(time.Second)
		expires = &t
	}
	sec, hash := paneldb.NewTokenSecret()
	id, err := s.db.CreateToken(r.Context(), v.Principal.ID, name, mode, scopes, expires, hash)
	if errors.Is(err, paneldb.ErrTooManyTokens) {
		bad("You have the most tokens allowed. Revoke one you no longer use first.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "token.created", "api_token", id, map[string]any{"name": name, "mode": mode, "scopes": scopes, "expires": lifetime})
	token := paneldb.FormatToken(id, sec)
	s.renderSecurity(w, r, http.StatusOK, page{
		Notice: "Token " + name + " created.",
		Secret: &secret{
			Label:        "API token " + name,
			Value:        token,
			CommandLabel: "Try it:",
			Command:      `curl -H "Authorization: Bearer ` + token + `" ` + s.apiBase() + "/me",
			Hint:         "Copy it now: only a hash is kept, so it can't be shown again. Treat it like a password.",
		},
	})
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	name, err := s.db.RevokeToken(r.Context(), v.Principal.ID, id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderSecurity(w, r, http.StatusNotFound, page{Error: "That token doesn't exist or is already revoked."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "token.revoked", "api_token", id, map[string]string{"name": name})
	s.renderSecurity(w, r, http.StatusOK, page{Notice: "Token " + name + " revoked. Requests with it now fail."})
}
