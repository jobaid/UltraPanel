package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ourpanel/ourpanel/internal/oauthdest"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

// Google Drive and OneDrive destinations (ADR-025, ADR-026): the admin, or a customer for
// their own backups, signs in at the provider with OAuth 2.0 + PKCE, and the panel keeps the
// refresh token sealed.
//
// The session cookie is SameSite=Strict, so the provider's redirect back (a cross-site
// navigation) arrives without it. /backups/oauth/callback therefore only bounces the browser
// to /backups/oauth/finish from this origin, where the cookie is sent. The CSP's
// form-action 'self' also forbids redirecting a form post off-site, so starting renders a
// page that moves on to the provider.

type oauthState struct {
	Provider, Name, Path, Destination, Verifier string
}

func (s *Server) oauthRedirect() string {
	return strings.TrimRight(s.opt.UIURL, "/") + "/backups/oauth/callback"
}

// bounce sends the browser on with a page of its own, so the next request starts here.
func bounce(w http.ResponseWriter, to, label string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	to = html.EscapeString(to)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0; url=%s">
<title>%s</title><link rel="stylesheet" href="/static/app.css"></head>
<body><main class="main"><p><a class="btn btn-primary" href="%s">%s</a></p></main></body></html>
`, to, html.EscapeString(label), to, html.EscapeString(label))
}

func (s *Server) oauthStart(w http.ResponseWriter, r *http.Request) {
	st := oauthState{Provider: r.PostFormValue("provider"), Name: strings.TrimSpace(r.PostFormValue("name")),
		Path: strings.TrimSpace(r.PostFormValue("path")), Destination: r.PostFormValue("destination")}
	p, ok := s.opt.OAuth[st.Provider]
	if !ok {
		s.renderBackups(w, r, http.StatusUnprocessableEntity, page{Error: "That kind of destination isn't set up on this panel."}, nil)
		return
	}
	if st.Destination == "" {
		if err := paneldb.CheckOAuthDestination(st.Provider, st.Name, st.Path); err != nil {
			s.backupError(w, r, err, map[string]string{"provider": st.Provider, "name": st.Name, st.Provider + "_path": st.Path})
			return
		}
	}
	st.Verifier = oauthdest.Verifier()
	v := viewerFrom(r.Context())
	state, err := s.db.CreateTempLink(r.Context(), "oauth_state", v.Principal.ID, st, 10*time.Minute)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	bounce(w, p.AuthCodeURL(s.oauthRedirect(), state, st.Verifier), "Continue to "+p.Name)
}

// oauthCallback is public: it carries only the provider's answer to finish, which checks it.
func (s *Server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	q, next := r.URL.Query(), url.Values{}
	for _, k := range []string{"state", "code", "error"} {
		if v := q.Get(k); v != "" {
			next.Set(k, v)
		}
	}
	bounce(w, "/backups/oauth/finish?"+next.Encode(), "Continue")
}

// oauthFinish serves admins and customers (one redirect URI for both); the state names who
// started it.
func (s *Server) oauthFinish(w http.ResponseWriter, r *http.Request) {
	q, v := r.URL.Query(), viewerFrom(r.Context())
	if v.Reseller != nil {
		s.redirect(w, r, "/r")
		return
	}
	if a := v.Account; a != nil && (!a.Has("backups") || !a.Writable()) {
		s.blocked(w, r, "Your plan or account doesn't allow backup destinations right now.")
		return
	}
	who, raw, err := s.db.ConsumeTempLink(r.Context(), q.Get("state"), "oauth_state")
	var st oauthState
	if err == nil {
		err = json.Unmarshal(raw, &st)
	}
	if err != nil || who != v.Principal.ID {
		s.renderBackups(w, r, http.StatusBadRequest, page{Error: "That sign-in has expired or was already used. Start again."}, nil)
		return
	}
	p, ok := s.opt.OAuth[st.Provider]
	if !ok {
		s.renderBackups(w, r, http.StatusUnprocessableEntity, page{Error: "That kind of destination isn't set up on this panel."}, nil)
		return
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		s.renderBackups(w, r, http.StatusBadRequest, page{Error: p.Name + " didn't give access (" + trimTo(e, 80) + "). Nothing was saved."}, nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	t, err := p.Exchange(ctx, q.Get("code"), st.Verifier, s.oauthRedirect())
	config := map[string]string{"path": st.Path}
	if err == nil && st.Provider == "onedrive" {
		config["drive_id"], config["drive_type"], err = p.Drive(ctx, t.AccessToken)
	}
	if err != nil {
		s.renderBackups(w, r, http.StatusBadGateway, page{Error: "Signing in to " + p.Name + " didn't work: " + trimTo(err.Error(), 200)}, nil)
		return
	}

	if st.Destination != "" {
		name, err := s.db.ReconnectBackupDestination(r.Context(), backupOwner(r), st.Destination, t.Rclone(), config["drive_id"], s.seal)
		if !s.backupError(w, r, err, nil) {
			return
		}
		s.audit(r, "backup_destination.reconnected", "backup_destination", st.Destination, map[string]any{"name": name, "provider": st.Provider})
		s.renderBackups(w, r, http.StatusOK, page{Notice: name + " is connected again."}, nil)
		return
	}
	in := paneldb.BackupDestinationInput{AccountID: backupOwner(r), Provider: st.Provider, Name: st.Name, Config: config, Secret: map[string]string{"token": t.Rclone()}}
	id, err := s.db.CreateBackupDestination(r.Context(), in, s.seal)
	if !s.backupError(w, r, err, nil) {
		return
	}
	s.audit(r, "backup_destination.created", "backup_destination", id, map[string]any{"name": in.Name, "provider": in.Provider, "config": config})
	s.renderBackups(w, r, http.StatusOK, page{Notice: "Destination " + in.Name + " connected to " + p.Name + "."}, nil)
}

func trimTo(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
