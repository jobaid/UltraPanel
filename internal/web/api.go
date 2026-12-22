package web

// The JSON API (/api/v1). Clients send "Authorization: Bearer op_<id>_<secret>".
// Cookies are never read here, so cross-site requests can't ride a browser session and
// no CSRF token is needed. A token acts as its owner: an admin token on every account, a
// reseller token on the reseller's accounts (within their package), a customer token on
// the customer's own account only, all narrowed by the token's mode and scopes and, for
// customers, by the plan's features and the account's status.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jobaid/UltraPanel/internal/paneldb"
)

const (
	apiPerMinute  = 600 // requests per token per minute
	apiFailures   = 50  // failed authentications per IP per window
	apiFailWindow = 15 * time.Minute
)

// apiRoute says what a route needs from a token.
type apiRoute struct {
	scope string // "" = any token (GET /me)
	mode  string // least mode: read, modify or full
}

var (
	readOf   = func(scope string) apiRoute { return apiRoute{scope: scope, mode: "read"} }
	modifyOf = func(scope string) apiRoute { return apiRoute{scope: scope, mode: "modify"} }
	fullOf   = func(scope string) apiRoute { return apiRoute{scope: scope, mode: "full"} }
)

func modeRank(m string) int { return slices.Index(paneldb.TokenModes, m) }

// api authenticates a bearer token and checks it against the route.
func (s *Server) api(rt apiRoute, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		w.Header().Set("Cache-Control", "no-store")
		fail := func() {
			ok, err := s.db.RateLimitHit(ctx, "api-fail:ip:"+clientIP(r).String(), apiFailures, apiFailWindow)
			if err == nil && !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(apiFailWindow.Seconds())))
				jsonError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="ultrapanel"`)
			jsonError(w, http.StatusUnauthorized, "Missing, invalid, expired or revoked API token.")
		}
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			fail()
			return
		}
		tok, principalID, err := s.db.AuthenticateToken(ctx, strings.TrimSpace(raw))
		if errors.Is(err, paneldb.ErrBadToken) {
			fail()
			return
		}
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		p, err := s.db.PrincipalByID(ctx, principalID)
		if err != nil || !canSignIn(p) {
			fail()
			return
		}
		v := &viewer{Principal: p, via: "api", token: &tok}
		if p.Kind == "user" {
			acct, err := s.db.AccountOfPrincipal(ctx, p.ID)
			if errors.Is(err, paneldb.ErrNotFound) {
				fail()
				return
			}
			if err != nil {
				s.apiServerError(w, r, err)
				return
			}
			v.Account = &acct
		}
		if p.Kind == "reseller" {
			rs, err := s.db.ResellerByID(ctx, p.ID)
			if err != nil {
				s.apiServerError(w, r, err)
				return
			}
			v.Reseller = &rs
		}
		if ok, err := s.db.RateLimitHit(ctx, "api:tok:"+tok.ID, apiPerMinute, time.Minute); err != nil {
			s.apiServerError(w, r, err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			jsonError(w, http.StatusTooManyRequests, "Too many requests for this token. Slow down.")
			return
		}
		if msg := v.apiDenied(rt); msg != "" {
			jsonError(w, http.StatusForbidden, msg)
			return
		}
		if err := s.db.TouchToken(ctx, tok.ID); err != nil {
			s.opt.Logger.Warn("token last-used update failed", "err", err)
		}
		h(w, r.WithContext(context.WithValue(ctx, ctxKey{}, v)))
	})
}

// apiDenied says why the viewer's token can't use the route ("" = allowed).
func (v *viewer) apiDenied(rt apiRoute) string {
	t, a := v.token, v.Account
	if a != nil && !a.Has("api") {
		return "Your plan doesn't include API access."
	}
	if modeRank(t.Mode) < modeRank(rt.mode) {
		if t.Mode == "read" {
			return "This token is read-only."
		}
		return "This action needs a token with full access."
	}
	if rt.scope == "" {
		return ""
	}
	if !slices.Contains(t.Scopes, rt.scope) {
		return "This token doesn't have the " + rt.scope + " scope."
	}
	if a != nil {
		if slices.Contains(paneldb.AdminOnlyScopes, rt.scope) {
			return "Only administrators can use this."
		}
		if !a.Has(rt.scope) {
			return "Your plan doesn't include this."
		}
		if rt.mode != "read" && !a.Writable() {
			return "Your account is " + a.Status + ", so changes are paused."
		}
	}
	return ""
}

func (s *Server) apiServerError(w http.ResponseWriter, r *http.Request, err error) {
	s.opt.Logger.Error("api request failed", "path", r.URL.Path, "err", err)
	jsonError(w, http.StatusInternalServerError, "Internal error.")
}

// readBody decodes an optional JSON body: an empty body leaves v as it is.
func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return readJSON(w, r, v)
}

// ───────────────────────────── /api/v1/me

type apiTokenInfo struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Mode      string     `json:"mode"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type apiLimits struct {
	DiskMB           int64 `json:"disk_mb"`
	Inodes           int64 `json:"inodes"`
	CPUMillicores    int   `json:"cpu_millicores"`
	MemoryMB         int   `json:"memory_mb"`
	MaxSites         int   `json:"max_sites"`
	MaxDatabases     int   `json:"max_databases"`
	MaxDBConnections int   `json:"max_db_connections"`
}

type apiAccount struct {
	ID              string    `json:"id"`
	Username        string    `json:"username"`
	Email           string    `json:"email"`
	Status          string    `json:"status"`
	SuspendedReason string    `json:"suspended_reason,omitempty"`
	Plan            string    `json:"plan"`
	PlanID          string    `json:"plan_id"`
	Node            string    `json:"node"`
	UnixUser        string    `json:"unix_user"`
	Features        []string  `json:"features"`
	PHPVersions     []string  `json:"php_versions"`
	Limits          apiLimits `json:"limits"`
	Usage           struct {
		Sites         int `json:"sites"`
		Databases     int `json:"databases"`
		DatabaseUsers int `json:"database_users"`
	} `json:"usage"`
	Setup     apiSetup  `json:"setup"`
	CreatedAt time.Time `json:"created_at"`
}

type apiSetup struct {
	Desired  int64 `json:"desired_generation"`
	Observed int64 `json:"observed_generation"`
	InSync   bool  `json:"in_sync"`
}

func setupOf(desired, observed int64) apiSetup {
	return apiSetup{Desired: desired, Observed: observed, InSync: observed >= desired}
}

func toAPIAccount(a *paneldb.CustomerAccount) apiAccount {
	out := apiAccount{ID: a.ID, Username: a.Username, Email: a.Email, Status: a.Status, SuspendedReason: a.SuspendedReason,
		Plan: a.Plan, PlanID: a.PlanID, Node: a.Node, UnixUser: "t" + strconv.Itoa(a.UID),
		Features: nonNilStrings(a.Features), PHPVersions: nonNilStrings(a.PHPVersions),
		Limits: apiLimits{DiskMB: a.DiskMB, Inodes: a.Inodes, CPUMillicores: a.CPUMillicores, MemoryMB: a.MemoryMB,
			MaxSites: a.MaxDomains, MaxDatabases: a.MaxDatabases, MaxDBConnections: a.MaxDBConnections},
		Setup: setupOf(a.Desired, a.Observed), CreatedAt: a.CreatedAt}
	out.Usage.Sites, out.Usage.Databases, out.Usage.DatabaseUsers = a.Sites, a.Databases, a.DatabaseUsers
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Server) apiMe(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	t := v.token
	out := map[string]any{
		"kind":     map[string]string{"admin": "admin", "reseller": "reseller", "user": "customer"}[v.Principal.Kind],
		"username": v.Principal.Username,
		"token":    apiTokenInfo{ID: t.ID, Name: t.Name, Mode: t.Mode, Scopes: t.Scopes, ExpiresAt: t.ExpiresAt},
	}
	if v.Account != nil {
		out["account"] = toAPIAccount(v.Account)
	}
	writeJSON(w, http.StatusOK, out)
}
