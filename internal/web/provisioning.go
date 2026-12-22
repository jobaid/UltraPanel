package web

// The billing provisioning API (/api/v1/provisioning). A billing system signs every request
// with its integration key (package billingsig) and acts only on accounts it created, which
// it names by its own service id. Every call is idempotent, so the billing system can retry
// after a timeout: creating again returns the same account, suspending a suspended account
// or terminating a terminated one succeeds.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/billingsig"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

const (
	billingPerMinute = 600
	billingMaxBody   = 64 << 10
	loginLinkTTL     = 15 * time.Minute
)

var reExternalID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// billing authenticates a signed request from a billing integration.
func (s *Server) billing(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		w.Header().Set("Cache-Control", "no-store")
		fail := func(msg string) {
			ok, err := s.db.RateLimitHit(ctx, "billing-fail:ip:"+clientIP(r).String(), apiFailures, apiFailWindow)
			if err == nil && !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(apiFailWindow.Seconds())))
				jsonError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
				return
			}
			jsonError(w, http.StatusUnauthorized, msg)
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, billingMaxBody))
		if err != nil {
			jsonError(w, http.StatusRequestEntityTooLarge, "The request body is too large.")
			return
		}
		bi, sealed, err := s.db.BillingIntegrationKey(ctx, r.Header.Get(billingsig.HeaderIntegration))
		if errors.Is(err, paneldb.ErrNotFound) {
			fail("Unknown billing integration.")
			return
		}
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		key, err := s.opt.Secrets.Open(sealed, paneldb.BillingKeyAAD(bi.ID))
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		nonce, err := billingsig.Verify(key, r.Header.Get(billingsig.HeaderSignature), time.Now(), r.Method, r.URL.RequestURI(), body)
		switch {
		case errors.Is(err, billingsig.ErrStale):
			fail("The request time is more than 5 minutes from the panel's clock. Check the billing server's clock.")
			return
		case err != nil:
			fail("Bad signature. Check the integration id and key.")
			return
		}
		// Checked after the signature, so these answers don't reveal anything to strangers.
		if !bi.Enabled {
			jsonError(w, http.StatusForbidden, "This billing integration is turned off.")
			return
		}
		if !bi.AllowsIP(clientIP(r)) {
			jsonError(w, http.StatusForbidden, "Requests from this address aren't allowed for this integration.")
			return
		}
		if fresh, err := s.db.UseNonce(ctx, []byte(bi.ID+"/"+nonce), 2*billingsig.MaxSkew); err != nil {
			s.apiServerError(w, r, err)
			return
		} else if !fresh {
			jsonError(w, http.StatusConflict, "This exact request was already received. Sign each request anew.")
			return
		}
		if ok, err := s.db.RateLimitHit(ctx, "billing:"+bi.ID, billingPerMinute, time.Minute); err != nil {
			s.apiServerError(w, r, err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			jsonError(w, http.StatusTooManyRequests, "Too many requests from this integration. Slow down.")
			return
		}
		if err := s.db.TouchBillingIntegration(ctx, bi.ID); err != nil {
			s.opt.Logger.Warn("billing last-used update failed", "err", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		v := &viewer{via: "billing", billing: &bi}
		h(w, r.WithContext(context.WithValue(ctx, ctxKey{}, v)))
	})
}

// provAccount is an account as the billing API shows it.
type provAccount struct {
	ID              string `json:"id"`
	ExternalID      string `json:"external_id"`
	Username        string `json:"username"`
	Email           string `json:"email,omitempty"`
	Status          string `json:"status"`
	SuspendedReason string `json:"suspended_reason,omitempty"`
	Plan            string `json:"plan,omitempty"`
	Node            string `json:"node,omitempty"`
	UnixUser        string `json:"unix_user,omitempty"`
}

func toProvAccount(a *paneldb.CustomerAccount, ext string) provAccount {
	p := provAccount{ID: a.ID, ExternalID: ext, Username: a.Username, Email: a.Email, Status: a.Status,
		SuspendedReason: a.SuspendedReason, Plan: a.Plan, Node: a.Node}
	if a.UID > 0 {
		p.UnixUser = "t" + strconv.Itoa(a.UID)
	}
	return p
}

// serviceAccount loads the account behind {external_id}. A terminated one answers
// 404 unless okTerminated, when it is returned with status "terminated".
func (s *Server) serviceAccount(w http.ResponseWriter, r *http.Request, okTerminated bool) (*paneldb.CustomerAccount, string, bool) {
	ext := r.PathValue("external_id")
	if !reExternalID.MatchString(ext) {
		jsonError(w, http.StatusNotFound, "No such service.")
		return nil, "", false
	}
	a, err := s.db.BillingAccount(r.Context(), viewerFrom(r.Context()).billing.ID, ext)
	switch {
	case errors.Is(err, paneldb.ErrTerminated) && okTerminated:
		return &a, ext, true
	case errors.Is(err, paneldb.ErrTerminated):
		jsonError(w, http.StatusGone, "This service's account was terminated.")
		return nil, "", false
	case errors.Is(err, paneldb.ErrNotFound):
		jsonError(w, http.StatusNotFound, "No such service. This integration didn't create it.")
		return nil, "", false
	case err != nil:
		s.apiServerError(w, r, err)
		return nil, "", false
	}
	return &a, ext, true
}

// checkPassword validates a password a billing system chose for its customer.
func checkPassword(p string) string {
	switch n := utf8.RuneCountInString(p); {
	case !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\r\n"):
		return "The password has characters that aren't allowed."
	case n < 8:
		return "The password needs at least 8 characters."
	case len(p) > 256:
		return "The password is too long."
	}
	return ""
}

func (s *Server) provPing(w http.ResponseWriter, r *http.Request) {
	bi := viewerFrom(r.Context()).billing
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "integration": bi.Name, "kind": bi.Kind})
}

func (s *Server) provCreate(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ExternalID string `json:"external_id"`
		Username   string `json:"username"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		Plan       string `json:"plan"`
		Node       string `json:"node"`
		Domain     string `json:"domain"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	bi := viewerFrom(r.Context()).billing
	q.Username, q.Email = strings.ToLower(strings.TrimSpace(q.Username)), strings.TrimSpace(q.Email)
	q.Plan, q.Node = strings.TrimSpace(q.Plan), strings.TrimSpace(q.Node)
	bad := func(msg string) { jsonError(w, http.StatusUnprocessableEntity, msg) }
	switch {
	case !reExternalID.MatchString(q.ExternalID):
		bad("external_id: 1–64 letters, digits, dots, dashes or underscores.")
		return
	case !reUsername.MatchString(q.Username):
		bad("Username: 3–31 characters, lowercase letters and digits, starting with a letter.")
		return
	case !reEmail.MatchString(q.Email):
		bad("Enter a valid email address.")
		return
	case q.Plan == "" || len(q.Plan) > 64:
		bad("Name the plan (its name in UltraPanel, or its id).")
		return
	case len(q.Node) > 255:
		bad("node is too long.")
		return
	}
	generated := ""
	if q.Password == "" {
		generated = auth.GeneratePassword()
		q.Password = generated
	} else if msg := checkPassword(q.Password); msg != "" {
		bad(msg)
		return
	}
	hash, err := auth.HashPassword(q.Password)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	id, created, err := s.db.ProvisionAccount(r.Context(), paneldb.ProvisionInput{IntegrationID: bi.ID, ExternalID: q.ExternalID,
		Username: q.Username, Email: q.Email, PasswordHash: hash, Plan: q.Plan, Node: q.Node})
	switch {
	case errors.Is(err, paneldb.ErrTerminated):
		jsonError(w, http.StatusGone, "This service's account was terminated; its username stays reserved. Use a new service.")
		return
	case errors.Is(err, paneldb.ErrNoSuchPlan):
		bad("No plan named " + strconvQuote(q.Plan) + " in UltraPanel.")
		return
	case errors.Is(err, paneldb.ErrNoNode):
		if q.Node != "" {
			bad("No ready web server named " + strconvQuote(q.Node) + ".")
		} else {
			jsonError(w, http.StatusServiceUnavailable, "No web server is ready for new accounts.")
		}
		return
	case errors.Is(err, paneldb.ErrConflict):
		jsonError(w, http.StatusConflict, "The username "+q.Username+" is already taken.")
		return
	case err != nil:
		s.apiServerError(w, r, err)
		return
	}
	a, err := s.db.AccountByID(r.Context(), paneldb.AllAccounts, id)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := map[string]any{"account": toProvAccount(&a, q.ExternalID), "created": created}
	if !created && a.Username != q.Username {
		jsonError(w, http.StatusConflict, "This service already has the account "+a.Username+".")
		return
	}
	if !created {
		// A retry: report the account as it is and change nothing.
		writeJSON(w, http.StatusOK, out)
		return
	}
	s.audit(r, "account.created", "account", id, map[string]any{"username": a.Username, "unix_uid": a.UID,
		"external_id": q.ExternalID})
	if generated != "" {
		out["password"] = generated
	}
	out["site"] = s.provSite(r, &a, q.ExternalID, q.Domain)
	writeJSON(w, http.StatusCreated, out)
}

func strconvQuote(s string) string { return strconv.Quote(s) }

// provSite adds the order's domain as the account's first site. The account exists either
// way; a domain that can't be added is reported, not an error, so billing doesn't retry.
func (s *Server) provSite(r *http.Request, a *paneldb.CustomerAccount, ext, domain string) map[string]string {
	if strings.TrimSpace(domain) == "" {
		return map[string]string{"status": "none"}
	}
	if !a.Has("domains") {
		return map[string]string{"status": "skipped", "reason": "The plan doesn't include sites."}
	}
	php := ""
	if a.Has("php") && len(a.PHPVersions) > 0 {
		php = a.PHPVersions[len(a.PHPVersions)-1]
	}
	q := siteRequest{Account: a.ID, Domain: domain, PHP: php, WWW: true}
	in, msg := q.check()
	if msg != "" {
		return map[string]string{"status": "skipped", "reason": msg}
	}
	id, err := s.db.CreateSite(r.Context(), paneldb.AllAccounts, in)
	if _, msg, ok := siteError(err, php); ok {
		return map[string]string{"status": "skipped", "reason": msg}
	} else if err != nil {
		s.opt.Logger.Error("billing site", "err", err)
		return map[string]string{"status": "skipped", "reason": "Internal error."}
	}
	s.audit(r, "site.created", "domain", id, map[string]any{"domain": in.Name, "aliases": in.Aliases, "php": php, "external_id": ext})
	return map[string]string{"status": "created", "id": id, "domain": in.Name}
}

func (s *Server) provGet(w http.ResponseWriter, r *http.Request) {
	a, ext, ok := s.serviceAccount(w, r, true)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": toProvAccount(a, ext)})
}

func (s *Server) provSuspend(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Reason string `json:"reason"`
	}
	if !readBody(w, r, &q) {
		return
	}
	a, ext, ok := s.serviceAccount(w, r, false)
	if !ok {
		return
	}
	reason := cleanReason(q.Reason)
	if reason == "" {
		reason = "Suspended by billing."
	}
	err := s.db.SuspendAccount(r.Context(), paneldb.AllAccounts, a.ID, reason)
	if errors.Is(err, paneldb.ErrState) && a.Status == "suspended" {
		err = nil // already suspended: done
	} else if err == nil {
		s.audit(r, "account.suspended", "account", a.ID, map[string]string{"reason": reason, "external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provUnsuspend(w http.ResponseWriter, r *http.Request) {
	a, ext, ok := s.serviceAccount(w, r, false)
	if !ok {
		return
	}
	err := s.db.UnsuspendAccount(r.Context(), paneldb.AllAccounts, a.ID)
	if errors.Is(err, paneldb.ErrState) && (a.Status == "active" || a.Status == "provisioning") {
		err = nil // not suspended: done
	} else if err == nil {
		s.audit(r, "account.unsuspended", "account", a.ID, map[string]string{"external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provPlan(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Plan string `json:"plan"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	a, ext, ok := s.serviceAccount(w, r, false)
	if !ok {
		return
	}
	plan, err := s.db.PlanByName(r.Context(), strings.TrimSpace(q.Plan))
	if errors.Is(err, paneldb.ErrNotFound) {
		jsonError(w, http.StatusUnprocessableEntity, "No plan named "+strconvQuote(q.Plan)+" in UltraPanel.")
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	from, to, err := s.db.ChangeAccountPlan(r.Context(), paneldb.AllAccounts, a.ID, plan)
	if err == nil && from != to {
		s.audit(r, "account.plan_changed", "account", a.ID, map[string]string{"from": from, "to": to, "external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provPassword(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	if msg := checkPassword(q.Password); msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	a, ext, ok := s.serviceAccount(w, r, false)
	if !ok {
		return
	}
	hash, err := auth.HashPassword(q.Password)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if _, err = s.db.ResetAccountPassword(r.Context(), paneldb.AllAccounts, a.ID, hash); err == nil {
		s.audit(r, "account.password_reset", "account", a.ID, map[string]string{"username": a.Username, "external_id": ext})
	}
	s.provAfter(w, r, err, a.ID, ext)
}

func (s *Server) provTerminate(w http.ResponseWriter, r *http.Request) {
	a, ext, ok := s.serviceAccount(w, r, true)
	if !ok {
		return
	}
	if a.Status == "terminated" {
		writeJSON(w, http.StatusOK, map[string]any{"account": toProvAccount(a, ext)})
		return
	}
	username, err := s.db.TerminateAccount(r.Context(), paneldb.AllAccounts, a.ID)
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	s.audit(r, "account.terminated", "account", a.ID, map[string]string{"username": username, "external_id": ext})
	writeJSON(w, http.StatusOK, map[string]any{"account": provAccount{ID: a.ID, ExternalID: ext, Username: username, Status: "terminated"}})
}

// provLoginLink makes a single-use link that signs the customer in to their panel.
func (s *Server) provLoginLink(w http.ResponseWriter, r *http.Request) {
	a, ext, ok := s.serviceAccount(w, r, false)
	if !ok {
		return
	}
	token, err := s.db.CreateTempLink(r.Context(), "sso", a.PrincipalID, map[string]string{"account": a.ID}, loginLinkTTL)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.audit(r, "account.login_link", "account", a.ID, map[string]string{"external_id": ext})
	writeJSON(w, http.StatusOK, map[string]any{"url": s.uiBase() + "/login/link/" + token,
		"expires_at": time.Now().Add(loginLinkTTL).UTC().Truncate(time.Second)})
}

// provAfter answers a lifecycle call with the account's new state.
func (s *Server) provAfter(w http.ResponseWriter, r *http.Request, err error, id, ext string) {
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	a, err := s.db.AccountByID(r.Context(), paneldb.AllAccounts, id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such service.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": toProvAccount(&a, ext)})
}

// uiBase is the address people open the panel at.
func (s *Server) uiBase() string {
	base := s.opt.UIURL
	if base == "" {
		base = s.opt.PublicURL
	}
	return strings.TrimSuffix(base, "/")
}
