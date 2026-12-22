package web

// Account lifecycle (admins, and resellers for their own accounts at /r): an account's
// page with suspend, unsuspend, change plan, new password and terminate; and the audit
// log page (admins).

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

type accountData struct {
	A      paneldb.CustomerAccount
	Plans  []paneldb.Plan
	Events []paneldb.AuditEvent
	// Billing names the billing service that manages the account ("" if none).
	Billing string
	Usage   *paneldb.Usage // nil until measured
	// Moves to other nodes (admins only): the latest ones, and where it could go.
	Moves   []paneldb.Move
	Targets []paneldb.NodeChoice
	Imports []paneldb.Import // from other panels' backups (admins only)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	s.renderAccount(w, r, http.StatusOK, page{})
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, status int, p page) {
	id := r.PathValue("id")
	v := viewerFrom(r.Context())
	a, err := s.db.AccountByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plans, err := s.planChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active, p.URL = "Account "+a.Username, v.nav("accounts"), v.Base+"/accounts/"+a.ID
	d := accountData{A: a, Plans: plans}
	if d.Usage, err = s.db.AccountUsage(r.Context(), v.scope(), a.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if v.IsAdmin() { // the history names admins and billing systems: the provider's business
		if d.Events, err = s.db.ListAudit(r.Context(), paneldb.AuditFilter{TargetID: a.ID, Limit: 10}); err != nil {
			s.serverError(w, r, err)
			return
		}
		bname, ext, err := s.db.AccountBilling(r.Context(), a.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if bname != "" {
			d.Billing = bname + ", service " + ext
		}
		if d.Moves, err = s.db.AccountMoves(r.Context(), a.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		if d.Imports, err = s.db.AccountImports(r.Context(), a.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		if d.Targets, err = s.db.MoveTargets(r.Context(), a.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	p.Data = d
	s.render(w, r, status, "account", p)
}

// lifecycleError turns a lifecycle error into a response. It reports whether it handled err.
func (s *Server) lifecycleError(w http.ResponseWriter, r *http.Request, err error, stateMsg string) bool {
	var inUse *paneldb.PHPInUseError
	switch {
	case err == nil:
		return false
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, paneldb.ErrState):
		s.renderAccount(w, r, http.StatusConflict, page{Error: stateMsg})
	case errors.Is(err, paneldb.ErrNoSuchPlan):
		s.renderAccount(w, r, http.StatusUnprocessableEntity, page{Error: "Choose a plan."})
	case frozen(err):
		s.renderAccount(w, r, http.StatusConflict, page{Error: frozenText(err)})
	case errors.As(err, &inUse):
		s.renderAccount(w, r, http.StatusUnprocessableEntity, page{Error: "Sites on this account use PHP " +
			strings.Join(inUse.Versions, ", ") + ", which that plan doesn't include."})
	default:
		if code, msg, ok := resellerLimit(err); ok {
			s.renderAccount(w, r, code, page{Error: msg})
			return true
		}
		s.serverError(w, r, err)
	}
	return true
}

const providerSuspended = "Your hosting provider suspended this account, so only they can change it or lift the suspension."

// frozen: nobody but the provider may change the account now (a provider suspension), or
// nobody at all (a move to another node).
func frozen(err error) bool {
	return errors.Is(err, paneldb.ErrProviderSuspended) || errors.Is(err, paneldb.ErrMoving)
}

func frozenText(err error) string {
	if errors.Is(err, paneldb.ErrMoving) {
		return "This account is moving to another server. Try again when the move has finished."
	}
	return providerSuspended
}

// resellerLimit maps a reseller package error to a status and message (ok false: not one).
func resellerLimit(err error) (int, string, bool) {
	switch {
	case errors.Is(err, paneldb.ErrPlanNotAllowed):
		return http.StatusUnprocessableEntity, "Your package doesn't include that plan.", true
	case errors.Is(err, paneldb.ErrResellerAccounts):
		return http.StatusConflict, "Your package's accounts are all in use. Terminate one, or ask your provider for a bigger package.", true
	case errors.Is(err, paneldb.ErrResellerDisk):
		return http.StatusConflict, "That plan's disk doesn't fit in what your package has left to hand out.", true
	case errors.Is(err, paneldb.ErrResellerOff):
		return http.StatusForbidden, "Your reseller access is turned off.", true
	case errors.Is(err, paneldb.ErrNoNode):
		return http.StatusServiceUnavailable, "No server is ready for new accounts right now. Try again later.", true
	}
	return 0, "", false
}

// planChoices lists the plans the viewer may put accounts on: every plan for admins, the
// package's plans for resellers.
func (s *Server) planChoices(r *http.Request) ([]paneldb.Plan, error) {
	plans, err := s.db.ListPlans(r.Context())
	if v := viewerFrom(r.Context()); err == nil && v.Reseller != nil {
		plans = slices.DeleteFunc(plans, func(p paneldb.Plan) bool { return !v.Reseller.AllowsPlan(p.ID) })
	}
	return plans, err
}

// cleanReason keeps a suspension reason printable and short.
func cleanReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

func (s *Server) accountSuspend(w http.ResponseWriter, r *http.Request) {
	id, reason := r.PathValue("id"), cleanReason(r.PostFormValue("reason"))
	err := s.db.SuspendAccount(r.Context(), viewerFrom(r.Context()).scope(), id, reason)
	if s.lifecycleError(w, r, err, "Only an active account can be suspended.") {
		return
	}
	s.audit(r, "account.suspended", "account", id, map[string]string{"reason": reason})
	s.renderAccount(w, r, http.StatusOK, page{Notice: "Account suspended. Its sites now show the suspended page and its Linux user can't log in."})
}

// accountMove starts moving the account to another node (ADR-028).
func (s *Server) accountMove(w http.ResponseWriter, r *http.Request) {
	id, target := r.PathValue("id"), r.PostFormValue("node")
	moveID, err := s.db.StartMove(r.Context(), id, target, viewerFrom(r.Context()).Principal.ID)
	if errors.Is(err, paneldb.ErrNoMoveTarget) {
		s.renderAccount(w, r, http.StatusUnprocessableEntity, page{Error: "Choose a ready node with the roles this account needs."})
		return
	}
	if s.lifecycleError(w, r, err, "This account can't move now: it's already moving, a backup is being imported, or it's being terminated.") {
		return
	}
	s.audit(r, "account.move_started", "account", id, map[string]string{"move": moveID, "node": target})
	s.renderAccount(w, r, http.StatusOK, page{Notice: "Move started. The sites stay live while the files copy; they pause only for the final copy."})
}

func (s *Server) accountUnsuspend(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.db.UnsuspendAccount(r.Context(), viewerFrom(r.Context()).scope(), id)
	if s.lifecycleError(w, r, err, "The account isn't suspended.") {
		return
	}
	s.audit(r, "account.unsuspended", "account", id, nil)
	s.renderAccount(w, r, http.StatusOK, page{Notice: "Suspension lifted. Its node turns the sites back on within seconds."})
}

func (s *Server) accountPlan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	from, to, err := s.db.ChangeAccountPlan(r.Context(), viewerFrom(r.Context()).scope(), id, r.PostFormValue("plan"))
	if s.lifecycleError(w, r, err, "") {
		return
	}
	if from == to {
		s.renderAccount(w, r, http.StatusOK, page{Notice: "The account is already on " + to + "."})
		return
	}
	s.audit(r, "account.plan_changed", "account", id, map[string]string{"from": from, "to": to})
	s.renderAccount(w, r, http.StatusOK, page{Notice: "Moved from " + from + " to " + to + ". The new limits are queued for its node."})
}

func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	username, err := s.db.ResetAccountPassword(r.Context(), viewerFrom(r.Context()).scope(), id, hash)
	if s.lifecycleError(w, r, err, "") {
		return
	}
	s.audit(r, "account.password_reset", "account", id, map[string]string{"username": username})
	s.renderAccount(w, r, http.StatusOK, page{
		Notice: "New password set. " + username + " was signed out everywhere.",
		Secret: &secret{Label: "New password for " + username, Value: password,
			Hint: "Give it to the customer securely. It isn't shown again."},
	})
}

func (s *Server) accountTerminate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	v := viewerFrom(r.Context())
	a, err := s.db.AccountByID(r.Context(), v.scope(), id)
	if s.lifecycleError(w, r, err, "") {
		return
	}
	if r.PostFormValue("confirm") != a.Username {
		s.renderAccount(w, r, http.StatusUnprocessableEntity, page{Error: "Type the username " + a.Username + " to confirm."})
		return
	}
	username, err := s.db.TerminateAccount(r.Context(), v.scope(), id)
	if s.lifecycleError(w, r, err, "") {
		return
	}
	s.audit(r, "account.terminated", "account", id, map[string]string{"username": username})
	p := page{Notice: "Account " + username + " terminated. Its sites, databases and login are being removed from its node; files in the home folder are kept.", URL: v.Base + "/accounts"}
	s.renderAccounts(w, r, http.StatusOK, p, nil)
}

// ───────────────────────────── audit log

type auditData struct {
	Events []paneldb.AuditEvent
	Filter map[string]string
	Next   string // query string of the next (older) page, "" if none
}

const auditPage = 50

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := paneldb.AuditFilter{
		Actor:    strings.TrimSpace(q.Get("actor")),
		Action:   strings.TrimSpace(q.Get("action")),
		TargetID: strings.ToLower(strings.TrimSpace(q.Get("target"))),
		Limit:    auditPage + 1,
	}
	if b, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil && b > 0 {
		f.Before = b
	}
	if len(f.Actor) > 64 || len(f.Action) > 64 {
		http.Error(w, "filter too long", http.StatusBadRequest)
		return
	}
	events, err := s.db.ListAudit(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := auditData{Filter: map[string]string{"actor": f.Actor, "action": f.Action, "target": f.TargetID}}
	if len(events) > auditPage {
		events = events[:auditPage]
		next := url.Values{"before": {strconv.FormatInt(events[len(events)-1].ID, 10)}}
		for k, v := range d.Filter {
			if v != "" {
				next.Set(k, v)
			}
		}
		d.Next = next.Encode()
	}
	d.Events = events
	s.render(w, r, http.StatusOK, "audit", page{Title: "Audit log", Active: "audit", Data: d})
}
