package web

// JSON API resources: sites, databases, database users (admins and customers), accounts
// and plans (admins). Validation and storage are the same as the HTML pages'; only the
// encoding differs. Generated passwords are in the response once and never again.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// listScope is the set of accounts a list shows: a customer's own; for an admin every
// account and for a reseller theirs, or one of those with ?account=<id>.
func listScope(w http.ResponseWriter, r *http.Request) (paneldb.Scope, bool) {
	v := viewerFrom(r.Context())
	if v.Account != nil {
		return v.scope(), true
	}
	if a := r.URL.Query().Get("account"); a != "" {
		if !reUUID.MatchString(a) {
			jsonError(w, http.StatusBadRequest, "account must be an account id.")
			return paneldb.Scope{}, false
		}
		return v.scope().Narrow(a), true
	}
	return v.scope(), true
}

// apiStoreError answers a paneldb error with the matching status. ok is false for
// unexpected errors (then it has answered 500).
func (s *Server) apiStoreError(w http.ResponseWriter, r *http.Request, err error, notFound string) {
	var inUse *paneldb.PHPInUseError
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		jsonError(w, http.StatusNotFound, notFound)
	case errors.As(err, &inUse):
		jsonError(w, http.StatusUnprocessableEntity, "Sites on this account use PHP "+strings.Join(inUse.Versions, ", ")+", which that plan doesn't include.")
	case errors.Is(err, paneldb.ErrState):
		jsonError(w, http.StatusConflict, "Not possible in the account's current state.")
	case errors.Is(err, paneldb.ErrNoSuchPlan), errors.Is(err, paneldb.ErrNoRef):
		jsonError(w, http.StatusUnprocessableEntity, "That plan or node doesn't exist.")
	case errors.Is(err, paneldb.ErrConflict):
		jsonError(w, http.StatusConflict, "That name is already taken.")
	case frozen(err):
		jsonError(w, http.StatusConflict, frozenText(err))
	default:
		if code, msg, ok := resellerLimit(err); ok {
			jsonError(w, code, msg)
			return
		}
		s.apiServerError(w, r, err)
	}
}

// ───────────────────────────── sites

type apiHTTPS struct {
	Status    string     `json:"status"`
	Error     string     `json:"error,omitempty"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type apiCache struct {
	Enabled bool   `json:"enabled"`
	Problem string `json:"problem,omitempty"`
}

type apiFirewall struct {
	Mode       string  `json:"mode"`
	Exceptions []int32 `json:"exceptions"`
	Problem    string  `json:"problem,omitempty"`
}

type apiSite struct {
	ID        string      `json:"id"`
	Domain    string      `json:"domain"`
	Aliases   []string    `json:"aliases"`
	Docroot   string      `json:"docroot"`
	PHP       string      `json:"php"`
	HSTS      bool        `json:"hsts"`
	Cache     apiCache    `json:"cache"`
	Firewall  apiFirewall `json:"firewall"`
	AccountID string      `json:"account_id"`
	Owner     string      `json:"owner"`
	Node      string      `json:"node"`
	HTTPS     apiHTTPS    `json:"https"`
	Setup     apiSetup    `json:"setup"`
	CreatedAt time.Time   `json:"created_at"`
}

func (s *Server) apiSites(w http.ResponseWriter, r *http.Request) {
	sc, ok := listScope(w, r)
	if !ok {
		return
	}
	sites, err := s.db.ListSites(r.Context(), sc)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := make([]apiSite, 0, len(sites))
	for _, x := range sites {
		out = append(out, apiSite{ID: x.ID, Domain: x.Name, Aliases: nonNilStrings(x.Aliases), Docroot: x.Docroot,
			PHP: x.PHPVersion, HSTS: x.HSTS, Cache: apiCache{x.Varnish, x.CacheProblem},
			Firewall: apiFirewall{x.WAF, x.WAFExceptions, x.WAFProblem}, AccountID: x.AccountID, Owner: x.Username, Node: x.Node,
			HTTPS: apiHTTPS{Status: x.CertStatus, Error: x.CertError, ExpiresAt: x.CertNotAfter},
			Setup: setupOf(x.Desired, x.Observed), CreatedAt: x.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": out})
}

func (s *Server) apiSiteCreate(w http.ResponseWriter, r *http.Request) {
	var q siteRequest
	if !readJSON(w, r, &q) {
		return
	}
	q.Account = actingAccount(r, q.Account)
	in, msg := q.check()
	if msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	id, err := s.db.CreateSite(r.Context(), viewerFrom(r.Context()).scope(), in)
	if code, msg, ok := siteError(err, q.PHP); ok {
		jsonError(w, code, msg)
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.audit(r, "site.created", "domain", id, map[string]any{"domain": in.Name, "aliases": in.Aliases, "php": in.PHPVersion})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "domain": in.Name, "aliases": nonNilStrings(in.Aliases), "account_id": in.AccountID})
}

// apiSiteCache takes {"action": "on" | "off" | "clear"}.
func (s *Server) apiSiteCache(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		jsonError(w, http.StatusNotFound, "No such site.")
		return
	}
	var q struct {
		Action string `json:"action"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	on, ok := cacheActions[q.Action]
	if !ok {
		jsonError(w, http.StatusUnprocessableEntity, "action must be on, off or clear.")
		return
	}
	if !mayCache(r, q.Action) {
		jsonError(w, http.StatusForbidden, cacheNotInPlan)
		return
	}
	name, err := s.db.SetSiteCache(r.Context(), viewerFrom(r.Context()).scope(), id, on)
	if err != nil {
		s.apiStoreError(w, r, err, "No such site.")
		return
	}
	s.audit(r, "site.cache_"+q.Action, "domain", id, map[string]any{"domain": name})
	writeJSON(w, http.StatusAccepted, map[string]string{"domain": name, "action": q.Action})
}

// apiSiteFirewall takes {"mode": "off" | "detect" | "on", "exceptions": [942100]}.
func (s *Server) apiSiteFirewall(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		jsonError(w, http.StatusNotFound, "No such site.")
		return
	}
	var q struct {
		Mode       string  `json:"mode"`
		Exceptions []int32 `json:"exceptions"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	if !mayFirewall(r) {
		jsonError(w, http.StatusForbidden, wafNotInPlan)
		return
	}
	except, msg := checkFirewall(q.Mode, q.Exceptions)
	if msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	name, err := s.db.SetSiteFirewall(r.Context(), viewerFrom(r.Context()).scope(), id, q.Mode, except)
	if err != nil {
		s.apiStoreError(w, r, err, "No such site.")
		return
	}
	s.audit(r, "site.firewall_changed", "domain", id, map[string]any{"domain": name, "mode": q.Mode, "except": except})
	writeJSON(w, http.StatusAccepted, map[string]any{"domain": name, "mode": q.Mode, "exceptions": except})
}

func (s *Server) apiSiteDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		jsonError(w, http.StatusNotFound, "No such site.")
		return
	}
	name, err := s.db.DeleteSite(r.Context(), viewerFrom(r.Context()).scope(), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such site.")
		return
	}
	s.audit(r, "site.deleted", "domain", id, map[string]any{"domain": name})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": name})
}

// ───────────────────────────── databases and database users

type apiDatabase struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	AccountID string    `json:"account_id"`
	Owner     string    `json:"owner"`
	Node      string    `json:"node"`
	Users     []string  `json:"users"`
	Setup     apiSetup  `json:"setup"`
	CreatedAt time.Time `json:"created_at"`
}

type apiDatabaseUser struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Host      string    `json:"host"`
	AccountID string    `json:"account_id"`
	Owner     string    `json:"owner"`
	Databases []string  `json:"databases"`
	Setup     apiSetup  `json:"setup"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) apiDatabases(w http.ResponseWriter, r *http.Request) {
	sc, ok := listScope(w, r)
	if !ok {
		return
	}
	dbs, err := s.db.ListDatabases(r.Context(), sc)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := make([]apiDatabase, 0, len(dbs))
	for _, d := range dbs {
		out = append(out, apiDatabase{ID: d.ID, Name: d.Name, AccountID: d.AccountID, Owner: d.Username, Node: d.Node,
			Users: nonNilStrings(d.Users), Setup: setupOf(d.Desired, d.Observed), CreatedAt: d.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"databases": out})
}

func (s *Server) apiDatabaseCreate(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Account string `json:"account"`
		Name    string `json:"name"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	q.Account, q.Name = actingAccount(r, q.Account), strings.ToLower(strings.TrimSpace(q.Name))
	if msg := checkDatabase(q.Account, q.Name); msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	id, name, err := s.db.CreateDatabase(r.Context(), viewerFrom(r.Context()).scope(), paneldb.DatabaseInput{AccountID: q.Account, Suffix: q.Name})
	if code, msg, ok := dbError(r, err, "database"); ok {
		jsonError(w, code, msg)
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.audit(r, "database.created", "database", id, map[string]any{"name": name})
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "name": name, "account_id": q.Account})
}

func (s *Server) apiDatabaseDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		jsonError(w, http.StatusNotFound, "No such database.")
		return
	}
	name, err := s.db.DeleteDatabase(r.Context(), viewerFrom(r.Context()).scope(), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such database.")
		return
	}
	s.audit(r, "database.deleted", "database", id, map[string]any{"name": name})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": name})
}

func (s *Server) apiDatabaseUsers(w http.ResponseWriter, r *http.Request) {
	sc, ok := listScope(w, r)
	if !ok {
		return
	}
	users, err := s.db.ListDatabaseUsers(r.Context(), sc)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := make([]apiDatabaseUser, 0, len(users))
	for _, u := range users {
		out = append(out, apiDatabaseUser{ID: u.ID, Username: u.Name, Host: u.Host, AccountID: u.AccountID, Owner: u.Username,
			Databases: nonNilStrings(u.Databases), Setup: setupOf(u.Desired, u.Observed), CreatedAt: u.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"database_users": out})
}

func (s *Server) apiDatabaseUserCreate(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Account   string   `json:"account"`
		User      string   `json:"user"`
		Databases []string `json:"databases"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	q.Account, q.User = actingAccount(r, q.Account), strings.ToLower(strings.TrimSpace(q.User))
	if msg := checkDatabaseUser(q.Account, q.User, q.Databases); msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	password := dbPassword()
	id, username, err := s.db.CreateDatabaseUser(r.Context(), viewerFrom(r.Context()).scope(), paneldb.DatabaseUserInput{
		AccountID: q.Account, Suffix: q.User, Password: password, DatabaseIDs: q.Databases,
	}, s.seal)
	if code, msg, ok := dbError(r, err, "database user"); ok {
		jsonError(w, code, msg)
		return
	} else if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	s.audit(r, "database_user.created", "database_user", id, map[string]any{"username": username, "databases": len(q.Databases)})
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "username": username, "host": "localhost",
		"account_id": q.Account, "password": password})
}

func (s *Server) apiDatabaseUserPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		jsonError(w, http.StatusNotFound, "No such database user.")
		return
	}
	password := dbPassword()
	username, err := s.db.ResetDatabaseUserPassword(r.Context(), viewerFrom(r.Context()).scope(), id, password, s.seal)
	if err != nil {
		s.apiStoreError(w, r, err, "No such database user.")
		return
	}
	s.audit(r, "database_user.password_reset", "database_user", id, map[string]any{"username": username})
	writeJSON(w, http.StatusOK, map[string]string{"username": username, "password": password})
}

func (s *Server) apiDatabaseUserDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		jsonError(w, http.StatusNotFound, "No such database user.")
		return
	}
	username, err := s.db.DeleteDatabaseUser(r.Context(), viewerFrom(r.Context()).scope(), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such database user.")
		return
	}
	s.audit(r, "database_user.deleted", "database_user", id, map[string]any{"username": username})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": username})
}

// ───────────────────────────── accounts and plans (admins)

type apiAccountRow struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	Plan      string    `json:"plan"`
	Node      string    `json:"node"`
	Status    string    `json:"status"`
	UnixUser  string    `json:"unix_user"`
	Setup     apiSetup  `json:"setup"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) apiAccounts(w http.ResponseWriter, r *http.Request) {
	accts, err := s.db.ListAccounts(r.Context(), viewerFrom(r.Context()).scope())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := make([]apiAccountRow, 0, len(accts))
	for _, a := range accts {
		out = append(out, apiAccountRow{ID: a.ID, Username: a.Username, Email: a.Email, Plan: a.Plan, Node: a.Node,
			Status: a.Status, UnixUser: "t" + strconv.Itoa(a.UID), Setup: setupOf(a.Desired, a.Observed), CreatedAt: a.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": out})
}

func (s *Server) apiAccount(w http.ResponseWriter, r *http.Request) {
	a, err := s.db.AccountByID(r.Context(), viewerFrom(r.Context()).scope(), r.PathValue("id"))
	if err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	writeJSON(w, http.StatusOK, toAPIAccount(&a))
}

func (s *Server) apiAccountCreate(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Plan     string `json:"plan"`
		Node     string `json:"node"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	q.Username, q.Email = strings.ToLower(strings.TrimSpace(q.Username)), strings.TrimSpace(q.Email)
	in, msg := newAccountInput(viewerFrom(r.Context()), q.Node)
	if msg == "" {
		msg = checkAccount(q.Username, q.Email, q.Plan, in.NodeID)
	}
	if msg != "" {
		jsonError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	in.Username, in.Email, in.PasswordHash, in.PlanID = q.Username, q.Email, hash, q.Plan
	id, uid, err := s.db.CreateAccount(r.Context(), in)
	if errors.Is(err, paneldb.ErrConflict) {
		jsonError(w, http.StatusConflict, "That username is already taken.")
		return
	}
	if err != nil {
		s.apiStoreError(w, r, err, "")
		return
	}
	s.audit(r, "account.created", "account", id, map[string]any{"username": q.Username, "unix_uid": uid})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "username": q.Username,
		"unix_user": "t" + strconv.Itoa(uid), "password": password})
}

func (s *Server) apiAccountSuspend(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Reason string `json:"reason"`
	}
	if !readBody(w, r, &q) {
		return
	}
	id, reason := r.PathValue("id"), cleanReason(q.Reason)
	if err := s.db.SuspendAccount(r.Context(), viewerFrom(r.Context()).scope(), id, reason); err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	s.audit(r, "account.suspended", "account", id, map[string]string{"reason": reason})
	writeJSON(w, http.StatusOK, map[string]string{"status": "suspended"})
}

func (s *Server) apiAccountUnsuspend(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.db.UnsuspendAccount(r.Context(), viewerFrom(r.Context()).scope(), id); err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	s.audit(r, "account.unsuspended", "account", id, nil)
	a, err := s.db.AccountByID(r.Context(), viewerFrom(r.Context()).scope(), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": a.Status})
}

func (s *Server) apiAccountPlan(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Plan string `json:"plan"`
	}
	if !readJSON(w, r, &q) {
		return
	}
	id := r.PathValue("id")
	from, to, err := s.db.ChangeAccountPlan(r.Context(), viewerFrom(r.Context()).scope(), id, q.Plan)
	if err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	if from != to {
		s.audit(r, "account.plan_changed", "account", id, map[string]string{"from": from, "to": to})
	}
	writeJSON(w, http.StatusOK, map[string]string{"from": from, "plan": to})
}

func (s *Server) apiAccountPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	username, err := s.db.ResetAccountPassword(r.Context(), viewerFrom(r.Context()).scope(), id, hash)
	if err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	s.audit(r, "account.password_reset", "account", id, map[string]string{"username": username})
	writeJSON(w, http.StatusOK, map[string]string{"username": username, "password": password})
}

func (s *Server) apiAccountTerminate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	username, err := s.db.TerminateAccount(r.Context(), viewerFrom(r.Context()).scope(), id)
	if err != nil {
		s.apiStoreError(w, r, err, "No such account.")
		return
	}
	s.audit(r, "account.terminated", "account", id, map[string]string{"username": username})
	writeJSON(w, http.StatusOK, map[string]string{"terminated": username})
}

type apiPlan struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	FeatureSet  string    `json:"feature_set"`
	PHPVersions []string  `json:"php_versions"`
	Limits      apiLimits `json:"limits"`
	Accounts    *int64    `json:"accounts,omitempty"` // admins only: accounts on the plan
}

// apiPlans lists the plans the token's owner may put accounts on (all for admins, the
// package's for resellers).
func (s *Server) apiPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.planChoices(r)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := make([]apiPlan, 0, len(plans))
	for _, p := range plans {
		out = append(out, apiPlan{ID: p.ID, Name: p.Name, Description: p.Description, FeatureSet: p.FeatureSet,
			PHPVersions: nonNilStrings(p.PHPVersions),
			Limits: apiLimits{DiskMB: p.DiskMB, Inodes: p.Inodes, CPUMillicores: p.CPUMillicores, MemoryMB: p.MemoryMB,
				MaxSites: p.MaxDomains, MaxDatabases: p.MaxDatabases, MaxDBConnections: p.MaxDBConnections}})
		if viewerFrom(r.Context()).IsAdmin() {
			out[len(out)-1].Accounts = &p.Accounts
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": out})
}
