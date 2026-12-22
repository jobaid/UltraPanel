package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/ourpanel/ourpanel/internal/paneldb"
	"github.com/ourpanel/ourpanel/internal/webstack"
)

// phpChoices are the versions offered in the form; the plan decides what is allowed.
var phpChoices = []string{"8.3", "8.4", "8.5"}

type sitesData struct {
	Sites    []paneldb.Site
	Accounts []paneldb.Account
	PHP      []string
	Form     map[string]string
}

func (s *Server) sitesPage(w http.ResponseWriter, r *http.Request) {
	s.renderSites(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderSites(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	sites, err := s.db.ListSites(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	accts, err := s.accountChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	php := phpChoices
	if v.Account != nil { // offer only what the customer's plan allows
		php = slices.DeleteFunc(slices.Clone(phpChoices), func(ver string) bool { return !slices.Contains(v.Account.PHPVersions, ver) })
	}
	if form == nil {
		form = map[string]string{"php": "8.4", "www": "on", "hsts": ""}
		if !slices.Contains(php, "8.4") && len(php) > 0 {
			form["php"] = php[len(php)-1]
		}
	}
	p.Title, p.Active = "Sites", v.nav("sites")
	p.Data = sitesData{Sites: sites, Accounts: accts, PHP: php, Form: form}
	s.render(w, r, status, "sites", p)
}

// accountChoices lists accounts for the admin's "Account" select. Customers act on
// their own account only, so they get none.
func (s *Server) accountChoices(r *http.Request) ([]paneldb.Account, error) {
	if viewerFrom(r.Context()).Account != nil {
		return nil, nil
	}
	return s.db.ListAccounts(r.Context(), viewerFrom(r.Context()).scope())
}

// formAccount is the account a form acts on: the admin's choice, or the customer's own.
// A customer can't pick another account; any "account" field they send is ignored.
func formAccount(r *http.Request) string { return actingAccount(r, r.PostFormValue("account")) }

// actingAccount is the account a request acts on: the one an admin asked for, or the
// customer's own whatever they asked for.
func actingAccount(r *http.Request, requested string) string {
	if a := viewerFrom(r.Context()).Account; a != nil {
		return a.ID
	}
	return requested
}

// siteRequest is a new site as the form or the API sends it.
type siteRequest struct {
	Account string `json:"account"`
	Domain  string `json:"domain"`
	Docroot string `json:"docroot"`
	PHP     string `json:"php"`
	WWW     bool   `json:"www"`
	HSTS    bool   `json:"hsts"`
}

// check normalizes the request and turns it into a SiteInput, or returns why it's invalid.
func (q *siteRequest) check() (paneldb.SiteInput, string) {
	q.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q.Domain)), ".")
	q.Docroot = strings.Trim(strings.TrimSpace(q.Docroot), "/")
	switch {
	case !reUUID.MatchString(q.Account):
		return paneldb.SiteInput{}, "Choose an account."
	case !webstack.ValidDomain(q.Domain):
		return paneldb.SiteInput{}, "Enter a domain name like example.com (letters, digits and hyphens)."
	case q.Docroot != "" && !webstack.ValidDocroot(q.Docroot):
		return paneldb.SiteInput{}, "Document root must be a folder inside the account's home, like public_html or sites/shop/public."
	case q.PHP != "" && !slices.Contains(phpChoices, q.PHP):
		return paneldb.SiteInput{}, "Choose a PHP version, or Static files only."
	}
	var aliases []string
	if q.WWW && !strings.HasPrefix(q.Domain, "www.") {
		if alias := "www." + q.Domain; webstack.ValidDomain(alias) {
			aliases = append(aliases, alias)
		}
	}
	return paneldb.SiteInput{AccountID: q.Account, Name: q.Domain, Aliases: aliases, Docroot: q.Docroot,
		PHPVersion: q.PHP, HSTS: q.HSTS}, ""
}

// siteError maps a CreateSite error to a status and message (ok false: server error).
func siteError(err error, php string) (int, string, bool) {
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		return http.StatusConflict, "That domain (or its www name) is already used by a site.", true
	case errors.Is(err, paneldb.ErrPlanLimit):
		return http.StatusUnprocessableEntity, "The plan doesn't allow more sites.", true
	case errors.Is(err, paneldb.ErrNotInPlan):
		return http.StatusUnprocessableEntity, "The plan doesn't include PHP " + php + ".", true
	case errors.Is(err, paneldb.ErrNotFound):
		return http.StatusUnprocessableEntity, "That account doesn't exist.", true
	case frozen(err):
		return http.StatusConflict, frozenText(err), true
	}
	return 0, "", false
}

func (s *Server) sitesCreate(w http.ResponseWriter, r *http.Request) {
	q := siteRequest{Account: formAccount(r), Domain: r.PostFormValue("domain"), Docroot: r.PostFormValue("docroot"),
		PHP: r.PostFormValue("php"), WWW: r.PostFormValue("www") == "on", HSTS: r.PostFormValue("hsts") == "on"}
	in, msg := q.check()
	form := map[string]string{"account": q.Account, "domain": q.Domain, "docroot": q.Docroot, "php": q.PHP,
		"www": r.PostFormValue("www"), "hsts": r.PostFormValue("hsts")}
	bad := func(code int, msg string) { s.renderSites(w, r, code, page{Error: msg}, form) }
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id, err := s.db.CreateSite(r.Context(), viewerFrom(r.Context()).scope(), in)
	if code, msg, ok := siteError(err, q.PHP); ok {
		bad(code, msg)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "site.created", "domain", id, map[string]any{"domain": in.Name, "aliases": in.Aliases, "php": in.PHPVersion})
	s.renderSites(w, r, http.StatusOK, page{
		Notice: "Site " + form["domain"] + " added. The server sets it up within seconds; the certificate follows once DNS points to the server.",
	}, nil)
}

// cacheActions maps what the form and the API send to SetSiteCache's argument.
var cacheActions = map[string]*bool{"on": new(true), "off": new(false), "clear": nil}

const cacheNotInPlan = "The plan doesn't include the Varnish cache."

// mayCache: customers need the plan feature to turn the cache on. Off and clear always
// work, so a plan change never leaves a site stuck with it.
func mayCache(r *http.Request, action string) bool {
	a := viewerFrom(r.Context()).Account
	return action != "on" || a == nil || a.Has("varnish")
}

func (s *Server) siteCache(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PostFormValue("action")
	on, ok := cacheActions[action]
	if !ok || !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !mayCache(r, action) {
		s.renderSites(w, r, http.StatusForbidden, page{Error: cacheNotInPlan}, nil)
		return
	}
	name, err := s.db.SetSiteCache(r.Context(), viewerFrom(r.Context()).scope(), id, on)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderSites(w, r, http.StatusNotFound, page{Error: "That site no longer exists."}, nil)
		return
	}
	if frozen(err) {
		s.renderSites(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "site.cache_"+action, "domain", id, map[string]any{"domain": name})
	s.renderSites(w, r, http.StatusOK, page{Notice: map[string]string{
		"on":    "The cache for " + name + " is being turned on. Pages can be up to two minutes old unless the site says otherwise.",
		"off":   "The cache for " + name + " is being turned off.",
		"clear": "The cache for " + name + " is being cleared.",
	}[action]}, nil)
}

const wafNotInPlan = "The plan doesn't let you change the firewall. Ask your provider."

// mayFirewall: customers need the plan feature for any change, also to turn it off, so a
// provider can keep it on for them.
func mayFirewall(r *http.Request) bool {
	a := viewerFrom(r.Context()).Account
	return a == nil || a.Has("waf")
}

// checkFirewall returns the cleaned rule list, or why the setting is invalid.
func checkFirewall(mode string, except []int32) ([]int32, string) {
	if mode != "off" && mode != "detect" && mode != "on" {
		return nil, "Choose off, detect or on for the firewall."
	}
	except = append([]int32{}, except...) // never nil: stored and shown as an empty list
	slices.Sort(except)
	except = slices.Compact(except)
	if len(except) > 50 {
		return nil, "At most 50 rules can be left out."
	}
	for _, id := range except {
		if id < 0 || !webstack.ValidWAFException(uint32(id)) {
			return nil, "Rules to leave out are numbers from 911000 to 948999, like 942100."
		}
	}
	return except, ""
}

func (s *Server) siteFirewall(w http.ResponseWriter, r *http.Request) {
	id, mode := r.PathValue("id"), r.PostFormValue("mode")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !mayFirewall(r) {
		s.renderSites(w, r, http.StatusForbidden, page{Error: wafNotInPlan}, nil)
		return
	}
	var except []int32
	for _, f := range strings.FieldsFunc(r.PostFormValue("except"), func(c rune) bool { return c == ',' || unicode.IsSpace(c) }) {
		n, err := strconv.ParseInt(f, 10, 32)
		if err != nil {
			n = -1 // refused below
		}
		except = append(except, int32(n))
	}
	except, msg := checkFirewall(mode, except)
	if msg != "" {
		s.renderSites(w, r, http.StatusUnprocessableEntity, page{Error: msg}, nil)
		return
	}
	name, err := s.db.SetSiteFirewall(r.Context(), viewerFrom(r.Context()).scope(), id, mode, except)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderSites(w, r, http.StatusNotFound, page{Error: "That site no longer exists."}, nil)
		return
	}
	if frozen(err) {
		s.renderSites(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "site.firewall_changed", "domain", id, map[string]any{"domain": name, "mode": mode, "except": except})
	s.renderSites(w, r, http.StatusOK, page{Notice: "The firewall settings of " + name + " are being applied."}, nil)
}

func (s *Server) sitesDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	name, err := s.db.DeleteSite(r.Context(), viewerFrom(r.Context()).scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderSites(w, r, http.StatusNotFound, page{Error: "That site no longer exists."}, nil)
		return
	}
	if frozen(err) {
		s.renderSites(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "site.deleted", "domain", id, map[string]any{"domain": name})
	s.renderSites(w, r, http.StatusOK, page{
		Notice: "Site " + name + " removed. Its web server config goes away; the files stay in the account's home.",
	}, nil)
}
