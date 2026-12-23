package web

// An account's web stack (ADR-033): which web server runs its sites, the Varnish cache,
// Redis, and each site's own Nginx rules. Everything is checked here for a quick answer
// and once more on the server that applies it. The cache's purge token is never read here.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/webstack"
	"github.com/jobaid/UltraPanel/internal/webstack/nginxval"
)

const (
	redisNotInPlan = "The plan doesn't include Redis."
	minRedisMB     = 32
)

type webData struct {
	W        paneldb.WebSettings
	URL      string // of this page; the forms' addresses start with it
	Sites    []paneldb.Site
	Form     map[string]string // the Varnish and Redis forms, and the last clear request
	Snippets []redisSnippet
	Socket   string
	MinTTL   int
	MaxTTL   int
	MinRedis int
}

type redisSnippet struct{ Site, Slug, WordPress, Drupal string }

// webAccount is the account a web stack request is about: a customer's own, always.
func webAccount(r *http.Request) string { return actingAccount(r, r.PathValue("id")) }

func (s *Server) webPage(w http.ResponseWriter, r *http.Request) {
	s.renderWeb(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderWeb(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v, id := viewerFrom(r.Context()), webAccount(r)
	set, err := s.db.WebSettings(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	var sites []paneldb.Site
	if err == nil {
		sites, err = s.db.ListSites(r.Context(), paneldb.OnlyAccount(id)) // the scope allowed id just above
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := webData{W: set, URL: v.Base + "/accounts/" + id + "/web", Sites: sites, Socket: webstack.RedisSocket,
		MinTTL: webstack.MinVarnishTTL, MaxTTL: webstack.MaxVarnishTTL, MinRedis: minRedisMB}
	p.Title, p.Active = "Web server of "+set.Username, v.nav("accounts")
	if v.Account != nil {
		d.URL, p.Title, p.Active = "/my/web", "Web server", "my/web"
	}
	d.Form = map[string]string{"varnish": onOff(set.Varnish.Enabled), "preset": set.Varnish.Preset, "ttl": strconv.Itoa(set.Varnish.TTL),
		"paths": strings.Join(set.Varnish.BypassPaths, "\n"), "cookies": strings.Join(set.Varnish.BypassCookies, "\n"),
		"redis": onOff(set.Redis.Enabled), "memory": strconv.Itoa(set.Redis.MemoryMB), "kind": "url"}
	for k, val := range form {
		d.Form[k] = val
	}
	if set.Redis.Enabled {
		for _, site := range sites {
			if site.PHPVersion != "" {
				d.Snippets = append(d.Snippets, redisSnippet{site.Name, webstack.SiteSlug(site.Name), webstack.WordPressRedis(site.Name), webstack.DrupalRedis(site.Name)})
			}
		}
	}
	p.URL, p.Data = d.URL, d
	s.render(w, r, status, "web", p)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return ""
}

// webSaved answers a change of an account's web stack.
func (s *Server) webSaved(w http.ResponseWriter, r *http.Request, err error, action, notice string, detail map[string]any, form map[string]string) {
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, paneldb.ErrPlanLimit):
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "That is more memory than the plan allows."}, form)
	case frozen(err):
		s.renderWeb(w, r, http.StatusConflict, page{Error: frozenText(err)}, form)
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, action, "account", webAccount(r), detail)
		s.renderWeb(w, r, http.StatusOK, page{Notice: notice}, nil)
	}
}

func (s *Server) webServer(w http.ResponseWriter, r *http.Request) {
	server := r.PostFormValue("server")
	if server != "apache" && server != "nginx" {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "Choose Apache or Nginx."}, nil)
		return
	}
	err := s.db.SetWebServer(r.Context(), viewerFrom(r.Context()).scope(), webAccount(r), server)
	s.webSaved(w, r, err, "account.web_server_changed", "The sites are moving to "+map[string]string{"apache": "Apache", "nginx": "Nginx"}[server]+". They stay online meanwhile.",
		map[string]any{"web_server": server}, nil)
}

// parseVarnish reads and checks the cache form. msg says what is wrong with it.
func parseVarnish(r *http.Request) (v paneldb.VarnishPayload, form map[string]string, msg string) {
	form = map[string]string{"varnish": r.PostFormValue("varnish"), "preset": r.PostFormValue("preset"), "ttl": strings.TrimSpace(r.PostFormValue("ttl")),
		"paths": r.PostFormValue("paths"), "cookies": r.PostFormValue("cookies")}
	ttl, err := strconv.Atoi(form["ttl"])
	v = paneldb.VarnishPayload{Enabled: form["varnish"] == "on", Preset: form["preset"], TTL: ttl,
		BypassPaths: strings.Fields(form["paths"]), BypassCookies: strings.Fields(form["cookies"])}
	switch {
	case !slices.Contains([]string{"none", "wordpress", "drupal11"}, v.Preset):
		return v, form, "Choose what the sites run."
	case err != nil || ttl < webstack.MinVarnishTTL || ttl > webstack.MaxVarnishTTL:
		return v, form, "Pages are kept for 10 to 604800 seconds (a week)."
	case len(v.BypassPaths) > webstack.MaxBypass || len(v.BypassCookies) > webstack.MaxBypass:
		return v, form, "At most 20 folders and 20 cookies can be left out."
	}
	for _, p := range v.BypassPaths {
		if !webstack.ValidBypassPath(p) {
			return v, form, "“" + p + "” can't be left out of the cache. Write a folder that starts with /, like /shop, with letters, digits and . _ ~ - only."
		}
	}
	for _, c := range v.BypassCookies {
		if !webstack.ValidBypassCookie(c) {
			return v, form, "“" + c + "” isn't the name of a cookie. Use letters, digits and . _ - only."
		}
	}
	return v, form, ""
}

func (s *Server) webVarnish(w http.ResponseWriter, r *http.Request) {
	v, form, msg := parseVarnish(r)
	if msg != "" {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: msg}, form)
		return
	}
	// Turning it off always works, so a plan change never leaves an account stuck with it.
	if v.Enabled && !mayCache(r, "on") {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: cacheNotInPlan}, nil)
		return
	}
	err := s.db.SetVarnish(r.Context(), viewerFrom(r.Context()).scope(), webAccount(r), v)
	s.webSaved(w, r, err, "account.varnish_changed", "The cache settings are being applied.",
		map[string]any{"enabled": v.Enabled, "preset": v.Preset, "ttl": v.TTL, "paths": v.BypassPaths, "cookies": v.BypassCookies}, form)
}

func mayRedis(r *http.Request) bool {
	a := viewerFrom(r.Context()).Account
	return a == nil || a.Has("redis")
}

func (s *Server) webRedis(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{"redis": r.PostFormValue("redis"), "memory": strings.TrimSpace(r.PostFormValue("memory"))}
	on := form["redis"] == "on"
	if on && !mayRedis(r) {
		s.renderWeb(w, r, http.StatusForbidden, page{Error: redisNotInPlan}, nil)
		return
	}
	mb, err := strconv.Atoi(form["memory"])
	if err != nil || mb < minRedisMB || mb > 4096 {
		s.renderWeb(w, r, http.StatusUnprocessableEntity, page{Error: "Redis memory is a whole number of at least 32 MB."}, form)
		return
	}
	err = s.db.SetRedis(r.Context(), viewerFrom(r.Context()).scope(), webAccount(r), paneldb.RedisPayload{Enabled: on, MemoryMB: mb})
	notice := "Redis is being turned off. What it held is gone; the sites work without it."
	if on {
		notice = "Redis is being set up."
	}
	s.webSaved(w, r, err, "account.redis_changed", notice, map[string]any{"enabled": on, "memory_mb": mb}, form)
}

// purgeRequest turns the clear form into a request, or says what is wrong with it. sites
// are the account's own.
func purgeRequest(accountID, kind, siteID, value string, sites []paneldb.Site) (req *agentv1.PurgeVarnishCacheRequest, msg string) {
	req, value = &agentv1.PurgeVarnishCacheRequest{TenantResourceId: accountID}, strings.TrimSpace(value)
	switch kind {
	case "all":
		req.Target = &agentv1.PurgeVarnishCacheRequest_Everything{Everything: true}
		return req, ""
	case "tags":
		tags := strings.FieldsFunc(value, func(c rune) bool { return c == ',' || unicode.IsSpace(c) })
		if !webstack.ValidCacheTags(tags) {
			return nil, "Write 1 to 100 cache tags like node:12 or config:system.site, with spaces or commas between them."
		}
		req.Target = &agentv1.PurgeVarnishCacheRequest_Tags{Tags: &agentv1.CacheTags{Tags: tags}}
		return req, ""
	case "url", "prefix", "pattern":
	default:
		return nil, "Choose what to clear."
	}
	i := slices.IndexFunc(sites, func(x paneldb.Site) bool { return x.ID == siteID })
	if i < 0 {
		return nil, "Choose one of the account's sites."
	}
	req.Host = sites[i].Name
	if kind == "pattern" {
		if !webstack.ValidPurgePattern(value) {
			return nil, "A pattern is a regular expression that starts with ^/ and has no spaces, like ^/blog/[0-9]+."
		}
		req.Target = &agentv1.PurgeVarnishCacheRequest_UrlPattern{UrlPattern: value}
		return req, ""
	}
	// People paste whole addresses. Only the chosen site's are taken.
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		u, err := url.Parse(value)
		if err != nil || !slices.Contains(append([]string{sites[i].Name}, sites[i].Aliases...), strings.ToLower(u.Hostname())) {
			return nil, "That address isn't on " + sites[i].Name + "."
		}
		if value = u.EscapedPath(); value == "" {
			value = "/"
		}
		if u.RawQuery != "" {
			value += "?" + u.RawQuery
		}
	}
	if !webstack.ValidPurgeURL(value) {
		return nil, "Write an address of the site like /blog/first-post."
	}
	if kind == "url" {
		req.Target = &agentv1.PurgeVarnishCacheRequest_Url{Url: value}
		return req, ""
	}
	p := webstack.PurgePrefix(value)
	if !webstack.ValidPurgePattern(p) {
		return nil, "That address is too long to clear everything below it."
	}
	req.Target = &agentv1.PurgeVarnishCacheRequest_UrlPattern{UrlPattern: p}
	return req, ""
}

// webPurge clears cached pages now, on the account's server. It isn't desired state:
// nothing is stored but the audit entry.
func (s *Server) webPurge(w http.ResponseWriter, r *http.Request) {
	id, v := webAccount(r), viewerFrom(r.Context())
	set, err := s.db.WebSettings(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	var sites []paneldb.Site
	if err == nil {
		sites, err = s.db.ListSites(r.Context(), paneldb.OnlyAccount(id))
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	kind := r.PostFormValue("kind")
	form := map[string]string{"kind": kind, "site": r.PostFormValue("site"), "value": r.PostFormValue("value")}
	req, msg := purgeRequest(id, kind, form["site"], form["value"], sites)
	code := http.StatusUnprocessableEntity
	switch {
	case !set.Varnish.Enabled:
		code, msg = http.StatusConflict, "The cache is off, so there is nothing to clear."
	case msg != "":
	case s.opt.PurgeCache == nil:
		code, msg = http.StatusServiceUnavailable, "This panel can't reach its servers."
	default:
		if err := s.opt.PurgeCache(r.Context(), set.NodeID, req); err != nil {
			code, msg = http.StatusBadGateway, "The cache couldn't be cleared: "+err.Error()
		}
	}
	if msg != "" {
		s.renderWeb(w, r, code, page{Error: msg}, form)
		return
	}
	s.audit(r, "account.cache_cleared", "account", id, map[string]any{"kind": kind, "site": req.Host, "value": strings.TrimSpace(form["value"])})
	notice := "Cleared. Visitors get fresh pages from now on."
	if kind == "all" {
		notice = "The whole cache is cleared. Pages are a little slower until it has filled up again."
	}
	s.renderWeb(w, r, http.StatusOK, page{Notice: notice}, map[string]string{"kind": kind, "site": form["site"]})
}

// ───────────────────────────── a site's own Nginx rules

type rulesData struct {
	Site       paneldb.SiteRules
	Rules      string // what is in the text box
	Checked    bool   // Preview or Errors are about Rules
	Preview    string
	Errors     []ruleError
	Directives []string
	MaxBytes   int
	WordPress  string
	Drupal     string
	WebURL     string
}

// ruleError is one refused line, with its text so that nobody has to count lines.
type ruleError struct {
	Line      int
	Text, Msg string
}

// checkRules checks a site's rules as the server will, and renders them.
func checkRules(raw string, uploadMB int) (preview string, bad []ruleError) {
	preview, err := webstack.PreviewRules(raw, uploadMB)
	if err == nil {
		return preview, nil
	}
	var errs nginxval.Errors
	if !errors.As(err, &errs) {
		return "", []ruleError{{Msg: err.Error()}}
	}
	lines := strings.Split(raw, "\n")
	for _, e := range errs {
		x := ruleError{Line: e.Line, Msg: e.Msg}
		if e.Line >= 1 && e.Line <= len(lines) {
			x.Text = strings.TrimSpace(lines[e.Line-1])
		}
		bad = append(bad, x)
	}
	return "", bad
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	s.renderRules(w, r, http.StatusOK, page{}, nil)
}

// renderRules shows the rules page: the stored rules, or d's when it isn't nil.
func (s *Server) renderRules(w http.ResponseWriter, r *http.Request, status int, p page, d *rulesData) {
	v := viewerFrom(r.Context())
	site, err := s.db.SiteRules(r.Context(), v.scope(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if d == nil {
		d = &rulesData{Rules: site.Rules}
	}
	d.Site, d.Directives, d.MaxBytes = site, nginxval.Directives(), nginxval.MaxBytes
	d.WordPress, d.Drupal = webstack.WordPressRules, webstack.DrupalRules
	d.WebURL = v.Base + "/accounts/" + site.AccountID + "/web"
	if v.Account != nil {
		d.WebURL = "/my/web"
	}
	p.Title, p.Active, p.URL, p.Data = "Nginx rules of "+site.Name, v.nav("sites"), v.Base+"/sites/"+site.ID+"/rules", d
	s.render(w, r, status, "rules", p)
}

// rulesSave checks the rules, and stores them when asked to and nothing is wrong.
func (s *Server) rulesSave(w http.ResponseWriter, r *http.Request) {
	scope, id := viewerFrom(r.Context()).scope(), r.PathValue("id")
	site, err := s.db.SiteRules(r.Context(), scope, id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	raw := strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("rules"), "\r\n", "\n"))
	if raw != "" {
		raw += "\n"
	}
	d := &rulesData{Rules: raw, Checked: true}
	if d.Preview, d.Errors = checkRules(raw, site.UploadMB); len(d.Errors) > 0 {
		s.renderRules(w, r, http.StatusUnprocessableEntity, page{Error: "The rules weren't saved: see what to change below."}, d)
		return
	}
	if r.PostFormValue("action") == "check" {
		s.renderRules(w, r, http.StatusOK, page{Notice: "The rules are fine. They aren't saved yet."}, d)
		return
	}
	name, err := s.db.SetSiteRules(r.Context(), scope, id, raw)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
	case frozen(err):
		s.renderRules(w, r, http.StatusConflict, page{Error: frozenText(err)}, d)
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.audit(r, "site.rules_changed", "domain", id, map[string]any{"domain": name, "bytes": len(raw)})
		notice := "Saved. The rules of " + name + " are being applied."
		if site.WebServer != "nginx" {
			notice = "Saved. The rules start working when the account uses Nginx."
		}
		s.renderRules(w, r, http.StatusOK, page{Notice: notice}, d)
	}
}

// purgeFunc is nodes.Manager.PurgeCache.
type purgeFunc = func(ctx context.Context, nodeID string, req *agentv1.PurgeVarnishCacheRequest) error
