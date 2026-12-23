package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

const (
	kindDomain = "domain"

	skelIndex = `<!doctype html>
<meta charset="utf-8">
<title>Site ready</title>
<style>body{font:16px system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1rem;color:#333}</style>
<h1>This site is ready</h1>
<p>Upload your files to replace this page.</p>
`
	suspendedIndex = `<!doctype html>
<meta charset="utf-8">
<title>Site unavailable</title>
<style>body{font:16px system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1rem;color:#333}</style>
<h1>This site is unavailable</h1>
<p>Please try again in a little while.</p>
`

	// The servers open their logs as root before they drop to their own users, so a reload
	// (and not nginx's reopen signal, which does it as the user) gets them new ones.
	logRotate = `%s/*.log {
	daily
	rotate 14
	maxsize 200M
	compress
	delaycompress
	missingok
	notifempty
	create 0640 root root
	sharedscripts
	postrotate
		/usr/bin/systemctl reload nginx.service httpd.service >/dev/null 2>&1 || true
	endscript
}
`
)

// errTenantPending is transient: the master retries until the tenant has been applied.
var errTenantPending = errors.New("the site's tenant has not been set up on this node yet")

// SiteReconciler converges what this node serves (ADR-033): per site an edge vhost in Nginx
// and an origin vhost in the account's web server, per account its containers and its entry
// in Varnish, and the certificates.
//
// A change is rendered and checked as a whole first. Then the files are replaced in an order
// in which every step works with the one before it, and each server tests its configuration
// before it loads it. If anything fails, all files go back to what they were.
type SiteReconciler struct {
	Paths      webstack.Paths
	Runner     Runner
	FS         HostFS
	Specs      *SpecStore
	Applied    *AppliedStore
	Certs      *CertManager
	StateDir   string // for units.json
	VarnishURL string // "http://" + webstack.VarnishAddr
	DryRun     bool
	Log        *slog.Logger
	// StartWait is how long a container may take to open its socket; Settle how long a
	// reloaded web server gets before requests are sent to its new vhosts. 0 in tests.
	StartWait, Settle time.Duration

	// ponytail: one change at a time on the whole node. The servers' configuration is shared
	// anyway; only starting containers could run side by side, with a lock per tenant.
	mu sync.Mutex
}

// site is a stored site and the tenant it belongs to.
type site struct {
	webstack.Site
	tenant string
}

func (r *SiteReconciler) skelFile() string {
	return path.Join(path.Dir(r.Paths.SuspendedDir), "skel", "index.html")
}

// Init writes what doesn't depend on any site: the web servers' and Varnish's shared files,
// the default page, the suspended page and log rotation. It tests and reloads nothing: it
// is for setup.sh, before the servers start for the first time (panel-agent init-web).
// After that, ConvergeAll keeps these files current.
func (r *SiteReconciler) Init(ctx context.Context) error {
	if err := r.basics(ctx); err != nil {
		return err
	}
	for f, b := range r.shared() {
		if err := r.FS.WriteFile(f, b, 0o644); err != nil {
			return err
		}
	}
	if err := r.FS.WriteFile(r.Paths.VCLFile(), webstack.VCL, 0o644); err != nil {
		return err
	}
	if r.FS.Exists(r.Paths.TenantsVCLFile()) {
		return nil
	}
	b, err := webstack.RenderTenantsVCL(nil)
	if err != nil {
		return err
	}
	if err := r.FS.WriteFile(r.Paths.TenantsVCLFile(), b, 0o640); err != nil {
		return err
	}
	return r.run(ctx, "chgrp", "varnish", r.Paths.TenantsVCLFile())
}

// basics writes the pages and log settings that no server has to load.
func (r *SiteReconciler) basics(ctx context.Context) error {
	for f, b := range map[string][]byte{
		r.skelFile(): []byte(skelIndex),
		path.Join(r.Paths.SuspendedDir, "index.html"): []byte(suspendedIndex),
		"/etc/logrotate.d/ultrapanel-web":             fmt.Appendf(nil, logRotate, r.Paths.LogDir),
	} {
		if old, err := r.FS.ReadFile(f); err == nil && bytes.Equal(old, b) {
			continue
		}
		if err := r.FS.WriteFile(f, b, 0o644); err != nil {
			return err
		}
	}
	return r.run(ctx, "install", "-d", "-m", "0750", "-o", "root", "-g", "root", r.Paths.LogDir)
}

func (r *SiteReconciler) shared() map[string][]byte {
	out := r.Paths.NginxShared()
	maps.Copy(out, r.Paths.ApacheShared())
	return out
}

// output runs a short command and returns what it says; "" in a dry run.
func (r *SiteReconciler) output(ctx context.Context, argv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := r.Runner.Run(ctx, argv)
	if errors.Is(err, ErrDryRun) {
		return "", nil
	}
	return out, err
}

func (r *SiteReconciler) run(ctx context.Context, argv ...string) error {
	_, err := r.output(ctx, argv...)
	return err
}

// undoContext is for putting things back, which must also work when ctx has just ended.
func undoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
}

// wafInstalled: Apache would ignore a missing module quietly, so look for the files.
func (r *SiteReconciler) wafInstalled() bool {
	return r.DryRun || !slices.ContainsFunc(r.Paths.WAFFiles(), func(f string) bool { return !r.FS.Exists(f) })
}

// ── what this node should serve

func siteFromSpec(id string, s *agentv1.DomainSpec) site {
	return site{tenant: s.GetTenantResourceId(), Site: webstack.Site{
		ID: id, UID: s.GetUnixUid(), Name: s.GetName(), Aliases: s.GetAliases(), Docroot: s.GetDocroot(),
		PHPVersion: s.GetPhpVersion(), HSTS: s.GetHsts(), RedirectTo: s.GetRedirectTo(), Suspended: s.GetSuspended(),
		Varnish: s.GetVarnish(), WAF: s.GetWaf(), WAFExcept: s.GetWafExceptions(), NginxRules: s.GetNginxRules(),
	}}
}

func accountFromSpec(id string, s *agentv1.TenantSpec) webstack.Account {
	a := webstack.Account{ID: id, UID: s.GetUnixUid(), WebServer: s.GetWebServer(), Suspended: s.GetSuspended(),
		PHPChildren: int(s.GetPhp().GetMaxChildren()), UploadMB: int(s.GetPhp().GetMaxUploadMb()),
		MemoryMB: int(s.GetLimits().GetMemoryBytes() >> 20), CPUMillicores: int(s.GetLimits().GetCpuMillicores())}
	if a.WebServer == "" {
		a.WebServer = webstack.Apache // from a panel older than ADR-033
	}
	if v := s.GetVarnish(); v != nil {
		a.Varnish = webstack.VarnishSettings{Enabled: v.GetEnabled(), DefaultTTLSeconds: int(v.GetDefaultTtlSeconds()),
			Preset: webstack.VarnishPreset(v.GetPreset()), PurgeToken: v.GetPurgeToken(),
			CustomBypassPaths: v.GetBypassPaths(), CustomBypassCookies: v.GetBypassCookies()}
	}
	if s.GetRedis().GetEnabled() {
		a.RedisMB = int(s.GetRedis().GetMaxMemoryMb())
		if a.RedisMB == 0 {
			a.RedisMB = webstack.MinRedisMB
		}
	}
	return a
}

// world is everything this node should serve.
type world struct {
	accounts map[string]webstack.Account // by tenant resource id
	sites    map[string]site             // by domain resource id
}

// of returns a site as its account's state makes it, and the account.
func (w *world) of(id string) (webstack.Site, webstack.Account) {
	s, a := w.sites[id], w.accounts[w.sites[id].tenant]
	s.Suspended = s.Suspended || a.Suspended
	return s.Site, a
}

func (w *world) sitesOf(tenant string) (ids []string) {
	for id, s := range w.sites {
		if s.tenant == tenant {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func (r *SiteReconciler) loadSites() (map[string]site, error) {
	ids, err := r.Specs.IDs(kindDomain)
	if err != nil {
		return nil, err
	}
	out := map[string]site{}
	for _, id := range ids {
		var s agentv1.DomainSpec
		if ok, err := r.Specs.Get(kindDomain, id, &s); err != nil || !ok {
			return nil, fmt.Errorf("read stored site %s: %v", id, err)
		}
		out[id] = siteFromSpec(id, &s)
	}
	return out, nil
}

// load reads the stored specs of all tenants that weren't removed, and of all sites.
func (r *SiteReconciler) load() (*world, error) {
	sites, err := r.loadSites()
	if err != nil {
		return nil, err
	}
	ids, err := r.Specs.IDs(kindTenant)
	if err != nil {
		return nil, err
	}
	w := &world{accounts: map[string]webstack.Account{}, sites: sites}
	for _, id := range ids {
		if a, _ := r.Applied.Get(kindTenant, id); a.Deleted {
			continue
		}
		var s agentv1.TenantSpec
		if ok, err := r.Specs.Get(kindTenant, id, &s); err != nil || !ok {
			return nil, fmt.Errorf("read stored tenant %s: %v", id, err)
		}
		w.accounts[id] = accountFromSpec(id, &s)
	}
	return w, nil
}

// ── rendering one site

type rendered struct {
	edge, origin []byte // origin is nil for a site that the edge answers alone
	server       string // the origin's web server
	cached       bool
	conds        []*agentv1.Condition
}

// render makes the files of one site. noVarnish says why sites can't be cached, if they can't.
func (r *SiteReconciler) render(w *world, id string, noVarnish error) (rendered, error) {
	s, a := w.of(id)
	out := rendered{server: a.WebServer}
	note := func(typ, reason, msg string) { out.conds = append(out.conds, cond(typ, false, reason, msg)) }

	if s.Varnish && a.Varnish.Enabled && s.Served() {
		switch {
		case noVarnish != nil:
			note("Cache", "Unavailable", "Varnish isn't running on this server, so the site is served without the cache")
		case s.LimitsByAddress(a):
			note("Cache", "LimitsByAddress", "The site's Nginx rules let only some addresses in, so it is served without the cache")
		default:
			out.cached = true
		}
	}
	if s.Firewalled() {
		switch {
		case a.WebServer == webstack.Nginx:
			note("Firewall", "NeedsApache", "The firewall works with the Apache web server only, so the site is not protected")
		case !r.wafInstalled():
			note("Firewall", "NotInstalled", "The firewall isn't installed on this server, so the site is not protected")
			s.WAF = ""
		}
	}
	var err error
	if s.Served() {
		if out.origin, err = r.Paths.RenderOrigin(s, a); err != nil {
			return out, invalidSite(s.Name, err)
		}
	}
	if out.edge, err = r.Paths.RenderEdge(s, a, out.cached); err != nil {
		return out, invalidSite(s.Name, err)
	}
	return out, nil
}

func invalidSite(name string, err error) error {
	if errors.Is(err, webstack.ErrRules) {
		return fmt.Errorf("%w: the Nginx rules of %s: %v", ErrInvalidSpec, name, strings.TrimPrefix(err.Error(), webstack.ErrRules.Error()+": "))
	}
	return fmt.Errorf("%w: %s: %v", ErrInvalidSpec, name, err)
}

// ── switching over

type file struct {
	path string
	data []byte
}

// serve makes the web servers and Varnish serve these sites, and no longer serve the names
// in gone. It returns the rendered sites. On an error nothing has changed.
func (r *SiteReconciler) serve(ctx context.Context, w *world, ids, gone []string, shared bool) (map[string]rendered, error) {
	noVarnish := r.varnishUsable(ctx)
	if noVarnish != nil {
		r.Log.Warn("Varnish isn't usable; sites are served without it", "err", noVarnish)
	}
	out := map[string]rendered{}
	var origins, edges, none []file
	var oldEdges, oldOrigins []string
	if shared {
		for f, b := range r.shared() {
			origins = append(origins, file{f, b})
		}
	}
	for _, id := range ids {
		v, err := r.render(w, id, noVarnish)
		if err != nil {
			return nil, err
		}
		out[id] = v
		name := w.sites[id].Name
		edges = append(edges, file{r.Paths.EdgeFile(name), v.edge})
		for _, server := range []string{webstack.Apache, webstack.Nginx} {
			if f := r.Paths.OriginFile(server, name); v.origin != nil && server == v.server {
				origins = append(origins, file{f, v.origin})
			} else {
				oldOrigins = append(oldOrigins, f)
			}
		}
	}
	for _, name := range gone {
		oldEdges = append(oldEdges, r.Paths.EdgeFile(name))
		oldOrigins = append(oldOrigins, r.Paths.OriginFile(webstack.Apache, name), r.Paths.OriginFile(webstack.Nginx, name))
	}

	c := &change{fs: r.FS}
	touched := false // whether a server may have loaded something that has to go again
	err := func() error {
		// 1. The new origins. Nothing is sent there yet.
		changed, err := r.replace(ctx, c, origins, nil)
		touched = touched || changed
		if err != nil {
			return err
		}
		if changed && r.Settle > 0 {
			time.Sleep(r.Settle)
		}
		// 2. Varnish, which picks an account's origin.
		if noVarnish == nil {
			if err := r.activateVCL(ctx, c, r.varnishAccounts(w)); err != nil {
				return err
			}
			touched = true
		}
		// 3. The edge, which picks between Varnish and the origin.
		changed, err = r.replace(ctx, c, edges, oldEdges)
		touched = touched || changed
		if err != nil {
			return err
		}
		// 4. Origins that nothing uses any more.
		_, err = r.replace(ctx, c, none, oldOrigins)
		return err
	}()
	if err == nil {
		return out, nil
	}
	if uerr := r.putBack(ctx, c, touched, noVarnish == nil); uerr != nil {
		r.Log.Error("putting the web servers' configuration back", "err", uerr)
	}
	return nil, err
}

// replace writes and removes files, then has the servers they belong to test and load them.
func (r *SiteReconciler) replace(ctx context.Context, c *change, files []file, old []string) (changed bool, err error) {
	servers := map[string]bool{}
	note := func(f string, did bool) {
		if did {
			servers[r.serverOf(f)] = true
		}
	}
	for _, f := range files {
		did, err := c.write(f.path, f.data, 0o644)
		if err != nil {
			return true, err
		}
		note(f.path, did)
	}
	for _, f := range old {
		did, err := c.remove(f, 0o644)
		if err != nil {
			return true, err
		}
		note(f, did)
	}
	return len(servers) > 0, r.loadConfig(ctx, servers)
}

func (r *SiteReconciler) serverOf(file string) string {
	if strings.HasPrefix(file, r.Paths.NginxDir+"/") {
		return webstack.Nginx
	}
	return webstack.Apache
}

// putBack restores the files and has the servers load them. The old files worked before, so
// this is as sure as it gets.
func (r *SiteReconciler) putBack(ctx context.Context, c *change, touched, varnish bool) error {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	servers := map[string]bool{}
	for _, f := range c.done {
		if !strings.HasPrefix(f.path, r.Paths.VarnishDir+"/") {
			servers[r.serverOf(f.path)] = true
		}
	}
	err := c.undo()
	if !touched {
		return err
	}
	if varnish {
		if tenants, rerr := r.FS.ReadFile(r.Paths.TenantsVCLFile()); rerr == nil {
			err = errors.Join(err, hideTokens(r.useVCL(ctx, webstack.VCLName(tenants))))
		}
	}
	return errors.Join(err, r.loadConfig(ctx, servers))
}

var reNginxAt = regexp.MustCompile(` in \S*/origin/([a-z0-9.-]+)\.conf:([0-9]+)`)

// loadConfig has web servers test their configuration, all of them before any loads it.
func (r *SiteReconciler) loadConfig(ctx context.Context, servers map[string]bool) error {
	if servers[webstack.Nginx] {
		if err := r.run(ctx, "nginx", "-t", "-q"); err != nil {
			return fmt.Errorf("Nginx refused its configuration: %w", err)
		}
	}
	if servers[webstack.Apache] {
		if err := r.run(ctx, "httpd", "-t"); err != nil {
			return fmt.Errorf("Apache refused its configuration: %w", err)
		}
	}
	for _, s := range [][2]string{{webstack.Apache, "httpd.service"}, {webstack.Nginx, "nginx.service"}} {
		if servers[s[0]] {
			// A graceful reload; it only starts the server if it isn't running.
			if err := r.run(ctx, "systemctl", "reload-or-restart", s[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// Reload has Nginx load renewed certificates.
func (r *SiteReconciler) Reload(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loadConfig(ctx, map[string]bool{webstack.Nginx: true})
}

// varnishAccounts are all accounts with sites, also those that don't use the cache: then
// Varnish already knows where an account's sites are when the edge starts or stops
// sending them there.
func (r *SiteReconciler) varnishAccounts(w *world) []webstack.AccountVarnishConfig {
	var out []webstack.AccountVarnishConfig
	for id, a := range w.accounts {
		if len(w.sitesOf(id)) == 0 {
			continue
		}
		if err := a.Validate(); err != nil { // stored by another version; don't let it stop the others
			r.Log.Error("an account Varnish can't route", "account", id, "err", err)
			continue
		}
		out = append(out, webstack.AccountVarnishConfig{AccountID: id, WebServer: a.WebServer, VarnishSettings: a.Varnish})
	}
	return out
}

// ── one site

func (r *SiteReconciler) validate(id string, s *agentv1.DomainSpec, w *world, deleted bool) (site, error) {
	site := siteFromSpec(id, s)
	if err := site.Validate(); err != nil {
		return site, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	switch s.GetTls() {
	case agentv1.TLSMode_TLS_MODE_ACME_HTTP01, agentv1.TLSMode_TLS_MODE_UNSPECIFIED:
	default:
		return site, fmt.Errorf("%w: this agent supports only ACME HTTP-01 certificates", ErrInvalidSpec)
	}
	if deleted {
		return site, nil
	}
	if a, _ := r.Applied.Get(kindTenant, site.tenant); a.Deleted {
		return site, fmt.Errorf("%w: the tenant was removed", ErrInvalidSpec)
	}
	a, ok := w.accounts[site.tenant]
	if !ok {
		return site, errTenantPending
	}
	if a.UID != site.UID {
		return site, fmt.Errorf("%w: unix_uid does not match the tenant", ErrInvalidSpec)
	}
	// Another site on this node must not serve the same names.
	for oid, o := range w.sites {
		if oid == id {
			continue
		}
		for _, n := range o.Names() {
			if slices.Contains(site.Names(), n) {
				return site, fmt.Errorf("%w: %s is already served by another site on this node", ErrInvalidSpec, n)
			}
		}
	}
	return site, nil
}

// Apply converges one site and returns its conditions.
func (r *SiteReconciler) Apply(ctx context.Context, id string, spec *agentv1.DomainSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// A change that has begun is finished or taken back, also if the panel stops waiting.
	ctx = context.WithoutCancel(ctx)

	w, err := r.load()
	if err != nil {
		return nil, err
	}
	site, err := r.validate(id, spec, w, deleted)
	if err != nil {
		return nil, err
	}
	prev, hadPrev := w.sites[id]
	if deleted {
		return r.removeSite(ctx, w, id, site)
	}
	w.sites[id] = site
	account := w.accounts[site.tenant]
	if _, err := r.render(w, id, nil); err != nil { // before anything is touched
		return nil, err
	}
	units, err := r.wantUnits(account, w.sites)
	if err != nil {
		return nil, err
	}

	if err := r.prepareTenant(ctx, site.UID); err != nil {
		return nil, err
	}
	user, docroot := fmt.Sprintf("t%d", site.UID), r.Paths.Docroot(site.Site)
	// As the tenant: a symlink planted in the home can't make root write elsewhere.
	if err := r.run(ctx, "runuser", "-u", user, "--", "mkdir", "-p", "--", docroot); err != nil {
		return nil, err
	}
	if err := r.run(ctx, "runuser", "-u", user, "--", "find", docroot, "-maxdepth", "0", "-type", "d", "-empty",
		"-exec", "cp", "-n", "--", r.skelFile(), path.Join(docroot, "index.html"), ";"); err != nil {
		r.Log.Warn("could not place the default index page", "domain", site.Name, "err", err)
	}
	if err := r.Certs.Want(id, site.Name, site.Names()); err != nil {
		return nil, err
	}

	if _, err := r.startUnits(ctx, site.UID, units); err != nil { // Redis is reported with the account
		return nil, err
	}
	var gone []string
	if hadPrev && prev.Name != site.Name {
		gone = []string{prev.Name}
	}
	out, err := r.serve(ctx, w, []string{id}, gone, false)
	if err != nil {
		err = blameRules(err, site.Site)
		if !hadPrev { // no certificate for a site that isn't there
			err = errors.Join(err, r.Certs.Forget(id, site.Name))
		} else if !slices.Equal(prev.Names(), site.Names()) {
			err = errors.Join(err, r.Certs.Want(id, prev.Name, prev.Names()))
		}
		return nil, err
	}
	if err := r.Specs.Put(kindDomain, id, spec); err != nil {
		return nil, err
	}
	for _, name := range gone {
		if err := r.Certs.Forget(id, name); err != nil {
			return nil, err
		}
	}
	if err := r.dropUnits(ctx, site.UID, units); err != nil {
		return nil, err
	}
	if out[id].cached {
		// Pages from before the change.
		if err := r.clearCache(ctx, site.tenant, site.Names()...); err != nil {
			return nil, err
		}
	}

	ready := r.ready("Applied", "")
	if s, _ := w.of(id); s.Suspended {
		ready = r.ready("Suspended", "serving the suspended page")
	}
	return append([]*agentv1.Condition{ready}, out[id].conds...), nil
}

// blameRules tells apart what the customer has to fix from what a retry may: Nginx itself
// refused something in the rules that the panel's own check let through.
func blameRules(err error, s webstack.Site) error {
	m := reNginxAt.FindStringSubmatch(err.Error())
	if m == nil || m[1] != s.Name || s.NginxRules == "" {
		return err
	}
	msg := reNginxAt.ReplaceAllString(err.Error(), "")
	return fmt.Errorf("%w: the Nginx rules of %s: %s", ErrInvalidSpec, s.Name, msg)
}

func (r *SiteReconciler) removeSite(ctx context.Context, w *world, id string, site site) ([]*agentv1.Condition, error) {
	if prev, ok := w.sites[id]; ok {
		site = prev
	}
	delete(w.sites, id)
	if _, err := r.serve(ctx, w, nil, []string{site.Name}, false); err != nil {
		return nil, err
	}
	if err := r.Certs.Forget(id, site.Name); err != nil {
		return nil, err
	}
	if err := r.Specs.Delete(kindDomain, id); err != nil {
		return nil, err
	}
	var units []unit
	if a, ok := w.accounts[site.tenant]; ok {
		var err error
		if units, err = r.wantUnits(a, w.sites); err != nil {
			return nil, err
		}
	}
	if err := r.dropUnits(ctx, site.UID, units); err != nil {
		return nil, err
	}
	return []*agentv1.Condition{r.ready("Removed", "web server config removed; files in the tenant home are kept")}, nil
}

func (r *SiteReconciler) ready(reason, msg string) *agentv1.Condition {
	if r.DryRun {
		return cond("Ready", true, "DryRun", strings.TrimSpace("config rendered and logged; nothing was changed on this machine. "+msg))
	}
	return cond("Ready", true, reason, msg)
}

// ── one account

// ApplyTenant converges what an account's own settings change: its containers, its web
// server and its cache, for all of its sites. It stores the spec once it is in effect.
func (r *SiteReconciler) ApplyTenant(ctx context.Context, id string, spec *agentv1.TenantSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx = context.WithoutCancel(ctx)

	w, err := r.load()
	if err != nil {
		return nil, err
	}
	a := accountFromSpec(id, spec)
	if deleted {
		if err := r.dropUnits(ctx, a.UID, nil); err != nil {
			return nil, err
		}
		if err := r.FS.RemoveAll(r.Paths.TenantConf(a.UID)); err != nil {
			return nil, err
		}
		return nil, r.Specs.Put(kindTenant, id, spec)
	}
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	w.accounts[id] = a
	ids := w.sitesOf(id)
	for _, sid := range ids { // before anything is touched
		if _, err := r.render(w, sid, nil); err != nil {
			return nil, err
		}
	}
	units, err := r.wantUnits(a, w.sites)
	if err != nil {
		return nil, err
	}
	if !a.Suspended {
		if err := r.prepareTenant(ctx, a.UID); err != nil {
			return nil, err
		}
	}
	redis, err := r.startUnits(ctx, a.UID, units)
	if err != nil {
		return nil, err
	}
	var out map[string]rendered
	if len(ids) > 0 {
		if out, err = r.serve(ctx, w, ids, nil, false); err != nil {
			return nil, err
		}
	}
	if err := r.Specs.Put(kindTenant, id, spec); err != nil {
		return nil, err
	}
	if err := r.dropUnits(ctx, a.UID, units); err != nil {
		return nil, err
	}

	var conds []*agentv1.Condition
	cached := false
	for _, v := range out {
		cached = cached || v.cached
	}
	if cached {
		if err := r.clearCache(ctx, id); err != nil {
			return nil, err
		}
	}
	if a.Varnish.Enabled && len(ids) > 0 && !cached && !a.Suspended {
		msg := "None of the account's sites uses the cache"
		if err := r.varnishUsable(ctx); err != nil {
			msg = "Varnish isn't running on this server, so the sites are served without the cache"
		}
		conds = append(conds, cond("Cache", false, "NotInUse", msg))
	}
	switch {
	case redis != nil:
		conds = append(conds, cond("Redis", false, "NotRunning", "Redis didn't start: "+redis.Error()))
	case a.RedisMB > 0 && !a.Suspended:
		conds = append(conds, cond("Redis", true, "Running", ""))
	}
	return conds, nil
}

// ── the whole node

// ConvergeAll brings the whole node to its stored state. It runs when the agent starts, which
// is also what moves a server from the web stack of an older agent to this one, and every
// hour. A tenant with a problem keeps what it had and doesn't hold up the others.
func (r *SiteReconciler) ConvergeAll(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, err := r.load()
	if err != nil {
		return err
	}
	if err := r.checkRecords(w); err != nil {
		return err
	}
	if err := r.basics(ctx); err != nil {
		return err
	}
	var errs error
	fail := func(tenant string, err error) {
		r.Log.Error("bringing a tenant to its stored state", "tenant", tenant, "err", err)
		errs = errors.Join(errs, fmt.Errorf("tenant %s: %w", tenant, err))
	}
	var good, ids []string
	units := map[string][]unit{}
	for _, id := range slices.Sorted(maps.Keys(w.accounts)) {
		err := func() error {
			a := w.accounts[id]
			if err := a.Validate(); err != nil {
				return err
			}
			for _, sid := range w.sitesOf(id) {
				if _, err := r.render(w, sid, nil); err != nil {
					return err
				}
				s := w.sites[sid]
				if err := r.Certs.Want(sid, s.Name, s.Names()); err != nil { // Nginx won't load a vhost without one
					return err
				}
			}
			want, err := r.wantUnits(a, w.sites)
			if err != nil {
				return err
			}
			if !a.Suspended && len(w.sitesOf(id)) > 0 {
				if err := r.prepareTenant(ctx, a.UID); err != nil {
					return err
				}
			}
			units[id] = want
			_, err = r.startUnits(ctx, a.UID, want)
			return err
		}()
		if err != nil {
			fail(id, err)
			continue
		}
		good = append(good, id)
		ids = append(ids, w.sitesOf(id)...)
	}
	if _, err := r.serve(ctx, w, ids, nil, true); err != nil {
		// One of them is in the way of all: find out which, by doing them one at a time.
		r.Log.Warn("converging all sites at once failed; trying tenant by tenant", "err", err)
		if _, err := r.serve(ctx, w, nil, nil, true); err != nil {
			return errors.Join(errs, err)
		}
		good = slices.DeleteFunc(good, func(id string) bool {
			_, err := r.serve(ctx, w, w.sitesOf(id), nil, false)
			if err != nil {
				fail(id, err)
			}
			return err != nil
		})
	}
	for _, id := range good {
		if err := r.dropUnits(ctx, w.accounts[id].UID, units[id]); err != nil {
			fail(id, err)
		}
	}
	return errors.Join(errs, r.tidy())
}

// checkRecords fails if the node serves sites it has no record of. A removed site leaves no
// file behind, as its record goes last. So records are missing, from a damaged disk say, and
// going on would take those sites down.
func (r *SiteReconciler) checkRecords(w *world) error {
	known := map[string]bool{}
	for _, s := range w.sites {
		known[s.Name] = true
	}
	for _, pattern := range r.vhostPatterns() {
		files, err := r.FS.Glob(pattern)
		if err != nil {
			return err
		}
		for _, f := range files {
			b, err := r.FS.ReadFile(f)
			if err == nil && !known[strings.TrimSuffix(path.Base(f), ".conf")] && bytes.HasPrefix(b, []byte("# Managed by panel-agent.")) {
				return fmt.Errorf("%s is served, but this node has no record of the site; nothing was changed. Save its account's settings in the panel, or delete the file if the site is gone", f)
			}
		}
	}
	return nil
}

func (r *SiteReconciler) vhostPatterns() []string {
	return []string{r.Paths.EdgeFile("*"), r.Paths.OriginFile(webstack.Nginx, "*"), r.Paths.OriginFile(webstack.Apache, "*")}
}

// tidy removes temporary files a crash left behind.
func (r *SiteReconciler) tidy() error {
	for _, pattern := range r.vhostPatterns() {
		tmp, err := r.FS.Glob(path.Join(path.Dir(pattern), tmpPrefix+"*"))
		if err != nil {
			return err
		}
		for _, f := range tmp { // nothing else writes here while r.mu is held
			if err := r.FS.RemoveAll(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// Run converges the node now and then every hour, until ctx ends.
func (r *SiteReconciler) Run(ctx context.Context) {
	for {
		if err := r.ConvergeAll(ctx); err != nil && ctx.Err() == nil {
			r.Log.Error("converging the web stack", "err", err)
		} else if err == nil {
			r.Log.Info("the web stack is up to date") // setup.sh waits for one of the two
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
