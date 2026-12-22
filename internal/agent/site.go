package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"sync"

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
)

// wafRotate: the web server keeps the logs open, so they are copied and emptied.
const wafRotate = `%s {
	su %s %s
	daily
	rotate 14
	maxsize 50M
	copytruncate
	compress
	missingok
	notifempty
}
`

// errTenantPending is transient: the master retries until the tenant has been applied.
var errTenantPending = errors.New("the site's tenant has not been set up on this node yet")

// SiteReconciler converges one domain: docroot, OLS vhost, the tenant's lsphp
// container (rootless Podman Quadlet) and the certificate, then regenerates the
// node-wide OLS listener section from every stored site and reloads OLS gracefully.
type SiteReconciler struct {
	Paths    webstack.Paths
	Runner   Runner
	FS       HostFS
	Specs    *SpecStore
	Applied  *AppliedStore
	Certs    *CertManager
	StateDir string // for php-units.json
	OLSUser  string // nobody
	OLSGroup string // nobody
	DryRun   bool
	Log      *slog.Logger

	mu sync.Mutex // node-wide: the listener section is rendered from all sites
}

func (r *SiteReconciler) skelFile() string {
	return path.Join(path.Dir(r.Paths.SuspendedDir), "skel", "index.html")
}

// Init writes the node-wide pieces once at startup: the listeners' fallback certificate,
// the default index page, the page shown for suspended sites, the VCL (loaded into
// Varnish when a site needs it), and the firewall's settings with their log rotation.
func (r *SiteReconciler) Init() error {
	cert, key := r.Paths.DefaultCertFiles()
	if err := EnsureDefaultCert(r.FS, cert, key); err != nil {
		return err
	}
	if err := r.FS.WriteFile(r.skelFile(), []byte(skelIndex), 0o644); err != nil {
		return err
	}
	if err := r.FS.WriteFile(r.Paths.VCLFile, webstack.VCL, 0o644); err != nil {
		return err
	}
	if err := r.FS.WriteFile(r.Paths.WAFConfFile(), webstack.WAFConf, 0o644); err != nil {
		return err
	}
	rotate := fmt.Sprintf(wafRotate, path.Join(r.Paths.LogDir, "*.firewall.log"), r.OLSUser, r.OLSGroup)
	if err := r.FS.WriteFile("/etc/logrotate.d/ultrapanel-firewall", []byte(rotate), 0o644); err != nil {
		return err
	}
	return r.FS.WriteFile(path.Join(r.Paths.SuspendedDir, "index.html"), []byte(suspendedIndex), 0o644)
}

// wafInstalled: the module only logs a missing or broken rules file, so look for the files.
func (r *SiteReconciler) wafInstalled() bool {
	return r.DryRun || !slices.ContainsFunc(r.Paths.WAFFiles(), func(f string) bool { return !r.FS.Exists(f) })
}

func (r *SiteReconciler) run(ctx context.Context, argv ...string) error {
	if _, err := r.Runner.Run(ctx, argv); err != nil && !errors.Is(err, ErrDryRun) {
		return err
	}
	return nil
}

func siteFromSpec(id string, s *agentv1.DomainSpec) webstack.Site {
	return webstack.Site{
		ID: id, UID: s.GetUnixUid(), Name: s.GetName(), Aliases: s.GetAliases(), Docroot: s.GetDocroot(),
		PHPVersion: s.GetPhpVersion(), HSTS: s.GetHsts(), RedirectTo: s.GetRedirectTo(), Suspended: s.GetSuspended(),
		Varnish: s.GetVarnish(), WAF: s.GetWaf(), WAFExcept: s.GetWafExceptions(),
	}
}

func (r *SiteReconciler) validate(id string, s *agentv1.DomainSpec, deleted bool) (webstack.Site, error) {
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
	var tenant agentv1.TenantSpec
	ok, err := r.Specs.Get(kindTenant, s.GetTenantResourceId(), &tenant)
	if err != nil {
		return site, err
	}
	if !ok {
		return site, errTenantPending
	}
	if a, _ := r.Applied.Get(kindTenant, s.GetTenantResourceId()); a.Deleted {
		return site, fmt.Errorf("%w: the tenant was removed", ErrInvalidSpec)
	}
	if tenant.GetUnixUid() != s.GetUnixUid() {
		return site, fmt.Errorf("%w: unix_uid does not match the tenant", ErrInvalidSpec)
	}
	return site, nil
}

// Apply converges the site and returns its conditions.
func (r *SiteReconciler) Apply(ctx context.Context, id string, spec *agentv1.DomainSpec, deleted bool) ([]*agentv1.Condition, error) {
	site, err := r.validate(id, spec, deleted)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	sites, err := r.loadSites()
	if err != nil {
		return nil, err
	}
	prev, hadPrev := sites[id]

	if deleted {
		if hadPrev {
			site = prev
		}
		if err := r.FS.RemoveAll(r.Paths.VhconfDir(site.Name)); err != nil {
			return nil, err
		}
		if err := r.Certs.Forget(id, site.Name); err != nil {
			return nil, err
		}
		if err := r.Specs.Delete(kindDomain, id); err != nil {
			return nil, err
		}
		delete(sites, id)
		if err := r.syncPHP(ctx, site.UID, sites); err != nil {
			return nil, err
		}
		if err := r.writeListenersAndReload(ctx, sites); err != nil {
			return nil, err
		}
		return []*agentv1.Condition{r.ready("Removed", "web server config removed; files in the tenant home are kept")}, nil
	}

	// Another site on this node must not serve the same names.
	names := append([]string{site.Name}, site.Aliases...)
	for oid, o := range sites {
		if oid == id {
			continue
		}
		for _, n := range append([]string{o.Name}, o.Aliases...) {
			if slices.Contains(names, n) {
				return nil, fmt.Errorf("%w: %s is already served by another site on this node", ErrInvalidSpec, n)
			}
		}
	}
	if hadPrev && prev.Name != site.Name { // renamed: drop the old vhost and certificate
		if err := r.FS.RemoveAll(r.Paths.VhconfDir(prev.Name)); err != nil {
			return nil, err
		}
		if err := r.Certs.Forget(id, prev.Name); err != nil {
			return nil, err
		}
	}

	user := fmt.Sprintf("t%d", site.UID)
	docroot := path.Join(r.Paths.Home(site.UID), site.Docroot)
	// As the tenant: a symlink planted in the home can't make root write elsewhere.
	if err := r.run(ctx, "runuser", "-u", user, "--", "mkdir", "-p", "--", docroot); err != nil {
		return nil, err
	}
	if err := r.run(ctx, "runuser", "-u", user, "--", "find", docroot, "-maxdepth", "0", "-type", "d", "-empty",
		"-exec", "cp", "-n", "--", r.skelFile(), path.Join(docroot, "index.html"), ";"); err != nil {
		r.Log.Warn("could not place the default index page", "domain", site.Name, "err", err)
	}
	if err := r.run(ctx, "install", "-d", "-m", "0750", "-o", r.OLSUser, "-g", r.OLSGroup, r.Paths.LogDir); err != nil {
		return nil, err
	}

	if err := r.Certs.Want(id, site.Name, names); err != nil {
		return nil, err
	}
	// render is the site as this node can serve it: without the firewall if that isn't here.
	render, noWAF := site, site.Firewalled() && !r.wafInstalled()
	if noWAF {
		render.WAF = ""
		r.Log.Warn("the firewall isn't installed; serving the site without it", "domain", site.Name)
	} else if site.Firewalled() {
		// As the web server's user, who writes it (and owns the folder).
		if err := r.run(ctx, "runuser", "-u", r.OLSUser, "--", "touch", "--", r.Paths.WAFLog(site.Name)); err != nil {
			return nil, err
		}
	}
	// Without a working Varnish the site is served directly, so a node that has none can't
	// take it down or hold up a move. The first clear also proves Varnish answers.
	var cacheErr error
	if site.Cached() {
		if cacheErr = r.useVCL(ctx); cacheErr == nil {
			cacheErr = r.clearCache(ctx, site)
		}
		if cacheErr != nil {
			r.Log.Warn("Varnish isn't usable; serving the site without it", "domain", site.Name, "err", cacheErr)
		}
		origin, err := r.Paths.RenderOrigin(render)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
		}
		if err := r.FS.WriteFile(r.Paths.OriginConfFile(site.Name), origin, 0o644); err != nil {
			return nil, err
		}
	}
	vhconf, err := r.Paths.RenderVhconf(render, cacheErr == nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if err := r.FS.WriteFile(r.Paths.VhconfFile(site.Name), vhconf, 0o644); err != nil {
		return nil, err
	}
	if err := r.Specs.Put(kindDomain, id, spec); err != nil {
		return nil, err
	}
	sites[id] = site
	if err := r.syncPHP(ctx, site.UID, sites); err != nil {
		return nil, err
	}
	if err := r.writeListenersAndReload(ctx, sites); err != nil {
		return nil, err
	}
	if !site.Cached() {
		if err := r.FS.RemoveAll(r.Paths.OriginConfFile(site.Name)); err != nil {
			return nil, err
		}
	} else if cacheErr == nil {
		// Again, for pages the old configuration made since the first clear.
		if err := r.clearCache(ctx, site); err != nil {
			return nil, err
		}
	}

	var conds []*agentv1.Condition
	switch {
	case r.DryRun:
		conds = append(conds, r.ready("DryRun", "config rendered and logged; nothing was changed on this machine"))
	case site.Suspended:
		conds = append(conds, r.ready("Suspended", "serving the suspended page"))
	default:
		conds = append(conds, r.ready("Applied", ""))
	}
	if cacheErr != nil {
		conds = append(conds, cond("Cache", false, "Unavailable", "Varnish isn't running on this server, so the site is served without the cache"))
	}
	if noWAF {
		conds = append(conds, cond("Firewall", false, "NotInstalled", "The firewall isn't installed on this server, so the site is not protected"))
	}
	return conds, nil
}

func (r *SiteReconciler) ready(reason, msg string) *agentv1.Condition {
	if r.DryRun && reason != "DryRun" {
		reason, msg = "DryRun", msg+" (dry run)"
	}
	return cond("Ready", true, reason, msg)
}

// loadSites reads every stored domain spec.
func (r *SiteReconciler) loadSites() (map[string]webstack.Site, error) {
	ids, err := r.Specs.IDs(kindDomain)
	if err != nil {
		return nil, err
	}
	out := map[string]webstack.Site{}
	for _, id := range ids {
		var s agentv1.DomainSpec
		if ok, err := r.Specs.Get(kindDomain, id, &s); err != nil || !ok {
			return nil, fmt.Errorf("read stored site %s: %v", id, err)
		}
		out[id] = siteFromSpec(id, &s)
	}
	return out, nil
}

func (r *SiteReconciler) writeListenersAndReload(ctx context.Context, sites map[string]webstack.Site) error {
	list := make([]webstack.Site, 0, len(sites))
	waf := r.wafInstalled()
	for _, s := range sites {
		if !waf {
			s.WAF = ""
		}
		list = append(list, s)
	}
	managed, err := r.Paths.RenderManaged(list)
	if err != nil {
		return err
	}
	existing, err := r.FS.ReadFile(r.Paths.HTTPDConfig())
	if err != nil {
		if !r.DryRun {
			return fmt.Errorf("OpenLiteSpeed config %s: %w (is OpenLiteSpeed installed?)", r.Paths.HTTPDConfig(), err)
		}
		existing = nil
	}
	next, err := webstack.SpliceManaged(existing, managed)
	if err != nil {
		return err
	}
	if !bytes.Equal(existing, next) {
		if err := r.FS.WriteFile(r.Paths.HTTPDConfig(), next, 0o644); err != nil {
			return err
		}
	}
	return r.Reload(ctx)
}

// Reload asks OpenLiteSpeed for a graceful restart (also used after certificate renewals).
func (r *SiteReconciler) Reload(ctx context.Context) error {
	return r.run(ctx, path.Join(r.Paths.OLSRoot, "bin/lswsctrl"), "reload")
}

// ── per-tenant lsphp containers

func (r *SiteReconciler) unitsFile() string { return filepath.Join(r.StateDir, "php-units.json") }

func (r *SiteReconciler) loadUnits() (map[uint32][]string, error) {
	units := map[uint32][]string{}
	b, err := os.ReadFile(r.unitsFile())
	if errors.Is(err, os.ErrNotExist) {
		return units, nil
	}
	if err != nil {
		return nil, err
	}
	return units, json.Unmarshal(b, &units)
}

func (r *SiteReconciler) saveUnits(units map[uint32][]string) error {
	b, _ := json.Marshal(units)
	tmp := r.unitsFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.unitsFile())
}

// userSystemctl is the start of a command for the tenant's own service manager.
func userSystemctl(uid uint32) []string {
	return []string{"runuser", "-u", fmt.Sprintf("t%d", uid), "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid), "systemctl", "--user"}
}

// syncPHP starts the lsphp containers the tenant's sites need and removes the ones
// no site uses any more.
func (r *SiteReconciler) syncPHP(ctx context.Context, uid uint32, sites map[string]webstack.Site) error {
	var want []string
	for _, s := range sites {
		if s.UID == uid && s.PHPVersion != "" && !s.Suspended && !slices.Contains(want, s.PHPVersion) {
			want = append(want, s.PHPVersion)
		}
	}
	sort.Strings(want)
	units, err := r.loadUnits()
	if err != nil {
		return err
	}
	have := units[uid]
	// Not systemctl -M: it hands its output pipes to the system bus, and SELinux doesn't let
	// the bus receive a service's pipes.
	systemctl := func(args ...string) error {
		return r.run(ctx, append(userSystemctl(uid), args...)...)
	}

	if len(want) > 0 {
		sock := r.Paths.PHPSocketDir(uid)
		// systemd-tmpfiles also makes the folder after a restart, and gives it its SELinux
		// label, without which the container can't write there.
		conf := fmt.Sprintf("/etc/tmpfiles.d/ultrapanel-php-%d.conf", uid)
		line := fmt.Sprintf("d %s 0750 %d %s -\n", sock, uid, r.OLSGroup)
		if err := r.FS.WriteFile(conf, []byte(line), 0o644); err != nil {
			return err
		}
		if err := r.run(ctx, "systemd-tmpfiles", "--create", conf); err != nil {
			return err
		}
	}
	// Recorded before anything starts: if a start fails halfway, a later suspension or removal
	// must still know what to stop.
	known := slices.Clone(have)
	for _, v := range want {
		if !slices.Contains(known, v) {
			known = append(known, v)
		}
	}
	if len(known) != len(have) {
		units[uid] = known
		if err := r.saveUnits(units); err != nil {
			return err
		}
	}
	var changed []string
	for _, v := range want {
		unit, err := r.Paths.RenderLSPHPQuadlet(uid, v)
		if err != nil {
			return err
		}
		file := r.Paths.QuadletFile(uid, v)
		if old, err := r.FS.ReadFile(file); err != nil || !bytes.Equal(old, unit) {
			if err := r.FS.WriteFile(file, unit, 0o644); err != nil {
				return err
			}
			changed = append(changed, v)
		}
	}
	var removed []string
	for _, v := range have {
		if !slices.Contains(want, v) {
			removed = append(removed, v)
		}
	}
	if len(changed) == 0 && len(removed) == 0 {
		// Nothing changed in the units; make sure they run (no-op if they do).
		for _, v := range want {
			if err := systemctl("start", webstack.LSPHPUnit(v)+".service"); err != nil {
				return err
			}
		}
		return nil
	}
	for _, v := range removed {
		if err := systemctl("stop", webstack.LSPHPUnit(v)+".service"); err != nil {
			r.Log.Warn("stop lsphp", "uid", uid, "version", v, "err", err)
		}
		if err := r.FS.RemoveAll(r.Paths.QuadletFile(uid, v)); err != nil {
			return err
		}
	}
	// The files are how the next try sees what changed: without them it writes and restarts again.
	retry := func(err error) error {
		for _, v := range changed {
			if rerr := r.FS.RemoveAll(r.Paths.QuadletFile(uid, v)); rerr != nil {
				r.Log.Warn("remove lsphp unit", "uid", uid, "version", v, "err", rerr)
			}
		}
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return retry(err)
	}
	for _, v := range want {
		verb := "start"
		if slices.Contains(changed, v) && slices.Contains(have, v) {
			verb = "restart"
		}
		if err := systemctl(verb, webstack.LSPHPUnit(v)+".service"); err != nil {
			return retry(err)
		}
	}
	if len(want) == 0 {
		delete(units, uid)
		if err := r.FS.RemoveAll(fmt.Sprintf("/etc/tmpfiles.d/ultrapanel-php-%d.conf", uid)); err != nil {
			return err
		}
	} else {
		units[uid] = want
	}
	return r.saveUnits(units)
}
