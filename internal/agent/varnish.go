package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

// keepVCLs is how many configurations stay loaded besides the active one.
const keepVCLs = 2

// varnishUsable reports whether Varnish answers. If it doesn't, sites are served directly.
func (r *SiteReconciler) varnishUsable(ctx context.Context) error {
	_, err := r.output(ctx, "varnishadm", "vcl.list")
	return err
}

// rePurgeTokens finds purge tokens in Varnish's messages, which quote the line they are about.
var rePurgeTokens = regexp.MustCompile(`[0-9a-f]{32,}`)

// activateVCL makes Varnish route these accounts. It checks the new configuration before
// Varnish sees it, loads it beside the active one and then switches: no restart, and
// everything cached stays.
func (r *SiteReconciler) activateVCL(ctx context.Context, c *change, accounts []webstack.AccountVarnishConfig) error {
	tenants, err := webstack.RenderTenantsVCL(accounts)
	if err != nil {
		return err
	}
	master, err := c.write(r.Paths.VCLFile(), webstack.VCL, 0o644)
	if err != nil {
		return err
	}
	changed, err := c.write(r.Paths.TenantsVCLFile(), tenants, 0o640) // it holds the purge tokens
	if err != nil {
		return err
	}
	if changed {
		if err := r.run(ctx, "chgrp", "varnish", r.Paths.TenantsVCLFile()); err != nil {
			return err
		}
	}
	if master || changed {
		if err := r.run(ctx, "varnishd", "-C", "-f", r.Paths.VCLFile()); err != nil {
			return hideTokens(err)
		}
	}
	return hideTokens(r.useVCL(ctx, webstack.VCLName(tenants)))
}

func hideTokens(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("Varnish refused its configuration: " + rePurgeTokens.ReplaceAllString(err.Error(), "(hidden)"))
}

// useVCL makes the configuration on disk the active one, under this name. It asks every
// time: a restarted Varnish starts with the same content but another name.
func (r *SiteReconciler) useVCL(ctx context.Context, name string) error {
	out, err := r.output(ctx, "varnishadm", "vcl.list")
	if err != nil {
		return err
	}
	active, others := "", []string{} // the agent's own, oldest first
	for line := range strings.Lines(out) {
		f := strings.Fields(line) // "active auto warm 0 name", or "available ..."
		if len(f) < 2 {
			continue
		}
		n := f[len(f)-1]
		if f[0] == "active" {
			active = n
		} else if f[0] == "available" && strings.HasPrefix(n, webstack.VCLPrefix) {
			others = append(others, n)
		}
	}
	if active == name {
		return nil
	}
	if !slices.Contains(others, name) {
		if err := r.run(ctx, "varnishadm", "vcl.load", name, r.Paths.VCLFile()); err != nil {
			return err
		}
	}
	if err := r.run(ctx, "varnishadm", "vcl.use", name); err != nil {
		return err
	}
	others = slices.DeleteFunc(others, func(n string) bool { return n == name })
	if strings.HasPrefix(active, webstack.VCLPrefix) {
		others = append(others, active) // the newest of the old ones
	}
	for i := 0; i < len(others)-keepVCLs; i++ {
		if err := r.run(ctx, "varnishadm", "vcl.discard", others[i]); err != nil {
			r.Log.Warn("discard an old Varnish configuration", "name", others[i], "err", err)
		}
	}
	return nil
}

// clearCache drops what Varnish holds for an account, or for some of its host names only.
func (r *SiteReconciler) clearCache(ctx context.Context, account string, hosts ...string) error {
	ban := []string{"varnishadm", "ban", "obj.http.X-Account", "==", account}
	if len(hosts) == 0 {
		return r.run(ctx, ban...)
	}
	for _, h := range hosts {
		if err := r.run(ctx, append(slices.Clone(ban), "&&", "obj.http.X-Host", "==", h)...); err != nil {
			return fmt.Errorf("clear the cache of %s: %w", h, err)
		}
	}
	return nil
}

// Errors of Purge that are the caller's fault.
var (
	ErrNoCache  = errors.New("the account's cache is off")
	ErrBadPurge = errors.New("bad clear request")
)

// Purge drops cached pages of one tenant. The request goes the same way as one from the
// tenant's own site: over HTTP with the account's token, so Varnish itself keeps it to the
// account's pages. It reports whether this was a dry run.
func (r *SiteReconciler) Purge(ctx context.Context, req *agentv1.PurgeVarnishCacheRequest) (dry bool, err error) {
	var t agentv1.TenantSpec
	ok, err := r.Specs.Get(kindTenant, req.GetTenantResourceId(), &t)
	if err != nil {
		return false, err
	}
	if a, _ := r.Applied.Get(kindTenant, req.GetTenantResourceId()); !ok || a.Deleted || !t.GetVarnish().GetEnabled() || t.GetVarnish().GetPurgeToken() == "" {
		return false, ErrNoCache
	}
	// All names of the site: each has pages of its own.
	hosts := []string{""}
	if h := req.GetHost(); h != "" {
		sites, err := r.loadSites()
		if err != nil {
			return false, err
		}
		hosts = nil
		for _, s := range sites {
			if s.tenant == req.GetTenantResourceId() && slices.Contains(s.Names(), h) {
				hosts = s.Names()
			}
		}
		if hosts == nil {
			return false, fmt.Errorf("%w: %q isn't one of this account's sites", ErrBadPurge, h)
		}
	}
	method, url, header, value, needHost := "BAN", "/", "", "", true
	switch v := req.GetTarget().(type) {
	case *agentv1.PurgeVarnishCacheRequest_Url:
		if !webstack.ValidPurgeURL(v.Url) {
			return false, fmt.Errorf("%w: not an address of a page", ErrBadPurge)
		}
		method, url = "PURGE", v.Url
	case *agentv1.PurgeVarnishCacheRequest_UrlPattern:
		if !webstack.ValidPurgePattern(v.UrlPattern) {
			return false, fmt.Errorf("%w: not a pattern that starts with ^/", ErrBadPurge)
		}
		header, value = "X-Ban-Url", v.UrlPattern
	case *agentv1.PurgeVarnishCacheRequest_Tags:
		if !webstack.ValidCacheTags(v.Tags.GetTags()) {
			return false, fmt.Errorf("%w: not cache tags", ErrBadPurge)
		}
		// Tags belong to the content, which can be on every site of the account.
		header, value, needHost, hosts = "X-Ban-Tags", strings.Join(v.Tags.GetTags(), " "), false, []string{""}
	case *agentv1.PurgeVarnishCacheRequest_Everything:
		if !v.Everything {
			return false, fmt.Errorf("%w: nothing to clear", ErrBadPurge)
		}
		header, needHost = "X-Ban-Host", false
	default:
		return false, fmt.Errorf("%w: nothing to clear", ErrBadPurge)
	}
	if needHost && hosts[0] == "" {
		return false, fmt.Errorf("%w: which site?", ErrBadPurge)
	}
	if r.DryRun {
		r.Log.Info("dry-run purge", "account", req.GetTenantResourceId(), "method", method, "url", url, "hosts", hosts)
		return true, nil
	}
	for _, h := range hosts {
		hr, err := http.NewRequestWithContext(ctx, method, r.VarnishURL, nil)
		if err != nil {
			return false, err
		}
		hr.URL.Opaque = url // as typed: Varnish compares it with the address visitors sent
		if h != "" {
			hr.Host = h
		}
		hr.Header.Set("X-UltraPanel-Account", req.GetTenantResourceId())
		hr.Header.Set("X-UltraPanel-Purge", t.GetVarnish().GetPurgeToken())
		if header == "X-Ban-Host" {
			value = h
		}
		if value != "" {
			hr.Header.Set(header, value)
		}
		cl := http.Client{Timeout: 5 * time.Second}
		resp, err := cl.Do(hr)
		if err != nil {
			return false, errors.New("Varnish doesn't answer on this server")
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("Varnish answered %d", resp.StatusCode)
		}
	}
	return false, nil
}
