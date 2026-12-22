package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jobaid/UltraPanel/internal/webstack"
)

// useVCL makes the agent's VCL the active one in the running Varnish. It asks every time:
// a restarted Varnish starts with whatever its unit names.
func (r *SiteReconciler) useVCL(ctx context.Context) error {
	name := webstack.VCLName()
	out, err := r.Runner.Run(ctx, []string{"varnishadm", "vcl.list"})
	if errors.Is(err, ErrDryRun) {
		return nil
	}
	if err != nil {
		return err
	}
	loaded := false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line) // "active auto warm 0 name", or "available ..."
		for _, w := range f {
			if w != name {
				continue
			}
			if f[0] == "active" {
				return nil
			}
			loaded = true
		}
	}
	if !loaded {
		if err := r.run(ctx, "varnishadm", "vcl.load", name, r.Paths.VCLFile); err != nil {
			return err
		}
	}
	return r.run(ctx, "varnishadm", "vcl.use", name)
}

// clearCache drops everything Varnish holds for the site's names.
func (r *SiteReconciler) clearCache(ctx context.Context, site webstack.Site) error {
	for _, n := range append([]string{site.Name}, site.Aliases...) {
		if err := r.run(ctx, "varnishadm", "ban", "obj.http.X-Cache-Host", "==", n); err != nil {
			return fmt.Errorf("clear the cache of %s: %w", n, err)
		}
	}
	return nil
}
