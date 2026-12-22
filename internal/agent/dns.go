package agent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/dnszone"
)

const kindDNSZone = "dns_zone"

// DNSReconciler makes this node the primary for the panel's zones (ADR-009): one BIND
// zone file per zone, a named.conf include that declares them, and an RFC 9432 catalog
// zone listing them, which the secondaries follow. Transfers and NOTIFY to the
// secondaries are set once in named.conf's options, not here.
type DNSReconciler struct {
	Dir    string // zone files, e.g. /var/named/ultrapanel
	Conf   string // the include named.conf loads, e.g. /etc/named/ultrapanel.conf
	Runner Runner
	FS     HostFS
	Specs  *SpecStore
	DryRun bool

	mu sync.Mutex // node-wide: the include and the catalog list every zone
}

func (r *DNSReconciler) run(ctx context.Context, argv ...string) error {
	if _, err := r.Runner.Run(ctx, argv); err != nil && !errors.Is(err, ErrDryRun) {
		return err
	}
	return nil
}

// Init writes the include and an empty catalog when they're missing, so named can
// start before the first zone arrives.
func (r *DNSReconciler) Init() error {
	if r.FS.Exists(r.Conf) {
		return nil
	}
	members, err := r.members()
	if err != nil {
		return err
	}
	return r.writeMembers(members)
}

// members maps each stored zone's resource id to its name.
func (r *DNSReconciler) members() (map[string]string, error) {
	ids, err := r.Specs.IDs(kindDNSZone)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, id := range ids {
		var s agentv1.DNSZoneSpec
		if ok, err := r.Specs.Get(kindDNSZone, id, &s); err != nil || !ok {
			return nil, fmt.Errorf("read stored zone %s: %v", id, err)
		}
		out[id] = strings.TrimSuffix(s.GetOrigin(), ".")
	}
	return out, nil
}

func (r *DNSReconciler) writeMembers(members map[string]string) error {
	file := dnszone.ZoneFile(r.Dir, dnszone.CatalogZone)
	prev, _ := r.FS.ReadFile(file)
	// Secondaries only pick up a catalog whose serial went up.
	serial := max(dnszone.CatalogSerial(prev)+1, uint32(time.Now().Unix()))
	if err := r.FS.WriteFile(file, dnszone.RenderCatalog(serial, members), 0o644); err != nil {
		return err
	}
	origins := make([]string, 0, len(members))
	for _, o := range members {
		origins = append(origins, o)
	}
	return r.FS.WriteFile(r.Conf, dnszone.RenderConf(r.Dir, origins), 0o644)
}

// reconfig makes named load the include again (zones added or removed) and the new
// catalog, which NOTIFYs the secondaries.
func (r *DNSReconciler) reconfig(ctx context.Context) error {
	if err := r.run(ctx, "rndc", "reconfig"); err != nil {
		return err
	}
	return r.run(ctx, "rndc", "reload", dnszone.CatalogZone)
}

// Apply converges one zone. The spec is checked again here: the zone file must never
// carry something the panel's checks would refuse.
func (r *DNSReconciler) Apply(ctx context.Context, id string, spec *agentv1.DNSZoneSpec, deleted bool) ([]*agentv1.Condition, error) {
	origin := strings.TrimSuffix(strings.ToLower(spec.GetOrigin()), ".")
	if !dnszone.ValidOrigin(origin) {
		return nil, fmt.Errorf("%w: %q is not a zone name", ErrInvalidSpec, spec.GetOrigin())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	members, err := r.members()
	if err != nil {
		return nil, err
	}
	prev, had := members[id]

	if deleted {
		if had {
			origin = prev
		}
		if err := r.FS.RemoveAll(dnszone.ZoneFile(r.Dir, origin)); err != nil {
			return nil, err
		}
		delete(members, id)
		if err := r.writeMembers(members); err != nil {
			return nil, err
		}
		if err := r.reconfig(ctx); err != nil {
			return nil, err
		}
		if err := r.Specs.Delete(kindDNSZone, id); err != nil {
			return nil, err
		}
		return []*agentv1.Condition{r.ready("Removed", "zone removed here and from the catalog")}, nil
	}

	for oid, o := range members {
		if oid != id && o == origin {
			return nil, fmt.Errorf("%w: another zone on this node is already %s", ErrInvalidSpec, origin)
		}
	}
	if spec.GetSerial() < 1 || spec.GetSerial() > math.MaxUint32 {
		return nil, fmt.Errorf("%w: serial %d is out of range", ErrInvalidSpec, spec.GetSerial())
	}
	rs := make([]dnszone.Record, len(spec.GetRecords()))
	for i, x := range spec.GetRecords() {
		in := dnszone.Record{Name: x.GetName(), Type: x.GetType(), TTL: x.GetTtl(), Priority: x.GetPriority(), Content: x.GetContent()}
		if rs[i], err = dnszone.Normalize(origin, in); err != nil {
			return nil, fmt.Errorf("%w: record %s %s: %v", ErrInvalidSpec, in.Name, in.Type, err)
		}
	}
	if err := dnszone.Check(origin, rs); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}

	file := dnszone.ZoneFile(r.Dir, origin)
	staging := file + ".new"
	if err := r.FS.WriteFile(staging, dnszone.Render(origin, uint32(spec.GetSerial()), rs), 0o644); err != nil {
		return nil, err
	}
	out, err := r.Runner.Run(ctx, []string{"named-checkzone", origin, staging})
	switch {
	case err == nil || errors.Is(err, ErrDryRun):
	case errors.Is(err, exec.ErrNotFound):
		return nil, errors.New("named-checkzone not found: is BIND (bind and bind-utils) installed?")
	default:
		_ = r.FS.RemoveAll(staging)
		return nil, fmt.Errorf("%w: BIND refused the zone: %s", ErrInvalidSpec, out)
	}
	zone, err := r.FS.ReadFile(staging)
	if err != nil {
		return nil, err
	}
	if err := r.FS.WriteFile(file, zone, 0o644); err != nil {
		return nil, err
	}
	if err := r.FS.RemoveAll(staging); err != nil {
		return nil, err
	}

	// The spec is stored only once named has it: a failed rndc is retried in full.
	if had && prev != origin {
		if err := r.FS.RemoveAll(dnszone.ZoneFile(r.Dir, prev)); err != nil {
			return nil, err
		}
	}
	if !had || prev != origin {
		members[id] = origin
		if err := r.writeMembers(members); err != nil {
			return nil, err
		}
		err = r.reconfig(ctx)
	} else {
		err = r.run(ctx, "rndc", "reload", origin) // also NOTIFYs the secondaries
	}
	if err != nil {
		return nil, err
	}
	if err := r.Specs.Put(kindDNSZone, id, spec); err != nil {
		return nil, err
	}
	return []*agentv1.Condition{r.ready("Applied", fmt.Sprintf("serial %d", spec.GetSerial()))}, nil
}

func (r *DNSReconciler) ready(reason, msg string) *agentv1.Condition {
	if r.DryRun {
		reason, msg = "DryRun", msg+" (dry run: rendered and logged, named not touched)"
	}
	return cond("Ready", true, reason, msg)
}
