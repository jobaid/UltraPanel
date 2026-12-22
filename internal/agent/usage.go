package agent

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/storage/xfsquota"
)

// UsageCollector measures what each tenant on this node uses (Phase 6): disk and inodes
// from its XFS project (id = uid), CPU time and memory from its systemd slice, and the
// size of its databases (t<uid>_*).
type UsageCollector struct {
	Root   string // the tenant volume, e.g. /srv/tenants
	Cgroup string // where user-<uid>.slice lives, e.g. /sys/fs/cgroup/user.slice
	Runner Runner
	FS     HostFS
	// DBSizes gives data+index bytes per schema; nil on nodes without the db role.
	DBSizes func(ctx context.Context) (map[string]int64, error)
}

var reTenantSchema = regexp.MustCompile(`^t([0-9]+)_`)

// Collect returns a sample per tenant project on the volume.
func (u *UsageCollector) Collect(ctx context.Context) ([]*agentv1.UsageSample, error) {
	argv, err := xfsquota.ReportArgv(u.Root)
	if err != nil {
		return nil, err
	}
	out, err := u.Runner.Run(ctx, argv)
	if err != nil {
		return nil, err
	}
	quota := xfsquota.ParseReport(out)
	dbs := map[uint32]map[string]uint64{}
	if u.DBSizes != nil {
		sizes, err := u.DBSizes(ctx)
		if err != nil {
			return nil, err // a sample without its databases would read as "0 bytes"
		}
		for name, n := range sizes {
			m := reTenantSchema.FindStringSubmatch(name)
			if m == nil || n < 0 {
				continue
			}
			uid, err := strconv.ParseUint(m[1], 10, 32)
			if err != nil {
				continue
			}
			if dbs[uint32(uid)] == nil {
				dbs[uint32(uid)] = map[string]uint64{}
			}
			dbs[uint32(uid)][name] = uint64(n)
		}
	}
	uids := make([]uint32, 0, len(quota))
	for uid := range quota {
		uids = append(uids, uid)
	}
	slices.Sort(uids)
	samples := make([]*agentv1.UsageSample, 0, len(uids))
	for _, uid := range uids {
		slice := u.Cgroup + "/user-" + strconv.FormatUint(uint64(uid), 10) + ".slice/"
		samples = append(samples, &agentv1.UsageSample{
			UnixUid: uid, DiskBytes: quota[uid].Bytes, Inodes: quota[uid].Inodes,
			CpuUsecTotal: u.number(slice+"cpu.stat", "usage_usec"), MemoryBytes: u.number(slice+"memory.current", ""),
			DatabaseBytes: dbs[uid],
		})
	}
	return samples, nil
}

// number reads a counter from a cgroup file: the whole file, or the line "key N". A slice
// that isn't running has no files: 0.
func (u *UsageCollector) number(path, key string) uint64 {
	b, err := u.FS.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		switch {
		case key == "" && len(f) == 1:
			n, _ := strconv.ParseUint(f[0], 10, 64)
			return n
		case key != "" && len(f) == 2 && f[0] == key:
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n
		}
	}
	return 0
}
