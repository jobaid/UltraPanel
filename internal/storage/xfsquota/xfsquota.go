// Package xfsquota builds xfs_quota invocations for per-tenant XFS project quotas (ADR-004).
//
// Layout: the tenant volume is mounted at e.g. /srv/tenants with -o prjquota.
// Each tenant directory /srv/tenants/<uid> is an XFS project whose id = tenant uid,
// so one number identifies the user, the cgroup slice and the quota.
//
// xfs_quota parses its own -c command string. We never let input reach it unvalidated:
// paths must match a strict pattern and numbers are formatted by us.
package xfsquota

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var reSafePath = regexp.MustCompile(`^/[A-Za-z0-9/_.-]+$`)

func checkPath(p string) error {
	if !reSafePath.MatchString(p) || path.Clean(p) != p || strings.Contains(p, "/..") {
		return fmt.Errorf("xfsquota: unsafe path %q", p)
	}
	return nil
}

// MinProjectID keeps tenant projects away from system ids.
const MinProjectID = 100000

// SetupProjectArgv marks dir as project projectID (sets the inherit flag on the tree).
func SetupProjectArgv(mount, dir string, projectID uint32) ([]string, error) {
	if err := checkPath(mount); err != nil {
		return nil, err
	}
	if err := checkPath(dir); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(dir, mount+"/") {
		return nil, fmt.Errorf("xfsquota: %s is not under %s", dir, mount)
	}
	if projectID < MinProjectID {
		return nil, fmt.Errorf("xfsquota: project id %d below %d", projectID, MinProjectID)
	}
	return []string{"xfs_quota", "-x", "-c", fmt.Sprintf("project -s -p %s %d", dir, projectID), mount}, nil
}

// Limits are hard limits. 0 = unlimited.
type Limits struct {
	BlockBytes uint64
	Inodes     uint64
}

// LimitArgv sets the hard block and inode limits. Soft limits are set to 95% so tools
// that watch soft limits can warn tenants before writes start failing.
func LimitArgv(mount string, projectID uint32, l Limits) ([]string, error) {
	if err := checkPath(mount); err != nil {
		return nil, err
	}
	if projectID < MinProjectID {
		return nil, fmt.Errorf("xfsquota: project id %d below %d", projectID, MinProjectID)
	}
	kib := (l.BlockBytes + 1023) / 1024 // round up to KiB; xfs_quota "k" suffix
	cmd := fmt.Sprintf("limit -p bsoft=%dk bhard=%dk isoft=%d ihard=%d %d",
		kib*95/100, kib, l.Inodes*95/100, l.Inodes, projectID)
	return []string{"xfs_quota", "-x", "-c", cmd, mount}, nil
}

// ReportArgv prints numeric usage for all projects (parsed by the usage collector).
func ReportArgv(mount string) ([]string, error) {
	if err := checkPath(mount); err != nil {
		return nil, err
	}
	return []string{"xfs_quota", "-x", "-c", "report -p -n -b -i -N", mount}, nil
}

// Usage is what one project uses.
type Usage struct {
	Bytes, Inodes uint64
}

// ParseReport reads the output of ReportArgv: one line per project, "#id", blocks used (KiB),
// soft, hard, warnings and grace ("00 [--------]", or "[6 days]" over the soft limit), then
// the same for inodes. Projects below MinProjectID and lines it can't read are skipped.
func ParseReport(out string) map[uint32]Usage {
	u := map[uint32]Usage{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || !strings.HasPrefix(f[0], "#") {
			continue
		}
		id, err1 := strconv.ParseUint(f[0][1:], 10, 32)
		kib, err2 := strconv.ParseUint(f[1], 10, 64)
		end := slices.IndexFunc(f[5:], func(s string) bool { return strings.HasSuffix(s, "]") })
		if err1 != nil || err2 != nil || end < 0 || 5+end+1 >= len(f) || id < MinProjectID {
			continue
		}
		inodes, err := strconv.ParseUint(f[5+end+1], 10, 64)
		if err != nil {
			continue
		}
		u[uint32(id)] = Usage{Bytes: kib * 1024, Inodes: inodes}
	}
	return u
}
