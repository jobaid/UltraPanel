//go:build linux

package agent

import (
	"bytes"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
)

func hostFacts(info *agentv1.NodeInfo, tenantRoot string) {
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		info.Kernel = string(bytes.TrimRight(u.Release[:], "\x00"))
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
				kb, _ := strconv.ParseUint(f[1], 10, 64)
				info.MemoryBytes = kb * 1024
			}
		}
	}
	var st unix.Statfs_t
	if unix.Statfs(tenantRoot, &st) == nil {
		info.TenantFsBytesTotal = st.Blocks * uint64(st.Bsize)
		info.TenantFsBytesFree = st.Bavail * uint64(st.Bsize)
	}
}
