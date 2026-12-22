package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
)

func spec() *agentv1.TenantSpec {
	return &agentv1.TenantSpec{
		UnixUid: 100001, Username: "t100001",
		Limits: &agentv1.ResourceLimits{CpuMillicores: 1500, MemoryBytes: 2 << 30, TasksMax: 512, DiskBytes: 10 << 30, Inodes: 250000},
	}
}

func TestTenantPlan(t *testing.T) {
	r := &TenantReconciler{Root: "/srv/tenants"}
	p, err := r.plan(spec(), false)
	if err != nil {
		t.Fatal(err)
	}
	wantSlice := []string{"systemctl", "set-property", "user-100001.slice", "CPUQuota=150%",
		"MemoryMax=2147483648", "MemorySwapMax=0", "TasksMax=512"}
	if !slices.Equal(p.Steps[1], wantSlice) {
		t.Fatalf("slice step = %q", p.Steps[1])
	}
	if !slices.Equal(p.Steps[0], []string{"install", "-d", "-m", "0710", "-o", "100001", "-g", "nobody", "/srv/tenants/100001"}) {
		t.Fatalf("home step = %q", p.Steps[0])
	}
	// Both: otherwise a uid this high gets no subordinate ids, and a group with another number.
	if !slices.Contains(p.CreateUser[0], "UID_MAX=100001") || !slices.Contains(p.CreateUser[0], "GID_MAX=100001") {
		t.Fatalf("useradd = %q", p.CreateUser[0])
	}
	if p.CreateUser[0][0] != "useradd" || !slices.Contains(p.CreateUser[0], "/sbin/nologin") {
		t.Fatalf("useradd = %q", p.CreateUser[0])
	}
	if q := p.Quota[1][3]; !strings.Contains(q, "bhard=10485760k") || !strings.HasSuffix(q, "ihard=250000 100001") {
		t.Fatalf("quota = %q", p.Quota[1])
	}
	if got := p.Steps[3]; !slices.Equal(got, []string{"usermod", "--expiredate", "", "t100001"}) {
		t.Fatalf("not suspended → %q", got)
	}
	if got := p.Steps[len(p.Steps)-1]; !slices.Equal(got, []string{"systemctl", "start", "user@100001.service"}) {
		t.Fatalf("last step = %q", got)
	}

	s := spec()
	s.Suspended = true
	s.Limits = nil // unlimited
	p, _ = r.plan(s, false)
	if !slices.Equal(p.Steps[3], []string{"usermod", "--expiredate", "1", "t100001"}) {
		t.Fatalf("suspended → %q", p.Steps[3])
	}
	if len(p.Steps) != 4 {
		t.Fatalf("an expired user's service manager can't start: %q", p.Steps)
	}
	if !slices.Contains(p.Steps[1], "MemoryMax=infinity") || !slices.Contains(p.Steps[1], "CPUQuota=") {
		t.Fatalf("unlimited slice = %q", p.Steps[1])
	}

	p, _ = r.plan(spec(), true)
	if len(p.CreateUser) != 0 || p.Steps[0][0] != "usermod" || len(p.Quota) != 0 {
		t.Fatalf("delete plan = %+v", p)
	}
}

func TestTenantRejectsBadSpecs(t *testing.T) {
	r := &TenantReconciler{Root: "/srv/tenants"}
	for _, s := range []*agentv1.TenantSpec{
		{UnixUid: 0, Username: "t0"},        // root / system uid
		{UnixUid: 999, Username: "t999"},    // system range
		{UnixUid: 100001, Username: "root"}, // name must match uid
		{UnixUid: 100001, Username: "t100001;rm -rf"},
	} {
		if _, err := r.plan(s, false); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestTenantDryRunApply(t *testing.T) {
	dr := &DryRunner{}
	r := &TenantReconciler{Root: "/srv/tenants", Runner: dr, DryRun: true}
	conds, err := r.Apply(context.Background(), spec(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(dr.Ran) < 8 || dr.Ran[0][0] != "getent" || dr.Ran[1][0] != "useradd" {
		t.Fatalf("ran %q", dr.Ran)
	}
	last := conds[len(conds)-1]
	if last.Type != "Ready" || !last.Status || last.Reason != "DryRun" {
		t.Fatalf("conditions %v", conds)
	}
}
