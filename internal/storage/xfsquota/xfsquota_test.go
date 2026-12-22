package xfsquota

import (
	"slices"
	"testing"
)

func TestSetupProjectArgv(t *testing.T) {
	argv, err := SetupProjectArgv("/srv/tenants", "/srv/tenants/100001", 100001)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"xfs_quota", "-x", "-c", "project -s -p /srv/tenants/100001 100001", "/srv/tenants"}
	if !slices.Equal(argv, want) {
		t.Fatalf("got %q", argv)
	}

	bad := []struct {
		mount, dir string
		id         uint32
	}{
		{"/srv/tenants", "/etc", 100001},                  // outside mount
		{"/srv/tenants", "/srv/tenants/../etc", 100001},   // traversal
		{"/srv/tenants", "/srv/tenants/x 100002", 100001}, // smuggles a 2nd arg
		{"/srv/tenants", "/srv/tenants/x;report", 100001}, // xfs_quota cmd separator
		{"/srv/tenants", "/srv/tenants/100001", 0},        // system project id
	}
	for _, b := range bad {
		if _, err := SetupProjectArgv(b.mount, b.dir, b.id); err == nil {
			t.Errorf("accepted %+v", b)
		}
	}
}

func TestLimitArgv(t *testing.T) {
	argv, err := LimitArgv("/srv/tenants", 100001, Limits{BlockBytes: 10 << 30, Inodes: 200000})
	if err != nil {
		t.Fatal(err)
	}
	want := "limit -p bsoft=9961472k bhard=10485760k isoft=190000 ihard=200000 100001"
	if argv[3] != want {
		t.Fatalf("got %q want %q", argv[3], want)
	}
}

func TestParseReport(t *testing.T) {
	out := `#0                  0          0          0     00 [--------]          3          0          0     00 [--------]
#100001          1024     972800    1024000     00 [--------]         12     237500     250000     00 [--------]
#100002        990000     972800    1024000     00  [6 days]     240000     237500     250000     00 [6 days]
#100003   junk
#abc 1 2 3 00 [--------] 4 5 6 00 [--------]
`
	got := ParseReport(out)
	want := map[uint32]Usage{100001: {Bytes: 1024 * 1024, Inodes: 12}, 100002: {Bytes: 990000 * 1024, Inodes: 240000}}
	if len(got) != len(want) || got[100001] != want[100001] || got[100002] != want[100002] {
		t.Fatalf("got %v", got)
	}
}
