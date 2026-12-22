package agent

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type cannedRunner struct {
	out string
	err error
	ran [][]string
}

func (c *cannedRunner) Run(_ context.Context, argv []string) (string, error) {
	c.ran = append(c.ran, argv)
	return c.out, c.err
}

func TestUsageCollect(t *testing.T) {
	r := &cannedRunner{out: `#0          0  0  0  00 [--------]   3  0  0  00 [--------]
#100002  2048  0  0  00 [--------]  40  0  0  00 [--------]
#100001  1024  0  0  00 [--------]  12  0  0  00 [--------]
`}
	fs := &DryFS{}
	fs.WriteFile("/cg/user-100001.slice/cpu.stat", []byte("usage_usec 5000000\nuser_usec 4000000\n"), 0o644)
	fs.WriteFile("/cg/user-100001.slice/memory.current", []byte("73400320\n"), 0o644)
	u := &UsageCollector{Root: "/srv/tenants", Cgroup: "/cg", Runner: r, FS: fs,
		DBSizes: func(context.Context) (map[string]int64, error) {
			return map[string]int64{"t100001_shop": 4096, "t100001_blog": 1024, "t100002_x": 7, "mysql": 999, "tx_y": 5}, nil
		}}
	got, err := u.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ran) != 1 || !slices.Equal(r.ran[0], []string{"xfs_quota", "-x", "-c", "report -p -n -b -i -N", "/srv/tenants"}) {
		t.Fatalf("ran %q", r.ran)
	}
	if len(got) != 2 || got[0].GetUnixUid() != 100001 || got[1].GetUnixUid() != 100002 {
		t.Fatalf("samples %v", got)
	}
	a, b := got[0], got[1]
	if a.GetDiskBytes() != 1024*1024 || a.GetInodes() != 12 || a.GetCpuUsecTotal() != 5000000 || a.GetMemoryBytes() != 73400320 {
		t.Fatalf("alice %v", a)
	}
	if len(a.GetDatabaseBytes()) != 2 || a.GetDatabaseBytes()["t100001_shop"] != 4096 || b.GetDatabaseBytes()["t100002_x"] != 7 || len(b.GetDatabaseBytes()) != 1 {
		t.Fatalf("databases %v %v", a.GetDatabaseBytes(), b.GetDatabaseBytes())
	}
	if b.GetCpuUsecTotal() != 0 || b.GetMemoryBytes() != 0 {
		t.Fatal("a slice that isn't running reads 0")
	}

	u.DBSizes = func(context.Context) (map[string]int64, error) { return nil, errors.New("down") }
	if _, err := u.Collect(context.Background()); err == nil {
		t.Fatal("no sample without its databases")
	}
	r.err = errors.New("no quota")
	if _, err := (&UsageCollector{Root: "/srv/tenants", Cgroup: "/cg", Runner: r, FS: fs}).Collect(context.Background()); err == nil {
		t.Fatal("a failed report is an error")
	}
	if _, err := (&UsageCollector{Root: "/srv/../etc", Runner: r, FS: fs}).Collect(context.Background()); err == nil {
		t.Fatal("unsafe root")
	}
}
