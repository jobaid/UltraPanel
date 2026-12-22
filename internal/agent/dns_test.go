package agent

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/dnszone"
)

// scriptRunner records commands and fails those listed in fail.
type scriptRunner struct {
	ran  [][]string
	fail map[string]error // by argv[0]
}

func (s *scriptRunner) Run(_ context.Context, argv []string) (string, error) {
	s.ran = append(s.ran, argv)
	if err := s.fail[argv[0]]; err != nil {
		return "example.com/IN: CNAME and other data", err
	}
	return "", nil
}

func (s *scriptRunner) took(argv ...string) bool {
	return slices.ContainsFunc(s.ran, func(a []string) bool { return slices.Equal(a, argv) })
}

func zoneSpec(origin string, serial int64, extra ...*agentv1.DNSZoneSpec_Record) *agentv1.DNSZoneSpec {
	return &agentv1.DNSZoneSpec{Origin: origin + ".", Serial: serial, Records: append([]*agentv1.DNSZoneSpec_Record{
		{Name: "@", Type: "NS", Ttl: 3600, Content: "ns1.host.net"},
		{Name: "@", Type: "A", Ttl: 3600, Content: "192.0.2.1"},
	}, extra...)}
}

func TestDNSReconciler(t *testing.T) {
	ctx := context.Background()
	specs, _ := OpenSpecStore(filepath.Join(t.TempDir(), "specs"))
	fs, run := &DryFS{}, &scriptRunner{fail: map[string]error{}}
	const dir, conf, zoneA, zoneB = "/var/named/ultrapanel", "/etc/named/ultrapanel.conf",
		"0190bbbb-0000-7000-8000-00000000000a", "0190bbbb-0000-7000-8000-00000000000b"
	r := &DNSReconciler{Dir: dir, Conf: conf, Runner: run, FS: fs, Specs: specs}
	file := func(p string) string { b, _ := fs.ReadFile(p); return string(b) }

	if err := r.Init(); err != nil || !strings.Contains(file(conf), "catalog.ultrapanel.invalid") {
		t.Fatalf("Init: %v\n%s", err, file(conf))
	}
	catalog := dir + "/catalog.zone"
	serial0 := dnszone.CatalogSerial([]byte(file(catalog)))

	// a new zone: file, include, catalog, then named is told
	if _, err := r.Apply(ctx, zoneA, zoneSpec("example.com", 2026122100), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file(dir+"/example.com.zone"), "@ 3600 IN SOA ns1.host.net. hostmaster.example.com. ( 2026122100 ") {
		t.Fatalf("zone file:\n%s", file(dir+"/example.com.zone"))
	}
	if fs.Exists(dir + "/example.com.zone.new") {
		t.Fatal("the staging file was left behind")
	}
	if !strings.Contains(file(conf), `zone "example.com" { type primary; file "/var/named/ultrapanel/example.com.zone"; };`) ||
		!strings.Contains(file(catalog), "\n0190bbbb00007000800000000000000a.zones IN PTR example.com.\n") {
		t.Fatalf("include or catalog lacks the zone:\n%s\n%s", file(conf), file(catalog))
	}
	if dnszone.CatalogSerial([]byte(file(catalog))) <= serial0 {
		t.Fatal("the catalog serial didn't go up")
	}
	if !run.took("named-checkzone", "example.com", dir+"/example.com.zone.new") || !run.took("rndc", "reconfig") ||
		!run.took("rndc", "reload", dnszone.CatalogZone) {
		t.Fatalf("commands: %v", run.ran)
	}

	// a change to the zone's records only reloads that zone
	run.ran = nil
	mx := &agentv1.DNSZoneSpec_Record{Name: "@", Type: "MX", Ttl: 3600, Priority: 10, Content: "mail.example.com"}
	if _, err := r.Apply(ctx, zoneA, zoneSpec("example.com", 2026122101, mx), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file(dir+"/example.com.zone"), "@ 3600 IN MX 10 mail.example.com.") ||
		!run.took("rndc", "reload", "example.com") || run.took("rndc", "reconfig") {
		t.Fatalf("update: %v\n%s", run.ran, file(dir+"/example.com.zone"))
	}

	// refused: the same zone twice, a record the panel would refuse, a bad serial
	before := file(dir + "/example.com.zone")
	for name, spec := range map[string]*agentv1.DNSZoneSpec{
		"duplicate zone": zoneSpec("example.com", 2026122102),
		"injection":      zoneSpec("example.com", 2026122102, &agentv1.DNSZoneSpec_Record{Name: "x", Type: "TXT", Content: "a\n@ IN NS evil.example."}),
		"no NS":          {Origin: "example.com.", Serial: 5, Records: []*agentv1.DNSZoneSpec_Record{{Name: "@", Type: "A", Content: "192.0.2.1"}}},
		"serial":         zoneSpec("example.com", 1<<33),
		"origin":         zoneSpec("com", 5),
	} {
		id := zoneA
		if name == "duplicate zone" {
			id = zoneB
		}
		if _, err := r.Apply(ctx, id, spec, false); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: err = %v, want ErrInvalidSpec", name, err)
		}
	}
	if file(dir+"/example.com.zone") != before {
		t.Fatal("a refused spec changed the zone file")
	}

	// BIND refuses the file: invalid spec, staging removed, old file kept
	run.fail["named-checkzone"] = errors.New("exit status 1")
	if _, err := r.Apply(ctx, zoneA, zoneSpec("example.com", 2026122103), false); !errors.Is(err, ErrInvalidSpec) ||
		!strings.Contains(err.Error(), "CNAME and other data") {
		t.Fatalf("checkzone failure: %v", err)
	}
	if fs.Exists(dir+"/example.com.zone.new") || file(dir+"/example.com.zone") != before {
		t.Fatal("a zone BIND refused was installed")
	}
	delete(run.fail, "named-checkzone")

	// rndc fails: transient, and the spec isn't stored, so the retry tells named again
	run.fail["rndc"] = errors.New("connection refused")
	if _, err := r.Apply(ctx, zoneB, zoneSpec("example.net", 7), false); err == nil || errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("rndc failure: %v", err)
	}
	delete(run.fail, "rndc")
	run.ran = nil
	if _, err := r.Apply(ctx, zoneB, zoneSpec("example.net", 7), false); err != nil || !run.took("rndc", "reconfig") {
		t.Fatalf("retry after rndc failure: %v %v", err, run.ran)
	}

	// delete: file gone, out of the include and the catalog
	serial1 := dnszone.CatalogSerial([]byte(file(catalog)))
	if _, err := r.Apply(ctx, zoneA, &agentv1.DNSZoneSpec{Origin: "example.com."}, true); err != nil {
		t.Fatal(err)
	}
	if fs.Exists(dir+"/example.com.zone") || strings.Contains(file(conf), `"example.com"`) || strings.Contains(file(catalog), "example.com.") ||
		!strings.Contains(file(catalog), "example.net.") || dnszone.CatalogSerial([]byte(file(catalog))) <= serial1 {
		t.Fatalf("after delete:\n%s\n%s", file(conf), file(catalog))
	}
	if ok, _ := specs.Get(kindDNSZone, zoneA, &agentv1.DNSZoneSpec{}); ok {
		t.Fatal("the deleted zone's spec is still stored")
	}
}

func TestServiceDNSRouting(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	applied, _ := OpenAppliedStore(dir)
	specs, _ := OpenSpecStore(filepath.Join(dir, "specs"))
	req := &agentv1.ApplyRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE, ResourceId: "0190bbbb-0000-7000-8000-00000000000c",
		Generation: 1, Spec: &agentv1.ApplyRequest_DnsZone{DnsZone: zoneSpec("example.org", 9)}}

	web := &Service{Roles: []string{"web"}, Applied: applied, Specs: specs, Log: quiet}
	if resp, err := web.Apply(ctx, req); err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_REJECTED {
		t.Fatalf("a node without the dns role: %v %v", resp, err)
	}
	dns := &Service{Roles: []string{"dns"}, Applied: applied, Specs: specs, Log: quiet,
		DNS: &DNSReconciler{Dir: "/z", Conf: "/c", Runner: &DryRunner{}, FS: &DryFS{}, Specs: specs, DryRun: true}}
	resp, err := dns.Apply(ctx, req)
	if err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || resp.GetConditions()[0].GetReason() != "DryRun" {
		t.Fatalf("dns node: %v %v", resp, err)
	}
	list, _ := dns.ListApplied(ctx, &agentv1.ListAppliedRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE})
	if len(list.GetEntries()) != 1 {
		t.Fatalf("ListApplied: %v", list)
	}
}
