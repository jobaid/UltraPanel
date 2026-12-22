package dnszone

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	const o = "example.com"
	good := []struct {
		in   Record
		want Record
	}{
		{Record{Name: "", Type: "a", Content: " 192.0.2.1 "}, Record{Name: "@", Type: "A", TTL: 3600, Content: "192.0.2.1"}},
		{Record{Name: "WWW.example.com.", Type: "AAAA", TTL: 300, Content: "2001:DB8::1"}, Record{Name: "www", Type: "AAAA", TTL: 300, Content: "2001:db8::1"}},
		{Record{Name: "example.com", Type: "MX", Priority: 10, Content: "mail"}, Record{Name: "@", Type: "MX", TTL: 3600, Priority: 10, Content: "mail.example.com"}},
		{Record{Name: "shop", Type: "CNAME", Priority: 7, Content: "Shops.Host.Net."}, Record{Name: "shop", Type: "CNAME", TTL: 3600, Content: "shops.host.net"}},
		{Record{Name: "_dmarc", Type: "TXT", Content: `"v=DMARC1; " "p=none"`}, Record{Name: "_dmarc", Type: "TXT", TTL: 3600, Content: "v=DMARC1; p=none"}},
		{Record{Name: "_sip._tcp", Type: "SRV", Priority: 1, Content: "005 5060 sip"}, Record{Name: "_sip._tcp", Type: "SRV", TTL: 3600, Priority: 1, Content: "5 5060 sip.example.com"}},
		{Record{Name: "@", Type: "CAA", Content: `0 ISSUE "letsencrypt.org"`}, Record{Name: "@", Type: "CAA", TTL: 3600, Content: `0 issue "letsencrypt.org"`}},
		{Record{Name: "*", Type: "A", Content: "192.0.2.9"}, Record{Name: "*", Type: "A", TTL: 3600, Content: "192.0.2.9"}},
		{Record{Name: "sub", Type: "NS", Content: "ns1.example.com"}, Record{Name: "sub", Type: "NS", TTL: 3600, Content: "ns1.example.com"}},
	}
	for _, c := range good {
		got, err := Normalize(o, c.in)
		if err != nil || got != c.want {
			t.Errorf("Normalize(%+v) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
	bad := []Record{
		{Name: "a b", Type: "A", Content: "192.0.2.1"},
		{Name: "x.*", Type: "A", Content: "192.0.2.1"},
		{Name: "-x", Type: "A", Content: "192.0.2.1"},
		{Name: strings.Repeat("a.", 125) + "a", Type: "A", Content: "192.0.2.1"},
		{Type: "A", Content: "2001:db8::1"},
		{Type: "A", Content: "192.0.2.1\n@ IN NS evil."},
		{Type: "AAAA", Content: "::ffff:192.0.2.1"},
		{Type: "AAAA", Content: "fe80::1%eth0"},
		{Type: "A", TTL: 30, Content: "192.0.2.1"},
		{Type: "MX", Priority: 70000, Content: "mail.example.net"},
		{Type: "CNAME", Content: "bad host.net"},
		{Type: "CNAME", Content: "evil.net. IN A 1.2.3.4"},
		{Type: "TXT", Content: "line\nbreak"},
		{Type: "TXT", Content: ""},
		{Type: "TXT", Content: strings.Repeat("x", 4001)},
		{Type: "SRV", Content: "5 70000 sip.example.net"},
		{Type: "SRV", Content: "5 5060"},
		{Type: "CAA", Content: `0 issue "a"b"`},
		{Type: "CAA", Content: "0 policy letsencrypt.org"},
		{Type: "CAA", Content: "256 issue letsencrypt.org"},
		{Type: "HTTPS", Content: "1 . alpn=h2"},
		{Type: "SOA", Content: "x"},
	}
	for _, r := range bad {
		if got, err := Normalize(o, r); err == nil {
			t.Errorf("Normalize(%+v) = %+v, want an error", r, got)
		} else if _, ok := err.(Error); !ok {
			t.Errorf("Normalize(%+v): error %T isn't a user message", r, err)
		}
	}
}

func TestCheck(t *testing.T) {
	ns := Record{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"}
	a := func(name, ip string) Record { return Record{Name: name, Type: "A", TTL: 3600, Content: ip} }
	cname := Record{Name: "www", Type: "CNAME", TTL: 3600, Content: "example.com"}
	mx := func(p uint32) Record {
		return Record{Name: "@", Type: "MX", TTL: 3600, Priority: p, Content: "mail.example.com"}
	}
	cases := []struct {
		rs []Record
		ok bool
	}{
		{[]Record{ns, a("@", "192.0.2.1"), cname, mx(10), mx(20)}, true},
		{[]Record{a("@", "192.0.2.1")}, false},                              // no NS at the apex
		{[]Record{ns, cname, a("www", "192.0.2.1")}, false},                 // CNAME plus another record
		{[]Record{ns, {Name: "@", Type: "CNAME", Content: "x.net"}}, false}, // CNAME at the apex
		{[]Record{ns, a("x", "192.0.2.1"), a("x", "192.0.2.1")}, false},     // duplicate
		{[]Record{ns, mx(10), mx(10)}, false},                               // duplicate MX
		{[]Record{ns, a("x", "192.0.2.1"), {Name: "x", Type: "A", TTL: 60, Content: "192.0.2.1"}}, false},
		{append(make([]Record, MaxRecords), ns), false},
		{[]Record{{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.example.com"}}, false}, // in-zone NS without an address
		{[]Record{{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.example.com"}, a("ns1", "192.0.2.53")}, true},
	}
	for i, c := range cases {
		if err := Check("example.com", c.rs); (err == nil) != c.ok {
			t.Errorf("case %d: Check = %v, want ok=%v", i, err, c.ok)
		}
	}
}

func TestRender(t *testing.T) {
	rs := []Record{
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns1.host.net"},
		{Name: "@", Type: "NS", TTL: 3600, Content: "ns2.host.net"},
		{Name: "@", Type: "A", TTL: 300, Content: "192.0.2.1"},
		{Name: "@", Type: "MX", TTL: 3600, Priority: 10, Content: "mail.example.com"},
		{Name: "www", Type: "CNAME", TTL: 3600, Content: "example.com"},
		{Name: "_sip._tcp", Type: "SRV", TTL: 3600, Priority: 1, Content: "5 5060 sip.example.com"},
		{Name: "x", Type: "TXT", TTL: 3600, Content: `say "hi" \ ` + strings.Repeat("y", 300) + "é"},
	}
	z := string(Render("example.com", 2026122101, rs))
	for _, want := range []string{
		"$ORIGIN example.com.\n",
		"@ 3600 IN SOA ns1.host.net. hostmaster.example.com. ( 2026122101 7200 3600 1209600 300 )\n",
		"@ 3600 IN NS ns2.host.net.\n",
		"@ 300 IN A 192.0.2.1\n",
		"@ 3600 IN MX 10 mail.example.com.\n",
		"www 3600 IN CNAME example.com.\n",
		"_sip._tcp 3600 IN SRV 1 5 5060 sip.example.com.\n",
		`x 3600 IN TXT "say \"hi\" \\ yyy`,
		`yyyy" "yyy`, // split at 255 bytes
		`\195\169"` + "\n",
	} {
		if !strings.Contains(z, want) {
			t.Errorf("zone lacks %q:\n%s", want, z)
		}
	}
	if strings.Count(z, "\n") != 3+1+len(rs) {
		t.Errorf("one line per record expected:\n%s", z)
	}
}

func TestCatalogAndConf(t *testing.T) {
	cat := RenderCatalog(77, map[string]string{
		"0195f6a0-0000-7000-8000-000000000002": "b.example",
		"0195f6a0-0000-7000-8000-000000000001": "a.example",
	})
	want := "$ORIGIN catalog.ultrapanel.invalid.\n$TTL 0\n@ IN SOA invalid. invalid. ( 77 3600 600 86400 0 )\n@ IN NS invalid.\nversion IN TXT \"2\"\n" +
		"0195f6a0000070008000000000000001.zones IN PTR a.example.\n0195f6a0000070008000000000000002.zones IN PTR b.example.\n"
	if !strings.HasSuffix(string(cat), want) {
		t.Errorf("catalog:\n%s", cat)
	}
	if CatalogSerial(cat) != 77 || CatalogSerial(nil) != 0 {
		t.Error("CatalogSerial")
	}
	conf := string(RenderConf("/var/named/ultrapanel", []string{"b.example", "a.example"}))
	want = `zone "catalog.ultrapanel.invalid" { type primary; file "/var/named/ultrapanel/catalog.zone"; };
zone "a.example" { type primary; file "/var/named/ultrapanel/a.example.zone"; };
zone "b.example" { type primary; file "/var/named/ultrapanel/b.example.zone"; };
`
	if !strings.HasSuffix(conf, want) {
		t.Errorf("conf:\n%s", conf)
	}
	for o, ok := range map[string]bool{"example.com": true, "a.b.example": true, "com": false, "_x.example": false, "x..y": false, "": false} {
		if ValidOrigin(o) != ok {
			t.Errorf("ValidOrigin(%q) != %v", o, ok)
		}
	}
}
