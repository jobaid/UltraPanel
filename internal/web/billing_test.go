package web

import (
	"strings"
	"testing"
)

func TestParseAllowedIPs(t *testing.T) {
	got, msg := parseAllowedIPs("203.0.113.7, 2001:db8::1\n10.1.2.3/8 203.0.113.7 ::ffff:192.0.2.1")
	if msg != "" {
		t.Fatal(msg)
	}
	want := []string{"203.0.113.7/32", "2001:db8::1/128", "10.0.0.0/8", "192.0.2.1/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, p := range got {
		if p.String() != want[i] {
			t.Errorf("%d: %s, want %s", i, p, want[i])
		}
	}
	for _, bad := range []string{"example.com", "10.0.0.0/33", "1.2.3"} {
		if _, msg := parseAllowedIPs(bad); msg == "" {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, msg := parseAllowedIPs(strings.Repeat("10.0.0.1/32 10.0.0.2/32 ", 26)); msg != "" {
		t.Error("duplicates counted against the limit")
	}
	if got, _ := parseAllowedIPs("  "); len(got) != 0 {
		t.Error("blank should allow any address")
	}
}

func TestCheckPassword(t *testing.T) {
	for p, ok := range map[string]bool{
		"Billing-Pass-123": true, "12345678": true, "1234567": false, "with\nnewline1": false,
		"null\x00byte123": false, strings.Repeat("a", 257): false, "\xff\xfe invalid utf8": false,
	} {
		if got := checkPassword(p) == ""; got != ok {
			t.Errorf("%q: ok=%v, want %v", p, got, ok)
		}
	}
}

func TestServerSettings(t *testing.T) {
	got := serverSettings("https://panel.example.com:8443", "id1", "opbk_x")
	for _, want := range []string{"Hostname: panel.example.com\n", "Port: 8443\n", "Use secure connection: yes\n", "Username (integration id): id1\n", "Access hash (key): opbk_x"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if got := serverSettings("https://panel.example.com", "i", "k"); strings.Contains(got, "Port:") {
		t.Errorf("port shown without one:\n%s", got)
	}
}
