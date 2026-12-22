// Package dnszone validates DNS records and renders BIND zone files, the RFC 9432
// catalog zone and the named.conf include. Pure functions: the panel uses them to check
// records before they are saved, and the agent checks again before it writes a file.
package dnszone

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Error is a message meant for the person who typed the record.
type Error string

func (e Error) Error() string { return string(e) }

// Record is one resource record. Name is relative to the zone ("@" is the apex),
// Content is in the canonical form Normalize returns.
type Record struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	TTL      uint32 `json:"ttl"`
	Priority uint32 `json:"priority"` // MX and SRV only
	Content  string `json:"content"`
}

// Types are the record types the panel manages.
var Types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}

const (
	MaxRecords = 500
	// CatalogZone is the RFC 9432 catalog the secondaries follow. .invalid can never
	// collide with a real zone.
	CatalogZone = "catalog.ultrapanel.invalid"
)

const label = `[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?`

var (
	reHost = regexp.MustCompile(`^` + label + `(?:\.` + label + `)*$`)
	reName = regexp.MustCompile(`^(?:\*|` + label + `)(?:\.` + label + `)*$`)
)

// ValidOrigin reports whether name (without the trailing dot) can be a zone.
func ValidOrigin(name string) bool {
	return len(name) <= 253 && strings.Contains(name, ".") && reHost.MatchString(name) && !strings.Contains(name, "_")
}

// Normalize checks one record of the zone origin and returns it in canonical form.
func Normalize(origin string, r Record) (Record, error) {
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Name)), ".")
	switch {
	case name == "" || name == "@" || name == origin:
		name = "@"
	case strings.HasSuffix(name, "."+origin):
		name = strings.TrimSuffix(name, "."+origin)
	}
	if name != "@" && (!reName.MatchString(name) || len(name)+1+len(origin) > 253) {
		return r, Error("Name: use @ for " + origin + ", or a name like www or _dmarc (letters, digits, hyphens, underscores; * only first).")
	}
	r.Name = name
	if r.TTL == 0 {
		r.TTL = 3600
	}
	if r.TTL < 60 || r.TTL > 604800 {
		return r, Error("TTL must be between 60 and 604800 seconds.")
	}
	if r.Type == "MX" || r.Type == "SRV" {
		if r.Priority > 65535 {
			return r, Error("Priority must be between 0 and 65535.")
		}
	} else {
		r.Priority = 0
	}
	c := strings.TrimSpace(r.Content)
	var ok bool
	switch r.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(c)
		if err != nil || a.Zone() != "" || (r.Type == "A") != a.Is4() || a.Is4In6() {
			return r, Error("Enter an IPv" + map[string]string{"A": "4", "AAAA": "6"}[r.Type] + " address.")
		}
		c = a.String()
	case "CNAME", "NS", "MX":
		if c, ok = host(origin, c); !ok {
			return r, Error("Enter a host name like mail.example.com (a name without dots is taken as part of " + origin + ").")
		}
	case "TXT":
		if c, ok = txt(c); !ok {
			return r, Error("TXT: 1 to 4000 characters, no line breaks or control characters.")
		}
	case "SRV":
		f := strings.Fields(c)
		var weight, port uint64
		var err1, err2 error
		if len(f) == 3 {
			weight, err1 = strconv.ParseUint(f[0], 10, 16)
			port, err2 = strconv.ParseUint(f[1], 10, 16)
		}
		if len(f) != 3 || err1 != nil || err2 != nil {
			return r, Error(`SRV: enter "weight port target", like 5 5060 sip.example.com.`)
		}
		t := f[2]
		if t != "." {
			if t, ok = host(origin, t); !ok {
				return r, Error("SRV target must be a host name.")
			}
		}
		c = fmt.Sprintf("%d %d %s", weight, port, t)
	case "CAA":
		f := strings.Fields(c)
		if len(f) < 3 {
			return r, Error(`CAA: enter "flags tag value", like 0 issue letsencrypt.org.`)
		}
		flags, err := strconv.ParseUint(f[0], 10, 8)
		tag := strings.ToLower(f[1])
		v := strings.Trim(strings.Join(f[2:], " "), `"`)
		if err != nil || !slices.Contains([]string{"issue", "issuewild", "iodef"}, tag) || len(v) > 255 ||
			strings.ContainsAny(v, "\"\\") || !printable(v) {
			return r, Error(`CAA: flags 0–255, tag issue, issuewild or iodef, and a value like letsencrypt.org.`)
		}
		c = fmt.Sprintf(`%d %s "%s"`, flags, tag, v)
	default:
		return r, Error("Choose a record type: " + strings.Join(Types, ", ") + ".")
	}
	r.Content = c
	return r, nil
}

// host returns s as an absolute host name without the trailing dot. "@" is the origin and
// a name without dots is taken as relative to it.
func host(origin, s string) (string, bool) {
	s = strings.ToLower(s)
	switch {
	case s == "@":
		s = origin
	case strings.HasSuffix(s, "."):
		s = strings.TrimSuffix(s, ".")
	case !strings.Contains(s, "."):
		s += "." + origin
	}
	return s, len(s) <= 253 && reHost.MatchString(s)
}

// txt accepts plain text or the quoted strings of a zone file ("a" "b" joins to ab).
func txt(s string) (string, bool) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.Join(strings.Split(s[1:len(s)-1], `" "`), "")
	}
	return s, s != "" && len(s) <= 4000 && printable(s)
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// Check checks a whole zone of normalized records.
func Check(origin string, rs []Record) error {
	if len(rs) > MaxRecords {
		return Error(fmt.Sprintf("A zone can have at most %d records.", MaxRecords))
	}
	type key struct{ name, typ, content string }
	seen := map[key]bool{}
	names := map[string]int{}
	cnames := map[string]bool{}
	apexNS := false
	var inZoneNS []string
	for _, r := range rs {
		k := key{r.Name, r.Type, r.Content}
		if r.Type == "MX" || r.Type == "SRV" {
			k.content = strconv.Itoa(int(r.Priority)) + " " + r.Content
		}
		if seen[k] {
			return Error(fmt.Sprintf("%s %s %s is already in the zone.", r.Name, r.Type, r.Content))
		}
		seen[k] = true
		names[r.Name]++
		if r.Name == "@" && r.Type == "NS" {
			apexNS = true
			if r.Content == origin || strings.HasSuffix(r.Content, "."+origin) {
				inZoneNS = append(inZoneNS, r.Content)
			}
		}
		if r.Type == "CNAME" {
			cnames[r.Name] = true
		}
	}
	if !apexNS {
		return Error("The zone needs at least one NS record for @ (its name servers).")
	}
	for _, ns := range inZoneNS { // a name server inside the zone needs its address here
		rel := strings.TrimSuffix(strings.TrimSuffix(ns, origin), ".")
		if rel == "" {
			rel = "@"
		}
		if !slices.ContainsFunc(rs, func(r Record) bool { return r.Name == rel && (r.Type == "A" || r.Type == "AAAA") }) {
			return Error("Name server " + ns + " is inside the zone, so the zone needs an A or AAAA record for it.")
		}
	}
	for n := range cnames {
		if n == "@" {
			return Error("@ can't be a CNAME: use A or AAAA records there.")
		}
		if names[n] > 1 {
			return Error(n + " has a CNAME, so it can't have other records.")
		}
	}
	return nil
}

// Render returns the zone file. Records must be normalized and pass Check; the SOA
// names the first NS record of the apex as the primary.
func Render(origin string, serial uint32, rs []Record) []byte {
	var b bytes.Buffer
	mname := ""
	for _, r := range rs {
		if r.Name == "@" && r.Type == "NS" {
			mname = r.Content
			break
		}
	}
	fmt.Fprintf(&b, "; Managed by panel-agent; changes made here are overwritten.\n$ORIGIN %s.\n$TTL 3600\n", origin)
	fmt.Fprintf(&b, "@ 3600 IN SOA %s. hostmaster.%s. ( %d 7200 3600 1209600 300 )\n", mname, origin, serial)
	for _, r := range rs {
		fmt.Fprintf(&b, "%s %d IN %s %s\n", r.Name, r.TTL, r.Type, rdata(r))
	}
	return b.Bytes()
}

func rdata(r Record) string {
	switch r.Type {
	case "CNAME", "NS":
		return r.Content + "."
	case "MX":
		return fmt.Sprintf("%d %s.", r.Priority, r.Content)
	case "SRV":
		f := strings.Fields(r.Content)
		t := f[2]
		if t != "." {
			t += "."
		}
		return fmt.Sprintf("%d %s %s %s", r.Priority, f[0], f[1], t)
	case "TXT":
		return quote(r.Content)
	}
	return r.Content
}

// quote splits s into the 255-byte character-strings of a TXT record, escaped.
func quote(s string) string {
	var parts []string
	for len(s) > 0 {
		n := min(255, len(s))
		var b strings.Builder
		b.WriteByte('"')
		for _, c := range []byte(s[:n]) {
			switch {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c < 0x20 || c >= 0x7f:
				fmt.Fprintf(&b, "\\%03d", c)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
		parts = append(parts, b.String())
		s = s[n:]
	}
	return strings.Join(parts, " ")
}

// RenderCatalog returns the catalog zone listing members (resource id → origin).
func RenderCatalog(serial uint32, members map[string]string) []byte {
	ids := make([]string, 0, len(members))
	for id := range members {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return strings.Compare(members[a], members[b]) })
	var b bytes.Buffer
	fmt.Fprintf(&b, "; Managed by panel-agent (RFC 9432 catalog zone).\n$ORIGIN %s.\n$TTL 0\n", CatalogZone)
	fmt.Fprintf(&b, "@ IN SOA invalid. invalid. ( %d 3600 600 86400 0 )\n@ IN NS invalid.\nversion IN TXT \"2\"\n", serial)
	for _, id := range ids {
		fmt.Fprintf(&b, "%s.zones IN PTR %s.\n", strings.ReplaceAll(id, "-", ""), members[id])
	}
	return b.Bytes()
}

var reCatalogSerial = regexp.MustCompile(`SOA invalid\. invalid\. \( (\d+) `)

// CatalogSerial reads the serial of a catalog RenderCatalog wrote (0 if none).
func CatalogSerial(b []byte) uint32 {
	m := reCatalogSerial.FindSubmatch(b)
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseUint(string(m[1]), 10, 32)
	return uint32(n)
}

// ZoneFile is the file of a zone (or of the catalog) in dir.
func ZoneFile(dir, origin string) string {
	if origin == CatalogZone {
		return dir + "/catalog.zone"
	}
	return dir + "/" + origin + ".zone"
}

// RenderConf returns the named.conf include that declares the catalog and every zone.
// Transfers and NOTIFY to the secondaries are set once in named.conf's options.
func RenderConf(dir string, origins []string) []byte {
	origins = slices.Sorted(slices.Values(origins))
	var b bytes.Buffer
	b.WriteString("// Managed by panel-agent; changes made here are overwritten.\n")
	for _, o := range append([]string{CatalogZone}, origins...) {
		fmt.Fprintf(&b, "zone %q { type primary; file %q; };\n", o, ZoneFile(dir, o))
	}
	return b.Bytes()
}
