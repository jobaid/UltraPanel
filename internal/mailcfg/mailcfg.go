// Package mailcfg checks mail addresses and renders what a mail node serves from
// (ADR-003): the Postfix lookup tables, the Dovecot passwd-file, and the DNS records a
// mail domain needs. Pure functions: the panel and the agent both use them, so a value
// the panel would refuse never reaches a file on the node.
package mailcfg

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/jobaid/UltraPanel/internal/dnszone"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

// Error is a message for the user.
type Error string

func (e Error) Error() string { return string(e) }

const (
	MaxDestinations = 50
	// MaxQuotaMB caps one mailbox (1 TiB).
	MaxQuotaMB = 1 << 20
	// Selector is the DKIM selector of new mail domains.
	Selector = "op1"
)

var (
	reLocal    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$`)
	reSelector = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	// The {ARGON2ID} scheme Dovecot verifies with libsodium; p=1, which libsodium needs.
	reHash = regexp.MustCompile(`^\{ARGON2ID\}\$argon2id\$v=19\$m=\d{1,7},t=\d{1,2},p=1\$[A-Za-z0-9+/]{16,64}\$[A-Za-z0-9+/]{32,128}$`)
)

// ValidLocal reports whether s is a local part the panel hosts: lowercase letters,
// digits and . _ + -, not starting or ending with a symbol, no "..".
func ValidLocal(s string) bool { return reLocal.MatchString(s) && !strings.Contains(s, "..") }

func ValidSelector(s string) bool { return reSelector.MatchString(s) }

func ValidHash(s string) bool { return reHash.MatchString(s) }

// ParseAddress splits and checks local@domain (lowercased).
func ParseAddress(s string) (local, domain string, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	local, domain, ok := strings.Cut(s, "@")
	if !ok || !ValidLocal(local) || !webstack.ValidDomain(domain) {
		return "", "", Error(fmt.Sprintf("%q is not an address the panel accepts (name@example.com, letters, digits and . _ + -).", s))
	}
	return local, domain, nil
}

// Destinations cleans an alias's destination list: comma, space or newline separated
// addresses, deduplicated, 1 to MaxDestinations.
func Destinations(in string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(in, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		l, d, err := ParseAddress(f)
		if err != nil {
			return nil, err
		}
		if a := l + "@" + d; !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 || len(out) > MaxDestinations {
		return nil, Error(fmt.Sprintf("Give 1 to %d destination addresses.", MaxDestinations))
	}
	return out, nil
}

// Mailbox is one mailbox as the node renders it.
type Mailbox struct {
	Address, Hash string
	QuotaMB       int64 // 0 = no limit
	// Disabled (account suspended): mail still arrives, but the mailbox can't sign in,
	// so it can neither read nor send.
	Disabled bool
}

// Alias forwards Source (local@domain, or *@domain for a catch-all) to Destinations.
type Alias struct {
	Source       string
	Destinations []string
}

func lines(ls []string) []byte {
	slices.Sort(ls)
	return []byte(strings.Join(append([]string{"# Written by panel-agent. Changes here are lost."}, ls...), "\n") + "\n")
}

// RenderDomains is Postfix's virtual_mailbox_domains table.
func RenderDomains(domains []string) []byte {
	ls := make([]string, len(domains))
	for i, d := range domains {
		ls[i] = d + " OK"
	}
	return lines(ls)
}

// RenderMailboxes is Postfix's virtual_mailbox_maps table: the addresses to accept
// (delivery goes to Dovecot over LMTP, which picks the folder, so the value is free).
// Each address maps to itself, the login that owns it, so the same table serves as
// smtpd_sender_login_maps: a mailbox can only send as its own address.
func RenderMailboxes(ms []Mailbox) []byte {
	ls := make([]string, len(ms))
	for i, m := range ms {
		ls[i] = m.Address + " " + m.Address
	}
	return lines(ls)
}

// RelayUser is an account's website relay login. It is not an address of any hosted
// domain, so no mail is ever delivered to it.
func RelayUser(uid int) string { return fmt.Sprintf("t%d@relay.invalid", uid) }

var reRelayUser = regexp.MustCompile(`^t[1-9][0-9]{5,9}@relay\.invalid$`)

func ValidRelayUser(s string) bool { return reRelayUser.MatchString(s) }

// RenderSenders is Postfix's smtpd_sender_login_maps table: who may send as an address.
// A mailbox sends as itself; relays (domain → relay login) send as any address of their
// domain, mailboxes included.
func RenderSenders(ms []Mailbox, relays map[string]string) []byte {
	var ls []string
	for _, m := range ms {
		l := m.Address + " " + m.Address
		if r := relays[domainOf(m.Address)]; r != "" {
			l += "," + r
		}
		ls = append(ls, l)
	}
	for d, r := range relays {
		ls = append(ls, "@"+d+" "+r)
	}
	return lines(ls)
}

func domainOf(addr string) string { _, d, _ := strings.Cut(addr, "@"); return d }

// RenderAliases is Postfix's virtual_alias_maps table. A catch-all is "@domain".
func RenderAliases(as []Alias) []byte {
	ls := make([]string, len(as))
	for i, a := range as {
		ls[i] = strings.TrimPrefix(a.Source, "*") + " " + strings.Join(a.Destinations, ",")
	}
	return lines(ls)
}

// RenderPasswd is the Dovecot passwd-file: user:password:uid:gid:gecos:home:shell:extra.
// uid, gid and home come from Dovecot's static userdb; the quota and a suspension are
// extra fields (space separated).
func RenderPasswd(ms []Mailbox) []byte {
	ls := make([]string, len(ms))
	for i, m := range ms {
		var extra []string
		if m.QuotaMB > 0 {
			extra = append(extra, fmt.Sprintf("userdb_quota_rule=*:storage=%dM", m.QuotaMB))
		}
		if m.Disabled {
			extra = append(extra, "nologin=y", "reason=Account_suspended")
		}
		ls[i] = m.Address + ":" + m.Hash + "::::::" + strings.Join(extra, " ")
	}
	return lines(ls)
}

// CheckMailbox and CheckAlias are what the node checks before rendering.
func CheckMailbox(m Mailbox) error {
	if _, _, err := ParseAddress(m.Address); err != nil || m.Address != strings.ToLower(m.Address) {
		return Error(fmt.Sprintf("bad address %q", m.Address))
	}
	if !ValidHash(m.Hash) {
		return Error("the password hash isn't an {ARGON2ID} string")
	}
	if m.QuotaMB < 0 || m.QuotaMB > MaxQuotaMB {
		return Error("quota out of range")
	}
	return nil
}

func CheckAlias(a Alias) error {
	local, domain, ok := strings.Cut(a.Source, "@")
	if !ok || (local != "*" && !ValidLocal(local)) || !webstack.ValidDomain(domain) {
		return Error(fmt.Sprintf("bad alias source %q", a.Source))
	}
	if len(a.Destinations) == 0 || len(a.Destinations) > MaxDestinations {
		return Error("bad number of destinations")
	}
	for _, d := range a.Destinations {
		if l, dom, err := ParseAddress(d); err != nil || l+"@"+dom != d {
			return Error(fmt.Sprintf("bad destination %q", d))
		}
	}
	return nil
}

// DKIMKey checks a base64 DER (PKIX) public key a node reported: RSA, 2048 to 4096 bits.
func DKIMKey(b64 string) error {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return Error("not base64")
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return Error("not a public key")
	}
	if rk, ok := k.(*rsa.PublicKey); !ok || rk.N.BitLen() < 2048 || rk.N.BitLen() > 4096 {
		return Error("not an RSA key of 2048 to 4096 bits")
	}
	return nil
}

// SPF and DMARC are the values new mail domains get. Mail leaves only through the
// mail node (web nodes relay through it), which is the domain's MX.
const (
	SPF   = "v=spf1 mx ~all"
	DMARC = "v=DMARC1; p=quarantine; adkim=r; aspf=r"
)

// Records are the DNS records a mail domain needs: MX to the mail node, SPF, DMARC, and
// DKIM once the node has reported its key ("" leaves it out).
func Records(mailHost, selector, dkimKey string) []dnszone.Record {
	rs := []dnszone.Record{
		{Name: "@", Type: "MX", Priority: 10, Content: mailHost},
		{Name: "@", Type: "TXT", Content: SPF},
		{Name: "_dmarc", Type: "TXT", Content: DMARC},
	}
	if dkimKey != "" {
		rs = append(rs, dnszone.Record{Name: selector + "._domainkey", Type: "TXT", Content: "v=DKIM1; k=rsa; p=" + dkimKey})
	}
	return rs
}

// Slot says which existing records a generated one stands for: the zone keeps its own
// MX, SPF or DMARC if it has one (two SPF records break SPF), and a DKIM record under the
// selector is replaced.
func Slot(r dnszone.Record) func(dnszone.Record) bool {
	switch {
	case r.Type == "MX":
		return func(x dnszone.Record) bool { return x.Type == "MX" && x.Name == "@" }
	case r.Type == "TXT" && r.Name == "@":
		return func(x dnszone.Record) bool {
			return x.Type == "TXT" && x.Name == "@" && strings.HasPrefix(strings.ToLower(x.Content), "v=spf1")
		}
	default:
		return func(x dnszone.Record) bool { return x.Type == r.Type && x.Name == r.Name }
	}
}
