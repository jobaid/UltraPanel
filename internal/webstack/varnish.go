package webstack

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// VCL is Varnish's main configuration, the same on every server. It includes TenantsVCL.
//
//go:embed default.vcl
var VCL []byte

// WAFConf is the firewall's server-wide configuration, a template (see ApacheShared).
//
//go:embed waf.conf
var WAFConf string

func (p Paths) VCLFile() string        { return p.VarnishDir + "/default.vcl" }
func (p Paths) TenantsVCLFile() string { return p.VarnishDir + "/tenants.vcl" }

// VCLPrefix starts the names of the configurations the agent loads into Varnish. Only
// those may ever be discarded.
const VCLPrefix = "up_"

// VCLName names a configuration inside Varnish after its content, so a changed one gets
// loaded under a new name and an unchanged one isn't loaded twice.
func VCLName(tenants []byte) string {
	h := sha256.New()
	h.Write(VCL)
	h.Write(tenants)
	return fmt.Sprintf("%s%x", VCLPrefix, h.Sum(nil)[:10])
}

// VarnishPreset is how Varnish treats a site's cookies and addresses.
type VarnishPreset string

const (
	PresetNone      VarnishPreset = "none"
	PresetWordPress VarnishPreset = "wordpress"
	PresetDrupal11  VarnishPreset = "drupal11"
)

// VarnishSettings are what an account can choose for its cache. There is no way to give
// Varnish code: every field has a strict form.
type VarnishSettings struct {
	Enabled             bool
	DefaultTTLSeconds   int // 0 = 300
	Preset              VarnishPreset
	PurgeToken          string // hex; "" = nothing can be cleared
	CustomBypassPaths   []string
	CustomBypassCookies []string
}

// AccountVarnishConfig is one account in tenants.vcl.
type AccountVarnishConfig struct {
	AccountID string
	WebServer string
	VarnishSettings
}

const (
	MinVarnishTTL, MaxVarnishTTL = 10, 7 * 86400
	MaxBypass                    = 20 // paths, and cookies
	defaultVarnishTTL            = 300
)

var (
	reAccountID  = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,64}$`)
	rePurgeToken = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
	reBypassPath = regexp.MustCompile(`^/[A-Za-z0-9/._~-]{0,199}$`)
	reCookieName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// ValidBypassPath reports whether p can be an exception from the cache.
func ValidBypassPath(p string) bool {
	return reBypassPath.MatchString(p) && !strings.Contains(p, "..") && !strings.Contains(p, "//")
}

// ValidBypassCookie reports whether name is a plain cookie name.
func ValidBypassCookie(name string) bool { return reCookieName.MatchString(name) }

// Validate checks the settings before anything is rendered.
func (v VarnishSettings) Validate() error {
	switch {
	case !slices.Contains([]VarnishPreset{"", PresetNone, PresetWordPress, PresetDrupal11}, v.Preset):
		return invalid("varnish preset %q", v.Preset)
	case v.DefaultTTLSeconds != 0 && (v.DefaultTTLSeconds < MinVarnishTTL || v.DefaultTTLSeconds > MaxVarnishTTL):
		return invalid("varnish default_ttl_seconds %d", v.DefaultTTLSeconds)
	case v.PurgeToken != "" && !rePurgeToken.MatchString(v.PurgeToken):
		return invalid("varnish purge token") // never quote it: errors are logged
	case len(v.CustomBypassPaths) > MaxBypass || len(v.CustomBypassCookies) > MaxBypass:
		return invalid("more than %d varnish exceptions", MaxBypass)
	}
	for _, p := range v.CustomBypassPaths {
		if !ValidBypassPath(p) {
			return invalid("varnish bypass path %q", p)
		}
	}
	for _, c := range v.CustomBypassCookies {
		if !ValidBypassCookie(c) {
			return invalid("varnish bypass cookie %q", c)
		}
	}
	return nil
}

// RenderTenantsVCL renders the subroutines that know the accounts. Accounts are sorted, so
// the same set always gives the same text.
//
// ponytail: a chain of comparisons, walked for every request. Fine for the few hundred
// accounts a server holds; split it by the id's first characters if that ever shows.
func RenderTenantsVCL(accounts []AccountVarnishConfig) ([]byte, error) {
	accounts = slices.Clone(accounts)
	slices.SortFunc(accounts, func(a, b AccountVarnishConfig) int { return strings.Compare(a.AccountID, b.AccountID) })
	var route, token, ttl strings.Builder
	elseif := func(b *strings.Builder) string {
		if b.Len() == 0 {
			return "\t"
		}
		return " else "
	}
	for i, a := range accounts {
		switch {
		case !reAccountID.MatchString(a.AccountID):
			return nil, invalid("account id %q", a.AccountID)
		case i > 0 && accounts[i-1].AccountID == a.AccountID:
			return nil, invalid("account %s twice", a.AccountID)
		case a.WebServer != Nginx && a.WebServer != Apache:
			return nil, invalid("web_server %q", a.WebServer)
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}

		fmt.Fprintf(&route, "%sif (req.http.X-UltraPanel-Account == \"%s\") {\n\t\tset req.backend_hint = origin_%s;\n", elseif(&route), a.AccountID, a.WebServer)
		if !a.Enabled {
			route.WriteString("\t\treturn (pass);\n\t}")
			continue // nothing of it is cached, so nothing needs a lifetime or clearing
		}
		preset := a.Preset
		if preset == "" {
			preset = PresetNone
		}
		fmt.Fprintf(&route, "\t\tset req.http.X-UltraPanel-Preset = \"%s\";\n", preset)
		if len(a.CustomBypassPaths) > 0 {
			q := make([]string, len(a.CustomBypassPaths))
			for i, p := range a.CustomBypassPaths {
				q[i] = regexp.QuoteMeta(strings.TrimSuffix(p, "/"))
			}
			fmt.Fprintf(&route, "\t\tif (req.url ~ \"^(%s)(/|\\?|$)\") {\n\t\t\treturn (pass);\n\t\t}\n", strings.Join(q, "|"))
		}
		if len(a.CustomBypassCookies) > 0 {
			q := make([]string, len(a.CustomBypassCookies))
			for i, c := range a.CustomBypassCookies {
				q[i] = regexp.QuoteMeta(c)
			}
			fmt.Fprintf(&route, "\t\tif (req.http.Cookie ~ \"(^|;\\s*)(%s)=\") {\n\t\t\treturn (pass);\n\t\t}\n", strings.Join(q, "|"))
		}
		route.WriteString("\t}")

		if a.PurgeToken != "" {
			fmt.Fprintf(&token, "%sif (req.http.X-UltraPanel-Account == \"%s\" && req.http.X-UltraPanel-Purge == \"%s\") {\n\t\tset req.http.X-UltraPanel-Authorized = \"yes\";\n\t}",
				elseif(&token), a.AccountID, a.PurgeToken)
		}
		seconds := a.DefaultTTLSeconds
		if seconds == 0 {
			seconds = defaultVarnishTTL
		}
		fmt.Fprintf(&ttl, "%sif (bereq.http.X-UltraPanel-Account == \"%s\") {\n\t\tset beresp.ttl = %ds;\n\t}", elseif(&ttl), a.AccountID, seconds)
	}
	unknown := "\treturn (synth(404, \"Not found\"));"
	if route.Len() > 0 {
		unknown = " else {\n\t\treturn (synth(404, \"Not found\"));\n\t}"
	}
	return fmt.Appendf(nil, `%s# Holds the accounts' purge tokens: readable by root and Varnish only.

sub ultrapanel_route_account {
%s%s
}

sub ultrapanel_verify_purge_token {
%s
}

sub ultrapanel_account_ttl {
%s
}
`, managed, route.String(), unknown, token.String(), ttl.String()), nil
}

// ── clearing

// Limits of a clear request.
const (
	MaxPurgeURL  = 2048
	MaxPurgeTags = 100
)

var (
	rePurgeURL     = regexp.MustCompile(`^/[A-Za-z0-9/._~+@%,=:!&?*;()'$\[\]-]*$`)
	rePurgePattern = regexp.MustCompile(`^\^/[A-Za-z0-9/._~+@%,=:!&?*()|\[\]\\$^{}-]*$`)
	reCacheTag     = regexp.MustCompile(`^[A-Za-z0-9_:.-]{1,255}$`)
)

// ValidPurgeURL reports whether u is the path and query of one page.
func ValidPurgeURL(u string) bool { return len(u) <= MaxPurgeURL && rePurgeURL.MatchString(u) }

// ValidPurgePattern reports whether p is a regular expression on path and query, starting
// with ^/. It has no white space, which is what separates the parts of a ban.
func ValidPurgePattern(p string) bool {
	if len(p) > 256 || !rePurgePattern.MatchString(p) {
		return false
	}
	_, err := regexp.Compile(p)
	return err == nil
}

// PurgePrefix is the pattern that matches every address below a path.
func PurgePrefix(p string) string { return "^" + regexp.QuoteMeta(p) }

// ValidCacheTags reports whether these are Drupal cache tags ("node:12", "config:system.site").
func ValidCacheTags(tags []string) bool {
	return len(tags) > 0 && len(tags) <= MaxPurgeTags && !slices.ContainsFunc(tags, func(t string) bool { return !reCacheTag.MatchString(t) })
}
