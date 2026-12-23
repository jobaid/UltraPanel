package nginxval

import (
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// Policy is what the account's plan allows. Zero values mean the defaults.
type Policy struct {
	MaxBodyBytes int64 // client_max_body_size; default 128 MiB
	MaxRegex     int   // regular expressions in all rules together; default 20
	MaxRegexLen  int   // default 256
}

func (p Policy) withDefaults() Policy {
	if p.MaxBodyBytes <= 0 {
		p.MaxBodyBytes = 128 << 20
	}
	if p.MaxRegex <= 0 {
		p.MaxRegex = 20
	}
	if p.MaxRegexLen <= 0 {
		p.MaxRegexLen = 256
	}
	return p
}

type context int

const (
	inServer context = 1 << iota
	inLocation
	inLimitExcept
)

type rule struct {
	in       context
	min, max int  // number of values
	block    bool // must have a { } block (others must not)
	once     bool // Nginx refuses a second one in the same block
	check    func(*validator, *Node, context)
}

// rules is the allowlist: a directive that isn't here doesn't exist for a customer.
// Filled in init because location refers back to it through the validator.
var rules map[string]rule

func init() {
	const both = inServer | inLocation
	onOff := func(v *validator, n *Node, _ context) {
		if n.Args[0] != "on" && n.Args[0] != "off" {
			v.fail(n, "%s is either on or off.", n.Name)
		}
	}
	rules = map[string]rule{
		"location":             {in: inServer, min: 1, max: 2, block: true, check: checkLocation},
		"limit_except":         {in: inLocation, min: 1, max: 7, block: true, once: true, check: checkLimitExcept},
		"try_files":            {in: both, min: 2, max: 6, once: true, check: checkTryFiles},
		"rewrite":              {in: both, min: 2, max: 3, check: checkRewrite},
		"return":               {in: both, min: 1, max: 2, check: checkReturn},
		"add_header":           {in: both, min: 2, max: 3, check: checkAddHeader},
		"expires":              {in: both, min: 1, max: 1, once: true, check: checkExpires},
		"etag":                 {in: both, min: 1, max: 1, once: true, check: onOff},
		"autoindex":            {in: both, min: 1, max: 1, once: true, check: onOff},
		"gzip":                 {in: both, min: 1, max: 1, once: true, check: onOff},
		"index":                {in: both, min: 1, max: 5, check: checkIndex},
		"error_page":           {in: both, min: 2, max: MaxArgs, check: checkErrorPage},
		"client_max_body_size": {in: both, min: 1, max: 1, once: true, check: checkBodySize},
		"allow":                {in: both | inLimitExcept, min: 1, max: 1, check: checkAddress},
		"deny":                 {in: both | inLimitExcept, min: 1, max: 1, check: checkAddress},
	}
}

// Directives lists what customers may use, for help texts.
func Directives() []string {
	out := make([]string, 0, len(rules))
	for k := range rules {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// blockedWhy explains the refusals customers run into most. It is help, not the boundary:
// anything missing from rules is refused all the same.
var blockedWhy = map[string]string{
	"include": "files can't be included", "root": "the panel sets the site's folder", "alias": "rules can't point outside the site's folder",
	"access_log": "the panel sets the logs", "error_log": "the panel sets the logs",
	"if": "use location, try_files or return instead", "set": "variables can't be set", "map": "variables can't be set",
	"listen": "the panel sets it", "server_name": "the panel sets it", "server": "write only what goes inside the server block",
	"auth_basic": "password protection isn't available here", "auth_basic_user_file": "password protection isn't available here",
}

type validator struct {
	policy    Policy
	errs      Errors
	regexes   int
	locations map[string]int // key → line it was first defined on
}

func (v *validator) fail(n *Node, format string, args ...any) {
	v.errs = append(v.errs, Error{n.Line, fmt.Sprintf(format, args...)})
}

// Validate parses the rules and checks every one of them. A returned error is an Errors
// with everything that was found.
func Validate(raw string, policy Policy) (*Config, error) {
	nodes, err := parse(raw)
	if err != nil {
		return nil, err
	}
	v := &validator{policy: policy.withDefaults(), locations: map[string]int{}}
	v.block(nodes, inServer)
	if len(v.errs) > 0 {
		return nil, v.errs
	}
	return &Config{nodes: nodes}, nil
}

func (v *validator) block(nodes []*Node, ctx context) {
	seen := map[string]int{}
	for _, n := range nodes {
		r, ok := rules[n.Name]
		if !ok {
			v.refuse(n)
			continue
		}
		switch {
		case r.in&ctx == 0 && n.Name == "location":
			v.fail(n, "A location can't be inside another one.")
			continue
		case r.in&ctx == 0 && ctx == inLimitExcept:
			v.fail(n, "Only allow and deny can be used inside limit_except.")
			continue
		case r.in&ctx == 0:
			v.fail(n, "%s can only be used inside a location.", n.Name)
			continue
		case n.IsBlock != r.block && r.block:
			v.fail(n, "%s needs a { } block.", n.Name)
			continue
		case n.IsBlock != r.block:
			v.fail(n, "%s doesn't take a { } block.", n.Name)
			continue
		case len(n.Args) < r.min || len(n.Args) > r.max:
			v.fail(n, "%s takes %s, not %d.", n.Name, values(r.min, r.max), len(n.Args))
			continue
		}
		if r.once && seen[n.Name] > 0 {
			v.fail(n, "%s is already set on line %d.", n.Name, seen[n.Name])
			continue
		}
		seen[n.Name] = n.Line
		r.check(v, n, ctx)
	}
}

func values(min, max int) string {
	switch {
	case min == max && min == 1:
		return "1 value"
	case min == max:
		return fmt.Sprintf("%d values", min)
	}
	return fmt.Sprintf("%d to %d values", min, max)
}

func (v *validator) refuse(n *Node) {
	name := n.Name
	if len(name) > 40 {
		name = name[:40] + "…"
	}
	why := blockedWhy[n.Name]
	if strings.HasSuffix(n.Name, "_pass") {
		why = "the panel decides where requests go"
	}
	if why != "" {
		why = ": " + why
	}
	v.fail(n, "%q isn't allowed%s.", name, why)
}

// ───────────────────────────── values

const noVars = ""

// rePath: what a path on the site may look like (variables are taken out first).
var rePath = regexp.MustCompile(`^[A-Za-z0-9/._~+@%,=:!-]*$`)

// reVar reads variables the way Nginx does: one digit, or a name.
var reVar = regexp.MustCompile(`\$([1-9]|[A-Za-z_][A-Za-z0-9_]*)?`)

// checkVars reports the first variable that isn't in allowed (space-separated names).
// Everything Nginx would read as a variable starts with $; ${name} is refused too.
func checkVars(s, allowed string) (bad string) {
	list := strings.Fields(allowed)
	for _, m := range reVar.FindAllStringIndex(s, -1) {
		if name := s[m[0]+1 : m[1]]; name == "" || !slices.Contains(list, name) {
			return s[m[0]:m[1]]
		}
	}
	return ""
}

// badPath says what is wrong with a site path, or "". Allowed variables count as nothing.
func badPath(s, allowed string) string {
	if v := checkVars(s, allowed); v == "$" {
		return "has a $ that isn't a variable"
	} else if v != "" {
		return "can't use " + v + " here"
	}
	lit := reVar.ReplaceAllString(s, "")
	switch {
	case strings.Contains(lit, ".."):
		return "can't contain .."
	case strings.Contains(lit, `\`):
		return "can't contain a backslash"
	case strings.Contains(s, "//"):
		return "can't contain //"
	case strings.Contains(s, "/."):
		return "can't name a hidden file or folder (starting with a dot)"
	case !rePath.MatchString(lit):
		return "has a character that isn't allowed"
	}
	return ""
}

// rePHPLike: names the panel handles (or refuses) as PHP, whatever the rules say.
var rePHPLike = regexp.MustCompile(`(?i)\.(php[0-9s]?|phtml|phar)(/|$)`)

// rePHPRegex recognises location patterns meant for PHP files. It only gives a helpful
// refusal: such a location would never be reached, because the panel's come first.
var rePHPRegex = regexp.MustCompile(`(?i)[.(|:](php[0-9s]?|phtml|phar)([|)$/\\]|$)`)

func checkACME(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "well-known") || strings.Contains(s, "acme-challenge")
}

// checkRegex refuses expressions that are too long, that Go's parser doesn't know (it has
// no lookaround and no backreferences) or that look slow on purpose. It is a heuristic,
// defence in depth rather than a proof: what stops a slow expression in the end is PCRE's
// own match limit.
func (v *validator) checkRegex(n *Node, s string) {
	if v.regexes++; v.regexes == v.policy.MaxRegex+1 {
		v.fail(n, "Too many regular expressions (%d at most).", v.policy.MaxRegex)
	}
	if len(s) > v.policy.MaxRegexLen {
		v.fail(n, "This regular expression is too long (%d characters at most).", v.policy.MaxRegexLen)
		return
	}
	re, err := syntax.Parse(s, syntax.Perl)
	if err != nil {
		v.fail(n, "This regular expression isn't allowed: it is invalid, or uses lookaround or backreferences.")
		return
	}
	if msg := slowRegex(re, false); msg != "" {
		v.fail(n, "This regular expression isn't allowed: %s.", msg)
	}
}

// slowRegex looks for repetition inside repetition, the cause of exponential matching.
func slowRegex(re *syntax.Regexp, repeated bool) string {
	inner := repeated
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
		inner = true
	case syntax.OpRepeat:
		inner = repeated || re.Max < 0 || re.Max > 1
	case syntax.OpAlternate, syntax.OpQuest, syntax.OpEmptyMatch:
		if repeated {
			return "it repeats a group with alternatives or optional parts"
		}
	case syntax.OpCapture:
		if re.Name != "" {
			return "groups can't have names"
		}
	}
	if repeated && inner && (re.Op == syntax.OpStar || re.Op == syntax.OpPlus || re.Op == syntax.OpRepeat) {
		return "it has a repetition inside a repetition"
	}
	for _, sub := range re.Sub {
		if msg := slowRegex(sub, inner); msg != "" {
			return msg
		}
	}
	return ""
}

// ───────────────────────────── directives

func checkLocation(v *validator, n *Node, _ context) {
	l := locationOf(n)
	regex := false
	switch l.Modifier {
	case "", "=", "^~":
	case "~", "~*":
		regex = true
	default:
		v.fail(n, "%q isn't a location modifier: use =, ^~, ~ or ~*.", l.Modifier)
		return
	}
	key := l.Modifier + " " + l.Path
	if l.Modifier == "^~" {
		key = " " + l.Path // Nginx keeps one table for both
	}
	switch {
	case strings.HasPrefix(l.Path, "@"):
		v.fail(n, "Named locations (@…) aren't allowed.")
	case checkACME(l.Path):
		v.fail(n, "The panel handles /.well-known/acme-challenge itself; rules can't change it.")
	case len(l.Path) > v.policy.MaxRegexLen:
		v.fail(n, "A location can be %d characters long at most.", v.policy.MaxRegexLen)
	case regex:
		if rePHPRegex.MatchString(l.Path) {
			v.fail(n, "The panel always handles PHP files itself, so this location would never be used. PHP in upload folders is already blocked.")
			break
		}
		v.checkRegex(n, l.Path)
	case !strings.HasPrefix(l.Path, "/"):
		v.fail(n, "A location starts with / (or has a space after =, ^~, ~ or ~*).")
	default:
		if msg := badPath(l.Path, noVars); msg != "" {
			v.fail(n, "The location %s.", msg)
		} else if rePHPLike.MatchString(l.Path) && !(l.Modifier == "=" && strings.HasSuffix(l.Path, ".php")) {
			v.fail(n, "For a PHP file, use an exact location: location = /file.php.")
		}
	}
	if first := v.locations[key]; first > 0 {
		v.fail(n, "This location is already defined on line %d.", first)
	} else {
		v.locations[key] = n.Line
	}
	v.block(n.Block, inLocation)
}

var methods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}

func checkLimitExcept(v *validator, n *Node, _ context) {
	for i, m := range n.Args {
		if !slices.Contains(methods, m) {
			v.fail(n, "limit_except takes these methods: %s.", strings.Join(methods, ", "))
			break
		}
		if slices.Contains(n.Args[:i], m) {
			v.fail(n, "%s is listed twice.", m)
		}
	}
	if len(n.Block) == 0 {
		v.fail(n, "limit_except needs allow or deny inside.")
	}
	v.block(n.Block, inLimitExcept)
}

// query variables hold exactly what the visitor sent (still encoded).
const queryVars = "args query_string is_args uri request_uri"

// target checks an address inside the site that Nginx continues with: a path, then
// perhaps a query. pathVars are the variables its path may use.
func target(s, pathVars string) string {
	path, query := s, ""
	if i := strings.IndexByte(s, '?'); i >= 0 {
		path, query = s[:i], s[i+1:]
	} else if i := strings.Index(s, "$is_args"); i >= 0 {
		path, query = s[:i], s[i:]
	}
	if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "$uri") {
		return "must start with /"
	}
	if msg := badPath(path, pathVars); msg != "" {
		return msg
	}
	if v := checkVars(query, queryVars+" "+pathVars); v != "" {
		return "can't use " + v + " here"
	}
	if !reQuery.MatchString(reVar.ReplaceAllString(query, "")) {
		return "has a character that isn't allowed in its query"
	}
	return ""
}

var reQuery = regexp.MustCompile(`^[A-Za-z0-9/._~+@%,=:!&?-]*$`)

func checkTryFiles(v *validator, n *Node, _ context) {
	last := len(n.Args) - 1
	for i, a := range n.Args {
		switch {
		case strings.HasPrefix(a, "="):
			if i != last || (a != "=403" && a != "=404" && a != "=410") {
				v.fail(n, "try_files can end with =403, =404 or =410.")
			}
		case strings.HasPrefix(a, "@"):
			v.fail(n, "Named locations (@…) aren't allowed.")
		case i == last:
			if msg := target(a, "uri"); msg != "" {
				v.fail(n, "%q %s.", a, msg)
			}
		default:
			// Files that are only looked for are sent as they are, so a script here would
			// show its source.
			msg := badPath(a, "uri")
			switch {
			case msg != "":
			case !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "$uri"):
				msg = "must start with / or $uri"
			case rePHPLike.MatchString(a):
				msg = "is a PHP file, which can only be the last value"
			}
			if msg != "" {
				v.fail(n, "%q %s.", a, msg)
			}
		}
	}
}

const captures = "1 2 3 4 5 6 7 8 9"

var reURL = regexp.MustCompile(`^(https?|\$scheme)://[A-Za-z0-9$_.-]+(:[0-9]{1,5})?([/?][A-Za-z0-9/._~+@%,=:!&?$#-]*)?$`)

// redirectURL checks an http(s) address or a path a visitor is sent to.
func redirectURL(s, vars string) string {
	if bad := checkVars(s, vars); bad != "" {
		return "can't use " + bad + " here"
	}
	if reURL.MatchString(s) {
		return ""
	}
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.Contains(s, "..") || !reQuery.MatchString(reVar.ReplaceAllString(s, "")) {
		return "must be a path starting with / or an address starting with http:// or https://"
	}
	return ""
}

func checkRewrite(v *validator, n *Node, ctx context) {
	v.checkRegex(n, n.Args[0])
	to, flag := n.Args[1], ""
	if len(n.Args) == 3 {
		flag = n.Args[2]
	}
	redirects := flag == "redirect" || flag == "permanent" || strings.HasPrefix(to, "http") || strings.HasPrefix(to, "$scheme")
	msg := ""
	if redirects {
		// Nginx encodes captures again when it redirects, so they can't break the header.
		msg = redirectURL(to, "scheme host http_host args query_string is_args "+captures)
	} else {
		// A captured part can be anything, even "..". That is safe because Nginx looks for a
		// location again, and the panel's own locations refuse every path with "/." in it.
		msg = target(to, captures)
	}
	if msg != "" {
		v.fail(n, "The new address %s.", msg)
	}
	switch flag {
	case "", "last", "redirect", "permanent":
	case "break":
		// break inside a location skips looking for one again, and with it those checks and PHP.
		if ctx == inLocation && !redirects && (strings.Contains(strings.SplitN(to, "?", 2)[0], "$") || rePHPLike.MatchString(to)) {
			v.fail(n, "Inside a location, break needs a fixed file that isn't PHP. Use last instead.")
		}
	default:
		v.fail(n, "The flag of a rewrite is last, break, redirect or permanent.")
	}
	if flag == "" && ctx == inLocation && !redirects {
		v.fail(n, "Inside a location, end a rewrite with last (or redirect, permanent or break).")
	}
}

var returnCodes = []string{"200", "204", "301", "302", "307", "308", "400", "401", "403", "404", "405", "410", "429", "444", "451", "503"}

// headerVars are safe in a response header: they can't hold a line break, which $uri and
// captures (decoded text) can.
const headerVars = "args is_args query_string request_uri host http_host scheme"

func checkReturn(v *validator, n *Node, _ context) {
	code := n.Args[0]
	if !slices.Contains(returnCodes, code) {
		v.fail(n, "return takes one of these codes: %s.", strings.Join(returnCodes, ", "))
		return
	}
	redirect := code == "301" || code == "302" || code == "307" || code == "308"
	if len(n.Args) == 1 {
		if redirect {
			v.fail(n, "return %s needs the address to send visitors to.", code)
		}
		return
	}
	body := n.Args[1]
	switch {
	case len(body) > 512:
		v.fail(n, "The text or address of return can be 512 characters long at most.")
	case redirect:
		if msg := redirectURL(body, headerVars); msg != "" {
			v.fail(n, "The address %s.", msg)
		}
	default:
		if bad := checkVars(body, headerVars); bad != "" {
			v.fail(n, "return can't use %s.", bad)
		}
	}
}

var (
	reHeader       = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	reHeaderValue  = regexp.MustCompile(`^[\x20-\x7e]*$`)
	blockedHeaders = []string{"set-cookie", "transfer-encoding", "content-length", "host", "connection", "upgrade", "te"}
)

func checkAddHeader(v *validator, n *Node, _ context) {
	name := strings.ToLower(n.Args[0])
	switch {
	case !reHeader.MatchString(n.Args[0]):
		v.fail(n, "A header name has letters, digits and hyphens (64 at most).")
	case slices.Contains(blockedHeaders, name) || strings.HasPrefix(name, "x-ultrapanel-") || strings.HasPrefix(name, "x-accel-"):
		v.fail(n, "Rules can't set the %s header.", n.Args[0])
	}
	if len(n.Args[1]) > 1024 || !reHeaderValue.MatchString(n.Args[1]) {
		v.fail(n, "A header value is plain text on one line, 1024 characters long at most.")
	} else if bad := checkVars(n.Args[1], headerVars); bad != "" {
		v.fail(n, "add_header can't use %s.", bad)
	}
	if len(n.Args) == 3 && n.Args[2] != "always" {
		v.fail(n, "The third value of add_header can only be always.")
	}
}

var reDuration = regexp.MustCompile(`^([1-9][0-9]{0,8})([smhdwMy]?)$`)

func checkExpires(v *validator, n *Node, _ context) {
	a := n.Args[0]
	if a == "off" || a == "epoch" || a == "max" {
		return
	}
	if m := reDuration.FindStringSubmatch(a); m != nil {
		num, _ := strconv.ParseInt(m[1], 10, 64)
		num *= map[string]int64{"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "M": 30 * 86400, "y": 365 * 86400}[m[2]]
		if num >= 30 && num <= 365*86400 {
			return
		}
	}
	v.fail(n, "expires is off, epoch, max, or a time from 30s to 365d.")
}

var reFileName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$`)

func checkIndex(v *validator, n *Node, _ context) {
	for _, a := range n.Args {
		if !reFileName.MatchString(a) || strings.Contains(a, "..") {
			v.fail(n, "index takes simple file names, without / or a leading dot.")
			return
		}
	}
}

var reErrorCode = regexp.MustCompile(`^[45][0-9][0-9]$`)

func checkErrorPage(v *validator, n *Node, _ context) {
	last := len(n.Args) - 1
	for _, a := range n.Args[:last] {
		if !reErrorCode.MatchString(a) || a == "499" {
			v.fail(n, "error_page takes codes from 400 to 599 and then the page, for example: error_page 404 /404.html;")
			return
		}
	}
	uri := n.Args[last]
	if !strings.HasPrefix(uri, "/") {
		v.fail(n, "The error page must be a path on this site, starting with /.")
	} else if msg := badPath(uri, noVars); msg != "" {
		v.fail(n, "The error page %s.", msg)
	}
}

var reSize = regexp.MustCompile(`^([1-9][0-9]{0,12})([kKmM]?)$`)

func checkBodySize(v *validator, n *Node, _ context) {
	m := reSize.FindStringSubmatch(n.Args[0])
	if m == nil {
		v.fail(n, "client_max_body_size is a size such as 512k or 64m (0 and g aren't allowed).")
		return
	}
	num, _ := strconv.ParseInt(m[1], 10, 64)
	switch strings.ToLower(m[2]) {
	case "k":
		num <<= 10
	case "m":
		num <<= 20
	}
	if num > v.policy.MaxBodyBytes {
		v.fail(n, "Uploads can be %dm at most on this plan.", v.policy.MaxBodyBytes>>20)
	}
}

func checkAddress(v *validator, n *Node, _ context) {
	a := n.Args[0]
	if a == "all" {
		return
	}
	var addr netip.Addr
	if p, err := netip.ParsePrefix(a); err == nil {
		addr = p.Addr()
	} else if addr, err = netip.ParseAddr(a); err != nil {
		v.fail(n, "%s takes an IP address, a range such as 203.0.113.0/24, or all.", n.Name)
		return
	}
	if addr.Zone() != "" || addr.Is4In6() {
		v.fail(n, "%s can't use this form of address.", n.Name)
	}
}
