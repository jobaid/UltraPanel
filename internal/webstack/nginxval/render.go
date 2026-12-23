package nginxval

import (
	"regexp"
	"strings"
)

// Config is a set of rules that passed every check. The only way to get one is Validate.
type Config struct{ nodes []*Node }

// ValidateAndRender checks the rules and returns them in canonical form.
func ValidateAndRender(raw string, policy Policy) (string, error) {
	c, err := Validate(raw, policy)
	if err != nil {
		return "", err
	}
	return c.Render(0, nil), nil
}

// Has reports whether a directive is used outside any location.
func (c *Config) Has(name string) bool { return has(c.nodes, name) }

func has(nodes []*Node, name string) bool {
	for _, n := range nodes {
		if n.Name == name {
			return true
		}
	}
	return false
}

// HasLocation reports whether the rules define the plain (or ^~) location of a path.
func (c *Config) HasLocation(path string) bool {
	for _, n := range c.nodes {
		if l := locationOf(n); n.Name == "location" && l.Path == path && (l.Modifier == "" || l.Modifier == "^~") {
			return true
		}
	}
	return false
}

// LimitsByAddress reports whether any rule lets only some addresses in. Pages of such a
// site can't be cached: a cache answers before these rules are looked at.
func (c *Config) LimitsByAddress() bool { return usesAllow(c.nodes) }

func usesAllow(nodes []*Node) bool {
	for _, n := range nodes {
		if n.Name == "allow" || usesAllow(n.Block) {
			return true
		}
	}
	return false
}

// Location is one location block, for the panel's additions to it.
type Location struct {
	Modifier, Path string // "", "=", "^~", "~" or "~*"; the path or regular expression
	node           *Node
}

func locationOf(n *Node) Location {
	l := Location{node: n}
	switch len(n.Args) {
	case 1:
		l.Path = n.Args[0]
	case 2:
		l.Modifier, l.Path = n.Args[0], n.Args[1]
	}
	return l
}

// Has reports whether the location itself uses a directive.
func (l Location) Has(name string) bool { return has(l.node.Block, name) }

const indentStep = "    "

// Render writes the rules in canonical form, without comments, indented by the given
// number of steps. inside returns the panel's own lines for a location (each without
// indentation and without a newline), which are written after the customer's; it may be nil.
func (c *Config) Render(indent int, inside func(Location) []string) string {
	var b strings.Builder
	render(&b, c.nodes, indent, inside)
	return b.String()
}

func render(b *strings.Builder, nodes []*Node, indent int, inside func(Location) []string) {
	pad := strings.Repeat(indentStep, indent)
	for _, n := range nodes {
		b.WriteString(pad + n.Name)
		for _, a := range n.Args {
			b.WriteString(" " + quote(a))
		}
		if !n.IsBlock {
			b.WriteString(";\n")
			continue
		}
		b.WriteString(" {\n")
		render(b, n.Block, indent+1, inside)
		if n.Name == "location" && inside != nil {
			for _, line := range inside(locationOf(n)) {
				b.WriteString(pad + indentStep + line + "\n")
			}
		}
		b.WriteString(pad + "}\n")
	}
}

// reBare: values that mean the same to Nginx without quotes.
var reBare = regexp.MustCompile(`^[A-Za-z0-9_./:$?&=~*^|()\[\]+,%@!<>\\-]+$`)

// quote writes a value so that Nginx reads exactly the same value back.
func quote(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			b.WriteString(`\"`)
		// Nginx keeps a backslash before most characters (\. stays \.), so it only needs
		// doubling where Nginx would read an escape.
		case s[i] == '\\' && (i+1 == len(s) || strings.IndexByte(`"'\trn`, s[i+1]) >= 0):
			b.WriteString(`\\`)
		default:
			b.WriteByte(s[i])
		}
	}
	if reBare.MatchString(s) {
		return b.String()
	}
	return `"` + b.String() + `"`
}
