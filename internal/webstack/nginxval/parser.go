// Package nginxval checks a customer's own Nginx rules and writes them again.
//
// The rules are parsed into a tree, every directive is checked against an allowlist
// (rules.go), and only text rendered from the checked tree (render.go) ever reaches
// Nginx. Text the customer typed, comments included, is never written to a configuration
// file, so a difference between this parser and Nginx's can't be used to slip something in.
package nginxval

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxBytes      = 16 << 10
	MaxDirectives = 100
	MaxArgs       = 16
	MaxDepth      = 2 // server rules: 0, inside location: 1, inside limit_except: 2
)

// Error is one problem, with the line it is on (0: the rules as a whole).
type Error struct {
	Line int
	Msg  string
}

func (e Error) Error() string {
	if e.Line == 0 {
		return e.Msg
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
}

// Errors is every problem found, in order of appearance.
type Errors []Error

func (e Errors) Error() string {
	s := make([]string, len(e))
	for i, x := range e {
		s[i] = x.Error()
	}
	return strings.Join(s, "; ")
}

// Node is one directive. Args hold the values as Nginx would see them (quotes and escapes
// resolved).
type Node struct {
	Line    int
	Name    string // lower case
	Args    []string
	IsBlock bool
	Block   []*Node
}

type tokenKind int

const (
	tokWord tokenKind = iota
	tokOpen
	tokClose
	tokEnd // ;
	tokEOF
)

type token struct {
	kind   tokenKind
	text   string
	quoted bool
	line   int
}

type lexer struct {
	s    string
	pos  int
	line int
}

func failf(line int, format string, args ...any) error {
	return Errors{{line, fmt.Sprintf(format, args...)}}
}

// checkText refuses text that no rule needs and parsers disagree about.
func checkText(s string) error {
	if len(s) > MaxBytes {
		return failf(0, "The rules are too long (%d KB at most).", MaxBytes>>10)
	}
	if !utf8.ValidString(s) {
		return failf(0, "The rules must be plain text (UTF-8).")
	}
	line := 1
	for _, r := range s {
		switch {
		case r == '\n':
			line++
		case r != '\t' && unicode.IsControl(r):
			return failf(line, "Control characters aren't allowed.")
		}
	}
	return nil
}

// next returns the next token. It follows Nginx's own rules for words, quotes and
// escapes, and refuses the forms that are easy to misread.
func (l *lexer) next() (token, error) {
	for l.pos < len(l.s) {
		switch c := l.s[l.pos]; c {
		case ' ', '\t':
			l.pos++
		case '\n':
			l.pos++
			l.line++
		case '#':
			if i := strings.IndexByte(l.s[l.pos:], '\n'); i >= 0 {
				l.pos += i
			} else {
				l.pos = len(l.s)
			}
		case '{', '}', ';':
			l.pos++
			return token{kind: map[byte]tokenKind{'{': tokOpen, '}': tokClose, ';': tokEnd}[c], line: l.line}, nil
		case '"', '\'':
			return l.word(c)
		default:
			return l.word(0)
		}
	}
	return token{kind: tokEOF, line: l.line}, nil
}

// word reads a bare word (quote 0) or a quoted one.
func (l *lexer) word(quote byte) (token, error) {
	t := token{kind: tokWord, quoted: quote != 0, line: l.line}
	if quote != 0 {
		l.pos++
	}
	var b strings.Builder
	for l.pos < len(l.s) {
		c := l.s[l.pos]
		switch {
		case c == '\n' && quote != 0:
			return t, failf(l.line, "A quoted value must end on the line it starts on.")
		case c == '\\':
			if l.pos+1 >= len(l.s) || l.s[l.pos+1] == '\n' {
				return t, failf(l.line, "A backslash can't end a line.")
			}
			// Nginx turns \" \' \\ into the character, \t \r \n into control characters,
			// and leaves any other pair as it is.
			n := l.s[l.pos+1]
			switch n {
			case '"', '\'', '\\':
				b.WriteByte(n)
			case 't', 'r', 'n':
				return t, failf(l.line, "\\%c isn't allowed (control characters).", n)
			default:
				if n >= utf8.RuneSelf || (quote == 0 && (n == ' ' || n == '\t')) {
					return t, failf(l.line, "Unexpected character after a backslash.")
				}
				b.WriteByte(c)
				b.WriteByte(n)
			}
			l.pos += 2
			continue
		case quote != 0 && c == quote:
			l.pos++
			if l.pos < len(l.s) && !strings.ContainsRune(" \t\n;{", rune(l.s[l.pos])) {
				return t, failf(l.line, "Put a space after the closing quote.")
			}
			t.text = b.String()
			return t, nil
		case quote == 0 && strings.IndexByte(" \t\n;{", c) >= 0:
			t.text = b.String()
			return t, nil
		case quote == 0 && (c == '"' || c == '\''):
			return t, failf(l.line, "Unexpected quote: put the whole value in quotes.")
		case quote == 0 && c == '}':
			return t, failf(l.line, "Unexpected }: end the rule with ; first, or put a value that contains { or } in quotes.")
		}
		b.WriteByte(c)
		l.pos++
	}
	if quote != 0 {
		return t, failf(t.line, "This quoted value never ends.")
	}
	t.text = b.String()
	return t, nil
}

type parser struct {
	lex   lexer
	count int
}

// parse reads the rules into a tree. It knows nothing about which directives exist.
func parse(raw string) ([]*Node, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	if err := checkText(raw); err != nil {
		return nil, err
	}
	p := &parser{lex: lexer{s: raw, line: 1}}
	return p.block(0, 0)
}

// block reads directives up to the closing brace (or the end of the text at depth 0).
func (p *parser) block(depth, openLine int) ([]*Node, error) {
	var out []*Node
	for {
		t, err := p.lex.next()
		if err != nil {
			return nil, err
		}
		switch t.kind {
		case tokEOF:
			if depth > 0 {
				return nil, failf(openLine, "This { is never closed.")
			}
			return out, nil
		case tokClose:
			if depth == 0 {
				return nil, failf(t.line, "Unexpected }.")
			}
			return out, nil
		case tokOpen:
			return nil, failf(t.line, "Unexpected {.")
		case tokEnd:
			return nil, failf(t.line, "Unexpected ;.")
		}
		n, err := p.directive(t, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
}

func (p *parser) directive(name token, depth int) (*Node, error) {
	n := &Node{Line: name.line, Name: strings.ToLower(name.text)}
	if name.quoted || n.Name == "" {
		return nil, failf(name.line, "Expected the name of a rule here.")
	}
	if p.count++; p.count > MaxDirectives {
		return nil, failf(name.line, "Too many rules (%d at most).", MaxDirectives)
	}
	for {
		t, err := p.lex.next()
		if err != nil {
			return nil, err
		}
		switch t.kind {
		case tokWord:
			if len(n.Args) == MaxArgs {
				return nil, failf(t.line, "%q has too many values (%d at most).", n.Name, MaxArgs)
			}
			n.Args = append(n.Args, t.text)
		case tokEnd:
			return n, nil
		case tokOpen:
			if depth == MaxDepth {
				return nil, failf(t.line, "Blocks are nested too deeply.")
			}
			n.IsBlock = true
			n.Block, err = p.block(depth+1, t.line)
			return n, err
		default:
			return nil, failf(n.Line, "%q doesn't end with ; or {.", n.Name)
		}
	}
}
