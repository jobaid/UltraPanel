// Package cpbackup reads cPanel account backups (cpmove-USER.tar.gz and the like) for the
// importer (ADR-031). It is written from cPanel's published description of the archive.
// The formats of the domain lists aren't published, so it reads them leniently, leaves out
// what it doesn't understand and says so; an admin reviews the result before anything is
// made. Everything in a backup is untrusted.
package cpbackup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/jobaid/UltraPanel/internal/webstack"
)

// Site is a site found in a backup.
type Site struct {
	Name    string   `json:"name"`
	Docroot string   `json:"docroot"` // in the home folder
	Aliases []string `json:"aliases,omitempty"`
}

// Database is a database found in a backup. Suffix is its name here after t<uid>_.
type Database struct {
	Name   string `json:"name"`
	Suffix string `json:"suffix"`
	Bytes  int64  `json:"bytes"`
}

// Summary is what a backup holds that can be imported, and Notes about what can't.
type Summary struct {
	User      string     `json:"user"`
	Sites     []Site     `json:"sites"`
	Databases []Database `json:"databases"`
	Files     int        `json:"files"`
	Bytes     int64      `json:"bytes"`
	Notes     []string   `json:"notes,omitempty"`
}

const (
	maxList = 1 << 20 // bytes read of a domain list
	maxEach = 200     // sites, and databases
)

var (
	errNotBackup = errors.New("this isn't a cPanel account backup")
	reDatabase   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	reFile       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(tar|tar\.gz|tgz)$`)
	reNotSuffix  = regexp.MustCompile(`[^a-z0-9_]+`)
	reArchive    = regexp.MustCompile(`^(backup|cpmove)-.*\.tar(\.gz)?$`)
	// Entries at the top of a backup; anything else there is the folder around them.
	topLevel = []string{"homedir", "mysql", "cp", "userdata", "addons", "pds", "sds", "sds2", "psql", "cron", "homedir_paths", "homedir.tar", "version"}
	// Folders of a cPanel home that mean nothing here, or must not come along.
	leaveOut = []string{"mail", "etc", "ssl", "tmp", "logs", "access-logs", "www", "public_ftp"}
)

// ValidFile reports whether name is a backup's file name an import takes: a plain name.
func ValidFile(name string) bool { return reFile.MatchString(name) }

// inBackup turns an entry's name into its path in the backup ("homedir/public_html/x"), or
// "" for the folder around everything.
func inBackup(name string) string {
	p := path.Clean("/" + name)[1:] // rooted, so ".." can't climb out
	first, rest, _ := strings.Cut(p, "/")
	if slices.Contains(topLevel, first) {
		return p
	}
	return rest
}

// inHome is the path in the home folder of a backup entry worth importing.
func inHome(p string) (string, bool) {
	rel, ok := strings.CutPrefix(p, "homedir/")
	if !ok || rel == "" {
		return "", false
	}
	first, rest, _ := strings.Cut(rel, "/")
	// Top-level dot entries are cPanel's, caches, or keys that would open the account (.ssh).
	if first[0] == '.' || slices.Contains(leaveOut, first) || rest == "" && reArchive.MatchString(first) {
		return "", false
	}
	return rel, true
}

// walk calls fn for every entry, those of a homedir.tar inside the backup included.
func walk(r io.Reader, fn func(p string, h *tar.Header, r io.Reader) error) error {
	br := bufio.NewReaderSize(r, 1<<16)
	r = br
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(br)
		if err != nil {
			return damaged(err)
		}
		r = z
	}
	return walkTar(r, "", fn)
}

func walkTar(r io.Reader, prefix string, fn func(p string, h *tar.Header, r io.Reader) error) error {
	t := tar.NewReader(r)
	for {
		h, err := t.Next()
		if err == io.EOF {
			// To the end, so gzip checks its checksum.
			if _, err := io.Copy(io.Discard, r); err != nil {
				return damaged(err)
			}
			return nil
		}
		if err != nil {
			return damaged(err)
		}
		p := inBackup(h.Name)
		if prefix != "" {
			p = path.Join(prefix, path.Clean("/"+h.Name))
		}
		if p == "" {
			continue
		}
		if p == "homedir.tar" && h.Typeflag == tar.TypeReg {
			if err := walkTar(t, "homedir", fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(p, h, t); err != nil {
			return err
		}
	}
}

func damaged(err error) error {
	return fmt.Errorf("the backup is damaged or incomplete: %v", err)
}

func isFile(h *tar.Header) bool { return h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeGNUSparse }

// pairs reads "key=value" (or "key: value") lines, in order.
func pairs(b []byte) (out [][2]string) {
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSpace(l)
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			k, v, _ = strings.Cut(l, ":")
		}
		if k = strings.TrimSpace(k); k != "" && k[0] != '#' && k != "---" {
			out = append(out, [2]string{k, strings.TrimSpace(v)})
		}
	}
	return out
}

// dotted turns cPanel's name for a subdomain, blog_example.com, into blog.example.com.
func dotted(s string) string {
	if i := strings.LastIndexByte(s, '_'); i >= 0 { // a main domain has none, a subdomain may
		s = s[:i] + "." + s[i+1:]
	}
	return strings.ToLower(s)
}

// Inspect reads a whole backup and reports what can be imported.
func Inspect(r io.Reader) (*Summary, error) {
	s := &Summary{Sites: []Site{}, Databases: []Database{}}
	lists := map[string][]byte{}
	var account []byte
	mail, cron, postgres := false, false, false
	note := func(format string, a ...any) {
		if len(s.Notes) < 50 {
			s.Notes = append(s.Notes, fmt.Sprintf(format, a...))
		}
	}
	err := walk(r, func(p string, h *tar.Header, r io.Reader) error {
		dir, name := path.Split(p)
		switch {
		case !isFile(h):
		case dir == "cp/" && account == nil:
			b, err := io.ReadAll(io.LimitReader(r, maxList))
			if err != nil {
				return damaged(err)
			}
			s.User, account = name, b
		case p == "addons" || p == "pds" || p == "sds2":
			b, err := io.ReadAll(io.LimitReader(r, maxList))
			if err != nil {
				return damaged(err)
			}
			lists[p] = b
		case dir == "mysql/" && strings.HasSuffix(name, ".sql"):
			name = strings.TrimSuffix(name, ".sql")
			if slices.ContainsFunc(s.Databases, func(d Database) bool { return d.Name == name }) {
				return errors.New("the backup holds the database " + name + " twice")
			}
			if !reDatabase.MatchString(name) || len(s.Databases) == maxEach {
				note("The database %.80q was left out: its name can't be used, or there are more than %d.", name, maxEach)
				break
			}
			s.Databases = append(s.Databases, Database{Name: name, Bytes: h.Size})
		case dir == "psql/" && strings.HasSuffix(name, ".tar") && h.Size > 0:
			postgres = true
		case dir == "cron/" && h.Size > 0:
			cron = true
		case strings.HasPrefix(p, "homedir/mail/"):
			mail = true
		default:
			if _, ok := inHome(p); ok {
				s.Files++
				s.Bytes += h.Size
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if account == nil {
		return nil, errNotBackup
	}
	s.sites(account, lists, note)
	s.suffixes()
	for _, x := range []struct {
		found bool
		text  string
	}{
		{mail, "Mailboxes and their mail aren't imported."},
		{cron, "Cron jobs aren't imported."},
		{postgres, "PostgreSQL databases aren't imported."},
	} {
		if x.found {
			note("%s", x.text)
		}
	}
	return s, nil
}

func (s *Summary) sites(account []byte, lists map[string][]byte, note func(string, ...any)) {
	seen := map[string]bool{}
	add := func(name, docroot string) {
		name = strings.ToLower(name)
		switch {
		case seen[name]:
		case !webstack.ValidDomain(name):
			note("The domain %.80q was left out: that name can't be used here.", name)
		case !webstack.ValidDocroot(docroot):
			note("The site %s was left out: its folder %.80q isn't known or can't be used here.", name, docroot)
		case len(s.Sites) == maxEach:
			note("The site %s was left out: there are more than %d.", name, maxEach)
		default:
			s.Sites = append(s.Sites, Site{Name: name, Docroot: docroot})
		}
		seen[name] = true
	}
	for _, kv := range pairs(account) {
		if kv[0] == "DNS" { // the main domain; DNS1 and so on are the others
			add(kv[1], "public_html")
			break
		}
	}
	if len(s.Sites) == 0 {
		note("The backup doesn't name a main domain.")
	}
	folders := map[string]string{} // by subdomain
	var subs []string
	for _, kv := range pairs(lists["sds2"]) {
		f := kv[1]
		if rest, ok := strings.CutPrefix(f, "/home"); ok { // some versions write the full path
			if _, rel, ok := strings.Cut(rest, "/"+s.User+"/"); ok {
				f = rel
			}
		}
		sub := dotted(kv[0])
		folders[sub], subs = strings.Trim(f, "/"), append(subs, sub)
	}
	for _, kv := range pairs(lists["addons"]) {
		sub := dotted(kv[1])
		add(kv[0], folders[sub])
		seen[sub] = true // only cPanel's own handle for the addon domain
	}
	for _, sub := range subs {
		add(sub, folders[sub])
	}
	for _, kv := range pairs(lists["pds"]) {
		name := strings.ToLower(kv[0])
		if len(s.Sites) == 0 || seen[name] {
			continue
		}
		seen[name] = true
		if !webstack.ValidDomain(name) || len(s.Sites[0].Aliases) >= 40 {
			note("The alias %.80q was left out.", name)
			continue
		}
		s.Sites[0].Aliases = append(s.Sites[0].Aliases, name)
	}
}

// suffixes names the databases for here: shop_wp of user shop becomes wp.
func (s *Summary) suffixes() {
	used := map[string]bool{}
	for i := range s.Databases {
		d := &s.Databases[i]
		base := Suffix(strings.TrimPrefix(d.Name, s.User+"_"), 44)
		d.Suffix = base
		for n := 2; used[d.Suffix]; n++ {
			d.Suffix = fmt.Sprintf("%s_%d", base, n)
		}
		used[d.Suffix] = true
	}
}

// Suffix makes name fit after t<uid>_ in a database or user name.
func Suffix(name string, max int) string {
	name = reNotSuffix.ReplaceAllString(strings.ToLower(name), "_")
	if len(name) > max {
		name = name[:max]
	}
	if name == "" {
		return "import"
	}
	return name
}

// Extract reads a backup again. It writes the home folder's files to home as a plain tar:
// only files, folders and links, no owners, no setuid, and docroots (with the folders above
// them) readable by the web server. It calls load with each database dump, cleaned, as
// it comes by.
func Extract(r io.Reader, docroots []string, home io.Writer, load func(name string, sql io.Reader) error) error {
	open := map[string]bool{}
	for _, d := range docroots {
		for ; d != "."; d = path.Dir(d) {
			open[d] = true
		}
	}
	out := tar.NewWriter(home)
	err := walk(r, func(p string, h *tar.Header, r io.Reader) error {
		if name, ok := strings.CutPrefix(p, "mysql/"); ok && isFile(h) {
			if name, ok = strings.CutSuffix(name, ".sql"); ok && reDatabase.MatchString(name) {
				return load(name, CleanSQL(r))
			}
			return nil
		}
		rel, ok := inHome(p)
		if !ok {
			return nil
		}
		n := &tar.Header{Name: rel, Mode: h.Mode & 0o777, ModTime: h.ModTime, Typeflag: h.Typeflag}
		switch {
		case h.Typeflag == tar.TypeDir:
			n.Name += "/"
			n.Mode |= 0o700
			if open[rel] {
				n.Mode |= 0o055
			}
		case isFile(h):
			n.Typeflag, n.Size = tar.TypeReg, h.Size
		case h.Typeflag == tar.TypeSymlink:
			n.Linkname = h.Linkname // followed only with the tenant's rights
		case h.Typeflag == tar.TypeLink:
			target := inBackup(h.Linkname)
			if !strings.HasPrefix(target, "homedir/") { // inside homedir.tar, names start at the home
				target = path.Join("homedir", path.Clean("/"+h.Linkname))
			}
			if n.Linkname, ok = inHome(target); !ok {
				return nil
			}
		default: // devices, pipes
			return nil
		}
		if err := out.WriteHeader(n); err != nil {
			return fmt.Errorf("unpack %.200q: %w", rel, err)
		}
		if n.Size > 0 {
			if _, err := io.Copy(out, r); err != nil {
				return fmt.Errorf("unpack %.200q: %w", rel, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return out.Close()
}

var (
	reDefiner = regexp.MustCompile("DEFINER\\s*=\\s*`[^`]*`@`[^`]*`")
	// Lines a dump may start with that need rights a customer doesn't have, or that switch
	// to another database. (The last is a MariaDB marker MySQL's client stumbles over.)
	dropLines = [][]byte{[]byte("CREATE DATABASE "), []byte("USE `"), []byte("/*!40000 DROP DATABASE "),
		[]byte("SET @@SESSION.SQL_LOG_BIN"), []byte("SET @@GLOBAL.GTID_PURGED"), []byte("/*!999999\\-"), []byte("/*M!999999\\-")}
)

// CleanSQL passes a dump through without what a customer's MySQL user may not do: accounts
// that don't exist here as DEFINER, switching databases, server-wide settings. This only
// makes honest dumps load. What stops hostile ones is the rights they are loaded with.
func CleanSQL(r io.Reader) io.Reader {
	return &sqlCleaner{r: bufio.NewReaderSize(r, 1<<16), start: true}
}

type sqlCleaner struct {
	r           *bufio.Reader
	buf         []byte
	start, drop bool // at the start of a line; in a line being dropped
	untilEnd    bool // dropping a statement over several lines
}

func (c *sqlCleaner) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		// Rows of data make very long lines: they come in pieces, untouched.
		line, err := c.r.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull && len(line) == 0 {
			return 0, err
		}
		if c.start && !c.untilEnd {
			c.drop = slices.ContainsFunc(dropLines, func(d []byte) bool { return bytes.HasPrefix(line, d) })
			c.untilEnd = bytes.HasPrefix(line, []byte("SET @@GLOBAL.GTID_PURGED"))
			if bytes.HasPrefix(line, []byte("/*!50")) || bytes.HasPrefix(line, []byte("CREATE ")) {
				line = reDefiner.ReplaceAll(line, nil)
				for _, m := range []string{"NO_AUTO_CREATE_USER,", ",NO_AUTO_CREATE_USER", "NO_AUTO_CREATE_USER"} {
					line = bytes.ReplaceAll(line, []byte(m), nil)
				}
			}
		}
		c.start = bytes.HasSuffix(line, []byte("\n"))
		if !c.drop {
			c.buf = line // valid until the next ReadSlice, which waits until it's used up
		}
		if c.untilEnd && bytes.HasSuffix(bytes.TrimSpace(line), []byte(";")) {
			c.untilEnd = false
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}
