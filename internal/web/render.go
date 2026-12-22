package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"time"
)

// page is the data every template receives.
type page struct {
	Title  string
	Active string // nav key
	URL    string // the page's address when it isn't "/"+Active (detail pages)
	Viewer *viewer
	Notice string
	Error  string
	Secret *secret // shown once, never stored in plaintext
	Data   any
}

type secret struct {
	Label, Value, Hint string
	Command            string // optional: a ready-to-run command that uses the secret
	CommandLabel       string // what to do with Command (default: run it on the node)
}

var funcs = template.FuncMap{
	"ago": func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		d := time.Since(*t).Round(time.Second)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%d min ago", int(d.Minutes()))
		case d < 24*time.Hour:
			return fmt.Sprintf("%d h ago", int(d.Hours()))
		}
		return t.Format("2006-01-02")
	},
	"date":    func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	"bytes":   func(n *int64) string { return size(*n) },
	"size":    size,
	"mib":     func(mb int64) int64 { return mb << 20 },
	"percent": func(p int, v int64) int64 { return v * int64(p) / 100 },
	"short":   func(t time.Time) string { return t.Format("Jan 2 15:04") },
	"join":    strings.Join,
	"trunc": func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	},
	"limit": func(v int64, unit string) string {
		if v == 0 {
			return "Unlimited"
		}
		return fmt.Sprintf("%d %s", v, unit)
	},
	"gb": func(mb int64) string {
		if mb == 0 {
			return "Unlimited"
		}
		return fmt.Sprintf("%g GB", float64(mb)/1024)
	},
	"cores": func(m int) string {
		if m == 0 {
			return "Unlimited"
		}
		return fmt.Sprintf("%g", float64(m)/1000)
	},
	"int64": func(i int) int64 { return int64(i) },
	"has":   func(list []string, v string) bool { return slices.Contains(list, v) },
	// dict builds a map for passing several values to a partial template.
	"dict": func(kv ...any) (map[string]any, error) {
		if len(kv)%2 != 0 {
			return nil, fmt.Errorf("dict: odd number of arguments")
		}
		m := make(map[string]any, len(kv)/2)
		for i := 0; i < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				return nil, fmt.Errorf("dict: key %v is not a string", kv[i])
			}
			m[k] = kv[i+1]
		}
		return m, nil
	},
	"statusBadge": func(status string) string {
		switch status {
		case "active":
			return "badge-ready"
		case "suspended", "terminating":
			return "badge-offline"
		}
		return "badge-enrolling"
	},
	// sync describes reconciliation state from generations.
	"sync": func(desired, observed int64) string {
		if observed >= desired {
			return "In sync"
		}
		if observed == 0 {
			return "Waiting for server"
		}
		return "Applying changes"
	},
}

// loadTemplates parses layout.html together with each page template, so every page
// can define its own "content" block.
func loadTemplates() (map[string]*template.Template, error) {
	entries, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, e := range entries {
		name := strings.TrimSuffix(strings.TrimPrefix(e, "templates/"), ".html")
		if name == "layout" || strings.HasPrefix(name, "_") { // _*.html: partials shared by every page
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/_*.html", e)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		pages[name] = t
	}
	return pages, nil
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	t, ok := s.pages[name]
	if !ok {
		s.serverError(w, r, fmt.Errorf("no template %q", name))
		return
	}
	if p.Viewer == nil {
		p.Viewer = viewerFrom(r.Context())
	}
	var buf bytes.Buffer // render fully first so a template error never sends half a page
	if err := t.ExecuteTemplate(&buf, "layout.html", p); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// A boosted form puts its action URL (e.g. /sites/<id>/delete) in the address bar;
	// point it back at the page so a reload shows the page instead of a POST-only URL.
	if r.Method == http.MethodPost && r.Header.Get("HX-Request") == "true" {
		if p.URL != "" {
			w.Header().Set("HX-Replace-Url", p.URL)
		} else if p.Active != "" {
			w.Header().Set("HX-Replace-Url", "/"+p.Active)
		}
	}
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// size is a byte count for people: 1.5 GiB.
func size(n int64) string {
	v, u := float64(n), 0
	for v >= 1024 && u < 4 {
		v, u = v/1024, u+1
	}
	return fmt.Sprintf("%.1f %s", v, []string{"B", "KiB", "MiB", "GiB", "TiB"}[u])
}
