package web

import (
	"encoding/json"
	"html"
	"regexp"
	"testing"
)

// Boosted forms answer validation errors with 4xx pages. htmx drops those by default,
// so the error never shows; the layout's htmx config must swap them in.
func TestLayoutSwapsErrorResponses(t *testing.T) {
	b, err := templateFS.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`<meta name="htmx-config" content='([^']+)'>`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no htmx-config meta tag")
	}
	var cfg struct {
		AllowEval        bool `json:"allowEval"`
		ResponseHandling []struct {
			Code string `json:"code"`
			Swap bool   `json:"swap"`
		} `json:"responseHandling"`
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.AllowEval {
		t.Error("allowEval must stay off (CSP has no unsafe-eval)")
	}
	// The first rule whose pattern matches wins, as in htmx.
	swaps := func(code string) bool {
		for _, r := range cfg.ResponseHandling {
			if regexp.MustCompile("^" + r.Code + "$").MatchString(code) {
				return r.Swap
			}
		}
		return false
	}
	for code, want := range map[string]bool{"200": true, "204": false, "403": true, "404": true, "409": true, "422": true, "500": true} {
		if swaps(code) != want {
			t.Errorf("status %s: swap=%v, want %v", code, swaps(code), want)
		}
	}
}
