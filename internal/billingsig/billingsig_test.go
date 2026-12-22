package billingsig

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The PHP adapter's test uses this same vector (integrations/fossbilling/tests).
func TestKnownVector(t *testing.T) {
	key := []byte("test-key")
	got := Sign(key, time.Unix(1700000000, 0), "nonce-0123456789", "POST", "/api/v1/provisioning/accounts", []byte(`{"external_id":"abc"}`))
	const want = "t=1700000000,n=nonce-0123456789,v1=" + vectorMAC
	if got != want {
		t.Fatalf("Sign = %s\nwant   %s", got, want)
	}
}

func TestVerify(t *testing.T) {
	key := []byte("k")
	now := time.Unix(1700000000, 0)
	body := []byte(`{}`)
	h := Sign(key, now, "abcdefghijklmnop", "POST", "/a/suspend", body)
	if h == Sign(key, now, NewNonce(), "POST", "/a/suspend", body) {
		t.Fatal("a new nonce gave the same signature")
	}
	if _, err := Verify(key, h, now.Add(time.Minute), "POST", "/a/suspend", body); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key            string
		header         string
		at             time.Time
		method, uri, b string
		want           error
	}{
		"other key":      {"x", h, now, "POST", "/a/suspend", "{}", ErrMismatch},
		"other path":     {"k", h, now, "DELETE", "/a/suspend", "{}", ErrMismatch},
		"other endpoint": {"k", h, now, "POST", "/a/terminate", "{}", ErrMismatch},
		"other body":     {"k", h, now, "POST", "/a/suspend", "{ }", ErrMismatch},
		"too old":        {"k", h, now.Add(6 * time.Minute), "POST", "/a/suspend", "{}", ErrStale},
		"from future":    {"k", h, now.Add(-6 * time.Minute), "POST", "/a/suspend", "{}", ErrStale},
		"no v1":          {"k", "t=1700000000,n=abcdefghijklmnop", now, "POST", "/a/suspend", "{}", ErrMalformed},
		"no nonce":       {"k", strings.Replace(h, ",n=abcdefghijklmnop", "", 1), now, "POST", "/a/suspend", "{}", ErrMalformed},
		"short nonce":    {"k", strings.Replace(h, "n=abcdefghijklmnop", "n=abc", 1), now, "POST", "/a/suspend", "{}", ErrMalformed},
		"other nonce":    {"k", strings.Replace(h, "n=abcdefghijklmnop", "n=abcdefghijklmnoq", 1), now, "POST", "/a/suspend", "{}", ErrMismatch},
		"short v1":       {"k", "t=1700000000,v1=abcd", now, "POST", "/a/suspend", "{}", ErrMalformed},
		"bad t":          {"k", strings.Replace(h, "t=1700000000", "t=-1", 1), now, "POST", "/a/suspend", "{}", ErrMalformed},
		"garbage":        {"k", "hello", now, "POST", "/a/suspend", "{}", ErrMalformed},
		"empty":          {"k", "", now, "POST", "/a/suspend", "{}", ErrMalformed},
	} {
		if _, err := Verify([]byte(c.key), c.header, c.at, c.method, c.uri, []byte(c.b)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}
