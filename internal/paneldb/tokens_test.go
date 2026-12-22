package paneldb

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestTokenFormatRoundTrip(t *testing.T) {
	id := "0193f2a4-1b2c-7d3e-8f40-5a6b7c8d9e0f"
	secret, hash := NewTokenSecret()
	if len(secret) != 43 || len(hash) != 32 {
		t.Fatalf("secret %d chars, hash %d bytes", len(secret), len(hash))
	}
	if sum := sha256.Sum256([]byte(secret)); string(sum[:]) != string(hash) {
		t.Fatal("hash is not SHA-256 of the secret")
	}
	if s2, _ := NewTokenSecret(); s2 == secret {
		t.Fatal("two secrets are equal")
	}
	tok := FormatToken(id, secret)
	if !strings.HasPrefix(tok, "op_0193f2a41b2c7d3e8f405a6b7c8d9e0f_") {
		t.Fatalf("token %q", tok)
	}
	gotID, gotSecret, ok := ParseToken(tok)
	if !ok || gotID != id || gotSecret != secret {
		t.Fatalf("parse: %q %q %v", gotID, gotSecret, ok)
	}
}

func TestParseTokenRejects(t *testing.T) {
	good := FormatToken("0193f2a4-1b2c-7d3e-8f40-5a6b7c8d9e0f", strings.Repeat("A", 43))
	for _, bad := range []string{
		"", "op_", good + "x", good[:len(good)-1], " " + good, strings.ToUpper(good),
		strings.Replace(good, "op_", "xp_", 1),
		"op_0193F2A41B2C7D3E8F405A6B7C8D9E0F_" + strings.Repeat("A", 43), // upper-case id
		"op_0193f2a41b2c7d3e8f405a6b7c8d9e0f_" + strings.Repeat("A", 42) + "=",
		"op_0193f2a41b2c7d3e8f405a6b7c8d9e0f_" + strings.Repeat("A", 42) + "\n",
	} {
		if _, _, ok := ParseToken(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, _, ok := ParseToken(good); !ok {
		t.Error("rejected a well-formed token")
	}
}
