package web

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jobaid/UltraPanel/internal/paneldb"
)

func TestNewRelyingParty(t *testing.T) {
	for _, tc := range []struct {
		url, rpID, off string
	}{
		{"https://panel.example.com", "panel.example.com", ""},
		{"https://Panel.Example.com:8443/", "panel.example.com", ""},
		{"http://localhost:18080", "localhost", ""},
		{"http://admin.localhost", "admin.localhost", ""},
		{"http://127.0.0.1:8080", "", "not an IP address"},
		{"https://[::1]:8443", "", "not an IP address"},
		{"http://panel.example.com", "", "need HTTPS"},
		{"ftp://panel.example.com", "", "not a valid"},
		{"", "", "not a valid"},
	} {
		wa, off, err := newRelyingParty(tc.url)
		if err != nil {
			t.Fatalf("%q: %v", tc.url, err)
		}
		if tc.off != "" {
			if wa != nil || !strings.Contains(off, tc.off) {
				t.Errorf("%q: want off (%q), got wa=%v off=%q", tc.url, tc.off, wa != nil, off)
			}
			continue
		}
		if wa == nil || wa.Config.RPID != tc.rpID {
			t.Errorf("%q: want rpID %q, got wa=%v off=%q", tc.url, tc.rpID, wa != nil, off)
		}
	}
	// The 127.0.0.1 hint points at the same port on localhost.
	if _, off, _ := newRelyingParty("http://127.0.0.1:18080"); !strings.Contains(off, "http://localhost:18080") {
		t.Errorf("hint: %q", off)
	}
}

func TestCleanNickname(t *testing.T) {
	for in, want := range map[string]string{
		"":                             "Passkey",
		"   ":                          "Passkey",
		"Work  laptop\n":               "Work laptop",
		"evil\u202egnp.exe":            "evilgnp.exe", // bidi override dropped
		"a\x00b\x1bc":                  "abc",
		strings.Repeat("é", 70):        strings.Repeat("é", 60),
		"YubiKey 5C — keychain":        "YubiKey 5C — keychain",
		"\u200bzero\u200dwidth\ufeff ": "zerowidth",
	} {
		if got := cleanNickname(in); got != want {
			t.Errorf("cleanNickname(%q) = %q, want %q", in, got, want)
		}
	}
}

// ceremonies runs register + login through go-webauthn with the same adapters the
// handlers use, including the round trip through the stored row.
type ceremonies struct {
	t    *testing.T
	wa   *webauthn.WebAuthn
	user *waUser
}

func newCeremonies(t *testing.T) *ceremonies {
	wa, off, err := newRelyingParty("https://panel.example.com")
	if err != nil || wa == nil {
		t.Fatalf("rp: %v %q", err, off)
	}
	return &ceremonies{t: t, wa: wa, user: &waUser{
		handle: []byte("0123456789abcdef0123456789abcdef"),
		p:      paneldb.Principal{ID: "p1", Username: "admin", Kind: "admin", Status: "active"},
	}}
}

// roundTrip mimics storing SessionData in jsonb and reading it back.
func roundTrip(t *testing.T, sd *webauthn.SessionData) webauthn.SessionData {
	raw, err := json.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	var out webauthn.SessionData
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (c *ceremonies) register(k *softKey) (*webauthn.Credential, error) {
	creation, sd, err := c.wa.BeginRegistration(c.user,
		webauthn.WithExclusions(webauthn.Credentials(c.user.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		c.t.Fatal(err)
	}
	sel := creation.Response.AuthenticatorSelection
	if sel.ResidentKey != protocol.ResidentKeyRequirementRequired || sel.UserVerification != protocol.VerificationRequired ||
		creation.Response.Attestation != protocol.PreferNoAttestation {
		c.t.Fatalf("registration options: %+v attestation=%q", sel, creation.Response.Attestation)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(k.create(creation.Response))
	if err != nil {
		return nil, err
	}
	cred, err := c.wa.CreateCredential(c.user, roundTrip(c.t, sd), parsed)
	if err == nil {
		row := passkeyFromCredential(cred, "test")
		row.ID = "row-" + string(rune('a'+len(c.user.keys)))
		c.user.keys = append(c.user.keys, row)
	}
	return cred, err
}

func (c *ceremonies) login(k *softKey) (*webauthn.Credential, error) {
	assertion, sd, err := c.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		c.t.Fatal(err)
	}
	if len(assertion.Response.AllowedCredentials) != 0 {
		c.t.Fatal("discoverable login must not list credentials")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(k.get(assertion.Response))
	if err != nil {
		return nil, err
	}
	_, cred, err := c.wa.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		if string(handle) != string(c.user.handle) {
			return nil, paneldb.ErrNotFound
		}
		return c.user, nil
	}, roundTrip(c.t, sd), parsed)
	if err == nil && !cred.Authenticator.CloneWarning {
		for i := range c.user.keys { // what RecordPasskeyUse stores
			if string(c.user.keys[i].CredentialID) == string(cred.ID) {
				c.user.keys[i].SignCount = cred.Authenticator.SignCount
				c.user.keys[i].BackupState = cred.Flags.BackupState
			}
		}
	}
	return cred, err
}

func TestPasskeyCeremonies(t *testing.T) {
	c := newCeremonies(t)
	k := newSoftKey(t, "panel.example.com", "https://panel.example.com")
	k.synced = true
	cred, err := c.register(k)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	row := c.user.keys[0]
	if !row.BackupEligible || !row.BackupState || row.AttestationFormat != "none" || row.Nickname != "test" ||
		len(row.AAGUID) != 16 || strings.Join(row.Transports, ",") != "hybrid,internal" && strings.Join(row.Transports, ",") != "internal,hybrid" {
		t.Fatalf("stored row: %+v", row)
	}
	if string(cred.ID) != string(k.credID) {
		t.Fatal("credential id")
	}

	for i := 1; i <= 2; i++ {
		got, err := c.login(k)
		if err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
		if got.Authenticator.CloneWarning || got.Authenticator.SignCount != uint32(i) || !got.Flags.UserVerified {
			t.Fatalf("login %d: %+v flags %+v", i, got.Authenticator, got.Flags)
		}
	}

	// A replayed (lower) counter is flagged, so the handler refuses it.
	k.counter = 0
	if got, err := c.login(k); err != nil || !got.Authenticator.CloneWarning {
		t.Fatalf("counter regression: err=%v warning=%v", err, got != nil && got.Authenticator.CloneWarning)
	}
	k.counter = 10

	// The same authenticator can't register twice (excludeCredentials is sent).
	creation, _, _ := c.wa.BeginRegistration(c.user,
		webauthn.WithExclusions(webauthn.Credentials(c.user.WebAuthnCredentials()).CredentialDescriptors()))
	if o := decodeOptions(t, creation.Response); len(o.ExcludeCredentials) != 1 || o.ExcludeCredentials[0].ID != b64.EncodeToString(k.credID) {
		t.Fatalf("excludeCredentials: %+v", o.ExcludeCredentials)
	}
}

func mustReject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("accepted")
	}
	var pe *protocol.Error
	if errors.As(err, &pe) {
		t.Logf("%s (%s)", pe.Details, pe.DevInfo)
		return
	}
	t.Log(err)
}

func TestPasskeyCeremoniesRejected(t *testing.T) {
	newGood := func(c *ceremonies) *softKey {
		k := newSoftKey(t, "panel.example.com", "https://panel.example.com")
		if _, err := c.register(k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	t.Run("register without user verification", func(t *testing.T) {
		c := newCeremonies(t)
		k := newSoftKey(t, "panel.example.com", "https://panel.example.com")
		k.noUV = true
		_, err := c.register(k)
		mustReject(t, err)
	})
	t.Run("register from another origin", func(t *testing.T) {
		c := newCeremonies(t)
		_, err := c.register(newSoftKey(t, "panel.example.com", "https://evil.example"))
		mustReject(t, err)
	})
	t.Run("register for another rp id", func(t *testing.T) {
		c := newCeremonies(t)
		_, err := c.register(newSoftKey(t, "evil.example", "https://panel.example.com"))
		mustReject(t, err)
	})
	t.Run("login without user verification", func(t *testing.T) {
		c := newCeremonies(t)
		k := newGood(c)
		k.noUV = true
		_, err := c.login(k)
		mustReject(t, err)
	})
	t.Run("login from a phishing origin", func(t *testing.T) {
		c := newCeremonies(t)
		k := newGood(c)
		k.origin = "https://panel.example.com.evil.example"
		_, err := c.login(k)
		mustReject(t, err)
	})
	t.Run("login with an unknown key", func(t *testing.T) {
		c := newCeremonies(t)
		newGood(c)
		stranger := newSoftKey(t, "panel.example.com", "https://panel.example.com")
		stranger.userHandle = c.user.handle // claims the right user, but its key isn't registered
		_, err := c.login(stranger)
		mustReject(t, err)
	})
	t.Run("login with a forged signature", func(t *testing.T) {
		c := newCeremonies(t)
		k := newGood(c)
		other := newSoftKey(t, "panel.example.com", "https://panel.example.com")
		k.key = other.key // same credential id, wrong private key
		_, err := c.login(k)
		mustReject(t, err)
	})
	t.Run("backup eligibility can't change after registration", func(t *testing.T) {
		c := newCeremonies(t)
		k := newGood(c)
		k.synced = true
		_, err := c.login(k)
		mustReject(t, err)
	})
}
